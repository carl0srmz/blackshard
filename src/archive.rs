use crate::clamdb::container::{self, Container};
use crate::detection::{DetectionReport, DetectionVerdict};
use crate::mail;
use crate::vba;
use flate2::read::MultiGzDecoder;
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};
use zip::ZipArchive;

const MAX_ARCHIVE_DEPTH: u8 = 3;
const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_EXPANDED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: u64 = 200;
const MAX_ENTRY_NAME_CHARS: usize = 512;
const MAX_FINDINGS: usize = 32;
const MAX_INSPECTION_TIME: Duration = Duration::from_millis(750);
/// The most multiparts a mail part may sit inside, counting the messages forwarded within it.
/// Real mail nests four or five deep: a mixed message, its alternative bodies, related images.
const MAX_MIME_NESTING: u8 = 16;

/// [`MAX_INSPECTION_TIME`], or more in a deep analysis, or less when a real-time scan's deadline
/// comes sooner (see `scan_budget`).
fn inspection_time() -> Duration {
    let budget = MAX_INSPECTION_TIME * crate::scan_budget::factor();
    match crate::scan_budget::deadline() {
        Some(deadline) => budget.min(deadline.saturating_duration_since(std::time::Instant::now())),
        None => budget,
    }
}

#[derive(Debug, Clone)]
pub struct EmbeddedFinding {
    pub path: String,
    pub depth: u8,
    pub verdict: DetectionVerdict,
    pub risk_score: u8,
    pub threat_name: Option<String>,
    pub sha256: Option<String>,
    pub automatic_quarantine_eligible: bool,
    pub execution_block_eligible: bool,
}

impl EmbeddedFinding {
    pub fn verdict_rank(&self) -> u8 {
        match self.verdict {
            DetectionVerdict::Clean => 0,
            DetectionVerdict::Error => 1,
            DetectionVerdict::Suspicious => 2,
            DetectionVerdict::Malicious => 3,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ContainerInspection {
    pub scanned_entries: usize,
    pub expanded_bytes: u64,
    pub encrypted_entries: usize,
    pub macro_projects: usize,
    pub executable_attachments: usize,
    pub external_relationships: usize,
    pub rejected_paths: usize,
    /// Structure typical of a decompression bomb: an extreme compression ratio, or archives
    /// nested past `MAX_ARCHIVE_DEPTH`. Raises suspicion on its own.
    pub limit_triggered: bool,
    /// Not everything was inspected: too many entries, an entry or the total too large, or the
    /// time budget spent. Ordinary large archives end up here, so it raises no suspicion; the
    /// result is reported as incomplete instead and is not cached as a clean verdict.
    pub incomplete: bool,
    pub malformed: bool,
    pub findings: Vec<EmbeddedFinding>,
}

impl ContainerInspection {
    pub fn structural_risk_score(&self) -> u8 {
        if self.limit_triggered {
            60
        } else if self.macro_projects > 0
            && (self.executable_attachments > 0 || self.external_relationships > 0)
        {
            65
        } else if self.rejected_paths > 0 || self.malformed {
            35
        } else {
            0
        }
    }
}

struct InspectionState {
    started: Instant,
    report: ContainerInspection,
}

pub fn inspect_zip<F>(bytes: &[u8], mut scan_leaf: F) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut state = InspectionState {
        started: Instant::now(),
        report: ContainerInspection::default(),
    };
    walk_zip(bytes, "", 1, 1, &mut state, &mut scan_leaf);
    state.report
}

/// Inspects saved mail (an `.eml` file, a mailbox): every attachment and body of every message,
/// decoded, is scanned as an entry with the mail as its container, and opened in turn when it is
/// an archive, a document or a message of its own.
pub fn inspect_mail<F>(bytes: &[u8], mut scan_leaf: F) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut state = InspectionState {
        started: Instant::now(),
        report: ContainerInspection::default(),
    };
    walk_mail(bytes, "", 1, &mut state, &mut scan_leaf);
    state.report
}

pub fn inspect_ole<F>(bytes: &[u8], mut scan_leaf: F) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    inspect_ole_with_limit(bytes, &mut scan_leaf, MAX_TOTAL_EXPANDED_BYTES)
}

fn inspect_ole_with_limit<F>(
    bytes: &[u8],
    scan_leaf: &mut F,
    max_expanded_bytes: u64,
) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut report = ContainerInspection::default();
    let mut compound = match cfb::OpenOptions::new()
        .strict()
        .max_buffer_size(1024 * 1024)
        .open_with(Cursor::new(bytes))
    {
        Ok(compound) => compound,
        Err(_) => {
            report.malformed = true;
            return report;
        }
    };
    let entries = compound
        .walk()
        .filter(|entry| entry.is_stream())
        .map(|entry| {
            (
                entry.path().to_path_buf(),
                entry.len(),
                entry.name().to_owned(),
            )
        })
        .collect::<Vec<_>>();
    if entries.len() > MAX_ARCHIVE_ENTRIES {
        report.incomplete = true;
    }
    let started = Instant::now();
    // The streams of VBA storages, kept to read their projects once every stream is scanned.
    let mut vba_streams: Vec<(String, Vec<u8>)> = Vec::new();
    for (path, size, name) in entries.into_iter().take(MAX_ARCHIVE_ENTRIES) {
        if started.elapsed() > inspection_time() {
            report.incomplete = true;
            break;
        }
        report.scanned_entries += 1;
        if size > MAX_ENTRY_BYTES || report.expanded_bytes.saturating_add(size) > max_expanded_bytes
        {
            report.incomplete = true;
            continue;
        }
        let path_text = path.to_string_lossy().replace('\\', "/");
        if path_text.chars().count() > MAX_ENTRY_NAME_CHARS {
            report.rejected_paths += 1;
            continue;
        }
        let lower = path_text.to_ascii_lowercase();
        let is_vba = lower.contains("/vba/")
            || name.eq_ignore_ascii_case("_VBA_PROJECT")
            || name.eq_ignore_ascii_case("dir");
        if is_vba {
            report.macro_projects += 1;
        }
        let mut stream = match compound.open_stream(&path) {
            Ok(stream) => stream,
            Err(_) => {
                report.malformed = true;
                continue;
            }
        };
        let mut contents = Vec::with_capacity(size as usize);
        if stream
            .by_ref()
            .take(MAX_ENTRY_BYTES + 1)
            .read_to_end(&mut contents)
            .is_err()
            || contents.len() as u64 != size
        {
            report.malformed = true;
            continue;
        }
        report.expanded_bytes = report.expanded_bytes.saturating_add(contents.len() as u64);
        let scanned = container::within(Container::Ole2, || scan_leaf(&contents));
        record_finding(&path_text, 1, scanned, &mut report);
        if is_vba {
            vba_streams.push((path_text, contents));
        }
    }

    // Each VBA project its `dir` stream describes: the source of every module, and ClamAV's
    // text of the whole project.
    let mut read = vec![false; vba_streams.len()];
    for (dir_at, (dir_path, dir)) in vba_streams.iter().enumerate() {
        let Some((storage, name)) = dir_path.rsplit_once('/') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("dir") {
            continue;
        }
        let Some(project) = vba::decompress_partial(dir, vba::MAX_DECOMPRESSED)
            .as_deref()
            .and_then(vba::Project::read)
        else {
            continue;
        };
        read[dir_at] = true;
        let mut sources = Vec::with_capacity(project.modules.len());
        for module in &project.modules {
            if started.elapsed() > inspection_time() {
                report.incomplete = true;
                return report;
            }
            // Sources count toward what the document expands to, as its streams do: VBA
            // compression reaches some 500 to 1, and a crafted `dir` can name one small stream
            // for thousands of modules.
            let room = usize::try_from(max_expanded_bytes.saturating_sub(report.expanded_bytes))
                .unwrap_or(usize::MAX)
                .min(vba::MAX_DECOMPRESSED);
            if room == 0 {
                report.incomplete = true;
                break;
            }
            let stream = vba_streams.iter().position(|(path, _)| {
                path.rsplit_once('/').is_some_and(|(parent, name)| {
                    parent == storage && name.eq_ignore_ascii_case(&module.stream)
                })
            });
            let source = stream.and_then(|at| {
                read[at] = true;
                let contents = &vba_streams[at].1;
                vba::decompress_partial(contents.get(module.offset as usize..)?, room)
            });
            if let Some(source) = &source {
                report.expanded_bytes = report.expanded_bytes.saturating_add(source.len() as u64);
                if room < vba::MAX_DECOMPRESSED && source.len() >= room {
                    report.incomplete = true;
                }
            }
            // ClamAV matches each module's source as an OLE2 file's contents.
            if let (Some(source), Some(at)) = (&source, stream) {
                let scanned = container::extracted_as(container::Extracted::VbaModule, || {
                    container::within(Container::Ole2, || scan_leaf(source))
                });
                let path = format!("{}#vba-source", vba_streams[at].0);
                record_finding(&path, 1, scanned, &mut report);
            }
            sources.push(source);
        }
        let text = project.extracted_text(&sources);
        let scanned = container::extracted_as(container::Extracted::VbaProject, || {
            container::within(Container::Ole2, || scan_leaf(&text))
        });
        record_finding(
            &format!("{storage}#extracted-vba-project"),
            1,
            scanned,
            &mut report,
        );
    }
    // A stream no project led to is still decompressed where it seems to hold source.
    for ((path_text, contents), read) in vba_streams.iter().zip(read) {
        if read {
            continue;
        }
        for offset in contents
            .iter()
            .enumerate()
            .filter_map(|(offset, byte)| (*byte == 1).then_some(offset))
            .take(16)
        {
            if let Ok(decompressed) = vba::decompress(&contents[offset..], vba::MAX_DECOMPRESSED) {
                if decompressed
                    .windows(13)
                    .any(|value| value == b"Attribute VB_")
                {
                    let scanned = container::within(Container::Ole2, || scan_leaf(&decompressed));
                    record_finding(
                        &format!("{path_text}#decompressed-vba"),
                        1,
                        scanned,
                        &mut report,
                    );
                    break;
                }
            }
        }
    }
    report
}

pub fn inspect_gzip<F>(bytes: &[u8], mut scan_leaf: F) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut report = ContainerInspection::default();
    // Every member: a gzip file may be several concatenated, and decoding only the first left
    // whatever followed it unscanned.
    let mut decoder = MultiGzDecoder::new(bytes);
    let mut contents = Vec::new();
    match decoder
        .by_ref()
        .take(MAX_ENTRY_BYTES + 1)
        .read_to_end(&mut contents)
    {
        Ok(_) if contents.len() as u64 <= MAX_ENTRY_BYTES => {}
        Ok(_) => {
            report.incomplete = true;
            return report;
        }
        Err(_) => {
            report.malformed = true;
            return report;
        }
    }
    if contents.len() > 1024 * 1024
        && (bytes.is_empty()
            || contents.len() as u64 / (bytes.len() as u64).max(1) > MAX_COMPRESSION_RATIO)
    {
        report.limit_triggered = true;
        return report;
    }
    report.scanned_entries = 1;
    report.expanded_bytes = contents.len() as u64;
    let scanned = container::within(Container::Gzip, || scan_leaf(&contents));
    record_finding("gzip:/payload", 1, scanned, &mut report);
    report
}

fn record_finding(
    path: &str,
    depth: u8,
    report: DetectionReport,
    inspection: &mut ContainerInspection,
) {
    if report.verdict != DetectionVerdict::Clean && inspection.findings.len() < MAX_FINDINGS {
        inspection.findings.push(EmbeddedFinding {
            path: path.to_owned(),
            depth,
            verdict: report.verdict,
            risk_score: report.risk_score,
            threat_name: report.threat_name,
            sha256: report.sha256,
            automatic_quarantine_eligible: report.automatic_quarantine_eligible,
            execution_block_eligible: report.execution_block_eligible,
        });
    }
}

/// The entries of a ZIP whose entries are `depth` containers deep, `zips` of them ZIPs.
fn walk_zip<F>(
    bytes: &[u8],
    prefix: &str,
    depth: u8,
    zips: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    if zips > MAX_ARCHIVE_DEPTH {
        state.report.limit_triggered = true;
        return;
    }
    if depth > MAX_ARCHIVE_DEPTH {
        state.report.incomplete = true;
        return;
    }
    if state.started.elapsed() > inspection_time() {
        state.report.incomplete = true;
        return;
    }
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(archive) => archive,
        Err(_) => {
            state.report.malformed = true;
            return;
        }
    };
    if archive.len() > MAX_ARCHIVE_ENTRIES.saturating_sub(state.report.scanned_entries) {
        state.report.incomplete = true;
    }
    // What its entries came out of: an Office document, or a plain ZIP.
    let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
    let kind = Container::of_zip(names.iter().map(String::as_str));

    for index in 0..archive.len() {
        if state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES
            || state.started.elapsed() > inspection_time()
        {
            state.report.incomplete = true;
            break;
        }
        let mut entry = match archive.by_index(index) {
            Ok(entry) => entry,
            Err(_) => {
                state.report.malformed = true;
                continue;
            }
        };
        if !entry.is_file() {
            continue;
        }
        state.report.scanned_entries += 1;
        let Some(enclosed) = entry.enclosed_name() else {
            state.report.rejected_paths += 1;
            continue;
        };
        let entry_name = enclosed.to_string_lossy().replace('\\', "/");
        if entry_name.chars().count() > MAX_ENTRY_NAME_CHARS {
            state.report.rejected_paths += 1;
            continue;
        }
        let full_name = if prefix.is_empty() {
            entry_name.clone()
        } else {
            format!("{prefix}!/{entry_name}")
        };
        observe_office_structure(&entry_name, &mut state.report);

        if entry.encrypted() {
            state.report.encrypted_entries += 1;
            continue;
        }
        let expanded = entry.size();
        let compressed = entry.compressed_size();
        let ratio_exceeded = expanded > 1024 * 1024
            && (compressed == 0 || expanded / compressed.max(1) > MAX_COMPRESSION_RATIO);
        if ratio_exceeded {
            state.report.limit_triggered = true;
            continue;
        }
        if expanded > MAX_ENTRY_BYTES
            || state.report.expanded_bytes.saturating_add(expanded) > MAX_TOTAL_EXPANDED_BYTES
        {
            state.report.incomplete = true;
            continue;
        }

        let mut contents = Vec::with_capacity(expanded.min(MAX_ENTRY_BYTES) as usize);
        if entry
            .by_ref()
            .take(MAX_ENTRY_BYTES + 1)
            .read_to_end(&mut contents)
            .is_err()
            || contents.len() as u64 != expanded
        {
            state.report.malformed = true;
            continue;
        }
        state.report.expanded_bytes = state
            .report
            .expanded_bytes
            .saturating_add(contents.len() as u64);
        if entry_name.ends_with(".rels") {
            state.report.external_relationships = state
                .report
                .external_relationships
                .saturating_add(count_external_relationships(&contents));
        }

        let scanned = container::within(kind, || scan_leaf(&contents));
        record_finding(&full_name, depth, scanned, &mut state.report);
        if contents.starts_with(b"PK\x03\x04") {
            // ZIPs inside ZIPs that deep are how decompression bombs are built; other
            // containers around them only make it deep.
            if zips == MAX_ARCHIVE_DEPTH {
                state.report.limit_triggered = true;
            } else if depth == MAX_ARCHIVE_DEPTH {
                state.report.incomplete = true;
            } else {
                walk_zip(&contents, &full_name, depth + 1, zips + 1, state, scan_leaf);
            }
        } else if contents.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
            let remaining = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(state.report.expanded_bytes);
            if remaining == 0 {
                state.report.incomplete = true;
            } else {
                let nested = inspect_ole_with_limit(&contents, scan_leaf, remaining);
                merge_nested_inspection(&full_name, depth, nested, &mut state.report);
            }
        } else if mail::looks_like_mail(&contents) {
            if depth == MAX_ARCHIVE_DEPTH {
                state.report.incomplete = true;
            } else {
                walk_mail(
                    &contents,
                    &format!("{full_name}!/"),
                    depth + 1,
                    state,
                    scan_leaf,
                );
            }
        }
    }
}

/// The messages of saved mail whose parts are `depth` containers deep, a mailbox's each under
/// its number; `prefix` leads every path.
fn walk_mail<F>(
    bytes: &[u8],
    prefix: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mailbox = bytes.starts_with(b"From ");
    for (index, message) in mail::messages(bytes).enumerate() {
        if state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES
            || state.started.elapsed() > inspection_time()
        {
            state.report.incomplete = true;
            break;
        }
        let prefix = if mailbox {
            format!("{prefix}message{}/", index + 1)
        } else {
            prefix.to_owned()
        };
        walk_entity(message, &prefix, "", depth, 0, state, scan_leaf);
    }
}

/// A message or one of its parts, numbered as IMAP numbers them (`1.2` is the second part of the
/// first), `nesting` multiparts deep: a multipart's parts are walked, a forwarded message's
/// messages, and anything else is decoded and scanned.
fn walk_entity<F>(
    bytes: &[u8],
    prefix: &str,
    number: &str,
    depth: u8,
    nesting: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    if nesting > MAX_MIME_NESTING
        || state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES
        || state.started.elapsed() > inspection_time()
    {
        state.report.incomplete = true;
        return;
    }
    let entity = mail::Entity::parse(bytes);
    if let Some(boundary) = &entity.boundary {
        let mut any = false;
        for (index, part) in mail::parts(entity.body, boundary).enumerate() {
            any = true;
            if state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES
                || state.started.elapsed() > inspection_time()
            {
                state.report.incomplete = true;
                return;
            }
            let number = if number.is_empty() {
                (index + 1).to_string()
            } else {
                format!("{number}.{}", index + 1)
            };
            walk_entity(part, prefix, &number, depth, nesting + 1, state, scan_leaf);
        }
        // A multipart whose boundary never comes is read as the text it is.
        if any {
            return;
        }
    }
    // Every part counts, empty or not, so that a million of them is no more work than the most
    // an archive may hold.
    state.report.scanned_entries += 1;
    let room = MAX_TOTAL_EXPANDED_BYTES
        .saturating_sub(state.report.expanded_bytes)
        .min(MAX_ENTRY_BYTES);
    let Some(contents) = mail::decode(
        entity.body,
        entity.encoding,
        usize::try_from(room).unwrap_or(usize::MAX),
    ) else {
        state.report.incomplete = true;
        return;
    };
    let number = if number.is_empty() { "1" } else { number };
    let path = match &entity.name {
        Some(name) => format!("{prefix}{number}/{name}"),
        None => format!("{prefix}{number}"),
    };
    if entity.is_message() {
        if let std::borrow::Cow::Owned(decoded) = &contents {
            state.report.expanded_bytes = state
                .report
                .expanded_bytes
                .saturating_add(decoded.len() as u64);
        }
        if depth == MAX_ARCHIVE_DEPTH {
            state.report.incomplete = true;
        } else if nesting < MAX_MIME_NESTING {
            walk_mail(&contents, &format!("{path}!/"), depth + 1, state, scan_leaf);
        } else {
            state.report.incomplete = true;
        }
        return;
    }
    if contents.is_empty() {
        return;
    }
    state.report.expanded_bytes = state
        .report
        .expanded_bytes
        .saturating_add(contents.len() as u64);
    let scanned = container::within(Container::Mail, || scan_leaf(&contents));
    record_finding(&path, depth, scanned, &mut state.report);

    // What it holds, if blackshard opens it.
    if contents.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let remaining = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(state.report.expanded_bytes);
        if remaining == 0 {
            state.report.incomplete = true;
        } else {
            let nested = inspect_ole_with_limit(&contents, scan_leaf, remaining);
            merge_nested_inspection(&path, depth, nested, &mut state.report);
        }
    } else if contents.starts_with(b"PK\x03\x04") || mail::looks_like_mail(&contents) {
        if depth == MAX_ARCHIVE_DEPTH {
            state.report.incomplete = true;
        } else if contents.starts_with(b"PK\x03\x04") {
            walk_zip(&contents, &path, depth + 1, 1, state, scan_leaf);
        } else {
            walk_mail(&contents, &format!("{path}!/"), depth + 1, state, scan_leaf);
        }
    }
}

fn merge_nested_inspection(
    prefix: &str,
    parent_depth: u8,
    nested: ContainerInspection,
    report: &mut ContainerInspection,
) {
    report.scanned_entries = report
        .scanned_entries
        .saturating_add(nested.scanned_entries);
    report.expanded_bytes = report.expanded_bytes.saturating_add(nested.expanded_bytes);
    report.encrypted_entries = report
        .encrypted_entries
        .saturating_add(nested.encrypted_entries);
    report.macro_projects = report.macro_projects.saturating_add(nested.macro_projects);
    report.executable_attachments = report
        .executable_attachments
        .saturating_add(nested.executable_attachments);
    report.external_relationships = report
        .external_relationships
        .saturating_add(nested.external_relationships);
    report.rejected_paths = report.rejected_paths.saturating_add(nested.rejected_paths);
    report.limit_triggered |= nested.limit_triggered;
    report.incomplete |= nested.incomplete;
    report.malformed |= nested.malformed;
    for mut finding in nested.findings {
        if report.findings.len() >= MAX_FINDINGS {
            break;
        }
        finding.path = format!("{prefix}!/{}", finding.path);
        finding.depth = parent_depth.saturating_add(finding.depth);
        report.findings.push(finding);
    }
}

fn observe_office_structure(name: &str, report: &mut ContainerInspection) {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with("vbaproject.bin") || lower.contains("/macros/") {
        report.macro_projects += 1;
    }
    if lower.contains("/embeddings/")
        || lower.ends_with(".exe")
        || lower.ends_with(".dll")
        || lower.ends_with(".scr")
        || lower.ends_with(".js")
        || lower.ends_with(".vbs")
        || lower.ends_with(".ps1")
    {
        report.executable_attachments += 1;
    }
}

fn count_external_relationships(bytes: &[u8]) -> usize {
    let lower = String::from_utf8_lossy(bytes).to_ascii_lowercase();
    lower.matches("targetmode=\"external\"").count()
        + lower.matches("targetmode='external'").count()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detection::DetectionEngine;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut output = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut output);
            for (name, contents) in entries {
                writer
                    .start_file(*name, SimpleFileOptions::default())
                    .unwrap();
                writer.write_all(contents).unwrap();
            }
            writer.finish().unwrap();
        }
        output.into_inner()
    }

    #[test]
    fn exact_signature_is_found_inside_zip() {
        let zip = make_zip(&[("invoice.txt", crate::self_test::PAYLOAD)]);
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert_eq!(result.scanned_entries, 1);
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].automatic_quarantine_eligible);

        let outer = engine.scan_bytes(&zip);
        assert_eq!(outer.verdict, DetectionVerdict::Malicious);
        assert!(outer.should_quarantine());
        assert_eq!(
            outer
                .container_inspection
                .as_ref()
                .map(|inspection| inspection.findings.len()),
            Some(1)
        );
    }

    #[test]
    fn a_large_ordinary_archive_is_incomplete_not_suspicious() {
        let names: Vec<String> = (0..MAX_ARCHIVE_ENTRIES + 10)
            .map(|index| format!("src/file{index}.txt"))
            .collect();
        let entries: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), b"plain text".as_slice()))
            .collect();
        let zip = make_zip(&entries);
        let engine = DetectionEngine::builtin().unwrap();

        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert!(result.incomplete);
        assert!(!result.limit_triggered);
        assert_eq!(result.structural_risk_score(), 0);

        let report = engine.scan_bytes(&zip);
        assert_eq!(report.verdict, DetectionVerdict::Clean);
        assert_eq!(
            report.analysis_completeness,
            crate::engine::AnalysisCompleteness::ResourceLimitReached
        );
    }

    #[test]
    fn traversal_names_are_rejected_without_extraction() {
        let zip = make_zip(&[("../../outside.exe", b"not executable")]);
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert_eq!(result.rejected_paths, 1);
        assert_eq!(result.expanded_bytes, 0);
    }

    #[test]
    fn office_macro_and_external_relationship_are_correlated() {
        let rels = br#"<Relationship TargetMode="External" Target="https://example.invalid"/>"#;
        let zip = make_zip(&[
            ("word/vbaProject.bin", b"macro"),
            ("word/_rels/a.rels", rels),
        ]);
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert_eq!(result.macro_projects, 1);
        assert_eq!(result.external_relationships, 1);
        assert_eq!(result.structural_risk_score(), 65);
    }

    #[test]
    fn office_zip_recurses_into_bounded_ole_streams() {
        let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        compound.create_storage("/VBA").unwrap();
        compound
            .create_stream("/VBA/Module1")
            .unwrap()
            .write_all(crate::self_test::PAYLOAD)
            .unwrap();
        let ole = compound.into_inner().into_inner();
        let zip = make_zip(&[("word/vbaProject.bin", &ole)]);
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert!(result.macro_projects >= 2);
        assert!(
            result.findings.iter().any(|finding| {
                finding.path.contains("vbaProject.bin")
                    && finding.path.contains("VBA/Module1")
                    && finding.automatic_quarantine_eligible
            }),
            "nested findings were {:?}",
            result.findings
        );
        assert!(engine.scan_bytes(&zip).should_quarantine());
    }

    #[test]
    fn vba_modules_and_projects_are_matched_as_clamav_matches_them() {
        use crate::clamdb::native_index::NativeIndex;
        let source = b"Attribute VB_Name = \"Module1\"\r\nSub Greet()\r\n    MsgBox  \"blackshard vba test\"\r\nEnd Sub\r\n";
        // The compiled form comes first in a module's stream; its source starts after it.
        let pcode = [0x01u8, 0x16, 0x03, 0x00, 0x01, 0xff, 0x01, 0x30, 0x00];
        let mut module = pcode.to_vec();
        module.extend(vba::compress_literally(source));
        let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        compound.create_storage("/VBA").unwrap();
        let dir = vba::compress_literally(&vba::test_dir(pcode.len() as u32));
        for (name, contents) in [
            ("/VBA/dir", dir.as_slice()),
            ("/VBA/Module1", module.as_slice()),
            ("/VBA/_VBA_PROJECT", &[0xcc, 0x61, 0xff, 0xff, 0x00][..]),
        ] {
            compound
                .create_stream(name)
                .unwrap()
                .write_all(contents)
                .unwrap();
        }
        let ole = compound.into_inner().into_inner();

        let directory = tempfile::tempdir().unwrap();
        // For an OLE2 file's contents: the module's source as it is.
        std::fs::write(
            directory.path().join("test.ndb"),
            format!(
                "Doc.Test.ModuleSource:2:*:{}\n",
                hex::encode("MsgBox  \"blackshard vba test\"")
            ),
        )
        .unwrap();
        // For any file inside an OLE2 file: ClamAV's text of the project.
        std::fs::write(
            directory.path().join("test.ldb"),
            format!(
                "Doc.Test.Project;Engine:151-255,Container:CL_TYPE_MSOLE2,Target:0;0&1;{};{}\n",
                hex::encode("REM MODULESTREAMNAME: Module1"),
                hex::encode("msgbox \"blackshard vba test\"")
            ),
        )
        .unwrap();
        let mut index = NativeIndex::new();
        index
            .load_from_directory(directory.path(), Default::default())
            .unwrap();
        let engine = DetectionEngine::builtin().unwrap().with_native_index(index);
        let result = inspect_ole(&ole, |bytes| engine.scan_leaf_bytes(bytes));
        let found = |suffix: &str| {
            result
                .findings
                .iter()
                .find(|finding| finding.path.ends_with(suffix))
                .and_then(|finding| finding.threat_name.clone())
        };
        assert_eq!(
            found("VBA/Module1#vba-source").as_deref(),
            Some("Doc.Test.ModuleSource"),
            "findings were {:?}",
            result.findings
        );
        assert_eq!(
            found("VBA#extracted-vba-project").as_deref(),
            Some("Doc.Test.Project")
        );
        // Neither is matched against the document as a whole, nor its streams as they are.
        assert!(result
            .findings
            .iter()
            .all(|finding| finding.path.contains('#') || finding.threat_name.is_none()));
    }

    #[test]
    fn module_sources_count_toward_what_a_document_expands_to() {
        // A `dir` that names one stream for 64 modules: each would be decompressed in full.
        let record = |id: u16, data: &[u8]| {
            let mut out = id.to_le_bytes().to_vec();
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(data);
            out
        };
        let mut dir = Vec::new();
        for _ in 0..64 {
            dir.extend(record(0x0019, b"Module1"));
            dir.extend(record(0x001a, b"Module1"));
            dir.extend(record(0x0031, &0u32.to_le_bytes()));
            dir.extend(record(0x002b, b""));
        }
        dir.extend(record(0x0010, b""));
        let source = b"Attribute VB_Name = \"Module1\"\r\n".repeat(2048);
        let module = vba::compress_literally(&source);
        let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
        compound.create_storage("/VBA").unwrap();
        for (name, contents) in [
            ("/VBA/dir", vba::compress_literally(&dir)),
            ("/VBA/Module1", module.clone()),
        ] {
            compound
                .create_stream(name)
                .unwrap()
                .write_all(&contents)
                .unwrap();
        }
        let ole = compound.into_inner().into_inner();

        // Room for the streams and a few sources, not for 64.
        let limit = (module.len() + 4 * source.len() + 64 * 1024) as u64;
        let report = inspect_ole_with_limit(
            &ole,
            &mut |_: &[u8]| DetectionReport::error("not scanned", Duration::ZERO),
            limit,
        );
        assert!(report.expanded_bytes <= limit, "{report:?}");
        assert!(
            report.expanded_bytes > (2 * source.len()) as u64,
            "{report:?}"
        );
        assert!(report.incomplete, "{report:?}");
    }

    #[test]
    fn every_member_of_a_concatenated_gzip_is_scanned() {
        let member = |contents: &[u8]| {
            let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(contents).unwrap();
            encoder.finish().unwrap()
        };
        let mut gzip = member(b"an innocent first member\n");
        gzip.extend(member(crate::self_test::PAYLOAD));
        let engine = DetectionEngine::builtin().unwrap();
        let mut scanned = Vec::new();
        inspect_gzip(&gzip, |bytes| {
            scanned = bytes.to_vec();
            engine.scan_leaf_bytes(bytes)
        });
        assert!(scanned.starts_with(b"an innocent first member\n"));
        assert!(scanned.ends_with(crate::self_test::PAYLOAD));
    }

    #[test]
    fn exact_signature_is_found_inside_gzip() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(crate::self_test::PAYLOAD).unwrap();
        let gzip = encoder.finish().unwrap();
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_gzip(&gzip, |bytes| engine.scan_leaf_bytes(bytes));
        assert_eq!(result.findings.len(), 1);
        assert!(result.findings[0].automatic_quarantine_eligible);
        assert!(engine.scan_bytes(&gzip).should_quarantine());
    }

    fn base64_lines(bytes: &[u8]) -> String {
        use base64::Engine;
        let text = base64::engine::general_purpose::STANDARD.encode(bytes);
        text.as_bytes()
            .chunks(76)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect::<Vec<_>>()
            .join("\r\n")
    }

    /// A message with a short text body and each of `attachments` (its content type, what it
    /// holds) in base64.
    fn mail_with(attachments: &[(&str, &[u8])]) -> Vec<u8> {
        let mut mail = String::from(
            "From: sender@example.invalid\r\nTo: reader@example.invalid\r\nSubject: papers\r\n\
             MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"=_outer\"\r\n\r\n\
             This is a multi-part message in MIME format.\r\n--=_outer\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\n\
             Hello =E2=80=94 the papers are attached.\r\n",
        );
        for (content_type, contents) in attachments {
            mail.push_str(&format!(
                "--=_outer\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment\r\n\
                 Content-Transfer-Encoding: base64\r\n\r\n{}\r\n",
                base64_lines(contents)
            ));
        }
        mail.push_str("--=_outer--\r\n");
        mail.into_bytes()
    }

    #[test]
    fn attachments_of_saved_mail_are_scanned_as_entries_of_the_mail() {
        let zip = make_zip(&[("inner/payload.txt", crate::self_test::PAYLOAD)]);
        let mail = mail_with(&[
            (
                "application/octet-stream; name=\"notes.txt\"",
                crate::self_test::PAYLOAD,
            ),
            ("application/zip; name=\"papers.zip\"", &zip),
        ]);
        let engine = DetectionEngine::builtin().unwrap();
        let mut scanned = Vec::new();
        let result = inspect_mail(&mail, |entry| {
            scanned.push((entry.to_vec(), container::current()));
            engine.scan_leaf_bytes(entry)
        });
        // The body, decoded, then each attachment, then what the ZIP holds.
        assert_eq!(
            scanned[0],
            (
                "Hello \u{2014} the papers are attached."
                    .as_bytes()
                    .to_vec(),
                Some(Container::Mail)
            )
        );
        assert_eq!(scanned[1].0, crate::self_test::PAYLOAD);
        assert_eq!(scanned[2], (zip.clone(), Some(Container::Mail)));
        assert_eq!(
            scanned[3],
            (crate::self_test::PAYLOAD.to_vec(), Some(Container::Zip))
        );
        let paths: Vec<&str> = result
            .findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(paths, ["2/notes.txt", "3/papers.zip!/inner/payload.txt"]);
        assert!(!result.incomplete && !result.limit_triggered);

        let report = engine.scan_bytes(&mail);
        assert_eq!(report.verdict, DetectionVerdict::Malicious);
        assert!(report.should_quarantine());
    }

    #[test]
    fn forwarded_messages_are_opened_as_messages_of_their_own() {
        let inner = mail_with(&[(
            "application/octet-stream; name=\"forwarded.txt\"",
            crate::self_test::PAYLOAD,
        )]);
        let forward = |encoding: &str, body: &str| {
            format!(
                "Received: from mx.example.invalid\r\nFrom: a@example.invalid\r\n\
                 Content-Type: multipart/mixed; boundary=fw\r\n\r\n--fw\r\n\r\nFYI\r\n--fw\r\n\
                 Content-Type: message/rfc822\r\nContent-Transfer-Encoding: {encoding}\r\n\r\n\
                 {body}\r\n--fw--\r\n"
            )
            .into_bytes()
        };
        let engine = DetectionEngine::builtin().unwrap();
        for mail in [
            forward("7bit", std::str::from_utf8(&inner).unwrap()),
            // Encoded, though RFC 2046 forbids it, as some mailers write it anyway.
            forward("base64", &base64_lines(&inner)),
        ] {
            let result = inspect_mail(&mail, |entry| engine.scan_leaf_bytes(entry));
            let paths: Vec<&str> = result
                .findings
                .iter()
                .map(|finding| finding.path.as_str())
                .collect();
            assert_eq!(paths, ["2!/2/forwarded.txt"]);
            assert_eq!(result.findings[0].depth, 2);
        }
    }

    #[test]
    fn signatures_for_what_mail_holds_hold_only_inside_mail() {
        use crate::clamdb::native_index::NativeIndex;
        let directory = tempfile::tempdir().unwrap();
        // As ClamAV's Email.* signatures are written: a ZIP attached to a message, by the name
        // of what it holds.
        std::fs::write(
            directory.path().join("test.ldb"),
            "Email.Test.Attached;Engine:81-255,Container:CL_TYPE_MAIL,Target:0;1;0:504b;\
             0/blackshard-mail-test-[0-9]{4}\\.js/\n",
        )
        .unwrap();
        let mut index = NativeIndex::new();
        let stats = index
            .load_from_directory(directory.path(), Default::default())
            .unwrap();
        assert_eq!(
            (stats.patterns, stats.patterns_skipped),
            (1, 0),
            "{stats:?}"
        );
        let engine = DetectionEngine::builtin().unwrap().with_native_index(index);
        let zip = make_zip(&[("blackshard-mail-test-2024.js", b"// nothing to see")]);
        let mail = mail_with(&[("application/zip; name=\"a.zip\"", &zip)]);
        let report = engine.scan_bytes(&mail);
        assert_eq!(
            report.threat_name.as_deref(),
            Some("Container.Contains.Email.Test.Attached")
        );
        // The same ZIP on its own, or inside another, is no attachment.
        assert_eq!(engine.scan_bytes(&zip).verdict, DetectionVerdict::Clean);
        let outer = make_zip(&[("a.zip", &zip)]);
        assert_eq!(engine.scan_bytes(&outer).verdict, DetectionVerdict::Clean);
    }

    #[test]
    fn deeply_nested_multiparts_are_bounded() {
        // Ten thousand multiparts one inside another, a text at the bottom.
        let levels = 10_000;
        let mut mail = b"From: a@example.invalid\r\n".to_vec();
        for level in (0..levels).rev() {
            mail.extend(
                format!(
                    "Content-Type: multipart/mixed; boundary=\"b{level}\"\r\n\r\n--b{level}\r\n"
                )
                .bytes(),
            );
        }
        mail.extend_from_slice(b"Content-Type: text/plain\r\n\r\nthe bottom");
        for level in 0..levels {
            mail.extend(format!("\r\n--b{level}--\r\n").bytes());
        }
        let mut scanned = 0;
        let started = Instant::now();
        let result = inspect_mail(&mail, |_| {
            scanned += 1;
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete, "{result:?}");
        assert!(!result.limit_triggered);
        assert_eq!(scanned, 0);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_message_of_countless_parts_is_bounded() {
        let mut mail =
            b"From: a@example.invalid\r\nContent-Type: multipart/mixed; boundary=p\r\n\r\n"
                .to_vec();
        for _ in 0..100_000 {
            mail.extend_from_slice(b"--p\r\n\r\nx\r\n");
        }
        mail.extend_from_slice(b"--p--\r\n");
        let mut scanned = 0;
        let result = inspect_mail(&mail, |_| {
            scanned += 1;
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete);
        assert_eq!(result.scanned_entries, MAX_ARCHIVE_ENTRIES);
        assert_eq!(scanned, MAX_ARCHIVE_ENTRIES);

        // Nor are countless messages in a mailbox.
        let mut mailbox = Vec::new();
        for _ in 0..100_000 {
            mailbox.extend_from_slice(
                b"From a@example.invalid Mon Jan  1 00:00:00 2024\nSubject: x\n\nbody\n\n",
            );
        }
        let result = inspect_mail(&mailbox, |_| {
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete);
        assert_eq!(result.scanned_entries, MAX_ARCHIVE_ENTRIES);
    }

    #[test]
    fn an_attachment_too_large_to_decode_is_left_whole() {
        let huge = vec![0u8; MAX_ENTRY_BYTES as usize + 1];
        let mail = mail_with(&[("application/octet-stream; name=\"big.bin\"", &huge)]);
        let mut largest = 0;
        let result = inspect_mail(&mail, |entry| {
            largest = largest.max(entry.len());
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete);
        assert!(!result.limit_triggered);
        // Only the body was scanned.
        assert!(largest < 1024, "{largest}");
        assert!(result.expanded_bytes < 1024);
    }

    #[test]
    fn messages_forwarded_inside_messages_are_bounded() {
        // Each message forwards the next, fifty deep; each holds the payload. The innermost are
        // encoded, the rest as they are, each with a boundary of its own.
        let mut mail = mail_with(&[("text/plain; name=\"p.txt\"", crate::self_test::PAYLOAD)]);
        for level in 0..50 {
            let encoding = if level < 3 { "base64" } else { "7bit" };
            let mut outer = format!(
                "From: a@example.invalid\r\nContent-Type: multipart/mixed; boundary=\"=_f{level}\"\r\n\r\n\
                 --=_f{level}\r\nContent-Type: text/plain; name=\"p.txt\"\r\n\r\n"
            )
            .into_bytes();
            outer.extend_from_slice(crate::self_test::PAYLOAD);
            outer.extend(
                format!(
                    "\r\n--=_f{level}\r\nContent-Type: message/rfc822\r\n\
                     Content-Transfer-Encoding: {encoding}\r\n\r\n"
                )
                .bytes(),
            );
            if level < 3 {
                outer.extend(base64_lines(&mail).bytes());
            } else {
                outer.extend_from_slice(&mail);
            }
            outer.extend(format!("\r\n--=_f{level}--\r\n").bytes());
            mail = outer;
        }
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_mail(&mail, |entry| engine.scan_leaf_bytes(entry));
        assert!(result.incomplete);
        assert!(!result.limit_triggered);
        let depths: Vec<u8> = result
            .findings
            .iter()
            .map(|finding| finding.depth)
            .collect();
        assert_eq!(depths, [1, 2, 3]);
    }

    #[test]
    fn mail_and_archives_inside_one_another_are_bounded_without_alarm() {
        // A ZIP holding a message whose attachment is a ZIP holding a message, and so on.
        let mut contents = crate::self_test::PAYLOAD.to_vec();
        for level in 0..21 {
            contents = if level % 2 == 0 {
                make_zip(&[("inner.eml", &contents)])
            } else {
                mail_with(&[("application/zip; name=\"inner.zip\"", &contents)])
            };
        }
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&contents, |entry| engine.scan_leaf_bytes(entry));
        assert!(result.incomplete);
        assert!(!result.limit_triggered);
        assert_eq!(result.structural_risk_score(), 0);
        // Saved mail holding a ZIP within a ZIP is no decompression bomb either.
        let zips = make_zip(&[("b.zip", &make_zip(&[("c.txt", b"text")]))]);
        let mail = mail_with(&[("application/zip; name=\"a.zip\"", &zips)]);
        let result = inspect_mail(&mail, |entry| engine.scan_leaf_bytes(entry));
        assert!(!result.limit_triggered, "{result:?}");
    }

    #[test]
    fn each_entry_is_scanned_knowing_what_kind_of_container_it_came_out_of() {
        let seen = |bytes: &[u8]| {
            let mut kinds = Vec::new();
            inspect_zip(bytes, |entry| {
                kinds.push((entry.to_vec(), container::current()));
                DetectionReport::error("not scanned", Duration::ZERO)
            });
            kinds
        };
        let docx = make_zip(&[
            ("[Content_Types].xml", b"types"),
            ("word/document.xml", b"document"),
        ]);
        assert!(seen(&docx)
            .iter()
            .all(|(_, kind)| *kind == Some(Container::OoxmlWord)));
        let model = make_zip(&[("archive/data.pkl", b"pickle")]);
        assert_eq!(seen(&model), [(b"pickle".to_vec(), Some(Container::Zip))]);
        // A ZIP inside a Word document is a ZIP of its own.
        let nested = make_zip(&[
            ("[Content_Types].xml", b"types"),
            ("word/embeddings/inner.zip", &model),
        ]);
        let kinds = seen(&nested);
        assert!(kinds.contains(&(b"pickle".to_vec(), Some(Container::Zip))));
        assert!(kinds.contains(&(b"types".to_vec(), Some(Container::OoxmlWord))));
        // Outside the inspection, nothing came out of a container.
        assert_eq!(container::current(), None);
    }
}
