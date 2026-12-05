use crate::clamdb::container::{self, Container};
use crate::detection::{DetectionReport, DetectionVerdict};
use crate::mail;
use crate::pdf;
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
/// The most objects of a PDF read, and the most streams and scripts scanned: a long document
/// has a stream for each page and font, more than an archive is allowed entries.
const MAX_PDF_OBJECTS: usize = 100_000;
const MAX_PDF_STREAMS: usize = 1024;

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
        } else {
            open_nested(&contents, &full_name, depth, state, scan_leaf);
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

    open_nested(&contents, &path, depth, state, scan_leaf);
}

/// Opens what an entry `depth` deep holds when it is a container blackshard opens: its entries
/// are `depth + 1` deep. (A ZIP inside a ZIP is opened by `walk_zip` itself, which counts ZIPs
/// apart from the containers around them.)
fn open_nested<F>(
    contents: &[u8],
    path: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    if contents.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        let remaining = MAX_TOTAL_EXPANDED_BYTES.saturating_sub(state.report.expanded_bytes);
        if remaining == 0 {
            state.report.incomplete = true;
        } else {
            let nested = inspect_ole_with_limit(contents, scan_leaf, remaining);
            merge_nested_inspection(path, depth, nested, &mut state.report);
        }
        return;
    }
    let zip = contents.starts_with(b"PK\x03\x04");
    let pdf = contents.starts_with(b"%PDF-");
    if !zip && !pdf && !mail::looks_like_mail(contents) {
        return;
    }
    if depth == MAX_ARCHIVE_DEPTH {
        state.report.incomplete = true;
    } else if zip {
        walk_zip(contents, path, depth + 1, 1, state, scan_leaf);
    } else if pdf {
        walk_pdf(contents, &format!("{path}!/"), depth + 1, state, scan_leaf);
    } else {
        walk_mail(contents, &format!("{path}!/"), depth + 1, state, scan_leaf);
    }
}

/// Inspects a PDF: each stream, decoded (a page's contents, a font, a script, an embedded file),
/// and each script written as a string, is scanned as an entry with the document as its
/// container, and an embedded file is opened in turn when it is an archive, a document or a
/// message.
pub fn inspect_pdf<F>(bytes: &[u8], mut scan_leaf: F) -> ContainerInspection
where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut state = InspectionState {
        started: Instant::now(),
        report: ContainerInspection::default(),
    };
    walk_pdf(bytes, "", 1, &mut state, &mut scan_leaf);
    state.report
}

/// The objects of a PDF whose entries are `depth` containers deep; `prefix` leads every path.
fn walk_pdf<F>(
    bytes: &[u8],
    prefix: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    // Its strings and streams are ciphertext without the document's key.
    if pdf::is_encrypted(bytes) {
        state.report.encrypted_entries += 1;
        return;
    }
    let mut read = 0usize;
    let mut objects = pdf::objects(bytes);
    for object in objects.by_ref() {
        read += 1;
        if read > MAX_PDF_OBJECTS
            || state.report.scanned_entries >= MAX_PDF_STREAMS
            || state.started.elapsed() > inspection_time()
        {
            state.report.incomplete = true;
            break;
        }
        let path = format!("{prefix}obj{}", object.number);
        scan_pdf_scripts(&object.value, &path, depth, state, scan_leaf);
        let Some(raw) = object.stream else {
            continue;
        };
        let empty = pdf::Dictionary::default();
        let dictionary = object.dictionary().unwrap_or(&empty);
        let filters = pdf::filters(dictionary);
        // An image's pixels hold nothing to scan; a photo's own compression, which phishing
        // signatures are written for, is kept.
        if dictionary.is(b"Subtype", b"Image")
            && !filters
                .iter()
                .any(|filter| matches!(filter.as_slice(), b"DCTDecode" | b"DCT" | b"JPXDecode"))
        {
            continue;
        }
        let room = MAX_TOTAL_EXPANDED_BYTES
            .saturating_sub(state.report.expanded_bytes)
            .min(MAX_ENTRY_BYTES);
        let decoded = match pdf::decode(
            &filters,
            raw,
            usize::try_from(room).unwrap_or(usize::MAX),
            MAX_COMPRESSION_RATIO,
        ) {
            pdf::Decoded::Bytes(decoded) => decoded,
            pdf::Decoded::TooLarge => {
                state.report.incomplete = true;
                continue;
            }
        };
        state.report.expanded_bytes = state
            .report
            .expanded_bytes
            .saturating_add(decoded.len() as u64);
        scan_pdf_entry(&decoded, &path, depth, state, scan_leaf);
        if dictionary.is(b"Type", b"ObjStm") {
            for inner in pdf::stream_objects(dictionary, &decoded) {
                let path = format!("{path}!/obj{}", inner.number);
                scan_pdf_scripts(&inner.value, &path, depth, state, scan_leaf);
            }
        }
    }
    state.report.incomplete |= objects.gave_up;
}

/// Scans the scripts `value` holds as strings, each an entry of its own.
fn scan_pdf_scripts<F>(
    value: &pdf::Value,
    path: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let mut scripts = Vec::new();
    pdf::scripts(value, &mut scripts, 0);
    for script in scripts {
        if state.report.scanned_entries >= MAX_PDF_STREAMS {
            state.report.incomplete = true;
            return;
        }
        scan_pdf_entry(&script, &format!("{path}#js"), depth, state, scan_leaf);
    }
}

/// Scans what came out of a PDF, and opens it when it is a container.
fn scan_pdf_entry<F>(
    contents: &[u8],
    path: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    state.report.scanned_entries += 1;
    if contents.is_empty() {
        return;
    }
    let scanned = container::within(Container::Pdf, || scan_leaf(contents));
    record_finding(path, depth, scanned, &mut state.report);
    open_nested(contents, path, depth, state, scan_leaf);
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

    /// Every engine judges by one ClamAV index, shared by the process: a test that installs its
    /// own holds this while it scans, or another test's index could stand in for it.
    static SHARED_NATIVE_INDEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
        let _shared = SHARED_NATIVE_INDEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let _shared = SHARED_NATIVE_INDEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

    /// A VBA project's storage of the modules given, `root` the storage it is written under
    /// ("" for an Office Open XML document's `vbaProject.bin`).
    fn write_vba_project(
        compound: &mut cfb::CompoundFile<Cursor<Vec<u8>>>,
        root: &str,
        modules: &[(&str, &str)],
    ) {
        let pcode = [0x01u8, 0x16, 0x03, 0x00, 0x01, 0xff, 0x01, 0x30, 0x00];
        if !root.is_empty() {
            compound.create_storage(root).unwrap();
        }
        compound.create_storage(format!("{root}/VBA")).unwrap();
        let entries: Vec<(&str, u32, bool)> = modules
            .iter()
            .map(|(name, source)| {
                let document = source.contains("Attribute VB_Base");
                (*name, pcode.len() as u32, document)
            })
            .collect();
        let mut streams = vec![
            (
                format!("{root}/VBA/dir"),
                vba::compress_literally(&vba::test_project_dir(&entries)),
            ),
            (
                format!("{root}/VBA/_VBA_PROJECT"),
                vec![0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00],
            ),
        ];
        let mut project = String::from("ID=\"{8A3F2C41-5B7D-4E19-9C2A-1D6E0F7B3A55}\"\r\n");
        for (name, source) in modules {
            let kind = if source.contains("Attribute VB_Base") {
                "Document"
            } else {
                "Module"
            };
            project.push_str(&format!("{kind}={name}\r\n"));
            let mut stream = pcode.to_vec();
            stream.extend(vba::compress_literally(
                source.replace('\n', "\r\n").as_bytes(),
            ));
            streams.push((format!("{root}/VBA/{name}"), stream));
        }
        project.push_str("Name=\"VBAProject\"\r\nHelpContextID=\"0\"\r\n");
        streams.push((format!("{root}/PROJECT"), project.into_bytes()));
        for (name, contents) in streams {
            compound
                .create_stream(&name)
                .unwrap()
                .write_all(&contents)
                .unwrap();
        }
    }

    #[test]
    fn business_macros_are_not_flagged() {
        // Each module of the fixture, by its key and its name.
        let fixture = include_str!("../tools/testdata/benign-macros.bas").replace("\r\n", "\n");
        let modules: Vec<(&str, &str, &str)> = fixture
            .split("\n'=== ")
            .skip(1)
            .map(|block| {
                let (key, source) = block.split_once('\n').unwrap();
                let name = source
                    .lines()
                    .find_map(|line| line.strip_prefix("Attribute VB_Name = \""))
                    .unwrap()
                    .trim_end_matches('"');
                (key.trim(), name, source)
            })
            .collect();
        let pick = |keys: &[&str]| -> Vec<(&str, &str)> {
            keys.iter()
                .map(|key| {
                    let (_, name, source) = modules.iter().find(|(k, _, _)| k == key).unwrap();
                    (*name, *source)
                })
                .collect()
        };
        let ole = |root: &str, main: &str, chosen: &[(&str, &str)]| {
            let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
            compound
                .create_stream(main)
                .unwrap()
                .write_all(&[0u8; 4096])
                .unwrap();
            write_vba_project(&mut compound, root, chosen);
            compound.flush().unwrap();
            compound.into_inner().into_inner()
        };
        let xlsm = |chosen: &[(&str, &str)]| {
            let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
            write_vba_project(&mut compound, "", chosen);
            compound.flush().unwrap();
            let project = compound.into_inner().into_inner();
            make_zip(&[
                ("[Content_Types].xml", b"<Types/>"),
                ("xl/workbook.xml", b"<workbook/>"),
                ("xl/vbaProject.bin", &project),
            ])
        };
        let documents = [
            (
                "/Macros",
                "/WordDocument",
                pick(&["WordAutoOpen", "MailMerge", "WordTemplate"]),
            ),
            (
                "/_VBA_PROJECT_CUR",
                "/Workbook",
                pick(&[
                    "RefreshOnOpen",
                    "FormatReport",
                    "MonthlyReport",
                    "ImportFiles",
                    "OpenFolder",
                    "SendReport",
                    "LogWriter",
                ]),
            ),
            (
                "/_VBA_PROJECT_CUR",
                "/Workbook",
                pick(&[
                    "ExchangeRates",
                    "WindowsUser",
                    "DatabaseQuery",
                    "WebQuery",
                    "ChangeTracking",
                ]),
            ),
            (
                "",
                "",
                pick(&[
                    "BackupOnSave",
                    "InvoiceNumber",
                    "ExportCsv",
                    "CleanData",
                    "PrintSetup",
                    "Utilities",
                ]),
            ),
        ];
        assert_eq!(modules.len(), 21);
        let engine = DetectionEngine::builtin().unwrap();
        for (root, main, chosen) in documents {
            let document = if root.is_empty() {
                xlsm(&chosen)
            } else {
                ole(root, main, &chosen)
            };
            // The project is read: each module's source is scanned.
            let mut unread: Vec<String> = chosen
                .iter()
                .map(|(name, _)| format!("attribute vb_name = \"{name}\"").to_ascii_lowercase())
                .collect();
            let result = inspect_ole_or_zip(&document, |entry| {
                let text = String::from_utf8_lossy(entry).to_ascii_lowercase();
                unread.retain(|line| !text.contains(line.as_str()));
                engine.scan_leaf_bytes(entry)
            });
            assert!(unread.is_empty(), "never scanned: {unread:?}");
            assert!(result.findings.is_empty(), "{:?}", result.findings);
            assert_eq!(result.structural_risk_score(), 0);
            let report = engine.scan_bytes(&document);
            assert_eq!(report.verdict, DetectionVerdict::Clean, "{report:?}");
        }
    }

    fn inspect_ole_or_zip<F>(bytes: &[u8], scan_leaf: F) -> ContainerInspection
    where
        F: FnMut(&[u8]) -> DetectionReport,
    {
        if bytes.starts_with(b"PK") {
            inspect_zip(bytes, scan_leaf)
        } else {
            inspect_ole(bytes, scan_leaf)
        }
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

    /// A PDF of the objects given, numbered from 1: each a dictionary, and a stream if it has
    /// one.
    fn pdf_with(objects: &[(&str, Option<&[u8]>)]) -> Vec<u8> {
        let mut pdf = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        for (index, (dictionary, stream)) in objects.iter().enumerate() {
            pdf.extend(format!("{} 0 obj\n", index + 1).bytes());
            match stream {
                Some(stream) => {
                    pdf.extend(
                        format!("<< {dictionary} /Length {} >>\nstream\n", stream.len()).bytes(),
                    );
                    pdf.extend_from_slice(stream);
                    pdf.extend_from_slice(b"\nendstream\n");
                }
                None => pdf.extend(format!("{dictionary}\n").bytes()),
            }
            pdf.extend_from_slice(b"endobj\n");
        }
        pdf.extend(
            format!(
                "trailer\n<< /Root 1 0 R /Size {} >>\nstartxref\n0\n%%EOF\n",
                objects.len() + 1
            )
            .bytes(),
        );
        pdf
    }

    fn deflated(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn streams_and_scripts_of_a_pdf_are_scanned_as_entries_of_the_document() {
        let zip = make_zip(&[("inner/payload.txt", crate::self_test::PAYLOAD)]);
        let embedded = deflated(&zip);
        let page = [
            hex::encode(deflated(b"BT /F1 12 Tf (Quarterly report) Tj ET")).as_bytes(),
            b">",
        ]
        .concat();
        let pdf = pdf_with(&[
            (
                "<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R \
                 /Names << /EmbeddedFiles << /Names [(papers.zip) 4 0 R] >> >> >>",
                None,
            ),
            ("<< /Type /Pages /Kids [] /Count 0 >>", None),
            ("<< /S /JavaScript /JS (app.alert\\('hello'\\);) >>", None),
            (
                "<< /Type /Filespec /F (papers.zip) /EF << /F 5 0 R >> >>",
                None,
            ),
            ("/Type /EmbeddedFile /Filter /FlateDecode", Some(&embedded)),
            // An image's pixels are not scanned.
            (
                "/Type /XObject /Subtype /Image /Width 1 /Height 1 /BitsPerComponent 8",
                Some(b"\x00"),
            ),
            ("/Filter [/AHx /FlateDecode]", Some(&page)),
        ]);
        let engine = DetectionEngine::builtin().unwrap();
        let mut scanned = Vec::new();
        let result = inspect_pdf(&pdf, |entry| {
            scanned.push((entry.to_vec(), container::current()));
            engine.scan_leaf_bytes(entry)
        });
        assert_eq!(
            scanned,
            [
                (b"app.alert('hello');".to_vec(), Some(Container::Pdf)),
                (zip.clone(), Some(Container::Pdf)),
                (crate::self_test::PAYLOAD.to_vec(), Some(Container::Zip)),
                (
                    b"BT /F1 12 Tf (Quarterly report) Tj ET".to_vec(),
                    Some(Container::Pdf)
                ),
            ]
        );
        let paths: Vec<&str> = result
            .findings
            .iter()
            .map(|finding| finding.path.as_str())
            .collect();
        assert_eq!(paths, ["obj5!/inner/payload.txt"]);
        assert_eq!(result.findings[0].depth, 2);
        assert!(!result.incomplete && !result.limit_triggered, "{result:?}");

        let report = engine.scan_bytes(&pdf);
        assert_eq!(report.verdict, DetectionVerdict::Malicious);
        assert!(report.should_quarantine());

        // A PDF attached to a message, or packed in a ZIP, is opened as well.
        let mail = mail_with(&[("application/pdf; name=\"report.pdf\"", &pdf)]);
        let packed = make_zip(&[("report.pdf", &pdf)]);
        for (result, path) in [
            (
                inspect_mail(&mail, |entry| engine.scan_leaf_bytes(entry)),
                "2/report.pdf!/obj5!/inner/payload.txt",
            ),
            (
                inspect_zip(&packed, |entry| engine.scan_leaf_bytes(entry)),
                "report.pdf!/obj5!/inner/payload.txt",
            ),
        ] {
            assert!(
                result.findings.iter().any(|finding| finding.path == path
                    && finding.verdict == DetectionVerdict::Malicious),
                "{result:?}"
            );
        }
    }

    #[test]
    fn signatures_for_what_a_pdf_holds_hold_only_inside_a_pdf() {
        use crate::clamdb::native_index::NativeIndex;
        let directory = tempfile::tempdir().unwrap();
        let script = b"this.exportDataObject({ cName: \"blackshard-test.diagcab\", nLaunch: 2 });";
        std::fs::write(
            directory.path().join("test.ldb"),
            format!(
                "Pdf.Test.ExportDataObject;Engine:51-255,Container:CL_TYPE_PDF,Target:0;0&1;\
                 {};{}\n",
                hex::encode("exportDataObject"),
                hex::encode("blackshard-test.diagcab"),
            ),
        )
        .unwrap();
        let _shared = SHARED_NATIVE_INDEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        // Written as a hexadecimal string, as such scripts are, so the file holds no such text.
        let pdf = pdf_with(&[
            ("<< /Type /Catalog /OpenAction 2 0 R >>", None),
            (
                &format!("<< /S /JavaScript /JS <{}> >>", hex::encode(script)),
                None,
            ),
        ]);
        let report = engine.scan_bytes(&pdf);
        assert_eq!(
            report.threat_name.as_deref(),
            Some("Container.Contains.Pdf.Test.ExportDataObject"),
            "{report:?}"
        );
        // The same script in a file of its own, or in a ZIP, is not what the signature is for.
        assert_eq!(engine.scan_bytes(script).verdict, DetectionVerdict::Clean);
        let packed = make_zip(&[("a.js", script)]);
        assert_eq!(engine.scan_bytes(&packed).verdict, DetectionVerdict::Clean);
    }

    #[test]
    fn a_pdf_bomb_is_bounded_without_alarm() {
        // Streams that inflate a thousandfold, and a millionfold in two steps, each one past the
        // ratio allowed.
        let bomb = deflated(&vec![0u8; 8 << 20]);
        let twice = deflated(&deflated(&vec![0u8; 16 << 20]));
        let mut objects: Vec<(&str, Option<&[u8]>)> = vec![("<< /Type /Catalog >>", None)];
        for _ in 0..64 {
            objects.push(("/Filter /FlateDecode", Some(&bomb)));
            objects.push(("/Filter [/FlateDecode /FlateDecode]", Some(&twice)));
        }
        let pdf = pdf_with(&objects);
        let started = Instant::now();
        let mut scanned = 0;
        let result = inspect_pdf(&pdf, |_| {
            scanned += 1;
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete, "{result:?}");
        assert!(!result.limit_triggered);
        assert_eq!(result.structural_risk_score(), 0);
        assert_eq!(scanned, 0);
        assert!(result.expanded_bytes <= MAX_TOTAL_EXPANDED_BYTES);
        assert!(started.elapsed() < Duration::from_secs(20));
        let report = DetectionEngine::builtin().unwrap().scan_bytes(&pdf);
        assert_eq!(report.verdict, DetectionVerdict::Clean, "{report:?}");
    }

    #[test]
    fn a_pdf_of_countless_or_endless_objects_is_bounded() {
        let started = Instant::now();
        // More objects than are read.
        let mut many = b"%PDF-1.4\n".to_vec();
        for number in 0..(MAX_PDF_OBJECTS + 10) {
            many.extend(format!("{number} 0 obj null endobj\n").bytes());
        }
        let result = inspect_pdf(&many, |_| {
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete);
        // Headers with no end, strings that never close, and arrays nested past counting: each
        // read once, not once for every header before it.
        for flood in [
            b"1 0 obj ".repeat(1 << 18),
            b"1 0 obj (".repeat(1 << 18),
            b"1 0 obj [".repeat(1 << 18),
            b"1 0 obj <<".repeat(1 << 18),
            [b"1 0 obj ".as_slice(), &b"[".repeat(1 << 21)].concat(),
        ] {
            let pdf = [b"%PDF-1.4\n".as_slice(), &flood].concat();
            let result = inspect_pdf(&pdf, |_| {
                DetectionReport::error("not scanned", Duration::ZERO)
            });
            assert_eq!(result.scanned_entries, 0);
            assert_eq!(result.structural_risk_score(), 0);
        }
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn an_encrypted_pdf_is_counted_and_left_unread() {
        let mut pdf = pdf_with(&[("<< /S /JavaScript /JS (ciphertext) >>", None)]);
        pdf.extend_from_slice(b"trailer\n<< /Root 1 0 R /Encrypt 9 0 R >>\n%%EOF\n");
        let mut scanned = 0;
        let result = inspect_pdf(&pdf, |_| {
            scanned += 1;
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert_eq!((result.encrypted_entries, scanned), (1, 0));
        assert!(!result.incomplete);
    }
}
