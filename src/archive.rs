use crate::clamdb::container::{self, Container};
use crate::detection::{DetectionReport, DetectionVerdict};
use crate::mail;
use crate::pdf;
use crate::vba;
use crate::zip_local::{self, Extraction, Listed, Outcome};
use flate2::read::MultiGzDecoder;
use memchr::memmem;
use std::collections::HashMap;
use std::io::{Cursor, Read};
use std::time::{Duration, Instant};
use zip::{CompressionMethod, ZipArchive};

const MAX_ARCHIVE_DEPTH: u8 = 3;
const MAX_ARCHIVE_ENTRIES: usize = 256;
const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TOTAL_EXPANDED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_COMPRESSION_RATIO: u64 = 200;
const MAX_ENTRY_NAME_CHARS: usize = 512;
const MAX_FINDINGS: usize = 32;
const MAX_INSPECTION_TIME: Duration = Duration::from_millis(750);
const MAX_MIME_NESTING: u8 = 16;
const MAX_PDF_OBJECTS: usize = 100_000;
const MAX_PDF_STREAMS: usize = 1024;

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
    pub limit_triggered: bool,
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
    let level = ZipLevel {
        bytes,
        prefix,
        depth,
        zips,
    };
    let mut listed = HashMap::new();
    let kind = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(mut archive) => {
            let names: Vec<_> = archive
                .file_names_raw()
                .map(String::from_utf8_lossy)
                .collect();
            let kind = Container::of_zip(names.iter().map(|name| name.as_ref()));
            drop(names);
            walk_directory(&level, &mut archive, kind, &mut listed, state, scan_leaf);
            kind
        }
        Err(_) => {
            state.report.malformed = true;
            let names = local_names(bytes);
            Container::of_zip(names.iter().map(|name| name.as_ref()))
        }
    };
    walk_local_headers(&level, kind, &listed, state, scan_leaf);
}

struct ZipLevel<'a> {
    bytes: &'a [u8],
    prefix: &'a str,
    depth: u8,
    zips: u8,
}

impl ZipLevel<'_> {
    fn path(&self, name: &str) -> String {
        if self.prefix.is_empty() {
            name.to_owned()
        } else {
            format!("{}!/{name}", self.prefix)
        }
    }
}

fn walk_directory<F>(
    level: &ZipLevel<'_>,
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    kind: Container,
    listed: &mut HashMap<usize, Listed>,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    if archive.len() > MAX_ARCHIVE_ENTRIES.saturating_sub(state.report.scanned_entries) {
        state.report.incomplete = true;
    }
    for index in 0..archive.len() {
        if state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES
            || state.started.elapsed() > inspection_time()
        {
            state.report.incomplete = true;
            break;
        }
        let entry = match archive.by_index_raw(index) {
            Ok(entry) => entry,
            Err(_) => {
                state.report.malformed = true;
                continue;
            }
        };
        if !entry.is_file() {
            continue;
        }
        let Some(data_start) = entry
            .data_start()
            .and_then(|start| usize::try_from(start).ok())
            .filter(|start| *start <= level.bytes.len())
        else {
            state.report.malformed = true;
            continue;
        };
        let method = match entry.compression() {
            CompressionMethod::Stored => Some(zip_local::STORED),
            CompressionMethod::Deflated => Some(zip_local::DEFLATED),
            _ => None,
        };
        let enclosed = entry
            .enclosed_name()
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .filter(|name| name.chars().count() <= MAX_ENTRY_NAME_CHARS);
        let rejected = enclosed.is_none();
        let entry_name = enclosed.unwrap_or_else(|| shortened_name(entry.name_raw()));
        let (encrypted, expanded, compressed, checksum) = (
            entry.encrypted(),
            entry.size(),
            entry.compressed_size(),
            entry.crc32(),
        );
        drop(entry);

        state.report.scanned_entries += 1;
        if rejected {
            state.report.rejected_paths += 1;
        }
        observe_office_structure(&entry_name, &mut state.report);
        let mut note = |outcome| {
            listed.insert(
                data_start,
                Listed {
                    method,
                    compressed,
                    size: expanded,
                    outcome,
                },
            );
        };

        if encrypted {
            state.report.encrypted_entries += 1;
            note(Outcome::Encrypted);
            continue;
        }
        let Some(method) = method else {
            state.report.incomplete = true;
            note(Outcome::Left);
            continue;
        };
        if ratio_exceeded(expanded, compressed) {
            state.report.limit_triggered = true;
            note(Outcome::Left);
            continue;
        }
        if expanded > MAX_ENTRY_BYTES
            || state.report.expanded_bytes.saturating_add(expanded) > MAX_TOTAL_EXPANDED_BYTES
        {
            state.report.incomplete = true;
            note(Outcome::Left);
            continue;
        }

        let rest = &level.bytes[data_start..];
        let declared = usize::try_from(compressed).unwrap_or(usize::MAX);
        let data = &rest[..rest.len().min(declared)];
        let cut_short = data.len() < declared;
        match zip_local::extract(method, data, expansion_room(&state.report), expanded) {
            Extraction::TooLarge { consumed } => {
                charge_abandoned(&mut state.report);
                note(Outcome::Oversized { consumed });
            }
            Extraction::Content {
                contents,
                consumed,
                whole,
            } => {
                note(Outcome::Read {
                    consumed,
                    length: contents.len(),
                    whole: whole && !cut_short,
                });
                state.report.expanded_bytes = state
                    .report
                    .expanded_bytes
                    .saturating_add(contents.len() as u64);
                if ratio_exceeded(contents.len() as u64, consumed as u64) {
                    state.report.limit_triggered = true;
                    continue;
                }
                if !whole
                    || cut_short
                    || contents.len() as u64 != expanded
                    || checksum_of(&contents) != checksum
                {
                    state.report.malformed = true;
                    if contents.is_empty() {
                        continue;
                    }
                }
                let path = level.path(&entry_name);
                visit_entry(level, &entry_name, &path, &contents, kind, state, scan_leaf);
            }
        }
    }
}

fn walk_local_headers<F>(
    level: &ZipLevel<'_>,
    kind: Container,
    listed: &HashMap<usize, Listed>,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    let finder = memmem::Finder::new(zip_local::LOCAL_SIGNATURE);
    let bytes = level.bytes;
    let mut cursor = 0;
    let mut unbounded = false;
    while let Some(found) = bytes.get(cursor..).and_then(|rest| finder.find(rest)) {
        let at = cursor + found;
        cursor = at + zip_local::LOCAL_SIGNATURE.len();
        let Some(header) = zip_local::local_header(bytes, at) else {
            continue;
        };
        if let Some(end) = listed
            .get(&header.data_start)
            .and_then(|entry| entry.answers(bytes, &header))
        {
            cursor = cursor.max(end);
            continue;
        }
        if state.started.elapsed() > inspection_time() {
            state.report.incomplete = true;
            break;
        }
        let rest = &bytes[header.data_start..];
        let declared = usize::try_from(header.compressed).unwrap_or(usize::MAX);
        let sized_end = header.data_start + rest.len().min(declared);
        if header.encrypted() {
            if header.streamed() || header.compressed > 0 {
                state.report.encrypted_entries += 1;
                cursor = cursor.max(sized_end);
            }
            continue;
        }
        if header.method != zip_local::STORED && header.method != zip_local::DEFLATED {
            if header.streamed() || header.compressed > 0 {
                state.report.incomplete = true;
                cursor = cursor.max(sized_end);
            }
            continue;
        }
        let data = if !header.streamed() {
            &rest[..rest.len().min(declared)]
        } else if header.method == zip_local::DEFLATED {
            rest
        } else {
            if unbounded {
                continue;
            }
            let limit = MAX_ENTRY_BYTES as usize;
            match zip_local::stored_extent(bytes, header.data_start, limit) {
                Some(length) => &rest[..length],
                None => {
                    state.report.incomplete = true;
                    unbounded = true;
                    continue;
                }
            }
        };
        let cut_short = !header.streamed() && data.len() < declared;
        if data.is_empty() {
            continue;
        }
        if state.report.scanned_entries >= MAX_ARCHIVE_ENTRIES {
            state.report.incomplete = true;
            break;
        }
        if !header.streamed() && ratio_exceeded(header.size, header.compressed) {
            state.report.limit_triggered = true;
            cursor = cursor.max(sized_end);
            continue;
        }
        let room = expansion_room(&state.report);
        if room == 0 {
            state.report.incomplete = true;
            break;
        }
        let (contents, consumed, whole) =
            match zip_local::extract(header.method, data, room, header.size) {
                Extraction::TooLarge { consumed } => {
                    state.report.scanned_entries += 1;
                    charge_abandoned(&mut state.report);
                    cursor = cursor.max(header.data_start + consumed);
                    continue;
                }
                Extraction::Content {
                    contents,
                    consumed,
                    whole,
                } => (contents, consumed, whole && !cut_short),
            };
        cursor = cursor.max(header.data_start + consumed);
        if contents.is_empty() {
            continue;
        }
        state.report.scanned_entries += 1;
        state.report.expanded_bytes = state
            .report
            .expanded_bytes
            .saturating_add(contents.len() as u64);
        if ratio_exceeded(contents.len() as u64, consumed as u64) {
            state.report.limit_triggered = true;
            continue;
        }
        state.report.malformed |= !whole;
        let name = shortened_name(header.name);
        if leaves_its_folder(&name) {
            state.report.rejected_paths += 1;
        }
        observe_office_structure(&name, &mut state.report);
        let path = level.path(&format!("{name}#local-header"));
        visit_entry(level, &name, &path, &contents, kind, state, scan_leaf);
    }
}

fn visit_entry<F>(
    level: &ZipLevel<'_>,
    name: &str,
    path: &str,
    contents: &[u8],
    kind: Container,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
    if name.ends_with(".rels") {
        state.report.external_relationships = state
            .report
            .external_relationships
            .saturating_add(count_external_relationships(contents));
    }
    let scanned = container::within(kind, || scan_leaf(contents));
    record_finding(path, level.depth, scanned, &mut state.report);
    if contents.starts_with(zip_local::LOCAL_SIGNATURE) {
        if level.zips == MAX_ARCHIVE_DEPTH {
            state.report.limit_triggered = true;
        } else if level.depth == MAX_ARCHIVE_DEPTH {
            state.report.incomplete = true;
        } else {
            walk_zip(
                contents,
                path,
                level.depth + 1,
                level.zips + 1,
                state,
                scan_leaf,
            );
        }
    } else {
        open_nested(contents, path, level.depth, state, scan_leaf);
    }
}

fn expansion_room(report: &ContainerInspection) -> usize {
    MAX_TOTAL_EXPANDED_BYTES
        .saturating_sub(report.expanded_bytes)
        .min(MAX_ENTRY_BYTES) as usize
}

fn charge_abandoned(report: &mut ContainerInspection) {
    report.incomplete = true;
    report.expanded_bytes = report
        .expanded_bytes
        .saturating_add(expansion_room(report) as u64);
}

fn ratio_exceeded(expanded: u64, compressed: u64) -> bool {
    expanded > 1024 * 1024 && expanded / compressed.max(1) > MAX_COMPRESSION_RATIO
}

fn checksum_of(bytes: &[u8]) -> u32 {
    let mut checksum = flate2::Crc::new();
    checksum.update(bytes);
    checksum.sum()
}

fn shortened_name(raw: &[u8]) -> String {
    let raw = &raw[..raw.len().min(MAX_ENTRY_NAME_CHARS * 4)];
    String::from_utf8_lossy(raw)
        .chars()
        .take(MAX_ENTRY_NAME_CHARS)
        .map(|character| if character == '\\' { '/' } else { character })
        .collect()
}

fn leaves_its_folder(name: &str) -> bool {
    if name.starts_with('/') || name.as_bytes().get(1) == Some(&b':') {
        return true;
    }
    let mut depth = 0usize;
    for part in name.split('/') {
        match part {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(left) => depth = left,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

fn local_names(bytes: &[u8]) -> Vec<std::borrow::Cow<'_, str>> {
    memmem::find_iter(bytes, zip_local::LOCAL_SIGNATURE)
        .filter_map(|at| zip_local::local_header(bytes, at))
        .take(MAX_ARCHIVE_ENTRIES)
        .map(|header| {
            let name = &header.name[..header.name.len().min(MAX_ENTRY_NAME_CHARS)];
            String::from_utf8_lossy(name)
        })
        .collect()
}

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
        if any {
            return;
        }
    }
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

fn walk_pdf<F>(
    bytes: &[u8],
    prefix: &str,
    depth: u8,
    state: &mut InspectionState,
    scan_leaf: &mut F,
) where
    F: FnMut(&[u8]) -> DetectionReport,
{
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
    fn traversal_names_are_counted_and_their_content_is_still_scanned() {
        let zip = make_zip(&[("../../outside.exe", crate::self_test::PAYLOAD)]);
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(&zip, |bytes| engine.scan_leaf_bytes(bytes));
        assert_eq!(result.rejected_paths, 1);
        assert_eq!(result.scanned_entries, 1);
        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].path, "../../outside.exe");
    }

    #[derive(Clone)]
    struct Packed {
        name: &'static str,
        method: u16,
        flags: u16,
        data: Vec<u8>,
        compressed: u32,
        size: u32,
        checksum: u32,
    }

    impl Packed {
        fn stored(name: &'static str, contents: &[u8]) -> Self {
            Self {
                name,
                method: 0,
                flags: 0,
                data: contents.to_vec(),
                compressed: contents.len() as u32,
                size: contents.len() as u32,
                checksum: checksum_of(contents),
            }
        }

        fn deflated(name: &'static str, contents: &[u8]) -> Self {
            let mut encoder =
                flate2::write::DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(contents).unwrap();
            let data = encoder.finish().unwrap();
            Self {
                method: 8,
                compressed: data.len() as u32,
                data,
                ..Self::stored(name, contents)
            }
        }

        fn header(&self, signature: &[u8]) -> Vec<u8> {
            let streamed = self.flags & 8 != 0 && signature == b"PK\x03\x04";
            let mut out = signature.to_vec();
            if signature == b"PK\x01\x02" {
                out.extend(20u16.to_le_bytes());
            }
            out.extend(20u16.to_le_bytes());
            out.extend(self.flags.to_le_bytes());
            out.extend(self.method.to_le_bytes());
            out.extend([0u8; 4]);
            for value in [self.checksum, self.compressed, self.size] {
                out.extend(if streamed { 0 } else { value }.to_le_bytes());
            }
            out.extend((self.name.len() as u16).to_le_bytes());
            out.extend(0u16.to_le_bytes());
            out
        }

        fn local(&self) -> Vec<u8> {
            let mut out = self.header(b"PK\x03\x04");
            out.extend(self.name.bytes());
            out.extend(&self.data);
            out
        }

        fn descriptor(&self) -> Vec<u8> {
            let mut out = b"PK\x07\x08".to_vec();
            for value in [self.checksum, self.compressed, self.size] {
                out.extend(value.to_le_bytes());
            }
            out
        }

        fn central(&self, offset: u32) -> Vec<u8> {
            let mut out = self.header(b"PK\x01\x02");
            out.extend([0u8; 10]);
            out.extend(offset.to_le_bytes());
            out.extend(self.name.bytes());
            out
        }
    }

    fn hand_zip(items: &[(Vec<u8>, Option<Packed>)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut directory = Vec::new();
        let mut listed = 0u16;
        for (local, central) in items {
            if let Some(central) = central {
                directory.extend(central.central(out.len() as u32));
                listed += 1;
            }
            out.extend(local);
        }
        let start = out.len() as u32;
        out.extend(&directory);
        out.extend(b"PK\x05\x06\0\0\0\0");
        out.extend(listed.to_le_bytes());
        out.extend(listed.to_le_bytes());
        out.extend((directory.len() as u32).to_le_bytes());
        out.extend(start.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    fn listed(entry: Packed) -> (Vec<u8>, Option<Packed>) {
        (entry.local(), Some(entry))
    }

    fn found_paths(zip: &[u8]) -> (ContainerInspection, Vec<String>) {
        let engine = DetectionEngine::builtin().unwrap();
        let result = inspect_zip(zip, |bytes| engine.scan_leaf_bytes(bytes));
        let paths = result
            .findings
            .iter()
            .map(|finding| finding.path.clone())
            .collect();
        (result, paths)
    }

    #[test]
    fn an_entry_missing_from_the_central_directory_is_scanned() {
        let hidden = Packed::deflated("b.bin", crate::self_test::PAYLOAD);
        let zip = hand_zip(&[
            listed(Packed::stored("a.txt", b"plain")),
            (hidden.local(), None),
        ]);
        let (result, paths) = found_paths(&zip);
        assert_eq!(paths, ["b.bin#local-header"]);
        assert_eq!(result.scanned_entries, 2);
        assert!(!result.malformed && !result.incomplete);
        let engine = DetectionEngine::builtin().unwrap();
        assert!(engine.scan_bytes(&zip).should_quarantine());
    }

    #[test]
    fn a_local_header_that_disagrees_with_the_directory_is_read_its_own_way() {
        let whole = Packed::stored("a.com", crate::self_test::PAYLOAD);
        let mut short = whole.clone();
        short.compressed = 4;
        short.size = 4;
        short.checksum = checksum_of(&whole.data[..4]);
        let (_, paths) = found_paths(&hand_zip(&[(whole.local(), Some(short))]));
        assert_eq!(paths, ["a.com#local-header"]);

        let packed = Packed::deflated("a.com", crate::self_test::PAYLOAD);
        let mut as_stored = packed.clone();
        as_stored.method = 0;
        as_stored.size = as_stored.compressed;
        as_stored.checksum = checksum_of(&as_stored.data);
        let (_, paths) = found_paths(&hand_zip(&[(packed.local(), Some(as_stored))]));
        assert_eq!(paths, ["a.com#local-header"]);

        let open = Packed::deflated("a.com", crate::self_test::PAYLOAD);
        let mut as_encrypted = open.clone();
        as_encrypted.flags = 1;
        let (result, paths) = found_paths(&hand_zip(&[(open.local(), Some(as_encrypted))]));
        assert_eq!(paths, ["a.com#local-header"]);
        assert_eq!(result.encrypted_entries, 1);

        let mut as_unknown = open.clone();
        as_unknown.method = 12;
        let (result, paths) = found_paths(&hand_zip(&[(open.local(), Some(as_unknown.clone()))]));
        assert_eq!(paths, ["a.com#local-header"]);
        assert!(result.incomplete);
        let (result, paths) = found_paths(&hand_zip(&[listed(as_unknown)]));
        assert!(paths.is_empty());
        assert!(result.incomplete);
    }

    #[test]
    fn an_earlier_entry_sharing_a_name_is_scanned() {
        let zip = hand_zip(&[
            listed(Packed::stored("a.txt", crate::self_test::PAYLOAD)),
            listed(Packed::stored("a.txt", b"plain")),
        ]);
        let (result, paths) = found_paths(&zip);
        assert_eq!(paths, ["a.txt#local-header"]);
        assert_eq!(result.scanned_entries, 2);
    }

    #[test]
    fn wrong_checksums_and_declared_sizes_do_not_hide_content() {
        let mut checksum = Packed::deflated("a.com", crate::self_test::PAYLOAD);
        checksum.checksum ^= 1;
        let mut size = Packed::deflated("a.com", crate::self_test::PAYLOAD);
        size.size = 3;
        for entry in [checksum, size] {
            let (result, paths) = found_paths(&hand_zip(&[listed(entry)]));
            assert_eq!(paths, ["a.com"]);
            assert_eq!(result.scanned_entries, 1);
            assert!(result.malformed);
        }
    }

    #[test]
    fn entries_of_an_archive_without_a_directory_are_scanned() {
        let mut broken = Packed::stored("readme.txt", b"plain").local();
        broken.extend(Packed::deflated("a.com", crate::self_test::PAYLOAD).local());
        let (result, paths) = found_paths(&broken);
        assert_eq!(paths, ["a.com#local-header"]);
        assert_eq!(result.scanned_entries, 2);
        assert!(result.malformed);
        let engine = DetectionEngine::builtin().unwrap();
        assert!(engine.scan_bytes(&broken).should_quarantine());
    }

    #[test]
    fn streamed_entries_are_walked_to_where_their_data_ends() {
        let mut deflated = Packed::deflated("a.com", crate::self_test::PAYLOAD);
        deflated.flags = 8;
        let record = [deflated.local(), deflated.descriptor()].concat();
        let (result, paths) = found_paths(&hand_zip(&[(record.clone(), Some(deflated.clone()))]));
        assert_eq!(paths, ["a.com"]);
        assert_eq!(result.scanned_entries, 1);
        assert_eq!(
            result.expanded_bytes,
            crate::self_test::PAYLOAD.len() as u64
        );
        let (_, paths) = found_paths(&hand_zip(&[(record, None)]));
        assert_eq!(paths, ["a.com#local-header"]);

        let mut stored = Packed::stored("b.com", crate::self_test::PAYLOAD);
        stored.flags = 8;
        let record = [stored.local(), stored.descriptor()].concat();
        let (result, paths) = found_paths(&hand_zip(&[(record.clone(), Some(stored.clone()))]));
        assert_eq!(paths, ["b.com"]);
        assert_eq!(result.scanned_entries, 1);
        let (result, paths) = found_paths(&hand_zip(&[(record, None)]));
        assert_eq!(paths, ["b.com#local-header"]);
        assert!(!result.incomplete);

        let (result, paths) = found_paths(&hand_zip(&[(stored.local(), None)]));
        assert!(paths.is_empty());
        assert!(result.incomplete);
    }

    #[test]
    fn wide_sizes_in_a_local_header_are_followed() {
        let entry = Packed::stored("a.com", crate::self_test::PAYLOAD);
        let mut record = entry.header(b"PK\x03\x04");
        record[18..26].fill(0xff);
        record[28..30].copy_from_slice(&20u16.to_le_bytes());
        record.extend(entry.name.bytes());
        record.extend(1u16.to_le_bytes());
        record.extend(16u16.to_le_bytes());
        record.extend(u64::from(entry.size).to_le_bytes());
        record.extend(u64::from(entry.compressed).to_le_bytes());
        record.extend(&entry.data);
        let (result, paths) = found_paths(&hand_zip(&[(record, None)]));
        assert_eq!(paths, ["a.com#local-header"]);
        assert!(!result.malformed && !result.incomplete);
    }

    #[test]
    fn an_ordinary_archive_is_read_once() {
        let inner = make_zip(&[("deep.txt", b"deep text")]);
        let mut output = Cursor::new(Vec::new());
        {
            let mut writer = zip::ZipWriter::new(&mut output);
            writer
                .add_directory("folder/", SimpleFileOptions::default())
                .unwrap();
            writer
                .start_file("folder/a.txt", SimpleFileOptions::default())
                .unwrap();
            writer.write_all(&b"plain text ".repeat(500)).unwrap();
            writer
                .start_file(
                    "inner.zip",
                    SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
                )
                .unwrap();
            writer.write_all(&inner).unwrap();
            writer.finish().unwrap();
        }
        let mut streamed = zip::ZipWriter::new_stream(Vec::new());
        streamed
            .start_file("a.txt", SimpleFileOptions::default())
            .unwrap();
        streamed.write_all(&b"plain text ".repeat(500)).unwrap();
        streamed
            .start_file("b.txt", SimpleFileOptions::default())
            .unwrap();
        streamed.write_all(b"more").unwrap();
        let streamed = streamed.finish().unwrap().into_inner();
        assert_eq!(streamed[6] & 8, 8);

        for (zip, entries, bytes) in [
            (output.into_inner(), 3, 5500 + inner.len() + 9),
            (streamed, 2, 5504),
        ] {
            let mut scanned = 0;
            let result = inspect_zip(&zip, |_| {
                scanned += 1;
                DetectionReport::error("not scanned", Duration::ZERO)
            });
            assert_eq!((result.scanned_entries, scanned), (entries, entries));
            assert_eq!(result.expanded_bytes, bytes as u64);
            assert!(!result.malformed && !result.incomplete);
        }
    }

    fn unscanned(zip: &[u8]) -> ContainerInspection {
        inspect_zip(zip, |_| {
            DetectionReport::error("not scanned", Duration::ZERO)
        })
    }

    #[test]
    fn countless_unlisted_entries_are_bounded() {
        let tiny = Packed::stored("t", b"x").local().repeat(100_000);
        let result = unscanned(&hand_zip(&[(tiny, None)]));
        assert_eq!(result.scanned_entries, MAX_ARCHIVE_ENTRIES);
        assert!(result.incomplete);

        let mut empty = Packed::stored("t", b"");
        empty.flags = 8;
        empty.method = 8;
        let flood = empty.local().repeat(100_000);
        let started = Instant::now();
        let result = unscanned(&hand_zip(&[(flood, None)]));
        assert!(result.expanded_bytes <= MAX_TOTAL_EXPANDED_BYTES);
        let mut unbounded = Packed::stored("t", b"x");
        unbounded.flags = 8;
        let result = unscanned(&hand_zip(&[(unbounded.local().repeat(100_000), None)]));
        assert!(result.incomplete);
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn unlisted_expansion_bombs_are_bounded() {
        let mut declared = Packed::deflated("huge", b"tiny");
        declared.size = u32::MAX - 1;
        let result = unscanned(&hand_zip(&[(declared.local(), None)]));
        assert!(result.limit_triggered);
        assert_eq!(result.expanded_bytes, 0);

        let mut lying = Packed::deflated("zeros", &vec![0u8; MAX_ENTRY_BYTES as usize + 1]);
        lying.size = 10;
        let result = unscanned(&hand_zip(&[(lying.local().repeat(12), None)]));
        assert!(result.incomplete);
        assert_eq!(result.expanded_bytes, MAX_TOTAL_EXPANDED_BYTES);
        let result = unscanned(&hand_zip(&[listed(lying)]));
        assert!(result.incomplete);
        assert_eq!(result.expanded_bytes, MAX_ENTRY_BYTES);

        let mut dense = Packed::deflated("zeros", &vec![0u8; 4 << 20]);
        dense.flags = 8;
        let result = unscanned(&hand_zip(&[(dense.local(), None)]));
        assert!(result.limit_triggered);
        assert_eq!(result.scanned_entries, 1);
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
        std::fs::write(
            directory.path().join("test.ndb"),
            format!(
                "Doc.Test.ModuleSource:2:*:{}\n",
                hex::encode("MsgBox  \"blackshard vba test\"")
            ),
        )
        .unwrap();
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
        assert!(result
            .findings
            .iter()
            .all(|finding| finding.path.contains('#') || finding.threat_name.is_none()));
    }

    #[test]
    fn module_sources_count_toward_what_a_document_expands_to() {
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
        assert_eq!(engine.scan_bytes(&zip).verdict, DetectionVerdict::Clean);
        let outer = make_zip(&[("a.zip", &zip)]);
        assert_eq!(engine.scan_bytes(&outer).verdict, DetectionVerdict::Clean);
    }

    #[test]
    fn deeply_nested_multiparts_are_bounded() {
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
        assert!(largest < 1024, "{largest}");
        assert!(result.expanded_bytes < 1024);
    }

    #[test]
    fn messages_forwarded_inside_messages_are_bounded() {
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
        let zips = make_zip(&[("b.zip", &make_zip(&[("c.txt", b"text")]))]);
        let mail = mail_with(&[("application/zip; name=\"a.zip\"", &zips)]);
        let result = inspect_mail(&mail, |entry| engine.scan_leaf_bytes(entry));
        assert!(!result.limit_triggered, "{result:?}");
    }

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
        let nested = make_zip(&[
            ("[Content_Types].xml", b"types"),
            ("word/embeddings/inner.zip", &model),
        ]);
        let kinds = seen(&nested);
        assert!(kinds.contains(&(b"pickle".to_vec(), Some(Container::Zip))));
        assert!(kinds.contains(&(b"types".to_vec(), Some(Container::OoxmlWord))));
        assert_eq!(container::current(), None);
    }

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
        assert_eq!(engine.scan_bytes(script).verdict, DetectionVerdict::Clean);
        let packed = make_zip(&[("a.js", script)]);
        assert_eq!(engine.scan_bytes(&packed).verdict, DetectionVerdict::Clean);
    }

    #[test]
    fn a_pdf_bomb_is_bounded_without_alarm() {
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
        let mut many = b"%PDF-1.4\n".to_vec();
        for number in 0..(MAX_PDF_OBJECTS + 10) {
            many.extend(format!("{number} 0 obj null endobj\n").bytes());
        }
        let result = inspect_pdf(&many, |_| {
            DetectionReport::error("not scanned", Duration::ZERO)
        });
        assert!(result.incomplete);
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
