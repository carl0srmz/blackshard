//! PDF documents: their objects, and their streams decoded as a reader decodes them, so that each
//! stream, each embedded file and each script can be scanned as a file of its own (see
//! `archive::inspect_pdf`), as ClamAV scans what it extracts from a PDF (libclamav/pdf.c).
//!
//! What it reads is hostile as a rule. Objects are found in one pass over the file, values are
//! read to a bounded depth and size, and every decoder writes at most the room it is given.

use memchr::memmem;
use std::io::Read;

/// The deepest arrays and dictionaries are read inside one another.
const MAX_NESTING: usize = 32;
/// The most entries one array or dictionary is read to.
const MAX_ITEMS: usize = 4096;
/// The most objects an object stream is read for.
const MAX_STREAM_OBJECTS: usize = 4096;

/// A value as a PDF writes it.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `/Name`, its `#xx` escapes decoded.
    Name(Vec<u8>),
    Integer(i64),
    /// A literal or hexadecimal string, decoded.
    String(Vec<u8>),
    Array(Vec<Value>),
    Dictionary(Dictionary),
    /// `12 0 R`.
    Reference(u32),
    /// A real number, `true`, `false`, `null`, or a keyword out of place.
    Other,
}

/// A dictionary's entries, in the order written.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Dictionary(pub Vec<(Vec<u8>, Value)>);

impl Dictionary {
    /// The value of `key`, the first if it is written more than once.
    pub fn get(&self, key: &[u8]) -> Option<&Value> {
        self.0
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value)
    }

    /// Whether `key` names `name`: `/Type /Catalog`.
    pub fn is(&self, key: &[u8], name: &[u8]) -> bool {
        matches!(self.get(key), Some(Value::Name(value)) if value == name)
    }
}

impl Value {
    pub fn as_dictionary(&self) -> Option<&Dictionary> {
        match self {
            Value::Dictionary(dictionary) => Some(dictionary),
            _ => None,
        }
    }
}

/// An indirect object: `12 0 obj ... endobj`, and its stream's raw bytes if it has one.
#[derive(Debug, Clone, PartialEq)]
pub struct Object<'a> {
    pub number: u32,
    pub value: Value,
    pub stream: Option<&'a [u8]>,
}

impl Object<'_> {
    pub fn dictionary(&self) -> Option<&Dictionary> {
        self.value.as_dictionary()
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_regular(byte: u8) -> bool {
    !is_space(byte) && !is_delimiter(byte)
}

/// Reads values from PDF syntax.
struct Lexer<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Lexer<'a> {
    fn skip_space(&mut self) {
        while self.at < self.bytes.len() {
            match self.bytes[self.at] {
                byte if is_space(byte) => self.at += 1,
                b'%' => {
                    while self.at < self.bytes.len()
                        && !matches!(self.bytes[self.at], b'\r' | b'\n')
                    {
                        self.at += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn regular_run(&mut self) -> &'a [u8] {
        let start = self.at;
        while self.at < self.bytes.len() && is_regular(self.bytes[self.at]) {
            self.at += 1;
        }
        &self.bytes[start..self.at]
    }

    /// The value here, or `None` at the end, at a closing delimiter, or past [`MAX_NESTING`].
    fn value(&mut self, depth: usize) -> Option<Value> {
        self.skip_space();
        let byte = *self.bytes.get(self.at)?;
        match byte {
            b'/' => {
                self.at += 1;
                Some(Value::Name(decode_name(self.regular_run())))
            }
            b'(' => {
                self.at += 1;
                Some(Value::String(self.literal_string()))
            }
            b'<' if self.bytes.get(self.at + 1) == Some(&b'<') => {
                if depth >= MAX_NESTING {
                    return None;
                }
                self.at += 2;
                let mut entries = Vec::new();
                loop {
                    self.skip_space();
                    match self.bytes.get(self.at) {
                        None => break,
                        Some(b'>') => {
                            self.at += usize::from(self.bytes.get(self.at + 1) == Some(&b'>')) + 1;
                            break;
                        }
                        Some(b'/') => {
                            self.at += 1;
                            let key = decode_name(self.regular_run());
                            let value = self.value(depth + 1).unwrap_or(Value::Other);
                            if entries.len() < MAX_ITEMS {
                                entries.push((key, value));
                            }
                        }
                        // Something that is no key: skipped, as readers skip it.
                        Some(_) => {
                            let before = self.at;
                            if self.value(depth + 1).is_none() || self.at == before {
                                self.at = before + 1;
                            }
                        }
                    }
                }
                Some(Value::Dictionary(Dictionary(entries)))
            }
            b'<' => {
                self.at += 1;
                Some(Value::String(self.hex_string()))
            }
            b'[' => {
                if depth >= MAX_NESTING {
                    return None;
                }
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_space();
                    match self.bytes.get(self.at) {
                        None => break,
                        Some(b']') => {
                            self.at += 1;
                            break;
                        }
                        Some(_) => {
                            let before = self.at;
                            match self.value(depth + 1) {
                                Some(value) if items.len() < MAX_ITEMS => items.push(value),
                                Some(_) => {}
                                None => {
                                    if self.at == before {
                                        self.at += 1;
                                    }
                                }
                            }
                        }
                    }
                }
                Some(Value::Array(items))
            }
            b')' | b'>' | b']' | b'}' | b'{' => None,
            _ => {
                let token = self.regular_run();
                if token.is_empty() {
                    self.at += 1;
                    return Some(Value::Other);
                }
                let Some(integer) = parse_integer(token) else {
                    return Some(Value::Other);
                };
                // `12 0 R` is a reference.
                let saved = self.at;
                self.skip_space();
                let generation = self.regular_run();
                self.skip_space();
                if parse_integer(generation).is_some()
                    && self.bytes.get(self.at) == Some(&b'R')
                    && self
                        .bytes
                        .get(self.at + 1)
                        .is_none_or(|&next| !is_regular(next))
                {
                    self.at += 1;
                    return Some(match u32::try_from(integer) {
                        Ok(number) => Value::Reference(number),
                        Err(_) => Value::Other,
                    });
                }
                self.at = saved;
                Some(Value::Integer(integer))
            }
        }
    }

    /// A `(literal string)`, after its opening parenthesis: nested parentheses balance, and
    /// backslash escapes are decoded.
    fn literal_string(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut depth = 0usize;
        while self.at < self.bytes.len() {
            let byte = self.bytes[self.at];
            self.at += 1;
            match byte {
                b'(' => {
                    depth += 1;
                    out.push(byte);
                }
                b')' if depth == 0 => break,
                b')' => {
                    depth -= 1;
                    out.push(byte);
                }
                b'\\' => {
                    let Some(&next) = self.bytes.get(self.at) else {
                        break;
                    };
                    self.at += 1;
                    match next {
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'b' => out.push(8),
                        b'f' => out.push(0x0c),
                        b'0'..=b'7' => {
                            let mut value = u32::from(next - b'0');
                            for _ in 0..2 {
                                match self.bytes.get(self.at) {
                                    Some(&digit @ b'0'..=b'7') => {
                                        value = value * 8 + u32::from(digit - b'0');
                                        self.at += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push(value as u8);
                        }
                        // A line continued.
                        b'\r' => {
                            if self.bytes.get(self.at) == Some(&b'\n') {
                                self.at += 1;
                            }
                        }
                        b'\n' => {}
                        other => out.push(other),
                    }
                }
                _ => out.push(byte),
            }
        }
        out
    }

    /// A `<hex string>`, after its opening bracket.
    fn hex_string(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut high: Option<u8> = None;
        while self.at < self.bytes.len() {
            let byte = self.bytes[self.at];
            self.at += 1;
            if byte == b'>' {
                break;
            }
            let Some(digit) = hex_digit(byte) else {
                continue;
            };
            match high.take() {
                Some(value) => out.push(value << 4 | digit),
                None => high = Some(digit),
            }
        }
        if let Some(value) = high {
            out.push(value << 4);
        }
        out
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn parse_integer(token: &[u8]) -> Option<i64> {
    let digits = token.strip_prefix(b"+").unwrap_or(token);
    if digits.is_empty() || digits.len() > 18 {
        return None;
    }
    let (negative, digits) = match digits.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, digits),
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let value = digits
        .iter()
        .fold(0i64, |value, digit| value * 10 + i64::from(digit - b'0'));
    Some(if negative { -value } else { value })
}

/// A name's `#xx` escapes decoded: `/Java#53cript` is `/JavaScript`.
fn decode_name(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut at = 0;
    while at < raw.len() {
        if raw[at] == b'#' {
            if let (Some(high), Some(low)) = (
                raw.get(at + 1).copied().and_then(hex_digit),
                raw.get(at + 2).copied().and_then(hex_digit),
            ) {
                out.push(high << 4 | low);
                at += 3;
                continue;
            }
        }
        out.push(raw[at]);
        at += 1;
    }
    out
}

/// The indirect objects of a PDF, in the order they are written, each found by its `12 0 obj`
/// header wherever it is: a reader that rebuilds a broken cross-reference table finds them so,
/// and malware relies on it.
pub fn objects(bytes: &[u8]) -> Objects<'_> {
    Objects {
        bytes,
        finder: memmem::Finder::new(b"obj"),
        end_finder: memmem::Finder::new(b"endobj"),
        search: 0,
        next_end: None,
        read: 0,
        gave_up: false,
    }
}

/// See [`objects`].
pub struct Objects<'a> {
    bytes: &'a [u8],
    finder: memmem::Finder<'static>,
    end_finder: memmem::Finder<'static>,
    search: usize,
    /// Where the next `endobj` at or past the last header begins, the end if there is none: a
    /// file of headers and no `endobj` would otherwise be searched to its end for each.
    next_end: Option<usize>,
    /// Bytes read for values so far.
    read: usize,
    /// Whether reading stopped short of the end: headers written inside values, each followed
    /// by a value that runs on, would otherwise cost time growing with the square of the size.
    pub gave_up: bool,
}

impl<'a> Iterator for Objects<'a> {
    type Item = Object<'a>;

    fn next(&mut self) -> Option<Object<'a>> {
        let bytes = self.bytes;
        while self.search < bytes.len() {
            let at = self.search + self.finder.find(&bytes[self.search..])?;
            self.search = at + 3;
            let Some(number) = object_header(bytes, at) else {
                continue;
            };
            if self.read > bytes.len().saturating_mul(4).max(1 << 20) {
                self.gave_up = true;
                self.search = bytes.len();
                return None;
            }
            let mut lexer = Lexer { bytes, at: at + 3 };
            let value = lexer.value(0).unwrap_or(Value::Other);
            lexer.skip_space();
            self.read = self.read.saturating_add(lexer.at - at);
            if bytes[lexer.at..].starts_with(b"stream") {
                let mut start = lexer.at + b"stream".len();
                if bytes[start..].starts_with(b"\r\n") {
                    start += 2;
                } else if matches!(bytes.get(start), Some(b'\n' | b'\r')) {
                    start += 1;
                }
                let end = stream_end(bytes, start, value.as_dictionary());
                self.search = end;
                return Some(Object {
                    number,
                    value,
                    stream: Some(&bytes[start..end]),
                });
            }
            // The next object is looked for past this one's `endobj`, or its value if that
            // ends first: a string left open must not hide the objects after it.
            let end_at = match self.next_end {
                Some(end_at) if end_at >= at => end_at,
                _ => {
                    let end_at = self
                        .end_finder
                        .find(&bytes[at..])
                        .map_or(bytes.len(), |found| at + found);
                    self.next_end = Some(end_at);
                    end_at
                }
            };
            let end = (end_at + b"endobj".len()).min(bytes.len());
            self.search = lexer.at.min(end).max(self.search);
            return Some(Object {
                number,
                value,
                stream: None,
            });
        }
        None
    }
}

/// The object number of the `N G obj` header whose `obj` is at `at`.
fn object_header(bytes: &[u8], at: usize) -> Option<u32> {
    if bytes.get(at + 3).is_some_and(|&next| is_regular(next)) {
        return None;
    }
    let mut position = at;
    let digits = |position: &mut usize| {
        let end = *position;
        while *position > 0 && bytes[*position - 1].is_ascii_digit() {
            *position -= 1;
        }
        (*position < end).then(|| &bytes[*position..end])
    };
    let spaces = |position: &mut usize| {
        let end = *position;
        while *position > 0 && is_space(bytes[*position - 1]) {
            *position -= 1;
        }
        *position < end
    };
    if !spaces(&mut position) {
        return None;
    }
    digits(&mut position)?;
    if !spaces(&mut position) {
        return None;
    }
    let number = digits(&mut position)?;
    if position > 0 && is_regular(bytes[position - 1]) {
        return None;
    }
    u32::try_from(parse_integer(number)?).ok()
}

/// Where a stream starting at `start` ends: after its `/Length` if `endstream` follows there,
/// as readers check, or else before the next `endstream`.
fn stream_end(bytes: &[u8], start: usize, dictionary: Option<&Dictionary>) -> usize {
    if let Some(Value::Integer(length)) =
        dictionary.and_then(|dictionary| dictionary.get(b"Length"))
    {
        if let Some(end) = usize::try_from(*length)
            .ok()
            .and_then(|length| start.checked_add(length))
            .filter(|&end| end <= bytes.len())
        {
            let mut after = end;
            while after < bytes.len() && is_space(bytes[after]) {
                after += 1;
            }
            if bytes[after..].starts_with(b"endstream") {
                return end;
            }
        }
    }
    match memmem::find(&bytes[start..], b"endstream") {
        Some(found) => {
            let mut end = start + found;
            if end > start && bytes[end - 1] == b'\n' {
                end -= 1;
            }
            if end > start && bytes[end - 1] == b'\r' {
                end -= 1;
            }
            end
        }
        None => bytes.len(),
    }
}

/// The objects an object stream (`/Type /ObjStm`) holds, read from its decoded bytes, each no
/// further than where the next begins.
pub fn stream_objects<'a>(dictionary: &Dictionary, decoded: &'a [u8]) -> Vec<Object<'a>> {
    let (Some(Value::Integer(count)), Some(Value::Integer(first))) =
        (dictionary.get(b"N"), dictionary.get(b"First"))
    else {
        return Vec::new();
    };
    let (Ok(count), Ok(first)) = (usize::try_from(*count), usize::try_from(*first)) else {
        return Vec::new();
    };
    let mut header = Lexer {
        bytes: &decoded[..first.min(decoded.len())],
        at: 0,
    };
    let mut places: Vec<(u32, usize)> = Vec::new();
    for _ in 0..count.min(MAX_STREAM_OBJECTS) {
        let (Some(Value::Integer(number)), Some(Value::Integer(offset))) =
            (header.value(0), header.value(0))
        else {
            break;
        };
        let at = usize::try_from(offset)
            .ok()
            .and_then(|offset| first.checked_add(offset))
            .filter(|&at| at < decoded.len());
        if let (Ok(number), Some(at)) = (u32::try_from(number), at) {
            places.push((number, at));
        }
    }
    // Each place is read once, so that offsets written over and over cost no more than one.
    places.sort_unstable_by_key(|&(_, at)| at);
    places.dedup_by_key(|&mut (_, at)| at);
    let starts: Vec<usize> = places.iter().map(|&(_, at)| at).collect();
    places
        .into_iter()
        .map(|(number, at)| {
            let end = starts
                .get(starts.partition_point(|&start| start <= at))
                .copied()
                .unwrap_or(decoded.len());
            let mut lexer = Lexer {
                bytes: &decoded[..end],
                at,
            };
            Object {
                number,
                value: lexer.value(0).unwrap_or(Value::Other),
                stream: None,
            }
        })
        .collect()
}

/// What decoding a stream came to.
#[derive(Debug, PartialEq, Eq)]
pub enum Decoded {
    /// Every filter undone, or as many as can be (an image's own compression is left).
    Bytes(Vec<u8>),
    /// It decodes to more than the room given, or more than its ratio allows.
    TooLarge,
}

/// The filters of a stream, in the order they are undone.
pub fn filters(dictionary: &Dictionary) -> Vec<Vec<u8>> {
    match dictionary.get(b"Filter") {
        Some(Value::Name(name)) => vec![name.clone()],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| match item {
                Value::Name(name) => Some(name.clone()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// `raw` with the stream's filters undone, to at most `room` bytes, and to no more than
/// `max_ratio` times its own size past the first megabyte. A filter that is an image's own
/// compression (`DCTDecode`, `JPXDecode`, fax, JBIG2) stays, as readers hand such data to an
/// image decoder; so does an unknown one, and a corrupt stream yields what decoded before the
/// error, as readers show it.
pub fn decode(filters: &[Vec<u8>], raw: &[u8], room: usize, max_ratio: u64) -> Decoded {
    let ceiling = room.min(
        usize::try_from((raw.len() as u64).saturating_mul(max_ratio))
            .unwrap_or(usize::MAX)
            .max(1 << 20),
    );
    let mut data = raw.to_vec();
    if data.len() > room {
        return Decoded::TooLarge;
    }
    for filter in filters.iter().take(8) {
        let decoded = match filter.as_slice() {
            b"FlateDecode" | b"Fl" => inflate(&data, ceiling),
            b"ASCIIHexDecode" | b"AHx" => Some(ascii_hex(&data)),
            b"ASCII85Decode" | b"A85" => ascii85(&data, ceiling),
            b"LZWDecode" | b"LZW" => lzw(&data, ceiling),
            b"RunLengthDecode" | b"RL" => run_length(&data, ceiling),
            _ => break,
        };
        match decoded {
            Some(decoded) => data = decoded,
            None => return Decoded::TooLarge,
        }
    }
    Decoded::Bytes(data)
}

/// Zlib data inflated, or raw deflate data if it has no zlib header; `None` past `ceiling`.
fn inflate(data: &[u8], ceiling: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let limit = ceiling as u64 + 1;
    let zlib = data.len() >= 2
        && (u16::from(data[0]) << 8 | u16::from(data[1])) % 31 == 0
        && data[0] & 0x0f == 8;
    // What inflated before an error is kept.
    let _ = if zlib {
        flate2::read::ZlibDecoder::new(data)
            .take(limit)
            .read_to_end(&mut out)
    } else {
        flate2::read::DeflateDecoder::new(data)
            .take(limit)
            .read_to_end(&mut out)
    };
    (out.len() <= ceiling).then_some(out)
}

fn ascii_hex(data: &[u8]) -> Vec<u8> {
    Lexer { bytes: data, at: 0 }.hex_string()
}

/// ASCII base-85; `None` past `ceiling`, which `z`, four zero bytes, reaches four times as fast.
fn ascii85(data: &[u8], ceiling: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 5 * 4);
    let mut group = 0u64;
    let mut count = 0usize;
    let body = data.strip_prefix(b"<~").unwrap_or(data);
    for &byte in body {
        match byte {
            b'~' => break,
            b'z' if count == 0 => {
                out.extend_from_slice(&[0; 4]);
                if out.len() > ceiling {
                    return None;
                }
            }
            b'!'..=b'u' => {
                group = group * 85 + u64::from(byte - b'!');
                count += 1;
                if count == 5 {
                    out.extend_from_slice(&(group as u32).to_be_bytes());
                    group = 0;
                    count = 0;
                }
            }
            _ => {}
        }
    }
    // A last group of n characters is n - 1 bytes, padded with `u`.
    if count > 1 {
        for _ in count..5 {
            group = group * 85 + 84;
        }
        out.extend_from_slice(&(group as u32).to_be_bytes()[..count - 1]);
    }
    (out.len() <= ceiling).then_some(out)
}

/// LZW as PDF has it: codes from 9 to 12 bits, 256 clearing the table and 257 ending the data,
/// the code width growing one code early.
fn lzw(data: &[u8], ceiling: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    // Each entry: the entry it extends, and its last byte.
    let mut table: Vec<(u16, u8)> = Vec::with_capacity(4096);
    let reset = |table: &mut Vec<(u16, u8)>| {
        table.clear();
        table.extend((0..=255u16).map(|byte| (u16::MAX, byte as u8)));
        table.push((u16::MAX, 0));
        table.push((u16::MAX, 0));
    };
    reset(&mut table);
    let mut width = 9u32;
    let mut buffer = 0u32;
    let mut bits = 0u32;
    let mut previous: Option<u16> = None;
    let mut scratch = Vec::new();
    let mut emit = |code: u16, table: &[(u16, u8)], out: &mut Vec<u8>| -> Option<u8> {
        scratch.clear();
        let mut at = code;
        while at != u16::MAX {
            let (parent, byte) = *table.get(usize::from(at))?;
            scratch.push(byte);
            at = parent;
            if scratch.len() > 4096 {
                return None;
            }
        }
        let first = *scratch.last()?;
        out.extend(scratch.iter().rev());
        Some(first)
    };
    for &byte in data {
        buffer = buffer << 8 | u32::from(byte);
        bits += 8;
        while bits >= width {
            bits -= width;
            let code = ((buffer >> bits) & ((1 << width) - 1)) as u16;
            match code {
                256 => {
                    reset(&mut table);
                    width = 9;
                    previous = None;
                    continue;
                }
                257 => return Some(out),
                _ => {}
            }
            if usize::from(code) < table.len() {
                let first = emit(code, &table, &mut out)?;
                if let Some(previous) = previous {
                    if table.len() < 4096 {
                        table.push((previous, first));
                    }
                }
            } else if usize::from(code) == table.len() {
                // The code being defined: the previous string and its own first byte.
                let previous = previous?;
                let first = emit(previous, &table, &mut out)?;
                out.push(first);
                if table.len() < 4096 {
                    table.push((previous, first));
                }
            } else {
                return Some(out);
            }
            previous = Some(code);
            if table.len() + 1 >= (1 << width) && width < 12 {
                width += 1;
            }
            if out.len() > ceiling {
                return None;
            }
        }
    }
    Some(out)
}

fn run_length(data: &[u8], ceiling: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let length = data[at];
        at += 1;
        match length {
            128 => break,
            0..=127 => {
                let end = (at + usize::from(length) + 1).min(data.len());
                out.extend_from_slice(&data[at..end]);
                at = end;
            }
            _ => {
                let Some(&byte) = data.get(at) else {
                    break;
                };
                at += 1;
                out.extend(std::iter::repeat_n(byte, 257 - usize::from(length)));
            }
        }
        if out.len() > ceiling {
            return None;
        }
    }
    Some(out)
}

/// Whether the document is encrypted: its strings and streams then decode to nothing readable
/// without its key. Told by the trailer a reader takes, the one the last `startxref` points to
/// (a table's, or a cross-reference stream's dictionary), or for a file whose pointer is broken,
/// the last one written: the word `/Encrypt` in a comment, a string or a stream decides nothing,
/// or writing it would be enough to keep a document's streams from being read.
pub fn is_encrypted(bytes: &[u8]) -> bool {
    let pointed = memmem::rfind(bytes, b"startxref").and_then(|at| {
        let mut lexer = Lexer {
            bytes,
            at: at + b"startxref".len(),
        };
        match lexer.value(0) {
            Some(Value::Integer(offset)) => usize::try_from(offset)
                .ok()
                .filter(|&offset| offset < bytes.len()),
            _ => None,
        }
    });
    let trailer = pointed
        .and_then(|offset| trailer_at(bytes, offset))
        .or_else(|| last_trailer(bytes));
    trailer.is_some_and(|trailer| trailer.get(b"Encrypt").is_some())
}

/// The trailer of the cross-reference section at `offset`: a table's, after it, or a
/// cross-reference stream's own dictionary.
fn trailer_at(bytes: &[u8], offset: usize) -> Option<Dictionary> {
    let mut lexer = Lexer { bytes, at: offset };
    lexer.skip_space();
    if bytes[lexer.at..].starts_with(b"xref") {
        let at = lexer.at + memmem::find(&bytes[lexer.at..], b"trailer")? + b"trailer".len();
        return dictionary_at(bytes, at);
    }
    let window = &bytes[lexer.at..bytes.len().min(lexer.at + 64)];
    let header = lexer.at + memmem::find(window, b"obj")?;
    object_header(bytes, header)?;
    dictionary_at(bytes, header + b"obj".len()).filter(|dictionary| dictionary.is(b"Type", b"XRef"))
}

/// The last trailer written, for a file whose cross-reference pointer leads nowhere: the last
/// `trailer` dictionary, or failing one, the last cross-reference stream's.
fn last_trailer(bytes: &[u8]) -> Option<Dictionary> {
    if let Some(at) = memmem::rfind(bytes, b"trailer") {
        return dictionary_at(bytes, at + b"trailer".len());
    }
    memmem::rfind_iter(bytes, b"/XRef").take(16).find_map(|at| {
        let from = at.saturating_sub(4096);
        let header = from + memmem::rfind(&bytes[from..at], b"obj")?;
        object_header(bytes, header)?;
        dictionary_at(bytes, header + b"obj".len())
            .filter(|dictionary| dictionary.is(b"Type", b"XRef"))
    })
}

fn dictionary_at(bytes: &[u8], at: usize) -> Option<Dictionary> {
    match (Lexer { bytes, at }).value(0)? {
        Value::Dictionary(dictionary) => Some(dictionary),
        _ => None,
    }
}

/// The scripts a dictionary holds as strings: `/JS (...)` in an action, at any depth.
pub fn scripts(value: &Value, out: &mut Vec<Vec<u8>>, depth: usize) {
    if depth > MAX_NESTING || out.len() >= MAX_ITEMS {
        return;
    }
    match value {
        Value::Dictionary(dictionary) => {
            for (key, value) in &dictionary.0 {
                match (key.as_slice(), value) {
                    (b"JS", Value::String(script)) => out.push(script.clone()),
                    _ => scripts(value, out, depth + 1),
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                scripts(item, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// The most objects [`activity`] reads, and the most it decodes of object streams, in one and in
/// all.
const MAX_ACTIVITY_OBJECTS: usize = 100_000;
const MAX_OBJECT_STREAM_BYTES: usize = 4 << 20;
const MAX_OBJECT_STREAMS_BYTES: usize = 16 << 20;

/// What a PDF does by itself, read from its objects as a reader resolves them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Activity {
    /// Objects read, in the file and in its object streams.
    pub objects: usize,
    /// A JavaScript action, anywhere.
    pub javascript: bool,
    /// A JavaScript action run without the reader doing anything: on opening the document, as a
    /// document-level script, on opening or closing a page or an annotation's page becoming
    /// visible, or on closing, saving or printing the document. A form field's scripts, run as
    /// its value is typed, formatted, checked or calculated, are not: every fillable form has
    /// them.
    pub automatic_javascript: bool,
    /// Whether the document has an opening action and each one was read to its end: every
    /// object it leads to was found. Otherwise what it does is not known from the objects.
    pub opening_known: bool,
    /// An action that launches a program or opens a file.
    pub launch: bool,
}

/// See [`Activity`]. An object written more than once (as incremental updates write it) is
/// taken as each of its versions, so that the one a reader picks cannot hide.
pub fn activity(bytes: &[u8]) -> Activity {
    let mut reader = ActivityReader::default();
    let mut count = 0usize;
    let mut decoded_total = 0usize;
    'objects: for object in objects(bytes) {
        if let (Some(stream), Some(dictionary)) = (object.stream, object.dictionary()) {
            if dictionary.is(b"Type", b"ObjStm") && decoded_total < MAX_OBJECT_STREAMS_BYTES {
                let room = (MAX_OBJECT_STREAMS_BYTES - decoded_total).min(MAX_OBJECT_STREAM_BYTES);
                if let Decoded::Bytes(decoded) = decode(&filters(dictionary), stream, room, 200) {
                    decoded_total += decoded.len();
                    for inner in stream_objects(dictionary, &decoded) {
                        if count >= MAX_ACTIVITY_OBJECTS {
                            break 'objects;
                        }
                        count += 1;
                        reader.read(inner.number, &inner.value);
                    }
                }
            }
        }
        if count >= MAX_ACTIVITY_OBJECTS {
            break;
        }
        count += 1;
        reader.read(object.number, &object.value);
    }
    reader.finish(count)
}

/// The keys of an additional-actions dictionary (`/AA`) that run by themselves: a document's on
/// closing, saving and printing it, a page's on opening and closing it, and an annotation's as
/// its page opens, closes or is seen. (`/O` is no annotation's key, and is taken for a page
/// written without its type.)
const DOCUMENT_TRIGGERS: &[&[u8]] = &[b"WC", b"WS", b"DS", b"WP", b"DP"];
const PAGE_TRIGGERS: &[&[u8]] = &[b"O", b"C"];
const ANNOTATION_TRIGGERS: &[&[u8]] = &[b"O", b"PO", b"PC", b"PV", b"PI"];
const TRIGGERS: &[&[u8]] = &[
    b"WC", b"WS", b"DS", b"WP", b"DP", b"O", b"C", b"PO", b"PC", b"PV", b"PI",
];
/// The most opening actions, document-level script trees and additional actions followed.
const MAX_ACTIONS: usize = 1 << 16;

/// What [`activity`] keeps of each object as it reads them, to resolve at the end: little more
/// than how actions lead to one another.
#[derive(Default)]
struct ActivityReader {
    defined: std::collections::HashSet<u32>,
    /// Objects that hold a JavaScript action where an action leads.
    direct: Vec<u32>,
    /// For each object, the objects whose actions lead to it.
    pointed_from: std::collections::HashMap<u32, Vec<u32>>,
    /// The entries of objects that may be additional-actions dictionaries, those that run by
    /// themselves.
    triggers: std::collections::HashMap<u32, Vec<(Vec<u8>, Value)>>,
    openings: Vec<Value>,
    document_scripts: Vec<Value>,
    additional: Vec<(&'static [&'static [u8]], Value)>,
    javascript: bool,
    launch: bool,
}

impl ActivityReader {
    fn read(&mut self, number: u32, value: &Value) {
        self.defined.insert(number);
        let mut targets = Vec::new();
        if reaches_script(value, 0, &mut targets) {
            self.direct.push(number);
        }
        for target in targets {
            self.pointed_from.entry(target).or_default().push(number);
        }
        if let Value::Dictionary(dictionary) = value {
            let entries: Vec<(Vec<u8>, Value)> = dictionary
                .0
                .iter()
                .filter(|(key, _)| TRIGGERS.contains(&key.as_slice()))
                .map(|(key, value)| (key.clone(), without_strings(value)))
                .collect();
            if !entries.is_empty() {
                self.triggers.entry(number).or_default().extend(entries);
            }
        }
        // Every dictionary in it.
        let mut stack = vec![(value, 0usize)];
        while let Some((value, depth)) = stack.pop() {
            if depth > MAX_NESTING {
                continue;
            }
            let dictionary = match value {
                Value::Dictionary(dictionary) => dictionary,
                Value::Array(items) => {
                    stack.extend(items.iter().map(|item| (item, depth + 1)));
                    continue;
                }
                _ => continue,
            };
            self.javascript |=
                dictionary.is(b"S", b"JavaScript") || dictionary.get(b"JS").is_some();
            self.launch |= dictionary.is(b"S", b"Launch");
            if self.openings.len() + self.document_scripts.len() + self.additional.len()
                < MAX_ACTIONS
            {
                if let Some(value) = dictionary.get(b"OpenAction") {
                    self.openings.push(without_strings(value));
                }
                if let Some(value) = dictionary.get(b"JavaScript") {
                    self.document_scripts.push(without_strings(value));
                }
                if let Some(value) = dictionary.get(b"AA") {
                    let keys = if dictionary.is(b"Type", b"Catalog") {
                        DOCUMENT_TRIGGERS
                    } else if dictionary.is(b"Type", b"Page") {
                        PAGE_TRIGGERS
                    } else {
                        ANNOTATION_TRIGGERS
                    };
                    self.additional.push((keys, without_strings(value)));
                }
            }
            stack.extend(dictionary.0.iter().map(|(_, value)| (value, depth + 1)));
        }
    }

    fn finish(self, objects: usize) -> Activity {
        use std::collections::HashSet;

        // The objects a script is reached from: those holding a JavaScript action, then those
        // pointing at them as the next action or as a name tree's entries. And those leading
        // to an object that is not there.
        let mut runs: HashSet<u32> = self.direct.iter().copied().collect();
        let mut pending: Vec<u32> = runs.iter().copied().collect();
        let mut dangling: HashSet<u32> = HashSet::new();
        let mut missing: Vec<u32> = self
            .pointed_from
            .keys()
            .copied()
            .filter(|target| !self.defined.contains(target))
            .collect();
        for (reached, pending) in [(&mut runs, &mut pending), (&mut dangling, &mut missing)] {
            while let Some(number) = pending.pop() {
                for &source in self.pointed_from.get(&number).into_iter().flatten() {
                    if reached.insert(source) {
                        pending.push(source);
                    }
                }
            }
        }
        // Whether an action runs a script, and whether everything it leads to was found.
        let follow = |value: &Value| {
            let mut targets = Vec::new();
            let direct = reaches_script(value, 0, &mut targets);
            let runs_script = direct || targets.iter().any(|target| runs.contains(target));
            let complete = targets
                .iter()
                .all(|target| self.defined.contains(target) && !dangling.contains(target));
            (runs_script, complete)
        };

        let mut activity = Activity {
            objects,
            javascript: self.javascript,
            launch: self.launch,
            ..Activity::default()
        };
        let mut openings_complete = true;
        for value in &self.openings {
            let (runs_script, complete) = follow(value);
            activity.automatic_javascript |= runs_script;
            openings_complete &= complete;
        }
        activity.opening_known = !self.openings.is_empty() && openings_complete;
        for value in &self.document_scripts {
            activity.automatic_javascript |= follow(value).0;
        }
        for (keys, value) in &self.additional {
            let entries: Vec<(&[u8], &Value)> = match value {
                Value::Dictionary(dictionary) => dictionary
                    .0
                    .iter()
                    .map(|(key, value)| (key.as_slice(), value))
                    .collect(),
                Value::Reference(number) => self
                    .triggers
                    .get(number)
                    .into_iter()
                    .flatten()
                    .map(|(key, value)| (key.as_slice(), value))
                    .collect(),
                _ => Vec::new(),
            };
            for (key, action) in entries {
                if keys.contains(&key) {
                    activity.automatic_javascript |= follow(action).0;
                }
            }
        }
        activity
    }
}

/// Whether `value` is, or leads to, a JavaScript action through the actions that follow one
/// another and the entries of a name tree; the objects it leads to are added to `targets`.
fn reaches_script(value: &Value, depth: usize, targets: &mut Vec<u32>) -> bool {
    if depth > MAX_NESTING {
        return false;
    }
    match value {
        Value::Reference(number) => {
            targets.push(*number);
            false
        }
        Value::Dictionary(dictionary) => {
            if dictionary.is(b"S", b"JavaScript") || dictionary.get(b"JS").is_some() {
                return true;
            }
            let mut found = false;
            for key in [b"Next".as_slice(), b"Names", b"Kids"] {
                if let Some(value) = dictionary.get(key) {
                    found |= reaches_script(value, depth + 1, targets);
                }
            }
            found
        }
        Value::Array(items) => {
            let mut found = false;
            for item in items {
                found |= reaches_script(item, depth + 1, targets);
            }
            found
        }
        _ => false,
    }
}

/// `value` with its strings emptied: what an action does is in its names and structure, and a
/// hostile file's strings are as large as the file.
fn without_strings(value: &Value) -> Value {
    match value {
        Value::String(_) => Value::String(Vec::new()),
        Value::Array(items) => Value::Array(items.iter().map(without_strings).collect()),
        Value::Dictionary(Dictionary(entries)) => Value::Dictionary(Dictionary(
            entries
                .iter()
                .map(|(key, value)| (key.clone(), without_strings(value)))
                .collect(),
        )),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &[u8]) -> Value {
        Lexer { bytes: text, at: 0 }.value(0).unwrap()
    }

    #[test]
    fn values_are_read_as_a_reader_reads_them() {
        let value = parse(
            b"<< /Type /Ca#74alog /Pages 2 0 R /Kids [1 2 (a\\(b\\)c) <4a53>] /N -7 /F 1.5 >>",
        );
        let dictionary = value.as_dictionary().unwrap();
        assert!(dictionary.is(b"Type", b"Catalog"));
        assert_eq!(dictionary.get(b"Pages"), Some(&Value::Reference(2)));
        assert_eq!(
            dictionary.get(b"Kids"),
            Some(&Value::Array(vec![
                Value::Integer(1),
                Value::Integer(2),
                Value::String(b"a(b)c".to_vec()),
                Value::String(b"JS".to_vec()),
            ]))
        );
        assert_eq!(dictionary.get(b"N"), Some(&Value::Integer(-7)));
        assert_eq!(dictionary.get(b"F"), Some(&Value::Other));
        assert_eq!(
            parse(b"(line\\\ncontinued \\101\\n)"),
            Value::String(b"linecontinued A\n".to_vec())
        );
    }

    #[test]
    fn nesting_past_the_limit_is_not_read() {
        let deep = [b"[".repeat(10_000), b"]".repeat(10_000)].concat();
        // No stack overflow, and the deepest arrays are left out.
        let Value::Array(items) = parse(&deep) else {
            panic!("an array");
        };
        assert_eq!(items.len(), 1);
    }

    #[test]
    fn objects_are_found_with_their_streams() {
        let pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /OpenAction 3 0 R >>\nendobj\n\
            2 0 obj << /Length 5 >> stream\r\nhello\r\nendstream endobj\n\
            3 0 obj << /S /JavaScript /JS (app.alert\\(1\\)) >> endobj\n\
            4 0 obj << /Length 99 >>\nstream\nwrong length\nendstream\nendobj\n\
            some text about objects 5 obj\ntrailer << /Root 1 0 R >>";
        let found: Vec<Object> = objects(pdf).collect();
        let numbers: Vec<u32> = found.iter().map(|object| object.number).collect();
        assert_eq!(numbers, [1, 2, 3, 4]);
        assert_eq!(found[1].stream, Some(b"hello".as_slice()));
        assert_eq!(found[3].stream, Some(b"wrong length".as_slice()));
        let mut found_scripts = Vec::new();
        scripts(&found[2].value, &mut found_scripts, 0);
        assert_eq!(found_scripts, [b"app.alert(1)".to_vec()]);
        assert!(!is_encrypted(pdf));
    }

    #[test]
    fn filters_are_undone_in_order_within_their_room() {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(b"app.alert('hidden')").unwrap();
        let deflated = encoder.finish().unwrap();
        let hex: Vec<u8> = hex::encode(&deflated).into_bytes();
        let chain = vec![b"AHx".to_vec(), b"FlateDecode".to_vec()];
        assert_eq!(
            decode(&chain, &[hex.as_slice(), b">"].concat(), 1 << 20, 200),
            Decoded::Bytes(b"app.alert('hidden')".to_vec())
        );
        assert_eq!(
            decode(
                &[b"ASCII85Decode".to_vec()],
                b"<~87cURD]i,\"Ebo80~>",
                64,
                200
            ),
            Decoded::Bytes(b"Hello World!".to_vec())
        );
        assert_eq!(
            decode(
                &[b"RunLengthDecode".to_vec()],
                &[2, b'a', b'b', b'c', 254, b'x', 128],
                64,
                200
            ),
            Decoded::Bytes(b"abcxxx".to_vec())
        );
        // An image's own compression is left for an image decoder.
        assert_eq!(
            decode(&[b"DCTDecode".to_vec()], b"\xff\xd8jpeg", 64, 200),
            Decoded::Bytes(b"\xff\xd8jpeg".to_vec())
        );
    }

    #[test]
    fn lzw_is_decoded_as_pdf_writes_it() {
        // The example of the PDF reference (7.4.4.2): 45 45 45 45 45 65 45 45 45 66.
        let encoded = [0x80, 0x0b, 0x60, 0x50, 0x22, 0x0c, 0x0c, 0x85, 0x01];
        assert_eq!(
            decode(&[b"LZWDecode".to_vec()], &encoded, 64, 200),
            Decoded::Bytes(vec![45, 45, 45, 45, 45, 65, 45, 45, 45, 66])
        );
    }

    #[test]
    fn a_stream_that_inflates_too_far_is_refused() {
        use std::io::Write;
        let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
        encoder.write_all(&vec![0u8; 8 << 20]).unwrap();
        let bomb = encoder.finish().unwrap();
        let flate = [b"FlateDecode".to_vec()];
        // Past its ratio, or past the room given.
        assert_eq!(decode(&flate, &bomb, 64 << 20, 200), Decoded::TooLarge);
        assert_eq!(decode(&flate, &bomb, 1 << 20, 100_000), Decoded::TooLarge);
        assert!(matches!(
            decode(&flate, &bomb, 16 << 20, 100_000),
            Decoded::Bytes(bytes) if bytes.len() == 8 << 20
        ));
    }

    #[test]
    fn an_object_stream_yields_its_objects() {
        let dictionary = parse(b"<< /Type /ObjStm /N 2 /First 8 >>");
        let decoded = b"7 0 8 18<< /JS (x) >> << /A 1 >>";
        let found = stream_objects(dictionary.as_dictionary().unwrap(), decoded);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].number, 7);
        let mut found_scripts = Vec::new();
        scripts(&found[0].value, &mut found_scripts, 0);
        assert_eq!(found_scripts, [b"x".to_vec()]);
        assert_eq!(found[1].number, 8);
    }

    #[test]
    fn encryption_is_told_by_the_trailer_a_reader_takes() {
        // The word in a comment, a string and a stream, by a trailer without it.
        let with_trailer = |section: &str| {
            let mut pdf = String::from(
                "%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n% /Encrypt 9 0 R\n\
                 2 0 obj (trailer << /Encrypt 9 0 R >>) endobj\n\
                 4 0 obj << /Length 22 >> stream\n<< /Encrypt 9 0 R >>\nendstream endobj\n",
            );
            let offset = pdf.len();
            pdf.push_str(section);
            pdf.push_str(&format!("\nstartxref\n{offset}\n%%EOF\n"));
            pdf.into_bytes()
        };
        let table = |trailer: &str| {
            with_trailer(&format!(
                "xref\n0 3\n0000000000 65535 f \n0000000009 00000 n \n0000000045 00000 n \n\
                 trailer\n{trailer}"
            ))
        };
        assert!(!is_encrypted(&table("<< /Root 1 0 R /Size 3 >>")));
        assert!(is_encrypted(&table(
            "<< /Root 1 0 R /Size 3 /Encrypt 5 0 R >>"
        )));
        // A cross-reference stream's dictionary is the trailer.
        let stream = |entries: &str| {
            with_trailer(&format!(
                "3 0 obj << /Type /XRef /Size 4 /W [1 2 1] {entries} /Length 0 >> stream\n\nendstream\nendobj"
            ))
        };
        assert!(!is_encrypted(&stream("/Root 1 0 R")));
        assert!(is_encrypted(&stream("/Root 1 0 R /Encrypt 5 0 R")));
        // A pointer that leads nowhere: the last trailer written decides.
        let broken = b"%PDF-1.4\n1 0 obj << >> endobj\ntrailer << /Encrypt 5 0 R >>\nstartxref\n99999\n%%EOF";
        assert!(is_encrypted(broken));
    }

    #[test]
    fn a_string_left_open_hides_no_object_after_it() {
        let pdf = b"%PDF-1.4\n1 0 obj (never closed\nendobj\n\
            2 0 obj << /S /JavaScript /JS (later) >> endobj\n";
        let found: Vec<Object> = objects(pdf).collect();
        let numbers: Vec<u32> = found.iter().map(|object| object.number).collect();
        assert_eq!(numbers, [1, 2]);
        let mut found_scripts = Vec::new();
        scripts(&found[1].value, &mut found_scripts, 0);
        assert_eq!(found_scripts, [b"later".to_vec()]);
    }

    #[test]
    fn an_object_stream_naming_one_offset_over_and_over_reads_it_once() {
        let header = "1 0 ".repeat(MAX_STREAM_OBJECTS);
        let decoded = [header.as_bytes(), &b"[".repeat(1 << 20)].concat();
        let dictionary = Dictionary(vec![
            (b"N".to_vec(), Value::Integer(MAX_STREAM_OBJECTS as i64)),
            (b"First".to_vec(), Value::Integer(header.len() as i64)),
        ]);
        let started = std::time::Instant::now();
        assert_eq!(stream_objects(&dictionary, &decoded).len(), 1);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    fn activity_of(objects: &[&str]) -> Activity {
        let mut pdf = b"%PDF-1.7\n".to_vec();
        for (index, object) in objects.iter().enumerate() {
            pdf.extend(format!("{} 0 obj\n{object}\nendobj\n", index + 1).bytes());
        }
        activity(&pdf)
    }

    #[test]
    fn scripts_run_by_opening_the_document_or_a_page_are_automatic() {
        let script = "<< /S /JavaScript /JS (app.alert\\(1\\)) >>";
        for objects in [
            // Opening the document, directly and after another action.
            vec!["<< /Type /Catalog /OpenAction 2 0 R >>", script],
            vec![
                "<< /Type /Catalog /OpenAction << /S /GoTo /D [3 0 R /Fit] /Next [4 0 R] >> >>",
                "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
                "<< /Type /Page /Parent 2 0 R >>",
                script,
            ],
            // A document-level script, in a name tree.
            vec![
                "<< /Type /Catalog /Names << /JavaScript 2 0 R >> >>",
                "<< /Kids [3 0 R] >>",
                "<< /Names [(init) 4 0 R] >>",
                script,
            ],
            // Closing the document, opening a page, a page becoming visible to an annotation.
            vec!["<< /Type /Catalog /AA << /WC 2 0 R >> >>", script],
            vec!["<< /Type /Page /AA 2 0 R >>", "<< /O 3 0 R >>", script],
            vec![
                "<< /Type /Annot /Subtype /Widget /AA << /PV 2 0 R >> >>",
                script,
            ],
            // An object written twice: the version a reader picks is not known.
            vec![
                "<< /Type /Catalog /OpenAction 2 0 R >>",
                script,
                "2 0 obj << /S /GoTo >>",
            ],
        ] {
            let found = activity_of(&objects);
            assert!(
                found.javascript && found.automatic_javascript,
                "{objects:?}"
            );
        }
    }

    #[test]
    fn a_form_fields_scripts_are_no_automatic_ones() {
        let found = activity_of(&[
            "<< /Type /Catalog /AcroForm << /Fields [2 0 R] >> >>",
            "<< /FT /Tx /T (Total) /Subtype /Widget \
             /AA << /K 3 0 R /F << /S /JavaScript /JS (AFNumber_Format\\(2, 0, 0, 0, \"$\", true\\);) >> \
             /C << /S /JavaScript /JS (AFSimple_Calculate\\(\"SUM\", new Array \\(\"A\", \"B\"\\)\\);) >> >> >>",
            "<< /S /JavaScript /JS (AFNumber_Keystroke\\(2, 0, 0, 0, \"$\", true\\);) >>",
            // A button's script, run when it is clicked.
            "<< /FT /Btn /T (Print) /A << /S /JavaScript /JS (this.print\\(\\);) >> >>",
            // Opening on the first page, a destination and no action.
            "<< /OpenAction [6 0 R /Fit] >>",
            "<< /Type /Page /Parent 7 0 R >>",
        ]);
        assert!(found.javascript && !found.automatic_javascript, "{found:?}");
        assert!(found.opening_known && !found.launch);
        // An opening action leading where nothing is found, or none at all, tells nothing.
        for objects in [
            vec!["<< /Type /Catalog /OpenAction 9 0 R >>"],
            vec!["<< /Type /Catalog /OpenAction << /S /GoTo /Next 9 0 R >> >>"],
            vec!["<< /Type /Catalog >>"],
        ] {
            assert!(!activity_of(&objects).opening_known, "{objects:?}");
        }
    }

    #[test]
    fn what_an_object_stream_holds_is_resolved_and_cycles_end() {
        use std::io::Write;
        let inner = b"3 0 4 41 << /S /JavaScript /JS (x) /Next 4 0 R >> << /S /Launch /F (calc.exe) /Next 3 0 R >>";
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(inner).unwrap();
        let hex = hex::encode(encoder.finish().unwrap());
        let mut pdf = b"%PDF-1.7\n1 0 obj << /Type /Catalog /OpenAction 3 0 R >> endobj\n".to_vec();
        pdf.extend(
            format!(
                "2 0 obj << /Type /ObjStm /N 2 /First 8 /Filter [/AHx /Fl] /Length {} >>\nstream\n{hex}>\nendstream\nendobj\n",
                hex.len() + 1
            )
            .bytes(),
        );
        let found = activity(&pdf);
        assert_eq!(found.objects, 4);
        assert!(found.automatic_javascript && found.launch, "{found:?}");
    }
}
