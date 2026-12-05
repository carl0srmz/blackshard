use memchr::{memchr, memmem};
use std::borrow::Cow;

const MAX_BOUNDARY: usize = 256;
const MAX_FIELD: usize = 16 * 1024;
const MAX_NAME_CHARS: usize = 128;
const MAGIC_WINDOW: usize = 2048;

const MAIL_MAGIC: &[&[u8]] = &[
    b">From ",
    b"Date: ",
    b"Delivered-To: ",
    b"Delivery-date: ",
    b"Envelope-to: ",
    b"For: ",
    b"From ",
    b"From: ",
    b"Hi. This is the qmail-send",
    b"Message-ID: ",
    b"Message-Id: ",
    b"Received: ",
    b"Received-SPF: ",
    b"Return-Path: ",
    b"Return-path: ",
    b"Subject: ",
    b"To: ",
    b"X-Apparently-To: ",
    b"X-EVS",
    b"X-Envelope-From: ",
    b"X-Original-To: ",
    b"X-Real-To: ",
    b"X-Sieve: ",
    b"X-Symantec-",
    b"X-UIDL: ",
    b"v:\nReceived: ",
    b"v:\r\nReceived: ",
];

pub fn looks_like_mail(bytes: &[u8]) -> bool {
    if MAIL_MAGIC.iter().any(|magic| bytes.starts_with(magic)) {
        return true;
    }
    let head = &bytes[..bytes.len().min(MAGIC_WINDOW + 64)];
    const PAIRS: &[(&[u8], usize, &[u8], usize)] = &[
        (b"\nfrom: ", 1024, b"\nmime-version: ", 1024),
        (b"\nfrom: ", 1024, b"\ncontent-type: ", 2048),
        (b"\nmime-version: ", 1024, b"\ncontent-type: ", 2048),
        (b"\nmessage-id: ", 1024, b"\ncontent-type: ", 1024),
        (b"\nreceived: ", 2048, b"\ncontent-type: ", 2048),
    ];
    let lower = head.to_ascii_lowercase();
    let pairs = PAIRS.iter().any(|&(first, within, second, after)| {
        memmem::find_iter(&lower, first)
            .take_while(|&at| at <= within)
            .any(|at| {
                let from = at + first.len();
                let to = lower.len().min(from + after + second.len());
                memmem::find(&lower[from..to], second).is_some()
            })
    });
    pairs
        || memmem::find_iter(head, b"Delivered-To:")
            .take_while(|&at| at <= 1024)
            .any(|at| {
                let from = at + b"Delivered-To:".len();
                let to = head.len().min(from + 256 + b"Received:".len());
                memmem::find(&head[from..to], b"Received:").is_some()
            })
}

pub fn messages(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mailbox = bytes.starts_with(b"From ");
    let mut rest = Some(bytes);
    std::iter::from_fn(move || {
        let current = rest?;
        if !mailbox {
            rest = None;
            return Some(current);
        }
        let body = match memchr(b'\n', current) {
            Some(end) => &current[end + 1..],
            None => &current[current.len()..],
        };
        let mut search = 0;
        loop {
            match memmem::find(&body[search..], b"\nFrom ") {
                Some(at) => {
                    let line = search + at + 1;
                    if body[..line].ends_with(b"\n\n") || body[..line].ends_with(b"\n\r\n") {
                        rest = Some(&body[line..]);
                        return Some(&body[..line]);
                    }
                    search = line;
                }
                None => {
                    rest = None;
                    return Some(body);
                }
            }
        }
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferEncoding {
    Identity,
    Base64,
    QuotedPrintable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entity<'a> {
    pub media_type: String,
    pub boundary: Option<Vec<u8>>,
    pub encoding: TransferEncoding,
    pub name: Option<String>,
    pub body: &'a [u8],
}

impl<'a> Entity<'a> {
    pub fn parse(bytes: &'a [u8]) -> Self {
        let mut content_type: Option<Vec<u8>> = None;
        let mut encoding: Option<Vec<u8>> = None;
        let mut disposition: Option<Vec<u8>> = None;
        let mut current: Option<u8> = None;
        let mut position = 0;
        let mut body = &bytes[bytes.len()..];
        while position < bytes.len() {
            let end = memchr(b'\n', &bytes[position..]).map_or(bytes.len(), |at| position + at);
            let line = &bytes[position..end];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let next = (end + 1).min(bytes.len());
            if line.is_empty() {
                body = &bytes[next..];
                break;
            }
            position = next;
            if matches!(line[0], b' ' | b'\t') {
                let field = match current {
                    Some(0) => content_type.as_mut(),
                    Some(1) => encoding.as_mut(),
                    Some(2) => disposition.as_mut(),
                    _ => None,
                };
                if let Some(field) = field {
                    if field.len() < MAX_FIELD {
                        field.push(b' ');
                        field.extend_from_slice(trim(line));
                        field.truncate(MAX_FIELD);
                    }
                }
                continue;
            }
            current = None;
            let Some(colon) = memchr(b':', line) else {
                continue;
            };
            let name = trim(&line[..colon]);
            let value = trim(&line[colon + 1..]);
            let value = value[..value.len().min(MAX_FIELD)].to_vec();
            let (slot, which) = if name.eq_ignore_ascii_case(b"Content-Type") {
                (&mut content_type, 0)
            } else if name.eq_ignore_ascii_case(b"Content-Transfer-Encoding") {
                (&mut encoding, 1)
            } else if name.eq_ignore_ascii_case(b"Content-Disposition") {
                (&mut disposition, 2)
            } else {
                continue;
            };
            if slot.is_none() {
                *slot = Some(value);
                current = Some(which);
            }
        }

        let (media_type, type_parameters) = match &content_type {
            Some(value) => parse_parameters(value),
            None => (String::new(), Vec::new()),
        };
        let media_type = if media_type.contains('/') {
            media_type
        } else {
            "text/plain".to_owned()
        };
        let boundary = media_type
            .starts_with("multipart/")
            .then(|| parameter(&type_parameters, "boundary"))
            .flatten()
            .filter(|boundary| !boundary.is_empty() && boundary.len() <= MAX_BOUNDARY);
        let encoding = match encoding.as_deref().map(trim) {
            Some(value) if value.eq_ignore_ascii_case(b"base64") => TransferEncoding::Base64,
            Some(value) if value.eq_ignore_ascii_case(b"quoted-printable") => {
                TransferEncoding::QuotedPrintable
            }
            _ => TransferEncoding::Identity,
        };
        let disposition_parameters = disposition
            .as_deref()
            .map(|value| parse_parameters(value).1)
            .unwrap_or_default();
        let name = parameter(&disposition_parameters, "filename")
            .or_else(|| parameter(&type_parameters, "name"))
            .map(|name| display_name(&name));
        Entity {
            media_type,
            boundary,
            encoding,
            name,
            body,
        }
    }

    pub fn is_message(&self) -> bool {
        matches!(
            self.media_type.as_str(),
            "message/rfc822" | "message/global"
        )
    }
}

fn trim(bytes: &[u8]) -> &[u8] {
    bytes.trim_ascii()
}

fn parse_parameters(value: &[u8]) -> (String, Vec<(String, Vec<u8>)>) {
    let main_end = memchr(b';', value).unwrap_or(value.len());
    let main = String::from_utf8_lossy(trim(&value[..main_end])).to_ascii_lowercase();
    let mut parameters = Vec::new();
    let mut position = main_end;
    while position < value.len() && parameters.len() < 64 {
        while position < value.len() && matches!(value[position], b';' | b' ' | b'\t') {
            position += 1;
        }
        let key_start = position;
        while position < value.len() && !matches!(value[position], b'=' | b';') {
            position += 1;
        }
        let key = String::from_utf8_lossy(trim(&value[key_start..position])).to_ascii_lowercase();
        if position >= value.len() || value[position] == b';' {
            continue;
        }
        position += 1;
        while position < value.len() && matches!(value[position], b' ' | b'\t') {
            position += 1;
        }
        let mut parameter = Vec::new();
        if value.get(position) == Some(&b'"') {
            position += 1;
            while position < value.len() && value[position] != b'"' {
                if value[position] == b'\\' && position + 1 < value.len() {
                    position += 1;
                }
                parameter.push(value[position]);
                position += 1;
            }
            position += 1;
        } else {
            let start = position;
            while position < value.len() && value[position] != b';' {
                position += 1;
            }
            parameter.extend_from_slice(trim(&value[start..position]));
        }
        if !key.is_empty() {
            parameters.push((key, parameter));
        }
    }
    (main, parameters)
}

fn parameter(parameters: &[(String, Vec<u8>)], key: &str) -> Option<Vec<u8>> {
    if let Some((_, value)) = parameters.iter().find(|(name, _)| name == key) {
        return Some(value.clone());
    }
    let mut pieces: Vec<(u32, bool, &[u8])> = Vec::new();
    for (name, value) in parameters {
        let Some(rest) = name
            .strip_prefix(key)
            .and_then(|rest| rest.strip_prefix('*'))
        else {
            continue;
        };
        let (index, encoded) = match rest.strip_suffix('*') {
            Some(index) => (index, true),
            None => (rest, rest.is_empty()),
        };
        let index = if index.is_empty() {
            0
        } else {
            match index.parse() {
                Ok(index) => index,
                Err(_) => continue,
            }
        };
        pieces.push((index, encoded, value));
    }
    if pieces.is_empty() {
        return None;
    }
    pieces.sort_by_key(|&(index, ..)| index);
    let mut whole = Vec::new();
    for (position, (_, encoded, value)) in pieces.into_iter().enumerate() {
        if !encoded {
            whole.extend_from_slice(value);
            continue;
        }
        let value = if position == 0 {
            value
                .splitn(3, |&byte| byte == b'\'')
                .nth(2)
                .unwrap_or(value)
        } else {
            value
        };
        let mut at = 0;
        while at < value.len() {
            let byte = value[at];
            if byte == b'%' && at + 2 < value.len() {
                if let (Some(high), Some(low)) = (hex(value[at + 1]), hex(value[at + 2])) {
                    whole.push(high << 4 | low);
                    at += 3;
                    continue;
                }
            }
            whole.push(byte);
            at += 1;
        }
    }
    Some(whole)
}

fn display_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name)
        .chars()
        .map(|character| {
            if character.is_control() || matches!(character, '/' | '\\') {
                '_'
            } else {
                character
            }
        })
        .take(MAX_NAME_CHARS)
        .collect()
}

pub fn parts<'a>(body: &'a [u8], boundary: &[u8]) -> impl Iterator<Item = &'a [u8]> {
    let mut delimiter = Vec::with_capacity(boundary.len() + 2);
    delimiter.extend_from_slice(b"--");
    delimiter.extend_from_slice(boundary);
    let finder = memmem::Finder::new(&delimiter).into_owned();
    let mut start = match next_delimiter(body, 0, &finder) {
        Some(found) if !found.closing => Some(found.after),
        _ => None,
    };
    std::iter::from_fn(move || {
        let from = start?;
        match next_delimiter(body, from, &finder) {
            Some(found) => {
                let mut end = found.line_start;
                if end > from && body[end - 1] == b'\n' {
                    end -= 1;
                    if end > from && body[end - 1] == b'\r' {
                        end -= 1;
                    }
                }
                start = (!found.closing).then_some(found.after);
                Some(&body[from..end.max(from)])
            }
            None => {
                start = None;
                Some(&body[from..])
            }
        }
    })
}

struct Delimiter {
    line_start: usize,
    after: usize,
    closing: bool,
}

fn next_delimiter(body: &[u8], mut from: usize, finder: &memmem::Finder) -> Option<Delimiter> {
    let length = finder.needle().len();
    while from < body.len() {
        let at = from + finder.find(&body[from..])?;
        from = at + 1;
        if at > 0 && body[at - 1] != b'\n' {
            continue;
        }
        let mut position = at + length;
        let closing = body[position..].starts_with(b"--");
        if closing {
            position += 2;
        }
        while position < body.len() && matches!(body[position], b' ' | b'\t' | b'\r') {
            position += 1;
        }
        if position < body.len() && body[position] != b'\n' {
            continue;
        }
        return Some(Delimiter {
            line_start: at,
            after: (position + 1).min(body.len()),
            closing,
        });
    }
    None
}

pub fn decode(body: &[u8], encoding: TransferEncoding, room: usize) -> Option<Cow<'_, [u8]>> {
    match encoding {
        TransferEncoding::Identity => (body.len() <= room).then_some(Cow::Borrowed(body)),
        TransferEncoding::Base64 => decode_base64(body, room).map(Cow::Owned),
        TransferEncoding::QuotedPrintable => decode_quoted_printable(body, room).map(Cow::Owned),
    }
}

fn decode_base64(body: &[u8], room: usize) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity((body.len() / 4 * 3).min(room));
    let mut group = 0u32;
    let mut count = 0u8;
    for &byte in body {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                match count {
                    2 => output.push((group >> 4) as u8),
                    3 => output.extend_from_slice(&[(group >> 10) as u8, (group >> 2) as u8]),
                    _ => {}
                }
                group = 0;
                count = 0;
                if output.len() > room {
                    return None;
                }
                continue;
            }
            _ => continue,
        };
        group = group << 6 | u32::from(value);
        count += 1;
        if count == 4 {
            output.extend_from_slice(&[(group >> 16) as u8, (group >> 8) as u8, group as u8]);
            group = 0;
            count = 0;
            if output.len() > room {
                return None;
            }
        }
    }
    match count {
        2 => output.push((group >> 4) as u8),
        3 => output.extend_from_slice(&[(group >> 10) as u8, (group >> 2) as u8]),
        _ => {}
    }
    (output.len() <= room).then_some(output)
}

fn decode_quoted_printable(body: &[u8], room: usize) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(body.len().min(room));
    let mut at = 0;
    while at < body.len() {
        let byte = body[at];
        at += 1;
        if byte == b'=' {
            let mut after = at;
            while after < body.len() && matches!(body[after], b' ' | b'\t') {
                after += 1;
            }
            if body[after..].starts_with(b"\r\n") {
                at = after + 2;
                continue;
            }
            if body[after..].starts_with(b"\n") {
                at = after + 1;
                continue;
            }
            if let (Some(high), Some(low)) = (
                body.get(at).copied().and_then(hex),
                body.get(at + 1).copied().and_then(hex),
            ) {
                output.push(high << 4 | low);
                at += 2;
            } else {
                output.push(byte);
            }
        } else {
            output.push(byte);
        }
        if output.len() > room {
            return None;
        }
    }
    Some(output)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_is_told_by_clamav_magic() {
        assert!(looks_like_mail(b"Received: from mx.example\r\n"));
        assert!(looks_like_mail(
            b"From someone@example Mon Jan  1 00:00:00 2024\n"
        ));
        let saved = b"X-Mozilla-Status: 0001\r\nfrom: a@example\r\nMIME-Version: 1.0\r\n";
        assert!(looks_like_mail(saved));
        assert!(!looks_like_mail(b"the start of some prose\n"));
        assert!(!looks_like_mail(
            b"plain text\nfrom: nobody\nand nothing else\n"
        ));
        assert!(!looks_like_mail(b"MZ\x90\x00"));
    }

    #[test]
    fn headers_are_unfolded_and_parameters_read() {
        let message = b"From: a@example\r\nContent-Type: multipart/mixed;\r\n\tboundary=\"==b\\\"1\"; charset=utf-8\r\nContent-Transfer-Encoding: 7BIT\r\n\r\nbody";
        let entity = Entity::parse(message);
        assert_eq!(entity.media_type, "multipart/mixed");
        assert_eq!(entity.boundary.as_deref(), Some(b"==b\"1".as_slice()));
        assert_eq!(entity.encoding, TransferEncoding::Identity);
        assert_eq!(entity.body, b"body");

        let part = b"Content-Type: application/octet-stream; name=x.bin\nContent-Disposition: attachment;\n filename*0*=utf-8''in%20voice; filename*1=\".zip\"\nContent-Transfer-Encoding: base64\n\nAAAA";
        let entity = Entity::parse(part);
        assert_eq!(entity.name.as_deref(), Some("in voice.zip"));
        assert_eq!(entity.encoding, TransferEncoding::Base64);
        assert_eq!(entity.body, b"AAAA");

        let entity = Entity::parse(b"\r\njust text");
        assert_eq!(entity.media_type, "text/plain");
        assert_eq!(entity.body, b"just text");
        let entity = Entity::parse(b"Content-Type: x/y; name=../..\\evil\x07.exe\n\n");
        assert_eq!(entity.name.as_deref(), Some(".._.._evil_.exe"));
    }

    #[test]
    fn multipart_bodies_split_at_their_boundaries_only() {
        let body = b"preamble\r\n--b\r\nfirst\r\n--bb not a boundary\r\n--b \r\nsecond\r\n--b--\r\nepilogue";
        let found: Vec<&[u8]> = parts(body, b"b").collect();
        assert_eq!(
            found,
            [b"first\r\n--bb not a boundary".as_slice(), b"second"]
        );
        let found: Vec<&[u8]> = parts(b"--b\nonly\nto the end", b"b").collect();
        assert_eq!(found, [b"only\nto the end".as_slice()]);
        assert_eq!(parts(b"no boundary here", b"b").count(), 0);
        assert_eq!(parts(b"--b--\n", b"b").count(), 0);
    }

    #[test]
    fn transfer_encodings_decode_within_their_room() {
        let encoded = b"aGVs\r\nbG8g d29y\r\nbGQ=\r\n";
        assert_eq!(
            decode(encoded, TransferEncoding::Base64, 64).as_deref(),
            Some(b"hello world".as_slice())
        );
        assert_eq!(
            decode(b"aGk=aGk=", TransferEncoding::Base64, 64).as_deref(),
            Some(b"hihi".as_slice())
        );
        assert_eq!(decode(encoded, TransferEncoding::Base64, 10), None);
        assert_eq!(
            decode(
                b"caf=C3=A9 =\r\nau lait=3D=\nyes =zz",
                TransferEncoding::QuotedPrintable,
                64
            )
            .as_deref(),
            Some("café au lait=yes =zz".as_bytes())
        );
        assert_eq!(decode(b"12345", TransferEncoding::Identity, 4), None);
    }

    #[test]
    fn a_mailbox_is_split_into_its_messages() {
        let mailbox = b"From a@example Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\nFrom me, a line\n\nFrom b@example Tue Jan  2 00:00:00 2024\nSubject: two\n\nbody\n";
        let found: Vec<&[u8]> = messages(mailbox).collect();
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found[0].starts_with(b"Subject: one"));
        assert!(found[0].ends_with(b"From me, a line\n\n"));
        assert!(found[1].starts_with(b"Subject: two"));
        assert_eq!(messages(b"Subject: x\n\ny").count(), 1);
    }
}
