//! ClamAV's HTML normalization, for the signatures written against it (target type 3, HTML).
//!
//! ClamAV never matches HTML signatures against a page's own bytes. It normalizes the page into
//! two texts and matches those, each as a file of its own, against the signatures for HTML and
//! those for any file:
//!
//! - "nocomment": the page with its comments taken out, everything outside scripts lowercased and
//!   its whitespace collapsed, tags rewritten in one form (`<a href="value">`), character
//!   references decoded, and the bodies of scripts and styles lowercased with their whitespace
//!   removed.
//! - "notags": only the text of the page, lowercased with whitespace collapsed, and the targets of
//!   links and images in their own case.
//!
//! The rules follow `libclamav/htmlnorm.c` (`cli_html_normalise`) and `scanners.c`
//! (`cli_scanhtml`), as read:
//!
//! - NUL bytes and carriage returns are dropped, a line feed is a space, and whitespace at the
//!   start is skipped.
//! - `<!` opens a comment (a doctype too), which ends at the first `>`: it leaves nothing in
//!   "nocomment" and at most one space in "notags".
//! - Tag and attribute names, and attribute values, are lowercased in "nocomment"; a value quoted
//!   with either quote is written between double quotes, an unquoted one bare, and space around
//!   `=` dropped.
//! - Named references are decoded by exact name, numeric ones (`&#65;`, `&#x41;`) by value: below
//!   0x80 to the lowercased character, below 0xff to that byte, and anything larger as `&#x` and
//!   four hex digits, in "nocomment" only. An unknown name is written back lowercased.
//! - Script and style bodies go to "nocomment" lowercased, without whitespace, with `'` written as
//!   `"`, and not to "notags".
//!
//! Not reproduced: ClamAV's third text, the scripts run through its JavaScript normalizer, and
//! its quirks around quoted values that hold spaces and around non-ASCII bytes in "notags". They
//! can only cost a match ClamAV would have had, never add one: every byte written here comes from
//! the page.

/// The largest page ClamAV normalizes (`MaxHTMLNormalize`, 10 MB by default).
pub const MAX_NORMALIZED_PAGE: u64 = 10 << 20;
/// The largest page whose "notags" text ClamAV scans (`MaxHTMLNoTags`, 2 MB by default).
pub const MAX_NOTAGS_PAGE: u64 = 2 << 20;

/// The two texts ClamAV makes of a page.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Normalized {
    pub nocomment: Vec<u8>,
    pub notags: Vec<u8>,
}

/// An output text, which collapses whitespace runs into one space.
#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    spaced: bool,
}

impl Output {
    fn byte(&mut self, byte: u8) {
        self.bytes.push(byte);
        self.spaced = false;
    }

    fn bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.byte(byte);
        }
    }

    fn space(&mut self) {
        if !self.spaced {
            self.bytes.push(b' ');
            self.spaced = true;
        }
    }
}

fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')
}

/// What a character reference becomes in "nocomment": see the module notes.
fn reference_bytes(value: u32, output: &mut Vec<u8>) {
    let value = value as u16;
    match value {
        0 => {}
        1..=0x7f => output.push((value as u8).to_ascii_lowercase()),
        0x80..=0xfe => output.push(value as u8),
        0x3002 | 0xff0e | 0xfe52 => output.push(b'.'),
        _ => output.extend_from_slice(format!("&#x{value:04x};").as_bytes()),
    }
}

/// The code point of a named reference, by exact name. Latin-1's names, in order from 160, and
/// the commonest of the rest.
fn named_reference(name: &[u8]) -> Option<u32> {
    const LATIN1: [&str; 96] = [
        "nbsp", "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect", "uml", "copy", "ordf",
        "laquo", "not", "shy", "reg", "macr", "deg", "plusmn", "sup2", "sup3", "acute", "micro",
        "para", "middot", "cedil", "sup1", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest",
        "Agrave", "Aacute", "Acirc", "Atilde", "Auml", "Aring", "AElig", "Ccedil", "Egrave",
        "Eacute", "Ecirc", "Euml", "Igrave", "Iacute", "Icirc", "Iuml", "ETH", "Ntilde", "Ograve",
        "Oacute", "Ocirc", "Otilde", "Ouml", "times", "Oslash", "Ugrave", "Uacute", "Ucirc",
        "Uuml", "Yacute", "THORN", "szlig", "agrave", "aacute", "acirc", "atilde", "auml", "aring",
        "aelig", "ccedil", "egrave", "eacute", "ecirc", "euml", "igrave", "iacute", "icirc",
        "iuml", "eth", "ntilde", "ograve", "oacute", "ocirc", "otilde", "ouml", "divide", "oslash",
        "ugrave", "uacute", "ucirc", "uuml", "yacute", "thorn", "yuml",
    ];
    const OTHERS: [(&str, u32); 37] = [
        ("quot", 34),
        ("amp", 38),
        ("apos", 39),
        ("lt", 60),
        ("gt", 62),
        ("OElig", 338),
        ("oelig", 339),
        ("Scaron", 352),
        ("scaron", 353),
        ("Yuml", 376),
        ("fnof", 402),
        ("circ", 710),
        ("tilde", 732),
        ("ensp", 8194),
        ("emsp", 8195),
        ("thinsp", 8201),
        ("zwnj", 8204),
        ("zwj", 8205),
        ("lrm", 8206),
        ("rlm", 8207),
        ("ndash", 8211),
        ("mdash", 8212),
        ("lsquo", 8216),
        ("rsquo", 8217),
        ("sbquo", 8218),
        ("ldquo", 8220),
        ("rdquo", 8221),
        ("bdquo", 8222),
        ("dagger", 8224),
        ("Dagger", 8225),
        ("bull", 8226),
        ("hellip", 8230),
        ("permil", 8240),
        ("lsaquo", 8249),
        ("rsaquo", 8250),
        ("euro", 8364),
        ("trade", 8482),
    ];
    let name = std::str::from_utf8(name).ok()?;
    if let Some(index) = LATIN1.iter().position(|entry| *entry == name) {
        return Some(160 + index as u32);
    }
    OTHERS
        .iter()
        .find(|(entry, _)| *entry == name)
        .map(|(_, value)| *value)
}

/// Reads the character reference after an `&` at `bytes[at]`. Returns what it decodes to, for
/// "nocomment" and for an attribute's own value, and where reading goes on.
fn reference(bytes: &[u8], at: usize) -> (Vec<u8>, Option<u8>, usize) {
    let mut end = at + 1;
    if bytes.get(end) == Some(&b'#') {
        end += 1;
        let hex = matches!(bytes.get(end), Some(b'x' | b'X'));
        if hex {
            end += 1;
        }
        let digits_start = end;
        let radix = if hex { 16 } else { 10 };
        let mut value: u32 = 0;
        while let Some(digit) = bytes
            .get(end)
            .and_then(|byte| (*byte as char).to_digit(radix))
        {
            value = value.saturating_mul(radix).saturating_add(digit);
            end += 1;
        }
        if end == digits_start {
            // Not a reference after all: an ampersand and a hash.
            return (b"&#".to_vec(), Some(b'&'), at + 2);
        }
        if bytes.get(end) == Some(&b';') {
            end += 1;
        }
        let mut decoded = Vec::new();
        reference_bytes(value, &mut decoded);
        return (decoded, Some(value as u8), end);
    }
    let name_start = end;
    while end < bytes.len() && end - name_start < 1024 && is_name_byte(bytes[end]) {
        end += 1;
    }
    let name = &bytes[name_start..end];
    if name.is_empty() {
        return (b"&".to_vec(), Some(b'&'), at + 1);
    }
    let terminated = bytes.get(end) == Some(&b';');
    let after = end + usize::from(terminated);
    match named_reference(name) {
        Some(value) => {
            let mut decoded = Vec::new();
            reference_bytes(value, &mut decoded);
            (decoded, Some(value as u8), after)
        }
        None => {
            let mut written = vec![b'&'];
            written.extend(name.iter().map(u8::to_ascii_lowercase));
            if terminated {
                written.push(b';');
            }
            (written, None, after)
        }
    }
}

/// An attribute of a tag as it was read.
struct Attribute {
    /// Lowercased.
    name: Vec<u8>,
    /// Whether it was quoted, and its value as "nocomment" writes it; `None` without `=`.
    value: Option<(bool, Vec<u8>)>,
    /// Its value in its own case, references decoded.
    original: Vec<u8>,
}

/// A tag as it was read.
#[derive(Default)]
struct Tag {
    closing: bool,
    name: Vec<u8>,
    attributes: Vec<Attribute>,
}

impl Tag {
    /// The tag as "nocomment" writes it.
    fn write(&self, output: &mut Output) {
        output.byte(b'<');
        if self.closing {
            output.byte(b'/');
        }
        output.bytes(&self.name);
        for attribute in &self.attributes {
            output.byte(b' ');
            output.bytes(&attribute.name);
            if let Some((quoted, value)) = &attribute.value {
                output.byte(b'=');
                if *quoted {
                    output.byte(b'"');
                }
                output.bytes(value);
                if *quoted {
                    output.byte(b'"');
                }
            }
        }
        output.byte(b'>');
    }

    /// The link or image target "notags" keeps, in its own case.
    fn target(&self) -> Option<&[u8]> {
        let wanted: &[u8] = match self.name.as_slice() {
            b"a" if !self.closing => b"href",
            b"img" if !self.closing => b"src",
            _ => return None,
        };
        self.attributes
            .iter()
            .find(|attribute| attribute.name == wanted && attribute.value.is_some())
            .map(|attribute| attribute.original.as_slice())
    }
}

/// Reads the tag at `bytes[at]`, just past its `<`. Returns it and where reading goes on.
fn read_tag(bytes: &[u8], mut at: usize) -> (Tag, usize) {
    let mut tag = Tag::default();
    if bytes.get(at) == Some(&b'/') {
        tag.closing = true;
        at += 1;
    }
    while at < bytes.len() && !is_space(bytes[at]) && !matches!(bytes[at], b'>' | b'/') {
        tag.name.push(bytes[at].to_ascii_lowercase());
        at += 1;
    }
    loop {
        while at < bytes.len() && (is_space(bytes[at]) || bytes[at] == b'/') {
            at += 1;
        }
        match bytes.get(at) {
            None => return (tag, at),
            Some(b'>') => return (tag, at + 1),
            _ => {}
        }
        let mut name = Vec::new();
        while at < bytes.len() && !is_space(bytes[at]) && !matches!(bytes[at], b'=' | b'>') {
            name.push(bytes[at].to_ascii_lowercase());
            at += 1;
        }
        let mut look = at;
        while look < bytes.len() && is_space(bytes[look]) {
            look += 1;
        }
        if bytes.get(look) != Some(&b'=') {
            tag.attributes.push(Attribute {
                name,
                value: None,
                original: Vec::new(),
            });
            continue;
        }
        at = look + 1;
        while at < bytes.len() && is_space(bytes[at]) {
            at += 1;
        }
        let quote = bytes
            .get(at)
            .copied()
            .filter(|byte| matches!(byte, b'"' | b'\''));
        if quote.is_some() {
            at += 1;
        }
        let (mut written, mut original) = (Vec::new(), Vec::new());
        while let Some(&byte) = bytes.get(at) {
            let ends = match quote {
                Some(quote) => byte == quote,
                None => is_space(byte) || byte == b'>',
            };
            if ends {
                break;
            }
            if byte == b'&' {
                let (decoded, own, next) = reference(bytes, at);
                written.extend(decoded);
                match own {
                    Some(own) => original.push(own),
                    None => original.extend_from_slice(&bytes[at..next]),
                }
                at = next;
                continue;
            }
            written.push(byte.to_ascii_lowercase());
            original.push(byte);
            at += 1;
        }
        if quote.is_some() && at < bytes.len() {
            at += 1;
        }
        tag.attributes.push(Attribute {
            name,
            value: Some((quote.is_some(), written)),
            original,
        });
    }
}

/// Where the body of a script or style that starts at `at` ends: at its closing tag.
fn body_end(bytes: &[u8], at: usize, closing: &[u8]) -> usize {
    let mut look = at;
    while look < bytes.len() {
        match memchr::memchr(b'<', &bytes[look..]) {
            Some(offset) => {
                let candidate = look + offset;
                if bytes[candidate + 1..]
                    .get(..closing.len())
                    .is_some_and(|tag| tag.eq_ignore_ascii_case(closing))
                {
                    return candidate;
                }
                look = candidate + 1;
            }
            None => break,
        }
    }
    bytes.len()
}

/// `bytes`, a whole page, normalized as ClamAV normalizes HTML.
pub fn normalize(bytes: &[u8]) -> Normalized {
    // Carriage returns and NULs go, line feeds are spaces.
    let page: Vec<u8> = bytes
        .iter()
        .filter(|byte| !matches!(byte, 0 | b'\r'))
        .map(|byte| if *byte == b'\n' { b' ' } else { *byte })
        .collect();
    let (mut nocomment, mut notags) = (Output::default(), Output::default());
    let mut at = page
        .iter()
        .position(|byte| !is_space(*byte))
        .unwrap_or(page.len());
    while at < page.len() {
        let byte = page[at];
        match byte {
            b'<' => match page.get(at + 1) {
                Some(b'!') => {
                    // A comment, or a doctype: to the first `>`.
                    at = memchr::memchr(b'>', &page[at..]).map_or(page.len(), |end| at + end + 1);
                    notags.space();
                }
                Some(next) if next.is_ascii_alphabetic() || *next == b'/' => {
                    let (tag, next) = read_tag(&page, at + 1);
                    tag.write(&mut nocomment);
                    if let Some(target) = tag.target() {
                        notags.bytes(target);
                        notags.space();
                    }
                    at = next;
                    let body = match tag.name.as_slice() {
                        b"script" if !tag.closing => Some(&b"/script"[..]),
                        b"style" if !tag.closing => Some(&b"/style"[..]),
                        _ => None,
                    };
                    if let Some(closing) = body {
                        let end = body_end(&page, at, closing);
                        for &byte in &page[at..end] {
                            match byte {
                                _ if is_space(byte) => {}
                                b'\'' => nocomment.byte(b'"'),
                                _ => nocomment.byte(byte.to_ascii_lowercase()),
                            }
                        }
                        at = end;
                    }
                }
                _ => {
                    nocomment.byte(b'<');
                    notags.byte(b'<');
                    at += 1;
                }
            },
            b'&' => {
                let (decoded, _, next) = reference(&page, at);
                nocomment.bytes(&decoded);
                notags.space();
                at = next;
            }
            _ if is_space(byte) => {
                nocomment.space();
                notags.space();
                at += 1;
            }
            0x01..=0x1f => {
                nocomment.byte(byte);
                notags.space();
                at += 1;
            }
            _ => {
                let lowered = byte.to_ascii_lowercase();
                nocomment.byte(lowered);
                notags.byte(lowered);
                at += 1;
            }
        }
    }
    Normalized {
        nocomment: nocomment.bytes,
        notags: notags.bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(page: &str) -> (String, String) {
        let normalized = normalize(page.as_bytes());
        (
            String::from_utf8(normalized.nocomment).unwrap(),
            String::from_utf8(normalized.notags).unwrap(),
        )
    }

    #[test]
    fn text_is_lowercased_with_whitespace_collapsed() {
        assert_eq!(
            texts("  Verify YOUR\r\n\r\n   Account\tNow"),
            (
                "verify your account now".to_owned(),
                "verify your account now".to_owned()
            )
        );
        // NULs vanish; line feeds are spaces.
        assert_eq!(texts("pay\0pal\nlogin").0, "paypal login");
    }

    #[test]
    fn tags_are_rewritten_in_one_form_and_kept_out_of_the_text() {
        let (nocomment, notags) =
            texts("<P CLASS = 'Big'>Hello <B>World</B><BR/><INPUT TYPE=PASSWORD disabled></P>");
        assert_eq!(
            nocomment,
            "<p class=\"big\">hello <b>world</b><br><input type=password disabled></p>"
        );
        assert_eq!(notags, "hello world");
    }

    #[test]
    fn link_and_image_targets_stay_in_the_text_in_their_own_case() {
        let (nocomment, notags) = texts(
            "Click <a href=\"HTTP://Example.COM/Login.php?a=1&amp;b=2\">here</a> \
             <img src=Logo.PNG>",
        );
        assert_eq!(
            nocomment,
            "click <a href=\"http://example.com/login.php?a=1&b=2\">here</a> <img src=logo.png>"
        );
        assert_eq!(
            notags,
            "click HTTP://Example.COM/Login.php?a=1&b=2 here Logo.PNG "
        );
    }

    #[test]
    fn comments_and_doctypes_end_at_the_first_closing_bracket() {
        let (nocomment, notags) = texts("<!DOCTYPE html>a<!-- x > y -->b");
        assert_eq!(nocomment, "a y -->b");
        assert_eq!(notags, " a y -->b");
    }

    #[test]
    fn references_are_decoded_in_nocomment_only() {
        let normalized = normalize(b"A&amp;B &#80;&#x41;Y &lt;tag&gt; &copy; &euro; &bogus; &AMP;");
        // Below 0xff a reference is that byte, not UTF-8; above, ClamAV writes it in hex.
        assert_eq!(
            normalized.nocomment,
            b"a&b pay <tag> \xa9 &#x20ac; &bogus; &amp;".as_slice()
        );
        assert_eq!(normalized.notags, b"a b y tag ".as_slice());
    }

    #[test]
    fn script_and_style_bodies_lose_their_whitespace_and_stay_out_of_the_text() {
        let (nocomment, notags) = texts(
            "<SCRIPT>var A = 'X';\n  document.write( A );</script><style> B { color: Red } </STYLE>ok",
        );
        assert_eq!(
            nocomment,
            "<script>vara=\"x\";document.write(a);</script><style>b{color:red}</style>ok"
        );
        assert_eq!(notags, "ok");
    }

    #[test]
    fn a_stray_angle_bracket_is_text() {
        assert_eq!(texts("1 < 2 > 0").0, "1 < 2 > 0");
    }
}
