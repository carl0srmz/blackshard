use super::pattern::{PatternSet, PatternStats};

const FUNCTIONALITY_LEVEL: u32 = 255;

const TYPED_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Typing {
    pub mail: bool,
    pub html: bool,
    pub text: bool,
}

#[derive(Debug, Clone, Default)]
pub struct FileTypes {
    fixed: Vec<(usize, Vec<u8>, String)>,
    head: PatternSet,
    html: PatternSet,
}

impl FileTypes {
    pub fn ingest(&mut self, line: &str) -> bool {
        let fields: Vec<&str> = line.trim().split(':').collect();
        let [kind, offset, magic, _name, required, given, levels @ ..] = fields.as_slice() else {
            return false;
        };
        let level = |index: usize, default: u32| {
            levels
                .get(index)
                .filter(|text| !text.is_empty())
                .map_or(Some(default), |text| text.parse::<u32>().ok())
        };
        let (Some(least), Some(most)) = (level(0, 0), level(1, u32::MAX)) else {
            return false;
        };
        if !(least..=most).contains(&FUNCTIONALITY_LEVEL) || *required != "CL_TYPE_ANY" {
            return false;
        }
        match *kind {
            "0" => {
                let (Ok(offset), Ok(magic)) = (offset.parse::<usize>(), hex::decode(magic)) else {
                    return false;
                };
                self.fixed.push((offset, magic, (*given).to_owned()));
                true
            }
            "1" if !offset.starts_with("EOF") => {
                let pattern = format!("{given}:0:{offset}:{magic}");
                let kept = self.head.ingest_file_type(&pattern);
                if *given == "CL_TYPE_HTML" {
                    self.html.ingest_file_type(&pattern);
                }
                kept
            }
            _ => false,
        }
    }

    pub fn build(&mut self) {
        self.head.build();
        self.html.build();
    }

    fn fixed_type(&self, bytes: &[u8]) -> Option<&str> {
        self.fixed
            .iter()
            .find(|(offset, magic, _)| {
                bytes
                    .get(*offset..)
                    .is_some_and(|rest| rest.starts_with(magic))
            })
            .map(|(.., given)| given.as_str())
    }

    pub fn classify(&self, bytes: &[u8], whole: bool) -> Typing {
        let head = &bytes[..bytes.len().min(TYPED_BYTES)];
        let retype = || self.head.scan(head, head.len() as u64, false).found;
        let html_anywhere = || {
            whole
                && self
                    .html
                    .scan(bytes, bytes.len() as u64, false)
                    .found
                    .is_some()
        };
        if let Some(given) = self.fixed_type(bytes) {
            let gif =
                matches!(given, "CL_TYPE_GIF" | "CL_TYPE_GRAPHICS") && bytes.starts_with(b"GIF");
            let html = gif
                && whole
                && match retype() {
                    Some(retyped) => retyped == "CL_TYPE_HTML",
                    None => html_anywhere(),
                };
            return Typing {
                mail: given == "CL_TYPE_MAIL",
                html,
                text: whole && given == "CL_TYPE_SCRIPT",
            };
        }
        if !super::textnorm::is_text(bytes) {
            return Typing::default();
        }
        match retype() {
            Some(retyped) => Typing {
                mail: retyped == "CL_TYPE_MAIL",
                html: whole && retyped == "CL_TYPE_HTML" && !bytes.starts_with(&[0xff, 0xfe]),
                text: false,
            },
            None if !whole => Typing::default(),
            None => {
                let page = html_anywhere();
                Typing {
                    mail: false,
                    html: page && !bytes.starts_with(&[0xff, 0xfe]),
                    text: !page,
                }
            }
        }
    }

    pub fn normalizes_as_text(&self, bytes: &[u8]) -> bool {
        self.classify(bytes, true).text
    }

    pub fn normalizes_as_html(&self, bytes: &[u8]) -> bool {
        self.classify(bytes, true).html
    }

    pub fn types_as_mail(&self, bytes: &[u8]) -> bool {
        self.classify(bytes, false).mail
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.fixed.len() + self.head.len()
    }
}

impl PatternSet {
    pub fn ingest_file_type(&mut self, line: &str) -> bool {
        let mut stats = PatternStats::default();
        self.ingest_weak(line, &mut stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_types(lines: &[&str]) -> FileTypes {
        let mut types = FileTypes::default();
        for line in lines {
            types.ingest(line);
        }
        types.build();
        types
    }

    const RULES: &[&str] = &[
        "0:0:4d5a:MS-EXE/DLL:CL_TYPE_ANY:CL_TYPE_MSEXE",
        "0:0:46726f6d3a20:Exim mail:CL_TYPE_ANY:CL_TYPE_MAIL",
        "0:0:5b616c69617365735d:mirc ini:CL_TYPE_ANY:CL_TYPE_SCRIPT",
        "0:0:4d4d:TIFF Big Endian:CL_TYPE_ANY:CL_TYPE_TIFF:122",
        "0:0:89504e47:PNG:CL_TYPE_ANY:CL_TYPE_GRAPHICS::121",
        "1:*:3c736372697074(3e|20|09|0a|0b|0c|0d|2f):HTML data:CL_TYPE_ANY:CL_TYPE_HTML",
        "1:*:3c68746d6c3e:HTML data:CL_TYPE_ANY:CL_TYPE_HTML",
        "1:0,1024:0a(46|66)726f6d3a20{-1024}0a(4d|6d)(49|69)(4d|6d)(45|65)2d(56|76)657273696f6e3a20:Mail file:CL_TYPE_ANY:CL_TYPE_MAIL",
        "1:EOF-512:6b6f6c79:DMG container file:CL_TYPE_ANY:CL_TYPE_DMG",
    ];

    #[test]
    fn rules_for_other_engines_and_from_the_end_are_left_out() {
        assert_eq!(file_types(RULES).len(), 7);
    }

    #[test]
    fn plain_text_and_scripts_are_normalized_and_other_types_are_not() {
        let types = file_types(RULES);
        assert!(types.normalizes_as_text(b"@echo off\r\nvssadmin delete shadows\r\n"));
        assert!(!types.normalizes_as_text(b"From: someone\r\nSubject: hello\r\n"));
        assert!(!types.normalizes_as_text(b"MZ is how this text begins"));
        assert!(!types.normalizes_as_text(b"MM is how this one does"));
        assert!(types.normalizes_as_text(b"[aliases]\n\x01\x02"));
        assert!(!types.normalizes_as_text(b"\x00\x01\x02 binary"));
    }

    #[test]
    fn html_anywhere_or_mail_headers_up_front_retype_text() {
        let types = file_types(RULES);
        let mut page = b"some text ".repeat(500);
        page.extend_from_slice(b"<script>alert(1)</script>");
        assert!(
            !types.normalizes_as_text(&page),
            "HTML past the first kilobyte"
        );
        assert!(!types.normalizes_as_text(b"x\nfrom: a\nmime-version: 1.0\n"));
        let mut late = b"plain text\n".repeat(200);
        late.extend_from_slice(b"\nfrom: a\nmime-version: 1.0\n");
        assert!(types.normalizes_as_text(&late));
    }

    #[test]
    fn without_any_rules_text_is_told_by_its_bytes_alone() {
        let types = FileTypes::default();
        assert!(types.normalizes_as_text(b"powershell -enc AAAA"));
        assert!(!types.normalizes_as_text(b"\x7fELF\x02\x01"));
    }
}
