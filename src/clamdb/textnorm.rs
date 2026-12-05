#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Skip,
    Space,
    Lower,
    Copy,
}

const fn action(byte: u8) -> Action {
    match byte {
        0x09..=0x0d | 0x20 => Action::Space,
        0x00..=0x1f | 0x80..=0xff => Action::Skip,
        b'A'..=b'Z' => Action::Lower,
        _ => Action::Copy,
    }
}

pub fn normalize(bytes: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(bytes.len());
    let mut space_written = false;
    for &byte in bytes {
        match action(byte) {
            Action::Skip => {}
            Action::Space => {
                if !space_written {
                    normalized.push(b' ');
                }
                space_written = true;
            }
            Action::Lower => {
                space_written = false;
                normalized.push(byte + 32);
            }
            Action::Copy => {
                space_written = false;
                normalized.push(byte);
            }
        }
    }
    normalized
}

const TYPED_BYTES: usize = 1024;

pub fn is_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(TYPED_BYTES)];
    if head.is_empty() {
        return false;
    }
    let never_in_text =
        |byte: &u8| matches!(byte, 0x00..=0x06 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f);
    !head.iter().any(never_in_text)
        || head.starts_with(&[0xff, 0xfe])
        || head.starts_with(&[0xfe, 0xff])
}

pub const MAX_NORMALIZED_FILE: u64 = 5 << 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_lowercased_with_whitespace_runs_collapsed_and_control_bytes_dropped() {
        assert_eq!(normalize(b"Hello\tWORLD"), b"hello world");
        assert_eq!(normalize(b"a \0 b"), b"a b");
        assert_eq!(normalize(b"a\x01b"), b"ab");
        assert_eq!(normalize(b"a\x01 b"), b"a b");
        assert_eq!(normalize(b"\r\n  Set-Content \r\n"), b" set-content ");
        assert_eq!(normalize("Ünïcode".as_bytes()), b"ncode");
        assert_eq!(normalize(b"[x]{y}~\x7f"), b"[x]{y}~\x7f");
        let wide: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("IEX (New-Object)".bytes().flat_map(|byte| [byte, 0]))
            .collect();
        assert_eq!(normalize(&wide), b"iex (new-object)");
    }

    #[test]
    fn every_byte_is_handled_as_textnorm_c_handles_it() {
        let rows = [
            "SSSSSSSSSWWWWWSS",
            "SSSSSSSSSSSSSSSS",
            "WCCCCCCCCCCCCCCC",
            "CCCCCCCCCCCCCCCC",
            "CAAAAAAAAAAAAAAA",
            "AAAAAAAAAAACCCCC",
            "CCCCCCCCCCCCCCCC",
            "CCCCCCCCCCCCCCCC",
        ];
        for byte in 0..=255u8 {
            let expected = match rows.get(usize::from(byte >> 4)) {
                Some(row) => row.as_bytes()[usize::from(byte & 15)],
                None => b'S',
            };
            let actual = match action(byte) {
                Action::Skip => b'S',
                Action::Space => b'W',
                Action::Lower => b'A',
                Action::Copy => b'C',
            };
            assert_eq!(actual, expected, "byte {byte:#04x}");
        }
    }

    #[test]
    fn text_is_told_by_its_first_kilobyte() {
        assert!(is_text(b"@echo off\r\nstart calc.exe\r\n"));
        assert!(is_text("caf\u{e9} au lait".as_bytes()));
        assert!(!is_text(b"MZ\x90\x00\x03\x00"));
        assert!(!is_text(b""));
        let mut late = vec![b'a'; 1500];
        late[1200] = 0;
        assert!(is_text(&late));
        late[1000] = 0;
        assert!(!is_text(&late));
        assert!(is_text(&[0xff, 0xfe, b'h', 0, b'i', 0]));
    }
}
