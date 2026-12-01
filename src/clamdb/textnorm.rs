//! ClamAV's text normalization, for the signatures written against it (target type 7, "ASCII
//! text, normalized").
//!
//! ClamAV types a file as text from its first kilobyte, and when it is (and is not HTML), it
//! normalizes the whole file and matches both these signatures and the ones for any file against
//! the result. The rules here follow `libclamav/textnorm.c`, `textdet.c` and `scanners.c`
//! (`cli_scanscript`) exactly:
//!
//! - Letters A to Z are lowercased.
//! - A run of whitespace (tab, line feed, vertical tab, form feed, carriage return, space) becomes
//!   one space, a leading run included.
//! - Every other control byte (NUL among them) and every byte from 0x80 up is dropped, without
//!   ending a run of whitespace: `"a \0 b"` becomes `"a b"`.
//! - Everything else is copied.
//!
//! ClamAV normalizes in pages and restarts the whitespace state at each flush of its buffer; the
//! one buffer here never flushes, which only matters where a run of whitespace straddles a flush.

/// What normalization does with each byte: `Skip`, `Space` (whitespace), `Lower` (an uppercase
/// letter) or `Copy`.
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

/// `bytes` normalized as ClamAV normalizes text.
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

/// How much of a file ClamAV looks at to tell its type.
const TYPED_BYTES: usize = 1024;

/// Whether ClamAV takes `bytes` for text by their first kilobyte: ASCII text (`td_isascii`), whose
/// first kilobyte has no byte that never occurs in text, or UTF-16 text with a byte order mark.
/// UTF-16 without one, which ClamAV also guesses at, is not.
pub fn is_text(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(TYPED_BYTES)];
    if head.is_empty() {
        return false;
    }
    // Bytes `td_isascii` calls F, "never in text": most control characters, NUL and DEL.
    let never_in_text =
        |byte: &u8| matches!(byte, 0x00..=0x06 | 0x0b | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f);
    !head.iter().any(never_in_text)
        || head.starts_with(&[0xff, 0xfe])
        || head.starts_with(&[0xfe, 0xff])
}

/// The largest file ClamAV normalizes (`MaxScriptNormalize`, 5 MB by default). It is measured
/// before normalization.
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
        // A leading run is one space, and so is a trailing one.
        assert_eq!(normalize(b"\r\n  Set-Content \r\n"), b" set-content ");
        // Bytes from 0x80 up are dropped; DEL and punctuation are kept.
        assert_eq!(normalize("Ünïcode".as_bytes()), b"ncode");
        assert_eq!(normalize(b"[x]{y}~\x7f"), b"[x]{y}~\x7f");
        // UTF-16 text loses its zeros and byte order mark: it reads as the ASCII it spells.
        let wide: Vec<u8> = [0xff, 0xfe]
            .into_iter()
            .chain("IEX (New-Object)".bytes().flat_map(|byte| [byte, 0]))
            .collect();
        assert_eq!(normalize(&wide), b"iex (new-object)");
    }

    #[test]
    fn every_byte_is_handled_as_textnorm_c_handles_it() {
        // The table from libclamav/textnorm.c, row by row: S skip, W whitespace, A add 32, C copy.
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
        // A NUL past the first kilobyte does not count.
        let mut late = vec![b'a'; 1500];
        late[1200] = 0;
        assert!(is_text(&late));
        late[1000] = 0;
        assert!(!is_text(&late));
        assert!(is_text(&[0xff, 0xfe, b'h', 0, b'i', 0]));
    }
}
