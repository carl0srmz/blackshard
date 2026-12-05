use flate2::{Decompress, FlushDecompress, Status};
use memchr::memmem;
use std::borrow::Cow;

pub(crate) const LOCAL_SIGNATURE: &[u8] = b"PK\x03\x04";
const DESCRIPTOR_SIGNATURE: &[u8] = b"PK\x07\x08";
const FIXED_BYTES: usize = 30;
const NAME_BYTES_CHECKED: usize = 512;

pub(crate) const STORED: u16 = 0;
pub(crate) const DEFLATED: u16 = 8;
const OTHER_METHODS: [u16; 20] = [
    1, 2, 3, 4, 5, 6, 9, 10, 12, 14, 18, 19, 20, 93, 94, 95, 96, 97, 98, 99,
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct LocalHeader<'a> {
    pub flags: u16,
    pub method: u16,
    pub compressed: u64,
    pub size: u64,
    pub name: &'a [u8],
    pub data_start: usize,
}

impl LocalHeader<'_> {
    pub fn encrypted(&self) -> bool {
        self.flags & 1 != 0
    }

    pub fn streamed(&self) -> bool {
        self.flags & 8 != 0 && self.compressed == 0
    }
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

pub(crate) fn local_header(bytes: &[u8], at: usize) -> Option<LocalHeader<'_>> {
    let fixed = bytes.get(at..at.checked_add(FIXED_BYTES)?)?;
    if !fixed.starts_with(LOCAL_SIGNATURE) {
        return None;
    }
    let flags = le16(fixed, 6)?;
    let method = le16(fixed, 8)?;
    if method != STORED && method != DEFLATED && !OTHER_METHODS.contains(&method) {
        return None;
    }
    let name_length = usize::from(le16(fixed, 26)?);
    let extra_length = usize::from(le16(fixed, 28)?);
    if name_length == 0 {
        return None;
    }
    let name_start = at + FIXED_BYTES;
    let name = bytes.get(name_start..name_start + name_length)?;
    if name[..name_length.min(NAME_BYTES_CHECKED)].contains(&0) {
        return None;
    }
    let data_start = name_start + name_length + extra_length;
    let extra = bytes.get(name_start + name_length..data_start)?;
    let (size, compressed) = wide_sizes(extra, le32(fixed, 22)?, le32(fixed, 18)?);
    Some(LocalHeader {
        flags,
        method,
        compressed,
        size,
        name,
        data_start,
    })
}

fn wide_sizes(mut extra: &[u8], size: u32, compressed: u32) -> (u64, u64) {
    let narrow = (u64::from(size), u64::from(compressed));
    if size != u32::MAX && compressed != u32::MAX {
        return narrow;
    }
    while let (Some(id), Some(length)) = (le16(extra, 0), le16(extra, 2)) {
        let Some(field) = extra.get(4..4 + usize::from(length)) else {
            break;
        };
        if id == 1 {
            return match (le64(field, 0), le64(field, 8)) {
                (Some(first), Some(second)) => (first, second),
                (Some(only), None) if size == u32::MAX => (only, narrow.1),
                (Some(only), None) => (narrow.0, only),
                _ => narrow,
            };
        }
        extra = &extra[4 + usize::from(length)..];
    }
    narrow
}

pub(crate) fn descriptor_follows(bytes: &[u8], data_start: usize, length: usize) -> bool {
    let Some(mut at) = data_start.checked_add(length) else {
        return false;
    };
    if bytes
        .get(at..)
        .is_some_and(|rest| rest.starts_with(DESCRIPTOR_SIGNATURE))
    {
        at += DESCRIPTOR_SIGNATURE.len();
    }
    let length = length as u64;
    let narrow = |offset| le32(bytes, at + offset).map(u64::from) == Some(length);
    let wide = |offset| le64(bytes, at + offset) == Some(length);
    (narrow(4) && narrow(8)) || (wide(4) && wide(12))
}

pub(crate) fn stored_extent(bytes: &[u8], data_start: usize, limit: usize) -> Option<usize> {
    let rest = bytes.get(data_start..)?;
    let window = &rest[..rest
        .len()
        .min(limit.saturating_add(DESCRIPTOR_SIGNATURE.len()))];
    memmem::find_iter(window, DESCRIPTOR_SIGNATURE)
        .find(|&length| descriptor_follows(bytes, data_start, length))
}

pub(crate) enum Extraction<'a> {
    Content {
        contents: Cow<'a, [u8]>,
        consumed: usize,
        whole: bool,
    },
    TooLarge {
        consumed: usize,
    },
}

pub(crate) fn extract(method: u16, data: &[u8], limit: usize, expected: u64) -> Extraction<'_> {
    if method == STORED {
        return if data.len() > limit {
            Extraction::TooLarge {
                consumed: data.len(),
            }
        } else {
            Extraction::Content {
                contents: Cow::Borrowed(data),
                consumed: data.len(),
                whole: true,
            }
        };
    }
    let expected = usize::try_from(expected).unwrap_or(usize::MAX);
    let first = if expected == 0 {
        data.len().saturating_mul(2).min(4096)
    } else {
        expected
    };
    let mut contents = Vec::with_capacity(first.min(limit).saturating_add(1));
    let mut decoder = Decompress::new(false);
    loop {
        if contents.len() == contents.capacity() {
            let more = contents.len().max(4096).min(limit + 1 - contents.len());
            contents.reserve_exact(more);
        }
        let consumed = decoder.total_in() as usize;
        let produced = decoder.total_out();
        let status =
            decoder.decompress_vec(&data[consumed..], &mut contents, FlushDecompress::None);
        let consumed_now = decoder.total_in() as usize;
        if contents.len() > limit {
            return Extraction::TooLarge {
                consumed: consumed_now,
            };
        }
        let whole = match status {
            Ok(Status::StreamEnd) => true,
            Ok(_)
                if consumed_now != consumed
                    || decoder.total_out() != produced
                    || contents.len() == contents.capacity() =>
            {
                continue
            }
            Ok(_) | Err(_) => false,
        };
        return Extraction::Content {
            contents: Cow::Owned(contents),
            consumed: consumed_now,
            whole,
        };
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum Outcome {
    Read {
        consumed: usize,
        length: usize,
        whole: bool,
    },
    Oversized {
        consumed: usize,
    },
    Left,
    Encrypted,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Listed {
    pub method: Option<u16>,
    pub compressed: u64,
    pub size: u64,
    pub outcome: Outcome,
}

impl Listed {
    pub fn answers(&self, bytes: &[u8], header: &LocalHeader<'_>) -> Option<usize> {
        let end = |length: u64| {
            let room = bytes.len() - header.data_start;
            header.data_start + usize::try_from(length).map_or(room, |length| length.min(room))
        };
        if header.encrypted() {
            return matches!(self.outcome, Outcome::Encrypted).then(|| end(self.compressed));
        }
        if self.method != Some(header.method) {
            return None;
        }
        let same_sizes =
            !header.streamed() && header.compressed == self.compressed && header.size == self.size;
        match self.outcome {
            Outcome::Read {
                consumed,
                length,
                whole,
            } => {
                let identical = if !whole {
                    same_sizes
                } else if header.method == DEFLATED {
                    header.streamed() || header.compressed >= consumed as u64
                } else if header.streamed() {
                    descriptor_follows(bytes, header.data_start, length)
                } else {
                    header.compressed == length as u64
                };
                identical.then(|| end(consumed as u64))
            }
            Outcome::Oversized { consumed } => (same_sizes
                || header.method == DEFLATED
                    && (header.streamed() || header.compressed >= consumed as u64))
                .then(|| end(consumed as u64)),
            Outcome::Left => same_sizes.then(|| end(self.compressed)),
            Outcome::Encrypted => None,
        }
    }
}
