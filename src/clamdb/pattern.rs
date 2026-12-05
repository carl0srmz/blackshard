//! ClamAV body signatures (`.ndb`): byte patterns that match inside a file.
//!
//! A line is `Name:TargetType:Offset:HexSignature`. The hex signature is a run of bytes with
//! wildcards between them. Hash signatures identify one exact file; these identify a family,
//! because the bytes that make a malware family what it is survive repacking and small edits.
//!
//! What is understood: target types any, PE, OLE2, ELF, PDF and Mach-O; offsets `*`, absolute, and
//! `EOF-n`, `EP+n`/`EP-n` and `Sx+n`/`SL+n` (relative to the entry point or a PE section), each
//! optionally followed by `,shift`; bytes, `??` for any byte, `a?` and `?a` for a byte by one
//! nibble, `*` for any run of bytes, `{n}`, `{n-m}`, `{-m}` and `{n-}` for a run of bounded
//! length, alternatives `(aa|bbcc|d?)` and negated ones `!(aa|bb)`, and a lone byte up to 32
//! bytes beside a part of a signature, `aa[n-m]` and `[n-m]aa`. In `.ldb` pieces the modifiers
//! `i`, `a` and `f` are understood too, and `w` on plain byte runs. Anything else (boundary
//! classes, regular expressions, normalized text targets) is counted and skipped, never guessed
//! at.
//!
//! Matching is two stage. Every signature contributes its least predictable run of fixed bytes,
//! its anchor, to a cache-sized prefilter for each kind of file that finds candidates in a single
//! pass; only a candidate is checked against the whole signature. A long file is cut into chunks
//! searched on several threads at once, with the same result as one pass. A signature with no
//! fixed run of at least [`MIN_ANCHOR`] bytes, or fewer than [`MIN_FIXED_BYTES`] fixed bytes in
//! all, is too weak to convict on and is skipped.

use super::logical::Expr;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// The shortest fixed run a signature may be found by.
const MIN_ANCHOR: usize = 4;
/// Fewer fixed bytes in all than this is too likely to occur in a clean file.
const MIN_FIXED_BYTES: usize = 8;
/// How far a `*` is followed before giving up.
const MAX_UNBOUNDED_GAP: usize = 1 << 20;
/// The most work checking one candidate may cost: bytes compared, places a gap is tried at, and
/// bytes searched for what follows a gap. A signature that cannot be confirmed within it is a
/// miss at that candidate, never a hang, and costs every other candidate nothing.
const MAX_VERIFY_STEPS: usize = 4 << 20;
const MAX_SIGNATURE_BYTES: usize = 4096;
/// A logical signature joins weak pieces, so what its expression needs in all must be about as
/// strong as one stand-alone body signature twice over.
const MIN_LOGICAL_FIXED_BYTES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Target {
    Any,
    Pe,
    Ole2,
    Elf,
    Pdf,
    /// A Mach-O program or library for one architecture, 32 or 64-bit, either byte order.
    MachO,
    /// An image: BMP, GIF, PNG, JPEG, JPEG 2000 or TIFF, as ClamAV's file type magic tells them.
    Graphics,
    /// A compiled Java class.
    Java,
    /// Text as ClamAV normalizes it (see `textnorm`): never a file's own bytes.
    Text,
    /// A page as ClamAV normalizes HTML (see `htmlnorm`): never a file's own bytes either.
    Html,
    /// A mail message, as ClamAV's file type magic tells one (see `filetypes`): its own bytes.
    Mail,
}

impl Target {
    const ALL: [Target; 11] = [
        Self::Any,
        Self::Pe,
        Self::Ole2,
        Self::Elf,
        Self::Pdf,
        Self::MachO,
        Self::Graphics,
        Self::Java,
        Self::Text,
        Self::Html,
        Self::Mail,
    ];

    fn index(self) -> usize {
        match self {
            Self::Any => 0,
            Self::Pe => 1,
            Self::Ole2 => 2,
            Self::Elf => 3,
            Self::Pdf => 4,
            Self::MachO => 5,
            Self::Graphics => 6,
            Self::Java => 7,
            Self::Text => 8,
            Self::Html => 9,
            Self::Mail => 10,
        }
    }

    /// A target by its number in a signature line, where this matcher understands it.
    fn from_number(number: &str) -> Option<Self> {
        Some(match number {
            "0" => Self::Any,
            "1" => Self::Pe,
            "2" => Self::Ole2,
            "3" => Self::Html,
            "4" => Self::Mail,
            "5" => Self::Graphics,
            "6" => Self::Elf,
            "7" => Self::Text,
            "9" => Self::MachO,
            "10" => Self::Pdf,
            "12" => Self::Java,
            _ => return None,
        })
    }

    fn applies_to(self, text: &[u8]) -> bool {
        match self {
            Self::Any => true,
            Self::Pe => text.starts_with(b"MZ"),
            Self::Ole2 => text.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]),
            Self::Elf => text.starts_with(b"\x7fELF"),
            Self::Pdf => text[..text.len().min(1024)]
                .windows(4)
                .any(|window| window == b"%PDF"),
            Self::MachO => text.get(..4).is_some_and(|magic| {
                matches!(
                    magic,
                    [0xfe, 0xed, 0xfa, 0xce | 0xcf] | [0xce | 0xcf, 0xfa, 0xed, 0xfe]
                )
            }),
            // The magic of ClamAV's file types for images (daily.ftm), which its graphics
            // signatures are matched against.
            Self::Graphics => [
                &b"BM"[..],
                b"GIF",
                b"\x89PNG",
                b"\xff\xd8\xff",
                b"II*\0",
                b"MM",
                b"\0\0\0\x0cjP  \r\n\x87\n",
            ]
            .iter()
            .any(|magic| text.starts_with(magic)),
            // A Mach-O universal binary begins the same way, with a small count of
            // architectures where a class has its version.
            Self::Java => text.get(..8).is_some_and(|head| {
                head.starts_with(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0])
                    && matches!(head[7], 0x20..=0x3f)
            }),
            // Mail is told by the database's file type magic, which the caller holds.
            Self::Text | Self::Html | Self::Mail => false,
        }
    }
}

/// Where a signature may start: at `base`, or up to `shift` bytes after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Offset {
    base: Base,
    shift: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Base {
    Anywhere,
    Absolute(u32),
    /// This many bytes before the end of the file.
    FromEnd(u32),
    /// Relative to the entry point's position in the file.
    EntryPoint(i32),
    /// This many bytes into section `index` (the last one when `None`).
    Section {
        index: Option<u16>,
        delta: u32,
    },
}

/// Where the parts of a PE sit in the file, found only when a signature needs them.
#[derive(Debug, Clone, Default)]
struct PeLayout {
    entry_point: Option<usize>,
    sections: Vec<usize>,
    /// How many sections the header declares, of which at most 96 are read.
    section_count: Option<u16>,
}

impl PeLayout {
    fn read(text: &[u8]) -> Self {
        let u16_at = |at: usize| -> Option<usize> {
            Some(u16::from_le_bytes(text.get(at..at + 2)?.try_into().ok()?) as usize)
        };
        let u32_at = |at: usize| -> Option<usize> {
            Some(u32::from_le_bytes(text.get(at..at + 4)?.try_into().ok()?) as usize)
        };
        let parse = || -> Option<Self> {
            let header = u32_at(0x3c)?;
            if text.get(header..header + 4)? != b"PE\0\0" {
                return None;
            }
            let declared = u16_at(header + 6)?;
            let section_count = declared.min(96);
            let optional_size = u16_at(header + 20)?;
            let optional = header + 24;
            let entry_rva = u32_at(optional + 16)?;
            let table = optional + optional_size;
            let mut sections = Vec::new();
            let mut entry_point = None;
            for index in 0..section_count {
                let at = table + index * 40;
                let virtual_size = u32_at(at + 8)?;
                let virtual_address = u32_at(at + 12)?;
                let raw_size = u32_at(at + 16)?;
                let raw_pointer = u32_at(at + 20)?;
                sections.push(raw_pointer);
                let span = virtual_size.max(raw_size);
                if entry_point.is_none()
                    && entry_rva >= virtual_address
                    && entry_rva < virtual_address.saturating_add(span)
                {
                    entry_point = Some(raw_pointer + (entry_rva - virtual_address));
                }
            }
            Some(Self {
                entry_point,
                sections,
                section_count: Some(declared as u16),
            })
        };
        parse().unwrap_or_default()
    }

    /// The first position `base` allows, if this file has what it is relative to.
    fn resolve(&self, base: Base, file_len: usize) -> Option<usize> {
        match base {
            Base::Anywhere => Some(0),
            Base::Absolute(position) => Some(position as usize),
            Base::FromEnd(distance) => file_len.checked_sub(distance as usize),
            Base::EntryPoint(delta) => self.entry_point?.checked_add_signed(delta as isize),
            Base::Section { index, delta } => {
                let start = match index {
                    Some(index) => *self.sections.get(usize::from(index))?,
                    None => *self.sections.last()?,
                };
                start.checked_add(delta as usize)
            }
        }
    }
}

/// One byte of a pattern: a byte of text matches when `text & mask == value`. A mask of `0xff` is
/// a fixed byte, `0` is `??`, and `0xf0` or `0x0f` a nibble (`a?`, `?a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Unit {
    value: u8,
    mask: u8,
}

impl Unit {
    const ANY: Self = Self { value: 0, mask: 0 };

    fn fixed(value: u8) -> Self {
        Self { value, mask: 0xff }
    }

    /// The byte, if this is a fixed one.
    fn byte(self) -> Option<u8> {
        (self.mask == 0xff).then_some(self.value)
    }
}

/// A part of a signature as it is parsed, before it is stored in a [`Pool`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum DraftPart {
    /// Bytes to match, some of them wildcards or nibbles.
    Bytes(Box<[Unit]>),
    /// A run of `min` to `max` (or unbounded) arbitrary bytes.
    Gap { min: usize, max: Option<usize> },
    /// `(aa|bbcc|d?)`: any one of several runs of bytes, which may differ in length. With
    /// `negated`, `!(aa|bb)`: a run as long as each of them (they are all fixed and alike in
    /// length) that is none of them.
    Choice {
        alternatives: Box<[Box<[Unit]>]>,
        negated: bool,
    },
    /// `aa[n-m]` before the first bytes of a part of a signature, or `[n-m]aa` after its last:
    /// the byte `byte` must stand `min` to `max` bytes before (or after) where the signature is
    /// at that point, but is not itself part of the match, so it moves neither the match's
    /// start, which an offset is checked against, nor its end.
    Near {
        byte: u8,
        min: u8,
        max: u8,
        after: bool,
    },
}

/// A signature as it is parsed. Each is stored as a [`Signature`] at once, and the draft dropped.
#[derive(Debug, Clone)]
struct Draft {
    name: Box<str>,
    target: Target,
    offset: Offset,
    parts: Box<[DraftPart]>,
    /// Which part holds the anchor, and where in that part it begins.
    anchor_part: usize,
    anchor_start: usize,
    anchor_len: usize,
    /// A piece of logical signatures rather than a signature of its own: its matches are only
    /// counted, and the logical signatures that use it are judged once the scan is over.
    piece: bool,
    /// ASCII letters match in either case (`::i`).
    fold: bool,
    /// The match must not touch a letter or digit on either side (`::f`).
    fullword: bool,
    /// Not searched for by an anchor. A piece so is counted only once the scan is over, where its
    /// logical signature is in question (see [`count_deferred`]); a body signature so is tied to
    /// a place, and checked there once the scan is over (see [`PatternSet::placed`]). Its anchor
    /// fields name its probe instead: the run of fixed bytes looked for, or, for one tied to a
    /// place, its first part.
    deferred: bool,
}

/// A stored part of a signature: its bytes are in the set's [`Pool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// `len` bytes at `start` in the pool. With `wild`, as many more follow them: a mask, where
    /// a byte of text matches if `text & mask` is the byte (0 where any byte will do).
    Bytes { start: u32, len: u16, wild: bool },
    /// A run of `min` to `max` arbitrary bytes; a `max` of `u32::MAX` is unbounded.
    Gap { min: u32, max: u32 },
    /// `count` alternatives at `start` in the pool, each as its length, its bytes and its mask;
    /// see [`DraftPart::Choice`].
    Choice {
        start: u32,
        count: u16,
        negated: bool,
    },
    /// See [`DraftPart::Near`].
    Near {
        byte: u8,
        min: u8,
        max: u8,
        after: bool,
    },
}

/// A body signature, or a piece of logical ones, as it is kept: 44 bytes, its parts, bytes and
/// name in the set's [`Pool`]. Kept whole, with a `Box` for its parts and another for each run of
/// bytes, a million of them cost 96 bytes and two or three allocations each, and two bytes for
/// every byte to match.
#[derive(Debug, Clone, Copy)]
struct Signature {
    /// `(start, length)` in the pool's names; empty for a piece.
    name: (u32, u16),
    /// `(first, count)` in the pool's parts.
    parts: (u32, u16),
    offset: Offset,
    /// Which part holds the anchor, and where in that part it begins.
    anchor_part: u16,
    anchor_start: u16,
    anchor_len: u8,
    target: Target,
    /// A piece of logical signatures rather than a signature of its own: its matches are only
    /// counted, and the logical signatures that use it are judged once the scan is over.
    piece: bool,
    /// ASCII letters match in either case (`::i`).
    fold: bool,
    /// The match must not touch a letter or digit on either side (`::f`).
    fullword: bool,
    /// See [`Draft::deferred`].
    deferred: bool,
    /// A piece every logical signature using it needs the file to have come out of a container
    /// (`Container:`): its anchor is not checked in a file that did not, where none of them can
    /// hold. Set when the set is built.
    contained: bool,
}

/// Where every signature of a set keeps its parts, bytes and name, end to end, so a million
/// signatures cost a few allocations rather than millions.
#[derive(Debug, Clone, Default)]
struct Pool {
    bytes: Vec<u8>,
    parts: Vec<Part>,
    names: String,
}

fn pool_index(length: usize) -> u32 {
    u32::try_from(length).expect("a signature pool stays under 4 GiB")
}

impl Pool {
    fn parts(&self, (first, count): (u32, u16)) -> &[Part] {
        &self.parts[first as usize..first as usize + usize::from(count)]
    }

    fn name(&self, (start, length): (u32, u16)) -> &str {
        &self.names[start as usize..start as usize + usize::from(length)]
    }

    /// The bytes of a [`Part::Bytes`], and its mask when it has wildcards.
    fn bytes_of(&self, start: u32, len: u16, wild: bool) -> (&[u8], Option<&[u8]>) {
        let (start, len) = (start as usize, usize::from(len));
        let values = &self.bytes[start..start + len];
        (
            values,
            wild.then(|| &self.bytes[start + len..start + 2 * len]),
        )
    }

    /// Everything a [`Part::Bytes`] holds, mask included, for comparing and hashing.
    fn raw(&self, start: u32, len: u16, wild: bool) -> &[u8] {
        let width = usize::from(len) * (1 + usize::from(wild));
        &self.bytes[start as usize..start as usize + width]
    }

    /// The alternatives of a [`Part::Choice`], each as its bytes and its mask.
    fn alternatives(&self, start: u32, count: u16) -> impl Iterator<Item = (&[u8], &[u8])> {
        let mut at = start as usize;
        (0..count).map(move |_| {
            let len = usize::from(self.bytes[at]);
            let values = &self.bytes[at + 1..at + 1 + len];
            let mask = &self.bytes[at + 1 + len..at + 1 + 2 * len];
            at += 1 + 2 * len;
            (values, mask)
        })
    }

    /// Everything a [`Part::Choice`] holds, for copying, comparing and hashing.
    fn choice_raw(&self, start: u32, count: u16) -> &[u8] {
        let width: usize = self
            .alternatives(start, count)
            .map(|(values, _)| 1 + 2 * values.len())
            .sum();
        &self.bytes[start as usize..start as usize + width]
    }

    /// Everything a part holds, its pooled bytes included, for comparing and hashing.
    fn part_raw(&self, part: Part) -> (Part, &[u8]) {
        match part {
            Part::Bytes { start, len, wild } => (
                Part::Bytes {
                    start: 0,
                    len,
                    wild,
                },
                self.raw(start, len, wild),
            ),
            Part::Choice {
                start,
                count,
                negated,
            } => (
                Part::Choice {
                    start: 0,
                    count,
                    negated,
                },
                self.choice_raw(start, count),
            ),
            other => (other, &[]),
        }
    }

    fn store_name(&mut self, name: &str) -> (u32, u16) {
        // A name longer than 64 KiB is cut at a character boundary; ClamAV's are under 100 bytes.
        let mut length = name.len().min(usize::from(u16::MAX));
        while !name.is_char_boundary(length) {
            length -= 1;
        }
        let start = pool_index(self.names.len());
        self.names.push_str(&name[..length]);
        (start, length as u16)
    }

    fn store(&mut self, draft: &Draft) -> Signature {
        let first = pool_index(self.parts.len());
        for part in draft.parts.iter() {
            let stored = match part {
                DraftPart::Bytes(bytes) => {
                    let start = pool_index(self.bytes.len());
                    self.bytes.extend(bytes.iter().map(|unit| unit.value));
                    let wild = bytes.iter().any(|unit| unit.mask != 0xff);
                    if wild {
                        self.bytes.extend(bytes.iter().map(|unit| unit.mask));
                    }
                    Part::Bytes {
                        start,
                        len: u16::try_from(bytes.len()).expect("parts are under 64 KiB"),
                        wild,
                    }
                }
                DraftPart::Choice {
                    alternatives,
                    negated,
                } => {
                    let start = pool_index(self.bytes.len());
                    for alternative in alternatives.iter() {
                        self.bytes
                            .push(u8::try_from(alternative.len()).expect("alternatives are short"));
                        self.bytes.extend(alternative.iter().map(|unit| unit.value));
                        self.bytes.extend(alternative.iter().map(|unit| unit.mask));
                    }
                    Part::Choice {
                        start,
                        count: u16::try_from(alternatives.len()).expect("choices are short"),
                        negated: *negated,
                    }
                }
                DraftPart::Near {
                    byte,
                    min,
                    max,
                    after,
                } => Part::Near {
                    byte: *byte,
                    min: *min,
                    max: *max,
                    after: *after,
                },
                // Gaps are only ever searched up to MAX_UNBOUNDED_GAP, so clamping changes nothing.
                DraftPart::Gap { min, max } => Part::Gap {
                    min: u32::try_from(*min).unwrap_or(u32::MAX),
                    max: max.map_or(u32::MAX, |max| {
                        u32::try_from(max).unwrap_or(u32::MAX - 1).min(u32::MAX - 1)
                    }),
                },
            };
            self.parts.push(stored);
        }
        Signature {
            name: self.store_name(&draft.name),
            parts: (
                first,
                u16::try_from(draft.parts.len()).expect("signatures have under 64 Ki parts"),
            ),
            offset: draft.offset,
            anchor_part: draft.anchor_part as u16,
            anchor_start: draft.anchor_start as u16,
            anchor_len: draft.anchor_len as u8,
            target: draft.target,
            piece: draft.piece,
            fold: draft.fold,
            fullword: draft.fullword,
            deferred: draft.deferred,
            contained: false,
        }
    }

    /// Copies `signature`, whose parts are in `from`, into this pool.
    fn adopt(&mut self, from: &Pool, signature: &Signature) -> Signature {
        let first = pool_index(self.parts.len());
        for part in from.parts(signature.parts) {
            let copied = match *part {
                Part::Bytes { start, len, wild } => {
                    let moved = pool_index(self.bytes.len());
                    self.bytes.extend_from_slice(from.raw(start, len, wild));
                    Part::Bytes {
                        start: moved,
                        len,
                        wild,
                    }
                }
                Part::Choice {
                    start,
                    count,
                    negated,
                } => {
                    let moved = pool_index(self.bytes.len());
                    self.bytes.extend_from_slice(from.choice_raw(start, count));
                    Part::Choice {
                        start: moved,
                        count,
                        negated,
                    }
                }
                other => other,
            };
            self.parts.push(copied);
        }
        Signature {
            name: self.store_name(from.name(signature.name)),
            parts: (first, signature.parts.1),
            ..*signature
        }
    }

    /// The bytes a signature's anchor is found by.
    fn anchor(&self, signature: &Signature) -> &[u8] {
        let Part::Bytes { start, len, wild } =
            self.parts(signature.parts)[usize::from(signature.anchor_part)]
        else {
            unreachable!("the anchor is always inside a byte part");
        };
        let (values, mask) = self.bytes_of(start, len, wild);
        let from = usize::from(signature.anchor_start);
        let to = from + usize::from(signature.anchor_len);
        let fixed = mask.map_or(to - from, |mask| {
            mask[from..to]
                .iter()
                .take_while(|mask| **mask == 0xff)
                .count()
        });
        &values[from..from + fixed]
    }

    fn shrink_to_fit(&mut self) {
        self.bytes.shrink_to_fit();
        self.parts.shrink_to_fit();
        self.names.shrink_to_fit();
    }
}

/// A `.ldb` signature: sub-signatures and the expression over how often each matched.
#[derive(Debug, Clone)]
struct Logical {
    /// In the set's pool.
    name: (u32, u16),
    conditions: Conditions,
    expression: Expr,
    /// Its PCRE sub-signatures, judged once the pieces they are triggered by are counted.
    pcre: Box<[Pcre]>,
    /// Number of sub-signatures, which the expression numbers.
    slots: u8,
    /// `(first, count)` in the set's `piece_refs` and `piece_slots`: the pieces that stand for
    /// the sub-signatures, and for each the sub-signature it is. A sub-signature written for
    /// both ascii and wide text has two pieces.
    pieces: (u32, u16),
    /// Judged in every file that comes out of its container, for want of a piece to find it by.
    unanchored: bool,
}

/// A `.ldb` line parsed, its pieces still drafts.
struct LogicalDraft<'a> {
    name: &'a str,
    conditions: Conditions,
    expression: Expr,
    slots: usize,
    pieces: Vec<(u8, Draft)>,
    pcre: Vec<Pcre>,
    unanchored: bool,
}

/// A hash of what identifies a piece, so a piece shared by many logical signatures is kept, found
/// and counted once. Computed while lines are parsed, in parallel; two pieces whose hashes collide
/// are compared before they are shared, and kept apart if they differ.
fn piece_key(pool: &Pool, signature: &Signature) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::hash::DefaultHasher::new();
    (
        signature.target,
        signature.offset,
        signature.fold,
        signature.fullword,
        signature.deferred,
    )
        .hash(&mut hasher);
    for part in pool.parts(signature.parts) {
        let (shape, raw) = pool.part_raw(*part);
        match shape {
            Part::Bytes { len, wild, .. } => (0u8, len, wild).hash(&mut hasher),
            Part::Gap { min, max } => (1u8, min, max).hash(&mut hasher),
            Part::Choice { count, negated, .. } => (2u8, count, negated).hash(&mut hasher),
            Part::Near {
                byte,
                min,
                max,
                after,
            } => (3u8, byte, min, max, after).hash(&mut hasher),
        }
        raw.hash(&mut hasher);
    }
    hasher.finish()
}

fn same_piece(left_pool: &Pool, left: &Signature, right_pool: &Pool, right: &Signature) -> bool {
    left.target == right.target
        && left.offset == right.offset
        && left.fold == right.fold
        && left.fullword == right.fullword
        && left.deferred == right.deferred
        && left.parts.1 == right.parts.1
        && left_pool
            .parts(left.parts)
            .iter()
            .zip(right_pool.parts(right.parts))
            .all(|(mine, theirs)| left_pool.part_raw(*mine) == right_pool.part_raw(*theirs))
}

/// A `.ldb` line that has been parsed but not yet added to a set, which shares its pieces.
struct PendingLogical {
    /// In the pool of the [`ParsedLines`] that holds it.
    name: (u32, u16),
    conditions: Conditions,
    expression: Expr,
    slots: u8,
    /// Each piece, the sub-signature it stands for, and its [`piece_key`].
    pieces: Vec<(u8, Signature, u64)>,
    pcre: Vec<Pcre>,
    unanchored: bool,
}

/// Signature lines parsed apart from any set, so the lines of a database file can be parsed on
/// several threads at once and then added in order with [`PatternSet::add`].
#[derive(Default)]
pub struct ParsedLines {
    pool: Pool,
    signatures: Vec<Signature>,
    logicals: Vec<PendingLogical>,
    pub stats: PatternStats,
}

impl ParsedLines {
    /// Reads one `.ndb` line. Returns whether it was kept, and counts why not.
    pub fn read_body(&mut self, line: &str) -> bool {
        match parse_line(line) {
            Parsed::Kept(draft) => {
                let signature = self.pool.store(&draft);
                self.signatures.push(signature);
                self.stats.loaded += 1;
                true
            }
            Parsed::TooWeak => match expanded_line(line) {
                Some(variants) => {
                    for draft in &variants {
                        let signature = self.pool.store(draft);
                        self.signatures.push(signature);
                    }
                    self.stats.loaded += 1;
                    true
                }
                None => {
                    self.stats.reject(Parsed::TooWeak);
                    false
                }
            },
            other => {
                self.stats.reject(other);
                false
            }
        }
    }

    /// Reads one `.ldb` line: `Name;TargetBlock;Expression;Sub0;Sub1;...`. A signature with any
    /// piece this matcher cannot model is dropped whole, because the expression cannot be judged
    /// without all of them.
    pub fn read_logical(&mut self, line: &str) -> bool {
        match parse_logical(line) {
            Ok(draft) => {
                let pieces = draft
                    .pieces
                    .iter()
                    .map(|(slot, piece)| {
                        let mut signature = self.pool.store(piece);
                        signature.piece = true;
                        let key = piece_key(&self.pool, &signature);
                        (*slot, signature, key)
                    })
                    .collect();
                let name = self.pool.store_name(draft.name);
                self.logicals.push(PendingLogical {
                    name,
                    conditions: draft.conditions,
                    expression: draft.expression,
                    slots: draft.slots as u8,
                    pieces,
                    pcre: draft.pcre,
                    unanchored: draft.unanchored,
                });
                self.stats.loaded += 1;
                true
            }
            Err(reason) => {
                self.stats.reject(reason);
                false
            }
        }
    }
}

/// Which logical signatures use each piece, as one flat array: the users of piece `p` are
/// `users[starts[p]..starts[p + 1]]`.
#[derive(Default)]
struct PieceUsers {
    starts: Vec<u32>,
    users: Vec<u32>,
}

impl PieceUsers {
    fn of(&self, piece: usize) -> &[u32] {
        match (self.starts.get(piece), self.starts.get(piece + 1)) {
            (Some(start), Some(end)) => &self.users[*start as usize..*end as usize],
            _ => &[],
        }
    }
}

/// How many signature lines a load kept and why it dropped the rest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PatternStats {
    pub loaded: usize,
    pub unsupported: usize,
    pub too_weak: usize,
    /// How many lines each kind of unmodelled feature cost, to show what to build next.
    pub reasons: std::collections::BTreeMap<&'static str, usize>,
}

impl PatternStats {
    fn reject(&mut self, why: Parsed) {
        match why {
            Parsed::Unsupported(reason) => {
                self.unsupported += 1;
                *self.reasons.entry(reason).or_default() += 1;
            }
            Parsed::TooWeak => self.too_weak += 1,
            Parsed::Kept(_) => {}
        }
    }

    /// Adds the counts of `other`, from another part of the same load.
    pub fn merge(&mut self, other: PatternStats) {
        self.loaded += other.loaded;
        self.unsupported += other.unsupported;
        self.too_weak += other.too_weak;
        for (reason, count) in other.reasons {
            *self.reasons.entry(reason).or_default() += count;
        }
    }
}

/// What a scan of one text came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scanned<'a> {
    /// The first signature the text matches.
    pub found: Option<&'a str>,
    /// Whether every candidate was checked. A scan that would cost more than any file is allowed
    /// stops early: a file built to be slow must not stall the machine, and must not be taken
    /// for clean either.
    pub complete: bool,
}

#[derive(Default)]
pub struct PatternSet {
    signatures: Vec<Signature>,
    logicals: Vec<Logical>,
    /// The parts, bytes and names of `signatures` and the names of `logicals`.
    pool: Pool,
    /// Every logical signature's pieces, and the sub-signature each stands for, end to end.
    piece_refs: Vec<u32>,
    piece_slots: Vec<u8>,
    /// Finds every signature's anchor, in lowercase, in a lowercased copy of the text: one pass
    /// serves case-sensitive and case-insensitive signatures alike. A case-sensitive signature's
    /// whole match is then checked against the original text, which settles its case.
    anchors: Option<Anchors>,
    /// Body signatures with no run of fixed bytes to be found by, tied to a place in the file (the
    /// entry point, a section, an offset): each is checked there once the scan is over, in every
    /// file it applies to. ClamAV finds such a signature like any other, so it needs only the
    /// [`MIN_FIXED_BYTES`] every body signature needs.
    placed: Vec<u32>,
    /// Logical signatures confined to a container with no piece to find them by: each is judged
    /// in every file that comes out of its container.
    unanchored: Vec<u32>,
    /// The pieces already stored, by [`piece_key`], so identical ones are shared.
    piece_index: HashMap<u64, u32>,
    users: PieceUsers,
    /// Anchor occurrences found, and how many were then checked against their whole signature,
    /// over every scan since the set was built. They show where scan time goes.
    anchor_hits: AtomicU64,
    verifications: AtomicU64,
}

/// The kinds of file recognised by how they begin: a file is at most one of them, so a signature
/// for another of them can never apply to it. A filter is built for each, and one for files that
/// are none of them.
const KIND_TARGETS: [Target; 4] = [Target::Pe, Target::Ole2, Target::Elf, Target::MachO];
const KINDS: usize = KIND_TARGETS.len() + 1;
/// One filter for each kind, whole or truncated: a truncated file is never judged by logical
/// signatures, so their pieces need not be looked for in it.
const CLASSES: usize = KINDS * 2;

/// Which of the [`CLASSES`] a file is in, given the targets that apply to it.
fn class_of(applies: &[bool; Target::ALL.len()], truncated: bool) -> usize {
    let kind = KIND_TARGETS
        .iter()
        .position(|target| applies[target.index()])
        .map_or(0, |index| index + 1);
    kind * 2 + usize::from(truncated)
}

/// A bit for each class whose files `signature` can apply to.
fn classes_of(signature: &Signature) -> u16 {
    let mut classes = 0u16;
    for kind in 0..KINDS {
        let possible = match KIND_TARGETS
            .iter()
            .position(|target| *target == signature.target)
        {
            Some(index) => kind == index + 1,
            // Images and Java classes are recognised by how they begin too, so they are none of
            // the kinds, and normalized text is scanned as a file of no kind.
            None if matches!(
                signature.target,
                Target::Graphics | Target::Java | Target::Text | Target::Html | Target::Mail
            ) =>
            {
                kind == 0
            }
            // A PDF is recognised by text near the start, and can be any kind of file.
            None => true,
        };
        if possible {
            classes |= 1 << (kind * 2);
            if !signature.piece {
                classes |= 1 << (kind * 2 + 1);
            }
        }
    }
    classes
}

/// Every anchor, and which signatures each one belongs to, behind a filter that answers in one
/// word read for nearly every position of a file.
///
/// The Aho-Corasick automaton this replaces held about a million anchors in some 900 MB, and
/// walking it cost a cache miss for nearly every byte scanned. Instead each anchor is filed under
/// a key, four of its bytes, and a position's next four bytes, lowercased, are hashed into a small
/// Bloom filter; only where it says yes are the anchors filed under those bytes looked up and
/// compared whole. Anchors are lowercased, and so is the text, a word at a time as it is read, so a
/// scan copies nothing. Four bytes of UTF-16 text are only two letters, too common to file
/// anything under, so an anchor of UTF-16 text is filed under four letters instead, eight bytes
/// apart, looked for only where the text is UTF-16.
///
/// Most signatures are for one kind of file (nearly all logical signatures are for PEs), so there
/// is a filter for each kind of file, holding only the anchors that can matter in it: a font or an
/// archive is scanned against some forty thousand anchors rather than a million.
struct Anchors {
    /// The signatures behind anchor `n` are `members[member_starts[n]..member_starts[n + 1]]`.
    member_starts: Vec<u32>,
    members: Vec<u32>,
    /// By [`class_of`].
    filters: Vec<Filter>,
}

/// The anchors that matter in one class of file, by narrow and by wide key.
struct Filter {
    narrow: Table,
    wide: Table,
}

/// Anchors by key.
struct Table {
    /// Three bits in one word for each key some anchor is filed under.
    bloom: Vec<u64>,
    bloom_shift: u32,
    /// The anchors whose key hashes to bucket `b` are `entries[starts[b]..starts[b + 1]]`, by
    /// key.
    starts: Vec<u32>,
    bucket_shift: u32,
    entries: Vec<Entry>,
}

/// One anchor under its key, with its bytes at hand: finding a candidate costs one bucket and
/// one entry read, not a chain of them.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C, align(32))]
struct Entry {
    /// The anchor, lowercased, zero padded.
    bytes: [u64; 2],
    key: u32,
    /// The anchor's number.
    group: u32,
    /// Where the key starts inside the anchor.
    offset: u8,
    /// Where the order key starts inside the anchor; see [`Filter::for_each_match`].
    order: u8,
    len: u8,
    /// On the first of a run of entries with one key, offset and length, sorted by their
    /// bytes: how many there are.
    run: u16,
}

/// A run of entries this long is searched rather than compared one by one.
const SEARCHED_RUN: usize = 8;

/// The four bytes at `text[at..]`, little-endian, with ASCII letters lowercased.
#[inline(always)]
fn lowered_prefix(text: &[u8], at: usize) -> u32 {
    let word = u32::from_le_bytes(
        text[at..at + 4]
            .try_into()
            .expect("a slice of four bytes is four bytes"),
    );
    // Each byte in 'A'..='Z' gets 0x20 added, all four at once.
    let low_bits = word & 0x7f7f_7f7f;
    let at_least_a = low_bits.wrapping_add(0x3f3f_3f3f); // 0x80 - b'A', per byte
    let past_z = low_bits.wrapping_add(0x2525_2525); // 0x80 - (b'Z' + 1), per byte
    let upper = at_least_a & !past_z & !word & 0x8080_8080;
    word | (upper >> 2)
}

/// [`lowered_prefix`] for eight bytes.
#[inline(always)]
fn lowered_u64(word: u64) -> u64 {
    let low_bits = word & 0x7f7f_7f7f_7f7f_7f7f;
    let at_least_a = low_bits.wrapping_add(0x3f3f_3f3f_3f3f_3f3f);
    let past_z = low_bits.wrapping_add(0x2525_2525_2525_2525);
    let upper = at_least_a & !past_z & !word & 0x8080_8080_8080_8080;
    word | (upper >> 2)
}

/// The odd bytes of eight bytes of UTF-16 text, which are zero for ASCII letters.
const WIDE_ZEROS: u64 = 0xff00_ff00_ff00_ff00;

/// The even bytes of `word`, which as UTF-16 text are its letters.
#[inline(always)]
fn wide_key_of(word: u64) -> u32 {
    (word & 0xff | (word >> 8) & 0xff00 | (word >> 16) & 0xff_0000 | (word >> 24) & 0xff00_0000)
        as u32
}

/// The wide key of the eight bytes at `text[at..]`, lowercased: its letters, if it is UTF-16
/// text, its odd bytes all zero.
fn wide_key(text: &[u8], at: usize) -> Option<u32> {
    let word = u64::from_le_bytes(text.get(at..at + 8)?.try_into().ok()?);
    (word & WIDE_ZEROS == 0).then(|| wide_key_of(lowered_u64(word)))
}

/// Every bit of the product's upper half depends on every bit of the key.
#[inline(always)]
fn key_hash(key: u32) -> u64 {
    u64::from(key).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

/// The three bits a key sets in its Bloom word. Three let far fewer positions through than one
/// bit would, and are read with the same single memory access.
#[inline(always)]
fn bloom_bits(hash: u64) -> u64 {
    (1 << ((hash >> 26) & 63)) | (1 << ((hash >> 32) & 63)) | (1 << ((hash >> 38) & 63))
}

/// Which bytes of each half of an [`Entry`]'s bytes an anchor of each length uses.
const LENGTH_MASKS: [[u64; 2]; MAX_ANCHOR + 1] = {
    let mut masks = [[0u64; 2]; MAX_ANCHOR + 1];
    let mut length = 0;
    while length <= MAX_ANCHOR {
        let low = if length >= 8 {
            u64::MAX
        } else {
            (1u64 << (length * 8)) - 1
        };
        let high = if length >= 16 {
            u64::MAX
        } else if length > 8 {
            (1u64 << ((length - 8) * 8)) - 1
        } else {
            0
        };
        masks[length] = [low, high];
        length += 1;
    }
    masks
};

impl Entry {
    /// Whether the anchor is at `text[start..]`, ignoring ASCII case.
    #[inline(always)]
    fn found_at(&self, text: &[u8], start: usize) -> bool {
        let len = usize::from(self.len);
        if let Some(window) = text.get(start..start + 16) {
            let [low_mask, high_mask] = LENGTH_MASKS[len];
            let low = u64::from_le_bytes(window[..8].try_into().expect("eight bytes"));
            let high = u64::from_le_bytes(window[8..].try_into().expect("eight bytes"));
            ((lowered_u64(low) ^ self.bytes[0]) & low_mask)
                | ((lowered_u64(high) ^ self.bytes[1]) & high_mask)
                == 0
        } else {
            let anchor = self.anchor();
            text.get(start..start + len)
                .is_some_and(|window| window.eq_ignore_ascii_case(&anchor[..len]))
        }
    }

    /// The anchor's bytes, zero padded to sixteen.
    fn anchor(&self) -> [u8; 16] {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&self.bytes[0].to_le_bytes());
        bytes[8..].copy_from_slice(&self.bytes[1].to_le_bytes());
        bytes
    }
}

/// How many positions a scan takes at a time; see [`Filter::for_each_match`].
const SCAN_BLOCK: usize = 64;

/// About this many bits of Bloom filter for each key.
const BLOOM_BITS_PER_KEY: usize = 16;

/// How far an anchor's key may be from its order key: each is at most eight bytes inside its at
/// most [`MAX_ANCHOR`] bytes.
const KEY_SLACK: usize = MAX_ANCHOR - MIN_ANCHOR;

/// Where an anchor is filed: under `key`, narrow or wide, found at `offset` in it; and where its
/// order key is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Filing {
    wide: bool,
    key: u32,
    group: u32,
    offset: u8,
    order: u8,
}

impl Table {
    /// `filings` are sorted by key.
    fn build<'a>(filings: impl Iterator<Item = &'a Filing> + Clone, anchors: &[Entry]) -> Self {
        let mut keys = 0usize;
        let mut previous = None;
        for filing in filings.clone() {
            if previous != Some(filing.key) {
                keys += 1;
                previous = Some(filing.key);
            }
        }
        let bloom_size = (keys * BLOOM_BITS_PER_KEY)
            .next_power_of_two()
            .clamp(1 << 12, 1 << 24);
        let bloom_words = bloom_size / 64;
        let bloom_shift = 64 - bloom_words.trailing_zeros();
        let buckets = keys.next_power_of_two().max(16);
        let bucket_shift = 64 - buckets.trailing_zeros();
        let mut bloom = vec![0u64; bloom_words];
        let mut starts = vec![0u32; buckets + 1];
        for filing in filings.clone() {
            let hash = key_hash(filing.key);
            bloom[(hash >> bloom_shift) as usize] |= bloom_bits(hash);
            starts[(hash >> bucket_shift) as usize + 1] += 1;
        }
        for index in 1..starts.len() {
            starts[index] += starts[index - 1];
        }
        // Placed in key order within each bucket, so equal keys stay together.
        let mut next = starts.clone();
        let mut entries = vec![Entry::default(); starts[buckets] as usize];
        for filing in filings {
            let slot = &mut next[(key_hash(filing.key) >> bucket_shift) as usize];
            entries[*slot as usize] = Entry {
                key: filing.key,
                offset: filing.offset,
                order: filing.order,
                ..anchors[filing.group as usize]
            };
            *slot += 1;
        }
        // Within a bucket, anchors under one key and at one place in it are sorted by their
        // bytes, so a crowded key is searched rather than compared entry by entry.
        let sort_key = |entry: &Entry| {
            (
                entry.key,
                entry.offset,
                entry.len,
                entry.bytes[1],
                entry.bytes[0],
            )
        };
        for bucket in 0..buckets {
            let slice = &mut entries[starts[bucket] as usize..starts[bucket + 1] as usize];
            slice.sort_unstable_by_key(sort_key);
            let mut first = 0;
            while first < slice.len() {
                let head = &slice[first];
                let same = slice[first..]
                    .iter()
                    .take(usize::from(u16::MAX))
                    .take_while(|entry| {
                        (entry.key, entry.offset, entry.len) == (head.key, head.offset, head.len)
                    })
                    .count();
                slice[first].run = same as u16;
                first += same;
            }
        }
        Self {
            bloom,
            bloom_shift,
            starts,
            bucket_shift,
            entries,
        }
    }

    /// Whether some key with this [`key_hash`] may be filed here.
    #[inline(always)]
    fn may_hold(&self, hash: u64) -> bool {
        let wanted = bloom_bits(hash);
        self.bloom[(hash >> self.bloom_shift) as usize] & wanted == wanted
    }

    /// Where in `entries` the keys with this [`key_hash`] are.
    #[inline(always)]
    fn bucket(&self, hash: u64) -> (usize, usize) {
        let bucket = (hash >> self.bucket_shift) as usize;
        (
            self.starts[bucket] as usize,
            self.starts[bucket + 1] as usize,
        )
    }

    /// Adds to `waiting` each anchor filed under `key` among `entries[index..last]`, its bucket,
    /// that is at `text[at - offset..]` and whose order key is in `positions`.
    #[inline(never)]
    fn look_up(
        &self,
        key: u32,
        (mut index, last): (usize, usize),
        text: &[u8],
        at: usize,
        positions: &std::ops::Range<usize>,
        waiting: &mut Vec<(usize, u32, usize)>,
    ) {
        let mut report = |entry: &Entry, start: usize| {
            let order = start + usize::from(entry.order);
            if positions.contains(&order) {
                waiting.push((order, entry.group, start));
            }
        };
        while index < last {
            let head = &self.entries[index];
            let run = &self.entries[index..index + usize::from(head.run)];
            index += run.len();
            if head.key != key {
                continue;
            }
            let Some(start) = at.checked_sub(usize::from(head.offset)) else {
                continue;
            };
            match text.get(start..start + 16) {
                Some(window) if run.len() >= SEARCHED_RUN => {
                    let [low_mask, high_mask] = LENGTH_MASKS[usize::from(head.len)];
                    let low = u64::from_le_bytes(window[..8].try_into().expect("eight bytes"));
                    let high = u64::from_le_bytes(window[8..].try_into().expect("eight bytes"));
                    let wanted = (lowered_u64(high) & high_mask, lowered_u64(low) & low_mask);
                    let at_or_after =
                        run.partition_point(|entry| (entry.bytes[1], entry.bytes[0]) < wanted);
                    if let Some(entry) = run.get(at_or_after) {
                        if (entry.bytes[1], entry.bytes[0]) == wanted {
                            report(entry, start);
                        }
                    }
                }
                _ => {
                    for entry in run {
                        if entry.found_at(text, start) {
                            report(entry, start);
                        }
                    }
                }
            }
        }
    }
}

impl Filter {
    /// `filings` is where every anchor is filed, sorted; only anchors `keep` says yes to are
    /// filed here.
    fn build(filings: &[Filing], anchors: &[Entry], keep: impl Fn(u32) -> bool) -> Self {
        let keep = &keep;
        let kept = |wide: bool| {
            filings
                .iter()
                .filter(move |filing| filing.wide == wide && keep(filing.group))
        };
        Self {
            narrow: Table::build(kept(false), anchors),
            wide: Table::build(kept(true), anchors),
        }
    }

    /// Calls `found(anchor number, start)` for every occurrence of every anchor in `text` whose
    /// order key starts in `positions`, ignoring ASCII case, until it returns `false`. Returns
    /// whether it ran to the end.
    ///
    /// Occurrences are reported by where their order key starts, then by anchor number, whatever
    /// key they are looked up by. That order decides which signature is reported when several
    /// match, and which are checked before the verification budget runs out, so it stays what it
    /// was when each anchor was looked up by its order key. Looked up by another key, an
    /// occurrence is found up to [`KEY_SLACK`] positions early or late, so it waits until no
    /// occurrence yet to be found could come before it.
    #[inline(never)]
    fn for_each_match<F: FnMut(usize, usize) -> bool>(
        &self,
        text: &[u8],
        positions: std::ops::Range<usize>,
        mut found: F,
    ) -> bool {
        let last = text.len().saturating_sub(MIN_ANCHOR - 1);
        let end = positions.end.saturating_add(KEY_SLACK).min(last);
        // `(order key position, anchor number, start)`, not yet reported.
        let mut waiting: Vec<(usize, u32, usize)> = Vec::new();
        let mut report = |waiting: &mut Vec<(usize, u32, usize)>, before: usize| -> bool {
            waiting.sort_unstable();
            let ready = waiting.partition_point(|&(order, ..)| order < before);
            for (_, group, start) in waiting.drain(..ready) {
                if !found(group as usize, start) {
                    return false;
                }
            }
            true
        };
        // Positions are taken a block at a time: first every position the Bloom filters let
        // through, then the bucket of each, then the anchors in each. A bucket is a cache miss
        // more often than not, and asked for together, their misses overlap.
        let mut candidates: Vec<(usize, u32, &Table, (usize, usize))> = Vec::new();
        let mut block = positions.start.saturating_sub(KEY_SLACK);
        while block < end {
            let block_end = (block + SCAN_BLOCK).min(end);
            candidates.clear();
            for at in block..block_end {
                let key = lowered_prefix(text, at);
                let hash = key_hash(key);
                if self.narrow.may_hold(hash) {
                    candidates.push((at, key, &self.narrow, self.narrow.bucket(hash)));
                }
                // Its second and fourth bytes zero: perhaps UTF-16 text.
                if key & 0xff00_ff00 == 0 {
                    if let Some(key) = wide_key(text, at) {
                        let hash = key_hash(key);
                        if self.wide.may_hold(hash) {
                            candidates.push((at, key, &self.wide, self.wide.bucket(hash)));
                        }
                    }
                }
            }
            for &(_, _, table, (first, last)) in &candidates {
                if first < last {
                    std::hint::black_box(table.entries[first].key);
                }
            }
            for &(at, key, table, bucket) in &candidates {
                // Anything found from here on has its order key at `at - KEY_SLACK` or later.
                if !waiting.is_empty() && !report(&mut waiting, at.saturating_sub(KEY_SLACK)) {
                    return false;
                }
                table.look_up(key, bucket, text, at, &positions, &mut waiting);
            }
            block = block_end;
        }
        report(&mut waiting, usize::MAX)
    }
}

/// `count` values made by `make`, on as many threads as there are cores.
fn parallel_map<T: Send>(count: usize, make: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let per_thread = count.div_ceil(parallelism()).max(1 << 14);
    std::thread::scope(|scope| {
        let make = &make;
        let running: Vec<_> = (0..count)
            .step_by(per_thread)
            .map(|first| {
                let last = (first + per_thread).min(count);
                scope.spawn(move || (first..last).map(make).collect::<Vec<_>>())
            })
            .collect();
        running
            .into_iter()
            .flat_map(|thread| {
                thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
            })
            .collect()
    })
}

/// Hashes a key with one multiplication: the map that counts how many anchors share each key
/// holds a million of them, and the standard hasher made counting them a slow step of a build.
#[derive(Default)]
struct KeyHasher(u64);

impl std::hash::Hasher for KeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.write_u64(u64::from(byte));
        }
    }

    fn write_u64(&mut self, value: u64) {
        self.0 = (self.0 ^ value)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(29);
    }
}

/// The first of the best of `candidates`, by `score`.
fn best_of<T: Copy>(candidates: impl Iterator<Item = T>, score: impl Fn(T) -> f32) -> Option<T> {
    let mut best: Option<(f32, T)> = None;
    for candidate in candidates {
        let score = score(candidate);
        if best.is_none_or(|(top, _)| score > top) {
            best = Some((score, candidate));
        }
    }
    best.map(|(_, candidate)| candidate)
}

/// A key an anchor could be filed under: narrow at `offset`, or wide, the eight bytes at
/// `offset` being UTF-16 text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Window {
    wide: bool,
    offset: usize,
}

impl Window {
    /// Every window of `anchor`, lowercased.
    fn all(anchor: &[u8]) -> impl Iterator<Item = Self> + '_ {
        let narrow = (0..=anchor.len() - MIN_ANCHOR).map(|offset| Self {
            wide: false,
            offset,
        });
        let wide = (0..=anchor.len().saturating_sub(8))
            .filter(|&offset| wide_key(anchor, offset).is_some())
            .map(|offset| Self { wide: true, offset });
        narrow.chain(wide)
    }

    fn key(self, lowered: &[u8]) -> u32 {
        if self.wide {
            wide_key(lowered, self.offset).expect("a wide window is UTF-16")
        } else {
            lowered_prefix(lowered, self.offset)
        }
    }

    /// How unlikely the window is to turn up in a file, as `original` spells it.
    fn score(self, original: &[u8]) -> f32 {
        let width = if self.wide { 8 } else { MIN_ANCHOR };
        window_score(&original[self.offset..self.offset + width])
    }
}

impl Anchors {
    /// `None` when there are no anchors. Signature `n`'s anchor, lowercased, is
    /// `lowered[spans[n].0..][..spans[n].1]`, as the signature spells it `original(n)`, and
    /// `classes[n]` says which classes of file it can apply to.
    fn build<'a>(
        lowered: &[u8],
        spans_by_signature: &[(u32, u32)],
        classes: &[u16],
        original: impl Fn(usize) -> &'a [u8] + Sync,
    ) -> Option<Self> {
        let range = |(start, length): (u32, u32)| start as usize..(start + length) as usize;
        // Several signatures may share one anchor; it is searched for once. Anchors are numbered
        // in the order their first signature comes.
        let mut seen: HashMap<&[u8], u32> = HashMap::with_capacity(spans_by_signature.len());
        let mut anchors: Vec<Entry> = Vec::new();
        // Each anchor's first signature, and where its anchor is in `lowered`.
        let mut firsts: Vec<(usize, (u32, u32))> = Vec::new();
        let mut group_classes: Vec<u16> = Vec::new();
        let mut pairs: Vec<(u32, u32)> = Vec::with_capacity(spans_by_signature.len());
        for (signature, &span) in spans_by_signature.iter().enumerate() {
            if (span.1 as usize) < MIN_ANCHOR {
                continue;
            }
            let anchor = &lowered[range(span)];
            let group = *seen.entry(anchor).or_insert_with(|| {
                let mut bytes = [0u8; 16];
                bytes[..anchor.len()].copy_from_slice(anchor);
                anchors.push(Entry {
                    bytes: [
                        u64::from_le_bytes(bytes[..8].try_into().expect("eight bytes")),
                        u64::from_le_bytes(bytes[8..].try_into().expect("eight bytes")),
                    ],
                    group: anchors.len() as u32,
                    len: anchor.len() as u8,
                    ..Entry::default()
                });
                firsts.push((signature, span));
                group_classes.push(0);
                anchors.len() as u32 - 1
            });
            group_classes[group as usize] |= classes[signature];
            pairs.push((group, signature as u32));
        }
        drop(seen);
        if anchors.is_empty() {
            return None;
        }
        // Signatures are visited in order, so each group's members are already ascending.
        pairs.sort_by_key(|&(group, _)| group);
        let mut member_starts = vec![0u32; anchors.len() + 1];
        for &(group, _) in &pairs {
            member_starts[group as usize + 1] += 1;
        }
        for index in 1..member_starts.len() {
            member_starts[index] += member_starts[index - 1];
        }
        let members: Vec<u32> = pairs.into_iter().map(|(_, signature)| signature).collect();

        // Each anchor is filed under one key. Thousands of anchors begin alike (the start of a
        // UTF-16 word, a function prologue), and every position showing a key costs a comparison
        // with every anchor filed under it, so the key is the window least likely to turn up in
        // a file, as its first signature spells it, and among windows about as unlikely, the one
        // fewest other anchors share. Scoring every window of a million anchors is the slowest
        // part of a build, so it is spread over the cores.
        let lowered_of = |group: usize| &lowered[range(firsts[group].1)];
        let original_of = |group: usize| original(firsts[group].0);
        let first_choice = parallel_map(anchors.len(), |group| {
            best_of(Window::all(lowered_of(group)), |window| {
                window.score(original_of(group))
            })
            .expect("an anchor has a window")
        });
        let tag = |window: Window, group: usize| {
            (u64::from(window.wide) << 32) | u64::from(window.key(lowered_of(group)))
        };
        // How many anchors chose each key.
        let mut crowds: HashMap<u64, u32, std::hash::BuildHasherDefault<KeyHasher>> =
            HashMap::with_capacity_and_hasher(anchors.len(), Default::default());
        for (group, &window) in first_choice.iter().enumerate() {
            *crowds.entry(tag(window, group)).or_default() += 1;
        }
        let crowd = |tag: u64| crowds.get(&tag).copied().unwrap_or(0);
        let mut filings = parallel_map(anchors.len(), |group| {
            let chosen = first_choice[group];
            let mine = tag(chosen, group);
            let window = if crowd(mine) > 1 {
                // How many comparisons a window would cost, in bits: how likely it is to turn
                // up, and how many anchors would then be compared.
                best_of(Window::all(lowered_of(group)), |window| {
                    let tag = tag(window, group);
                    let others = crowd(tag) - u32::from(tag == mine);
                    window.score(original_of(group)) - (others as f32 + 1.0).log2()
                })
                .expect("an anchor has a window")
            } else {
                chosen
            };
            // Occurrences are reported in the order of the key the anchor was once filed under:
            // the least predictable four bytes of its lowercased bytes.
            let anchor = lowered_of(group);
            let order = best_of(0..=anchor.len() - MIN_ANCHOR, |offset| {
                window_score(&anchor[offset..offset + MIN_ANCHOR])
            })
            .expect("an anchor has a window");
            Filing {
                wide: window.wide,
                key: window.key(anchor),
                group: group as u32,
                offset: window.offset as u8,
                order: order as u8,
            }
        });
        filings.sort_unstable();
        // The filters are built side by side; what chose the keys is not needed for that.
        drop(crowds);
        drop(first_choice);
        let filters: Vec<Filter> = std::thread::scope(|scope| {
            let (filings, anchors, group_classes) = (&filings, &anchors, &group_classes);
            let running: Vec<_> = (0..CLASSES)
                .map(|class| {
                    scope.spawn(move || {
                        Filter::build(filings, anchors, |group| {
                            group_classes[group as usize] & (1 << class) != 0
                        })
                    })
                })
                .collect();
            running
                .into_iter()
                .map(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect()
        });
        Some(Self {
            member_starts,
            members,
            filters,
        })
    }

    /// The signatures behind anchor `group`.
    fn signatures_of(&self, group: usize) -> &[u32] {
        &self.members[self.member_starts[group] as usize..self.member_starts[group + 1] as usize]
    }

    fn groups(&self) -> usize {
        self.member_starts.len() - 1
    }
}

impl std::fmt::Debug for PatternSet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PatternSet")
            .field("signatures", &self.signatures.len())
            .finish()
    }
}

impl Clone for PatternSet {
    fn clone(&self) -> Self {
        // The automaton is large and cheap to rebuild from the anchors it was made of; a clone
        // is only ever taken of a set that is about to be rebuilt anyway.
        let mut clone = Self {
            signatures: self.signatures.clone(),
            logicals: self.logicals.clone(),
            pool: self.pool.clone(),
            piece_refs: self.piece_refs.clone(),
            piece_slots: self.piece_slots.clone(),
            anchors: None,
            placed: Vec::new(),
            unanchored: Vec::new(),
            piece_index: self.piece_index.clone(),
            users: PieceUsers::default(),
            anchor_hits: AtomicU64::new(0),
            verifications: AtomicU64::new(0),
        };
        clone.build();
        clone
    }
}

impl PatternSet {
    /// Body signatures and logical signatures kept.
    pub fn len(&self) -> usize {
        self.signatures
            .iter()
            .filter(|signature| !signature.piece)
            .count()
            + self.logicals.len()
    }

    pub fn is_empty(&self) -> bool {
        self.signatures.is_empty()
    }

    /// Reads one `.ndb` line. Returns whether it was kept, and counts why not in `stats`.
    pub fn ingest(&mut self, line: &str, stats: &mut PatternStats) -> bool {
        let mut parsed = ParsedLines::default();
        let kept = parsed.read_body(line);
        stats.merge(self.add(parsed));
        kept
    }

    /// Reads one line in `.ndb` form held only to [`MIN_ANCHOR`] fixed bytes; see
    /// `filetypes`.
    pub(crate) fn ingest_weak(&mut self, line: &str, stats: &mut PatternStats) -> bool {
        let mut parsed = ParsedLines::default();
        let kept = match parse_line_with(line, MIN_ANCHOR) {
            Parsed::Kept(draft) => {
                let signature = parsed.pool.store(&draft);
                parsed.signatures.push(signature);
                parsed.stats.loaded += 1;
                true
            }
            other => {
                parsed.stats.reject(other);
                false
            }
        };
        stats.merge(self.add(parsed));
        kept
    }

    /// Reads one `.ldb` line; see [`ParsedLines::read_logical`].
    pub fn ingest_logical(&mut self, line: &str, stats: &mut PatternStats) -> bool {
        let mut parsed = ParsedLines::default();
        let kept = parsed.read_logical(line);
        stats.merge(self.add(parsed));
        kept
    }

    /// Adds lines parsed apart, in the order they were read, sharing each logical signature's
    /// pieces with identical ones already held. Returns their counts.
    pub fn add(&mut self, parsed: ParsedLines) -> PatternStats {
        use std::collections::hash_map::Entry;
        let ParsedLines {
            pool,
            signatures,
            logicals,
            stats,
        } = parsed;
        self.signatures.reserve(signatures.len());
        for signature in &signatures {
            let adopted = self.pool.adopt(&pool, signature);
            self.signatures.push(adopted);
        }
        for logical in logicals {
            let first = pool_index(self.piece_refs.len());
            for (slot, signature, key) in &logical.pieces {
                let next = self.signatures.len() as u32;
                let id = match self.piece_index.entry(*key) {
                    Entry::Occupied(entry)
                        if same_piece(
                            &self.pool,
                            &self.signatures[*entry.get() as usize],
                            &pool,
                            signature,
                        ) =>
                    {
                        *entry.get()
                    }
                    // Two different pieces with one hash: rare, and harmless kept apart.
                    Entry::Occupied(_) => {
                        let adopted = self.pool.adopt(&pool, signature);
                        self.signatures.push(adopted);
                        next
                    }
                    Entry::Vacant(entry) => {
                        entry.insert(next);
                        let adopted = self.pool.adopt(&pool, signature);
                        self.signatures.push(adopted);
                        next
                    }
                };
                self.piece_refs.push(id);
                self.piece_slots.push(*slot);
            }
            let name = self.pool.store_name(pool.name(logical.name));
            self.logicals.push(Logical {
                name,
                conditions: logical.conditions,
                expression: logical.expression,
                pcre: logical.pcre.into_boxed_slice(),
                slots: logical.slots,
                pieces: (first, logical.pieces.len() as u16),
                unanchored: logical.unanchored,
            });
        }
        stats
    }

    /// The pieces of `logical`, and the sub-signature each stands for.
    fn pieces_of(&self, logical: &Logical) -> (&[u32], &[u8]) {
        let (first, count) = (logical.pieces.0 as usize, usize::from(logical.pieces.1));
        (
            &self.piece_refs[first..first + count],
            &self.piece_slots[first..first + count],
        )
    }

    /// Builds the anchor index once everything is loaded. Idempotent.
    pub fn build(&mut self) {
        // The map that shares identical pieces holds a copy of every piece, and is only needed
        // while signatures are read in; a set loaded again afterwards just shares less.
        self.piece_index = HashMap::new();
        self.signatures.shrink_to_fit();
        self.logicals.shrink_to_fit();
        self.pool.shrink_to_fit();
        self.piece_refs.shrink_to_fit();
        self.piece_slots.shrink_to_fit();
        let mut text = Vec::new();
        let spans: Vec<(u32, u32)> = self
            .signatures
            .iter()
            .map(|signature| {
                let start = text.len();
                // A deferred piece is counted after the scan, not found by an anchor.
                if signature.deferred {
                    return (start as u32, 0);
                }
                text.extend(
                    self.pool
                        .anchor(signature)
                        .iter()
                        .map(u8::to_ascii_lowercase),
                );
                (start as u32, (text.len() - start) as u32)
            })
            .collect();
        self.placed = (0..self.signatures.len() as u32)
            .filter(|&index| {
                let signature = &self.signatures[index as usize];
                signature.deferred && !signature.piece
            })
            .collect();
        self.unanchored = (0..self.logicals.len() as u32)
            .filter(|&index| self.logicals[index as usize].unanchored)
            .collect();
        let classes: Vec<u16> = self.signatures.iter().map(classes_of).collect();
        let (pool, signatures) = (&self.pool, &self.signatures);
        self.anchors = Anchors::build(&text, &spans, &classes, |signature| {
            pool.anchor(&signatures[signature])
        });

        // Which logical signatures use each piece.
        let mut starts = vec![0u32; self.signatures.len() + 1];
        for piece in &self.piece_refs {
            starts[*piece as usize + 1] += 1;
        }
        for index in 1..starts.len() {
            starts[index] += starts[index - 1];
        }
        let mut next = starts.clone();
        let mut users = vec![0u32; starts[starts.len() - 1] as usize];
        for (index, logical) in self.logicals.iter().enumerate() {
            for piece in self.pieces_of(logical).0 {
                let at = &mut next[*piece as usize];
                users[*at as usize] = index as u32;
                *at += 1;
            }
        }
        self.users = PieceUsers { starts, users };
        for index in 0..self.signatures.len() {
            let signature = &self.signatures[index];
            let contained = signature.piece
                && self
                    .users
                    .of(index)
                    .iter()
                    .all(|&user| self.logicals[user as usize].conditions.container.is_some());
            self.signatures[index].contained = contained;
        }
    }

    /// The name of the first signature `text` matches, and whether every candidate was checked.
    ///
    /// `truncated` says `text` is only the start of a larger file of `file_size` bytes, so
    /// signatures anchored to the end of the file cannot be judged, and neither can a logical
    /// signature, whose expression may depend on something not being there.
    pub fn scan(&self, text: &[u8], file_size: u64, truncated: bool) -> Scanned<'_> {
        self.scan_in(text, file_size, truncated, None)
    }

    /// [`PatternSet::scan`] for a file that came out of `container`, if any.
    pub fn scan_in(
        &self,
        text: &[u8],
        file_size: u64,
        truncated: bool,
        container: Option<super::container::Container>,
    ) -> Scanned<'_> {
        self.scan_typed(text, file_size, truncated, container, false)
    }

    /// [`PatternSet::scan_in`], and with `mail` the signatures for mail apply too: ClamAV matches
    /// them against the raw bytes of a file its file type magic calls a mail message.
    pub fn scan_typed(
        &self,
        text: &[u8],
        file_size: u64,
        truncated: bool,
        container: Option<super::container::Container>,
        mail: bool,
    ) -> Scanned<'_> {
        let mut view = View {
            container,
            ..View::of(text, file_size, truncated)
        };
        view.applies[Target::Mail.index()] = mail;
        self.scan_as(text, view)
    }

    /// [`PatternSet::scan`] for text ClamAV has normalized (see `textnorm`): matched against the
    /// signatures for normalized text and those for any file, as a whole file of its own.
    pub fn scan_normalized_text(
        &self,
        normalized: &[u8],
        container: Option<super::container::Container>,
    ) -> Scanned<'_> {
        self.scan_normalized(normalized, Target::Text, container)
    }

    /// [`PatternSet::scan`] for one of the texts ClamAV makes of a page (see `htmlnorm`): matched
    /// against the signatures for HTML and those for any file, as a whole file of its own.
    pub fn scan_normalized_html(
        &self,
        normalized: &[u8],
        container: Option<super::container::Container>,
    ) -> Scanned<'_> {
        self.scan_normalized(normalized, Target::Html, container)
    }

    /// [`PatternSet::scan`] for text ClamAV extracts from a file and matches as a type of its own
    /// (see [`super::container::Extracted`]), as a whole file of its own.
    pub fn scan_extracted(
        &self,
        text: &[u8],
        kind: super::container::Extracted,
        container: Option<super::container::Container>,
    ) -> Scanned<'_> {
        let target = match kind {
            super::container::Extracted::VbaModule => Target::Ole2,
            super::container::Extracted::VbaProject => Target::Any,
        };
        self.scan_normalized(text, target, container)
    }

    fn scan_normalized(
        &self,
        normalized: &[u8],
        target: Target,
        container: Option<super::container::Container>,
    ) -> Scanned<'_> {
        let mut applies = [false; Target::ALL.len()];
        applies[Target::Any.index()] = true;
        applies[target.index()] = true;
        let view = View {
            file_size: normalized.len() as u64,
            truncated: false,
            applies,
            container,
        };
        self.scan_as(normalized, view)
    }

    fn scan_as(&self, text: &[u8], view: View) -> Scanned<'_> {
        let mut work = (0u64, 0u64);
        let split = Split::for_text(text.len());
        // A deep analysis (see `scan_budget`) may spend more before it gives up.
        let max_steps = MAX_SCAN_STEPS.saturating_mul(crate::scan_budget::factor() as usize);
        let scanned = self.scan_counting(text, view, split, max_steps, &mut work);
        let (hits, verified) = work;
        self.anchor_hits.fetch_add(hits, Ordering::Relaxed);
        self.verifications.fetch_add(verified, Ordering::Relaxed);
        scanned
    }

    /// The signatures whose candidates cost the most to check in `texts`, as `(name, candidates
    /// checked, steps spent on them, the most one candidate cost)`, costliest first. Shows which
    /// signatures make a large file slow, and why: many cheap candidates or a few dear ones.
    pub fn costliest_signatures<T: AsRef<[u8]>>(
        &self,
        texts: impl Iterator<Item = T>,
        top: usize,
    ) -> Vec<(String, u64, u64, u64)> {
        let Some(anchors) = self.anchors.as_ref() else {
            return Vec::new();
        };
        // (candidates, steps, most steps) by signature.
        let mut costs: HashMap<u32, (u64, u64, u64)> = HashMap::new();
        for text in texts {
            let text = text.as_ref();
            let applies = Target::ALL.map(|target| target.applies_to(text));
            let layout = PeLayout::read(text);
            let context = Context {
                text,
                file_size: text.len() as u64,
                truncated: false,
                layout: &layout,
            };
            let mut memo = GapMemo::default();
            anchors.filters[class_of(&applies, false)].for_each_match(
                text,
                0..text.len(),
                |group, start| {
                    for &index in anchors.signatures_of(group) {
                        let signature = &self.signatures[index as usize];
                        if !applies[signature.target.index()] {
                            continue;
                        }
                        let mut steps = 0;
                        verify(
                            signature, &self.pool, &context, start, &mut steps, &mut memo,
                        );
                        let cost = costs.entry(index).or_default();
                        cost.0 += 1;
                        cost.1 += steps as u64;
                        cost.2 = cost.2.max(steps as u64);
                    }
                    true
                },
            );
        }
        let mut order: Vec<(u32, (u64, u64, u64))> = costs.into_iter().collect();
        order.sort_unstable_by_key(|&(index, (_, steps, _))| (std::cmp::Reverse(steps), index));
        order
            .into_iter()
            .take(top)
            .map(|(index, (candidates, steps, most))| {
                (self.name_of(index), candidates, steps, most)
            })
            .collect()
    }

    /// The name a signature is reported by: its own, or for a piece, that of a logical signature
    /// that uses it.
    fn name_of(&self, index: u32) -> String {
        let signature = &self.signatures[index as usize];
        if !signature.piece {
            return self.pool.name(signature.name).to_owned();
        }
        self.logicals
            .iter()
            .find(|logical| self.pieces_of(logical).0.contains(&index))
            .map_or_else(
                || "(piece)".to_owned(),
                |logical| format!("{} (piece)", self.pool.name(logical.name)),
            )
    }

    /// The anchors that turn up most often in `texts`, as `(anchor in hex, occurrences, signatures
    /// sharing it, one of their names)`, most frequent first. Shows which signatures make a scan
    /// slow: every occurrence costs a check of each signature behind the anchor.
    pub fn hottest_anchors<T: AsRef<[u8]>>(
        &self,
        texts: impl Iterator<Item = T>,
        top: usize,
    ) -> Vec<(String, u64, usize, String)> {
        let Some(anchors) = self.anchors.as_ref() else {
            return Vec::new();
        };
        let mut counts = vec![0u64; anchors.groups()];
        for text in texts {
            let text = text.as_ref();
            let applies = Target::ALL.map(|target| target.applies_to(text));
            anchors.filters[class_of(&applies, false)].for_each_match(
                text,
                0..text.len(),
                |group, _| {
                    counts[group] += 1;
                    true
                },
            );
        }
        let mut order: Vec<usize> = (0..counts.len()).filter(|&g| counts[g] > 0).collect();
        order.sort_unstable_by_key(|&group| {
            std::cmp::Reverse(counts[group] * anchors.signatures_of(group).len() as u64)
        });
        order
            .into_iter()
            .take(top)
            .map(|group| {
                let first = anchors.signatures_of(group)[0];
                (
                    hex::encode(self.pool.anchor(&self.signatures[first as usize])),
                    counts[group],
                    anchors.signatures_of(group).len(),
                    self.name_of(first),
                )
            })
            .collect()
    }

    /// `(anchor occurrences, whole-signature checks)` over all scans so far.
    pub fn work(&self) -> (u64, u64) {
        (
            self.anchor_hits.load(Ordering::Relaxed),
            self.verifications.load(Ordering::Relaxed),
        )
    }

    /// [`PatternSet::scan`], sharing out the text as `split` says and spending at most
    /// `max_steps`, with the anchor hits and checks it made added to `work`.
    fn scan_counting(
        &self,
        text: &[u8],
        view: View,
        split: Split,
        max_steps: usize,
        work: &mut (u64, u64),
    ) -> Scanned<'_> {
        let View {
            file_size,
            truncated,
            applies,
            container,
        } = view;
        let layout = PeLayout::read(text);
        let Some(anchors) = self.anchors.as_ref() else {
            // Nothing to search for, but signatures tied to a place may be there.
            let mut left = MAX_COUNTED_STEPS.saturating_mul(crate::scan_budget::factor() as usize);
            let context = Context {
                text,
                file_size,
                truncated,
                layout: &layout,
            };
            let (placed, complete) = self.check_placed(&context, &applies, &mut left);
            if placed.is_some() || container.is_none() || self.unanchored.is_empty() {
                return Scanned {
                    found: placed.map(|index| self.pool.name(self.signatures[index as usize].name)),
                    complete,
                };
            }
            // Signatures confined to the container the file came out of hold with nothing found.
            let facts = Facts {
                file_size,
                sections: layout.section_count,
                container,
                text,
                layout: &layout,
            };
            let (found, judged) = SCRATCH.with(|cell| {
                let mut scratch = cell.borrow_mut();
                scratch.prepare(self.signatures.len(), self.logicals.len());
                self.judge(&mut scratch, &facts, truncated, &mut left)
            });
            return Scanned {
                found,
                complete: complete && judged,
            };
        };
        let walker = Walker {
            set: self,
            anchors,
            filter: &anchors.filters[class_of(&applies, truncated)],
            applies,
            max_steps,
            // Read here, on the calling thread: the chunk walkers run on threads of their own.
            deadline: crate::scan_budget::deadline(),
            contained: container.is_some(),
            context: Context {
                text,
                file_size,
                truncated,
                layout: &layout,
            },
        };
        SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            scratch.prepare(self.signatures.len(), self.logicals.len());
            let scratch = &mut *scratch;
            match walker.find(scratch, split, &mut work.0, &mut work.1) {
                Some(Stop::Body(index)) => {
                    scratch.clear();
                    Scanned {
                        found: Some(self.pool.name(self.signatures[index as usize].name)),
                        complete: true,
                    }
                }
                // One adversarial file must not be allowed to cost minutes. Logical signatures
                // are not judged on what was counted before the scan stopped: an expression may
                // need a piece not to be there, or to be there a set number of times.
                Some(Stop::GaveUp) => {
                    scratch.clear();
                    Scanned {
                        found: None,
                        complete: false,
                    }
                }
                None => {
                    // What checking placed signatures and counting deferred pieces after the scan
                    // may spend in all.
                    let mut left =
                        MAX_COUNTED_STEPS.saturating_mul(crate::scan_budget::factor() as usize);
                    let context = Context {
                        text,
                        file_size,
                        truncated,
                        layout: &layout,
                    };
                    let (placed, placed_complete) =
                        self.check_placed(&context, &applies, &mut left);
                    if let Some(index) = placed {
                        scratch.clear();
                        return Scanned {
                            found: Some(self.pool.name(self.signatures[index as usize].name)),
                            complete: true,
                        };
                    }
                    let facts = Facts {
                        file_size,
                        sections: layout.section_count,
                        container,
                        text,
                        layout: &layout,
                    };
                    let (found, complete) = self.judge(scratch, &facts, truncated, &mut left);
                    Scanned {
                        found,
                        complete: complete && placed_complete,
                    }
                }
            }
        })
    }

    /// The first of the [`PatternSet::placed`] signatures that applies to the text and matches in
    /// its place, and whether each could be checked within the `left` steps that pay for them.
    fn check_placed(
        &self,
        context: &Context<'_>,
        applies: &[bool; Target::ALL.len()],
        left: &mut usize,
    ) -> (Option<u32>, bool) {
        let deadline = crate::scan_budget::deadline();
        let mut complete = true;
        for &index in &self.placed {
            let signature = &self.signatures[index as usize];
            if !applies[signature.target.index()] {
                continue;
            }
            match count_deferred(signature, &self.pool, context, deadline, left, 1) {
                Some(0) => {}
                Some(_) => return (Some(index), complete),
                None => complete = false,
            }
        }
        (None, complete)
    }

    /// The first logical signature the pieces counted in `scratch` satisfy, given the file's
    /// size, and whether every one in question could be judged: a deferred piece that cost too
    /// much to count, of the `left` steps there are for them, leaves its signature unjudged.
    /// Leaves `scratch` clear.
    fn judge(
        &self,
        scratch: &mut Scratch,
        facts: &Facts,
        truncated: bool,
        left: &mut usize,
    ) -> (Option<&str>, bool) {
        let context = Context {
            text: facts.text,
            file_size: facts.file_size,
            truncated,
            layout: facts.layout,
        };
        let deadline = crate::scan_budget::deadline();
        // Deferred pieces counted so far in this text, shared by the signatures that use them,
        // and how far each was counted.
        let mut deferred_counts: HashMap<u32, (Option<u32>, u32)> = HashMap::new();
        let mut complete = true;
        // Judge, once, each logical signature that has a piece in this file, and in a file out
        // of a container, those confined to one with no piece to find them by.
        for piece in 0..scratch.touched.len() {
            for &user in self.users.of(scratch.touched[piece] as usize) {
                if !scratch.marked[user as usize] {
                    scratch.marked[user as usize] = true;
                    scratch.candidates.push(user);
                }
            }
        }
        if facts.container.is_some() && !truncated {
            for &user in &self.unanchored {
                if !scratch.marked[user as usize] {
                    scratch.marked[user as usize] = true;
                    scratch.candidates.push(user);
                }
            }
        }
        // The lowest index that holds, so the answer does not depend on hit order.
        let mut found: Option<u32> = None;
        for &candidate in &scratch.candidates {
            if found.is_some_and(|best| best < candidate) {
                continue;
            }
            let logical = &self.logicals[candidate as usize];
            if !logical.conditions.hold(facts) {
                continue;
            }
            scratch.gathered.clear();
            scratch.gathered.resize(usize::from(logical.slots), 0);
            let (pieces, slots) = self.pieces_of(logical);
            let mut unknown = 0u64;
            for (piece, slot) in pieces.iter().zip(slots) {
                if self.signatures[*piece as usize].deferred {
                    unknown |= 1 << slot;
                    continue;
                }
                let seen = scratch.counts[*piece as usize];
                let total = &mut scratch.gathered[*slot as usize];
                *total = total.saturating_add(seen);
            }
            if unknown != 0 {
                // Deferred pieces are counted only if what was found leaves the answer open,
                // and regular expressions are not known yet either.
                for pcre in logical.pcre.iter() {
                    unknown |= 1 << pcre.slot;
                }
                let gathered = &scratch.gathered;
                let known = |sub: usize| {
                    (unknown & (1 << sub) == 0).then(|| gathered.get(sub).copied().unwrap_or(0))
                };
                if logical.expression.holds_known(&known) == Some(false) {
                    continue;
                }
                let mut counted = true;
                let mut settled = false;
                for (at, (piece, slot)) in pieces.iter().zip(slots).enumerate() {
                    let signature = &self.signatures[*piece as usize];
                    if !signature.deferred {
                        continue;
                    }
                    // Counting stops where the answer can no longer change.
                    let slot = usize::from(*slot);
                    let cap = logical
                        .pcre
                        .iter()
                        .map(|pcre| pcre.trigger.count_cap(slot))
                        .fold(logical.expression.count_cap(slot), u32::max);
                    let known = deferred_counts.get(piece).copied();
                    let seen = match known {
                        // Counted to the end, or as far as this signature needs, or given up.
                        Some((seen, counted_to))
                            if seen.is_none_or(|seen| seen < counted_to || cap <= counted_to) =>
                        {
                            seen
                        }
                        _ => {
                            let seen = count_deferred(
                                signature, &self.pool, &context, deadline, left, cap,
                            );
                            deferred_counts.insert(*piece, (seen, cap));
                            seen
                        }
                    };
                    let Some(seen) = seen else {
                        counted = false;
                        break;
                    };
                    let total = &mut scratch.gathered[slot];
                    *total = total.saturating_add(seen);
                    // Once a sub-signature's every piece is counted, what is known may already
                    // settle the answer, and the rest need not be counted: in 0&1&2, a 1 not
                    // found leaves 2 alone.
                    let more =
                        pieces[at + 1..]
                            .iter()
                            .zip(&slots[at + 1..])
                            .any(|(piece, next)| {
                                usize::from(*next) == slot
                                    && self.signatures[*piece as usize].deferred
                            });
                    if !more {
                        unknown &= !(1 << slot);
                        let gathered = &scratch.gathered;
                        let known = |sub: usize| {
                            (unknown & (1 << sub) == 0)
                                .then(|| gathered.get(sub).copied().unwrap_or(0))
                        };
                        if logical.expression.holds_known(&known) == Some(false) {
                            settled = true;
                            break;
                        }
                    }
                }
                if settled {
                    continue;
                }
                if !counted {
                    complete = false;
                    continue;
                }
            }
            // Each regular expression runs over the whole text. A file that sets off many of
            // their triggers must not hold a real-time answer past the driver's wait, so once the
            // deadline has come the signatures that need one are left unjudged.
            if !logical.pcre.is_empty() && crate::scan_budget::passed(deadline) {
                complete = false;
                continue;
            }
            for pcre in logical.pcre.iter() {
                let matches = pcre.matches(&scratch.gathered, facts);
                scratch.gathered[usize::from(pcre.slot)] = matches;
            }
            if logical.expression.holds(&scratch.gathered) {
                found = Some(candidate);
            }
        }
        scratch.clear();
        (
            found.map(|logical| self.pool.name(self.logicals[logical as usize].name)),
            complete,
        )
    }
}

/// How a scan sees its text: the size of the whole file, whether the text is only its start, and
/// which targets apply to it, decided once rather than at every hit.
#[derive(Debug, Clone, Copy)]
struct View {
    file_size: u64,
    truncated: bool,
    applies: [bool; Target::ALL.len()],
    /// The container the file came out of, if any.
    container: Option<super::container::Container>,
}

impl View {
    /// A file's own bytes, `text` being all of it or (`truncated`) its start.
    fn of(text: &[u8], file_size: u64, truncated: bool) -> Self {
        Self {
            file_size,
            truncated,
            applies: Target::ALL.map(|target| target.applies_to(text)),
            container: None,
        }
    }
}

/// A text this long or longer has its anchors looked for on several threads at once.
const PARALLEL_MIN_BYTES: usize = 4 << 20;
/// How many positions one thread takes at a time.
const CHUNK_BYTES: usize = 1 << 20;

/// How a scan shares out the text: in chunks of `chunk_bytes` positions, over `threads` threads.
#[derive(Debug, Clone, Copy)]
struct Split {
    chunk_bytes: usize,
    threads: usize,
}

impl Split {
    fn for_text(length: usize) -> Self {
        Self {
            chunk_bytes: CHUNK_BYTES,
            threads: if length < PARALLEL_MIN_BYTES {
                1
            } else {
                parallelism()
            },
        }
    }
}

/// Why a walk over the text ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stop {
    /// This body signature matched.
    Body(u32),
    /// Checking candidates cost more than any one file is allowed.
    GaveUp,
}

/// The most a whole scan may spend checking candidates before it gives up, as [`verify`] counts
/// it: about a second of one core. Clean programs of tens of megabytes cost a few million; only a
/// file built to be slow comes near it, and a scan that stops here says it was not complete.
const MAX_SCAN_STEPS: usize = 1 << 30;

/// How many steps a walk spends before it adds them to the scan's shared count, so the threads of
/// one scan do not contend for it on every candidate.
const BILLING_STEPS: usize = 1 << 16;

/// What walking part of the text found.
#[derive(Default)]
struct Walk {
    stop: Option<Stop>,
    /// Pieces matched, in order, as `(piece, times in a row)`.
    pieces: Vec<(u32, u32)>,
    hits: u64,
    verified: u64,
}

/// One scan's view of the set: the text, what applies to it, and the filter for its class.
struct Walker<'a> {
    set: &'a PatternSet,
    anchors: &'a Anchors,
    filter: &'a Filter,
    applies: [bool; Target::ALL.len()],
    /// What the scan may spend in all: [`MAX_SCAN_STEPS`], but for tests.
    max_steps: usize,
    /// When the scan must stop, whatever is left: a real-time scan's (see `scan_budget::until`).
    deadline: Option<std::time::Instant>,
    /// The text came out of a container.
    contained: bool,
    context: Context<'a>,
}

impl Walker<'_> {
    /// Checks every candidate whose anchor key starts in `positions`, in order, against its whole
    /// signature, until a body signature matches or the scan's shared count of steps, `spent`,
    /// passes its limit, [`MAX_SCAN_STEPS`].
    ///
    /// Each candidate is checked on its own budget of [`MAX_VERIFY_STEPS`], so what it finds
    /// depends on nothing but the text: a costly candidate early in a file cannot leave the rest
    /// of the file unchecked, and any part of the text can be walked apart from the others.
    fn walk(&self, positions: std::ops::Range<usize>, spent: &AtomicUsize) -> Walk {
        let (set, truncated) = (self.set, self.context.truncated);
        let mut walk = Walk::default();
        let mut memo = GapMemo::default();
        let mut unbilled = 0usize;
        let bill = |steps: usize| -> bool {
            let total = spent.fetch_add(steps, Ordering::Relaxed) + steps;
            total <= self.max_steps && !crate::scan_budget::passed(self.deadline)
        };
        self.filter
            .for_each_match(self.context.text, positions, |group, start| {
                for &index in self.anchors.signatures_of(group) {
                    walk.hits += 1;
                    let signature = &set.signatures[index as usize];
                    if !self.applies[signature.target.index()]
                        || (signature.piece
                            && (truncated || (signature.contained && !self.contained)))
                    {
                        continue;
                    }
                    walk.verified += 1;
                    let mut steps = 0;
                    let matched = verify(
                        signature,
                        &set.pool,
                        &self.context,
                        start,
                        &mut steps,
                        &mut memo,
                    );
                    unbilled += steps;
                    if matched {
                        if !signature.piece {
                            walk.stop = Some(Stop::Body(index));
                            return false;
                        }
                        match walk.pieces.last_mut() {
                            Some((last, times)) if *last == index => {
                                *times = times.saturating_add(1)
                            }
                            _ => walk.pieces.push((index, 1)),
                        }
                    }
                    // One adversarial file must not be allowed to cost minutes.
                    if unbilled >= BILLING_STEPS && !bill(std::mem::take(&mut unbilled)) {
                        walk.stop = Some(Stop::GaveUp);
                        return false;
                    }
                }
                true
            });
        if unbilled > 0 && !bill(unbilled) && walk.stop.is_none() {
            walk.stop = Some(Stop::GaveUp);
        }
        walk
    }

    /// Walks the whole text, counting pieces in `scratch`, and returns the first body signature
    /// that matches, exactly as one walk from start to end would, or that the scan gave up.
    ///
    /// A long text is cut into chunks walked on several threads at once. A candidate's check
    /// depends only on the text, so each chunk's walk is what one walk over the whole text does
    /// over that chunk, and the chunks are joined in order. Only the shared count of steps ties
    /// them together: once it passes [`MAX_SCAN_STEPS`] every walk stops.
    fn find(
        &self,
        scratch: &mut Scratch,
        split: Split,
        hits: &mut u64,
        verified: &mut u64,
    ) -> Option<Stop> {
        let text = self.context.text;
        let spent = AtomicUsize::new(0);
        let chunk_bytes = split.chunk_bytes.max(1);
        let chunks = text.len().div_ceil(chunk_bytes);
        let threads = split.threads.min(chunks);
        if threads < 2 {
            let walk = self.walk(0..text.len(), &spent);
            *hits += walk.hits;
            *verified += walk.verified;
            for (piece, times) in walk.pieces {
                scratch.count(piece, times);
            }
            return walk.stop;
        }
        let next = AtomicUsize::new(0);
        // The first chunk in which a body signature matches: chunks after it need not be walked.
        let first_stop = AtomicUsize::new(usize::MAX);
        let mut parts: Vec<Option<Walk>> = std::iter::repeat_with(|| None).take(chunks).collect();
        std::thread::scope(|scope| {
            let running: Vec<_> = (0..threads)
                .map(|_| {
                    scope.spawn(|| {
                        let mut done = Vec::new();
                        loop {
                            let chunk = next.fetch_add(1, Ordering::Relaxed);
                            if chunk >= chunks
                                || chunk > first_stop.load(Ordering::Relaxed)
                                || spent.load(Ordering::Relaxed) > self.max_steps
                                || crate::scan_budget::passed(self.deadline)
                            {
                                return done;
                            }
                            let positions = chunk * chunk_bytes..(chunk + 1) * chunk_bytes;
                            let walk = self.walk(positions, &spent);
                            if matches!(walk.stop, Some(Stop::Body(_))) {
                                first_stop.fetch_min(chunk, Ordering::Relaxed);
                            }
                            done.push((chunk, walk));
                        }
                    })
                })
                .collect();
            for thread in running {
                let done = thread
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                for (chunk, walk) in done {
                    parts[chunk] = Some(walk);
                }
            }
        });
        // A chunk was left unwalked only after an earlier one matched, which ends the join before
        // it is reached, or once the scan's steps ran out. A match found after the steps ran out
        // is still a match, and is reported rather than the incomplete scan.
        let mut gave_up = false;
        let mut pieces = Vec::new();
        for walk in parts {
            let Some(walk) = walk else {
                gave_up = true;
                continue;
            };
            *hits += walk.hits;
            *verified += walk.verified;
            match walk.stop {
                Some(Stop::Body(index)) => return Some(Stop::Body(index)),
                Some(Stop::GaveUp) => gave_up = true,
                None => {}
            }
            if !gave_up {
                pieces.extend(walk.pieces);
            }
        }
        if gave_up {
            return Some(Stop::GaveUp);
        }
        for (piece, times) in pieces {
            scratch.count(piece, times);
        }
        None
    }
}

/// How many threads a scan may use.
fn parallelism() -> usize {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, usize::from))
}

/// Per-thread counters for the pieces one scan finds, kept between scans so a scan allocates
/// nothing per hit. Everything a scan dirties is zeroed again before the next.
#[derive(Default)]
struct Scratch {
    /// How often each piece matched.
    counts: Vec<u32>,
    /// Pieces with a nonzero count.
    touched: Vec<u32>,
    /// Whether a logical signature is already in `candidates`.
    marked: Vec<bool>,
    /// Logical signatures with a piece in this file, to be judged.
    candidates: Vec<u32>,
    /// One logical signature's counts by sub-signature.
    gathered: Vec<u32>,
}

impl Scratch {
    /// Counts `times` more matches of `piece`.
    fn count(&mut self, piece: u32, times: u32) {
        let counter = &mut self.counts[piece as usize];
        if *counter == 0 {
            self.touched.push(piece);
        }
        *counter = counter.saturating_add(times);
    }

    fn clear(&mut self) {
        for piece in self.touched.drain(..) {
            if let Some(count) = self.counts.get_mut(piece as usize) {
                *count = 0;
            }
        }
        for candidate in self.candidates.drain(..) {
            if let Some(mark) = self.marked.get_mut(candidate as usize) {
                *mark = false;
            }
        }
    }

    fn prepare(&mut self, pieces: usize, logicals: usize) {
        self.clear();
        if self.counts.len() != pieces {
            self.counts.clear();
            self.counts.resize(pieces, 0);
        }
        if self.marked.len() != logicals {
            self.marked.clear();
            self.marked.resize(logicals, false);
        }
    }
}

thread_local! {
    static SCRATCH: std::cell::RefCell<Scratch> = std::cell::RefCell::new(Scratch::default());
}

enum Parsed {
    Kept(Draft),
    /// Uses something this matcher does not model; the reason names it.
    Unsupported(&'static str),
    TooWeak,
}

/// Parses one `.ldb` line; `Err` carries why it was not kept.
fn parse_logical(line: &str) -> Result<LogicalDraft<'_>, Parsed> {
    let fields: Vec<&str> = line.trim().split(';').collect();
    if fields.len() < 4 || fields.len() - 3 > MAX_LOGICAL_SUBSIGNATURES {
        return Err(Parsed::Unsupported("ldb: malformed or too many pieces"));
    }
    let name = fields[0].trim();
    if name.is_empty() {
        return Err(Parsed::Unsupported("ldb: malformed or too many pieces"));
    }
    let Some((target, conditions)) = parse_target_block(fields[1].trim()) else {
        return Err(Parsed::Unsupported("ldb: target block condition"));
    };
    let Some(expression) = Expr::parse(fields[2].trim()) else {
        return Err(Parsed::Unsupported("ldb: expression form"));
    };
    let subsignatures = fields.len() - 3;
    let mut used = Vec::new();
    expression.subsignatures(&mut used);
    used.sort_unstable();
    used.dedup();
    // An expression that names a sub-signature the line does not have was split wrongly.
    if used.last().is_some_and(|&last| last >= subsignatures) {
        return Err(Parsed::Unsupported("ldb: pieces and expression disagree"));
    }
    // PCRE sub-signatures the expression uses, and the pieces their triggers need, which count
    // as used too.
    let mut pcre: Vec<Pcre> = Vec::new();
    for (slot, field) in fields[3..].iter().enumerate() {
        if !field.contains('/') || used.binary_search(&slot).is_err() {
            continue;
        }
        let mut parsed = parse_pcre(field.trim(), target)?;
        parsed.slot = slot as u8;
        pcre.push(parsed);
    }
    let pcre_slots: Vec<usize> = pcre.iter().map(|pcre| usize::from(pcre.slot)).collect();
    for pcre in &pcre {
        let mut needs = Vec::new();
        pcre.trigger.subsignatures(&mut needs);
        // A trigger that names a missing piece, or another regular expression, whose count is
        // not known when this one is judged.
        if needs
            .iter()
            .any(|sub| *sub >= subsignatures || pcre_slots.contains(sub))
        {
            return Err(Parsed::Unsupported(
                "ldb piece: regular expression triggered by another",
            ));
        }
        used.extend(needs);
    }
    used.sort_unstable();
    used.dedup();

    // A piece can stand for several signatures (ascii and wide); they share one slot.
    let mut built: Vec<Vec<Draft>> = Vec::with_capacity(subsignatures);
    let mut fixed = Vec::with_capacity(subsignatures);
    for (slot, field) in fields[3..].iter().enumerate() {
        if pcre_slots.contains(&slot) {
            fixed.push(0);
            built.push(Vec::new());
            continue;
        }
        // A piece goes by its logical signature's name, so it is not given a copy of it.
        let variants = match parse_piece("", target, field.trim()) {
            Ok(variants) if used.binary_search(&slot).is_ok() => variants,
            // A sub-signature the expression never asks about cannot change its answer: ClamAV
            // counts its matches for nothing (often it only triggers a regular expression), so
            // it is not searched for here, whatever it is.
            _ if used.binary_search(&slot).is_err() => Vec::new(),
            Ok(_) => unreachable!("a used piece is matched above"),
            Err(reason) => return Err(reason),
        };
        fixed.push(variants.first().map_or(0, fixed_bytes_narrow));
        built.push(variants);
    }
    // A regular expression is only tried once its trigger holds, so it is as strong as that. One
    // in a signature confined to a container is as strong as the literal bytes it needs as well:
    // such signatures may be judged with no piece found (see below), and ClamAV's for mail are
    // just a ZIP's first two bytes and a name inside it (`0:504b` and `0/Remittance\.vbs/`).
    let confined = conditions.container.is_some();
    for pcre in &pcre {
        let literal = if confined { pcre.literal_bytes } else { 0 };
        fixed[usize::from(pcre.slot)] = pcre.trigger.required_bytes(&fixed) + literal;
    }
    // A logical signature is judged only once one of its pieces is found, so one found by its
    // anchor must be needed for it to hold: deferred pieces are only counted then. One confined
    // to a container is judged in every file that comes out of it instead, if it must be: few
    // files do, and few signatures are so confined.
    let mut unanchored = false;
    if built.iter().flatten().any(|piece| piece.deferred) {
        let mut anchored: Vec<usize> = built
            .iter()
            .zip(&fixed)
            .map(|(variants, fixed)| {
                if variants.iter().any(|piece| piece.deferred) {
                    0
                } else {
                    *fixed
                }
            })
            .collect();
        for pcre in &pcre {
            anchored[usize::from(pcre.slot)] = pcre.trigger.required_bytes(&anchored);
        }
        if expression.required_bytes(&anchored) == 0 {
            if !confined {
                return Err(Parsed::TooWeak);
            }
            unanchored = true;
        }
    }
    defer_placed_pieces(&expression, &pcre, &fixed, &mut built);
    defer_weak_pieces(&expression, &pcre, &fixed, &mut built);
    let needed = expression.required_bytes(&fixed);
    let floor = if matches!(expression, Expr::Seen(_)) {
        MIN_FIXED_BYTES
    } else {
        MIN_LOGICAL_FIXED_BYTES
    };
    if needed < floor {
        return Err(Parsed::TooWeak);
    }

    let mut pieces = Vec::new();
    for (slot, variants) in built.into_iter().enumerate() {
        for piece in variants {
            pieces.push((slot as u8, piece));
        }
    }
    Ok(LogicalDraft {
        name,
        conditions,
        expression,
        slots: subsignatures,
        pieces,
        pcre,
        unanchored,
    })
}

/// The most signatures one line's alternatives may be written out into.
const MAX_VARIANTS: usize = 64;

/// An `.ndb` line too weak as written, as the signatures its alternatives of fixed bytes give when
/// written out, if each of them has enough fixed bytes and a run to find it by:
/// `(8a|86)0366(29|31)...` as `8a036629...`, `8a036631...`, `86036629...` and so on, under the
/// line's name. A text matches one of them where it matches the line, so the line is matched as
/// ClamAV matches it, by bytes it never had a run of four of.
fn expanded_line(line: &str) -> Option<Vec<Draft>> {
    let fields: Vec<&str> = line.trim().split(':').collect();
    if fields.len() < 4 {
        return None;
    }
    let (name, target, offset) = (
        fields[0].trim(),
        Target::from_number(fields[1].trim())?,
        parse_offset(fields[2].trim())?,
    );
    let mut variants: Vec<Vec<DraftPart>> = vec![Vec::new()];
    for part in parse_hex(fields[3].trim()).ok()? {
        match part {
            DraftPart::Choice {
                alternatives,
                negated: false,
            } if alternatives
                .iter()
                .all(|alternative| alternative.iter().all(|unit| unit.byte().is_some())) =>
            {
                if variants.len().saturating_mul(alternatives.len()) > MAX_VARIANTS {
                    return None;
                }
                let mut written = Vec::with_capacity(variants.len() * alternatives.len());
                for variant in &variants {
                    for alternative in &alternatives {
                        let mut parts = variant.clone();
                        push_bytes(&mut parts, alternative);
                        written.push(parts);
                    }
                }
                variants = written;
            }
            DraftPart::Bytes(bytes) => {
                for variant in &mut variants {
                    push_bytes(variant, &bytes);
                }
            }
            other => {
                for variant in &mut variants {
                    variant.push(other.clone());
                }
            }
        }
    }
    if variants.len() < 2 {
        return None;
    }
    variants
        .into_iter()
        .map(
            |parts| match build_from_parts(name, target, offset, parts, MIN_FIXED_BYTES) {
                Parsed::Kept(draft) => Some(draft),
                _ => None,
            },
        )
        .collect()
}

/// Adds `bytes` to the end of `parts`, to the bytes already there if it ends in some, so that a
/// run to find a signature by may span them.
fn push_bytes(parts: &mut Vec<DraftPart>, bytes: &[Unit]) {
    if bytes.is_empty() {
        return;
    }
    if let Some(DraftPart::Bytes(last)) = parts.last_mut() {
        *last = last.iter().chain(bytes).copied().collect();
    } else {
        parts.push(DraftPart::Bytes(bytes.into()));
    }
}

/// The longest shift a piece tied to a place may have to be checked there rather than searched
/// for: each place it may start at is tried.
const MAX_PLACED_SHIFT: u32 = 64 << 10;

/// Defers the pieces of a logical signature that are tied to a place (`0:4d5a9000`, `EP+0:e8`),
/// so they are checked there once the scan is over, where the signature is in question, rather
/// than searched for in every file: a short anchor such as a line break and some spaces at the
/// start of a file is found all through other files, and each time checked for nothing. The
/// count is the same either way. A piece stays searched for if the expression could otherwise
/// hold without any piece found by its anchor, since the signature is only judged once one is.
fn defer_placed_pieces(
    expression: &Expr,
    pcre: &[Pcre],
    fixed: &[usize],
    built: &mut [Vec<Draft>],
) {
    let placeable = |variants: &Vec<Draft>| {
        !variants.is_empty() && variants.iter().all(|draft| {
            !draft.deferred
                && draft.offset.base != Base::Anywhere
                && draft.offset.shift <= MAX_PLACED_SHIFT
                && matches!(draft.parts.first(), Some(DraftPart::Bytes(bytes)) if !bytes.is_empty())
        })
    };
    let mut anchored: Vec<usize> = built
        .iter()
        .zip(fixed)
        .map(|(variants, fixed)| {
            if variants.iter().any(|draft| draft.deferred) {
                0
            } else {
                *fixed
            }
        })
        .collect();
    for slot in 0..built.len() {
        if !placeable(&built[slot]) {
            continue;
        }
        let kept = std::mem::replace(&mut anchored[slot], 0);
        let mut trial = anchored.clone();
        for pcre in pcre {
            trial[usize::from(pcre.slot)] = pcre.trigger.required_bytes(&trial);
        }
        if expression.required_bytes(&trial) == 0 {
            anchored[slot] = kept;
            continue;
        }
        for draft in &mut built[slot] {
            draft.deferred = true;
            (draft.anchor_part, draft.anchor_start, draft.anchor_len) = (0, 0, 0);
        }
    }
}

/// How rare, in bits (see [`window_score`]), a piece's anchor must be for the piece to stand for
/// its logical signature on its own: the 16 bytes of a URL or a code sequence score 80 to 120,
/// "Microsoft" 38, and the latter is in two clean files out of three.
const STRONG_ANCHOR_BITS: f32 = 48.0;

/// How common, in the same bits, a piece's anchor must be for the piece to be counted after the
/// scan rather than searched for, when a strong piece stands for its signature: UTF-16 "at"
/// scores 3, "size" 13, "windows" 27. Each such piece is counted with a pass over the text of
/// its own wherever its signature is in question, and a strong piece's anchor is still found
/// often in a large library ("GetProcAddress"): deferring the pieces up to 32 bits as well cut
/// the anchors found in the clean corpus by a further 17% but made 60 MB libraries 5% slower,
/// and deferring them all made those take half as long again.
const WEAK_ANCHOR_BITS: f32 = 24.0;

/// How rare `draft`'s anchor is, as the scan finds it: in lowercase, whatever its case.
fn anchor_bits(draft: &Draft) -> f32 {
    let Some(DraftPart::Bytes(units)) = draft.parts.get(draft.anchor_part) else {
        return 0.0;
    };
    let anchor: Vec<u8> = units
        .iter()
        .skip(draft.anchor_start)
        .take(draft.anchor_len)
        .filter_map(|unit| unit.byte())
        .map(|byte| byte.to_ascii_lowercase())
        .collect();
    window_score(&anchor)
}

/// Defers the weak pieces of a logical signature (see [`WEAK_ANCHOR_BITS`]) that cannot hold
/// without one of its strong ones, whose anchor is rare (see [`STRONG_ANCHOR_BITS`]): the
/// signature is only judged once a piece is found by its anchor, so a weak piece is then counted
/// once the scan is over, as a deferred piece is, rather than searched for in every file. Four
/// bytes of UTF-16 text, `at`, were found 386,000 times in the clean corpus for a signature that
/// also needs the 66 bytes of a path. The count is the same either way. Pieces that match in
/// either case stay searched for, since their probe could only be looked for byte by byte.
fn defer_weak_pieces(expression: &Expr, pcre: &[Pcre], fixed: &[usize], built: &mut [Vec<Draft>]) {
    let strong: Vec<bool> = built
        .iter()
        .map(|variants| {
            !variants.is_empty()
                && variants
                    .iter()
                    .all(|draft| !draft.deferred && anchor_bits(draft) >= STRONG_ANCHOR_BITS)
        })
        .collect();
    let mut trial: Vec<usize> = fixed
        .iter()
        .zip(&strong)
        .map(|(fixed, strong)| if *strong { *fixed } else { 0 })
        .collect();
    for pcre in pcre {
        trial[usize::from(pcre.slot)] = pcre.trigger.required_bytes(&trial);
    }
    if expression.required_bytes(&trial) == 0 {
        return;
    }
    for (variants, strong) in built.iter_mut().zip(strong) {
        let deferrable = |draft: &Draft| {
            draft.deferred
                || (draft.offset.base == Base::Anywhere
                    && !draft.fold
                    && anchor_bits(draft) < WEAK_ANCHOR_BITS)
        };
        if strong || !variants.iter().all(deferrable) {
            continue;
        }
        // An anchored piece's anchor is the rarest run it has, and serves as its probe.
        for draft in variants {
            draft.deferred = true;
        }
    }
}

fn parse_line(line: &str) -> Parsed {
    match parse_line_with(line, MIN_FIXED_BYTES) {
        Parsed::TooWeak => placed_line(line).unwrap_or(Parsed::TooWeak),
        parsed => parsed,
    }
}

/// An `.ndb` line with enough fixed bytes but no run of them to be found by, kept to be checked in
/// its place (see [`PatternSet::placed`]) if it is tied to one and starts with bytes.
fn placed_line(line: &str) -> Option<Parsed> {
    let fields: Vec<&str> = line.trim().split(':').collect();
    let (name, target, offset) = (
        fields.first()?.trim(),
        Target::from_number(fields.get(1)?.trim())?,
        parse_offset(fields.get(2)?.trim())?,
    );
    if offset.base == Base::Anywhere || offset.shift > MAX_PLACED_SHIFT {
        return None;
    }
    let parts = parse_hex(fields.get(3)?.trim()).ok()?;
    if fixed_in(&parts) < MIN_FIXED_BYTES {
        return None;
    }
    deferred_draft(name, target, offset, parts).map(Parsed::Kept)
}

/// An `.ndb` line, kept if it has at least `min_fixed` fixed bytes.
fn parse_line_with(line: &str, min_fixed: usize) -> Parsed {
    let fields: Vec<&str> = line.trim().split(':').collect();
    if fields.len() < 4 {
        return Parsed::Unsupported("ndb: malformed line");
    }
    let name = fields[0].trim();
    if name.is_empty() {
        return Parsed::Unsupported("ndb: malformed line");
    }
    let Some(target) = Target::from_number(fields[1].trim()) else {
        return Parsed::Unsupported("ndb: target type (Flash, ...)");
    };
    let Some(offset) = parse_offset(fields[2].trim()) else {
        return Parsed::Unsupported("ndb: offset form");
    };
    // Entry point and section offsets only mean something in a PE.
    if matches!(offset.base, Base::EntryPoint(_) | Base::Section { .. }) && target != Target::Pe {
        return Parsed::Unsupported("ndb: PE offset on a non-PE target");
    }
    build_signature(name, target, offset, fields[3].trim(), min_fixed)
}

/// A signature from its parts, kept only if it has at least `min_fixed` fixed bytes and a fixed
/// run to find it by.
fn build_signature(
    name: &str,
    target: Target,
    offset: Offset,
    hex: &str,
    min_fixed: usize,
) -> Parsed {
    match parse_hex(hex) {
        Ok(parts) => build_from_parts(name, target, offset, parts, min_fixed),
        Err(reason) => Parsed::Unsupported(reason),
    }
}

/// [`build_signature`] from parsed parts.
fn build_from_parts(
    name: &str,
    target: Target,
    offset: Offset,
    parts: Vec<DraftPart>,
    min_fixed: usize,
) -> Parsed {
    if fixed_in(&parts) < min_fixed {
        return Parsed::TooWeak;
    }
    let Some((anchor_part, anchor_start, anchor_len)) = best_anchor(&parts) else {
        return Parsed::TooWeak;
    };
    Parsed::Kept(Draft {
        name: name.into(),
        target,
        offset,
        parts: parts.into_boxed_slice(),
        anchor_part,
        anchor_start,
        anchor_len,
        piece: false,
        fold: false,
        fullword: false,
        deferred: false,
    })
}

/// A piece of a logical signature from its parts, like [`build_signature`] with the floor of
/// [`MIN_ANCHOR`] fixed bytes; one with no anchor to be found by is kept deferred (see
/// [`Draft::deferred`]) if it can be counted cheaply: tied to a place by its first part, or with
/// a run of at least [`MIN_PROBE`] fixed bytes to look for. How strong its logical signature is
/// in all is judged on all of its pieces.
fn build_piece(name: &str, target: Target, offset: Offset, hex: &str) -> Result<Draft, Parsed> {
    match build_signature(name, target, offset, hex, MIN_ANCHOR) {
        Parsed::Kept(draft) => Ok(draft),
        Parsed::TooWeak => {
            let parts = parse_hex(hex).map_err(Parsed::Unsupported)?;
            deferred_draft(name, target, offset, parts).ok_or(Parsed::TooWeak)
        }
        other => Err(other),
    }
}

/// The shortest run of fixed bytes a deferred piece that may be anywhere is looked for by.
const MIN_PROBE: usize = 2;

/// `parts` as a deferred piece, with its probe; `None` if it has none it can be counted by.
fn deferred_draft(
    name: &str,
    target: Target,
    offset: Offset,
    parts: Vec<DraftPart>,
) -> Option<Draft> {
    let (anchor_part, anchor_start, anchor_len) = if offset.base == Base::Anywhere {
        // The rarest window of up to `MAX_ANCHOR` fixed bytes, as an anchor is chosen: each place
        // the probe is found costs a check of the whole piece. `04 00 00 00`, the longest run of
        // one piece, is in a 60 MB .NET library millions of times; `c7 44 24`, another, hardly.
        let mut best: Option<(f32, usize, usize, usize)> = None;
        for (index, part) in parts.iter().enumerate() {
            let DraftPart::Bytes(bytes) = part else {
                continue;
            };
            let mut start = 0;
            while start < bytes.len() {
                let run: Vec<u8> = bytes[start..]
                    .iter()
                    .map_while(|unit| unit.byte())
                    .collect();
                if run.len() >= MIN_PROBE {
                    let width = run.len().min(MAX_ANCHOR);
                    for offset in 0..=run.len() - width {
                        let score = window_score(&run[offset..offset + width]);
                        if best.is_none_or(|(top, ..)| score > top) {
                            best = Some((score, index, start + offset, width));
                        }
                    }
                }
                start += run.len().max(1);
            }
        }
        best.map(|(_, index, start, width)| (index, start, width))?
    } else {
        // Tied to a place: checked there, from its first part, which must be bytes.
        match parts.first() {
            Some(DraftPart::Bytes(bytes)) if !bytes.is_empty() => (0, 0, 0),
            _ => return None,
        }
    };
    Some(Draft {
        name: name.into(),
        target,
        offset,
        parts: parts.into_boxed_slice(),
        anchor_part,
        anchor_start,
        anchor_len,
        piece: false,
        fold: false,
        fullword: false,
        deferred: true,
    })
}

/// The longest window of a signature's fixed bytes searched for as its anchor.
const MAX_ANCHOR: usize = 16;
/// A window with fewer different bytes than this (padding, a run of no-ops) is not worth
/// searching for, whatever its length.
const MIN_DISTINCT_BYTES: usize = 3;

/// How surprising each byte is after each other byte in the programs, libraries and text files of
/// a Windows install: -log2 of its probability, times 16, row-major by the previous byte. Built by
/// tools/New-AnchorBigrams.ps1.
static BIGRAM_SURPRISAL: &[u8; 65536] = include_bytes!("../../assets/anchor-bigrams.bin");

/// Bits of surprise in a run of bytes, pair by pair.
fn chain_bits(bytes: impl Iterator<Item = u8>) -> f32 {
    let mut previous: Option<u8> = None;
    let mut bits = 0.0;
    for byte in bytes {
        if let Some(previous) = previous {
            bits += f32::from(BIGRAM_SURPRISAL[(usize::from(previous) << 8) | usize::from(byte)]);
        }
        previous = Some(byte);
    }
    bits / 16.0
}

/// How unlikely `window` is to turn up in an ordinary file, in bits, measured rather than
/// guessed: an anchor that is common costs a full signature check every time it is found.
///
/// Text stored as UTF-16 is scored by its letters alone. Byte pairs only ever see a letter next
/// to a zero there, so "Windows" would look as rare as gibberish, and it is in the version
/// information of every program: one such anchor once stood in front of 1,209 signatures.
fn window_score(window: &[u8]) -> f32 {
    if window.len() >= 4 {
        for zeros_at in 0..2 {
            if window
                .iter()
                .skip(zeros_at)
                .step_by(2)
                .all(|byte| *byte == 0)
            {
                return chain_bits(window.iter().skip(1 - zeros_at).step_by(2).copied());
            }
        }
    }
    chain_bits(window.iter().copied())
}

/// Where to search for a signature: the rarest window of up to [`MAX_ANCHOR`] fixed bytes inside
/// any one run of them, as `(part, start in part, length)`. `None` if there is no window of at
/// least [`MIN_ANCHOR`] bytes with [`MIN_DISTINCT_BYTES`] different ones. A rare window means few
/// false candidates, which is what a scan's speed is made of.
fn best_anchor(parts: &[DraftPart]) -> Option<(usize, usize, usize)> {
    let mut best: Option<(f32, usize, usize, usize)> = None;
    let mut run: Vec<u8> = Vec::new();
    // How often each byte value is in the current window, kept as the window slides: a run of
    // 4,000 bytes has as many windows, and counting each afresh was most of a database load.
    let mut counts = [0u16; 256];
    for (index, part) in parts.iter().enumerate() {
        let DraftPart::Bytes(bytes) = part else {
            continue;
        };
        let mut start = 0;
        while start < bytes.len() {
            if bytes[start].byte().is_none() {
                start += 1;
                continue;
            }
            run.clear();
            run.extend(bytes[start..].iter().map_while(|unit| unit.byte()));
            if run.len() >= MIN_ANCHOR {
                let width = run.len().min(MAX_ANCHOR);
                let mut distinct = 0;
                for &byte in &run[..width] {
                    counts[byte as usize] += 1;
                    distinct += usize::from(counts[byte as usize] == 1);
                }
                for offset in 0..=run.len() - width {
                    if offset > 0 {
                        let (gone, new) = (run[offset - 1], run[offset + width - 1]);
                        counts[gone as usize] -= 1;
                        distinct -= usize::from(counts[gone as usize] == 0);
                        counts[new as usize] += 1;
                        distinct += usize::from(counts[new as usize] == 1);
                    }
                    if distinct < MIN_DISTINCT_BYTES {
                        continue;
                    }
                    let score = window_score(&run[offset..offset + width]);
                    if best.is_none_or(|(top, ..)| score > top) {
                        best = Some((score, index, start + offset, width));
                    }
                }
                for &byte in &run[run.len() - width..] {
                    counts[byte as usize] = 0;
                }
            }
            start += run.len();
        }
    }
    best.map(|(_, index, start, width)| (index, start, width))
}

/// The value of one hex digit, either case.
fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// The byte two hex digits spell, either case.
fn hex_byte(high: u8, low: u8) -> Option<u8> {
    Some(hex_digit(high)? << 4 | hex_digit(low)?)
}

/// How many pieces a logical signature may have.
const MAX_LOGICAL_SUBSIGNATURES: usize = 64;

/// Fixed bytes of a piece that may be wide: the zeros between characters say nothing.
fn fixed_bytes_narrow(signature: &Draft) -> usize {
    let bytes = fixed_in(&signature.parts);
    match signature.parts.first() {
        Some(DraftPart::Bytes(run))
            if run.len() >= 2
                && run
                    .iter()
                    .skip(1)
                    .step_by(2)
                    .all(|unit| unit.byte() == Some(0)) =>
        {
            bytes / 2
        }
        _ => bytes,
    }
}

/// How many fully fixed bytes `parts` must find. Nibbles, alternatives and the byte of a
/// `[n-m]` range narrow a match too, but are not counted: a signature is judged strong enough
/// on what it pins down exactly.
fn fixed_in(parts: &[DraftPart]) -> usize {
    parts
        .iter()
        .map(|part| match part {
            DraftPart::Bytes(bytes) => bytes.iter().filter(|unit| unit.mask == 0xff).count(),
            _ => 0,
        })
        .sum()
}

/// `Target:1,FileSize:100-2000,NumberOfSections:3-5,Container:CL_TYPE_ZIP,Engine:51-255` into a
/// target and the conditions on the file. A key this matcher does not model, or a container it
/// never opens, makes the signature unsupported: ignoring a condition would widen it.
fn parse_target_block(text: &str) -> Option<(Target, Conditions)> {
    let mut target = None;
    let mut conditions = Conditions::default();
    let range = |value: &str| -> Option<(u64, u64)> {
        let (least, most) = value.trim().split_once('-')?;
        Some((least.parse().ok()?, most.parse().ok()?))
    };
    for entry in text.split(',') {
        let (key, value) = entry.split_once(':')?;
        match key.trim() {
            "Target" => target = Some(Target::from_number(value.trim())?),
            "FileSize" => conditions.file_size = Some(range(value)?),
            "NumberOfSections" => {
                let (least, most) = range(value)?;
                conditions.sections = Some((
                    u16::try_from(least).ok()?,
                    u16::try_from(most.min(u64::from(u16::MAX))).ok()?,
                ));
            }
            "Container" => {
                conditions.container = Some(match value.trim() {
                    "CL_TYPE_ANY" => None,
                    name => Some(super::container::Container::from_clamav(name)?),
                });
            }
            // The engine versions ClamAV signatures need are all older than this matcher.
            "Engine" => {}
            _ => return None,
        }
    }
    let target = target?;
    // Section counts are a PE's.
    if conditions.sections.is_some() && target != Target::Pe {
        return None;
    }
    Some((target, conditions))
}

/// What a logical signature asks of the whole file, beyond its pieces.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Conditions {
    /// Inclusive bounds on the size of the whole file.
    file_size: Option<(u64, u64)>,
    /// Inclusive bounds on how many sections its PE header declares.
    sections: Option<(u16, u16)>,
    /// That the file came out of a container: of this kind, or (`Some(None)`) any kind.
    container: Option<Option<super::container::Container>>,
}

/// What is known of the file a scan judges logical signatures for.
#[derive(Debug, Clone, Copy)]
struct Facts<'a> {
    file_size: u64,
    /// How many sections its PE header declares, if it is a PE.
    sections: Option<u16>,
    container: Option<super::container::Container>,
    /// The text itself and where a PE's parts are in it, which PCRE sub-signatures search.
    text: &'a [u8],
    layout: &'a PeLayout,
}

impl Conditions {
    fn hold(&self, facts: &Facts) -> bool {
        self.file_size
            .is_none_or(|(least, most)| (least..=most).contains(&facts.file_size))
            && self.sections.is_none_or(|(least, most)| {
                facts
                    .sections
                    .is_some_and(|count| (least..=most).contains(&count))
            })
            && self
                .container
                .is_none_or(|wanted| match (wanted, facts.container) {
                    (_, None) => false,
                    (None, Some(_)) => true,
                    (Some(kind), Some(actual)) => kind == actual,
                })
    }
}

/// A PCRE sub-signature of a logical signature: `[offset:]trigger/pattern/[flags]`.
///
/// ClamAV judges one once the scan is over (matcher-pcre.c): if its trigger, a logical expression
/// over the other pieces' counts, holds, it runs the expression over the file from the offset,
/// and counts one match, or every match with the `g` flag, each search starting where the last
/// match ended. At a fixed offset with no shift the match must start at the offset itself, unless
/// the `r` (rolling) flag lets it start anywhere after; with a shift `n,m` it must start within
/// `m` bytes of `n`, and with the `e` (encompass) flag end there too. This matcher runs it with
/// the `regex` crate, which reads ClamAV's patterns the same way wherever it accepts them: bytes
/// rather than Unicode, the flags `i`, `m`, `s`, `x`, `U`, `A` and `E` as PCRE has them. What it
/// does not accept (backreferences, lookaround, atomic groups, ...) leaves the signature
/// unsupported, never guessed at.
#[derive(Debug, Clone)]
struct Pcre {
    /// Which sub-signature it is.
    slot: u8,
    trigger: Expr,
    /// The expression, wrapped in `\A(?:...)` when `anchored`.
    regex: LazyRegex,
    /// Whether a match must start where each search starts.
    anchored: bool,
    /// Where matching starts: the start of the file unless the piece gives an offset.
    offset: Offset,
    /// Count every match (`g`), not just the first.
    global: bool,
    /// Whether the shift bounds where matches end (`e`) rather than only where they start.
    encompass: bool,
    /// Whether the pattern can match at the end of the text (`$`, `\z`, `\Z`): on a file's start
    /// only, that would be the end of the start, so it is not run there.
    ends_at_end: bool,
    /// Whether that end may also be just before a final newline, as PCRE has `$` without the `m`
    /// or `E` flags, and `\Z`.
    end_before_newline: bool,
    /// How many bytes every match holds as written: `Remittance\.vbs` 14, `[0-9]{8}\.exe` 4.
    literal_bytes: usize,
}

impl Pcre {
    /// How often it matches, given the other pieces' counts: zero unless its trigger holds.
    fn matches(&self, counts: &[u32], facts: &Facts<'_>) -> u32 {
        if !self.trigger.holds(counts) {
            return 0;
        }
        let truncated = (facts.text.len() as u64) < facts.file_size;
        if truncated && self.ends_at_end {
            return 0;
        }
        // Offsets from the end are from the end of the file, which a start alone does not reach.
        let file_len = usize::try_from(facts.file_size).unwrap_or(usize::MAX);
        let start = match self.offset.base {
            Base::Anywhere => Some(0),
            base => facts.layout.resolve(base, file_len),
        };
        let Some(mut haystack) = start.and_then(|start| facts.text.get(start..)) else {
            return 0;
        };
        let shift = self.offset.shift as usize;
        if self.encompass && shift != 0 {
            haystack = &haystack[..haystack.len().min(shift)];
        }
        // Without `e`, a shift bounds only where a match starts.
        let latest_start = (!self.encompass && shift != 0).then_some(shift);
        let mut count = self.count_in(haystack, latest_start);
        if self.end_before_newline {
            if let Some(trimmed) = haystack.strip_suffix(b"\n") {
                count = count.max(self.count_in(trimmed, latest_start));
            }
        }
        count
    }

    /// The matches in `haystack` that start no later than `latest_start`: the first, or all of
    /// them with `g`, each search starting where the last match ended.
    fn count_in(&self, haystack: &[u8], latest_start: Option<usize>) -> u32 {
        let Some(regex) = self.regex.get() else {
            return 0;
        };
        let mut count = 0u32;
        let mut at = 0;
        while at <= haystack.len() {
            // An anchored expression is run on the rest of the text, so that its `\A` is where
            // the search starts, as PCRE anchors at its start offset.
            let found = if self.anchored {
                regex
                    .find(&haystack[at..])
                    .map(|found| (at + found.start(), at + found.end()))
            } else {
                regex
                    .find_at(haystack, at)
                    .map(|found| (found.start(), found.end()))
            };
            let Some((first, last)) = found else {
                break;
            };
            if latest_start.is_some_and(|latest| first > latest) {
                break;
            }
            count = count.saturating_add(1);
            if !self.global {
                break;
            }
            // An empty match would be found again where it is; ClamAV would loop on it.
            at = if last > at { last } else { at + 1 };
        }
        count
    }
}

/// A PCRE pattern as the `regex` crate reads it, built when it is first run. Most never are:
/// their triggers hold on few files, and all 682 of ClamAV's database kept built added 33 MB to
/// the service's working set. Whether it builds is known at load, where it is built and dropped.
#[derive(Debug, Clone)]
struct LazyRegex {
    source: Box<str>,
    /// The PCRE flags among `imsxU`.
    flags: Box<str>,
    built: std::sync::OnceLock<Option<regex::bytes::Regex>>,
}

impl LazyRegex {
    fn new(source: String, flags: &str) -> Result<Self, regex::Error> {
        let lazy = Self {
            source: source.into(),
            flags: flags
                .chars()
                .filter(|flag| "imsxU".contains(*flag))
                .collect(),
            built: std::sync::OnceLock::new(),
        };
        lazy.build()?;
        Ok(lazy)
    }

    fn build(&self) -> Result<regex::bytes::Regex, regex::Error> {
        let has = |flag: char| self.flags.contains(flag);
        regex::bytes::RegexBuilder::new(&self.source)
            .unicode(false)
            .case_insensitive(has('i'))
            .multi_line(has('m'))
            .dot_matches_new_line(has('s'))
            .ignore_whitespace(has('x'))
            .swap_greed(has('U'))
            .size_limit(1 << 20)
            .build()
    }

    /// See [`literal_bytes`]; none if it cannot be read, which it could if it built.
    fn literal_bytes(&self) -> usize {
        let has = |flag: char| self.flags.contains(flag);
        regex_syntax::ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .case_insensitive(has('i'))
            .multi_line(has('m'))
            .dot_matches_new_line(has('s'))
            .ignore_whitespace(has('x'))
            .swap_greed(has('U'))
            .build()
            .parse(&self.source)
            .map_or(0, |hir| literal_bytes(&hir))
    }

    /// The built expression; `None` only if it no longer builds, which it did at load.
    fn get(&self) -> Option<&regex::bytes::Regex> {
        self.built.get_or_init(|| self.build().ok()).as_ref()
    }
}

/// Where a PCRE pattern can match at the end of its text: `$` outside a character class, `\z`
/// or `\Z`; and whether it uses `\Z`, which the `regex` crate spells `\z`. Returns the pattern
/// with `\Z` so respelled, whether it has `$`, and whether it has `\Z` or `\z`.
fn end_anchors(pattern: &str) -> (String, bool, bool, bool) {
    let mut respelled = String::with_capacity(pattern.len());
    let (mut dollar, mut big_z, mut small_z) = (false, false, false);
    let mut in_class = false;
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('Z') if !in_class => {
                    big_z = true;
                    respelled.push_str("\\z");
                }
                Some(escaped) => {
                    small_z |= escaped == 'z' && !in_class;
                    respelled.push('\\');
                    respelled.push(escaped);
                }
                None => respelled.push('\\'),
            },
            '[' if !in_class => {
                in_class = true;
                respelled.push(c);
                // A `]` first in a class (after any `^`) is a member, not its end.
                if chars.peek() == Some(&'^') {
                    respelled.push(chars.next().unwrap_or('^'));
                }
                if chars.peek() == Some(&']') {
                    respelled.push(chars.next().unwrap_or(']'));
                }
            }
            ']' if in_class => {
                in_class = false;
                respelled.push(c);
            }
            '$' if !in_class => {
                dollar = true;
                respelled.push(c);
            }
            _ => respelled.push(c),
        }
    }
    (respelled, dollar, big_z, small_z)
}

/// Reads a PCRE sub-signature; see [`Pcre`].
fn parse_pcre(text: &str, target: Target) -> Result<Pcre, Parsed> {
    const UNMODELLED: Parsed =
        Parsed::Unsupported("ldb piece: regular expression this matcher cannot run");
    let (prefix, rest) = text.split_once('/').ok_or(UNMODELLED)?;
    let (pattern, flags) = rest.rsplit_once('/').ok_or(UNMODELLED)?;
    let (offset, trigger) = match prefix.split_once(':') {
        Some((offset, trigger)) => (parse_offset(offset).ok_or(UNMODELLED)?, trigger),
        None => (
            Offset {
                base: Base::Anywhere,
                shift: 0,
            },
            prefix,
        ),
    };
    if matches!(offset.base, Base::EntryPoint(_) | Base::Section { .. }) && target != Target::Pe {
        return Err(Parsed::Unsupported(
            "ldb piece: PE offset on a non-PE target",
        ));
    }
    // ClamAV allows a regular expression with no trigger, run on every file; it is not run here.
    let trigger = Expr::parse(trigger.trim()).ok_or(Parsed::Unsupported(
        "ldb piece: regular expression without a trigger",
    ))?;
    let has = |flag: char| flags.contains(flag);
    // ClamAV refuses a database with any other flag.
    if flags
        .chars()
        .any(|flag| !"gre".contains(flag) && !"ismxAEU".contains(flag))
    {
        return Err(Parsed::Unsupported(
            "ldb piece: regular expression flag this matcher has no counterpart for",
        ));
    }
    // Anchored by the `A` flag, or by a fixed offset with no shift and no `r` (ClamAV sets
    // PCRE2_ANCHORED when `!rolling && !adjshift && offset != CLI_OFF_ANY`).
    let anchored = has('A') || (!has('r') && offset.shift == 0 && offset.base != Base::Anywhere);
    let (respelled, dollar, big_z, small_z) = end_anchors(pattern);
    // `$` is the end, or just before a final newline, unless `E` makes it the end only; with `m`
    // it is before any newline, as `regex` has it with `m` too.
    let end_before_newline = big_z || (dollar && !has('m') && !has('E'));
    let source = if anchored {
        format!("\\A(?:{respelled})")
    } else {
        respelled
    };
    let regex = LazyRegex::new(source, flags).map_err(|_| UNMODELLED)?;
    let literal_bytes = regex.literal_bytes();
    Ok(Pcre {
        slot: 0,
        trigger,
        regex,
        anchored,
        offset,
        global: has('g'),
        encompass: has('e'),
        ends_at_end: dollar || big_z || small_z,
        end_before_newline,
        literal_bytes,
    })
}

/// How many bytes every match of `hir` holds as written: a literal byte, or a letter in either
/// case, counts; a class of more, or anything optional, does not; of alternatives, the fewest.
fn literal_bytes(hir: &regex_syntax::hir::Hir) -> usize {
    use regex_syntax::hir::{Class, HirKind};
    match hir.kind() {
        HirKind::Literal(literal) => literal.0.len(),
        HirKind::Class(class) => {
            let mut members: Vec<u8> = Vec::new();
            match class {
                Class::Bytes(bytes) => {
                    for range in bytes.iter() {
                        if usize::from(range.end() - range.start()) + members.len() >= 2 {
                            return 0;
                        }
                        members.extend(range.start()..=range.end());
                    }
                }
                Class::Unicode(unicode) => {
                    for range in unicode.iter() {
                        let (start, end) = (u32::from(range.start()), u32::from(range.end()));
                        if end > 0x7f || (end - start) as usize + members.len() >= 2 {
                            return 0;
                        }
                        members.extend(start as u8..=end as u8);
                    }
                }
            }
            match members[..] {
                [_] => 1,
                [one, other] if one.eq_ignore_ascii_case(&other) && one.is_ascii_alphabetic() => 1,
                _ => 0,
            }
        }
        HirKind::Capture(capture) => literal_bytes(&capture.sub),
        HirKind::Concat(parts) => parts
            .iter()
            .map(literal_bytes)
            .fold(0, usize::saturating_add),
        HirKind::Alternation(choices) => choices.iter().map(literal_bytes).min().unwrap_or(0),
        HirKind::Repetition(repetition) => {
            literal_bytes(&repetition.sub).saturating_mul(repetition.min.min(64) as usize)
        }
        HirKind::Empty | HirKind::Look(_) => 0,
    }
}

/// One piece of a logical signature: `hex`, `offset:hex`, either followed by `::modifiers`.
/// Regular expressions and macros are not modelled. The modifiers `i` (either case), `w` (wide,
/// each byte followed by a zero), `a` (ascii, the default; with `w`, both) and `f` (fullword) are,
/// `w` only on a piece that is a plain run of bytes. A wide and ascii piece is two signatures.
fn parse_piece(name: &str, target: Target, text: &str) -> Result<Vec<Draft>, Parsed> {
    if text.is_empty() {
        return Err(Parsed::Unsupported("ldb: empty piece"));
    }
    if text.starts_with("fuzzy_img#") {
        return Err(Parsed::Unsupported("ldb piece: image fuzzy hash"));
    }
    if text.starts_with('/') {
        return Err(Parsed::Unsupported("ldb piece: regular expression"));
    }
    if text.contains('$') {
        return Err(Parsed::Unsupported("ldb piece: macro"));
    }
    // A regular expression, with or without the pieces that trigger it before its `/`.
    if text.contains('/') {
        return Err(Parsed::Unsupported("ldb piece: regular expression"));
    }
    if text.contains('#') {
        return Err(Parsed::Unsupported("ldb piece: byte comparison"));
    }
    let (body, modifiers) = match text.split_once("::") {
        Some((body, modifiers)) => (body, Some(modifiers)),
        None => (text, None),
    };
    let (offset, hex) = match body.split_once(':') {
        Some((offset, hex)) => match parse_offset(offset) {
            Some(offset) => (offset, hex),
            None => return Err(Parsed::Unsupported("ldb piece: offset form")),
        },
        None => (
            Offset {
                base: Base::Anywhere,
                shift: 0,
            },
            body,
        ),
    };
    if matches!(offset.base, Base::EntryPoint(_) | Base::Section { .. }) && target != Target::Pe {
        return Err(Parsed::Unsupported(
            "ldb piece: PE offset on a non-PE target",
        ));
    }
    let Some(modifiers) = modifiers else {
        return build_piece(name, target, offset, hex).map(|signature| vec![signature]);
    };

    let (mut fold, mut wide, mut ascii, mut fullword) = (false, false, false, false);
    for modifier in modifiers.chars() {
        match modifier {
            'i' => fold = true,
            'w' => wide = true,
            'a' => ascii = true,
            'f' => fullword = true,
            _ => {
                return Err(Parsed::Unsupported(
                    "ldb piece: modifier other than i, w, a, f",
                ))
            }
        }
    }
    if wide && fullword {
        return Err(Parsed::Unsupported("ldb piece: fullword on wide text"));
    }
    let literal = parse_literal(hex);
    if wide && literal.is_none() {
        return Err(Parsed::Unsupported(
            "ldb piece: wide modifier on a pattern with wildcards",
        ));
    }
    // Case folding and fullword work on any pattern: only wide needs plain bytes.
    let Some(literal) = literal else {
        return match build_piece(name, target, offset, hex) {
            Ok(mut signature) => {
                // ClamAV refuses a negated alternative in a piece with any modifier.
                if signature
                    .parts
                    .iter()
                    .any(|part| matches!(part, DraftPart::Choice { negated: true, .. }))
                {
                    return Err(Parsed::Unsupported(
                        "ldb piece: negated alternatives with a modifier",
                    ));
                }
                // Where the word must end is not settled with a byte beside the match.
                if fullword
                    && signature
                        .parts
                        .iter()
                        .any(|part| matches!(part, DraftPart::Near { .. }))
                {
                    return Err(Parsed::Unsupported(
                        "ldb piece: fullword with a byte-count range",
                    ));
                }
                signature.fold = fold;
                signature.fullword = fullword;
                Ok(vec![signature])
            }
            Err(reason) => Err(reason),
        };
    };
    // `w` alone is wide only; `wa` is both; no `w` is ascii.
    let mut forms = Vec::new();
    if !wide || ascii {
        forms.push(literal.clone());
    }
    if wide {
        forms.push(literal.iter().flat_map(|byte| [*byte, 0]).collect());
    }
    let mut signatures = Vec::with_capacity(forms.len());
    for bytes in forms {
        let parts = vec![DraftPart::Bytes(
            bytes.into_iter().map(Unit::fixed).collect(),
        )];
        let anchor = best_anchor(&parts).filter(|_| literal.len() >= MIN_ANCHOR);
        let Some((anchor_part, anchor_start, anchor_len)) = anchor else {
            let mut draft = deferred_draft(name, target, offset, parts).ok_or(Parsed::TooWeak)?;
            draft.fold = fold;
            draft.fullword = fullword;
            signatures.push(draft);
            continue;
        };
        signatures.push(Draft {
            name: name.into(),
            target,
            offset,
            parts: parts.into_boxed_slice(),
            anchor_part,
            anchor_start,
            anchor_len,
            piece: false,
            fold,
            fullword,
            deferred: false,
        });
    }
    Ok(signatures)
}

/// Hex digits only: a plain run of bytes.
fn parse_literal(hex: &str) -> Option<Vec<u8>> {
    if hex.is_empty() || !hex.len().is_multiple_of(2) || hex.len() > MAX_SIGNATURE_BYTES * 2 {
        return None;
    }
    hex.as_bytes()
        .chunks(2)
        .map(|pair| hex_byte(pair[0], pair[1]))
        .collect()
}

fn parse_offset(text: &str) -> Option<Offset> {
    let (position, shift) = match text.split_once(',') {
        Some((position, shift)) => (position, shift.parse::<usize>().ok()?),
        None => (text, 0),
    };
    let base = if position == "*" {
        Base::Anywhere
    } else if let Some(distance) = position.strip_prefix("EOF-") {
        Base::FromEnd(distance.parse().ok()?)
    } else if let Some(delta) = position.strip_prefix("EP+") {
        Base::EntryPoint(delta.parse().ok()?)
    } else if let Some(delta) = position.strip_prefix("EP-") {
        Base::EntryPoint(-delta.parse::<i32>().ok()?)
    } else if let Some(delta) = position.strip_prefix("SL+") {
        Base::Section {
            index: None,
            delta: delta.parse().ok()?,
        }
    } else if let Some(rest) = position.strip_prefix('S') {
        let (index, delta) = rest.split_once('+')?;
        Base::Section {
            index: Some(index.parse().ok()?),
            delta: delta.parse().ok()?,
        }
    } else {
        Base::Absolute(position.parse().ok()?)
    };
    // `*` with a shift is meaningless, and a huge shift would make every position a candidate.
    if (base == Base::Anywhere && shift != 0) || shift > 1 << 16 {
        return None;
    }
    Some(Offset {
        base,
        shift: shift as u32,
    })
}

/// Why a hex signature was refused, for the report of what to build next.
const HEX_MALFORMED: &str = "hex: malformed";
const HEX_RANGE_PLACEMENT: &str = "hex: byte-count range [n-m] not beside a lone byte";

/// One unit of a pattern at `text[at..at + 2]`: two hex digits, `??`, or a nibble (`a?`, `?a`).
fn parse_unit(text: &[u8], at: usize) -> Option<Unit> {
    let (high, low) = (*text.get(at)?, *text.get(at + 1)?);
    Some(match (high, low) {
        (b'?', b'?') => Unit::ANY,
        (b'?', low) => Unit {
            value: hex_digit(low)?,
            mask: 0x0f,
        },
        (high, b'?') => Unit {
            value: hex_digit(high)? << 4,
            mask: 0xf0,
        },
        (high, low) => Unit::fixed(hex_byte(high, low)?),
    })
}

/// The inside of `(…)` or `!(…)`: alternatives of hex digits, `??` and nibbles.
///
/// ClamAV takes a single byte, or runs of fixed bytes all of one length, as a set to look up,
/// and anything else as a generic alternative it backtracks through, which may not be negated.
/// Both are one thing here: every alternative is tried in turn.
fn parse_choice(inner: &str, negated: bool) -> Result<DraftPart, &'static str> {
    if matches!(inner, "B" | "L" | "W") {
        return Err("hex: boundary classes (B), (L), (W)");
    }
    if inner.contains('(') {
        return Err("hex: nested alternatives");
    }
    if inner.contains(['{', '}', '*', '[', ']', '!', '~']) {
        return Err("hex: gaps or negation inside alternatives");
    }
    let mut alternatives = Vec::new();
    for member in inner.split('|') {
        let member = member.as_bytes();
        if member.is_empty() || !member.len().is_multiple_of(2) || member.len() > 2 * 255 {
            return Err(HEX_MALFORMED);
        }
        let units = (0..member.len())
            .step_by(2)
            .map(|at| parse_unit(member, at))
            .collect::<Option<Box<[Unit]>>>()
            .ok_or(HEX_MALFORMED)?;
        alternatives.push(units);
    }
    if negated {
        let width = alternatives[0].len();
        if alternatives
            .iter()
            .any(|units| units.len() != width || units.iter().any(|unit| unit.mask != 0xff))
        {
            return Err("hex: negated alternatives of unequal length or with wildcards");
        }
    }
    Ok(DraftPart::Choice {
        alternatives: alternatives.into_boxed_slice(),
        negated,
    })
}

/// Exact gaps shorter than this ClamAV reads as that many `??`; it splits a signature at longer
/// ones, ranged ones and `*`.
const SHORT_GAP: usize = 128;

/// Whether ClamAV splits a signature at the gap `{inside}`.
fn splits_at(inside: &str) -> bool {
    inside.contains('-')
        || inside
            .parse::<usize>()
            .is_ok_and(|exact| exact >= SHORT_GAP)
}

/// `n-m` or `n` inside `[…]`, at most 32 apart from the signature, as ClamAV allows.
fn parse_near_range(text: &str) -> Option<(u8, u8)> {
    let (min, max) = text.split_once('-').unwrap_or((text, text));
    let number = |digits: &str| -> Option<u8> {
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    };
    let (min, max) = (number(min)?, number(max)?);
    (min <= max && max <= 32).then_some((min, max))
}

/// Hex digits, `??`, nibbles, `*`, `{…}`, alternatives `(…)` and `!(…)`, and `[n-m]` ranges into
/// parts. `Err` names what this matcher does not model.
///
/// A database load parses over a million of these, so each run of bytes is allocated once, at its
/// exact size, and adjacent gaps are merged as they are read.
fn parse_hex(text: &str) -> Result<Vec<DraftPart>, &'static str> {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return Err(HEX_MALFORMED);
    }
    if bytes.len() > MAX_SIGNATURE_BYTES * 2 + 64 {
        return Err("hex: longer than 4 KiB");
    }
    let mut parts: Vec<DraftPart> = Vec::new();
    let mut run: Vec<Unit> = Vec::with_capacity(bytes.len() / 2);
    let flush = |run: &mut Vec<Unit>, parts: &mut Vec<DraftPart>| {
        if !run.is_empty() {
            parts.push(DraftPart::Bytes(Box::from(run.as_slice())));
            run.clear();
        }
    };
    let gap = |parts: &mut Vec<DraftPart>, min: usize, max: Option<usize>| match parts.last_mut() {
        Some(DraftPart::Gap {
            min: before,
            max: before_max,
        }) => {
            *before += min;
            *before_max = before_max.zip(max).map(|(left, right)| left + right);
        }
        _ => parts.push(DraftPart::Gap { min, max }),
    };
    // ClamAV splits a signature into parts at `*` and at ranged or long gaps (a short exact gap
    // `{n}` it reads as n `??`), and lets each part have a `[n-m]` range after a lone first byte,
    // before a lone last one, or both. Where the text of the current part began (or of its body,
    // after a first range), and how far its ranges have got: 1 after the first, 2 after the last.
    let mut part_from = 0;
    let mut ranges = 0u8;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'*' => {
                flush(&mut run, &mut parts);
                gap(&mut parts, 0, None);
                index += 1;
                (part_from, ranges) = (index, 0);
            }
            b'{' => {
                let close = text[index..].find('}').ok_or(HEX_MALFORMED)? + index;
                let inside = &text[index + 1..close];
                let (min, max) = parse_range(inside).ok_or("hex: gap form")?;
                flush(&mut run, &mut parts);
                gap(&mut parts, min, max);
                index = close + 1;
                if splits_at(inside) {
                    (part_from, ranges) = (index, 0);
                }
            }
            b'[' => {
                let close = text[index..].find(']').ok_or(HEX_MALFORMED)? + index;
                let (min, max) = parse_near_range(&text[index + 1..close])
                    .ok_or("hex: byte-count range form")?;
                let before = &bytes[part_from..index];
                if before.len() <= 3 {
                    // A range after the part's lone first byte, which is not part of the match.
                    let byte = match (ranges, before) {
                        (0, &[high, low]) => hex_byte(high, low),
                        _ => None,
                    }
                    .ok_or(HEX_RANGE_PLACEMENT)?;
                    run.clear();
                    parts.push(DraftPart::Near {
                        byte,
                        min,
                        max,
                        after: false,
                    });
                    index = close + 1;
                    (part_from, ranges) = (index, 1);
                } else {
                    // Otherwise a range before the part's lone last byte, which must end the part
                    // at `*`, a gap ClamAV splits at, or the end of the signature.
                    let after_from = close + 1;
                    let after_to = bytes[after_from..]
                        .iter()
                        .position(|byte| matches!(byte, b'*' | b'{'))
                        .map_or(bytes.len(), |at| at + after_from);
                    let ends_part = bytes.get(after_to) != Some(&b'{')
                        || text[after_to..]
                            .split_once('}')
                            .is_some_and(|(inside, _)| splits_at(&inside[1..]));
                    let byte = match &bytes[after_from..after_to] {
                        &[high, low] if ranges < 2 && ends_part => hex_byte(high, low),
                        _ => None,
                    }
                    .ok_or(HEX_RANGE_PLACEMENT)?;
                    flush(&mut run, &mut parts);
                    parts.push(DraftPart::Near {
                        byte,
                        min,
                        max,
                        after: true,
                    });
                    index = after_to;
                    ranges = 2;
                }
            }
            b'(' | b'!' => {
                let negated = bytes[index] == b'!';
                let open = index + usize::from(negated);
                if bytes.get(open) != Some(&b'(') {
                    return Err(HEX_MALFORMED);
                }
                let close = text[open..].find(')').ok_or(HEX_MALFORMED)? + open;
                let choice = parse_choice(&text[open + 1..close], negated)?;
                flush(&mut run, &mut parts);
                parts.push(choice);
                index = close + 1;
            }
            b'~' => return Err("hex: negated bytes ~"),
            _ => {
                run.push(parse_unit(bytes, index).ok_or(HEX_MALFORMED)?);
                index += 2;
            }
        }
    }
    flush(&mut run, &mut parts);

    // A short exact gap at either end is that many `??`, which still need the bytes to be there.
    let wildcards = |part: Option<&DraftPart>| match part {
        Some(&DraftPart::Gap {
            min,
            max: Some(max),
        }) if min == max && min < SHORT_GAP => Some(min),
        _ => None,
    };
    if let Some(count) = wildcards(parts.last()) {
        parts.pop();
        let mut units = match parts.pop() {
            Some(DraftPart::Bytes(units)) => units.into_vec(),
            other => {
                parts.extend(other);
                Vec::new()
            }
        };
        units.extend(std::iter::repeat_n(Unit::ANY, count));
        parts.push(DraftPart::Bytes(units.into_boxed_slice()));
    }
    if let Some(count) = wildcards(parts.first()) {
        let mut units = vec![Unit::ANY; count];
        match parts.get_mut(1) {
            Some(DraftPart::Bytes(after)) => {
                units.extend_from_slice(after);
                *after = units.into_boxed_slice();
                parts.remove(0);
            }
            _ => parts[0] = DraftPart::Bytes(units.into_boxed_slice()),
        }
    }

    // A gap at either end is meaningful only as `*`, which says nothing.
    if matches!(parts.first(), Some(DraftPart::Gap { min: 0, max: None })) {
        parts.remove(0);
    }
    if matches!(parts.last(), Some(DraftPart::Gap { min: 0, max: None })) {
        parts.pop();
    }
    if matches!(parts.first(), Some(DraftPart::Gap { .. }))
        || matches!(parts.last(), Some(DraftPart::Gap { .. }))
        || parts.is_empty()
    {
        return Err("hex: gap form");
    }
    // A range's byte stands beside bytes the signature matches, never beside a gap or nothing.
    for (at, part) in parts.iter().enumerate() {
        let DraftPart::Near { after, .. } = part else {
            continue;
        };
        let beside = if *after {
            at.checked_sub(1).and_then(|before| parts.get(before))
        } else {
            parts.get(at + 1)
        };
        if !matches!(beside, Some(DraftPart::Bytes(_) | DraftPart::Choice { .. })) {
            return Err(HEX_RANGE_PLACEMENT);
        }
    }
    Ok(parts)
}

fn parse_range(text: &str) -> Option<(usize, Option<usize>)> {
    let (min, max) = match text.split_once('-') {
        None => {
            let exact = text.parse().ok()?;
            (exact, Some(exact))
        }
        Some(("", max)) => (0, Some(max.parse().ok()?)),
        Some((min, "")) => (min.parse().ok()?, None),
        Some((min, max)) => (min.parse().ok()?, Some(max.parse().ok()?)),
    };
    if max.is_some_and(|max| max < min) || min > MAX_UNBOUNDED_GAP {
        return None;
    }
    Some((min, max))
}

/// Whether `text` is the bytes `values`, each byte of text first masked by `mask`, if any. With
/// `fold`, a fully fixed byte matches in either case; a nibble is compared as it is, as ClamAV
/// does.
#[inline]
fn bytes_match(values: &[u8], mask: Option<&[u8]>, text: &[u8], fold: bool) -> bool {
    if values.len() != text.len() {
        return false;
    }
    match mask {
        None if fold => values.eq_ignore_ascii_case(text),
        None => values == text,
        Some(mask) => values
            .iter()
            .zip(mask)
            .zip(text)
            .all(|((wanted, mask), actual)| {
                actual & mask == *wanted
                    || (fold && *mask == 0xff && wanted.eq_ignore_ascii_case(actual))
            }),
    }
}

/// Whether `byte` stands `min` to `max` bytes after `at`, or before it: a [`Part::Near`].
fn near_holds(
    text: &[u8],
    at: usize,
    byte: u8,
    (min, max): (u8, u8),
    after: bool,
    fold: bool,
) -> bool {
    (min..=max).any(|distance| {
        let distance = usize::from(distance);
        let index = if after {
            at.checked_add(distance)
        } else {
            at.checked_sub(distance + 1)
        };
        index
            .and_then(|index| text.get(index))
            .is_some_and(|actual| *actual == byte || (fold && actual.eq_ignore_ascii_case(&byte)))
    })
}

/// The width of a negated [`Part::Choice`], if `text` at `at` is none of its alternatives;
/// they are all fixed and alike in width.
fn none_of(pool: &Pool, (start, count): (u32, u16), text: &[u8], at: usize) -> Option<usize> {
    let width = pool.alternatives(start, count).next()?.0.len();
    let window = text.get(at..at.checked_add(width)?)?;
    (!pool
        .alternatives(start, count)
        .any(|(values, _)| values == window))
    .then_some(width)
}

/// Whether the bytes just outside `start..end` are not letters or digits.
fn on_word_boundaries(text: &[u8], start: usize, end: usize) -> bool {
    let before = start.checked_sub(1).and_then(|index| text.get(index));
    let after = text.get(end);
    !before.is_some_and(u8::is_ascii_alphanumeric) && !after.is_some_and(u8::is_ascii_alphanumeric)
}

struct Context<'a> {
    text: &'a [u8],
    file_size: u64,
    truncated: bool,
    layout: &'a PeLayout,
}

/// What checking placed signatures and counting deferred pieces after the scan may spend in one
/// scan, as [`verify`] counts it: some 60 ms of one core, times a deep analysis's factor.
const MAX_COUNTED_STEPS: usize = 16 * MAX_VERIFY_STEPS;

/// How many times a deferred signature or piece matches in `context`'s text, counted as an
/// anchored one is: once at each place its probe is found and the whole of it matches around it
/// (or, tied to a place, at each place it may start). `None` if that cost more than [`MAX_VERIFY_STEPS`] (times
/// a deep analysis's factor, see `scan_budget`) or than is `left`, or the scan's deadline passed:
/// a probe of two bytes can be everywhere in some files. What it cost is taken from `left`.
/// Counting stops at `cap`, where what the count is for can no longer tell it apart.
fn count_deferred(
    signature: &Signature,
    pool: &Pool,
    context: &Context<'_>,
    deadline: Option<std::time::Instant>,
    left: &mut usize,
    cap: u32,
) -> Option<u32> {
    let budget = MAX_VERIFY_STEPS
        .saturating_mul(crate::scan_budget::factor() as usize)
        .min(*left);
    let mut steps = 0usize;
    let count = count_within(signature, pool, context, deadline, budget, cap, &mut steps);
    *left = left.saturating_sub(steps);
    count
}

/// [`count_deferred`] within `budget` steps, counted in `steps`.
fn count_within(
    signature: &Signature,
    pool: &Pool,
    context: &Context<'_>,
    deadline: Option<std::time::Instant>,
    budget: usize,
    cap: u32,
    steps: &mut usize,
) -> Option<u32> {
    let text = context.text;
    let mut memo = GapMemo::default();
    let mut count = 0u32;
    let mut tried = 0usize;
    let spent = |steps: usize, tried: usize| {
        steps > budget || (tried.is_multiple_of(256) && crate::scan_budget::passed(deadline))
    };
    let offset = signature.offset;
    if offset.base != Base::Anywhere {
        if matches!(offset.base, Base::FromEnd(_)) && context.truncated {
            return Some(0);
        }
        let Some(first) = context.layout.resolve(offset.base, text.len()) else {
            return Some(0);
        };
        let last = first.saturating_add(offset.shift as usize);
        // A match starts with its first byte, where that is fixed: only the places that hold it
        // need a check, and finding them costs next to nothing.
        let lead = match pool.parts(signature.parts).first() {
            Some(&Part::Bytes { start, len, wild }) if len > 0 && !signature.fold => {
                let (values, mask) = pool.bytes_of(start, len, wild);
                mask.is_none_or(|mask| mask[0] == 0xff).then_some(values[0])
            }
            _ => None,
        };
        let window = text.get(first..=last.min(text.len().saturating_sub(1)));
        let places: Box<dyn Iterator<Item = usize>> = match (lead, window) {
            (_, None) => return Some(0),
            (Some(lead), Some(window)) => {
                *steps += window.len() / SEARCHED_PER_STEP;
                Box::new(memchr::memchr_iter(lead, window).map(move |at| first + at))
            }
            (None, Some(window)) => Box::new(first..first + window.len()),
        };
        for start in places {
            *steps += 1;
            if verify(signature, pool, context, start, steps, &mut memo) {
                count = count.saturating_add(1);
                if count >= cap {
                    break;
                }
            }
            tried += 1;
            if spent(*steps, tried) {
                return None;
            }
        }
        return Some(count);
    }
    let Part::Bytes {
        start: bytes_start,
        len,
        wild,
    } = pool.parts(signature.parts)[usize::from(signature.anchor_part)]
    else {
        return Some(0);
    };
    let (values, _) = pool.bytes_of(bytes_start, len, wild);
    let from = usize::from(signature.anchor_start);
    let probe = &values[from..from + usize::from(signature.anchor_len)];
    let Some(&lead) = probe.first() else {
        return Some(0);
    };
    // Every place the probe is, overlapping ones too, as anchors are found.
    let mut at = 0;
    while at + probe.len() <= text.len() {
        let rest = &text[at..];
        let found = if signature.fold {
            memchr::memchr2(lead.to_ascii_lowercase(), lead.to_ascii_uppercase(), rest)
        } else {
            memchr::memmem::find(rest, probe)
        };
        let Some(found) = found else {
            break;
        };
        let place = at + found;
        *steps += found / SEARCHED_PER_STEP + 1;
        // `verify` checks the probe's whole part, in either case with `fold`.
        if verify(signature, pool, context, place, steps, &mut memo) {
            count = count.saturating_add(1);
            if count >= cap {
                break;
            }
        }
        tried += 1;
        if spent(*steps, tried) {
            return None;
        }
        at = place + 1;
    }
    Some(count)
}

/// Whether the whole signature matches with its anchor found at `anchor_at`. What the check cost,
/// which may not pass [`MAX_VERIFY_STEPS`], is added to `steps`; `memo` carries what earlier
/// candidates in the same text showed about its gaps.
fn verify(
    signature: &Signature,
    pool: &Pool,
    context: &Context<'_>,
    anchor_at: usize,
    steps: &mut usize,
    memo: &mut GapMemo,
) -> bool {
    let &Context {
        text,
        file_size,
        truncated,
        layout,
    } = context;
    let parts = pool.parts(signature.parts);
    let anchor_part = usize::from(signature.anchor_part);
    let Part::Bytes { start, len, wild } = parts[anchor_part] else {
        return false;
    };
    let Some(part_start) = anchor_at.checked_sub(usize::from(signature.anchor_start)) else {
        return false;
    };
    let part_end = part_start + usize::from(len);
    if part_end > text.len() {
        return false;
    }
    let (values, mask) = pool.bytes_of(start, len, wild);
    if !bytes_match(values, mask, &text[part_start..part_end], signature.fold) {
        return false;
    }
    // Where a signature tied to a place in the file may start.
    let offset = signature.offset;
    let starts = if offset.base == Base::Anywhere {
        None
    } else {
        // The end of a file is unknown when only its start was read.
        if matches!(offset.base, Base::FromEnd(_))
            && (truncated || file_size as usize != text.len())
        {
            return false;
        }
        let Some(first) = layout.resolve(offset.base, text.len()) else {
            return false;
        };
        Some(first..=first.saturating_add(offset.shift as usize))
    };
    // Such a signature is ruled out cheaply where it cannot start in its place: its first bytes are
    // looked for there before any gap between them and the anchor is searched.
    if let Some(starts) = &starts {
        if anchor_part == 0 {
            if !starts.contains(&part_start) {
                return false;
            }
        } else if let Part::Bytes { start, len, wild } = parts[0] {
            let (values, mask) = pool.bytes_of(start, len, wild);
            let places = starts.clone().take_while(|place| *place < text.len());
            let mut tried = 0;
            let found = places.inspect(|_| tried += 1).any(|place| {
                text.get(place..place + values.len())
                    .is_some_and(|window| bytes_match(values, mask, window, signature.fold))
            });
            *steps += tried;
            if !found {
                return false;
            }
        }
    }
    let first = signature.parts.0 as usize;
    let mut check = Check {
        pool,
        text,
        fold: signature.fold,
        steps: 0,
        memo,
    };
    // What comes before the anchor first, and what follows it only if that matched.
    let matched = check
        .left(&parts[..anchor_part], first, part_start)
        .and_then(|start| {
            check
                .right(&parts[anchor_part + 1..], first + anchor_part + 1, part_end)
                .map(|end| (start, end))
        });
    *steps += check.steps;
    let Some((start, end)) = matched else {
        return false;
    };
    if signature.fullword && !on_word_boundaries(text, start, end) {
        return false;
    }
    starts.is_none_or(|starts| end <= text.len() && starts.contains(&start))
}

/// A gap that may end in this many places or more is not tried at each of them: only where the
/// probe byte of what follows it is, found by `memchr`, and never twice at one place. A `*` used
/// to be tried at each of up to a million places, with a comparison of what follows it at every
/// one, and again for every candidate.
const PROBED_GAP: usize = 32;

/// How many bytes `memchr` searches for the cost of one step: it reads a vector at a time.
const SEARCHED_PER_STEP: usize = 16;

/// What searching after (or before) gaps has shown about one text: for the parts that follow a
/// gap, a stretch of places they are known not to match at. Whether parts match at a place
/// depends on nothing but the text, so this holds for every candidate in it. Candidates of one
/// signature come in order through the text, and a `*` reaches a megabyte ahead, so without it
/// each candidate searched again most of what the one before it had searched.
#[derive(Default)]
struct GapMemo {
    /// By [`GapMemo::key`]: the first and last place of the stretch.
    failed: HashMap<u64, (usize, usize)>,
}

impl GapMemo {
    /// Names the parts that follow a gap by where the first of them is in the pool, or those
    /// that come before one by where the last of them ends.
    fn key(at: usize, before: bool) -> u64 {
        ((at as u64) << 1) | u64::from(before)
    }

    /// The places from `first` to `last` not known to fail, as up to two stretches in the order
    /// they are tried: ascending, or descending when `backwards`.
    fn unknown(
        &self,
        key: u64,
        first: usize,
        last: usize,
        backwards: bool,
    ) -> [Option<(usize, usize)>; 2] {
        let Some(&(low, high)) = self
            .failed
            .get(&key)
            .filter(|(low, high)| *low <= last && *high >= first)
        else {
            return [Some((first, last)), None];
        };
        let below = (low > first).then(|| (first, low - 1));
        let above = (high < last).then(|| (high + 1, last));
        if backwards {
            [above, below]
        } else {
            [below, above]
        }
    }

    /// Records that every place from `first` to `last` fails, joined to what was known if the two
    /// touch.
    fn fail(&mut self, key: u64, first: usize, last: usize) {
        let joined = match self.failed.get(&key) {
            Some(&(low, high))
                if first <= high.saturating_add(1) && low <= last.saturating_add(1) =>
            {
                (low.min(first), high.max(last))
            }
            _ => (first, last),
        };
        self.failed.insert(key, joined);
    }
}

/// How rare each byte value is in the programs, libraries and text files of a Windows install:
/// how surprising it is after each other byte, summed. Larger is rarer.
fn byte_rarity() -> &'static [u32; 256] {
    static RARITY: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();
    RARITY.get_or_init(|| {
        let mut rarity = [0u32; 256];
        for (pair, surprisal) in BIGRAM_SURPRISAL.iter().enumerate() {
            rarity[pair & 0xff] += u32::from(*surprisal);
        }
        rarity
    })
}

/// The fixed byte of `values` least likely to turn up in a file, and where it is.
fn rarest_fixed(values: &[u8], mask: Option<&[u8]>, fold: bool) -> Option<(usize, u8)> {
    let rarity = byte_rarity();
    // Searched for in either case, a letter is as common as its commoner case.
    let rarity_of = |byte: u8| {
        if fold {
            rarity[usize::from(byte.to_ascii_lowercase())]
                .min(rarity[usize::from(byte.to_ascii_uppercase())])
        } else {
            rarity[usize::from(byte)]
        }
    };
    best_of(
        values
            .iter()
            .enumerate()
            .filter(|(index, _)| mask.is_none_or(|mask| mask[*index] == 0xff))
            .map(|(index, byte)| (index, *byte)),
        |(_, byte)| rarity_of(byte) as f32,
    )
}

/// The probe byte of what follows a gap: the rarest fixed byte of its first run of bytes, and how
/// far it is from where that run starts. A byte placed beside the run takes up no text, so it is
/// passed over; anything else gives no probe.
fn probe_right(pool: &Pool, parts: &[Part], fold: bool) -> Option<(usize, u8)> {
    for part in parts {
        match *part {
            Part::Near { .. } => continue,
            Part::Bytes { start, len, wild } => {
                let (values, mask) = pool.bytes_of(start, len, wild);
                return rarest_fixed(values, mask, fold);
            }
            Part::Gap { .. } | Part::Choice { .. } => return None,
        }
    }
    None
}

/// The probe byte of what comes before a gap: the rarest fixed byte of its last run of bytes, and
/// how far back it is from where that run ends.
fn probe_left(pool: &Pool, parts: &[Part], fold: bool) -> Option<(usize, u8)> {
    for part in parts.iter().rev() {
        match *part {
            Part::Near { .. } => continue,
            Part::Bytes { start, len, wild } => {
                let (values, mask) = pool.bytes_of(start, len, wild);
                return rarest_fixed(values, mask, fold)
                    .map(|(index, byte)| (values.len() - index, byte));
            }
            Part::Gap { .. } | Part::Choice { .. } => return None,
        }
    }
    None
}

/// The places in a text one byte is, in either case with `fold`, in order or `backwards`.
enum Probes<'t> {
    One(memchr::Memchr<'t>, bool),
    Two(memchr::Memchr2<'t>, bool),
}

impl Iterator for Probes<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::One(found, false) => found.next(),
            Self::One(found, true) => found.next_back(),
            Self::Two(found, false) => found.next(),
            Self::Two(found, true) => found.next_back(),
        }
    }
}

/// How many bytes a gap may skip, at most and at least.
fn gap_limits(min: u32, max: u32) -> (usize, usize) {
    let max = if max == u32::MAX {
        MAX_UNBOUNDED_GAP
    } else {
        (max as usize).min(MAX_UNBOUNDED_GAP)
    };
    (min as usize, max)
}

/// One candidate's check against the parts of its signature either side of the anchor.
struct Check<'a, 'm> {
    pool: &'a Pool,
    text: &'a [u8],
    /// ASCII letters match in either case.
    fold: bool,
    /// What the check has cost so far; see [`MAX_VERIFY_STEPS`].
    steps: usize,
    memo: &'m mut GapMemo,
}

impl Check<'_, '_> {
    fn spent(&self) -> bool {
        self.steps > MAX_VERIFY_STEPS
    }

    /// Matches `parts`, the first of them at `at` in the pool, forward from `position`; returns
    /// where the match ends.
    fn right(&mut self, parts: &[Part], at: usize, position: usize) -> Option<usize> {
        let (pool, text, fold) = (self.pool, self.text, self.fold);
        let Some((first, rest)) = parts.split_first() else {
            return Some(position);
        };
        match *first {
            Part::Bytes { start, len, wild } => {
                let (values, mask) = pool.bytes_of(start, len, wild);
                self.steps += values.len();
                let end = position.checked_add(values.len())?;
                if self.spent()
                    || end > text.len()
                    || !bytes_match(values, mask, &text[position..end], fold)
                {
                    return None;
                }
                self.right(rest, at + 1, end)
            }
            Part::Gap { min, max } => {
                let (min, limit) = gap_limits(min, max);
                // The gap may end anywhere from `first` to `last`, nearest first.
                let first = position.checked_add(min)?;
                let last = position.saturating_add(limit).min(text.len());
                if first > last {
                    return None;
                }
                if last - first < PROBED_GAP {
                    return self.each_place(rest, at + 1, first..=last);
                }
                let key = GapMemo::key(at + 1, false);
                let probe = probe_right(pool, rest, fold);
                for (from, to) in self
                    .memo
                    .unknown(key, first, last, false)
                    .into_iter()
                    .flatten()
                {
                    let found = match probe {
                        // What follows a gap that ends at `end` has its probe byte at
                        // `end + offset`.
                        Some((offset, byte)) => {
                            let haystack = from + offset..(to + offset + 1).min(text.len());
                            self.each_probe(haystack, byte, false, |check, place| {
                                check.right(rest, at + 1, place - offset)
                            })
                        }
                        None => self.each_place(rest, at + 1, from..=to),
                    };
                    if found.is_some() || self.spent() {
                        return found;
                    }
                }
                self.memo.fail(key, first, last);
                None
            }
            Part::Choice {
                start,
                count,
                negated: true,
            } => {
                self.steps += usize::from(count);
                if self.spent() {
                    return None;
                }
                let width = none_of(pool, (start, count), text, position)?;
                self.right(rest, at + 1, position + width)
            }
            Part::Choice { start, count, .. } => {
                for (values, mask) in pool.alternatives(start, count) {
                    self.steps += values.len();
                    if self.spent() {
                        return None;
                    }
                    let Some(window) = text.get(position..position + values.len()) else {
                        continue;
                    };
                    if bytes_match(values, Some(mask), window, fold) {
                        let end = position + values.len();
                        if let Some(found) = self.right(rest, at + 1, end) {
                            return Some(found);
                        }
                    }
                }
                None
            }
            Part::Near {
                byte,
                min,
                max,
                after,
            } => {
                self.steps += usize::from(max - min) + 1;
                if self.spent() || !near_holds(text, position, byte, (min, max), after, fold) {
                    return None;
                }
                self.right(rest, at + 1, position)
            }
        }
    }

    /// Matches `parts`, the first of them at `at` in the pool, backward from `end`; returns where
    /// the match starts.
    fn left(&mut self, parts: &[Part], at: usize, end: usize) -> Option<usize> {
        let (pool, text, fold) = (self.pool, self.text, self.fold);
        let Some((last, rest)) = parts.split_last() else {
            return Some(end);
        };
        match *last {
            Part::Bytes { start, len, wild } => {
                let (values, mask) = pool.bytes_of(start, len, wild);
                self.steps += values.len();
                let start = end.checked_sub(values.len())?;
                if self.spent() || !bytes_match(values, mask, &text[start..end], fold) {
                    return None;
                }
                self.left(rest, at, start)
            }
            Part::Gap { min, max } => {
                let (min, limit) = gap_limits(min, max);
                // What comes before the gap may end anywhere from `nearest` back to `farthest`.
                let nearest = end.checked_sub(min)?;
                let farthest = end.saturating_sub(limit);
                if nearest - farthest < PROBED_GAP {
                    return self.each_place_back(rest, at, farthest, nearest);
                }
                let key = GapMemo::key(at + rest.len(), true);
                let probe = probe_left(pool, rest, fold);
                let stretches = self.memo.unknown(key, farthest, nearest, true);
                for (from, to) in stretches.into_iter().flatten() {
                    let found = match probe {
                        // What comes before a gap and ends at `stop` has its probe byte at
                        // `stop - offset`.
                        Some((offset, byte)) => match to.checked_sub(offset) {
                            Some(top) => {
                                let haystack = from.saturating_sub(offset)..top + 1;
                                self.each_probe(haystack, byte, true, |check, place| {
                                    check.left(rest, at, place + offset)
                                })
                            }
                            None => None,
                        },
                        None => self.each_place_back(rest, at, from, to),
                    };
                    if found.is_some() || self.spent() {
                        return found;
                    }
                }
                self.memo.fail(key, farthest, nearest);
                None
            }
            Part::Choice {
                start,
                count,
                negated: true,
            } => {
                self.steps += usize::from(count);
                if self.spent() {
                    return None;
                }
                let width = pool.alternatives(start, count).next()?.0.len();
                let from = end.checked_sub(width)?;
                none_of(pool, (start, count), text, from)?;
                self.left(rest, at, from)
            }
            Part::Choice { start, count, .. } => {
                for (values, mask) in pool.alternatives(start, count) {
                    self.steps += values.len();
                    if self.spent() {
                        return None;
                    }
                    let Some(from) = end.checked_sub(values.len()) else {
                        continue;
                    };
                    if bytes_match(values, Some(mask), &text[from..end], fold) {
                        if let Some(found) = self.left(rest, at, from) {
                            return Some(found);
                        }
                    }
                }
                None
            }
            Part::Near {
                byte,
                min,
                max,
                after,
            } => {
                self.steps += usize::from(max - min) + 1;
                if self.spent() || !near_holds(text, end, byte, (min, max), after, fold) {
                    return None;
                }
                self.left(rest, at, end)
            }
        }
    }

    /// Tries `parts` forward from each of `places` in turn, one step each.
    fn each_place(
        &mut self,
        parts: &[Part],
        at: usize,
        places: std::ops::RangeInclusive<usize>,
    ) -> Option<usize> {
        for place in places {
            self.steps += 1;
            if self.spent() {
                return None;
            }
            if let Some(found) = self.right(parts, at, place) {
                return Some(found);
            }
        }
        None
    }

    /// Tries `parts` backward from each place from `last` down to `first`, one step each.
    fn each_place_back(
        &mut self,
        parts: &[Part],
        at: usize,
        first: usize,
        last: usize,
    ) -> Option<usize> {
        for place in (first..=last).rev() {
            self.steps += 1;
            if self.spent() {
                return None;
            }
            if let Some(found) = self.left(parts, at, place) {
                return Some(found);
            }
        }
        None
    }

    /// Tries `try_at` at each place in `haystack` holding `byte`, in order or `backwards`, until
    /// it gives an answer, counting the bytes searched as well as each place tried. `None` if no
    /// place gives an answer, or the steps run out.
    fn each_probe(
        &mut self,
        haystack: std::ops::Range<usize>,
        byte: u8,
        backwards: bool,
        mut try_at: impl FnMut(&mut Self, usize) -> Option<usize>,
    ) -> Option<usize> {
        let text = self.text;
        let searched = text.get(haystack.clone())?;
        let (lower, upper) = (byte.to_ascii_lowercase(), byte.to_ascii_uppercase());
        let places = if self.fold && lower != upper {
            Probes::Two(memchr::memchr2_iter(lower, upper, searched), backwards)
        } else {
            Probes::One(memchr::memchr_iter(byte, searched), backwards)
        };
        // Where the search has got to.
        let mut reached = if backwards { searched.len() } else { 0 };
        for place in places {
            self.steps += place.abs_diff(reached) / SEARCHED_PER_STEP + 1;
            reached = place;
            if self.spent() {
                return None;
            }
            if let Some(found) = try_at(self, haystack.start + place) {
                return Some(found);
            }
        }
        let end = if backwards { 0 } else { searched.len() };
        self.steps += end.abs_diff(reached) / SEARCHED_PER_STEP;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(lines: &[&str]) -> (PatternSet, PatternStats) {
        let mut set = PatternSet::default();
        let mut stats = PatternStats::default();
        for line in lines {
            set.ingest(line, &mut stats);
        }
        set.build();
        (set, stats)
    }

    fn set_of(lines: &[&str]) -> (PatternSet, PatternStats) {
        set(lines)
    }

    fn scan<'a>(set: &'a PatternSet, text: &[u8]) -> Option<&'a str> {
        set.scan(text, text.len() as u64, false).found
    }

    const FAMILY: &str = "Win.Test.Family-1:0:*:deadbeef00112233";

    #[test]
    fn a_fixed_pattern_matches_anywhere() {
        let (set, stats) = set(&[FAMILY]);
        assert_eq!(stats.loaded, 1);
        let mut text = vec![0x41; 100];
        text.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33]);
        text.extend_from_slice(&[0x42; 50]);
        assert_eq!(scan(&set, &text), Some("Win.Test.Family-1"));
        assert_eq!(scan(&set, &[0x41; 300]), None);
        // One byte off is a miss.
        let mut near = text.clone();
        near[107] = 0x34;
        assert_eq!(scan(&set, &near), None);
    }

    #[test]
    fn wildcards_and_gaps_are_honoured() {
        let (set, _) = set(&[
            "Win.Test.Wild:0:*:aabbccdd??eeff0011",
            "Win.Test.Gap:0:*:11223344{2-4}55667788",
            "Win.Test.Star:0:*:99887766*0a0b0c0d",
        ]);
        assert_eq!(
            scan(
                &set,
                &[0xaa, 0xbb, 0xcc, 0xdd, 0x77, 0xee, 0xff, 0x00, 0x11]
            ),
            Some("Win.Test.Wild")
        );
        let gap = |between: usize| {
            let mut text = vec![0x11, 0x22, 0x33, 0x44];
            text.extend(std::iter::repeat_n(0u8, between));
            text.extend_from_slice(&[0x55, 0x66, 0x77, 0x88]);
            text
        };
        assert_eq!(scan(&set, &gap(3)), Some("Win.Test.Gap"));
        assert_eq!(scan(&set, &gap(1)), None);
        assert_eq!(scan(&set, &gap(5)), None);
        let mut star = vec![0x99, 0x88, 0x77, 0x66];
        star.extend(std::iter::repeat_n(7u8, 5000));
        star.extend_from_slice(&[0x0a, 0x0b, 0x0c, 0x0d]);
        assert_eq!(scan(&set, &star), Some("Win.Test.Star"));
    }

    #[test]
    fn the_anchor_need_not_be_the_first_part() {
        // The only run of four or more fixed bytes is in the middle.
        let (set, stats) = set(&["Win.Test.Middle:0:*:1122??{1-2}cafebabe??{0-3}3344"]);
        assert_eq!(stats.loaded, 1);
        let text = [
            0x11, 0x22, 0x99, 0x00, 0xca, 0xfe, 0xba, 0xbe, 0x77, 0x33, 0x44,
        ];
        assert_eq!(scan(&set, &text), Some("Win.Test.Middle"));
        let wrong = [
            0x11, 0x23, 0x99, 0x00, 0xca, 0xfe, 0xba, 0xbe, 0x77, 0x33, 0x44,
        ];
        assert_eq!(scan(&set, &wrong), None);
    }

    #[test]
    fn offsets_are_enforced() {
        let (set, _) = set(&[
            "Win.Test.Start:0:0:4d5a9000deadbeef",
            "Win.Test.At8:0:8:cafebabecafebabe",
            "Win.Test.End:0:EOF-8:0badc0de12345678",
        ]);
        let mut at_start = vec![0x4d, 0x5a, 0x90, 0x00, 0xde, 0xad, 0xbe, 0xef];
        at_start.extend_from_slice(&[0; 20]);
        assert_eq!(scan(&set, &at_start), Some("Win.Test.Start"));
        let mut later = vec![0; 4];
        later.extend_from_slice(&[0x4d, 0x5a, 0x90, 0x00, 0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(scan(&set, &later), None);

        let mut at_eight = vec![0u8; 8];
        at_eight.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 0xca, 0xfe, 0xba, 0xbe]);
        assert_eq!(scan(&set, &at_eight), Some("Win.Test.At8"));

        let mut at_end = vec![0u8; 30];
        at_end.extend_from_slice(&[0x0b, 0xad, 0xc0, 0xde, 0x12, 0x34, 0x56, 0x78]);
        assert_eq!(scan(&set, &at_end), Some("Win.Test.End"));
        // Anchored to the end of a file whose end was not read: no verdict.
        assert_eq!(set.scan(&at_end, 10_000, true).found, None);
    }

    /// A PE whose single section starts at file offset 0x400, with its entry point 0x10 bytes in.
    fn pe_with(entry_bytes: &[u8]) -> Vec<u8> {
        let mut pe = vec![0u8; 0x800];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
        pe[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes()); // optional header size
        let optional = 0x98;
        pe[optional + 16..optional + 20].copy_from_slice(&0x1010u32.to_le_bytes()); // entry rva
        let section = optional + 0xf0;
        pe[section + 8..section + 12].copy_from_slice(&0x200u32.to_le_bytes()); // virtual size
        pe[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes()); // virtual address
        pe[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes()); // raw size
        pe[section + 20..section + 24].copy_from_slice(&0x400u32.to_le_bytes()); // raw pointer
        pe[0x410..0x410 + entry_bytes.len()].copy_from_slice(entry_bytes);
        pe
    }

    #[test]
    fn entry_point_and_section_offsets_follow_the_pe_layout() {
        let (set, stats) = set(&[
            "Win.Test.Ep:1:EP+0:cafebabe11223344",
            "Win.Test.EpBefore:1:EP-4:aabbccdd11223344",
            "Win.Test.EpShift:1:EP+0,8:0102030405060708",
            "Win.Test.Section:1:S0+16:cafebabe11223344",
            "Win.Test.Last:1:SL+16:cafebabe11223344",
            "Win.Test.WrongSection:1:S5+0:cafebabe11223344",
        ]);
        assert_eq!(stats.loaded, 6);
        let entry = [0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44];
        // Section 0 + 16 and the entry point are the same place, so three signatures agree; the
        // first loaded wins.
        assert_eq!(scan(&set, &pe_with(&entry)), Some("Win.Test.Ep"));

        // Four bytes before the entry point.
        let mut pe = pe_with(&[]);
        pe[0x40c..0x414].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44]);
        assert_eq!(scan(&set, &pe), Some("Win.Test.EpBefore"));

        // Within the shift, and just outside it.
        let sequence = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let mut shifted = pe_with(&[]);
        shifted[0x418..0x420].copy_from_slice(&sequence);
        assert_eq!(scan(&set, &shifted), Some("Win.Test.EpShift"));
        let mut too_far = pe_with(&[]);
        too_far[0x419..0x421].copy_from_slice(&sequence);
        assert_eq!(scan(&set, &too_far), None);

        // The same bytes in the wrong place, or in a file that is not a PE.
        let mut elsewhere = pe_with(&[]);
        elsewhere[0x500..0x508].copy_from_slice(&entry);
        assert_eq!(scan(&set, &elsewhere), None);
        assert_eq!(scan(&set, &entry), None);
    }

    #[test]
    fn a_signature_with_no_run_to_find_it_by_is_checked_in_its_place() {
        // As Win.Worm.Allaple-6 is: ten fixed bytes, in runs of three at most.
        let line = "Win.Test.Placed:1:EP+0,15:c74424??????(40|41)00{-10}8b4c24{-20}33db";
        let (kept, stats) = set(&[line]);
        assert_eq!(stats.loaded, 1);
        let code = [
            0xc7, 0x44, 0x24, 1, 2, 3, 0x41, 0x00, 0x90, 0x8b, 0x4c, 0x24, 0x90, 0x33, 0xdb,
        ];
        assert_eq!(scan(&kept, &pe_with(&code)), Some("Win.Test.Placed"));
        // Up to fifteen bytes past the entry point, and no further.
        let mut shifted = vec![0x90; 15];
        shifted.extend_from_slice(&code);
        assert_eq!(scan(&kept, &pe_with(&shifted)), Some("Win.Test.Placed"));
        shifted.insert(0, 0x90);
        assert_eq!(scan(&kept, &pe_with(&shifted)), None);
        // Not elsewhere, nor in a file that is not a PE.
        let mut elsewhere = pe_with(&[]);
        elsewhere[0x500..0x500 + code.len()].copy_from_slice(&code);
        assert_eq!(scan(&kept, &elsewhere), None);
        let mut not_pe = code.to_vec();
        not_pe.resize(0x800, 0);
        assert_eq!(scan(&kept, &not_pe), None);
        // Anywhere, the same signature stays too weak, and so does one tied to a place with
        // fewer than eight fixed bytes.
        let (weak, stats) = set(&[
            "Win.Test.Anywhere:1:*:c74424??????(40|41)00{-10}8b4c24{-20}33db",
            "Win.Test.Few:1:EP+0:c74424??????8b4c24",
        ]);
        assert_eq!((stats.loaded, stats.too_weak), (0, 2));
        assert!(weak.is_empty());
    }

    #[test]
    fn a_placed_signature_that_costs_too_much_leaves_the_scan_incomplete() {
        // Three zero bytes at each of 65,537 places, each followed by 31 tries of five bytes.
        let (set, stats) = set(&["Win.Test.Far:0:0,65536:000000{0-30}4142414241"]);
        assert_eq!(stats.loaded, 1);
        let zeros = vec![0u8; 256 << 10];
        let scanned = set.scan(&zeros, zeros.len() as u64, false);
        assert_eq!((scanned.found, scanned.complete), (None, false));
        let scanned = crate::scan_budget::deep(|| set.scan(&zeros, zeros.len() as u64, false));
        assert_eq!((scanned.found, scanned.complete), (None, true));
        let mut found = zeros.clone();
        found[60_000..60_005].copy_from_slice(b"ABABA");
        let scanned = crate::scan_budget::deep(|| set.scan(&found, found.len() as u64, false));
        assert_eq!(scanned.found, Some("Win.Test.Far"));
    }

    #[test]
    fn alternatives_written_out_give_a_weak_signature_runs_to_find_it_by() {
        // As Win.Trojan.Virut-16 is: four fixed bytes as written, eight in each of 40 variants.
        let (kept, stats) =
            set(&["Win.Test.Written:1:*:(8a|86)0366(29|31)(c8|d0|e8|f0|f8)(86|88)0343"]);
        assert_eq!((stats.loaded, stats.too_weak), (1, 0));
        assert_eq!(kept.signatures.len(), 40);
        assert_eq!(kept.len(), 40);
        let found = |code: [u8; 8]| {
            let mut pe = b"MZ".to_vec();
            pe.extend_from_slice(&[0x90; 30]);
            pe.extend_from_slice(&code);
            scan(&kept, &pe)
        };
        assert_eq!(
            found([0x8a, 0x03, 0x66, 0x29, 0xc8, 0x86, 0x03, 0x43]),
            Some("Win.Test.Written")
        );
        assert_eq!(
            found([0x86, 0x03, 0x66, 0x31, 0xf8, 0x88, 0x03, 0x43]),
            Some("Win.Test.Written")
        );
        assert_eq!(
            found([0x86, 0x03, 0x66, 0x31, 0xd8, 0x88, 0x03, 0x43]),
            None
        );
        assert_eq!(
            found([0x87, 0x03, 0x66, 0x31, 0xf8, 0x88, 0x03, 0x43]),
            None
        );

        let (weak, stats) = set(&[
            // 125 variants.
            "Win.Test.Many:1:*:(01|02|03|04|05)(11|12|13|14|15)(21|22|23|24|25)aabbccdd",
            // Six fixed bytes in each variant.
            "Win.Test.Short:1:*:(8a|86)0366(29|31)0343",
            // A variant with no run of three different bytes in four.
            "Win.Test.Padding:1:*:(00|90)000000??(00|90)00000000",
        ]);
        assert_eq!((stats.loaded, stats.too_weak), (0, 3));
        assert!(weak.is_empty());
    }

    #[test]
    fn targets_restrict_where_a_signature_applies() {
        let (set, _) = set(&["Win.Test.Pe:1:*:deadbeefcafef00d"]);
        let body = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xf0, 0x0d];
        let mut pe = b"MZ".to_vec();
        pe.extend_from_slice(&body);
        assert_eq!(scan(&set, &pe), Some("Win.Test.Pe"));
        assert_eq!(scan(&set, &body), None, "not a PE");
    }

    #[test]
    fn weak_and_unsupported_signatures_are_dropped_not_guessed() {
        let (set, stats) = set(&[
            "Weak.Short:0:*:aabbccdd",
            "Weak.NoAnchor:0:*:aa??bb??cc??dd??ee",
            "Unsupported.Boundary:0:*:(B)11223344556677889900",
            "Unsupported.Nested:0:*:(aa|(bb|cc))11223344556677889900",
            "Unsupported.Offset:1:VI:11223344556677889900",
            "Unsupported.EpOutsidePe:0:EP+0:11223344556677889900",
            "Unsupported.Flash:11:*:11223344556677889900",
            "garbage",
            "",
        ]);
        assert_eq!(stats.loaded, 0);
        assert_eq!(stats.too_weak, 2);
        assert_eq!(stats.unsupported, 7);
        assert!(set.is_empty());
        assert_eq!(scan(&set, b"anything"), None);
    }

    #[test]
    fn a_hostile_pattern_cannot_run_forever() {
        let (set, _) = set(&["Win.Test.Slow:0:*:aaaaaaaa*bbbbbbbb*cccccccc*dddddddd"]);
        let mut text = vec![0xaa; 600_000];
        text.extend(std::iter::repeat_n(0xbb, 600_000));
        text.extend(std::iter::repeat_n(0xcc, 600_000));
        let started = std::time::Instant::now();
        let _ = scan(&set, &text);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn cloning_keeps_the_signatures_working() {
        let (set, _) = set(&[FAMILY]);
        let clone = set.clone();
        let text = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x11, 0x22, 0x33];
        assert_eq!(scan(&clone, &text), Some("Win.Test.Family-1"));
    }

    fn logical_set(lines: &[&str]) -> (PatternSet, PatternStats) {
        let mut set = PatternSet::default();
        let mut stats = PatternStats::default();
        for line in lines {
            set.ingest_logical(line, &mut stats);
        }
        set.build();
        (set, stats)
    }

    fn document(parts: &[&[u8]]) -> Vec<u8> {
        let mut text = Vec::new();
        for part in parts {
            text.extend_from_slice(&[0x41; 20]);
            text.extend_from_slice(part);
        }
        text
    }

    #[test]
    fn a_logical_signature_needs_its_expression_to_hold() {
        let (set, stats) = logical_set(&[
            "Win.Test.Combo;Target:0;0&1&(2|3);aabbccddeeff;112233445566;556677889900;998877665544",
        ]);
        assert_eq!(stats.loaded, 1);
        let a: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let b: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let c: &[u8] = &[0x55, 0x66, 0x77, 0x88, 0x99, 0x00];
        let d: &[u8] = &[0x99, 0x88, 0x77, 0x66, 0x55, 0x44];
        assert_eq!(scan(&set, &document(&[a, b, c])), Some("Win.Test.Combo"));
        assert_eq!(scan(&set, &document(&[d, b, a])), Some("Win.Test.Combo"));
        // Missing a required piece, or neither of the alternatives.
        assert_eq!(scan(&set, &document(&[a, c])), None);
        assert_eq!(scan(&set, &document(&[a, b])), None);
        // A piece alone is never a detection.
        assert_eq!(scan(&set, &document(&[a])), None);
    }

    #[test]
    fn match_counts_and_file_size_are_honoured() {
        let (set, stats) = logical_set(&[
            "Win.Test.Repeated;Target:0;0>2&1;deadbeef01020304;cafebabe05060708",
            "Win.Test.Sized;Target:0,FileSize:100-200;0&1;0102030405060708;090a0b0c0d0e0f10",
        ]);
        assert_eq!(stats.loaded, 2);
        let dead: &[u8] = &[0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4];
        let cafe: &[u8] = &[0xca, 0xfe, 0xba, 0xbe, 5, 6, 7, 8];
        assert_eq!(
            scan(&set, &document(&[dead, dead, dead, cafe])),
            Some("Win.Test.Repeated")
        );
        assert_eq!(scan(&set, &document(&[dead, dead, cafe])), None);

        let one: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
        let two: &[u8] = &[9, 10, 11, 12, 13, 14, 15, 16];
        let mut inside = document(&[one, two]);
        inside.resize(150, 0x41);
        assert_eq!(scan(&set, &inside), Some("Win.Test.Sized"));
        let mut outside = document(&[one, two]);
        outside.resize(300, 0x41);
        assert_eq!(scan(&set, &outside), None);
    }

    #[test]
    fn pieces_can_carry_offsets() {
        let (set, _) =
            logical_set(&["Win.Test.Anchored;Target:0;0&1;0:4d5a900011223344;*:cafebabe05060708"]);
        let mut text = vec![0x4d, 0x5a, 0x90, 0x00, 0x11, 0x22, 0x33, 0x44];
        text.extend_from_slice(&[0x41; 30]);
        text.extend_from_slice(&[0xca, 0xfe, 0xba, 0xbe, 5, 6, 7, 8]);
        assert_eq!(scan(&set, &text), Some("Win.Test.Anchored"));
        let mut moved = vec![0x41];
        moved.extend_from_slice(&text);
        assert_eq!(scan(&set, &moved), None);
    }

    #[test]
    fn unmodelled_pieces_drop_the_whole_signature() {
        for line in [
            // A regular expression piece, a modifier, a macro, a boundary class.
            "A;Target:0;0&1;aabbccdd;/evil.*payload/",
            "A;Target:0;0&1;aabbccdd11223344;0/evil(?=payload)/",
            "A;Target:0;0&1;aabbccdd11223344;0(>>26#ib2#>512)",
            "A;Target:0;0;fuzzy_img#af43432fbcb8603c",
            "A;Target:0;0&1;aabbccdd;11223344::i",
            "A;Target:0;0&1;aabbccdd;${3-6}0$",
            "A;Target:0;0&1;aabbccdd;(B)11223344",
            // A container blackshard never opens.
            "A;Target:0,Container:CL_TYPE_SWF;0&1;aabbccdd11223344;5566778899aabbcc",
            // Mixed operators, or an expression naming a piece the line does not have.
            "A;Target:0;0&1|2;aabbccdd;11223344;55667788",
            "A;Target:0;0&2;aabbccdd11223344;5566778899aabbcc",
            // A regular expression this matcher cannot run, which the expression uses.
            "A;Target:0;1;aabbccdd11223344;0/evil(?!payload)/",
            // Not enough fixed bytes in all.
            "A;Target:0;0&1;aabbccdd;11223344",
            "A;Target:0;0|1;aabbccdd;1122",
        ] {
            let (set, stats) = logical_set(&[line]);
            assert_eq!(stats.loaded, 0, "{line}");
            assert!(set.is_empty(), "{line}");
        }
        // Eight fixed bytes in all, but a single piece is held to the stand-alone rule.
        let (_, stats) = logical_set(&["A;Target:0;0;aabbccdd11223344"]);
        assert_eq!(stats.loaded, 1);
    }

    #[test]
    fn a_piece_the_expression_never_uses_is_left_out() {
        // As ClamAV reads it: the unused piece, even one this matcher cannot model, decides
        // nothing.
        let (set, stats) = logical_set(&[
            "Win.Test.Unused;Target:0;1&2;/never.*searched/;a1a2a3a4a5a6a7a8;b1b2b3b4b5b6b7b8",
        ]);
        assert_eq!(stats.loaded, 1);
        let text = [
            0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
            0xb7, 0xb8,
        ];
        assert_eq!(scan(&set, &text), Some("Win.Test.Unused"));
        assert_eq!(scan(&set, &text[..8]), None);
    }

    #[test]
    fn a_piece_too_short_to_search_for_is_counted_once_its_signature_is_in_question() {
        // ".mysection...." is found by its anchor; 12 34, two bytes, is counted afterwards, as
        // ClamAV counts it: here more than three times.
        let (set, stats) =
            logical_set(&["Win.Test.Short;Target:0;0&(1>3);2e6d7973656374696f6e2e2e2e2e;1234"]);
        assert_eq!(stats.loaded, 1);
        let mut text = b".mysection....".to_vec();
        text.extend_from_slice(&[0x12, 0x34, 0, 0x12, 0x34, 0, 0x12, 0x34]);
        assert_eq!(scan(&set, &text), None);
        text.extend_from_slice(&[0x12, 0x34]);
        assert_eq!(scan(&set, &text), Some("Win.Test.Short"));
        // Without the piece found by its anchor the signature is not judged at all.
        assert_eq!(scan(&set, &text[14..]), None);
        // Overlapping matches count, as they do for a piece found by its anchor.
        let (overlap, _) =
            logical_set(&["Win.Test.Overlap;Target:0;0&(1=3);2e6d7973656374696f6e2e2e2e2e;5656"]);
        assert_eq!(
            scan(&overlap, b".mysection....VVVV"),
            Some("Win.Test.Overlap")
        );
        assert_eq!(scan(&overlap, b".mysection....VVVVV"), None);
        // The piece is looked for by its longest fixed run, wherever that is in it.
        let (inner, stats) =
            logical_set(&["Win.Test.Inner;Target:0;0&1;2e6d7973656374696f6e2e2e2e2e;41??4243"]);
        assert_eq!(stats.loaded, 1);
        assert_eq!(scan(&inner, b".mysection....AxBC"), Some("Win.Test.Inner"));
        assert_eq!(scan(&inner, b".mysection....xxBC"), None);
        assert_eq!(scan(&inner, b"BC.mysection....A"), None);
    }

    #[test]
    fn a_short_piece_tied_to_a_place_is_checked_there() {
        let (set, stats) =
            logical_set(&["Win.Test.Placed;Target:0;0&1;0:4d5a;2e6d7973656374696f6e2e2e2e2e2e2e"]);
        assert_eq!(stats.loaded, 1);
        assert_eq!(scan(&set, b"MZ......mysection....."), None);
        assert_eq!(
            scan(&set, b"MZ......mysection......"),
            Some("Win.Test.Placed")
        );
        assert_eq!(scan(&set, b"xMZ......mysection......"), None);
    }

    #[test]
    fn a_piece_tied_to_a_place_is_checked_there_rather_than_searched_for() {
        let (set, stats) = logical_set(&[
            // A line break and four spaces at the start: an anchor, but one found all through
            // text files.
            "Win.Test.Header;Target:0;0&1;0:0d0a20202020;2e6d7973656374696f6e2e2e2e2e2e2e",
            // Its only piece: the signature is judged once that is found, so it is searched for.
            "Win.Test.Alone;Target:0;0;0:6d79686561646572",
            // Either piece may be enough, so neither is deferred.
            "Win.Test.Either;Target:0;0|1;0:0d0a2020202020202020202020202020;2e6d7973656374696f6e2e2e2e2e2e2e",
        ]);
        assert_eq!(stats.loaded, 3);
        let deferred = set
            .signatures
            .iter()
            .filter(|signature| signature.deferred)
            .count();
        assert_eq!(deferred, 1);
        assert_eq!(
            scan(&set, b"\r\n    .mysection......"),
            Some("Win.Test.Header")
        );
        assert_eq!(scan(&set, b"\r\n    .mysection....."), None);
        assert_eq!(
            scan(&set, b"x\r\n    .mysection......"),
            Some("Win.Test.Either")
        );
        assert_eq!(scan(&set, b"\r\n              "), Some("Win.Test.Either"));
        assert_eq!(scan(&set, b"myheader...."), Some("Win.Test.Alone"));
        assert_eq!(scan(&set, b".myheader..."), None);
    }

    #[test]
    fn weak_pieces_are_counted_once_a_strong_piece_their_signature_needs_is_found() {
        let (set, stats) = logical_set(&[
            // "size" and UTF-16 "at" are in many clean files; the URL hardly ever is.
            "Win.Test.Strong;Target:0;0&1&2;68747470733a2f2f6578616d706c652e636f6d2f706179;73697a65;61007400",
            "Win.Test.Twice;Target:0;0&(1>1);68747470733a2f2f6578616d706c652e6f72672f67657421;73697a65",
            // "windows" is found often, but not so often that counting it after the scan wherever
            // the URL is pays.
            "Win.Test.Common;Target:0;0&1;68747470733a2f2f6578616d706c652e636f6d2f676574;77696e646f7773",
            // Either piece may be enough, so neither is deferred.
            "Win.Test.Either;Target:0;0|1;68747470733a2f2f6578616d706c652e6e65742f72756e21;0d0a0d0a2020202020202020202020200d0a",
            // A piece that matches in either case stays searched for.
            "Win.Test.Folded;Target:0;0&1;68747470733a2f2f6578616d706c652e696e666f2f7570;77696e646f7773::i",
        ]);
        assert_eq!(stats.loaded, 5);
        let deferred: Vec<String> = set
            .signatures
            .iter()
            .filter(|signature| signature.deferred)
            .map(|signature| hex::encode(set.pool.anchor(signature)))
            .collect();
        assert_eq!(deferred, ["73697a65", "61007400"]);
        assert_eq!(
            scan(&set, b"size https://example.com/pay a\0t\0"),
            Some("Win.Test.Strong")
        );
        assert_eq!(scan(&set, b"size https://example.com/pay"), None);
        assert_eq!(scan(&set, b"https://example.com/pay a\0t\0"), None);
        assert_eq!(scan(&set, b"https://example.org/get! size"), None);
        assert_eq!(
            scan(&set, b"sizesize https://example.org/get!"),
            Some("Win.Test.Twice")
        );
        assert_eq!(
            scan(&set, b"windows https://example.com/get"),
            Some("Win.Test.Common")
        );
        assert_eq!(
            scan(&set, b"\r\n\r\n            \r\n"),
            Some("Win.Test.Either")
        );
        assert_eq!(
            scan(&set, b"WINDOWS https://example.info/up"),
            Some("Win.Test.Folded")
        );
    }

    #[test]
    fn counting_stops_once_what_is_counted_settles_the_answer() {
        // Two zero bytes, every run of the last piece, are at every place of a file of zeros: too
        // costly to count. A missing piece before it settles the answer without it.
        let (set, _) = logical_set(&[
            "Win.Test.Settled;Target:0;0&1&(2>2);68747470733a2f2f6578616d706c652e636f6d2f706179;61007400;0000{0-30}0000??01",
        ]);
        let file = |middle: &[u8]| {
            let mut text = b"https://example.com/pay".to_vec();
            text.extend_from_slice(middle);
            text.resize(256 << 10, 0);
            text
        };
        let settled = file(b"");
        let scanned = set.scan(&settled, settled.len() as u64, false);
        assert_eq!((scanned.found, scanned.complete), (None, true));
        let open = file(b"a\0t\0");
        let scanned = set.scan(&open, open.len() as u64, false);
        assert_eq!((scanned.found, scanned.complete), (None, false));
    }

    #[test]
    fn a_signature_its_short_pieces_alone_could_satisfy_stays_too_weak() {
        // A logical signature is judged only once a piece found by its anchor is there, so this
        // one would never be judged on the short piece alone, which is all `0|1` needs.
        let (set, stats) = logical_set(&[
            "Win.Test.Either;Target:0;0|1;1234;2e6d7973656374696f6e2e2e2e2e2e2e2e2e2e",
        ]);
        assert_eq!((stats.loaded, stats.too_weak), (0, 1));
        assert!(set.is_empty());
    }

    #[test]
    fn a_short_piece_that_costs_too_much_to_count_leaves_the_scan_incomplete() {
        // Two zero bytes, every run of the piece, are at every place of a file of zeros, and each
        // costs 31 tries of the four bytes after the gap, which end in 01.
        let (set, _) = logical_set(&[
            "Win.Test.Zeros;Target:0;0&(1>2);2e6d7973656374696f6e2e2e2e2e;0000{0-30}0000??01",
        ]);
        let file = |zeros: usize| {
            let mut text = b".mysection....".to_vec();
            text.resize(14 + zeros, 0);
            text
        };
        let small = file(16 << 10);
        let scanned = set.scan(&small, small.len() as u64, false);
        assert_eq!((scanned.found, scanned.complete), (None, true));
        let large = file(256 << 10);
        let scanned = set.scan(&large, large.len() as u64, false);
        assert_eq!((scanned.found, scanned.complete), (None, false));
        // The deep follow-up of such a file has the larger budget it has everywhere else.
        let scanned = crate::scan_budget::deep(|| set.scan(&large, large.len() as u64, false));
        assert_eq!((scanned.found, scanned.complete), (None, true));
        // Counted only as far as the expression can tell apart: three matches settle `1>2`, and
        // the rest of the file is not looked at.
        let mut early = large.clone();
        early[14..32].copy_from_slice(&[0, 0, 0, 0, 0, 1].repeat(3));
        let scanned = set.scan(&early, early.len() as u64, false);
        assert_eq!(
            (scanned.found, scanned.complete),
            (Some("Win.Test.Zeros"), true)
        );
    }

    #[test]
    fn truncated_files_are_not_judged_by_logical_signatures() {
        let (set, _) = logical_set(&[
            "Win.Test.Neg;Target:0;0&1=0;aabbccddeeff00112233445566778899;deadbeefcafe",
        ]);
        let mut text = vec![0x41; 10];
        text.extend_from_slice(&[
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99,
        ]);
        assert_eq!(
            set.scan(&text, text.len() as u64, false).found,
            Some("Win.Test.Neg")
        );
        // Only the start was read, so the second piece might be in the part not read.
        assert_eq!(set.scan(&text, text.len() as u64 + 100, true).found, None);
    }

    #[test]
    fn case_insensitive_wide_and_fullword_pieces() {
        // "evilpayload" in hex; the other piece anchors the combination.
        let evil = "6576696c7061796c6f6164";
        let (set, stats) = logical_set(&[
            &format!("Win.Test.Fold;Target:0;0&1;{evil}::i;aabbccddeeff1122"),
            &format!("Win.Test.Wide;Target:0;0&1;{evil}::w;1122334455667788"),
            &format!("Win.Test.Both;Target:0;0&1;{evil}::wa;8877665544332211"),
            &format!("Win.Test.Word;Target:0;0&1;{evil}::f;99aabbccddeeff00"),
        ]);
        assert_eq!(stats.loaded, 4);

        let with = |first: &[u8], second: &[u8]| {
            let mut text = vec![0x20u8; 6];
            text.extend_from_slice(first);
            text.extend_from_slice(&[0x20; 4]);
            text.extend_from_slice(second);
            text
        };
        let wide = |word: &str| word.bytes().flat_map(|byte| [byte, 0]).collect::<Vec<u8>>();
        let a: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22];
        let b: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let c: &[u8] = &[0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];
        let d: &[u8] = &[0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00];

        // Either case, but ascii only.
        assert_eq!(scan(&set, &with(b"EvilPayLOAD", a)), Some("Win.Test.Fold"));
        assert_eq!(scan(&set, &with(&wide("evilpayload"), a)), None);
        // Wide only: the narrow text is not enough, the wide text is, and case matters.
        assert_eq!(
            scan(&set, &with(&wide("evilpayload"), b)),
            Some("Win.Test.Wide")
        );
        assert_eq!(scan(&set, &with(b"evilpayload", b)), None);
        assert_eq!(scan(&set, &with(&wide("EVILPAYLOAD"), b)), None);
        // Both forms.
        assert_eq!(scan(&set, &with(b"evilpayload", c)), Some("Win.Test.Both"));
        assert_eq!(
            scan(&set, &with(&wide("evilpayload"), c)),
            Some("Win.Test.Both")
        );
        // Fullword: a letter or digit on either side defeats it.
        assert_eq!(scan(&set, &with(b"evilpayload", d)), Some("Win.Test.Word"));
        assert_eq!(scan(&set, &with(b"xevilpayload", d)), None);
        assert_eq!(scan(&set, &with(b"evilpayload9", d)), None);
        assert_eq!(
            scan(&set, &with(b"-evilpayload.", d)),
            Some("Win.Test.Word")
        );
    }

    #[test]
    fn modifiers_on_anything_but_plain_bytes_are_refused() {
        for line in [
            // Wide text with wildcards, an unknown modifier, fullword on wide text, too short.
            "A;Target:0;0&1;aabb??ccddeeff::w;1122334455667788",
            "A;Target:0;0&1;aabbccddeeff0011::q;1122334455667788",
            "A;Target:0;0&1;aabbccddeeff0011::wf;1122334455667788",
            "A;Target:0;0&1;aabb::i;1122334455667788",
        ] {
            let (set, stats) = logical_set(&[line]);
            assert_eq!(stats.loaded, 0, "{line}");
            assert!(set.is_empty(), "{line}");
        }
    }

    #[test]
    fn case_folding_and_fullword_work_with_wildcards() {
        // "Evil" "Payload" with a one-byte wildcard between them, ignoring case.
        let (set, stats) = logical_set(&[
            "Win.Test.Folded;Target:0;0&1;6576696c??7061796c6f6164::i;aabbccddeeff1122",
        ]);
        assert_eq!(stats.loaded, 1);
        let with = |word: &[u8]| {
            let mut text = vec![0x20u8; 4];
            text.extend_from_slice(word);
            text.extend_from_slice(&[0x20, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22]);
            text
        };
        assert_eq!(scan(&set, &with(b"EVIL_PAYLOAD")), Some("Win.Test.Folded"));
        assert_eq!(scan(&set, &with(b"evil-payload")), Some("Win.Test.Folded"));
        assert_eq!(scan(&set, &with(b"evil-paylaod")), None);
    }

    #[test]
    fn case_sensitive_signatures_stay_case_sensitive() {
        // "EvilPayload" with one automaton for everything: only the exact case convicts.
        let (set, _) = set(&["Win.Test.Case:0:*:4576696c5061796c6f6164"]);
        assert_eq!(scan(&set, b"..EvilPayload.."), Some("Win.Test.Case"));
        assert_eq!(scan(&set, b"..evilpayload.."), None);
        assert_eq!(scan(&set, b"..EVILPAYLOAD.."), None);
    }

    #[test]
    fn the_anchor_is_the_rarest_window_not_the_longest_run() {
        // Sixteen bytes of padding, then four rare ones: the padding must not be searched for.
        let line = "Win.Test.Padded:0:*:00000000000000000000000000000000deadbeef0102";
        let (set, stats) = set(&[line]);
        assert_eq!(stats.loaded, 1);
        let anchor = set.pool.anchor(&set.signatures[0]).to_vec();
        assert!(
            anchor.ends_with(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]),
            "{anchor:02x?}"
        );
        assert!(anchor.len() <= MAX_ANCHOR);
        // And it still matches whole.
        let mut text = vec![0u8; 16];
        text.extend_from_slice(&[0u8; 16]);
        text.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0x01, 0x02]);
        assert_eq!(scan(&set, &text), Some("Win.Test.Padded"));

        // Nothing but padding, stack setup or no-ops is too common to search for.
        let (set, stats) = set_of(&[
            "Win.Test.Zeros:0:*:0000000000000000000000000000000000",
            "Win.Test.Nops:0:*:90909090909090909090",
            "Win.Test.Prologue:0:*:558bec83ec10",
        ]);
        assert_eq!(stats.loaded, 0);
        assert!(set.is_empty());
    }

    #[test]
    fn every_planted_signature_is_found_wherever_it_sits() {
        // A small fixed-seed generator, so the test is the same on every run.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let mut lines = Vec::new();
        let mut plants = Vec::new();
        for number in 0..400 {
            // Binary bytes, UTF-16 text, or plain text, with wildcards and gaps between runs.
            let mut hex = String::new();
            let mut planted = Vec::new();
            for run in 0..1 + next(3) {
                if run > 0 {
                    let gap = next(5);
                    hex.push_str(&format!("{{{gap}}}"));
                    planted.extend((0..gap).map(|_| next(256) as u8));
                }
                for _ in 0..8 + next(12) {
                    let byte = match number % 3 {
                        0 => next(256) as u8,
                        1 => b'a' + next(26) as u8,
                        _ => b'A' + next(26) as u8,
                    };
                    let wildcard = number % 3 == 0 && next(10) == 0;
                    if wildcard {
                        hex.push_str("??");
                        planted.push(next(256) as u8);
                    } else {
                        hex.push_str(&format!("{byte:02x}"));
                        planted.push(byte);
                    }
                    if number % 3 == 2 {
                        hex.push_str("00");
                        planted.push(0);
                    }
                }
            }
            lines.push(format!("Win.Test.Random{number}:0:*:{hex}"));
            plants.push(planted);
        }
        // A few random signatures are too weak to be kept; plant only those that are.
        let kept: Vec<usize> = (0..lines.len())
            .filter(|&index| set_of(&[lines[index].as_str()]).1.loaded == 1)
            .collect();
        assert!(kept.len() > 380, "{} of {} kept", kept.len(), lines.len());
        let refs: Vec<&str> = kept.iter().map(|&index| lines[index].as_str()).collect();
        let (all, _) = set_of(&refs);
        for planted in kept.iter().map(|&index| &plants[index]) {
            let mut text: Vec<u8> = (0..next(300)).map(|_| next(256) as u8).collect();
            text.extend_from_slice(planted);
            text.extend((0..next(300)).map(|_| next(256) as u8));
            assert!(
                scan(&all, &text).is_some(),
                "missed a signature planted in {text:02x?}"
            );
        }
    }

    #[test]
    fn the_word_at_a_time_lowercasing_matches_byte_by_byte_lowercasing() {
        for byte in 0..=255u8 {
            let text = [byte, b'Q', 0xc1, b'z'];
            let expected = u32::from_le_bytes([byte.to_ascii_lowercase(), b'q', 0xc1, b'z']);
            assert_eq!(lowered_prefix(&text, 0), expected, "byte {byte:#04x}");
        }
    }

    #[test]
    fn anchors_are_found_at_every_position_and_in_any_case() {
        let (set, _) = set_of(&["Win.Test.Edge:0:*:4142434445464748"]);
        // At the very start, the very end, and in mixed case.
        assert_eq!(scan(&set, b"ABCDEFGH"), Some("Win.Test.Edge"));
        assert_eq!(scan(&set, b"xxxxABCDEFGH"), Some("Win.Test.Edge"));
        assert_eq!(scan(&set, b"ABCDEFG"), None);
    }

    #[test]
    fn common_text_loses_to_rarer_bytes_as_an_anchor() {
        // "Windows" in UTF-16, as in every program's version information, then code bytes.
        let line = "Win.Test.Wide:0:*:570069006e0064006f0077007300c745fc4a8b5d0c";
        let (mixed, _) = set(&[line]);
        let anchor = mixed.pool.anchor(&mixed.signatures[0]).to_vec();
        assert!(
            anchor
                .windows(4)
                .any(|window| window == [0xc7, 0x45, 0xfc, 0x4a]),
            "{anchor:02x?}"
        );

        // All text: the uncommon word wins over the common one.
        let wide =
            |text: &str| -> String { text.bytes().map(|byte| format!("{byte:02x}00")).collect() };
        let line = format!("Win.Test.Words:0:*:{}{}", wide("Windows"), wide("Qzvykt"));
        let (words, _) = set(&[line.as_str()]);
        let anchor = words.pool.anchor(&words.signatures[0]).to_vec();
        assert!(
            anchor.windows(4).any(|window| window == [b'z', 0, b'v', 0]),
            "{anchor:02x?}"
        );
    }

    #[test]
    fn scans_leave_no_counts_behind() {
        // The counters live in per-thread scratch that outlasts a scan and is shared by every set.
        let (first, _) =
            logical_set(&["Win.Test.A;Target:0;0&1;aabbccdd11223344;eeff00112233deadbeef"]);
        let (second, _) =
            logical_set(&["Win.Test.B;Target:0;0&1;aabbccdd11223344;99887766554433221100"]);
        let piece_a: &[u8] = &[0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44];
        let piece_b: &[u8] = &[0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0xde, 0xad, 0xbe, 0xef];
        let piece_c: &[u8] = &[0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 0x00];

        // A half match in one set must not complete with the other half seen in another scan.
        assert_eq!(scan(&first, &document(&[piece_a])), None);
        assert_eq!(scan(&first, &document(&[piece_b])), None);
        assert_eq!(scan(&second, &document(&[piece_c])), None);
        assert_eq!(scan(&second, &document(&[piece_a])), None);
        // And a full match still works afterwards, repeatedly.
        for _ in 0..3 {
            assert_eq!(
                scan(&first, &document(&[piece_a, piece_b])),
                Some("Win.Test.A")
            );
            assert_eq!(
                scan(&second, &document(&[piece_a, piece_c])),
                Some("Win.Test.B")
            );
            assert_eq!(scan(&first, &document(&[piece_b])), None);
        }
    }

    /// Signature lines made by damaging good ones, and text made of the bytes they look for,
    /// must never panic or hang the matcher.
    #[test]
    fn damaged_signatures_and_odd_text_never_panic() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |limit: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % limit
        };
        let ndb = [
            "Win.A:1:EP+0,10:aabbccdd??eeff00{2-4}11223344*55667788",
            "Win.B:0:*:deadbeef00112233",
            "Win.C:0:EOF-64:cafebabe0102030405",
        ];
        let ldb = [
            "Win.L:Target:1,FileSize:10-5000;0&1&(2|3)>1;aabbccdd11223344;0:4d5a900011223344::i;99887766554433221100::wa;55667788aabbccdd::f",
            "Win.M:Target:0;0=0&1;aabbccddeeff00112233445566778899;deadbeefcafebabe",
        ];
        let alphabet = b"0123456789abcdef:;,*?{}()[]!~|&<>=-+EOFPSLBx ::iwaf\n";
        for round in 0..1000 {
            let mut set = PatternSet::default();
            let mut stats = PatternStats::default();
            for _ in 0..6 {
                let source = if next(2) == 0 {
                    ndb[next(ndb.len() as u64) as usize]
                } else {
                    ldb[next(ldb.len() as u64) as usize]
                };
                let mut line = source.as_bytes().to_vec();
                for _ in 0..next(6) {
                    let at = next(line.len() as u64 + 1) as usize;
                    match next(3) {
                        0 if at < line.len() => {
                            line[at] = alphabet[next(alphabet.len() as u64) as usize]
                        }
                        1 if at < line.len() => {
                            line.remove(at);
                        }
                        _ => line.insert(at, alphabet[next(alphabet.len() as u64) as usize]),
                    }
                }
                let Ok(line) = String::from_utf8(line) else {
                    continue;
                };
                if line.contains(';') {
                    set.ingest_logical(&line, &mut stats);
                } else {
                    set.ingest(&line, &mut stats);
                }
            }
            set.build();
            let mut text: Vec<u8> = (0..next(400)).map(|_| next(256) as u8).collect();
            if round % 3 == 0 {
                text.splice(0..0, *b"MZ");
            }
            for needle in [&[0xaa, 0xbb, 0xcc, 0xdd][..], &[0xde, 0xad, 0xbe, 0xef][..]] {
                let at = next(text.len() as u64 + 1) as usize;
                text.splice(at..at, needle.iter().copied());
            }
            let _ = set.scan(&text, text.len() as u64, false);
            let _ = set.scan(&text, text.len() as u64 + 5, true);
        }
    }

    /// `text` with `body` in the middle of some filler that none of these tests look for.
    fn among(body: &[u8]) -> Vec<u8> {
        let mut text = vec![0x20u8; 7];
        text.extend_from_slice(body);
        text.extend_from_slice(&[0x20; 7]);
        text
    }

    #[test]
    fn nibble_wildcards_match_one_half_of_a_byte() {
        let (set, stats) = set(&["Win.Test.Nibble:0:*:deadbeef4?cafe?5babe0102"]);
        assert_eq!(stats.loaded, 1);
        let with = |high: u8, low: u8| {
            among(&[
                0xde, 0xad, 0xbe, 0xef, high, 0xca, 0xfe, low, 0xba, 0xbe, 0x01, 0x02,
            ])
        };
        for (high, low) in [(0x40, 0x05), (0x4f, 0xf5), (0x4a, 0x75)] {
            assert_eq!(scan(&set, &with(high, low)), Some("Win.Test.Nibble"));
        }
        for (high, low) in [(0x50, 0x05), (0x04, 0x05), (0x40, 0x06), (0x40, 0x50)] {
            assert_eq!(scan(&set, &with(high, low)), None, "{high:02x} {low:02x}");
        }
        // Nibbles are never searched for, and are not fixed bytes when strength is judged.
        assert_eq!(set.pool.anchor(&set.signatures[0]).len(), 4);
        let (_, stats) = set_of(&["Weak.Nibbles:0:*:a?b?c?d?e?f?1122334455"]);
        assert_eq!((stats.loaded, stats.too_weak), (0, 1));
    }

    #[test]
    fn nibbles_are_compared_as_they_are_when_case_is_folded() {
        // "Ev" then a byte whose high nibble is 6 (a lowercase letter), then "lpayload".
        let (set, stats) = logical_set(&[
            "Win.Test.NibbleFold;Target:0;0&1;45766?6c7061796c6f6164::i;aabbccddeeff1122",
        ]);
        assert_eq!(stats.loaded, 1);
        let with = |word: &[u8]| {
            let mut text = among(word);
            text.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22]);
            text
        };
        assert_eq!(
            scan(&set, &with(b"evilpayload")),
            Some("Win.Test.NibbleFold")
        );
        assert_eq!(
            scan(&set, &with(b"EVoLPAYLOAD")),
            Some("Win.Test.NibbleFold")
        );
        // 'I' is 0x49: its high nibble is 4, and folding does not change that.
        assert_eq!(scan(&set, &with(b"EVILPAYLOAD")), None);
    }

    #[test]
    fn alternatives_match_any_one_of_their_bytes() {
        let (set, stats) = set(&["Win.Test.Alt:0:*:(aa|bb|cc)1122334455667788(dd|ee)"]);
        assert_eq!(stats.loaded, 1);
        let body = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let with = |first: u8, last: u8| {
            let mut text = vec![first];
            text.extend_from_slice(&body);
            text.push(last);
            text
        };
        for (first, last) in [(0xaa, 0xdd), (0xbb, 0xee), (0xcc, 0xdd)] {
            // At the very start and end of the text, and in the middle of it.
            assert_eq!(scan(&set, &with(first, last)), Some("Win.Test.Alt"));
            assert_eq!(scan(&set, &among(&with(first, last))), Some("Win.Test.Alt"));
        }
        for (first, last) in [(0xab, 0xdd), (0xaa, 0xef), (0xdd, 0xaa)] {
            assert_eq!(scan(&set, &among(&with(first, last))), None);
        }
        // With no room for the alternatives at either end.
        assert_eq!(scan(&set, &body), None);
        assert_eq!(scan(&set, &[&[0xaa][..], &body[..]].concat()), None);
    }

    #[test]
    fn alternatives_of_several_bytes_and_unequal_lengths_are_all_tried() {
        let (set, stats) = set(&[
            // The first alternative matches but leaves the rest unmatched; the second does not.
            "Win.Test.Forward:0:*:0102030405060708(aa|aabb)bbcc",
            // The same backwards, before the anchor.
            "Win.Test.Backward:0:*:ddee(ff|99ff)1112131415161718",
            "Win.Test.Wild:0:*:2122232425262728(3?44|??55??|66)7777",
        ]);
        assert_eq!(stats.loaded, 3);
        let anchor = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let forward = |tail: &[u8]| among(&[&anchor[..], tail].concat());
        assert_eq!(
            scan(&set, &forward(&[0xaa, 0xbb, 0xcc])),
            Some("Win.Test.Forward")
        );
        assert_eq!(
            scan(&set, &forward(&[0xaa, 0xbb, 0xbb, 0xcc])),
            Some("Win.Test.Forward")
        );
        assert_eq!(scan(&set, &forward(&[0xaa, 0xcc, 0xcc])), None);
        assert_eq!(scan(&set, &forward(&[0xaa, 0xbb])), None);

        let back = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        let backward = |head: &[u8]| among(&[head, &back[..]].concat());
        assert_eq!(
            scan(&set, &backward(&[0xdd, 0xee, 0xff])),
            Some("Win.Test.Backward")
        );
        assert_eq!(
            scan(&set, &backward(&[0xdd, 0xee, 0x99, 0xff])),
            Some("Win.Test.Backward")
        );
        assert_eq!(scan(&set, &backward(&[0xdd, 0x99, 0xff])), None);

        let wild = [0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28];
        let generic = |middle: &[u8]| among(&[&wild[..], middle, &[0x77, 0x77][..]].concat());
        for middle in [&[0x3a, 0x44][..], &[0x00, 0x55, 0xff], &[0x66]] {
            assert_eq!(scan(&set, &generic(middle)), Some("Win.Test.Wild"));
        }
        for middle in [&[0x4a, 0x44][..], &[0x00, 0x56, 0xff], &[0x67], &[]] {
            assert_eq!(scan(&set, &generic(middle)), None, "{middle:02x?}");
        }
    }

    #[test]
    fn negated_alternatives_match_anything_else() {
        let (set, stats) = set(&[
            "Win.Test.Not:0:*:0102030405060708!(00|ff)0a0b",
            "Win.Test.NotWord:0:*:!(4d5a|5a4d)1112131415161718",
        ]);
        assert_eq!(stats.loaded, 2);
        let not = |byte: u8| among(&[1, 2, 3, 4, 5, 6, 7, 8, byte, 0x0a, 0x0b]);
        assert_eq!(scan(&set, &not(0x41)), Some("Win.Test.Not"));
        assert_eq!(scan(&set, &not(0x01)), Some("Win.Test.Not"));
        assert_eq!(scan(&set, &not(0x00)), None);
        assert_eq!(scan(&set, &not(0xff)), None);

        let word =
            |head: &[u8]| [head, &[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18][..]].concat();
        assert_eq!(scan(&set, &among(&word(b"AB"))), Some("Win.Test.NotWord"));
        assert_eq!(scan(&set, &among(&word(b"MM"))), Some("Win.Test.NotWord"));
        assert_eq!(scan(&set, &among(&word(b"MZ"))), None);
        assert_eq!(scan(&set, &among(&word(b"ZM"))), None);
        // Two bytes must be there to be something else.
        assert_eq!(scan(&set, &word(b"A")[..]), None);
    }

    #[test]
    fn alternatives_follow_the_case_of_their_signature() {
        // "download", then 'x' or 'y', then 'r'.
        let (set, stats) = logical_set(&[
            "Win.Test.FoldAlt;Target:0;0&1;646f776e6c6f6164(78|79)72::i;aabbccddeeff1122",
        ]);
        assert_eq!(stats.loaded, 1);
        let with = |word: &[u8]| {
            let mut text = among(word);
            text.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22]);
            text
        };
        assert_eq!(scan(&set, &with(b"DOWNLOADXR")), Some("Win.Test.FoldAlt"));
        assert_eq!(scan(&set, &with(b"downloadyr")), Some("Win.Test.FoldAlt"));
        assert_eq!(scan(&set, &with(b"downloadzr")), None);

        let (set, _) = set_of(&["Win.Test.CaseAlt:0:*:646f776e6c6f6164(78|79)72"]);
        assert_eq!(scan(&set, &among(b"downloadxr")), Some("Win.Test.CaseAlt"));
        assert_eq!(scan(&set, &among(b"downloadXr")), None);
    }

    #[test]
    fn a_byte_count_range_places_a_lone_byte_beside_the_signature() {
        let (set, stats) = set(&[
            "Win.Test.Lead:0:*:68[4-4]8bcb871424438d46",
            "Win.Test.Trail:0:*:c7451c2d3e4f5a6b[0-3]c3",
            "Win.Test.Both:0:*:aa[1-2]0102030405060708[2]bb",
        ]);
        assert_eq!(stats.loaded, 3);
        let lead = [0x8b, 0xcb, 0x87, 0x14, 0x24, 0x43, 0x8d, 0x46];
        let leading = |distance: usize| {
            let mut text = vec![0x68];
            text.extend(std::iter::repeat_n(0x90, distance));
            text.extend_from_slice(&lead);
            among(&text)
        };
        assert_eq!(scan(&set, &leading(4)), Some("Win.Test.Lead"));
        assert_eq!(scan(&set, &leading(3)), None);
        assert_eq!(scan(&set, &leading(5)), None);
        // No room before the signature for the byte.
        assert_eq!(scan(&set, &lead), None);

        let trail = [0xc7, 0x45, 0x1c, 0x2d, 0x3e, 0x4f, 0x5a, 0x6b];
        let trailing = |distance: usize| {
            let mut text = trail.to_vec();
            text.extend(std::iter::repeat_n(0x90, distance));
            text.push(0xc3);
            text
        };
        for distance in 0..=3 {
            assert_eq!(scan(&set, &trailing(distance)), Some("Win.Test.Trail"));
        }
        assert_eq!(scan(&set, &among(&trailing(4))), None);
        assert_eq!(scan(&set, &trail), None);

        let both = |before: usize, after: usize| {
            let mut text = vec![0xaa];
            text.extend(std::iter::repeat_n(0x90, before));
            text.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            text.extend(std::iter::repeat_n(0x90, after));
            text.push(0xbb);
            among(&text)
        };
        assert_eq!(scan(&set, &both(1, 2)), Some("Win.Test.Both"));
        assert_eq!(scan(&set, &both(2, 2)), Some("Win.Test.Both"));
        assert_eq!(scan(&set, &both(0, 2)), None);
        assert_eq!(scan(&set, &both(1, 1)), None);
        assert_eq!(scan(&set, &both(1, 3)), None);
    }

    #[test]
    fn a_ranged_byte_is_not_part_of_the_match() {
        // The offset is where the bytes after the range start, not where its lone byte is.
        let (set, stats) = set(&["Win.Test.LeadAt:0:10:68[2-3]8bcb871424438d46"]);
        assert_eq!(stats.loaded, 1);
        let lead = [0x8b, 0xcb, 0x87, 0x14, 0x24, 0x43, 0x8d, 0x46];
        let placed = |byte_at: usize, body_at: usize| {
            let mut text = vec![0x90; 40];
            text[byte_at] = 0x68;
            text[body_at..body_at + lead.len()].copy_from_slice(&lead);
            text
        };
        assert_eq!(scan(&set, &placed(7, 10)), Some("Win.Test.LeadAt"));
        assert_eq!(scan(&set, &placed(6, 10)), Some("Win.Test.LeadAt"));
        assert_eq!(scan(&set, &placed(10, 13)), None);

        // The next part may begin where the range's byte would be: ClamAV measures from the end
        // of the bytes before the range.
        let (set, stats) = set_of(&["Win.Test.Mid:0:*:0102030405060708[4-4]e8*a1a2a3a4e8a5a6a7"]);
        assert_eq!(stats.loaded, 1);
        let text = among(&[
            1, 2, 3, 4, 5, 6, 7, 8, 0xa1, 0xa2, 0xa3, 0xa4, 0xe8, 0xa5, 0xa6, 0xa7,
        ]);
        assert_eq!(scan(&set, &text), Some("Win.Test.Mid"));
    }

    #[test]
    fn ranges_clamav_would_read_otherwise_are_refused() {
        for line in [
            // Neither side a lone byte; a lone byte on both sides of one body; out of range.
            "A:0:*:aabb[1-2]0102030405060708",
            "A:0:*:aa[1-2]bb[3-4]0102030405060708",
            "A:0:*:aa[1-33]0102030405060708",
            "A:0:*:aa[2-1]0102030405060708",
            "A:0:*:aa[1-]0102030405060708",
            "A:0:*:[1-2]0102030405060708",
            "A:0:*:0102030405060708[1-2]",
            "A:0:*:0102030405060708[1-2]cc11",
            // A lone byte that is not a plain byte.
            "A:0:*:a?[1-2]0102030405060708",
            // Beside a short exact gap, which ClamAV reads as `??`, so the byte is not alone.
            "A:0:*:1122334455667788{4}aa[1-2]0102030405060708",
            "A:0:*:0102030405060708[1-2]cc{4}1122334455667788",
            // A range beside a gap, not beside bytes.
            "A:0:*:aa[1-2]*0102030405060708",
        ] {
            let (set, stats) = set(&[line]);
            assert_eq!((stats.loaded, stats.unsupported), (0, 1), "{line}");
            assert!(set.is_empty(), "{line}");
        }
        // After a ranged gap or `*` a part starts afresh.
        for line in [
            "A:0:*:1122334455667788{4-5}aa[1-2]0102030405060708",
            "A:0:*:1122334455667788*aa[1-2]0102030405060708",
            "A:0:*:0102030405060708[1-2]cc{4-5}1122334455667788",
            "A:0:*:0102030405060708[1-2]cc*1122334455667788",
            "A:0:*:1122334455667788{200}aa[1-2]0102030405060708",
            "A:0:*:0102030405060708[1-2]cc{128}1122334455667788",
            "A:0:*:aa[1-2]0102{4}030405060708[1-2]bb",
        ] {
            let (_, stats) = set(&[line]);
            assert_eq!(stats.loaded, 1, "{line}");
        }
        let (set, _) = set(&["Win.Test.Split:0:*:1122334455667788{4-5}aa[1-2]0102030405060708"]);
        let mut text = vec![
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0, 0, 0xaa, 0,
        ];
        text.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        // Four bytes from the end of the first part to the start of the second, the lone byte
        // among them.
        assert_eq!(scan(&set, &text), Some("Win.Test.Split"));
    }

    #[test]
    fn short_exact_gaps_at_either_end_are_wildcards() {
        let (set, stats) = set(&[
            "Win.Test.Trailing:0:*:0102030405060708{3}",
            "Win.Test.Leading:0:4:{4}1112131415161718",
        ]);
        assert_eq!(stats.loaded, 2);
        let trailing = |after: usize| {
            let mut text = vec![1, 2, 3, 4, 5, 6, 7, 8];
            text.extend(std::iter::repeat_n(0x90, after));
            text
        };
        assert_eq!(scan(&set, &trailing(3)), Some("Win.Test.Trailing"));
        assert_eq!(scan(&set, &trailing(2)), None);

        // The offset is where the wildcards start.
        let mut leading = vec![0x90; 8];
        leading.extend_from_slice(&[0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18]);
        assert_eq!(scan(&set, &leading), Some("Win.Test.Leading"));
        leading.insert(0, 0x90);
        assert_eq!(scan(&set, &leading), None);

        // A long gap is not read as wildcards.
        let (_, stats) = set_of(&["A:0:*:0102030405060708{128}"]);
        assert_eq!(stats.unsupported, 1);
    }

    #[test]
    fn unmodelled_alternatives_are_refused() {
        for line in [
            // Negated alternatives must be fixed bytes of one length.
            "A:0:*:0102030405060708!(00|0000)1112",
            "A:0:*:0102030405060708!(0?)1112",
            "A:0:*:0102030405060708!(??)1112",
            // Gaps, ranges and negation inside alternatives, boundary classes, empty ones.
            "A:0:*:0102030405060708(00{2}11|22)1112",
            "A:0:*:0102030405060708(00*11|22)1112",
            "A:0:*:0102030405060708(!(00)|22)1112",
            "A:0:*:0102030405060708(L)1112",
            "A:0:*:0102030405060708(W)1112",
            "A:0:*:0102030405060708()1112",
            "A:0:*:0102030405060708(00|)1112",
            "A:0:*:0102030405060708(0|1)1112",
            "A:0:*:0102030405060708(001112",
            "A:0:*:0102030405060708!001112",
            "A:0:*:0102030405060708~001112",
        ] {
            let (set, stats) = set(&[line]);
            assert_eq!((stats.loaded, stats.unsupported), (0, 1), "{line}");
            assert!(set.is_empty(), "{line}");
        }
        for line in [
            // ClamAV refuses a negated alternative with any modifier.
            "A;Target:0;0&1;0102030405060708!(00)1112::i;1122334455667788",
            "A;Target:0;0&1;0102030405060708!(00)1112::a;1122334455667788",
            // Wide text and fullword have no settled meaning here.
            "A;Target:0;0&1;0102030405060708(00|11)1112::w;1122334455667788",
            "A;Target:0;0&1;aa[1-2]0102030405060708::f;1122334455667788",
        ] {
            let (set, stats) = logical_set(&[line]);
            assert_eq!(stats.loaded, 0, "{line}");
            assert!(set.is_empty(), "{line}");
        }
        // Without a modifier, a negated alternative in a piece is fine.
        let (_, stats) =
            logical_set(&["A;Target:0;0&1;0102030405060708!(00)1112;1122334455667788"]);
        assert_eq!(stats.loaded, 1);
    }

    #[test]
    fn pieces_with_different_alternatives_are_not_shared() {
        let (set, stats) = logical_set(&[
            "Win.Test.A;Target:0;0&1;(aa|bb)0102030405060708;1122334455667788",
            "Win.Test.B;Target:0;0&1;(aa|cc)0102030405060708;9988776655443322",
            "Win.Test.C;Target:0;0&1;(aa|bb)0102030405060708;a1a2a3a4a5a6a7a8",
        ]);
        assert_eq!(stats.loaded, 3);
        let piece = |first: u8| -> Vec<u8> { vec![first, 1, 2, 3, 4, 5, 6, 7, 8] };
        let a: &[u8] = &[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let b: &[u8] = &[0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
        let c: &[u8] = &[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8];
        assert_eq!(
            scan(&set, &document(&[&piece(0xbb), a])),
            Some("Win.Test.A")
        );
        assert_eq!(
            scan(&set, &document(&[&piece(0xcc), b])),
            Some("Win.Test.B")
        );
        assert_eq!(
            scan(&set, &document(&[&piece(0xbb), c])),
            Some("Win.Test.C")
        );
        assert_eq!(scan(&set, &document(&[&piece(0xbb), b])), None);
        assert_eq!(scan(&set, &document(&[&piece(0xcc), a])), None);
        // The first and third share their identical piece.
        assert_eq!(set.signatures.len(), 5);
    }

    #[test]
    fn every_planted_signature_with_alternatives_nibbles_and_ranges_is_found() {
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        let mut lines = Vec::new();
        let mut plants = Vec::new();
        for number in 0..300 {
            let mut hex = String::new();
            let mut planted = Vec::new();
            // Sometimes a lone byte before the signature.
            if next(4) == 0 {
                let (byte, distance) = (next(256) as u8, next(5));
                hex.push_str(&format!("{byte:02x}[{distance}-{}]", distance + next(3)));
                planted.push(byte);
                planted.extend((0..distance).map(|_| next(256) as u8));
            }
            for _ in 0..10 + next(10) {
                match next(8) {
                    0 => {
                        let byte = next(256) as u8;
                        hex.push_str(&format!("{:x}?", byte >> 4));
                        planted.push(byte);
                    }
                    1 => {
                        let byte = next(256) as u8;
                        hex.push_str(&format!("?{:x}", byte & 15));
                        planted.push(byte);
                    }
                    2 => {
                        let choices: Vec<Vec<u8>> = (0..1 + next(4))
                            .map(|_| (0..1 + next(3)).map(|_| next(256) as u8).collect())
                            .collect();
                        let rendered: Vec<String> = choices.iter().map(hex::encode).collect();
                        hex.push_str(&format!("({})", rendered.join("|")));
                        planted.extend(&choices[next(choices.len() as u64) as usize]);
                    }
                    3 => {
                        let byte = next(255) as u8;
                        hex.push_str(&format!("!({:02x})", byte.wrapping_add(1)));
                        planted.push(byte);
                    }
                    _ => {
                        let byte = next(256) as u8;
                        hex.push_str(&format!("{byte:02x}"));
                        planted.push(byte);
                    }
                }
            }
            // Always a run of fixed bytes to anchor on, then sometimes a lone byte after it.
            for _ in 0..6 {
                let byte = next(256) as u8;
                hex.push_str(&format!("{byte:02x}"));
                planted.push(byte);
            }
            if next(4) == 0 {
                let (byte, distance) = (next(256) as u8, next(5));
                hex.push_str(&format!("[{distance}-{}]{byte:02x}", distance + next(3)));
                planted.extend((0..distance).map(|_| next(256) as u8));
                planted.push(byte);
            }
            lines.push(format!("Win.Test.Mixed{number}:0:*:{hex}"));
            plants.push(planted);
        }
        let kept: Vec<usize> = (0..lines.len())
            .filter(|&index| set_of(&[lines[index].as_str()]).1.loaded == 1)
            .collect();
        assert!(kept.len() > 200, "{} of {} kept", kept.len(), lines.len());
        let refs: Vec<&str> = kept.iter().map(|&index| lines[index].as_str()).collect();
        let (all, _) = set_of(&refs);
        for &index in &kept {
            let mut text: Vec<u8> = (0..next(300)).map(|_| next(256) as u8).collect();
            text.extend_from_slice(&plants[index]);
            text.extend((0..next(300)).map(|_| next(256) as u8));
            assert!(
                scan(&all, &text).is_some(),
                "missed {} planted in {text:02x?}",
                lines[index]
            );
        }
    }

    #[test]
    fn mach_o_signatures_apply_to_mach_o_files_only() {
        let (set, stats) = set(&["Osx.Test.Macho:9:*:deadbeefcafef00d"]);
        assert_eq!(stats.loaded, 1);
        let (logical, stats) =
            logical_set(&["Osx.Test.Logical;Engine:51-255,Target:9;0;deadbeefcafef00d1122"]);
        assert_eq!(stats.loaded, 1);
        let body = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xf0, 0x0d, 0x11, 0x22];
        for magic in [
            [0xfe, 0xed, 0xfa, 0xce],
            [0xce, 0xfa, 0xed, 0xfe],
            [0xfe, 0xed, 0xfa, 0xcf],
            [0xcf, 0xfa, 0xed, 0xfe],
        ] {
            let file = [&magic[..], &[0; 12], &body].concat();
            assert_eq!(scan(&set, &file), Some("Osx.Test.Macho"));
            assert_eq!(scan(&logical, &file), Some("Osx.Test.Logical"));
        }
        // Not a Mach-O, or a universal one, which is not matched as a whole.
        for magic in [
            [0x7f, b'E', b'L', b'F'],
            [0xca, 0xfe, 0xba, 0xbe],
            [b'M', b'Z', 0, 0],
        ] {
            let file = [&magic[..], &[0; 12], &body].concat();
            assert_eq!(scan(&set, &file), None);
            assert_eq!(scan(&logical, &file), None);
        }
    }

    /// A scan with the text shared out as `split` says, however long it is.
    fn scan_split<'a>(
        set: &'a PatternSet,
        text: &[u8],
        file_size: u64,
        truncated: bool,
        split: Split,
    ) -> Option<&'a str> {
        let scanned = scan_within(set, text, file_size, truncated, split, MAX_SCAN_STEPS);
        assert!(scanned.complete);
        scanned.found
    }

    /// A scan that may spend at most `max_steps`.
    fn scan_within<'a>(
        set: &'a PatternSet,
        text: &[u8],
        file_size: u64,
        truncated: bool,
        split: Split,
        max_steps: usize,
    ) -> Scanned<'a> {
        let view = View::of(text, file_size, truncated);
        set.scan_counting(text, view, split, max_steps, &mut (0, 0))
    }

    /// What a scan must answer, worked out the plain way: every occurrence of every anchor,
    /// found by comparing it at every position, in order of where its order key starts and then
    /// by anchor number; each checked against every signature behind it, on its own budget.
    fn reference_scan<'a>(
        set: &'a PatternSet,
        text: &[u8],
        file_size: u64,
        truncated: bool,
    ) -> Option<&'a str> {
        let anchors = set.anchors.as_ref()?;
        let applies = Target::ALL.map(|target| target.applies_to(text));
        let layout = PeLayout::read(text);
        let context = Context {
            text,
            file_size,
            truncated,
            layout: &layout,
        };
        let occurrences = plain_occurrences(set, text, |_| true);
        let mut counts: Vec<u32> = vec![0; set.signatures.len()];
        for (_, group, start) in occurrences {
            for &index in anchors.signatures_of(group) {
                let signature = &set.signatures[index as usize];
                if !applies[signature.target.index()] || (signature.piece && truncated) {
                    continue;
                }
                // A memo fresh for every candidate: whatever a scan's memo skips, this tries.
                let mut memo = GapMemo::default();
                if verify(signature, &set.pool, &context, start, &mut 0, &mut memo) {
                    if !signature.piece {
                        return Some(set.pool.name(signature.name));
                    }
                    counts[index as usize] += 1;
                }
            }
        }
        SCRATCH.with(|cell| {
            let mut scratch = cell.borrow_mut();
            scratch.prepare(set.signatures.len(), set.logicals.len());
            for (piece, &times) in counts.iter().enumerate() {
                if times > 0 {
                    scratch.count(piece as u32, times);
                }
            }
            let facts = Facts {
                file_size,
                sections: layout.section_count,
                container: None,
                text,
                layout: &layout,
            };
            let mut left = MAX_COUNTED_STEPS;
            set.judge(&mut scratch, &facts, truncated, &mut left).0
        })
    }

    /// Ways to share out a text, from one walk to many small chunks on several threads.
    const SPLITS: [Split; 5] = [
        Split {
            chunk_bytes: CHUNK_BYTES,
            threads: 1,
        },
        Split {
            chunk_bytes: 5,
            threads: 2,
        },
        Split {
            chunk_bytes: 37,
            threads: 3,
        },
        Split {
            chunk_bytes: 256,
            threads: 4,
        },
        Split {
            chunk_bytes: 1000,
            threads: 2,
        },
    ];

    /// Asserts every way of scanning `text` gives what [`reference_scan`] gives, and returns it.
    fn agreed<'a>(
        set: &'a PatternSet,
        text: &[u8],
        file_size: u64,
        truncated: bool,
    ) -> Option<&'a str> {
        let expected = reference_scan(set, text, file_size, truncated);
        assert_eq!(
            set.scan(text, file_size, truncated),
            Scanned {
                found: expected,
                complete: true
            }
        );
        for split in SPLITS {
            assert_eq!(
                scan_split(set, text, file_size, truncated, split),
                expected,
                "{split:?}"
            );
        }
        expected
    }

    #[test]
    fn every_way_of_scanning_finds_what_the_plain_way_finds() {
        let mut state = 0x6a09_e667_f3bc_c908u64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        // Signatures of binary bytes, text and UTF-16 text, with wildcards, nibbles,
        // alternatives and gaps; many share bytes, so anchors crowd under one key and several
        // signatures match one text. Each comes with bytes it matches.
        let alphabet = |next: &mut dyn FnMut(u64) -> u64, kind: u64| -> u8 {
            match kind {
                0 => next(256) as u8,
                1 => [0x00, 0xff, 0x8b, 0x55, 0x08][next(5) as usize],
                2 => b"AbCdEeFgHiJk"[next(12) as usize],
                _ => b'a' + next(26) as u8,
            }
        };
        let make = |next: &mut dyn FnMut(u64) -> u64| -> (String, Vec<u8>) {
            let kind = next(4);
            let wide = next(3) == 0;
            let (mut hex, mut planted) = (String::new(), Vec::new());
            for run in 0..1 + next(3) {
                if run > 0 {
                    match next(3) {
                        0 => {
                            let gap = next(4);
                            hex.push_str(&format!("{{{gap}}}"));
                            planted.extend((0..gap).map(|_| next(256) as u8));
                        }
                        1 => {
                            let gap = next(3);
                            hex.push_str(&format!("{{{gap}-{}}}", gap + 2));
                            planted.extend((0..gap + next(3)).map(|_| next(256) as u8));
                        }
                        _ => {
                            hex.push('*');
                            planted.extend((0..next(6)).map(|_| next(256) as u8));
                        }
                    }
                }
                for _ in 0..6 + next(10) {
                    let byte = alphabet(next, kind);
                    match next(12) {
                        0 => {
                            hex.push_str("??");
                            planted.push(next(256) as u8);
                        }
                        1 => {
                            hex.push_str(&format!("{:x}?", byte >> 4));
                            planted.push(byte);
                        }
                        2 => {
                            let other = alphabet(next, kind);
                            hex.push_str(&format!("({byte:02x}|{other:02x}{other:02x})"));
                            planted.push(byte);
                        }
                        _ => {
                            hex.push_str(&format!("{byte:02x}"));
                            planted.push(byte);
                        }
                    }
                    if wide {
                        hex.push_str("00");
                        planted.push(0);
                    }
                }
            }
            (hex, planted)
        };
        for round in 0..40 {
            let mut body = Vec::new();
            let mut logical = Vec::new();
            let mut plants = Vec::new();
            for number in 0..8 + next(12) {
                let (hex, planted) = make(&mut next);
                let offset = match next(10) {
                    0 => "0".to_owned(),
                    1 => format!("{},{}", next(40), next(60)),
                    2 => format!("EOF-{}", 20 + next(200)),
                    _ => "*".to_owned(),
                };
                let target = ["0", "0", "0", "1", "6", "9", "10"][next(7) as usize];
                body.push(format!(
                    "Win.Test.R{round}N{number}:{target}:{offset}:{hex}"
                ));
                plants.push(planted);
            }
            for number in 0..next(6) {
                let (first, first_planted) = make(&mut next);
                let (second, second_planted) = make(&mut next);
                let expression = ["0&1", "0|1", "0>1&1", "0=2&1", "0&1=0"][next(5) as usize];
                logical.push(format!(
                    "Win.Test.R{round}L{number};Target:0;{expression};{first}::i;{second}"
                ));
                plants.push(first_planted);
                plants.push(second_planted);
            }
            let mut set = PatternSet::default();
            let mut stats = PatternStats::default();
            for line in &body {
                set.ingest(line, &mut stats);
            }
            for line in &logical {
                set.ingest_logical(line, &mut stats);
            }
            set.build();
            for _ in 0..6 {
                let mut text: Vec<u8> = match next(5) {
                    0 => b"MZ".to_vec(),
                    1 => b"\x7fELF".to_vec(),
                    2 => b"%PDF-1.7 ".to_vec(),
                    3 => vec![0xcf, 0xfa, 0xed, 0xfe],
                    _ => Vec::new(),
                };
                for _ in 0..next(2500) {
                    let kind = next(4);
                    text.push(alphabet(&mut next, kind));
                }
                for _ in 0..next(6) {
                    let planted = &plants[next(plants.len() as u64) as usize];
                    let at = next(text.len() as u64 + 1) as usize;
                    // In either case, sometimes.
                    let planted: Vec<u8> = if next(3) == 0 {
                        planted.to_ascii_uppercase()
                    } else {
                        planted.clone()
                    };
                    text.splice(at..at, planted);
                }
                let size = text.len() as u64;
                agreed(&set, &text, size, false);
                agreed(&set, &text, size + 1000, true);
            }
        }
    }

    #[test]
    fn a_piece_across_a_chunk_edge_is_counted_once() {
        // Exactly three of the first piece: one found twice, or not at all, is a miss.
        let (set, _) =
            logical_set(&["Win.Test.Three;Target:0;0=3&1;a1b2c3d4e5f60718;deadbeefcafe0102"]);
        let piece = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        for at in [0usize, 1, 3, 30, 33, 36, 37, 38, 40, 70] {
            let mut text = vec![0x41u8; 200];
            for copy in 0..3 {
                text[at + copy * 40..at + copy * 40 + 8].copy_from_slice(&piece);
            }
            text[170..178].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 1, 2]);
            assert_eq!(
                agreed(&set, &text, 200, false),
                Some("Win.Test.Three"),
                "{at}"
            );
            // A fourth copy is one too many.
            text[185..193].copy_from_slice(&piece);
            assert_eq!(agreed(&set, &text, 200, false), None, "{at}");
        }
    }

    #[test]
    fn the_first_match_wins_however_the_text_is_split() {
        let (set, _) = set(&[
            "Win.Test.Late:0:*:0102030405060708",
            "Win.Test.Early:0:*:1112131415161718",
        ]);
        let late = [1, 2, 3, 4, 5, 6, 7, 8];
        let early = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
        for (first, second) in [(10, 900), (900, 10), (35, 50), (50, 35), (100, 108)] {
            let mut text = vec![0u8; 1200];
            text[first..first + 8].copy_from_slice(&early);
            text[second..second + 8].copy_from_slice(&late);
            let expected = if first < second {
                "Win.Test.Early"
            } else {
                "Win.Test.Late"
            };
            assert_eq!(agreed(&set, &text, 1200, false), Some(expected));
        }
        // Two anchors at one place: the signature loaded first.
        let (set, _) = set_of(&[
            "Win.Test.One:0:*:a0a1a2a3a4a5a6a7",
            "Win.Test.Two:0:*:a0a1a2a3a4a5a6a7??b0",
        ]);
        let mut text = vec![0u8; 300];
        text[100..108].copy_from_slice(&[0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7]);
        text[109] = 0xb0;
        assert_eq!(agreed(&set, &text, 300, false), Some("Win.Test.One"));
    }

    /// A signature each of whose candidates costs its whole budget in [`costly_filler`]: the `*`
    /// is tried at every position up to its limit, and what follows it never matches.
    const COSTLY: &str = "Win.Test.Costly:0:*:5a6b7c8d9eafb0c1*7777777777777777";
    const COSTLY_ANCHOR: [u8; 8] = [0x5a, 0x6b, 0x7c, 0x8d, 0x9e, 0xaf, 0xb0, 0xc1];
    const PAIR: &str = "Win.Test.Pair:0:*:0102030405060708{2}1112131415161718";
    const PAIR_BYTES: [u8; 18] = [
        1, 2, 3, 4, 5, 6, 7, 8, 0x55, 0x55, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    ];

    /// Runs of seven 0x77 and a zero: a run of eight 0x77 is tried for at every position and
    /// found at none.
    fn costly_filler(length: usize) -> Vec<u8> {
        (0..length)
            .map(|index| if index % 8 == 7 { 0 } else { 0x77 })
            .collect()
    }

    fn plant(text: &mut [u8], at: usize, bytes: &[u8]) {
        text[at..at + bytes.len()].copy_from_slice(bytes);
    }

    /// The most one candidate of the signature named `name` cost in `text`.
    fn dearest_candidate(set: &PatternSet, text: &[u8], name: &str) -> u64 {
        set.costliest_signatures(std::iter::once(text), usize::MAX)
            .into_iter()
            .find(|(found, ..)| found == name)
            .map_or(0, |(.., most)| most)
    }

    #[test]
    fn a_costly_candidate_does_not_blind_the_rest_of_the_scan() {
        // The step budget used to be shared by the whole scan: once costly candidates had spent
        // it, every signature of more than one part failed for the rest of the file, and a
        // large program used it up within its first megabyte.
        let (set, _) = set(&[COSTLY, PAIR]);
        let mut text = costly_filler(1_500_000);
        for at in [1000, 5000, 9000] {
            plant(&mut text, at, &COSTLY_ANCHOR);
        }
        assert!(dearest_candidate(&set, &text, "Win.Test.Costly") > MAX_VERIFY_STEPS as u64);
        plant(&mut text, 1_200_000, &PAIR_BYTES);
        let size = text.len() as u64;
        assert_eq!(agreed(&set, &text, size, false), Some("Win.Test.Pair"));

        // Pieces of logical signatures, too.
        let mut set = PatternSet::default();
        let mut stats = PatternStats::default();
        set.ingest(COSTLY, &mut stats);
        set.ingest_logical(
            "Win.Test.Logical;Target:0;0&1;a1a2a3a4a5a6a7a8{4}b1b2b3b4;c1c2c3c4c5c6c7c8",
            &mut stats,
        );
        set.build();
        assert_eq!(stats.loaded, 2);
        let mut text = costly_filler(1_500_000);
        for at in [1000, 5000, 9000] {
            plant(&mut text, at, &COSTLY_ANCHOR);
        }
        plant(
            &mut text,
            1_100_000,
            &[0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8],
        );
        plant(&mut text, 1_100_012, &[0xb1, 0xb2, 0xb3, 0xb4]);
        plant(
            &mut text,
            1_300_000,
            &[0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8],
        );
        assert_eq!(agreed(&set, &text, size, false), Some("Win.Test.Logical"));
    }

    #[test]
    fn a_signature_of_several_parts_deep_in_a_large_file_is_found_on_every_thread() {
        let (set, _) = set(&[COSTLY, PAIR]);
        let mut text = costly_filler(PARALLEL_MIN_BYTES * 2);
        for copy in 0..10 {
            plant(&mut text, 4096 + copy * 50_000, &COSTLY_ANCHOR);
        }
        let deep = text.len() - 100_000;
        plant(&mut text, deep, &PAIR_BYTES);
        let size = text.len() as u64;
        assert_eq!(
            set.scan(&text, size, false),
            Scanned {
                found: Some("Win.Test.Pair"),
                complete: true
            }
        );
        assert_eq!(set.scan(&text, size, false), set.scan(&text, size, false));
    }

    #[test]
    fn a_scan_whose_deadline_has_come_stops_and_says_it_is_incomplete() {
        let (set, _) = set(&["Win.Test.Late:0:*:0102030405060708"]);
        let mut text = costly_filler(1_200_000);
        let size = text.len() as u64;
        // Planted near the end: a scan that stops early never gets there.
        plant(&mut text, 1_150_000, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let split = Split {
            chunk_bytes: 50_000,
            threads: 3,
        };
        let gone = std::time::Instant::now() - std::time::Duration::from_millis(1);
        assert_eq!(
            crate::scan_budget::until(gone, || {
                scan_within(&set, &text, size, false, split, MAX_SCAN_STEPS)
            }),
            Scanned {
                found: None,
                complete: false
            }
        );
        // With time to spare, the same scan finds it.
        let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(
            crate::scan_budget::until(later, || {
                scan_within(&set, &text, size, false, split, MAX_SCAN_STEPS)
            }),
            Scanned {
                found: Some("Win.Test.Late"),
                complete: true
            }
        );
    }

    #[test]
    fn a_file_too_costly_to_check_completely_says_so() {
        let (set, _) = set(&[COSTLY, "Win.Test.Early:0:*:0102030405060708"]);
        let mut text = costly_filler(1_200_000);
        for copy in 0..20 {
            plant(&mut text, 1000 + copy * 100, &COSTLY_ANCHOR);
        }
        let size = text.len() as u64;
        // Room for about ten costly candidates, and there are twenty.
        let limit = MAX_VERIFY_STEPS * 10;
        let splits = [
            SPLITS[0],
            Split {
                chunk_bytes: 50_000,
                threads: 3,
            },
        ];
        for split in splits {
            assert_eq!(
                scan_within(&set, &text, size, false, split, limit),
                Scanned {
                    found: None,
                    complete: false
                },
                "{split:?}"
            );
            // With room for them all, the same file is checked completely and is clean.
            assert_eq!(
                scan_within(&set, &text, size, false, split, MAX_SCAN_STEPS),
                Scanned {
                    found: None,
                    complete: true
                },
                "{split:?}"
            );
        }
        // What matched before the scan gave up is still reported.
        plant(&mut text, 200, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            scan_within(&set, &text, size, false, SPLITS[0], limit),
            Scanned {
                found: Some("Win.Test.Early"),
                complete: true
            }
        );
    }

    #[test]
    fn a_long_text_scanned_on_several_threads_finds_the_same() {
        let (set, _) = set(&[
            "Win.Test.Deep:0:*:c0c1c2c3c4c5c6c7{4-8}d0d1d2d3",
            "Win.Test.Shallow:0:*:e0e1e2e3e4e5e6e7",
        ]);
        let mut text: Vec<u8> = (0..PARALLEL_MIN_BYTES + 12345)
            .map(|index| (index * 7 % 251) as u8)
            .collect();
        let deep = [
            0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 9, 9, 9, 9, 9, 0xd0, 0xd1, 0xd2, 0xd3,
        ];
        let at = CHUNK_BYTES * 3 - 6;
        text[at..at + deep.len()].copy_from_slice(&deep);
        let at = CHUNK_BYTES * 4 - 2;
        text[at..at + 8].copy_from_slice(&[0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7]);
        let size = text.len() as u64;
        assert_eq!(scan(&set, &text), Some("Win.Test.Deep"));
        let split = Split {
            chunk_bytes: CHUNK_BYTES,
            threads: 4,
        };
        assert_eq!(
            scan_split(&set, &text, size, false, split),
            Some("Win.Test.Deep")
        );
    }

    #[test]
    fn utf16_text_and_crowded_keys_are_found_exactly() {
        let wide =
            |text: &str| -> String { text.bytes().map(|byte| format!("{byte:02x}00")).collect() };
        // Text anchors, filed under four letters, and many anchors that differ in one byte,
        // filed under one shared key and searched.
        let mut lines = vec![
            format!("Win.Test.Wide:0:*:{}", wide("Invoke-Expression")),
            format!("Win.Test.Wider:0:*:{}", wide("DownloadString")),
        ];
        for last in 0..40 {
            lines.push(format!(
                "Win.Test.Crowd{last}:0:*:f0300000ffffff0800000001000000{last:02x}"
            ));
        }
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        let (set, stats) = set_of(&refs);
        assert_eq!(stats.loaded, 42);
        let utf16 = |text: &str| -> Vec<u8> { text.bytes().flat_map(|byte| [byte, 0]).collect() };
        let around = |middle: &[u8]| {
            let mut text = utf16("some text before, ");
            text.extend_from_slice(middle);
            text.extend(utf16(" and after"));
            text
        };
        let text = around(&utf16("Invoke-Expression"));
        assert_eq!(
            agreed(&set, &text, text.len() as u64, false),
            Some("Win.Test.Wide")
        );
        // The anchor is found in any case, but the signature is held to its own.
        let text = around(&utf16("iNVOKE-expression"));
        assert_eq!(agreed(&set, &text, text.len() as u64, false), None);
        let text = around(&utf16("Invoke-Expressio"));
        assert_eq!(agreed(&set, &text, text.len() as u64, false), None);
        for last in [0u8, 17, 39] {
            let mut middle = vec![
                0xf0, 0x30, 0, 0, 0xff, 0xff, 0xff, 0x08, 0, 0, 0, 1, 0, 0, 0,
            ];
            middle.push(last);
            let text = around(&middle);
            let name = format!("Win.Test.Crowd{last}");
            assert_eq!(
                agreed(&set, &text, text.len() as u64, false),
                Some(name.as_str())
            );
        }
        let text = around(&[
            0xf0, 0x30, 0, 0, 0xff, 0xff, 0xff, 0x08, 0, 0, 0, 1, 0, 0, 0, 40,
        ]);
        assert_eq!(agreed(&set, &text, text.len() as u64, false), None);
    }

    #[test]
    fn each_kind_of_file_is_scanned_for_its_own_signatures() {
        let (set, _) = set(&[
            "Win.Test.Pe:1:*:a0b1c2d3e4f50617",
            "Doc.Test.Ole:2:*:a0b1c2d3e4f50617",
            "Unix.Test.Elf:6:*:a0b1c2d3e4f50617",
            "Osx.Test.Macho:9:*:a0b1c2d3e4f50617",
            "Pdf.Test.Pdf:10:*:a0b1c2d3e4f50617",
            "Any.Test.Any:0:*:9988776655443322",
        ]);
        let body = [0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06, 0x17];
        let file = |magic: &[u8]| [magic, &[0u8; 20], &body].concat();
        assert_eq!(agreed(&set, &file(b"MZ"), 31, false), Some("Win.Test.Pe"));
        let ole = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
        assert_eq!(agreed(&set, &file(&ole), 37, false), Some("Doc.Test.Ole"));
        assert_eq!(
            agreed(&set, &file(b"\x7fELF"), 33, false),
            Some("Unix.Test.Elf")
        );
        let macho = [0xcf, 0xfa, 0xed, 0xfe];
        assert_eq!(
            agreed(&set, &file(&macho), 33, false),
            Some("Osx.Test.Macho")
        );
        assert_eq!(
            agreed(&set, &file(b"%PDF"), 33, false),
            Some("Pdf.Test.Pdf")
        );
        // A PE that holds a PDF's marker near its start is both.
        assert_eq!(
            agreed(&set, &file(b"MZ%PDF"), 35, false),
            Some("Win.Test.Pe")
        );
        assert_eq!(agreed(&set, &file(b"plain"), 33, false), None);
        let plain = [
            &b"plain"[..],
            &[0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22],
        ]
        .concat();
        assert_eq!(agreed(&set, &plain, 13, false), Some("Any.Test.Any"));
        let pe = [&b"MZ"[..], &plain].concat();
        assert_eq!(agreed(&set, &pe, 15, false), Some("Any.Test.Any"));
        // Truncated, or not: a body signature is looked for either way.
        assert_eq!(
            agreed(&set, &file(b"\x7fELF"), 5000, true),
            Some("Unix.Test.Elf")
        );
    }

    /// Every occurrence of every anchor `keep` says yes to, as `(order key position, anchor
    /// number, start)` in the order a scan must report them, found by comparing each anchor at
    /// every position.
    fn plain_occurrences(
        set: &PatternSet,
        text: &[u8],
        keep: impl Fn(usize) -> bool,
    ) -> Vec<(usize, usize, usize)> {
        let anchors = set.anchors.as_ref().unwrap();
        let mut occurrences = Vec::new();
        for group in (0..anchors.groups()).filter(|&group| keep(group)) {
            let first = anchors.signatures_of(group)[0];
            let anchor = set
                .pool
                .anchor(&set.signatures[first as usize])
                .to_ascii_lowercase();
            let order = best_of(0..=anchor.len() - MIN_ANCHOR, |offset| {
                window_score(&anchor[offset..offset + MIN_ANCHOR])
            })
            .unwrap();
            for start in 0..(text.len() + 1).saturating_sub(anchor.len()) {
                if text[start..start + anchor.len()].eq_ignore_ascii_case(&anchor) {
                    occurrences.push((start + order, group, start));
                }
            }
        }
        occurrences.sort_unstable();
        occurrences
    }

    #[test]
    fn occurrences_are_reported_in_order_whatever_key_finds_them() {
        let mut state = 0xbb67_ae85_84ca_a73bu64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        // Signatures and texts made of the same few pieces, so anchors overlap, crowd under
        // shared keys, and are filed under keys other than their order keys: function prologues
        // whose capitals lowercase to rare bytes, .NET table rows, UTF-16 words.
        let tokens: [&[u8]; 10] = [
            b"\x55\x8b\xec\x51",
            b"\x55\x8b\xec\x83\xec",
            b"\xff\xff\xff\x08",
            b"\xf0\x30\x00\x00",
            b"\x00\x00\x00\x01",
            b"I\x00n\x00v\x00o\x00k\x00e\x00",
            b"R\x00u\x00n\x00",
            b"QZpX",
            b"\x9a\x1b\xc7",
            b"Deflate",
        ];
        for _ in 0..30 {
            let mut lines = Vec::new();
            for number in 0..30 {
                let mut bytes = Vec::new();
                while bytes.len() < 10 {
                    bytes.extend_from_slice(tokens[next(tokens.len() as u64) as usize]);
                }
                bytes.truncate(10 + next(10) as usize);
                lines.push(format!("Win.Test.T{number}:0:*:{}", hex::encode(&bytes)));
            }
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            let (set, _) = set_of(&refs);
            let anchors = set.anchors.as_ref().unwrap();
            let filter = &anchors.filters[class_of(&[false; Target::ALL.len()], false)];
            for _ in 0..5 {
                let mut text = Vec::new();
                while text.len() < 1500 {
                    let token = tokens[next(tokens.len() as u64) as usize];
                    if next(4) == 0 {
                        text.extend(token.to_ascii_uppercase());
                    } else {
                        text.extend_from_slice(token);
                    }
                }
                let expected = plain_occurrences(&set, &text, |_| true);
                assert!(expected.len() > 20, "{} occurrences", expected.len());
                let expected: Vec<(usize, usize)> = expected
                    .into_iter()
                    .map(|(_, group, start)| (group, start))
                    .collect();
                // Whole, and as the chunks of a split scan report them, joined in order.
                for chunk in [text.len(), 1, 7, 100] {
                    let mut found = Vec::new();
                    for first in (0..text.len()).step_by(chunk) {
                        filter.for_each_match(&text, first..first + chunk, |group, start| {
                            found.push((group, start));
                            true
                        });
                    }
                    assert_eq!(found, expected, "chunks of {chunk}");
                }
            }
        }
    }

    /// A check of `parts` on its own, with nothing known about the text.
    fn check<'a>(
        pool: &'a Pool,
        text: &'a [u8],
        fold: bool,
        memo: &'a mut GapMemo,
    ) -> Check<'a, 'a> {
        Check {
            pool,
            text,
            fold,
            steps: 0,
            memo,
        }
    }

    /// [`Check::right`] the plain way: every place a gap could end is tried, and nothing is
    /// counted.
    fn plain_right(
        pool: &Pool,
        parts: &[Part],
        text: &[u8],
        position: usize,
        fold: bool,
    ) -> Option<usize> {
        let Some((first, rest)) = parts.split_first() else {
            return Some(position);
        };
        match *first {
            Part::Gap { min, max } => {
                let (min, limit) = gap_limits(min, max);
                (min..=limit)
                    .map(|skip| position + skip)
                    .take_while(|end| *end <= text.len())
                    .find_map(|end| plain_right(pool, rest, text, end, fold))
            }
            _ => {
                // Everything but a gap is matched as a check matches it, one part at a time.
                let mut memo = GapMemo::default();
                let end = check(pool, text, fold, &mut memo).right(&parts[..1], 0, position)?;
                plain_right(pool, rest, text, end, fold)
            }
        }
    }

    /// [`Check::left`] the plain way.
    fn plain_left(
        pool: &Pool,
        parts: &[Part],
        text: &[u8],
        end: usize,
        fold: bool,
    ) -> Option<usize> {
        let Some((last, rest)) = parts.split_last() else {
            return Some(end);
        };
        match *last {
            Part::Gap { min, max } => {
                let (min, limit) = gap_limits(min, max);
                (min..=limit)
                    .map_while(|skip| end.checked_sub(skip))
                    .find_map(|stop| plain_left(pool, rest, text, stop, fold))
            }
            _ => {
                let mut memo = GapMemo::default();
                let start =
                    check(pool, text, fold, &mut memo).left(&parts[parts.len() - 1..], 0, end)?;
                plain_left(pool, rest, text, start, fold)
            }
        }
    }

    #[test]
    fn gaps_found_by_their_probe_byte_match_exactly_what_trying_every_place_matches() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move |bound: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % bound
        };
        // A small alphabet, so the bytes after a gap turn up often, whole and in part.
        let alphabet = b"aAbBcC\x00\x01\xff";
        let pick = |next: &mut dyn FnMut(u64) -> u64| alphabet[next(9) as usize];
        let gaps = ["*", "{40-90}", "{-60}", "{33-}", "{0-31}", "{2-5}"];
        // How many candidates matched, and how many did not.
        let mut outcomes = [0usize; 2];
        for round in 0..60 {
            let mut lines = Vec::new();
            for number in 0..6 {
                // An anchor of distinct bytes, then runs of bytes behind gaps on either side.
                let mut hex = String::new();
                for run in 0..1 + next(3) {
                    if run > 0 || next(2) == 0 {
                        for _ in 0..1 + next(4) {
                            let byte = pick(&mut next);
                            match next(6) {
                                0 => hex.push_str("??"),
                                1 => hex.push_str(&format!("{:x}?", byte >> 4)),
                                _ => hex.push_str(&format!("{byte:02x}")),
                            }
                        }
                        hex.push_str(gaps[next(gaps.len() as u64) as usize]);
                    }
                }
                hex.push_str(&format!("d{number}e1f2a3b4c5d6"));
                for _ in 0..next(3) {
                    hex.push_str(gaps[next(gaps.len() as u64) as usize]);
                    for _ in 0..1 + next(4) {
                        let byte = pick(&mut next);
                        if next(5) == 0 {
                            hex.push_str("??");
                        } else {
                            hex.push_str(&format!("{byte:02x}"));
                        }
                    }
                }
                // Sometimes tied to a stretch of places near the start of the text.
                let offset = match next(3) {
                    0 => format!("{},{}", next(400), next(400)),
                    _ => "*".to_owned(),
                };
                lines.push(format!("Win.Test.Probe{round}N{number}:0:{offset}:{hex}"));
            }
            let mut set = PatternSet::default();
            let mut stats = PatternStats::default();
            for line in &lines {
                set.ingest(line, &mut stats);
            }
            // The same, case-insensitive, as pieces of logical signatures.
            for line in &lines {
                let (name, rest) = line.split_once(":0:").unwrap();
                let (offset, hex) = rest.split_once(':').unwrap();
                let piece = match offset {
                    "*" => hex.to_owned(),
                    offset => format!("{offset}:{hex}"),
                };
                set.ingest_logical(&format!("{name}L;Target:0;0;{piece}::i"), &mut stats);
            }
            set.build();
            for _ in 0..4 {
                let mut text: Vec<u8> = (0..next(3000)).map(|_| pick(&mut next)).collect();
                for _ in 0..1 + next(8) {
                    let at = next(text.len() as u64 + 1) as usize;
                    let anchor = format!("d{}e1f2a3b4c5d6", next(6));
                    text.splice(at..at, hex::decode(anchor).unwrap());
                }
                let layout = PeLayout::read(&text);
                let context = Context {
                    text: &text,
                    file_size: text.len() as u64,
                    truncated: false,
                    layout: &layout,
                };
                let mut shared = GapMemo::default();
                for (_, group, start) in plain_occurrences(&set, &text, |_| true) {
                    for &index in set.anchors.as_ref().unwrap().signatures_of(group) {
                        let signature = &set.signatures[index as usize];
                        let parts = set.pool.parts(signature.parts);
                        let anchor_part = usize::from(signature.anchor_part);
                        let Some(part_start) =
                            start.checked_sub(usize::from(signature.anchor_start))
                        else {
                            continue;
                        };
                        let mut memo = GapMemo::default();
                        let Some(part_end) = check(&set.pool, &text, signature.fold, &mut memo)
                            .right(&parts[anchor_part..=anchor_part], 0, part_start)
                        else {
                            continue;
                        };
                        let in_place = |start: usize| match signature.offset.base {
                            Base::Anywhere => true,
                            Base::Absolute(first) => {
                                let first = first as usize;
                                (first..=first + signature.offset.shift as usize).contains(&start)
                            }
                            other => unreachable!("{other:?}"),
                        };
                        let plain = plain_left(
                            &set.pool,
                            &parts[..anchor_part],
                            &text,
                            part_start,
                            signature.fold,
                        )
                        .zip(plain_right(
                            &set.pool,
                            &parts[anchor_part + 1..],
                            &text,
                            part_end,
                            signature.fold,
                        ))
                        .is_some_and(|(start, _)| in_place(start));
                        outcomes[usize::from(plain)] += 1;
                        // Alone, and after every candidate before it in the text, as in a scan.
                        for memo in [&mut GapMemo::default(), &mut shared] {
                            assert_eq!(
                                verify(signature, &set.pool, &context, start, &mut 0, memo),
                                plain,
                                "{} at {start}",
                                set.name_of(index)
                            );
                        }
                    }
                }
            }
        }
        assert!(outcomes.iter().all(|count| *count > 200), "{outcomes:?}");
    }

    #[test]
    fn what_follows_a_star_is_searched_for_once_however_many_candidates_reach_it() {
        let (set, _) = set(&["Win.Test.Far:0:*:a0b1c2d3e4f50617*f8e9dacb"]);
        let mut text = vec![0u8; 3 << 20];
        let anchor = [0xa0, 0xb1, 0xc2, 0xd3, 0xe4, 0xf5, 0x06, 0x17];
        for copy in 0..100 {
            plant(&mut text, copy * 10_000, &anchor);
        }
        // Within a `*`'s reach of the later candidates only.
        let far = 1_500_000;
        plant(&mut text, far, &[0xf8, 0xe9, 0xda, 0xcb]);
        let layout = PeLayout::read(&text);
        let context = Context {
            text: &text,
            file_size: text.len() as u64,
            truncated: false,
            layout: &layout,
        };
        let signature = &set.signatures[0];
        let mut shared = GapMemo::default();
        let (mut alone_steps, mut shared_steps) = (0, 0);
        for copy in 0..100 {
            let at = copy * 10_000;
            let alone = verify(
                signature,
                &set.pool,
                &context,
                at,
                &mut alone_steps,
                &mut GapMemo::default(),
            );
            let remembered = verify(
                signature,
                &set.pool,
                &context,
                at,
                &mut shared_steps,
                &mut shared,
            );
            let reaches = at + anchor.len() + MAX_UNBOUNDED_GAP >= far;
            assert_eq!((alone, remembered), (reaches, reaches), "{at}");
        }
        assert!(
            shared_steps * 10 < alone_steps,
            "{shared_steps} steps remembering, {alone_steps} alone"
        );
        let size = text.len() as u64;
        assert_eq!(agreed(&set, &text, size, false), Some("Win.Test.Far"));
    }

    #[test]
    fn image_and_java_class_signatures_apply_to_those_files_only() {
        let (set, stats) = set(&[
            "Img.Test.Image:5:*:deadbeefcafef00d",
            "Java.Test.Class:12:*:0102030405060708",
        ]);
        assert_eq!(stats.loaded, 2);
        let image_body = [0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xf0, 0x0d];
        let magics: [&[u8]; 5] = [
            b"\x89PNG\r\n",
            b"GIF89a",
            b"\xff\xd8\xff\xe0",
            b"BM",
            b"II*\0",
        ];
        for magic in magics {
            let image = [magic, &image_body].concat();
            assert_eq!(scan(&set, &image), Some("Img.Test.Image"), "{magic:?}");
        }
        assert_eq!(
            scan(&set, &[b"text ".as_slice(), &image_body].concat()),
            None
        );
        let class_body = [1, 2, 3, 4, 5, 6, 7, 8];
        let class = [&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34][..], &class_body].concat();
        assert_eq!(scan(&set, &class), Some("Java.Test.Class"));
        // A Mach-O universal binary with two architectures begins the same way.
        let universal = [&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2][..], &class_body].concat();
        assert_eq!(scan(&set, &universal), None);
    }

    #[test]
    fn normalized_text_signatures_never_apply_to_raw_bytes() {
        let (set, stats) = set(&["Txt.Test.Script:7:*:6e6f726d616c697a6564"]);
        assert_eq!(stats.loaded, 1);
        assert_eq!(scan(&set, b"normalized"), None);
        assert_eq!(
            set.scan_normalized_text(b"normalized", None).found,
            Some("Txt.Test.Script")
        );
    }

    #[test]
    fn logical_signatures_hold_only_for_their_section_count_and_container() {
        use super::super::container::Container;
        let (set, stats) = logical_set(&[
            "Win.Test.Sections;Engine:51-255,NumberOfSections:1-1,Target:1;0;cafebabe11223344",
            "Doc.Test.InWord;Engine:51-255,Container:CL_TYPE_OOXML_WORD,Target:0;0;a1b2c3d4e5f60718",
            "Zip.Test.InAny;Engine:51-255,Container:CL_TYPE_ANY,Target:0;0;0f1e2d3c4b5a6978",
            "Swf.Test.InFlash;Engine:51-255,Container:CL_TYPE_SWF,Target:0;0;1122334455667788",
            "Elf.Test.Sections;NumberOfSections:1-2,Target:6;0;1122334455667788",
        ]);
        // A container blackshard never opens, and sections on a file that is no PE: dropped.
        assert_eq!(stats.loaded, 3);
        // `pe_with` builds a PE of one section.
        let pe = pe_with(&[0xca, 0xfe, 0xba, 0xbe, 0x11, 0x22, 0x33, 0x44]);
        assert_eq!(scan(&set, &pe), Some("Win.Test.Sections"));
        let (two, _) =
            logical_set(&["Win.Test.Two;NumberOfSections:2-9,Target:1;0;cafebabe11223344"]);
        assert_eq!(scan(&two, &pe), None);

        let word = [0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        let size = word.len() as u64;
        let inside = |container| set.scan_in(&word, size, false, container).found;
        assert_eq!(inside(Some(Container::OoxmlWord)), Some("Doc.Test.InWord"));
        assert_eq!(inside(Some(Container::Zip)), None);
        assert_eq!(inside(None), None);
        let any = [0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78];
        assert_eq!(
            set.scan_in(&any, 8, false, Some(Container::Ole2)).found,
            Some("Zip.Test.InAny")
        );
        assert_eq!(set.scan_in(&any, 8, false, None).found, None);
    }

    #[test]
    fn pieces_only_signatures_in_containers_use_are_not_checked_in_other_files() {
        use super::super::container::Container;
        let (set, _) = logical_set(&[
            "Zip.Test.Inside;Container:CL_TYPE_ZIP,Target:0;0&1;a1b2c3d4e5f60718;0f1e2d3c4b5a6978",
            // Shares the second piece, and needs no container.
            "Win.Test.Anywhere;Target:0;0&1;1122334455667788;0f1e2d3c4b5a6978",
        ]);
        let contained: Vec<bool> = set
            .signatures
            .iter()
            .filter(|signature| signature.piece)
            .map(|signature| signature.contained)
            .collect();
        assert_eq!(contained, [true, false, false]);
        let mut text = vec![0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x07, 0x18];
        text.extend_from_slice(&[0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78]);
        text.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]);
        let size = text.len() as u64;
        assert_eq!(
            set.scan_in(&text, size, false, Some(Container::Zip)).found,
            Some("Zip.Test.Inside")
        );
        assert_eq!(
            set.scan_in(&text, size, false, None).found,
            Some("Win.Test.Anywhere")
        );
    }

    #[test]
    fn a_signature_confined_to_a_container_is_judged_in_its_files_with_no_piece_found() {
        use super::super::container::Container;
        // As ClamAV's signatures for what mail holds are written: a ZIP's first two bytes, and a
        // name inside it.
        let confined = r"Email.Test.Attached;Engine:81-255,Container:CL_TYPE_MAIL,Target:0;1;0:504b;0/invoice-[0-9]{4}\.js/";
        let (set, stats) = logical_set(&[confined]);
        assert_eq!(stats.loaded, 1, "{stats:?}");
        let zip = b"PK\x03\x04 ... invoice-2024.js ...".to_vec();
        let size = zip.len() as u64;
        fn found<'a>(
            set: &'a PatternSet,
            text: &[u8],
            container: Option<Container>,
        ) -> Option<&'a str> {
            set.scan_in(text, text.len() as u64, false, container).found
        }
        assert_eq!(
            found(&set, &zip, Some(Container::Mail)),
            Some("Email.Test.Attached")
        );
        assert_eq!(found(&set, &zip, Some(Container::Zip)), None);
        assert_eq!(found(&set, &zip, None), None);
        // Not a ZIP, or not the name.
        assert_eq!(found(&set, &zip[1..], Some(Container::Mail)), None);
        assert_eq!(
            found(&set, b"PK\x03\x04 invoice-20.js", Some(Container::Mail)),
            None
        );
        // Judged the same where other signatures have anchors to find.
        let (both, _) = logical_set(&[
            confined,
            "Win.Test.Other;Target:0;0;a1b2c3d4e5f60718a1b2c3d4e5f60718",
        ]);
        assert_eq!(
            both.scan_in(&zip, size, false, Some(Container::Mail)).found,
            Some("Email.Test.Attached")
        );
        // Free of any container, it would be judged in every file: too weak to keep.
        let (free, stats) = logical_set(&[&confined.replace("Container:CL_TYPE_MAIL,", "")]);
        assert_eq!((stats.loaded, free.len()), (0, 0));
        // Confined, but with too few literal bytes to convict on.
        let (_, stats) = logical_set(&[
            r"Email.Test.Weak;Engine:81-255,Container:CL_TYPE_MAIL,Target:0;1;0:504b;0/[0-9]{8}\.js/",
        ]);
        assert_eq!(stats.loaded, 0);
    }

    #[test]
    fn a_regular_expression_is_as_strong_as_the_bytes_every_match_holds() {
        let measure = |source: &str, flags: &str| {
            LazyRegex::new(source.to_owned(), flags)
                .unwrap()
                .literal_bytes()
        };
        assert_eq!(measure(r"Remittance\.vbs", ""), 14);
        assert_eq!(measure(r"[0-9]{8,12}\.[a-z]{3}\.wsf", ""), 5);
        assert_eq!(measure(r"abc", "i"), 3);
        assert_eq!(measure(r"[Ff]ile", ""), 4);
        assert_eq!(measure(r"a(bc|d)e", ""), 3);
        assert_eq!(measure(r"x?yz", ""), 2);
        assert_eq!(measure(r"(ab){3}", ""), 6);
        assert_eq!(measure(r"[ab]c", ""), 1);
        assert_eq!(measure(r"\x00\xff", ""), 2);
    }

    #[test]
    fn a_regular_expression_runs_once_its_trigger_holds() {
        // `0/...` triggered by its first piece; the expression asks only for the expression.
        let (set, stats) = logical_set(&[
            "Win.Test.Pcre;Target:0;1;4d6f64756c65446f776e6c6f6164;0/download(string|file)\\x28['\\x22]https?:/i",
        ]);
        assert_eq!(stats.loaded, 1);
        assert_eq!(
            scan(&set, b"ModuleDownload ... .DownloadString('http://x/y')"),
            Some("Win.Test.Pcre")
        );
        // The trigger without the expression, or the expression without its trigger.
        assert_eq!(scan(&set, b"ModuleDownload ... DownloadData(url)"), None);
        assert_eq!(scan(&set, b".DownloadString('http://x/y')"), None);
    }

    #[test]
    fn regular_expressions_are_not_run_once_the_deadline_has_come() {
        let (set, _) = logical_set(&[
            "Win.Test.Pcre;Target:0;1;4d6f64756c65446f776e6c6f6164;0/download(string|file)\\x28['\\x22]https?:/i",
        ]);
        let text = b"ModuleDownload ... .DownloadString('http://x/y')";
        // Its trigger piece counted, as a scan done before the deadline leaves it, and then
        // the signature judged.
        let judged = |deadline: std::time::Instant| {
            crate::scan_budget::until(deadline, || {
                let layout = PeLayout::read(text);
                SCRATCH.with(|cell| {
                    let mut scratch = cell.borrow_mut();
                    scratch.prepare(set.signatures.len(), set.logicals.len());
                    scratch.count(0, 1);
                    let facts = Facts {
                        file_size: text.len() as u64,
                        sections: layout.section_count,
                        container: None,
                        text,
                        layout: &layout,
                    };
                    let mut left = MAX_COUNTED_STEPS;
                    set.judge(&mut scratch, &facts, false, &mut left)
                })
            })
        };
        let gone = std::time::Instant::now() - std::time::Duration::from_millis(1);
        assert_eq!(judged(gone), (None, false));
        let later = std::time::Instant::now() + std::time::Duration::from_secs(60);
        assert_eq!(judged(later), (Some("Win.Test.Pcre"), true));
    }

    #[test]
    fn regular_expressions_count_one_match_or_every_one_with_g() {
        let line = |flags: &str| {
            format!(
                "Win.Test.Count{flags};Target:0;1>2;6d61726b65726d61726b65726d61726b6572;0/item[0-9]/{flags}"
            )
        };
        let (once, _) = logical_set(&[&line("")]);
        let (every, _) = logical_set(&[&line("g")]);
        let text = b"markermarkermarker item1 item2 item3";
        assert_eq!(scan(&once, text), None);
        assert_eq!(scan(&every, text), Some("Win.Test.Countg"));
    }

    #[test]
    fn a_regular_expression_starts_at_its_offset_and_anchors_with_a() {
        // A pickle ends with its STOP opcode: the last byte is a dot.
        let (set, stats) = logical_set(&[
            "Py.Test.Pickle;Target:0;2;746f726368;5f5f7265647563655f5f;EOF-1:0&1/\\./",
        ]);
        assert_eq!(stats.loaded, 1);
        assert_eq!(
            scan(&set, b"torch ... __reduce__ ... ."),
            Some("Py.Test.Pickle")
        );
        assert_eq!(scan(&set, b"torch . __reduce__ ... x"), None);
        // From the end of the file, which a start alone does not reach.
        let start = b"torch ... __reduce__ ... .";
        assert_eq!(set.scan_in(start, 4096, true, None).found, None);
        let (anchored, _) =
            logical_set(&["Win.Test.Anchor;Target:0;1;68656c6c6f776f726c64;0/world/A"]);
        assert_eq!(scan(&anchored, b"helloworld"), None);
        let (loose, _) = logical_set(&["Win.Test.Loose;Target:0;1;68656c6c6f776f726c64;0/world/"]);
        assert_eq!(scan(&loose, b"helloworld"), Some("Win.Test.Loose"));
    }

    #[test]
    fn a_regular_expression_at_a_fixed_offset_starts_there_unless_rolling() {
        // `0:` with no shift: ClamAV anchors the match at the offset; `r` lets it start later.
        let line = |flags: &str| {
            format!(
                "Js.Test.At{flags};Target:0;1;6d61726b65726d61726b65726d61726b6572;0:0/[0-9]{{8}}/{flags}"
            )
        };
        let (fixed, stats) = logical_set(&[&line("")]);
        assert_eq!(stats.loaded, 1);
        let (rolling, _) = logical_set(&[&line("r")]);
        let leading = b"12345678 markermarkermarker";
        let later = b"x12345678 markermarkermarker";
        assert_eq!(scan(&fixed, leading), Some("Js.Test.At"));
        assert_eq!(scan(&fixed, later), None);
        assert_eq!(scan(&rolling, later), Some("Js.Test.Atr"));
    }

    #[test]
    fn a_shift_bounds_where_a_match_starts_or_with_e_where_it_lies() {
        // `4,6:`: a match starting 4 to 10 bytes in; with `e`, lying within those bytes.
        let line = |flags: &str| {
            format!(
                "Js.Test.Shift{flags};Target:0;1;6d61726b65726d61726b65726d61726b6572;4,6:0/ab+c/{flags}"
            )
        };
        let (starts, _) = logical_set(&[&line("")]);
        let (within, _) = logical_set(&[&line("e")]);
        // Starts 8 bytes in and ends 13 bytes in.
        let text = b"........abbbc markermarkermarker";
        assert_eq!(scan(&starts, text), Some("Js.Test.Shift"));
        assert_eq!(scan(&within, text), None);
        // Starts 12 bytes in: too late for either.
        let late = b"............abc markermarkermarker";
        assert_eq!(scan(&starts, late), None);
        assert_eq!(scan(&within, late), None);
        // Starts 5 bytes in and ends 8 bytes in.
        let early = b".....abc markermarkermarker";
        assert_eq!(scan(&within, early), Some("Js.Test.Shifte"));
    }

    #[test]
    fn a_dollar_matches_before_a_final_newline_unless_flagged_e() {
        let line = |flags: &str| {
            format!(
                "Img.Test.Svg{flags};Target:0;1;6d61726b65726d61726b65726d61726b6572;0/<\\/svg>$/{flags}"
            )
        };
        let (dollar, stats) = logical_set(&[&line("")]);
        assert_eq!(stats.loaded, 1);
        let (end_only, _) = logical_set(&[&line("E")]);
        let page = b"<svg>markermarkermarker</svg>";
        let with_newline = b"<svg>markermarkermarker</svg>\n";
        let with_more = b"<svg>markermarkermarker</svg>\nx";
        assert_eq!(scan(&dollar, page), Some("Img.Test.Svg"));
        assert_eq!(scan(&dollar, with_newline), Some("Img.Test.Svg"));
        assert_eq!(scan(&dollar, with_more), None);
        assert_eq!(scan(&end_only, page), Some("Img.Test.SvgE"));
        assert_eq!(scan(&end_only, with_newline), None);
        // `\Z` is the end or just before a final newline, whatever the flags.
        let (big_z, _) = logical_set(&[
            "Img.Test.Z;Target:0;1;6d61726b65726d61726b65726d61726b6572;0/<\\/svg>\\Z/E",
        ]);
        assert_eq!(scan(&big_z, with_newline), Some("Img.Test.Z"));
        // The end of a file's start is not the end of the file.
        assert_eq!(dollar.scan_in(page, 4096, true, None).found, None);
    }

    #[test]
    fn regular_expressions_this_matcher_cannot_run_leave_the_signature_out() {
        for line in [
            // A backreference, lookahead, a flag ClamAV does not know either, no trigger.
            "A;Target:0;1;6d61726b65726d61726b6572;0/(a)\\1/",
            "A;Target:0;1;6d61726b65726d61726b6572;0/a(?=b)/",
            "A;Target:0;1;6d61726b65726d61726b6572;0/ab/z",
            "A;Target:0;0;/markermarker/",
            // A trigger naming another regular expression.
            "A;Target:0;2;6d61726b65726d61726b6572;0/ab/;1/cd/",
        ] {
            let (set, stats) = logical_set(&[line]);
            assert_eq!(stats.loaded, 0, "{line}");
            assert!(set.is_empty(), "{line}");
        }
    }
}
