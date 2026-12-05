//! Visual Basic for Applications projects in Office documents: their compression (MS-OVBA
//! 2.4.1), and their `dir` stream, read as ClamAV reads it (libclamav/vba_extract.c), so that
//! each module's source and ClamAV's text of the whole project can be matched against the
//! signatures written for them.

/// `input`, a compressed container, decompressed: all of it, or an error.
pub fn decompress(input: &[u8], maximum_output: usize) -> Result<Vec<u8>, &'static str> {
    let mut output = Vec::new();
    inflate(input, maximum_output, &mut output)?;
    Ok(output)
}

/// `input` decompressed as far as it goes: a container damaged or cut short partway still gives
/// what came before. `None` if it is no compressed container at all.
pub fn decompress_partial(input: &[u8], maximum_output: usize) -> Option<Vec<u8>> {
    let mut output = Vec::new();
    match inflate(input, maximum_output, &mut output) {
        Err("invalid container signature") => None,
        _ => Some(output),
    }
}

fn inflate(input: &[u8], maximum_output: usize, output: &mut Vec<u8>) -> Result<(), &'static str> {
    if input.first() != Some(&1) {
        return Err("invalid container signature");
    }
    let mut input_offset = 1usize;
    while input_offset < input.len() {
        let header_bytes = input
            .get(input_offset..input_offset + 2)
            .ok_or("truncated chunk header")?;
        let header = u16::from_le_bytes([header_bytes[0], header_bytes[1]]);
        if header & 0x7000 != 0x3000 {
            return Err("invalid chunk signature");
        }
        let chunk_size = ((header & 0x0fff) as usize).saturating_add(3);
        let chunk_end = input_offset
            .checked_add(chunk_size)
            .ok_or("chunk offset overflow")?
            .min(input.len());
        let compressed = header & 0x8000 != 0;
        input_offset += 2;
        let chunk_output_start = output.len();
        if !compressed {
            let raw = input
                .get(input_offset..chunk_end)
                .ok_or("invalid raw chunk")?;
            if output.len().saturating_add(raw.len()) > maximum_output {
                return Err("output limit exceeded");
            }
            output.extend_from_slice(raw);
            input_offset = chunk_end;
            continue;
        }

        while input_offset < chunk_end {
            let flags = *input.get(input_offset).ok_or("missing token flags")?;
            input_offset += 1;
            for bit in 0..8 {
                if input_offset >= chunk_end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    if output.len() >= maximum_output {
                        return Err("output limit exceeded");
                    }
                    output.push(input[input_offset]);
                    input_offset += 1;
                    continue;
                }
                let token_bytes = input
                    .get(input_offset..input_offset + 2)
                    .ok_or("truncated copy token")?;
                let token = u16::from_le_bytes([token_bytes[0], token_bytes[1]]);
                input_offset += 2;
                let produced = output
                    .len()
                    .checked_sub(chunk_output_start)
                    .ok_or("invalid output position")?;
                if produced == 0 {
                    return Err("copy token precedes literal output");
                }
                let offset_bits = (usize::BITS - (produced.saturating_sub(1)).leading_zeros())
                    .clamp(4, 12) as u16;
                let length_bits = 16 - offset_bits;
                let length_mask = (1u16 << length_bits) - 1;
                let length = usize::from(token & length_mask) + 3;
                let distance = usize::from(token >> length_bits) + 1;
                if distance > produced
                    || output.len().saturating_add(length) > maximum_output
                    || output.len().saturating_add(length) > chunk_output_start.saturating_add(4096)
                {
                    return Err("invalid copy token");
                }
                for _ in 0..length {
                    let source = output
                        .len()
                        .checked_sub(distance)
                        .ok_or("copy offset underflow")?;
                    let value = *output.get(source).ok_or("copy offset outside output")?;
                    output.push(value);
                }
            }
        }
        input_offset = chunk_end;
    }
    Ok(())
}

/// The most a `dir` stream or a module's source is decompressed to.
pub const MAX_DECOMPRESSED: usize = 4 << 20;
/// The most modules a project is read for.
const MAX_MODULES: usize = 4096;

/// A VBA project, from its `dir` stream: where each module's source is, and the text ClamAV
/// writes of the project ("extracted-vba-project", `cli_vba_readdir_new`), with a place after
/// each module's description for that module's source.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Project {
    pub modules: Vec<Module>,
    /// The code page of the project's strings and sources.
    pub codepage: u16,
    text: Vec<TextPart>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TextPart {
    Lines(Vec<u8>),
    /// The source of `modules[n]`.
    Source(usize),
}

/// A module of a project: the stream of its VBA storage that holds it, and where in that stream
/// its compressed source starts (after its compiled form).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Module {
    pub stream: String,
    pub offset: u32,
}

impl Project {
    /// Reads `dir`, a decompressed `dir` stream (MS-OVBA 2.3.4.2). `None` if it holds no module.
    pub fn read(dir: &[u8]) -> Option<Self> {
        let mut project = Project {
            codepage: 1252,
            ..Self::default()
        };
        let mut lines = b"REM VBA project extracted from Microsoft Office document\n\n".to_vec();
        let mut module = Module::default();
        let mut at = 0usize;
        while let Some(head) = dir.get(at..at + 6) {
            let id = u16::from_le_bytes([head[0], head[1]]);
            // PROJECTVERSION's size is reserved, always 4, and six bytes follow it.
            let size = match id {
                0x0009 => 6,
                _ => u32::from_le_bytes([head[2], head[3], head[4], head[5]]) as usize,
            };
            let Some(data) = dir.get(at + 6..(at + 6).checked_add(size)?) else {
                break;
            };
            at += 6 + size;
            let codepage = project.codepage;
            let mbcs = |data: &[u8]| to_utf8(data, codepage);
            let line = |lines: &mut Vec<u8>, text: String| lines.extend_from_slice(text.as_bytes());
            match id {
                0x0001 => {
                    let kind = match le32(data) {
                        0 => "Windows 16 bit".to_owned(),
                        1 => "Windows 32 bit".to_owned(),
                        2 => "Macintosh".to_owned(),
                        3 => "Windows 64 bit".to_owned(),
                        other => format!("Unknown (0x{other:x})"),
                    };
                    line(&mut lines, format!("REM PROJECTSYSKIND: {kind}\n"));
                }
                0x0002 => line(
                    &mut lines,
                    format!("REM PROJECTLCID: 0x{:08x}\n", le32(data)),
                ),
                0x0014 => line(
                    &mut lines,
                    format!("REM PROJECTLCIDINVOKE: 0x{:08x}\n", le32(data)),
                ),
                0x0003 => {
                    project.codepage = le16(data);
                    line(
                        &mut lines,
                        format!("REM PROJECTCODEPAGE: 0x{:04x}\n", project.codepage),
                    );
                }
                0x0004 => named(&mut lines, "REM PROJECTNAME: ", &mbcs(data), "\n"),
                0x0005 => named(&mut lines, "REM PROJECTDOCSTRING: ", &mbcs(data), "\n"),
                0x0040 => named(
                    &mut lines,
                    "REM PROJECTDOCSTRINGUNICODE: ",
                    &utf16_to_utf8(data),
                    "\n",
                ),
                0x0006 => named(&mut lines, "REM PROJECTHELPFILEPATH: ", &mbcs(data), "\n"),
                0x003d => named(
                    &mut lines,
                    "REM PROJECTHELPFILEPATH2: ",
                    &utf16_to_utf8(data),
                    "\n",
                ),
                0x0007 => line(
                    &mut lines,
                    format!("REM PROJECTHELPCONTEXT: 0x{:04x}\n", le32(data)),
                ),
                0x0008 => line(
                    &mut lines,
                    format!("REM PROJECTLIBFLAGS: 0x{:04x}\n", le32(data)),
                ),
                0x0009 => line(
                    &mut lines,
                    format!(
                        "REM PROJECTVERSION: {}.{}\n",
                        le32(data),
                        le16(data.get(4..).unwrap_or_default())
                    ),
                ),
                0x000f => line(&mut lines, format!("REM PROJECTMODULES: {}\n", le16(data))),
                0x0013 => line(
                    &mut lines,
                    format!("REM PROJECTCOOKIE: 0x{:04x}\n", le16(data)),
                ),
                0x0019 => {
                    module = Module::default();
                    named(&mut lines, "\n\nREM MODULENAME: ", &mbcs(data), "");
                }
                0x0047 => named(
                    &mut lines,
                    "\nREM MODULENAMEUNICODE: ",
                    &utf16_to_utf8(data),
                    "",
                ),
                0x001a => {
                    let name = mbcs(data);
                    if module.stream.is_empty() {
                        module.stream = String::from_utf8_lossy(&name).into_owned();
                    }
                    named(&mut lines, "\nREM MODULESTREAMNAME: ", &name, "");
                }
                0x0032 => {
                    let name = utf16_to_utf8(data);
                    // The name the stream goes by in the storage, whatever the code page.
                    module.stream = String::from_utf8_lossy(&name).into_owned();
                    named(&mut lines, "\nREM MODULESTREAMNAMEUNICODE: ", &name, "");
                }
                0x001c => named(&mut lines, "\nREM MODULEDOCSTRING: ", &mbcs(data), ""),
                0x0048 => named(
                    &mut lines,
                    "\nREM MODULEDOCSTRINGUNICODE: ",
                    &utf16_to_utf8(data),
                    "",
                ),
                0x0031 => {
                    module.offset = le32(data);
                    line(
                        &mut lines,
                        format!("\nREM MODULEOFFSET: 0x{:08x}", module.offset),
                    );
                }
                0x001e => line(
                    &mut lines,
                    format!("\nREM MODULEHELPCONTEXT: 0x{:08x}", le32(data)),
                ),
                0x002c => line(
                    &mut lines,
                    format!("\nREM MODULECOOKIE: 0x{:04x}", le16(data)),
                ),
                0x0021 => lines.extend_from_slice(b"\nREM MODULETYPE: Procedural"),
                0x0022 => lines.extend_from_slice(b"\nREM MODULETYPE: Class"),
                0x0025 => lines.extend_from_slice(b"\nREM MODULEREADONLY"),
                0x0028 => lines.extend_from_slice(b"\nREM MODULEPRIVATE"),
                // The end of a module: its source follows the line of hashes.
                0x002b => {
                    lines.extend_from_slice(
                        b"\nREM ##################################################\n",
                    );
                    project
                        .text
                        .push(TextPart::Lines(std::mem::take(&mut lines)));
                    project.text.push(TextPart::Source(project.modules.len()));
                    project.modules.push(std::mem::take(&mut module));
                    if project.modules.len() >= MAX_MODULES {
                        break;
                    }
                }
                // The end of the project.
                0x0010 => break,
                // References, constants and the rest say nothing ClamAV writes.
                _ => {}
            }
        }
        if project.modules.is_empty() {
            return None;
        }
        project.text.push(TextPart::Lines(lines));
        Some(project)
    }

    /// ClamAV's text of the project, given the decompressed source of each module (`None` where
    /// it could not be read): each source in UTF-8, normalized (see [`normalize`]).
    pub fn extracted_text(&self, sources: &[Option<Vec<u8>>]) -> Vec<u8> {
        let mut text = Vec::new();
        for part in &self.text {
            match part {
                TextPart::Lines(lines) => text.extend_from_slice(lines),
                TextPart::Source(module) => {
                    if let Some(Some(source)) = sources.get(*module) {
                        let mut utf8 = to_utf8(source, self.codepage);
                        let length = normalize(&mut utf8);
                        text.extend_from_slice(&utf8[..length]);
                    }
                }
            }
        }
        text
    }
}

fn le16(data: &[u8]) -> u16 {
    match data {
        [a, b, ..] => u16::from_le_bytes([*a, *b]),
        _ => 0,
    }
}

fn le32(data: &[u8]) -> u32 {
    match data {
        [a, b, c, d, ..] => u32::from_le_bytes([*a, *b, *c, *d]),
        _ => 0,
    }
}

fn named(lines: &mut Vec<u8>, before: &str, name: &[u8], after: &str) {
    lines.extend_from_slice(before.as_bytes());
    lines.extend_from_slice(name);
    lines.extend_from_slice(after.as_bytes());
}

fn utf16_to_utf8(data: &[u8]) -> Vec<u8> {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16_lossy(&units).into_bytes()
}

/// `data`, text in Windows code page `codepage`, as UTF-8, as ClamAV converts it on Windows
/// (`cli_codepage_to_utf8`, through `MultiByteToWideChar`).
fn to_utf8(data: &[u8], codepage: u16) -> Vec<u8> {
    if data.is_ascii() {
        return data.to_vec();
    }
    if codepage == 1200 {
        return utf16_to_utf8(data);
    }
    if codepage == 65001 {
        return String::from_utf8_lossy(data).into_owned().into_bytes();
    }
    #[cfg(windows)]
    if let Some(text) = windows_code_page_to_utf8(data, codepage) {
        return text;
    }
    // Western European, as nearly every project is, or a guess.
    data.iter()
        .map(|&byte| char::from(byte))
        .collect::<String>()
        .into_bytes()
}

#[cfg(windows)]
fn windows_code_page_to_utf8(data: &[u8], codepage: u16) -> Option<Vec<u8>> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;
    let length = i32::try_from(data.len()).ok()?;
    // SAFETY: `data` is valid for `length` bytes, and the output buffer for the count of UTF-16
    // units the first call says it needs.
    let needed = unsafe {
        MultiByteToWideChar(
            u32::from(codepage),
            0,
            data.as_ptr(),
            length,
            std::ptr::null_mut(),
            0,
        )
    };
    if needed <= 0 {
        return None;
    }
    let mut wide = vec![0u16; needed as usize];
    let written = unsafe {
        MultiByteToWideChar(
            u32::from(codepage),
            0,
            data.as_ptr(),
            length,
            wide.as_mut_ptr(),
            needed,
        )
    };
    if written <= 0 {
        return None;
    }
    wide.truncate(written as usize);
    Some(String::from_utf16_lossy(&wide).into_bytes())
}

/// Normalizes a module's source in place as ClamAV does (`vba_normalize`) and returns its new
/// length: outside string literals, letters are lowercased and runs of spaces and tabs become
/// one space, and a line continuation (` _` before a line break) joins its lines. ClamAV's own
/// quirks are kept: an underscore and carriage return not followed by a line feed leave the rest
/// of the line as it is, and drop the last two bytes before the next line feed.
pub fn normalize(buffer: &mut [u8]) -> usize {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        InString,
        Underscore,
        UnderscoreCr,
        Space,
    }
    let mut state = State::Normal;
    let mut out = 0usize;
    for at in 0..buffer.len() {
        let byte = buffer[at];
        let mut emit = |value: u8| {
            buffer[out] = value;
            out += 1;
        };
        match byte {
            b'"' => {
                emit(b'"');
                state = match state {
                    State::InString => State::Normal,
                    State::UnderscoreCr => State::UnderscoreCr,
                    _ => State::InString,
                };
            }
            b'_' => {
                emit(b'_');
                if state == State::Space {
                    state = State::Underscore;
                }
            }
            b'\r' => {
                emit(b'\r');
                if state == State::Underscore {
                    state = State::UnderscoreCr;
                }
            }
            b'\n' => match state {
                State::Underscore => {
                    out = out.saturating_sub(1);
                    state = State::Space;
                }
                State::UnderscoreCr => {
                    out = out.saturating_sub(2);
                    state = State::Space;
                }
                _ => emit(b'\n'),
            },
            b' ' | b'\t' => {
                if state != State::Space {
                    emit(b' ');
                }
                if matches!(state, State::Normal | State::Underscore) {
                    state = State::Space;
                }
            }
            _ => match state {
                State::Normal | State::Underscore | State::Space => {
                    emit(byte.to_ascii_lowercase());
                    state = State::Normal;
                }
                State::InString | State::UnderscoreCr => emit(byte),
            },
        }
    }
    out
}

/// `data` as a compressed container of literals alone, which [`decompress`] reads back: test
/// projects are written with it.
#[cfg(test)]
pub(crate) fn compress_literally(data: &[u8]) -> Vec<u8> {
    let mut out = vec![1u8];
    for chunk in data.chunks(3640) {
        let mut tokens = Vec::new();
        for group in chunk.chunks(8) {
            tokens.push(0);
            tokens.extend_from_slice(group);
        }
        let header = 0xb000 | (tokens.len() + 2 - 3) as u16;
        out.extend_from_slice(&header.to_le_bytes());
        out.extend(tokens);
    }
    out
}

/// A `dir` stream for a project of one module, `Module1`, whose source starts `offset` bytes
/// into its stream.
#[cfg(test)]
pub(crate) fn test_dir(offset: u32) -> Vec<u8> {
    test_project_dir(&[("Module1", offset, false)])
}

/// A `dir` stream for a project of the modules given: each its name (its stream's too), where
/// its source starts in its stream, and whether it is a document's or a class's module rather
/// than a standard one.
#[cfg(test)]
pub(crate) fn test_project_dir(modules: &[(&str, u32, bool)]) -> Vec<u8> {
    fn record(id: u16, data: &[u8]) -> Vec<u8> {
        let mut out = id.to_le_bytes().to_vec();
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }
    let wide = |text: &str| -> Vec<u8> { text.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    let mut dir = Vec::new();
    dir.extend(record(0x0001, &1u32.to_le_bytes()));
    dir.extend(record(0x0002, &0x409u32.to_le_bytes()));
    dir.extend(record(0x0014, &0x409u32.to_le_bytes()));
    dir.extend(record(0x0003, &1252u16.to_le_bytes()));
    dir.extend(record(0x0004, b"VBAProject"));
    dir.extend(record(0x0005, b""));
    dir.extend(record(0x0040, b""));
    dir.extend(record(0x0006, b""));
    dir.extend(record(0x003d, b""));
    dir.extend(record(0x0007, &0u32.to_le_bytes()));
    dir.extend(record(0x0008, &0u32.to_le_bytes()));
    // PROJECTVERSION: a reserved size of 4, then six bytes.
    dir.extend_from_slice(&0x0009u16.to_le_bytes());
    dir.extend_from_slice(&4u32.to_le_bytes());
    dir.extend_from_slice(&1234u32.to_le_bytes());
    dir.extend_from_slice(&5u16.to_le_bytes());
    // A reference, which says nothing ClamAV writes.
    dir.extend(record(0x0016, b"stdole"));
    dir.extend(record(0x003e, &wide("stdole")));
    dir.extend(record(0x000f, &(modules.len() as u16).to_le_bytes()));
    dir.extend(record(0x0013, &0xffffu16.to_le_bytes()));
    for &(name, offset, document) in modules {
        dir.extend(record(0x0019, name.as_bytes()));
        dir.extend(record(0x0047, &wide(name)));
        dir.extend(record(0x001a, name.as_bytes()));
        dir.extend(record(0x0032, &wide(name)));
        dir.extend(record(0x001c, b""));
        dir.extend(record(0x0048, b""));
        dir.extend(record(0x0031, &offset.to_le_bytes()));
        dir.extend(record(0x001e, &0u32.to_le_bytes()));
        dir.extend(record(0x002c, &0xffffu16.to_le_bytes()));
        dir.extend(record(if document { 0x0022 } else { 0x0021 }, b""));
        dir.extend(record(0x002b, b""));
    }
    dir.extend(record(0x0010, b""));
    dir
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_source_is_normalized_as_clamav_normalizes_it() {
        let normalized = |text: &[u8]| {
            let mut buffer = text.to_vec();
            let length = normalize(&mut buffer);
            buffer.truncate(length);
            String::from_utf8(buffer).unwrap()
        };
        assert_eq!(normalized(b"Dim  X\tAs _\r\nString"), "dim x as string");
        assert_eq!(normalized(b"Dim X As _\n  String"), "dim x as string");
        assert_eq!(
            normalized(b"MsgBox  \"Hello  WORLD\"\r\n"),
            "msgbox \"Hello  WORLD\"\r\n"
        );
        // An underscore with no space before it continues nothing.
        assert_eq!(normalized(b"a_\nB"), "a_\nb");
        // ClamAV's quirk: after an underscore and a lone carriage return, the line is copied as
        // it is, and the two bytes before its line feed are dropped.
        assert_eq!(normalized(b"a _\rfoo\nB"), "a _\rfb");
    }

    #[test]
    fn a_project_is_written_out_as_clamav_writes_it() {
        let project = Project::read(&test_dir(7)).unwrap();
        assert_eq!(project.codepage, 1252);
        assert_eq!(
            project.modules,
            [Module {
                stream: "Module1".to_owned(),
                offset: 7,
            }]
        );
        let source = b"Attribute VB_Name = \"Module1\"\r\nSub Hello()\r\n    MsgBox  \"Hi  there\"\r\nEnd Sub\r\n";
        let text = project.extracted_text(&[Some(source.to_vec())]);
        let expected = "REM VBA project extracted from Microsoft Office document\n\n\
            REM PROJECTSYSKIND: Windows 32 bit\n\
            REM PROJECTLCID: 0x00000409\n\
            REM PROJECTLCIDINVOKE: 0x00000409\n\
            REM PROJECTCODEPAGE: 0x04e4\n\
            REM PROJECTNAME: VBAProject\n\
            REM PROJECTDOCSTRING: \n\
            REM PROJECTDOCSTRINGUNICODE: \n\
            REM PROJECTHELPFILEPATH: \n\
            REM PROJECTHELPFILEPATH2: \n\
            REM PROJECTHELPCONTEXT: 0x0000\n\
            REM PROJECTLIBFLAGS: 0x0000\n\
            REM PROJECTVERSION: 1234.5\n\
            REM PROJECTMODULES: 1\n\
            REM PROJECTCOOKIE: 0xffff\n\
            \n\nREM MODULENAME: Module1\
            \nREM MODULENAMEUNICODE: Module1\
            \nREM MODULESTREAMNAME: Module1\
            \nREM MODULESTREAMNAMEUNICODE: Module1\
            \nREM MODULEDOCSTRING: \
            \nREM MODULEDOCSTRINGUNICODE: \
            \nREM MODULEOFFSET: 0x00000007\
            \nREM MODULEHELPCONTEXT: 0x00000000\
            \nREM MODULECOOKIE: 0xffff\
            \nREM MODULETYPE: Procedural\
            \nREM ##################################################\n\
            attribute vb_name = \"Module1\"\r\nsub hello()\r\n msgbox \"Hi  there\"\r\nend sub\r\n";
        assert_eq!(String::from_utf8(text).unwrap(), expected);
        // A module whose source could not be read leaves its description alone.
        let text = project.extracted_text(&[None]);
        assert!(text.ends_with(b"REM ##################################################\n"));
        // Something else than a `dir` stream is no project.
        assert_eq!(Project::read(b"not a dir stream at all"), None);
    }

    #[test]
    fn a_container_cut_short_still_gives_what_came_before() {
        let compressed = compress_literally(b"Attribute VB_Name = \"Module1\"\r\n");
        assert_eq!(
            decompress(&compressed, 4096).unwrap(),
            b"Attribute VB_Name = \"Module1\"\r\n"
        );
        let mut damaged = compressed.clone();
        damaged.extend_from_slice(&[0xff, 0xff]);
        assert!(decompress(&damaged, 4096).is_err());
        assert_eq!(
            decompress_partial(&damaged, 4096).unwrap(),
            b"Attribute VB_Name = \"Module1\"\r\n"
        );
        assert_eq!(decompress_partial(b"\x02nothing", 4096), None);
    }

    #[test]
    fn microsoft_uncompressed_example() {
        let encoded =
            hex::decode("0119b000616263646566676800696a6b6c6d6e6f70007172737475762e").unwrap();
        assert_eq!(
            decompress(&encoded, 4096).unwrap(),
            b"abcdefghijklmnopqrstuv."
        );
    }

    #[test]
    fn microsoft_compressed_example() {
        let encoded = hex::decode(
            "012fb000236161616263646582660070616768696a013808616b6c00206d6e6f700671027004007273747576107778797a002c",
        )
        .unwrap();
        assert_eq!(
            decompress(&encoded, 4096).unwrap(),
            b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
    }
}
