use std::io::{Cursor, Write};

fn compress_literally(data: &[u8]) -> Vec<u8> {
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

fn record(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = id.to_le_bytes().to_vec();
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
    out
}

fn wide(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

struct Module {
    name: String,
    source: String,
    document: bool,
}

const PCODE: [u8; 12] = [
    0x01, 0x16, 0x03, 0x00, 0x01, 0xff, 0x01, 0x30, 0x00, 0x00, 0x00, 0x00,
];

fn dir(modules: &[&Module]) -> Vec<u8> {
    let mut dir = Vec::new();
    dir.extend(record(0x0001, &3u32.to_le_bytes()));
    dir.extend(record(0x004a, &3u32.to_le_bytes()));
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
    dir.extend_from_slice(&0x0009u16.to_le_bytes());
    dir.extend_from_slice(&4u32.to_le_bytes());
    dir.extend_from_slice(&1569622540u32.to_le_bytes());
    dir.extend_from_slice(&26u16.to_le_bytes());
    for (name, libid) in [
        ("stdole", "*\\G{00020430-0000-0000-C000-000000000046}#2.0#0#C:\\Windows\\System32\\stdole2.tlb#OLE Automation"),
        ("Office", "*\\G{2DF8D04C-5BFA-101B-BDE5-00AA0044DE52}#2.0#0#C:\\Program Files\\Common Files\\Microsoft Shared\\OFFICE16\\MSO.DLL#Microsoft Office 16.0 Object Library"),
    ] {
        dir.extend(record(0x0016, name.as_bytes()));
        dir.extend(record(0x003e, &wide(name)));
        let mut registered = Vec::new();
        registered.extend_from_slice(&(libid.len() as u32).to_le_bytes());
        registered.extend_from_slice(libid.as_bytes());
        registered.extend_from_slice(&0u32.to_le_bytes());
        registered.extend_from_slice(&0u16.to_le_bytes());
        dir.extend(record(0x000d, &registered));
    }
    dir.extend(record(0x000f, &(modules.len() as u16).to_le_bytes()));
    dir.extend(record(0x0013, &0xffffu16.to_le_bytes()));
    for module in modules {
        dir.extend(record(0x0019, module.name.as_bytes()));
        dir.extend(record(0x0047, &wide(&module.name)));
        dir.extend(record(0x001a, module.name.as_bytes()));
        dir.extend(record(0x0032, &wide(&module.name)));
        dir.extend(record(0x001c, b""));
        dir.extend(record(0x0048, b""));
        dir.extend(record(0x0031, &(PCODE.len() as u32).to_le_bytes()));
        dir.extend(record(0x001e, &0u32.to_le_bytes()));
        dir.extend(record(0x002c, &0xffffu16.to_le_bytes()));
        dir.extend(record(if module.document { 0x0022 } else { 0x0021 }, b""));
        dir.extend(record(0x002b, b""));
    }
    dir.extend(record(0x0010, b""));
    dir
}

fn project_text(modules: &[&Module], host: &str) -> String {
    let mut text = String::from("ID=\"{8A3F2C41-5B7D-4E19-9C2A-1D6E0F7B3A55}\"\r\n");
    for module in modules {
        if module.document {
            text.push_str(&format!("Document={}/&H00000000\r\n", module.name));
        } else {
            text.push_str(&format!("Module={}\r\n", module.name));
        }
    }
    text.push_str(
        "Name=\"VBAProject\"\r\nHelpContextID=\"0\"\r\nVersionCompatible32=\"393222000\"\r\n",
    );
    text.push_str("CMG=\"2F2DB8E3BCE3BCE3BCE3BC\"\r\nDPB=\"8C8E1B4F1C4F1C\"\r\nGC=\"0E0C99D19AD19A2E\"\r\n\r\n");
    text.push_str(&format!("[Host Extender Info]\r\n&H00000001={{3832D640-CF90-11CF-8E43-00A0C911005A}};VBE;&H00000000\r\n\r\n[Workspace]\r\n"));
    for module in modules {
        text.push_str(&format!("{}=26, 26, 1158, 560, \r\n", module.name));
    }
    let _ = host;
    text
}

fn write_project(
    compound: &mut cfb::CompoundFile<Cursor<Vec<u8>>>,
    root: &str,
    modules: &[&Module],
    host: &str,
) {
    if !root.is_empty() {
        compound.create_storage(root).unwrap();
    }
    compound.create_storage(&format!("{root}/VBA")).unwrap();
    let mut streams: Vec<(String, Vec<u8>)> = vec![
        (format!("{root}/VBA/dir"), compress_literally(&dir(modules))),
        (
            format!("{root}/VBA/_VBA_PROJECT"),
            vec![0xcc, 0x61, 0xff, 0xff, 0x00, 0x00, 0x00],
        ),
        (
            format!("{root}/PROJECT"),
            project_text(modules, host).into_bytes(),
        ),
    ];
    let mut wm = Vec::new();
    for module in modules {
        wm.extend_from_slice(module.name.as_bytes());
        wm.push(0);
        wm.extend(wide(&module.name));
        wm.extend_from_slice(&[0, 0]);
        let mut stream = PCODE.to_vec();
        stream.extend(compress_literally(
            module
                .source
                .replace("\r\n", "\n")
                .replace('\n', "\r\n")
                .as_bytes(),
        ));
        streams.push((format!("{root}/VBA/{}", module.name), stream));
    }
    wm.extend_from_slice(&[0, 0]);
    streams.push((format!("{root}/PROJECTwm"), wm));
    for (name, contents) in streams {
        compound
            .create_stream(&name)
            .unwrap()
            .write_all(&contents)
            .unwrap();
    }
}

fn summary_information(title: &str, author: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&[0xfe, 0xff, 0x00, 0x00, 0x06, 0x02, 0x02, 0x00]);
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&[
        0xe0, 0x85, 0x9f, 0xf2, 0xf9, 0x4f, 0x68, 0x10, 0xab, 0x91, 0x08, 0x00, 0x2b, 0x27, 0xb3,
        0xd9,
    ]);
    out.extend_from_slice(&48u32.to_le_bytes());
    let mut section = Vec::new();
    let mut values = Vec::new();
    let props = [(2u32, title), (4u32, author)];
    let header_len = 8 + props.len() * 8;
    let mut offsets = Vec::new();
    for (_, text) in props {
        offsets.push(header_len + values.len());
        let mut bytes = text.as_bytes().to_vec();
        bytes.push(0);
        while bytes.len() % 4 != 0 {
            bytes.push(0);
        }
        values.extend_from_slice(&30u32.to_le_bytes());
        values.extend_from_slice(&((text.len() + 1) as u32).to_le_bytes());
        values.extend(bytes);
    }
    section.extend_from_slice(&((header_len + values.len()) as u32).to_le_bytes());
    section.extend_from_slice(&(props.len() as u32).to_le_bytes());
    for ((id, _), offset) in props.iter().zip(offsets) {
        section.extend_from_slice(&id.to_le_bytes());
        section.extend_from_slice(&(offset as u32).to_le_bytes());
    }
    section.extend(values);
    out.extend(section);
    out
}

fn ole_document(kind: &str, modules: &[&Module], title: &str) -> Vec<u8> {
    let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    let text: String = std::iter::repeat(format!(
        "{title}. This document is maintained by the finance team. "
    ))
    .take(40)
    .collect();
    match kind {
        "doc" => {
            let mut word = vec![
                0xec, 0xa5, 0xc1, 0x00, 0xc1, 0x00, 0x09, 0x04, 0x00, 0x00, 0x00, 0x00,
            ];
            word.resize(1536, 0);
            word.extend(text.as_bytes());
            compound
                .create_stream("/WordDocument")
                .unwrap()
                .write_all(&word)
                .unwrap();
            compound
                .create_stream("/1Table")
                .unwrap()
                .write_all(&vec![0u8; 4096])
                .unwrap();
            write_project(&mut compound, "/Macros", modules, "Word");
        }
        _ => {
            let mut workbook = vec![0x09, 0x08, 0x10, 0x00, 0x00, 0x06, 0x05, 0x00];
            workbook.resize(512, 0);
            workbook.extend(text.as_bytes());
            compound
                .create_stream("/Workbook")
                .unwrap()
                .write_all(&workbook)
                .unwrap();
            write_project(&mut compound, "/_VBA_PROJECT_CUR", modules, "Excel");
        }
    }
    compound
        .create_stream("/\u{5}SummaryInformation")
        .unwrap()
        .write_all(&summary_information(title, "Finance Team"))
        .unwrap();
    compound.flush().unwrap();
    compound.into_inner().into_inner()
}

fn ooxml_document(kind: &str, modules: &[&Module], title: &str) -> Vec<u8> {
    let mut compound = cfb::CompoundFile::create(Cursor::new(Vec::new())).unwrap();
    write_project(
        &mut compound,
        "",
        modules,
        if kind == "docm" { "Word" } else { "Excel" },
    );
    compound.flush().unwrap();
    let project = compound.into_inner().into_inner();
    let mut output = Cursor::new(Vec::new());
    {
        let mut zip = zip::ZipWriter::new(&mut output);
        let options = zip::write::SimpleFileOptions::default();
        let (part, main, content_type) = if kind == "docm" {
            (
                "word",
                "word/document.xml",
                "application/vnd.ms-word.document.macroEnabled.main+xml",
            )
        } else {
            (
                "xl",
                "xl/workbook.xml",
                "application/vnd.ms-excel.sheet.macroEnabled.main+xml",
            )
        };
        zip.start_file("[Content_Types].xml", options).unwrap();
        write!(zip, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\"><Default Extension=\"bin\" ContentType=\"application/vnd.ms-office.vbaProject\"/><Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/><Default Extension=\"xml\" ContentType=\"application/xml\"/><Override PartName=\"/{main}\" ContentType=\"{content_type}\"/></Types>").unwrap();
        zip.start_file("_rels/.rels", options).unwrap();
        write!(zip, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"{main}\"/></Relationships>").unwrap();
        zip.start_file(
            format!("{part}/_rels/{}.rels", main.rsplit('/').next().unwrap()),
            options,
        )
        .unwrap();
        write!(zip, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\"><Relationship Id=\"rId9\" Type=\"http://schemas.microsoft.com/office/2006/relationships/vbaProject\" Target=\"vbaProject.bin\"/></Relationships>").unwrap();
        zip.start_file(main, options).unwrap();
        if kind == "docm" {
            write!(zip, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body><w:p><w:r><w:t>{title}</w:t></w:r></w:p><w:p><w:r><w:t>Prepared by the finance team.</w:t></w:r></w:p></w:body></w:document>").unwrap();
        } else {
            write!(zip, "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\"><workbookPr codeName=\"ThisWorkbook\"/><sheets><sheet name=\"Report\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>").unwrap();
        }
        zip.start_file(format!("{part}/vbaProject.bin"), options)
            .unwrap();
        zip.write_all(&project).unwrap();
        zip.finish().unwrap();
    }
    output.into_inner()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let text = std::fs::read_to_string(&args[1]).unwrap();
    let out = std::path::Path::new(&args[2]);
    std::fs::create_dir_all(out).unwrap();
    let mut modules: Vec<(String, Module)> = Vec::new();
    for block in text.split("'=== ").skip(1) {
        let (key, source) = block.split_once('\n').unwrap();
        let name = source
            .lines()
            .find_map(|line| line.strip_prefix("Attribute VB_Name = \""))
            .map(|rest| rest.trim_end().trim_end_matches('"').to_owned())
            .unwrap();
        modules.push((
            key.trim().to_owned(),
            Module {
                name,
                document: source.contains("Attribute VB_Base"),
                source: source.to_owned(),
            },
        ));
    }
    let find = |key: &str| {
        &modules
            .iter()
            .find(|(k, _)| k == key)
            .unwrap_or_else(|| panic!("{key}"))
            .1
    };
    let documents: &[(&str, &str, &[&str])] = &[
        (
            "sales-report",
            "xls",
            &["RefreshOnOpen", "FormatReport", "MonthlyReport"],
        ),
        (
            "branch-consolidation",
            "xls",
            &["ImportFiles", "Utilities", "CleanData"],
        ),
        (
            "weekly-report-mailer",
            "xls",
            &["SendReport", "FormatReport", "PrintSetup"],
        ),
        (
            "change-log",
            "xls",
            &["LogWriter", "ChangeTracking", "OpenFolder"],
        ),
        ("customer-letter", "doc", &["WordAutoOpen", "MailMerge"]),
        ("quote-template", "doc", &["WordTemplate", "WordAutoOpen"]),
        (
            "invoice-template",
            "xls",
            &["InvoiceNumber", "Utilities", "PrintSetup"],
        ),
        ("currency-rates", "xls", &["ExchangeRates", "Utilities"]),
        ("approval-form", "xls", &["WindowsUser", "LogWriter"]),
        (
            "orders-database",
            "xls",
            &["DatabaseQuery", "FormatReport", "ExportCsv"],
        ),
        (
            "budget-2026",
            "xls",
            &["BackupOnSave", "FormatReport", "Utilities"],
        ),
        ("supplier-prices", "xls", &["WebQuery", "CleanData"]),
        (
            "project-tracker",
            "xlsm",
            &["RefreshOnOpen", "ChangeTracking", "OpenFolder", "Utilities"],
        ),
        (
            "monthly-close",
            "xlsm",
            &["MonthlyReport", "SendReport", "ExportCsv"],
        ),
        ("letter-merge", "docm", &["MailMerge", "WordAutoOpen"]),
        ("quote-builder", "docm", &["WordTemplate"]),
        (
            "expense-import",
            "xlsm",
            &["ImportFiles", "LogWriter", "CleanData"],
        ),
        (
            "rates-dashboard",
            "xlsm",
            &["ExchangeRates", "RefreshOnOpen"],
        ),
        ("signoff-sheet", "xlsm", &["WindowsUser", "PrintSetup"]),
        (
            "order-export",
            "xlsm",
            &["DatabaseQuery", "ExportCsv", "SendReport"],
        ),
        ("price-watch", "xlsm", &["WebQuery", "FormatReport"]),
        ("invoice-book", "xlsm", &["InvoiceNumber", "BackupOnSave"]),
        (
            "all-tools",
            "xls",
            &[
                "FormatReport",
                "MonthlyReport",
                "ImportFiles",
                "OpenFolder",
                "SendReport",
                "LogWriter",
                "ExportCsv",
                "CleanData",
                "Utilities",
            ],
        ),
        (
            "all-word-tools",
            "doc",
            &["WordAutoOpen", "MailMerge", "WordTemplate"],
        ),
    ];
    for (name, kind, keys) in documents {
        let chosen: Vec<&Module> = keys.iter().map(|key| find(key)).collect();
        let title = name.replace('-', " ");
        let bytes = match *kind {
            "doc" | "xls" => ole_document(kind, &chosen, &title),
            _ => ooxml_document(kind, &chosen, &title),
        };
        std::fs::write(out.join(format!("{name}.{kind}")), bytes).unwrap();
    }
    println!("wrote {} documents", documents.len());
}
