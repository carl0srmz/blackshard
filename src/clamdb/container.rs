//! Which container a file being scanned came out of, for ClamAV logical signatures that hold only
//! inside one (`Container:CL_TYPE_ZIP` in their target block): a PyTorch model's pickle inside its
//! ZIP, an image inside a Word document, a stream of an OLE2 file.
//!
//! The archive inspection sets it around each entry it hands to the scanner, on the scanning
//! thread; ClamAV likewise judges such a signature by the type of the entry's immediate parent.

use std::cell::Cell;

/// A kind of container blackshard opens, by the ClamAV type that names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Container {
    /// `CL_TYPE_ZIP`: a ZIP that is no Office document.
    Zip,
    /// `CL_TYPE_MSOLE2`: an OLE2 compound file, a Word or Excel document of old or the VBA
    /// project inside a new one.
    Ole2,
    /// `CL_TYPE_OOXML_WORD`, `_XL`, `_PPT`: a ZIP that is an Office document.
    OoxmlWord,
    OoxmlXl,
    OoxmlPpt,
    /// `CL_TYPE_GZ`.
    Gzip,
    /// `CL_TYPE_MAIL`: a saved message, or a mailbox of them, whose attachments and bodies are
    /// its entries.
    Mail,
    /// `CL_TYPE_PDF`: a PDF document, whose streams, scripts and embedded files are its entries.
    Pdf,
}

impl Container {
    /// The container ClamAV's type name stands for, if blackshard opens it.
    pub fn from_clamav(name: &str) -> Option<Self> {
        Some(match name {
            "CL_TYPE_ZIP" => Self::Zip,
            "CL_TYPE_MSOLE2" => Self::Ole2,
            "CL_TYPE_OOXML_WORD" => Self::OoxmlWord,
            "CL_TYPE_OOXML_XL" => Self::OoxmlXl,
            "CL_TYPE_OOXML_PPT" => Self::OoxmlPpt,
            "CL_TYPE_GZ" => Self::Gzip,
            "CL_TYPE_MAIL" => Self::Mail,
            "CL_TYPE_PDF" => Self::Pdf,
            _ => return None,
        })
    }

    /// What kind of ZIP holds entries named `names`: an Office document has its content types at
    /// the top and its parts under `word/`, `xl/` or `ppt/`, as ClamAV tells them apart.
    pub fn of_zip<'a>(names: impl Iterator<Item = &'a str> + Clone) -> Self {
        if !names.clone().any(|name| name == "[Content_Types].xml") {
            return Self::Zip;
        }
        for (folder, kind) in [
            ("word/", Self::OoxmlWord),
            ("xl/", Self::OoxmlXl),
            ("ppt/", Self::OoxmlPpt),
        ] {
            if names.clone().any(|name| name.starts_with(folder)) {
                return kind;
            }
        }
        Self::Zip
    }
}

thread_local! {
    static CURRENT: Cell<Option<Container>> = const { Cell::new(None) };
    static EXTRACTED: Cell<Option<Extracted>> = const { Cell::new(None) };
}

/// Text ClamAV makes of part of a file and hands to its matcher as a type of its own, rather
/// than typing it by what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extracted {
    /// A VBA module's decompressed source, matched as `CL_TYPE_MSOLE2`: against the signatures
    /// for OLE2 files and those for any file (`vba_scandata`).
    VbaModule,
    /// ClamAV's text of a whole VBA project ("extracted-vba-project", see `vba::Project`),
    /// matched as `CL_TYPE_SCRIPT`, which no target covers: against the signatures for any file.
    VbaProject,
}

/// Runs `scan` with what it scans taken as text extracted as `kind`, on this thread.
pub fn extracted_as<T>(kind: Extracted, scan: impl FnOnce() -> T) -> T {
    struct Restore(Option<Extracted>);
    impl Drop for Restore {
        fn drop(&mut self) {
            EXTRACTED.with(|current| current.set(self.0));
        }
    }
    let _restore = Restore(EXTRACTED.with(|current| current.replace(Some(kind))));
    scan()
}

/// What the text being scanned on this thread was extracted as, if it was.
pub fn extracted() -> Option<Extracted> {
    EXTRACTED.with(Cell::get)
}

/// Runs `scan` with `container` as the container of what it scans, on this thread.
pub fn within<T>(container: Container, scan: impl FnOnce() -> T) -> T {
    struct Restore(Option<Container>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.with(|current| current.set(self.0));
        }
    }
    let _restore = Restore(CURRENT.with(|current| current.replace(Some(container))));
    scan()
}

/// The container of what is being scanned on this thread, if it came out of one.
pub fn current() -> Option<Container> {
    CURRENT.with(Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_innermost_container_holds_until_its_scan_ends() {
        assert_eq!(current(), None);
        let inner = within(Container::OoxmlWord, || {
            let inner = within(Container::Ole2, current);
            (inner, current())
        });
        assert_eq!(inner, (Some(Container::Ole2), Some(Container::OoxmlWord)));
        assert_eq!(current(), None);
    }

    #[test]
    fn office_documents_are_told_from_plain_zips() {
        let docx = ["[Content_Types].xml", "_rels/.rels", "word/document.xml"];
        assert_eq!(Container::of_zip(docx.into_iter()), Container::OoxmlWord);
        let xlsx = ["[Content_Types].xml", "xl/workbook.xml"];
        assert_eq!(Container::of_zip(xlsx.into_iter()), Container::OoxmlXl);
        let model = ["archive/data.pkl", "archive/version"];
        assert_eq!(Container::of_zip(model.into_iter()), Container::Zip);
        // Parts without content types are just a ZIP.
        assert_eq!(
            Container::of_zip(["word/document.xml"].into_iter()),
            Container::Zip
        );
        assert_eq!(
            Container::from_clamav("CL_TYPE_MSOLE2"),
            Some(Container::Ole2)
        );
        assert_eq!(Container::from_clamav("CL_TYPE_SWF"), None);
    }
}
