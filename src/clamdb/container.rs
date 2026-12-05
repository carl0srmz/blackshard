use std::cell::Cell;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Container {
    Zip,
    Ole2,
    OoxmlWord,
    OoxmlXl,
    OoxmlPpt,
    Gzip,
    Mail,
    Pdf,
}

impl Container {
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Extracted {
    VbaModule,
    VbaProject,
}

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

pub fn extracted() -> Option<Extracted> {
    EXTRACTED.with(Cell::get)
}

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
