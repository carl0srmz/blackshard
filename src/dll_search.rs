pub fn restrict() -> bool {
    #[cfg(windows)]
    {
        const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
        }
        unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) != 0 }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_search_can_be_narrowed_and_windows_dlls_still_load() {
        assert!(super::restrict());
        #[cfg(windows)]
        {
            #[link(name = "kernel32")]
            extern "system" {
                fn LoadLibraryW(file_name: *const u16) -> isize;
                fn FreeLibrary(module: isize) -> i32;
            }
            let name: Vec<u16> = "version.dll\0".encode_utf16().collect();
            let module = unsafe { LoadLibraryW(name.as_ptr()) };
            assert_ne!(module, 0, "a System32 DLL still loads by name");
            unsafe { FreeLibrary(module) };
        }
    }
}
