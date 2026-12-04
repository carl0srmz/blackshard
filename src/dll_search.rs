//! Where the service and the UI may load DLLs from once they are running.
//!
//! A DLL loaded by name at run time (a graphics driver's helper, a shell extension, an optional
//! compiler a library looks for) is searched for, by default, in the program's folder, the
//! Windows folders, the current folder and every folder of PATH. A folder in PATH that a standard
//! user can write to is common, and a DLL planted there would run inside the service as SYSTEM, or
//! inside the UI, where it could paint a clean machine over a compromised one. So both programs
//! narrow the search, first thing, to their own folder (under Program Files, which the driver
//! protects), System32 and folders added on purpose. The DLLs they import are already confined to
//! System32 at link time (see build.rs).

/// Narrows where this process looks for the DLLs it loads by name. Returns whether it could.
pub fn restrict() -> bool {
    #[cfg(windows)]
    {
        const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;
        #[link(name = "kernel32")]
        extern "system" {
            fn SetDefaultDllDirectories(directory_flags: u32) -> i32;
        }
        // SAFETY: takes a flag value and changes only this process's DLL search order.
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
            // SAFETY: a NUL-terminated name; the module is freed below.
            let module = unsafe { LoadLibraryW(name.as_ptr()) };
            assert_ne!(module, 0, "a System32 DLL still loads by name");
            // SAFETY: the module was loaded above.
            unsafe { FreeLibrary(module) };
        }
    }
}
