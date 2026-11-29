use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AuthenticodeStatus {
    Trusted { publisher: String },

    Unsigned,

    Untrusted(String),

    Error(String),
}

impl AuthenticodeStatus {
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }
}

pub fn verify_current_executable() -> AuthenticodeStatus {
    match std::env::current_exe() {
        Ok(path) => verify_file(&path),
        Err(error) => {
            AuthenticodeStatus::Error(format!("could not locate the running executable: {error}"))
        }
    }
}

pub fn verify_file(path: &Path) -> AuthenticodeStatus {
    platform::verify_file(path)
}

/// Whether Microsoft itself signed the open file, directly (Defender's engine) or through one of
/// Windows' security catalogs (most of System32). Any other publisher's signature does not count,
/// because anyone can buy a code-signing certificate and most adware carries one; nor do drivers
/// Microsoft only countersigned for their makers. The open handle is hashed, not the path, so the
/// file judged is the file that was scanned.
pub fn microsoft_signed(file: &std::fs::File) -> bool {
    platform::microsoft_signed(file)
}

/// Who signed a file, as the chain WinVerifyTrust verified says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Signer {
    /// The signing certificate's common name.
    pub name: String,
    /// SHA-1 thumbprint of the root certificate the chain ends at.
    pub root_sha1: [u8; 20],
}

/// Microsoft's code-signing roots: Root Certificate Authority 2010, 2011, and the 2001 one.
const MICROSOFT_ROOTS: [&str; 3] = [
    "3b1efd3a66ea28b16697394703a72ca340a05bd5",
    "8f43288ad272f3103b6fb1428485ea3014c0bcfe",
    "cdd4eeae6000ac7f40c3802c171e30148030c072",
];

/// The names Microsoft signs its own code under. Drivers that third parties put through
/// Microsoft's signing programme chain to the same roots as "Microsoft Windows Hardware
/// Compatibility Publisher" or "Microsoft Windows Third Party Component CA", and are not
/// Microsoft's own, so they are not on this list.
const MICROSOFT_SIGNERS: [&str; 3] = [
    "Microsoft Windows",
    "Microsoft Corporation",
    "Microsoft Windows Publisher",
];

impl Signer {
    pub(crate) fn is_microsofts_own(&self) -> bool {
        MICROSOFT_ROOTS.contains(&hex::encode(self.root_sha1).as_str())
            && MICROSOFT_SIGNERS.contains(&self.name.as_str())
    }
}

/// How long a trusted result is reused for an unchanged file.
const TRUSTED_CACHE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const TRUSTED_CACHE_CAPACITY: usize = 64;

type TrustedCache = HashMap<(PathBuf, u64, Option<SystemTime>), (Instant, AuthenticodeStatus)>;
static TRUSTED: Mutex<Option<TrustedCache>> = Mutex::new(None);

/// [`verify_file`], reusing a trusted result for a file whose size and modification time have not
/// changed in the last ten minutes.
///
/// Every IPC connection checked both the client and the service, and the UI connects four times a
/// second while a scan runs. Only trusted results are kept, so an unsigned or tampered file is
/// always checked afresh, and replacing a trusted one changes its size or time.
pub fn verify_file_cached(path: &Path) -> AuthenticodeStatus {
    let key = match std::fs::metadata(path) {
        Ok(metadata) => (path.to_path_buf(), metadata.len(), metadata.modified().ok()),
        Err(_) => return verify_file(path),
    };
    {
        let cache = TRUSTED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((checked, status)) = cache.as_ref().and_then(|cache| cache.get(&key)) {
            if checked.elapsed() < TRUSTED_CACHE_LIFETIME {
                return status.clone();
            }
        }
    }
    let status = verify_file(path);
    if status.is_trusted() {
        let mut cache = TRUSTED
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cache = cache.get_or_insert_with(HashMap::new);
        if cache.len() >= TRUSTED_CACHE_CAPACITY {
            cache.clear();
        }
        cache.insert(key, (Instant::now(), status.clone()));
    }
    status
}

#[cfg(windows)]
mod platform {
    use super::{map_winverifytrust_status, AuthenticodeStatus};
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr;

    type Dword = u32;
    type Long = i32;
    type Handle = *mut c_void;
    type Hwnd = *mut c_void;

    const WTD_UI_NONE: Dword = 2;
    const WTD_REVOKE_NONE: Dword = 0;
    const WTD_REVOKE_WHOLECHAIN: Dword = 1;
    const WTD_CHOICE_FILE: Dword = 1;
    const WTD_CHOICE_CATALOG: Dword = 2;
    const WTD_STATEACTION_IGNORE: Dword = 0;
    const WTD_STATEACTION_VERIFY: Dword = 1;
    const WTD_STATEACTION_CLOSE: Dword = 2;

    const WTD_CACHE_ONLY_URL_RETRIEVAL: Dword = 0x0000_1000;

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    const GENERIC_AUTHENTICODE_POLICY: Guid = Guid {
        data1: 0x00aa_c56b,
        data2: 0xcd44,
        data3: 0x11d0,
        data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };

    /// `DRIVER_ACTION_VERIFY`: the subsystem Windows' own catalogs are registered under.
    const DRIVER_ACTION_VERIFY: Guid = Guid {
        data1: 0xf750_e6c3,
        data2: 0x38ee,
        data3: 0x11d1,
        data4: [0x85, 0xe5, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
    };

    #[repr(C)]
    struct CatalogInfo {
        cb_struct: Dword,
        catalog_file: [u16; 260],
    }

    #[repr(C)]
    struct WintrustCatalogInfo {
        cb_struct: Dword,
        catalog_version: Dword,
        catalog_file_path: *const u16,
        member_tag: *const u16,
        member_file_path: *const u16,
        member_file: Handle,
        calculated_file_hash: *const u8,
        calculated_file_hash_size: Dword,
        catalog_context: *mut c_void,
        admin_context: Handle,
    }

    #[repr(C)]
    struct WintrustFileInfo {
        cb_struct: Dword,
        file_path: *const u16,
        file: Handle,
        known_subject: *mut Guid,
    }

    #[repr(C)]
    struct WintrustData {
        cb_struct: Dword,
        policy_callback_data: *mut c_void,
        sip_client_data: *mut c_void,
        ui_choice: Dword,
        revocation_checks: Dword,
        union_choice: Dword,
        /// A `WintrustFileInfo` or a `WintrustCatalogInfo`, as `union_choice` says.
        subject: *mut c_void,
        state_action: Dword,
        state_data: Handle,
        url_reference: *mut u16,
        provider_flags: Dword,
        ui_context: Dword,
        signature_settings: *mut c_void,
    }

    #[link(name = "wintrust")]
    extern "system" {
        fn WinVerifyTrust(
            window: Hwnd,
            action_id: *const Guid,
            trust_data: *mut WintrustData,
        ) -> Long;
        fn CryptCATAdminAcquireContext2(
            admin: *mut Handle,
            subsystem: *const Guid,
            hash_algorithm: *const u16,
            strong_hash_policy: *const c_void,
            flags: Dword,
        ) -> i32;
        fn CryptCATAdminCalcHashFromFileHandle2(
            admin: Handle,
            file: Handle,
            hash_size: *mut Dword,
            hash: *mut u8,
            flags: Dword,
        ) -> i32;
        fn CryptCATAdminEnumCatalogFromHash(
            admin: Handle,
            hash: *const u8,
            hash_size: Dword,
            flags: Dword,
            previous: *mut Handle,
        ) -> Handle;
        fn CryptCATCatalogInfoFromContext(
            catalog: Handle,
            info: *mut CatalogInfo,
            flags: Dword,
        ) -> i32;
        fn CryptCATAdminReleaseCatalogContext(admin: Handle, catalog: Handle, flags: Dword) -> i32;
        fn CryptCATAdminReleaseContext(admin: Handle, flags: Dword) -> i32;
    }

    /// Runs WinVerifyTrust on `subject`, checking revocation against what Windows has cached.
    /// When the cache has nothing to say, the chain alone decides: an unknown revocation status
    /// is not a revocation, and treating it as one would distrust most of the machine offline.
    fn call_winverifytrust(union_choice: Dword, subject: *mut c_void) -> Long {
        let run = |revocation_checks: Dword| {
            let mut trust_data = WintrustData {
                cb_struct: std::mem::size_of::<WintrustData>() as Dword,
                policy_callback_data: ptr::null_mut(),
                sip_client_data: ptr::null_mut(),
                ui_choice: WTD_UI_NONE,
                revocation_checks,
                union_choice,
                subject,
                state_action: WTD_STATEACTION_IGNORE,
                state_data: ptr::null_mut(),
                url_reference: ptr::null_mut(),
                provider_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ui_context: 0,
                signature_settings: ptr::null_mut(),
            };
            unsafe {
                WinVerifyTrust(
                    ptr::null_mut(),
                    &GENERIC_AUTHENTICODE_POLICY,
                    &mut trust_data,
                )
            }
        };
        match run(WTD_REVOKE_WHOLECHAIN) {
            super::CERT_E_REVOCATION_FAILURE | super::CRYPT_E_REVOCATION_OFFLINE => {
                run(WTD_REVOKE_NONE)
            }
            status => status,
        }
    }

    /// Most of Windows' own binaries carry no signature of their own: they are signed through a
    /// security catalog. Without this they all read as unsigned, and PowerShell or the shell would
    /// be judged like a dropped program. Tries the SHA-256 catalogs, then the older SHA-1 ones.
    fn verify_catalog(wide_path: &[u16], file: &File) -> Option<AuthenticodeStatus> {
        with_catalog_member(wide_path, file, &mut |subject| {
            map_winverifytrust_status(call_winverifytrust(WTD_CHOICE_CATALOG, subject))
        })
    }

    /// Finds the security catalog that lists `file` and runs `check` on it as a WinVerifyTrust
    /// catalog subject. The SHA-256 catalogs are tried first, then the older SHA-1 ones.
    fn with_catalog_member<R>(
        wide_path: &[u16],
        file: &File,
        check: &mut dyn FnMut(*mut c_void) -> R,
    ) -> Option<R> {
        let sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
        [sha256.as_ptr(), ptr::null()]
            .into_iter()
            .find_map(|algorithm| with_catalog_member_using(wide_path, file, algorithm, check))
    }

    fn with_catalog_member_using<R>(
        wide_path: &[u16],
        file: &File,
        algorithm: *const u16,
        check: &mut dyn FnMut(*mut c_void) -> R,
    ) -> Option<R> {
        let handle: Handle = file.as_raw_handle().cast();
        let mut admin: Handle = ptr::null_mut();
        let acquired = unsafe {
            CryptCATAdminAcquireContext2(
                &mut admin,
                &DRIVER_ACTION_VERIFY,
                algorithm,
                ptr::null(),
                0,
            )
        };
        if acquired == 0 {
            return None;
        }
        let status = (|| {
            let mut size: Dword = 0;
            // The first call only reports the hash size.
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut size, ptr::null_mut(), 0)
            };
            if size == 0 || size > 64 {
                return None;
            }
            let mut hash = vec![0u8; size as usize];
            if unsafe {
                CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut size, hash.as_mut_ptr(), 0)
            } == 0
            {
                return None;
            }
            let catalog = unsafe {
                CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), size, 0, ptr::null_mut())
            };
            if catalog.is_null() {
                return None;
            }
            let mut info = CatalogInfo {
                cb_struct: std::mem::size_of::<CatalogInfo>() as Dword,
                catalog_file: [0; 260],
            };
            let status = if unsafe { CryptCATCatalogInfoFromContext(catalog, &mut info, 0) } != 0 {
                let tag: Vec<u16> = hex::encode_upper(&hash)
                    .encode_utf16()
                    .chain(std::iter::once(0))
                    .collect();
                let mut catalog_info = WintrustCatalogInfo {
                    cb_struct: std::mem::size_of::<WintrustCatalogInfo>() as Dword,
                    catalog_version: 0,
                    catalog_file_path: info.catalog_file.as_ptr(),
                    member_tag: tag.as_ptr(),
                    member_file_path: wide_path.as_ptr(),
                    member_file: handle,
                    calculated_file_hash: hash.as_ptr(),
                    calculated_file_hash_size: size,
                    catalog_context: ptr::null_mut(),
                    admin_context: admin,
                };
                Some(check(
                    (&mut catalog_info as *mut WintrustCatalogInfo).cast(),
                ))
            } else {
                None
            };
            unsafe { CryptCATAdminReleaseCatalogContext(admin, catalog, 0) };
            status
        })();
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        status
    }

    pub(super) fn verify_file(path: &Path) -> AuthenticodeStatus {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(error) => {
                return AuthenticodeStatus::Error(format!(
                    "could not open file for signature verification: {error}"
                ))
            }
        };

        let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide_path.contains(&0) {
            return AuthenticodeStatus::Error(
                "file path contains an embedded NUL character".to_owned(),
            );
        }
        wide_path.push(0);

        let mut file_info = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as Dword,
            file_path: wide_path.as_ptr(),
            file: file.as_raw_handle().cast(),
            known_subject: ptr::null_mut(),
        };

        let embedded = map_winverifytrust_status(call_winverifytrust(
            WTD_CHOICE_FILE,
            (&mut file_info as *mut WintrustFileInfo).cast(),
        ));
        if embedded != AuthenticodeStatus::Unsigned {
            return embedded;
        }
        verify_catalog(&wide_path, &file).unwrap_or(embedded)
    }

    /// WinVerifyTrust on `subject`, keeping its state long enough to read who signed it: the
    /// signer's name and its root's SHA-1 thumbprint, from the chain WinVerifyTrust itself built
    /// and checked. `None` unless the signature verifies.
    fn verified_signer(union_choice: Dword, subject: *mut c_void) -> Option<super::Signer> {
        let run = |revocation_checks: Dword| {
            let mut trust_data = WintrustData {
                cb_struct: std::mem::size_of::<WintrustData>() as Dword,
                policy_callback_data: ptr::null_mut(),
                sip_client_data: ptr::null_mut(),
                ui_choice: WTD_UI_NONE,
                revocation_checks,
                union_choice,
                subject,
                state_action: WTD_STATEACTION_VERIFY,
                state_data: ptr::null_mut(),
                url_reference: ptr::null_mut(),
                provider_flags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                ui_context: 0,
                signature_settings: ptr::null_mut(),
            };
            let status = unsafe {
                WinVerifyTrust(
                    ptr::null_mut(),
                    &GENERIC_AUTHENTICODE_POLICY,
                    &mut trust_data,
                )
            };
            let signer = if status == super::ERROR_SUCCESS {
                unsafe { read_signer(trust_data.state_data) }
            } else {
                None
            };
            // The state holds the chain open until it is closed.
            trust_data.state_action = WTD_STATEACTION_CLOSE;
            unsafe {
                WinVerifyTrust(
                    ptr::null_mut(),
                    &GENERIC_AUTHENTICODE_POLICY,
                    &mut trust_data,
                )
            };
            (status, signer)
        };
        match run(WTD_REVOKE_WHOLECHAIN) {
            (super::CERT_E_REVOCATION_FAILURE | super::CRYPT_E_REVOCATION_OFFLINE, _) => {
                run(WTD_REVOKE_NONE).1
            }
            (_, signer) => signer,
        }
    }

    /// The first signer's name and root thumbprint out of a verified WinVerifyTrust state.
    unsafe fn read_signer(state: Handle) -> Option<super::Signer> {
        use windows_sys::Win32::Security::Cryptography::{
            CertGetCertificateContextProperty, CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
            CERT_SHA1_HASH_PROP_ID,
        };
        use windows_sys::Win32::Security::WinTrust::{
            WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
        };

        let data = WTHelperProvDataFromStateData(state as isize);
        if data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(data, 0, 0, 0);
        if signer.is_null() || (*signer).pChainContext.is_null() {
            return None;
        }
        let chain = &*(*signer).pChainContext;
        if chain.cChain == 0 || chain.rgpChain.is_null() || (*chain.rgpChain).is_null() {
            return None;
        }
        let simple = &**chain.rgpChain;
        if simple.cElement == 0 || simple.rgpElement.is_null() {
            return None;
        }
        let elements = std::slice::from_raw_parts(simple.rgpElement, simple.cElement as usize);
        let (Some(first), Some(last)) = (elements.first(), elements.last()) else {
            return None;
        };
        if first.is_null() || last.is_null() {
            return None;
        }
        let leaf = (**first).pCertContext;
        let root = (**last).pCertContext;
        if leaf.is_null() || root.is_null() {
            return None;
        }

        let mut name = [0u16; 256];
        let length = CertGetNameStringW(
            leaf,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            name.as_mut_ptr(),
            name.len() as u32,
        ) as usize;
        if length <= 1 || length > name.len() {
            return None;
        }
        let mut root_sha1 = [0u8; 20];
        let mut size = root_sha1.len() as u32;
        if CertGetCertificateContextProperty(
            root,
            CERT_SHA1_HASH_PROP_ID,
            root_sha1.as_mut_ptr().cast(),
            &mut size,
        ) == 0
            || size != 20
        {
            return None;
        }
        Some(super::Signer {
            name: String::from_utf16_lossy(&name[..length - 1]),
            root_sha1,
        })
    }

    pub(super) fn microsoft_signed(file: &File) -> bool {
        use std::io::{Seek, SeekFrom};
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

        let handle = file.as_raw_handle() as isize;
        let required = unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, 0) };
        if required == 0 || required > 32_767 {
            return false;
        }
        let mut wide_path = vec![0u16; required as usize + 1];
        let written = unsafe {
            GetFinalPathNameByHandleW(handle, wide_path.as_mut_ptr(), wide_path.len() as Dword, 0)
        };
        if written == 0 || written as usize >= wide_path.len() {
            return false;
        }
        wide_path.truncate(written as usize);
        wide_path.push(0);
        // The scan read this handle to its end, and the hashes read it from where it is.
        let rewind = || {
            let mut reader = file;
            reader.seek(SeekFrom::Start(0)).is_ok()
        };
        if !rewind() {
            return false;
        }
        // Signed directly, like Defender's engine, or through one of Windows' catalogs, like
        // most of System32.
        let mut file_info = WintrustFileInfo {
            cb_struct: std::mem::size_of::<WintrustFileInfo>() as Dword,
            file_path: wide_path.as_ptr(),
            file: file.as_raw_handle().cast(),
            known_subject: ptr::null_mut(),
        };
        let embedded = verified_signer(
            WTD_CHOICE_FILE,
            (&mut file_info as *mut WintrustFileInfo).cast(),
        );
        if embedded
            .as_ref()
            .is_some_and(super::Signer::is_microsofts_own)
        {
            return true;
        }
        if !rewind() {
            return false;
        }
        with_catalog_member(&wide_path, file, &mut |subject| {
            verified_signer(WTD_CHOICE_CATALOG, subject)
        })
        .flatten()
        .is_some_and(|signer| signer.is_microsofts_own())
    }
}

#[cfg(not(windows))]
mod platform {
    use super::AuthenticodeStatus;
    use std::path::Path;

    pub(super) fn verify_file(_path: &Path) -> AuthenticodeStatus {
        AuthenticodeStatus::Error(
            "Authenticode verification is only available on Windows".to_owned(),
        )
    }

    pub(super) fn microsoft_signed(_file: &std::fs::File) -> bool {
        false
    }
}

const ERROR_SUCCESS: i32 = 0;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800b_0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800b_0003_u32 as i32;
const TRUST_E_SUBJECT_NOT_TRUSTED: i32 = 0x800b_0004_u32 as i32;
const TRUST_E_NOSIGNATURE: i32 = 0x800b_0100_u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800b_0101_u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800b_0109_u32 as i32;
const CERT_E_CHAINING: i32 = 0x800b_010a_u32 as i32;
const CERT_E_REVOKED: i32 = 0x800b_010c_u32 as i32;
const CERT_E_REVOCATION_FAILURE: i32 = 0x800b_010e_u32 as i32;
const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800b_0111_u32 as i32;
const TRUST_E_CERT_SIGNATURE: i32 = 0x8009_6004_u32 as i32;
const TRUST_E_BAD_DIGEST: i32 = 0x8009_6010_u32 as i32;
const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x8009_2013_u32 as i32;
const CRYPT_E_SECURITY_SETTINGS: i32 = 0x8009_2026_u32 as i32;

fn map_winverifytrust_status(status: i32) -> AuthenticodeStatus {
    match status {
        ERROR_SUCCESS => AuthenticodeStatus::Trusted {
            publisher: "Windows-verified Authenticode publisher".to_owned(),
        },
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            AuthenticodeStatus::Unsigned
        }
        TRUST_E_BAD_DIGEST => {
            AuthenticodeStatus::Untrusted("the signed file digest does not match".to_owned())
        }
        TRUST_E_CERT_SIGNATURE => AuthenticodeStatus::Untrusted(
            "a certificate in the signing chain has an invalid signature".to_owned(),
        ),
        CERT_E_EXPIRED => AuthenticodeStatus::Untrusted(
            "the signing certificate is expired or not yet valid".to_owned(),
        ),
        CERT_E_UNTRUSTEDROOT => AuthenticodeStatus::Untrusted(
            "the signing chain terminates at an untrusted root".to_owned(),
        ),
        CERT_E_CHAINING => AuthenticodeStatus::Untrusted(
            "Windows could not build the signing certificate chain".to_owned(),
        ),
        CERT_E_REVOKED => {
            AuthenticodeStatus::Untrusted("the signing certificate was revoked".to_owned())
        }
        TRUST_E_EXPLICIT_DISTRUST => AuthenticodeStatus::Untrusted(
            "the signer is explicitly distrusted by Windows policy".to_owned(),
        ),
        TRUST_E_SUBJECT_NOT_TRUSTED => AuthenticodeStatus::Untrusted(
            "the signed file is not trusted by Windows policy".to_owned(),
        ),
        CRYPT_E_SECURITY_SETTINGS => AuthenticodeStatus::Untrusted(
            "local security policy rejected the signing certificate".to_owned(),
        ),
        CERT_E_REVOCATION_FAILURE | CRYPT_E_REVOCATION_OFFLINE => AuthenticodeStatus::Error(
            "certificate revocation status is unavailable in the local cache".to_owned(),
        ),
        other => AuthenticodeStatus::Error(format!(
            "WinVerifyTrust failed with status 0x{:08X}",
            other as u32
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_microsofts_own_signers_under_its_roots_count_as_microsoft() {
        let root_2010: [u8; 20] = hex::decode(MICROSOFT_ROOTS[0]).unwrap().try_into().unwrap();
        let signer = |name: &str, root_sha1| Signer {
            name: name.to_owned(),
            root_sha1,
        };
        assert!(signer("Microsoft Windows", root_2010).is_microsofts_own());
        assert!(signer("Microsoft Corporation", root_2010).is_microsofts_own());
        // Third-party drivers Microsoft signs for their makers chain to the same root.
        assert!(!signer(
            "Microsoft Windows Hardware Compatibility Publisher",
            root_2010
        )
        .is_microsofts_own());
        // The right name under someone else's root is not Microsoft.
        assert!(!signer("Microsoft Windows", [7; 20]).is_microsofts_own());
    }

    #[test]
    fn success_is_trusted_without_inventing_a_subject_name() {
        let status = map_winverifytrust_status(ERROR_SUCCESS);
        assert!(status.is_trusted());
        assert_eq!(
            status,
            AuthenticodeStatus::Trusted {
                publisher: "Windows-verified Authenticode publisher".to_owned()
            }
        );
    }

    #[test]
    fn absent_or_unknown_signature_forms_are_unsigned() {
        for status in [
            TRUST_E_NOSIGNATURE,
            TRUST_E_SUBJECT_FORM_UNKNOWN,
            TRUST_E_PROVIDER_UNKNOWN,
        ] {
            assert_eq!(
                map_winverifytrust_status(status),
                AuthenticodeStatus::Unsigned
            );
        }
    }

    #[test]
    fn integrity_and_policy_failures_are_untrusted() {
        for status in [
            TRUST_E_BAD_DIGEST,
            TRUST_E_CERT_SIGNATURE,
            CERT_E_EXPIRED,
            CERT_E_UNTRUSTEDROOT,
            CERT_E_CHAINING,
            CERT_E_REVOKED,
            TRUST_E_EXPLICIT_DISTRUST,
            TRUST_E_SUBJECT_NOT_TRUSTED,
            CRYPT_E_SECURITY_SETTINGS,
        ] {
            assert!(matches!(
                map_winverifytrust_status(status),
                AuthenticodeStatus::Untrusted(_)
            ));
        }
    }

    #[test]
    fn unavailable_revocation_data_is_an_error_not_a_false_distrust() {
        for status in [CERT_E_REVOCATION_FAILURE, CRYPT_E_REVOCATION_OFFLINE] {
            assert!(matches!(
                map_winverifytrust_status(status),
                AuthenticodeStatus::Error(_)
            ));
        }
    }

    #[test]
    fn unknown_provider_status_preserves_the_numeric_code() {
        let status = map_winverifytrust_status(0x8123_4567_u32 as i32);
        assert_eq!(
            status,
            AuthenticodeStatus::Error("WinVerifyTrust failed with status 0x81234567".to_owned())
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_verifier_accepts_the_current_pe_file() {
        let status = verify_current_executable();
        assert!(
            !matches!(status, AuthenticodeStatus::Error(_)),
            "well-formed PE verification unexpectedly failed: {status:?}"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_is_explicitly_unsupported() {
        let status = verify_file(Path::new("blackshard"));
        assert!(matches!(status, AuthenticodeStatus::Error(_)));
    }
}
