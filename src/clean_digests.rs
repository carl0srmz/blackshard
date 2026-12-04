//! Content an on-demand scan need not analyse again: found clean, completely, by the very same
//! definitions, recognised by its SHA-256 digest.
//!
//! A repeat scan of a profile, of AppData or of the folders the turbo hunt covers meets mostly the
//! same files as the scan before it. Analysing one (parsers, YARA rules, a million ClamAV
//! patterns, archive inspection) costs far more than reading and hashing it, which every scan does
//! first anyway. So once a file's digest is known, a digest that the same engine found clean
//! within the last day answers for its contents, and the analysis is skipped.
//!
//! Why the digest, and not a cheaper proof that the file is unchanged. Timestamps are no proof:
//! anything that can write a file can set its times back. NTFS's change journal looked like one
//! (the update sequence number of a file's last change, with the journal's ID, the file ID and
//! the volume serial number), and no program can set it back. But NTFS does not journal a write
//! made through a mapped view once the handle that mapped it is closed: a test that did exactly
//! that changed the file's first byte, and its USN, size and journal stayed as they were for as
//! long as it watched (11 s). A skip on the USN alone would have passed over the changed file.
//! The digest is of the bytes the scan has just read, so it proves exactly what it needs to,
//! on every file system.
//!
//! The verdict is a function of the contents and the definitions only: blackshard's own
//! signatures, the ClamAV databases, the rules, the static engine, the check that spares
//! Microsoft-signed files (signed contents), and the system AMSI provider, whose own definitions
//! change apart from ours, which the 24-hour lifetime bounds, as for the real-time cache. A
//! definitions update makes a new engine, and every file is analysed afresh by it. A digest
//! learned as malicious since (a shard), which does not make a new engine, is checked at the
//! skip.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long a clean verdict answers for contents.
const LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The digests found clean, each with the engine that found it and when.
pub struct CleanDigests {
    capacity: usize,
    entries: Mutex<HashMap<[u8; 32], (EngineIdentity, Instant)>>,
}

/// Which definitions judged: see [`crate::detection::DetectionEngine::identity`].
pub type EngineIdentity = (u64, u64);

impl CleanDigests {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], (EngineIdentity, Instant)>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Remembers that `engine` found contents with digest `sha256` clean, completely.
    pub fn remember(&self, sha256: [u8; 32], engine: EngineIdentity) {
        let mut entries = self.entries();
        // Forgetting everything when full is crude, but bounds the memory, and a repeat scan
        // only analyses the files again.
        if entries.len() >= self.capacity && !entries.contains_key(&sha256) {
            entries.clear();
        }
        entries.insert(sha256, (engine, Instant::now()));
    }

    /// Whether `engine` found contents with digest `sha256` clean within the last day.
    pub fn is_clean(&self, sha256: &[u8; 32], engine: EngineIdentity) -> bool {
        self.entries()
            .get(sha256)
            .is_some_and(|(judged_by, when)| *judged_by == engine && when.elapsed() < LIFETIME)
    }

    pub fn len(&self) -> usize {
        self.entries().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The digests the on-demand scans of this process have found clean.
pub fn shared() -> &'static CleanDigests {
    static SHARED: std::sync::OnceLock<CleanDigests> = std::sync::OnceLock::new();
    // Under 60 bytes each with the map's own: about 12 MB when full.
    SHARED.get_or_init(|| CleanDigests::new(200_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_contents_found_clean_by_the_same_engine_are_answered_for() {
        let digests = CleanDigests::new(16);
        digests.remember([1; 32], (7, 0));
        assert!(digests.is_clean(&[1; 32], (7, 0)));
        // Other contents, or new definitions.
        assert!(!digests.is_clean(&[2; 32], (7, 0)));
        assert!(!digests.is_clean(&[1; 32], (8, 0)));
        assert!(!digests.is_clean(&[1; 32], (7, 1)));
    }

    #[test]
    fn a_full_memory_forgets_rather_than_grows() {
        let digests = CleanDigests::new(2);
        for byte in 0..5u8 {
            digests.remember([byte; 32], (1, 0));
        }
        assert!(digests.len() <= 2);
        assert!(digests.is_clean(&[4; 32], (1, 0)));
    }
}
