use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

pub struct CleanDigests {
    capacity: usize,
    entries: Mutex<HashMap<[u8; 32], (EngineIdentity, Instant)>>,
}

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

    pub fn remember(&self, sha256: [u8; 32], engine: EngineIdentity) {
        let mut entries = self.entries();
        if entries.len() >= self.capacity && !entries.contains_key(&sha256) {
            entries.clear();
        }
        entries.insert(sha256, (engine, Instant::now()));
    }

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

pub fn shared() -> &'static CleanDigests {
    static SHARED: std::sync::OnceLock<CleanDigests> = std::sync::OnceLock::new();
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
