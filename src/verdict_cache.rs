use crate::detection::{DetectionReport, DetectionVerdict};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheVerdict {
    Clean,
    Malicious,
    Suspicious,
    ScanError,
}

pub use crate::engine::AnalysisCompleteness;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VerdictCacheKey {
    pub volume_serial: u64,
    pub file_id: u64,
    pub file_size: u64,
    pub content_generation: u64,
    pub change_time: i64,
}

#[derive(Debug, Clone)]
pub struct CachedVerdict {
    pub verdict: CacheVerdict,
    pub risk_score: u8,
    pub confidence: u8,
    pub truncated: bool,
    pub automatic_quarantine_eligible: bool,
    pub execution_block_eligible: bool,
    pub analysis_completeness: AnalysisCompleteness,
    pub threat_name: Option<String>,
    pub sha256: Option<[u8; 32]>,
    pub file_size: u64,
    pub bytes_scanned: usize,
    pub definition_generation: u64,
    pub scanned_at: DateTime<Utc>,
}

pub fn repeats_on_rescan(completeness: AnalysisCompleteness) -> bool {
    match completeness {
        AnalysisCompleteness::Complete
        | AnalysisCompleteness::PrefixOnly
        | AnalysisCompleteness::PrefixAndTargetedRegions
        | AnalysisCompleteness::ResourceLimitReached => true,
        AnalysisCompleteness::TimedOut
        | AnalysisCompleteness::ChangedDuringScan
        | AnalysisCompleteness::UnsupportedFormat => false,
    }
}

impl CachedVerdict {
    pub fn from_report(report: &DetectionReport, definition_generation: u64) -> Self {
        Self {
            verdict: match report.verdict {
                DetectionVerdict::Clean => CacheVerdict::Clean,
                DetectionVerdict::Malicious => CacheVerdict::Malicious,
                DetectionVerdict::Suspicious => CacheVerdict::Suspicious,
                DetectionVerdict::Error => CacheVerdict::ScanError,
            },
            risk_score: report.risk_score,
            confidence: report.confidence,
            truncated: report.truncated,
            automatic_quarantine_eligible: report.automatic_quarantine_eligible,
            execution_block_eligible: report.execution_block_eligible,
            analysis_completeness: report.analysis_completeness,
            threat_name: report.threat_name.clone(),
            sha256: report
                .sha256
                .as_deref()
                .and_then(|text| hex::decode(text).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()),
            file_size: report.file_size,
            bytes_scanned: report.bytes_scanned,
            definition_generation,
            scanned_at: Utc::now(),
        }
    }

    pub fn to_report(&self) -> DetectionReport {
        DetectionReport {
            verdict: match self.verdict {
                CacheVerdict::Clean => DetectionVerdict::Clean,
                CacheVerdict::Malicious => DetectionVerdict::Malicious,
                CacheVerdict::Suspicious => DetectionVerdict::Suspicious,
                CacheVerdict::ScanError => DetectionVerdict::Error,
            },
            risk_score: self.risk_score,
            confidence: self.confidence,
            threat_name: self.threat_name.clone(),
            sha256: self.sha256.map(hex::encode),
            file_size: self.file_size,
            bytes_scanned: self.bytes_scanned,
            truncated: self.truncated,
            analysis_completeness: self.analysis_completeness,
            static_report: None,
            rule_matches: Vec::new(),
            similarity_matches: Vec::new(),
            container_inspection: None,
            amsi_report: None,
            amsi_error: None,
            elapsed: Duration::ZERO,
            from_cache: true,
            error: None,
            automatic_quarantine_eligible: self.automatic_quarantine_eligible,
            execution_block_eligible: self.execution_block_eligible,
        }
    }

    pub fn is_cacheable(&self) -> bool {
        match self.verdict {
            CacheVerdict::ScanError => false,
            CacheVerdict::Clean => {
                self.sha256.is_some() && repeats_on_rescan(self.analysis_completeness)
            }
            CacheVerdict::Malicious | CacheVerdict::Suspicious => {
                repeats_on_rescan(self.analysis_completeness) || self.execution_block_eligible
            }
        }
    }
}

const INITIAL_ENTRIES: usize = 4096;

pub struct VerdictCache {
    capacity: usize,
    entries: HashMap<VerdictCacheKey, (CachedVerdict, u64)>,
    recency: BTreeMap<u64, VerdictCacheKey>,
    tick: u64,
}

impl VerdictCache {
    pub fn new(capacity: usize) -> Arc<RwLock<Self>> {
        Arc::new(RwLock::new(Self {
            capacity,
            entries: HashMap::with_capacity(capacity.min(INITIAL_ENTRIES)),
            recency: BTreeMap::new(),
            tick: 0,
        }))
    }

    pub fn get(
        &mut self,
        key: &VerdictCacheKey,
        current_definition_generation: u64,
    ) -> Option<CachedVerdict> {
        let (cached, last_used) = self.entries.get(key)?;
        let fresh = Utc::now()
            .signed_duration_since(cached.scanned_at)
            .num_hours()
            < 24
            && cached.definition_generation == current_definition_generation;
        let last_used = *last_used;
        self.recency.remove(&last_used);
        if !fresh {
            self.entries.remove(key);
            return None;
        }

        self.tick += 1;
        self.recency.insert(self.tick, key.clone());
        let entry = self.entries.get_mut(key).expect("present: looked up above");
        entry.1 = self.tick;
        Some(entry.0.clone())
    }

    pub fn insert(&mut self, key: VerdictCacheKey, verdict: CachedVerdict) -> bool {
        if !verdict.is_cacheable() {
            return false;
        }
        if let Some((_, last_used)) = self.entries.remove(&key) {
            self.recency.remove(&last_used);
        } else if self.entries.len() >= self.capacity {
            if let Some((_, oldest)) = self.recency.pop_first() {
                self.entries.remove(&oldest);
            }
        }
        self.tick += 1;
        self.recency.insert(self.tick, key.clone());
        self.entries.insert(key, (verdict, self.tick));
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(completeness: AnalysisCompleteness, truncated: bool) -> CachedVerdict {
        CachedVerdict {
            verdict: CacheVerdict::Clean,
            risk_score: 0,
            confidence: 90,
            truncated,
            automatic_quarantine_eligible: false,
            execution_block_eligible: false,
            analysis_completeness: completeness,
            threat_name: None,
            sha256: Some([0; 32]),
            file_size: 1,
            bytes_scanned: 1,
            definition_generation: 1,
            scanned_at: Utc::now(),
        }
    }

    fn key(volume_serial: u64, file_id: u64) -> VerdictCacheKey {
        VerdictCacheKey {
            volume_serial,
            file_id,
            file_size: 3,
            content_generation: 4,
            change_time: 5,
        }
    }

    fn assert_consistent(cache: &VerdictCache) {
        assert_eq!(cache.entries.len(), cache.recency.len());
        for (key, (_, tick)) in &cache.entries {
            assert_eq!(cache.recency.get(tick), Some(key));
        }
    }

    #[test]
    fn scan_errors_and_undigested_clean_results_are_not_cached() {
        let cache = VerdictCache::new(4);
        let key = key(1, 2);
        let mut cache = cache.write().unwrap();

        let mut undigested = clean(AnalysisCompleteness::PrefixOnly, true);
        undigested.sha256 = None;
        assert!(!cache.insert(key.clone(), undigested));

        let mut error = clean(AnalysisCompleteness::ResourceLimitReached, false);
        error.verdict = CacheVerdict::ScanError;
        error.sha256 = None;
        assert!(!cache.insert(key.clone(), error.clone()));
        error.sha256 = Some([1; 32]);
        error.execution_block_eligible = true;
        assert!(!cache.insert(key.clone(), error));
        assert!(cache.get(&key, 1).is_none());
    }

    #[test]
    fn accepts_complete_hashed_clean() {
        let cache = VerdictCache::new(4);
        let key = key(1, 2);
        let mut cache = cache.write().unwrap();
        assert!(cache.insert(key.clone(), clean(AnalysisCompleteness::Complete, false)));
        assert!(cache.get(&key, 1).is_some());
    }

    #[test]
    fn a_clean_result_limited_by_size_alone_is_cached() {
        let cache = VerdictCache::new(4);
        let mut cache = cache.write().unwrap();

        assert!(cache.insert(
            key(1, 1),
            clean(AnalysisCompleteness::PrefixAndTargetedRegions, true)
        ));
        assert!(cache.insert(
            key(1, 2),
            clean(AnalysisCompleteness::ResourceLimitReached, false)
        ));
        let hit = cache.get(&key(1, 1), 1).unwrap();
        assert!(hit.truncated);
        assert_eq!(
            hit.analysis_completeness,
            AnalysisCompleteness::PrefixAndTargetedRegions
        );
        assert!(cache.get(&key(1, 2), 1).is_some());

        assert!(cache.get(&key(1, 1), 2).is_none());
    }

    #[test]
    fn a_result_that_might_not_repeat_is_cached_only_when_it_blocks() {
        let cache = VerdictCache::new(8);
        let mut cache = cache.write().unwrap();
        for completeness in [
            AnalysisCompleteness::TimedOut,
            AnalysisCompleteness::ChangedDuringScan,
            AnalysisCompleteness::UnsupportedFormat,
        ] {
            assert!(!cache.insert(key(1, 1), clean(completeness, false)));

            let mut suspicious = clean(completeness, false);
            suspicious.verdict = CacheVerdict::Suspicious;
            assert!(!cache.insert(key(1, 2), suspicious.clone()));

            suspicious.execution_block_eligible = true;
            assert!(cache.insert(key(1, 3), suspicious));
            let mut malicious = clean(completeness, false);
            malicious.verdict = CacheVerdict::Malicious;
            malicious.execution_block_eligible = true;
            assert!(cache.insert(key(1, 4), malicious));
        }
        assert!(cache.get(&key(1, 1), 1).is_none());
        assert!(cache.get(&key(1, 2), 1).is_none());

        let mut suspicious = clean(AnalysisCompleteness::Complete, false);
        suspicious.verdict = CacheVerdict::Suspicious;
        suspicious.sha256 = None;
        assert!(cache.insert(key(1, 5), suspicious));
    }

    #[test]
    fn a_cached_verdict_stands_in_for_the_report_it_came_from() {
        let engine = crate::detection::DetectionEngine::builtin().unwrap();
        let malicious = engine.scan_bytes(crate::self_test::PAYLOAD);
        let cached = CachedVerdict::from_report(&malicious, 7);
        assert!(cached.is_cacheable());
        let restored = cached.to_report();
        assert!(restored.from_cache);
        assert_eq!(restored.verdict, malicious.verdict);
        assert_eq!(restored.sha256, malicious.sha256);
        assert_eq!(restored.threat_name, malicious.threat_name);
        assert_eq!(restored.should_quarantine(), malicious.should_quarantine());
        assert_eq!(restored.should_block(), malicious.should_block());
        assert_eq!(restored.risk_score, malicious.risk_score);

        let clean = engine.scan_bytes(b"just some words");
        assert_eq!(clean.verdict, DetectionVerdict::Clean);
        let cached = CachedVerdict::from_report(&clean, 7);
        assert!(cached.is_cacheable());
        assert_eq!(cached.to_report().sha256, clean.sha256);

        let mut odd = clean.clone();
        odd.sha256 = Some("not hex".to_owned());
        assert!(!CachedVerdict::from_report(&odd, 7).is_cacheable());
    }

    #[test]
    fn an_entry_stays_small() {
        assert!(std::mem::size_of::<(VerdictCacheKey, (CachedVerdict, u64))>() <= 160);
    }

    #[test]
    fn the_same_file_id_on_another_volume_is_not_a_hit() {
        let cache = VerdictCache::new(4);
        let mut cache = cache.write().unwrap();
        assert!(cache.insert(key(10, 200), clean(AnalysisCompleteness::Complete, false)));

        assert!(cache.get(&key(11, 200), 1).is_none());
        assert!(cache.get(&key(10, 200), 1).is_some());
    }

    #[test]
    fn a_rewritten_file_is_not_a_hit() {
        let cache = VerdictCache::new(4);
        let mut cache = cache.write().unwrap();
        assert!(cache.insert(key(1, 2), clean(AnalysisCompleteness::Complete, false)));

        let rewritten = VerdictCacheKey {
            change_time: key(1, 2).change_time + 1,
            ..key(1, 2)
        };
        assert!(cache.get(&rewritten, 1).is_none());
        assert!(cache.get(&key(1, 2), 1).is_some());
    }

    #[test]
    fn eviction_drops_the_least_recently_used_entry() {
        let cache = VerdictCache::new(2);
        let mut cache = cache.write().unwrap();
        assert!(cache.insert(key(1, 1), clean(AnalysisCompleteness::Complete, false)));
        assert!(cache.insert(key(1, 2), clean(AnalysisCompleteness::Complete, false)));

        assert!(cache.get(&key(1, 1), 1).is_some());
        assert!(cache.insert(key(1, 3), clean(AnalysisCompleteness::Complete, false)));

        assert!(cache.get(&key(1, 1), 1).is_some());
        assert!(cache.get(&key(1, 2), 1).is_none());
        assert!(cache.get(&key(1, 3), 1).is_some());
        assert_consistent(&cache);
    }

    #[test]
    fn stale_and_replaced_entries_leave_no_residue() {
        let cache = VerdictCache::new(4);
        let mut cache = cache.write().unwrap();
        assert!(cache.insert(key(1, 1), clean(AnalysisCompleteness::Complete, false)));
        assert!(cache.insert(key(1, 1), clean(AnalysisCompleteness::Complete, false)));
        assert_consistent(&cache);
        assert_eq!(cache.entries.len(), 1);

        assert!(cache.get(&key(1, 1), 2).is_none());
        assert!(cache.entries.is_empty() && cache.recency.is_empty());
    }

    #[test]
    fn a_full_cache_stays_at_capacity() {
        let cache = VerdictCache::new(100);
        let mut cache = cache.write().unwrap();
        for file_id in 0..1_000 {
            assert!(cache.insert(
                key(1, file_id),
                clean(AnalysisCompleteness::Complete, false)
            ));
            if file_id % 3 == 0 {
                let _ = cache.get(&key(1, file_id / 2), 1);
            }
        }
        assert_eq!(cache.entries.len(), 100);
        assert_consistent(&cache);
    }
}
