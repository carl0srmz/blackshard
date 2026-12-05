use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use yara_x::{Compiler, Rules, Scanner};

/// The built-in rules as written. Only ever read at compile time, to build `BUILTIN_RULES_MASKED`:
/// a program carrying this text in the clear carries every string the rules look for, side by
/// side, and blackshard's own service and UI were convicted by their own rules.
const BUILTIN_RULES: &str = r#"
rule blackshard_harmless_self_test {
    strings:
        $v2 = "BLACKSHARD-HARMLESS-SELF-TEST-V2" ascii
    condition:
        $v2 at 0
}

rule blackshard_powershell_obfuscated_download_execute {
    strings:
        $ps1 = "powershell" ascii wide nocase
        $ps2 = "pwsh" ascii wide nocase
        $encode1 = "-EncodedCommand" ascii wide nocase
        $encode2 = "FromBase64String" ascii wide nocase
        $download1 = "DownloadString" ascii wide nocase
        $download2 = "Invoke-WebRequest" ascii wide nocase
        $download3 = "System.Net.WebClient" ascii wide nocase
        $execute1 = "Invoke-Expression" ascii wide nocase
        $execute2 = "IEX(" ascii wide nocase
    condition:
        // A script's words. Programs that handle PowerShell (blackshard's own command-line
        // rules among them) carry all four as ordinary strings; a program that runs such a
        // script is judged by its command line when it does.
        not (uint16(0) == 0x5A4D)
            and 1 of ($ps*) and 1 of ($encode*) and 1 of ($download*) and 1 of ($execute*)
}

rule blackshard_powershell_amsi_bypass_sequence {
    strings:
        $amsi1 = "AmsiScanBuffer" ascii wide nocase
        $amsi2 = "amsiInitFailed" ascii wide nocase
        $amsi3 = "System.Management.Automation.AmsiUtils" ascii wide nocase
        $tamper1 = "VirtualProtect" ascii wide nocase
        $tamper2 = "GetProcAddress" ascii wide nocase
        $reflect = "GetField" ascii wide nocase
    condition:
        // A script's words too. PowerShell's own engine (System.Management.Automation.dll)
        // holds the AMSI code these name, so as an executable it always matched; scripts that
        // tamper with AMSI are still seen as text, through AMSI itself.
        not (uint16(0) == 0x5A4D)
            and 2 of ($amsi*) and 1 of ($tamper*) and $reflect
}

rule blackshard_lolbin_remote_execution_command {
    strings:
        $certutil = /certutil(\.exe)?\s+[^\r\n]{0,100}-urlcache/ ascii nocase
        $mshta = /mshta(\.exe)?\s+(https?:|javascript:|vbscript:)/ ascii nocase
        $regsvr = /regsvr32(\.exe)?\s+[^\r\n]{0,160}\/i:https?:/ ascii nocase
    condition:
        any of them
}

rule blackshard_lolbin_transfer_or_decode {
    strings:
        $certutil = /certutil(\.exe)?\s+[^\r\n]{0,100}-decode/ ascii nocase
        $bitsadmin = /bitsadmin(\.exe)?\s+[^\r\n]{0,100}\/transfer/ ascii nocase
    condition:
        any of them
}

rule blackshard_office_macro_autoexec_shell_chain {
    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $shell1 = "WScript.Shell" ascii wide nocase
        $shell2 = "ShellExecute" ascii wide nocase
        $shell3 = "CreateObject" ascii wide nocase
        $payload1 = "powershell" ascii wide nocase
        $payload2 = "mshta" ascii wide nocase
        $payload3 = "rundll32" ascii wide nocase
        $vba1 = "End Sub" ascii wide nocase
        $vba2 = "End Function" ascii wide nocase
        $vba3 = "Attribute VB_" ascii wide
    condition:
        // Executables mention these words as ordinary strings, and so do large scripts and
        // bundles; the macro text this looks for is a few kilobytes of Visual Basic, which ends
        // its procedures and names its modules as no JavaScript does (Windows' own Cortana
        // scripts have an `autoOpen`, a `createObject` and a `rundll32` between them).
        not (uint16(0) == 0x5A4D) and filesize < 1MB
            and 1 of ($auto*) and 1 of ($shell*) and 1 of ($payload*) and 1 of ($vba*)
}
"#;

/// `BUILTIN_RULES` as it is stored in the binary: each byte XORed with a mask that changes with
/// its position, so no run of rule text, ASCII or UTF-16, survives in the file.
const BUILTIN_RULES_MASKED: [u8; BUILTIN_RULES.len()] = mask_rules(BUILTIN_RULES.as_bytes());

const fn rule_mask(index: usize) -> u8 {
    (index as u8).wrapping_mul(29).wrapping_add(0xA7)
}

const fn mask_rules<const N: usize>(source: &[u8]) -> [u8; N] {
    let mut masked = [0_u8; N];
    let mut index = 0;
    while index < N {
        masked[index] = source[index] ^ rule_mask(index);
        index += 1;
    }
    masked
}

fn builtin_rules_source() -> String {
    let bytes: Vec<u8> = BUILTIN_RULES_MASKED
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ rule_mask(index))
        .collect();
    String::from_utf8(bytes).expect("the built-in rules are UTF-8")
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RuleDisposition {
    Informational,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleProvenance {
    EmbeddedTrustedTest,
    EmbeddedHeuristic,
    PublisherAuthenticated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleEnforcementAuthority {
    AlertOnly,
    ExecutionDeny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePolicy {
    pub identifier: String,
    pub disposition: RuleDisposition,
    pub risk_score: u8,
    pub threat_name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleBundle {
    pub namespace: String,
    pub source: String,
    pub policies: Vec<RulePolicy>,
}

#[derive(Debug, Clone)]
pub struct RuleMatch {
    pub identifier: String,
    pub namespace: String,
    pub disposition: RuleDisposition,
    pub risk_score: u8,
    pub threat_name: String,
    pub description: String,
    pub provenance: RuleProvenance,
    pub enforcement_authority: RuleEnforcementAuthority,
}

#[derive(Clone)]
pub struct RuleEngine {
    rules: Arc<Rules>,
    policies: Arc<HashMap<String, RulePolicy>>,
}

/// How long the rules may take over one file.
///
/// YARA-X counts time in whole seconds: a background thread ticks once a second, and a scan's
/// deadline is the current tick plus its timeout rounded up to whole seconds. A timeout of 250 ms
/// was therefore one tick, and ran out at the next tick, wherever that fell: anywhere from at once
/// to a second later. Scans of a few milliseconds timed out at random (2 of 7,738 clean files in
/// one run, 16 ms and 47 ms in), losing what the rules would have found and leaving a verdict that
/// is never cached. Two ticks give every scan at least a full second, far more than the rules take
/// over the largest file read (60 ms for 64 MB on two cores).
const RULE_SCAN_TIMEOUT: Duration = Duration::from_secs(2);

impl RuleEngine {
    pub fn builtin() -> Result<Self, String> {
        Self::compile(&[])
    }

    pub fn compile(authenticated_bundles: &[RuleBundle]) -> Result<Self, String> {
        let mut compiler = Compiler::new();
        compiler.new_namespace("blackshard_builtin");
        compiler
            .add_source(builtin_rules_source().as_str())
            .map_err(|error| format!("built-in rule compilation failed: {error}"))?;

        let mut policies = builtin_policies();
        for bundle in authenticated_bundles {
            validate_namespace(&bundle.namespace)?;
            compiler.new_namespace(&bundle.namespace);
            compiler
                .add_source(bundle.source.as_str())
                .map_err(|error| {
                    format!("rule bundle {} did not compile: {error}", bundle.namespace)
                })?;
            for policy in &bundle.policies {
                let mut policy = policy.clone();
                policy.risk_score = policy.risk_score.min(100);
                policies.insert(policy_key(&bundle.namespace, &policy.identifier), policy);
            }
        }

        Ok(Self {
            rules: Arc::new(compiler.build()),
            policies: Arc::new(policies),
        })
    }

    pub fn scan(&self, bytes: &[u8]) -> Result<Vec<RuleMatch>, String> {
        // Making a scanner builds a WebAssembly store, which costs more than scanning a small
        // file, so each thread keeps its scanner for as long as it scans with the same rules.
        SCANNER.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot
                .as_ref()
                .is_none_or(|cached| !Arc::ptr_eq(&cached.rules, &self.rules))
            {
                *slot = Some(CachedScanner::new(Arc::clone(&self.rules)));
            }
            let cached = slot.as_mut().expect("a scanner was just stored");
            self.scan_with(&mut cached.scanner, bytes)
        })
    }

    fn scan_with(&self, scanner: &mut Scanner<'_>, bytes: &[u8]) -> Result<Vec<RuleMatch>, String> {
        scanner
            .set_timeout(RULE_SCAN_TIMEOUT * crate::scan_budget::factor())
            .max_matches_per_pattern(32)
            .fast_scan(true);
        let results = scanner
            .scan(bytes)
            .map_err(|error| format!("YARA-X scan failed: {error}"))?;

        let mut matches = Vec::new();
        for matched in results.matching_rules() {
            let identifier = matched.identifier().to_owned();
            let namespace = matched.namespace().to_owned();
            let policy = self
                .policies
                .get(&policy_key(&namespace, &identifier))
                .cloned()
                .unwrap_or_else(|| RulePolicy {
                    identifier: identifier.clone(),
                    disposition: RuleDisposition::Suspicious,
                    risk_score: 25,
                    threat_name: format!("YARA.{identifier}"),
                    description:
                        "authenticated rule matched without an explicit enforcement policy"
                            .to_owned(),
                });
            let provenance = provenance_for(&namespace, &identifier);
            let enforcement_authority = enforcement_authority_for(&namespace, &identifier);
            matches.push(RuleMatch {
                identifier,
                namespace,
                disposition: policy.disposition,
                risk_score: policy.risk_score,
                threat_name: policy.threat_name,
                description: policy.description,
                provenance,
                enforcement_authority,
            });
        }
        Ok(matches)
    }
}

/// A scanner together with the rules it borrows from.
struct CachedScanner {
    // Declared first so it is dropped first: it points into `rules`.
    scanner: Scanner<'static>,
    rules: Arc<Rules>,
}

impl CachedScanner {
    fn new(rules: Arc<Rules>) -> Self {
        // SAFETY: the scanner borrows the `Rules` inside the `Arc`, which this struct keeps alive
        // for as long as the scanner exists (fields drop in declaration order, scanner first), and
        // `Rules` is never mutated once built. The borrow is extended to 'static only so the two
        // can be stored together; nothing outside this struct ever sees the extended lifetime.
        let scanner = Scanner::new(unsafe { &*Arc::as_ptr(&rules) });
        Self { scanner, rules }
    }
}

thread_local! {
    static SCANNER: std::cell::RefCell<Option<CachedScanner>> = const { std::cell::RefCell::new(None) };
}

fn provenance_for(namespace: &str, identifier: &str) -> RuleProvenance {
    if namespace != "blackshard_builtin" {
        RuleProvenance::PublisherAuthenticated
    } else if identifier == "blackshard_harmless_self_test" {
        RuleProvenance::EmbeddedTrustedTest
    } else {
        RuleProvenance::EmbeddedHeuristic
    }
}

fn enforcement_authority_for(namespace: &str, identifier: &str) -> RuleEnforcementAuthority {
    if namespace == "blackshard_builtin" && identifier == "blackshard_harmless_self_test" {
        RuleEnforcementAuthority::ExecutionDeny
    } else {
        RuleEnforcementAuthority::AlertOnly
    }
}

fn builtin_policies() -> HashMap<String, RulePolicy> {
    let entries = [
        (
            "blackshard_harmless_self_test",
            RuleDisposition::Malicious,
            100,
            "blackshard-self-test",
            "matched the internal blackshard harmless protection test payload",
        ),
        (
            "blackshard_powershell_obfuscated_download_execute",
            RuleDisposition::Suspicious,
            45,
            "Suspicious.PowerShell.DownloadExecute",
            "combined obfuscation, download, and in-memory execution indicators",
        ),
        (
            "blackshard_powershell_amsi_bypass_sequence",
            RuleDisposition::Suspicious,
            55,
            "Suspicious.PowerShell.AMSIBypass",
            "multiple AMSI tampering indicators appeared in one payload",
        ),
        (
            "blackshard_lolbin_remote_execution_command",
            RuleDisposition::Suspicious,
            40,
            "Suspicious.LOLBin.RemoteExecution",
            "a Windows utility was configured to retrieve or execute remote content",
        ),
        (
            "blackshard_lolbin_transfer_or_decode",
            RuleDisposition::Suspicious,
            30,
            "Suspicious.LOLBin.TransferOrDecode",
            "a Windows utility was configured to transfer or decode a file",
        ),
        (
            "blackshard_office_macro_autoexec_shell_chain",
            RuleDisposition::Suspicious,
            45,
            "Suspicious.Office.AutoExecShell",
            "macro auto-execution and shell payload indicators were combined",
        ),
    ];

    entries
        .into_iter()
        .map(
            |(identifier, disposition, risk_score, threat_name, description)| {
                let policy = RulePolicy {
                    identifier: identifier.to_owned(),
                    disposition,
                    risk_score,
                    threat_name: threat_name.to_owned(),
                    description: description.to_owned(),
                };
                (policy_key("blackshard_builtin", identifier), policy)
            },
        )
        .collect()
}

fn policy_key(namespace: &str, identifier: &str) -> String {
    format!("{namespace}\0{identifier}")
}

fn validate_namespace(namespace: &str) -> Result<(), String> {
    if namespace.is_empty()
        || namespace.len() > 64
        || !namespace
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(format!("invalid rule namespace: {namespace:?}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_rules_are_stored_masked_and_read_back_whole() {
        assert_eq!(builtin_rules_source(), BUILTIN_RULES);

        // What the binary carries must not match the rules: neither the words they look for nor
        // the rule text itself, in either of the encodings the rules search.
        let stored = BUILTIN_RULES_MASKED.as_slice();
        let folded = stored.to_ascii_lowercase();
        for word in [
            "AmsiScanBuffer",
            "amsiInitFailed",
            "AmsiUtils",
            "VirtualProtect",
            "GetProcAddress",
            "GetField",
            "DownloadString",
            "Invoke-Expression",
            "FromBase64String",
            "WScript.Shell",
            "powershell",
            "rule blackshard",
        ] {
            let ascii = word.as_bytes().to_ascii_lowercase();
            let wide: Vec<u8> = ascii.iter().flat_map(|byte| [*byte, 0]).collect();
            for needle in [ascii, wide] {
                assert!(
                    !folded
                        .windows(needle.len())
                        .any(|window| window == needle.as_slice()),
                    "{word} is stored in the clear"
                );
            }
        }
        assert!(RuleEngine::builtin()
            .unwrap()
            .scan(stored)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn harmless_self_test_rule_is_high_confidence_malicious() {
        let engine = RuleEngine::builtin().unwrap();
        let matches = engine.scan(crate::self_test::PAYLOAD).unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].disposition, RuleDisposition::Malicious);
        assert_eq!(matches[0].risk_score, 100);
        assert_eq!(
            matches[0].enforcement_authority,
            RuleEnforcementAuthority::ExecutionDeny
        );
    }

    #[test]
    fn suspicious_script_rule_does_not_claim_malicious() {
        let engine = RuleEngine::builtin().unwrap();
        let matches = engine
            .scan(
                b"powershell -EncodedCommand AAA; $x=[Convert]::FromBase64String('AA=='); \
                  (New-Object System.Net.WebClient).DownloadString('https://example.invalid'); \
                  Invoke-Expression $x",
            )
            .unwrap();
        assert!(matches.iter().any(|item| {
            item.identifier == "blackshard_powershell_obfuscated_download_execute"
                && item.disposition == RuleDisposition::Suspicious
        }));
        assert!(!matches
            .iter()
            .any(|item| item.disposition == RuleDisposition::Malicious));
    }

    #[test]
    fn script_rules_leave_programs_that_quote_powershell_alone() {
        let engine = RuleEngine::builtin().unwrap();
        let mut program = b"MZ".to_vec();
        program.extend_from_slice(
            b"\0powershell\0-encodedcommand\0frombase64string(\0downloadstring(\0\
              invoke-expression\0iex(\0AmsiScanBuffer\0amsiInitFailed\0\
              System.Management.Automation.AmsiUtils\0GetProcAddress\0GetField\0",
        );
        assert!(engine.scan(&program).unwrap().is_empty());
    }

    #[test]
    fn ordinary_text_has_no_matches() {
        let engine = RuleEngine::builtin().unwrap();
        assert!(engine
            .scan(b"This is an ordinary blackshard project document.")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn invalid_bundle_namespace_is_rejected() {
        let bundle = RuleBundle {
            namespace: "bad namespace".to_owned(),
            source: "rule okay { condition: false }".to_owned(),
            policies: Vec::new(),
        };
        assert!(RuleEngine::compile(&[bundle]).is_err());
    }

    #[test]
    fn authenticated_publisher_rule_is_alert_only_even_when_malicious() {
        let bundle = RuleBundle {
            namespace: "publisher".to_owned(),
            source: "rule external_malicious { condition: true }".to_owned(),
            policies: vec![RulePolicy {
                identifier: "external_malicious".to_owned(),
                disposition: RuleDisposition::Malicious,
                risk_score: 100,
                threat_name: "Publisher.Test".to_owned(),
                description: "test".to_owned(),
            }],
        };
        let matched = RuleEngine::compile(&[bundle]).unwrap().scan(b"x").unwrap();
        assert_eq!(
            matched[0].provenance,
            RuleProvenance::PublisherAuthenticated
        );
        assert_eq!(
            matched[0].enforcement_authority,
            RuleEnforcementAuthority::AlertOnly
        );
    }

    #[test]
    fn remote_execution_and_admin_transfers_are_separate_rules() {
        let engine = RuleEngine::builtin().unwrap();
        let identifiers = |bytes: &[u8]| {
            engine
                .scan(bytes)
                .unwrap()
                .into_iter()
                .map(|matched| matched.identifier)
                .collect::<Vec<_>>()
        };
        assert_eq!(
            identifiers(b"regsvr32 /s /n /u /i:https://example.invalid/x.sct scrobj.dll"),
            ["blackshard_lolbin_remote_execution_command"]
        );
        assert_eq!(
            identifiers(b"certutil -decode cert.b64 cert.cer"),
            ["blackshard_lolbin_transfer_or_decode"]
        );
    }

    #[test]
    fn the_macro_rule_does_not_fire_on_large_text_or_executables() {
        let engine = RuleEngine::builtin().unwrap();
        let macro_text = "Sub AutoOpen()\n Set s = CreateObject(\"WScript.Shell\")\n s.Run \"powershell\"\nEnd Sub\n";
        let matched = |bytes: &[u8]| {
            engine
                .scan(bytes)
                .unwrap()
                .iter()
                .any(|found| found.identifier == "blackshard_office_macro_autoexec_shell_chain")
        };
        assert!(matched(macro_text.as_bytes()));
        // The same words inside an executable, or in two megabytes of other text.
        let mut executable = b"MZ".to_vec();
        executable.extend_from_slice(macro_text.as_bytes());
        assert!(!matched(&executable));
        let mut large = macro_text.as_bytes().to_vec();
        large.resize(2 << 20, b' ');
        assert!(!matched(&large));
        // A script naming the same things, as Windows' own Cortana scripts do: no Visual Basic.
        let script = b"function autoOpen(){var s=createObject('x');run('rundll32 a.dll')}";
        assert!(!matched(script));
        // A module as Office stores it, once decompressed, names itself.
        let module = b"Attribute VB_Name = \"Module1\"\r\nSub Document_Open()\r\n\
            CreateObject(\"Shell.Application\").ShellExecute \"mshta\", u\r\n";
        assert!(matched(module));
    }

    #[test]
    fn a_scan_is_not_cut_short_by_the_next_tick_of_the_timeout_clock() {
        // YARA-X times scans out at the ticks of a clock that ticks once a second. Scanning back
        // to back for over two seconds, some scan is running at each tick; with a timeout of one
        // tick, that scan failed however quickly it would have finished.
        let engine = RuleEngine::builtin().unwrap();
        let text =
            b"Set objShell = CreateObject(\"WScript.Shell\") ' harmless test text\n".repeat(4096);
        let started = std::time::Instant::now();
        let mut scans = 0;
        while started.elapsed() < Duration::from_millis(2_500) {
            engine.scan(&text).expect("no scan times out");
            scans += 1;
        }
        assert!(scans > 1);
    }
}
