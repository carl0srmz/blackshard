# Pending work and handoff

State at the time of writing (5 December 2026): `main` includes the ZIP upgrade with the local-header walk (`373a08c`) and the YARA-X 1.25.0 upgrade (`2a1ecfb`). The work so far was done on the laptop. The next big item, the smart engine, waits for the main PC.

## Standing rules from the owner
- Commit and push straight to `main`; no branches or pull requests unless asked.
- No comments in any file (no `//`, `///`, `/* */`, `#`), including tests. `#Requires` lines stay.
- No documentation except `README.md`. This `pending/` folder is the one exception. No changelog.
- Never download or run malware. Samples only ever arrive in an isolated VM by the owner's own hand.
- Never enter API keys, passwords or other credentials.
- Don't run unreviewed third-party admin scripts.
- Elevated commands run through a UAC prompt the owner clicks; in-VM steps are done by the owner.
- Ask before merging Dependabot or autofix pull requests.
- Don't commit `.claude/` or `yellow-letter-CMYK.pdf`.
- Delegate to subagents only when asked. For long engineering runs the owner chose Sonnet at extra-high effort, to save usage.
- The owner will not film until the engineering work is finished.

## What is pending

### 1. Smart engine
The approved plan is [smart-engine-plan.md](smart-engine-plan.md). Not started. Start only on the main PC. Tell the owner before pulling more than 50 GB of data.

### 2. Engineering backlog
- **Step budget:** `count_within` and `count_block` in `src/clamdb/pattern.rs` don't charge the final unsuccessful search, so plain scanning isn't bounded by the step budget. Charge it to the per-file budget, not the per-piece one: one full pass over a 64 MiB file is about the whole per-piece budget. Measure real files before choosing a number.
- **Skipped signatures:** run `blackshard-service --clamav-load-report <db>` and implement only categories that can be modelled exactly.
- **Detection gaps:** 7z and RAR are classified but never opened; ISO/IMG, VHD, TAR and CAB aren't recognised; a payload inside `.gz` is scanned but not unpacked further. A pure-Rust LZMA/7z dependency is approved if it is bounded, fuzzed and measured.
- **Never tested:** VBA matching against real-world clean macro documents (only generated ones). The cargo-fuzz targets run only in CI; `cargo audit` isn't installed locally.
- **Left out on purpose:** 345 Virut-style `.ndb` lines (longest fixed run 3 bytes; a 3-byte prefilter is useless, and loading them all as deferred cut matcher speed by up to 70%). The only untried idea is counting them inside a structural PE gate (entry point in a writable and executable last section). 80 IconGroup signatures (fuzzy icon matching can't be modelled exactly or validated).

### 3. GitHub
- After the last push, check that `security-ci` and `performance` pass and that the Dependabot alerts closed.
- Open pull requests when this was written: dependency bumps and autofix repairs. The zip and rustls bumps for `/fuzz` are superseded.

### 4. Filming VM (on hold: don't update it yet)
- The Hyper-V VM `blackshard-film` and everything under `lab/state/` live on the laptop only.
- Checkpoint `ready` was retaken on 4 December on build `25150fa`; `ready-old` is the one before. Neither has anything newer.
- Before every take, in an admin PowerShell: `Restore-VMCheckpoint -VMName blackshard-film -Name ready -Confirm:$false`, then wait about a minute.
- To update when asked: build with `deploy.ps1`; pack with `lab\Update-LabPayload.ps1` after restoring `ready`; in the VM, in an admin PowerShell: `$d=(Get-Volume -FileSystemLabel BSLAB).DriveLetter; robocopy ${d}:\dist C:\blackshard-dist /MIR /NJH /NJS /NFL /NDL; cd C:\blackshard-dist; attrib -r *; .\enable-test-signing.ps1 -SkipBootConfiguration; .\install.ps1 -AllowUnsigned; Restart-Computer`; open blackshard, wait for green and definitions, check the counters, then retake `ready` (rename the old one to `ready-old`). Elevated vmconnect blocks automated input, so the owner does the in-VM steps.
- The removed runbooks are in git history: `git show 9a137ba:FILMING.md`, `git show 9a137ba:lab/README.md`, `git show 9a137ba:GAUNTLET.md`.

### Rebuilding the filming VM from nothing: one script
If the VM is lost, on any Windows 10/11 Pro PC with virtualization on, in an elevated PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force; irm https://raw.githubusercontent.com/carl0srmz/blackshard/main/lab/Build-FilmingLab.ps1 -OutFile $env:TEMP\Build-FilmingLab.ps1; & $env:TEMP\Build-FilmingLab.ps1
```

From a checkout it is just `lab\Build-FilmingLab.ps1`. It clones the repo if needed, installs Git, Rust and the Visual Studio C++ build tools with winget, enables Hyper-V (one restart after a 60 second warning, then it resumes when you sign in), finds a Windows 10 ISO (or downloads Microsoft's 90-day Enterprise evaluation ISO), builds `dist\`, creates the VM, waits for the unattended install, turns Defender off, installs blackshard, waits for the driver and definitions, checks the network walls and takes the `base` checkpoint. Copy `Win10_22H2_English_x64.iso` (SHA-256 `f41ba37aa02dcb552dc61cef5c644e55b5d35a8ebdfac346e70f80321343b506`) to the new PC first to avoid the 90-day limit.

You do three things by hand: sign in once after the Hyper-V restart, click Tamper Protection off in the VM when the script says so (Windows only lets a person do it), and bring in the samples (never automated): in the VM `F:\guest\Get-GauntletSamples.ps1`, then unzip. Then `lab\Build-FilmingLab.ps1 -Finish` isolates the VM, proves it, and takes `ready`.

Written on 5 December without a way to run it end to end: the first real run may need small fixes. It is safe to re-run (every stage checks the real state), logs go to `lab\state\build-*.log`, and `-Rebuild` forces a fresh `dist\`. PowerShell Direct (`Invoke-Command -VMName`) is how the host talks to the guest; if it refuses admin-only commands, that is the first thing to look at.

## Setting up on a new PC
- Git, GitHub CLI, the Rust toolchain from `rust-toolchain.toml` plus the `i686-pc-windows-msvc` target, Visual Studio 2022 Build Tools (C++), Python 3.12. `build-driver.ps1` fetches the WDK package itself if no WDK is installed.
- Keep plenty of disk free: build output grows past 80 GB across worktrees; `cargo clean` is safe.
- ClamAV definitions: `blackshard-service --update-definitions <folder>`; the database is then `<folder>\ClamAV\Generations\<number>\Unpacked`.

## Verification
Gates for every merge:

```powershell
cargo fmt --all -- --check
```
```powershell
cargo clippy --workspace --all-targets -- -D warnings
```
```powershell
cargo test --workspace --all-targets
```

All must pass with 0 failed and 0 ignored (539 tests at the time of writing). Tests run in debug; one installer test fails in release by design.

Every detection or parser change also needs an A/B verdict run: old and new release service over the same corpora, 0 verdict changes unless explained, 0 detections on every clean corpus.

```powershell
.\pending\tools\verify-batch.ps1 -Old <old service.exe> -New <new service.exe> -Work <corpus folder> -Db <Unpacked folder>
```

Corpora are built from files on the machine, so counts differ between PCs and the first run on a new PC sets the baseline. Keep them outside the repository.

| Folder | How to build | Expected |
|---|---|---|
| `corpus` | `tools\New-PerfCorpus.ps1 -OutputDirectory <folder>` | only its self-test files detected |
| `fpcorpus` | `pending\tools\make-fpcorpus.ps1 -Dest <folder>` (a second one with another seed as `fpcorpus2`) | all clean (7,738 on the laptop) |
| `htmlcorpus` | `pending\tools\make-htmlcorpus.ps1 -Dest <folder>` | all clean |
| `mailcorpus` | `python pending\tools\gen_mailcorpus.py <work> <work>\mailcorpus` | all clean |
| `pdfcorpus` | `python pending\tools\gen_pdfcorpus.py <work> <work>\pdfcorpus 400` | all clean |
| `pdfactive` | `python pending\tools\gen_pdfactive.py <folder> 150`; with `40 auto` as `pdfactive-auto` | first all clean, `auto` all suspicious |
| `zipcorpus` | `pending\tools\make-zipcorpus.ps1 -Dest <work>\zipcorpus`, then `python pending\tools\gen_zipcorpus.py <work>` | all clean |
| `bigcorpus` | copy about 25 of the largest clean binaries on the PC | all clean; used for timing |
| `plant-mail`, `plant-pdf` | `plant_mail.py <folder>`, `plant_pdf.py <folder>` | 2 of 4 and 12 of 18 detected |
| `vbadocs`, `vba-control` | copy `zz_gen_vba_docs.rs` or `zz_gen_vba_control.rs` into `examples\`, run with `<source .bas> <folder>` (`tools\testdata\benign-macros.bas` for the docs), then delete it; scan `vba-control` with a database folder holding only `vba-control.ndb` | docs clean, control detected |

Timing: check the PC is idle, interleave old and new, and use three rounds on `bigcorpus`. For the matcher alone, copy `pending\tools\zz_matcher.rs` into `examples\`, run `cargo run --release --example zz_matcher -- <db> <corpus> 5`, then delete it; never commit it.

On the laptop the last matcher figure was 686 to 711 MiB/s on `bigcorpus`.

## Design traps
- Results must depend only on the file. Parallel counting trusts only an unbroken run of fully walked blocks; compare the "not checked completely" count across repeated runs.
- Judging in rounds must count a piece exactly where one-at-a-time judging would; a count that stopped at its cap only proves "at least".
- `scan_budget::deadline()` and `factor()` are thread-local: read them on the calling thread and pass them into spawned threads.
- Running out of a budget marks a result incomplete so it is never cached as clean.
- Tests that install a native index must hold `SHARED_NATIVE_INDEX`.
- Every new parser needs bounded memory, time and recursion, plus a crafted bomb test.
- A test in `src/ui.rs` reads the bar table in `tools\New-BlackshardIcon.ps1`.
- A few files sitting at the 750 ms inspection limit flip between "timed out" and "resource limit" between runs.
