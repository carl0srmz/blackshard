# Changelog

blackshard is pre-release; every commit to `main` is published as the
[testing build](https://github.com/carl0srmz/blackshard/releases/tag/veryveryunstable). Notable
changes are listed here, newest first.

## Unreleased

### Security
- A document's VBA module sources now count toward the 64 MB a container may expand to, as its
  streams always have. VBA compression reaches about 500 to 1, and a project's `dir` stream can
  name one small stream for thousands of modules, each decompressed up to 4 MB and kept until the
  project's text was written: a document of a few kilobytes could make the service hold
  gigabytes.
- ClamAV regular expressions are no longer run once a real-time scan's deadline has come. Each
  runs over the whole file, so a file that set off many of their triggers could hold the answer
  past the driver's wait, and the driver lets a file through when its wait runs out. The
  signatures that need one are left unjudged, and the scan says so.
- Installing no longer adopts a `ProgramData\blackshard` folder a standard user made beforehand.
  Made as a link to a folder of their own, it kept its target out of reach of the protected ACLs
  (icacls changes the link, not what it points to), so the service kept its settings, keys and
  quarantine where that user could change them. A folder that is a link, or that blackshard did
  not make, is now moved aside untouched and a new one made, and a link where one of blackshard's
  private folders goes is removed.
- The service and the UI load DLLs only from Windows' own folders and their own. The DLLs they
  import are found in System32 alone (`/DEPENDENTLOADFLAG`), and DLLs loaded by name at run time
  (graphics, optional libraries) no longer come from the current folder or the folders of PATH,
  where a folder a standard user can write to let a planted DLL run inside the service as SYSTEM,
  or inside the UI to show a clean machine over a compromised one.
- While the service runs, the driver lets no other process, administrators included, change
  blackshard's own files: settings (so no exclusion can be slipped in), history, quarantine,
  signatures and the status the UI shows, under ProgramData, and the programs under Program Files
  (so the UI cannot be swapped for one that always says all is well, nor given a DLL to load).
  Renaming or linking files into those folders is refused too. Reading stays open. Installing
  and uninstalling stop the service first, which lifts this as it does the registry protection.
- No other process may inject into or freeze blackshard's UI or its notification helper, so a sample cannot make the real window show a clean machine or keep a
  warning from popping up. Copying the service's handles is refused as well: a copy of its port
  to the driver would have let another process answer the driver's questions in its place.
- The AMSI provider's registration and COM class, and the notification helper's Run value, are
  guarded like the service's registry keys, so script scanning and pop-up warnings cannot be
  switched off quietly.
- The status page shows whether pop-up warnings are running. The service sees the notification
  helper poll through the control pipe, which only answers blackshard's own programs; if it stops,
  the row turns red and the UI starts it again.
- blackshard also starts in Safe Mode (with and without networking), so rebooting into Safe Mode
  no longer gets around it, and those Safe Mode entries are protected like its service keys.
- More ways of destroying a protected document now count as modifications, and the original is
  copied to the rollback vault first: opening it with truncation (overwrite or supersede),
  shrinking it through its end of file or allocation size, mapping it for writing, opening it
  delete-on-close, and giving it a hard link. Edits through a mapped view also invalidate cached
  verdicts for the file.
- The driver now reports every process start (image, command line, parent and creating process)
  and every DLL load to the service. A process whose image is detected is refused at creation,
  process starts are logged with their command lines, and ransomware alerts name how the
  offending program was started.
- The driver protects itself and the service: `fltmc unload` and `sc stop blackshard` fail, other
  processes (administrators included) can no longer terminate, suspend or inject into the service,
  and the driver's and service's registry keys can only be changed after the service was stopped
  on purpose. Updating or removing the driver now takes effect at the next restart.
- Once real-time protection has been ready, a program the service cannot judge in time (hung,
  crashed or killed service, bad reply) is blocked instead of allowed, unless it lives in Windows'
  own folders or Program Files. The driver waits up to 30 s for an execution verdict instead of
  1.5 s. Stopping the service through the service manager still turns enforcement off.
- A protected document write now waits up to 5 s for the service to copy the original to the
  rollback vault, instead of 0.1 s, so the copy is no longer racing the write it should precede.
- The CI auto-repair job no longer trusts branch names coming back from the job that ran the
  failed commit's code; it re-reads them from the run and only pushes to `autofix/` branches.
- Turbo freezes and repairs only once per administrator-approved pause, from a baseline taken when
  that pause began. A later turbo, by anyone, can no longer write an old boot record or registry
  value back.
- Files that deny SYSTEM read access are scanned anyway (backup semantics). An unsigned program
  that still cannot be scanned, or that changes or is swapped mid-scan, is not allowed to run.
- Windows' own catalog-signed binaries are recognised as signed, and revoked certificates are
  refused when Windows has the revocation data cached.
- Only programs directly in `C:\Windows`, `System32` or `SysWOW64` are spared as system
  processes. Malware named `svchost.exe` in a user-writable Windows folder is not.
- A program convicted only by ransomware-like behaviour is quarantined and blocklisted
  automatically only if it lives somewhere a user or download can put it, not under Program Files.
- Exclusions are shown only to administrators. A standard user's UI can still add one, which is
  added to the list instead of replacing it.
- A standard user's scan skips other people's profiles, so it cannot list their files.
- The elevated helper says what it is about to do (settings changes, quarantine restore or
  delete, clearing the history) in its own window and waits for a click, so a reused
  administrator prompt cannot quietly turn protection off.
- AMSI detections no longer record names chosen by the submitting program as verified paths, and
  each user's detections are limited to 20 history entries a minute. With the service down,
  scripts no longer each wait three seconds. Scripts over 4 MB are read at both ends.
- The control pipe takes four connections, so one client cannot keep the UI out.
- The service keeps protecting when another process has taken its pipe name, and retries the pipe.
  It now restarts after every failure, not just the first two.
- AMSI no longer treats scripts over ~1.1 MB as clean, and no longer rescans the service's own
  submissions.
- Quarantine restore refuses folders redirected by a junction or link.
- Cached clean verdicts are tied to the file's change time, so a same-size overwrite is rescanned.
- ClamAV definitions can no longer be rolled back to an older, still-signed version.
- Settings, history and learned shards moved to the administrator-only `State` folder.
- The CI auto-repair job no longer runs branch code next to a token that can write.
- The development installer's payload folder can no longer be pre-created by a standard user, and
  test-signing no longer leaves a code-signing key on the machine.
- Self-tests are administrator-only and rate-limited; clearing the history is recorded.

### Added
- PDFs are opened like archives. Their objects are read wherever they are written, object
  streams included, and each stream is decoded through its filters (Flate, LZW, ASCII hex and
  base-85, run-length; an image's own compression is kept, as readers keep it). Each stream, each
  script written as a string and each embedded file is scanned as a file of its own with the PDF
  as its container, then opened in turn when it is a ZIP, an OLE2 document, a message or another
  PDF; PDFs attached to mail or packed in archives are opened too. ClamAV's 149 signatures for
  what a PDF holds now load: exploit scripts (`exportDataObject` naming a `.diagcab`), launch
  actions, phishing lures and the photos phishing documents carry. A PDF is read to at most
  100,000 objects and 1,024 streams, under the archive limits on size, ratio and time; an
  encrypted PDF is counted and left unread.
- Saved mail is opened like an archive: every message of an `.eml` file or a mailbox is read
  apart into its parts (multipart bodies, base64 and quoted-printable, forwarded messages), and
  each attachment and body is scanned as a file of its own, with the mail as its container, then
  opened in turn when it is a ZIP, an OLE2 document or a message. ClamAV's 303 signatures for
  what mail holds now load: a ZIP or RAR attached to a message, by the name of what it holds
  (`Remittance.vbs`). They are judged in every file that comes out of mail, having no run of
  bytes to be found by, and a regular expression in a signature so confined counts the literal
  bytes it needs toward the signature's strength. Mail nests at most 16 multiparts deep and three
  containers deep, and shares the archive limits: 256 parts, 16 MB a part, 64 MB in all, and the
  same time budget.
- Office macros are matched as ClamAV matches them: each VBA module's source, read from where the
  project's `dir` stream says it starts, as a part of an OLE2 file, and ClamAV's text of the
  whole project (the project and its modules described from that stream, then each module's
  source in UTF-8, lowercased outside strings, blanks run together), which ClamAV's macro
  signatures are written for. Before, the source was guessed at and matched as a text file of
  its own, where signatures for Word, Excel and PowerPoint documents never apply.
- 429 more ClamAV body signatures that have no run of four fixed bytes to search for are used, as
  ClamAV uses them: those tied to a place (Win.Worm.Allaple at a program's entry point) are
  checked there once the scan is over, and those whose alternatives, written out, each have such
  a run (Win.Trojan.Virut-16, as 40 variants) are searched for as those variants.
- ClamAV logical signatures with pieces too short to search for are used: 1,109 more signatures
  (Android apps, shortcuts, documents, pickled models, programs for Windows, Linux and macOS),
  whose strong piece is found as before and whose short pieces, such as a file's first two or
  three bytes, are counted once the scan is over, as ClamAV counts them, only where they can
  change the answer. A signature its short pieces alone could satisfy is still left out.
- ClamAV logical signatures with regular expressions are used: 682 more signatures (script
  droppers and downloaders, document exploits, phishing SVGs, pickled code). They run as ClamAV
  runs them, once their trigger holds, from their offset, with ClamAV's flags; a pattern that
  needs backtracking (backreferences, lookaround) still leaves its signature out.
- ClamAV's signatures for web pages and mail are used: 5,741 more signatures (phishing pages and
  mails, script droppers, exploit pages). A page is matched as ClamAV normalizes it, without
  comments and then without tags, in lower case with single spaces and character references
  decoded, so the way a page writes its text does not hide it; mail signatures are matched
  against files ClamAV's file type magic calls mail.
- HTML smuggling is flagged as suspicious (`Suspicious.HTML.Smuggling`): a page that carries a
  program, script, disk image or archive inside itself as base64 and builds a download of it in
  the browser, which brings the payload past mail and web filters. Every part is needed: the page,
  a blob built from decoded bytes, a download triggered from it, a dangerous file name, and a
  payload of at least 1.5 KB. Pages up to 20 MB are read whole, since the payload comes first.
- A repeat scan analyses only contents it has not found clean before. Every file is still read
  and hashed, which proves its contents are the ones found clean (timestamps prove nothing, and
  NTFS's change journal misses writes made through a mapped view after its handle is closed), but
  the parsers, rules, ClamAV patterns and archive inspection run only on new contents. A clean
  verdict answers for its contents for a day, until the definitions change, or until the digest
  is learned as malicious. Over the 7,738-file clean corpus a repeat scan took 5.6 s instead of
  36.5.
- A file that fits in the analysed sample (64 MB) has its MD5 taken from memory after the read,
  and only when something will use it. Eleven ClamAV MD5 signatures of any size make it wanted for
  every file, and MD5 costs three times what SHA-256 does on a CPU with SHA instructions (613
  against 1,870 MiB/s); contents found clean before now skip it.
- Real-time checks share that memory: contents an on-demand scan, or an earlier open of another
  copy, found clean are read and hashed but not analysed again, and what a real-time check finds
  clean spares the next scan the analysis.
- 707 more ClamAV logical signatures are loaded (404,200 in all): those that hold only inside a
  container (a ZIP, an OLE2 file, a Word, Excel or PowerPoint document), judged by the container
  the archive inspection took the file out of, as ClamAV judges them by an entry's immediate
  parent; and those that ask for a PE's number of sections.
- 2,268 more ClamAV signatures are loaded (403,493 in all): those written for text as ClamAV
  normalizes it (target type 7: script droppers, batch and PowerShell trojans, miners), for
  images (type 5) and for Java classes (type 12). Text is normalized exactly as ClamAV does it
  (`textnorm.c`: letters lowercased, each run of whitespace one space, control and non-ASCII bytes
  dropped), and only for the files ClamAV normalizes: text by its first kilobyte, or UTF-16 text,
  of at most 5 MB, that ClamAV's own file type magic (`daily.ftm`, now loaded) does not make mail,
  HTML or anything else. The normalized text is matched against these signatures and those for any
  file, as ClamAV matches it.
- ClamAV signatures with alternatives (`(aa|bbcc|d?)`, negated `!(aa|bb)`), nibble wildcards
  (`a?`, `?a`), byte-count ranges (`aa[n-m]`, `[n-m]aa`) and short exact gaps at either end, and
  those for Mach-O files, now load: 2,018 more signatures (401,225 of the 414,000 in the live
  databases, up from 399,207), matched as ClamAV documents them. A range's lone byte stays outside
  the match, so offsets are measured from the bytes after it, and alternatives of unequal length
  are all tried. What ClamAV itself would read differently or refuse (a negated alternative with a
  modifier, a range beside a gap) stays skipped, and `--update-definitions` now names regular
  expressions, byte comparisons and image hashes among the reasons.
- `install.ps1` adds blackshard to the Start menu and the desktop, with the blackshard icon, like the
  setup installer does; `-Uninstall` removes both shortcuts. `deploy.ps1` now ships the icon in
  `dist\` (and so in the portable zip).
- `lab/` sets up the isolated Hyper-V filming VM from FILMING.md with one command: a Gen 1 Windows 10
  VM installed unattended, a private switch for running samples, internet-only NAT for setup
  (host and LAN denied on the switch port), and read-only ways to move builds in and logs out.
- Browser credential stores (Chromium's Login Data, Cookies, Web Data and Local State, Firefox's
  logins.json, key4.db and cookies.sqlite) can only be opened by the browser or a signed program;
  an infostealer is refused, stopped and removed.
- Rules for credential dumping (comsvcs MiniDump, procdump of lsass, saving the SAM and SECURITY
  hives), starting programs on other computers (remote WMIC, sc, schtasks, PsExec, winrs),
  rundll32 running a disguised file (NotPetya's perfc.dat) and browsers started with a user-folder
  extension or hidden remote debugging. Hidden unsigned programs on removable drives are blocked.
- The memory hunt detects process hollowing. Turbo also finds processes hidden from the process
  list, scans loaded kernel drivers (disabling and quarantining malicious ones), removes program
  images and loader scripts stored in users' registry hives, and reports attack tools' default
  pipe names.
- The rollback vault keeps up to 2,048 files and 1 GB per program, 4 GB in all.
- Program starts are judged by their command line: shadow-copy, backup and recovery deletion,
  Safe Mode reboots, tampering with blackshard, Defender or the firewall, launch and sign-in
  hijacks, download-and-run and in-memory loader PowerShell (also encoded), mshta, rundll32 and
  regsvr32 script proxies, quiet remote installs, certutil and bitsadmin downloads, Office
  starting a shell, scripts run from Downloads or archives, and AutoIt loaders. For ransomware and
  tampering rules, the program behind the command is stopped and removed too.
- Hidden decoy documents in each user's Documents and Pictures convict the first untrusted
  program that touches one, however slowly it encrypts.
- Turbo also reads the memory of running programs for code no file backs (Cobalt Strike, Sliver,
  Meterpreter, unpacked stealers), stopping the process or, in Windows' own, the injected threads;
  scans the boot record and the EFI system partition for bootkits; and removes autostarts the
  command-line rules condemn, from Run keys, tasks, services, BITS jobs and WMI subscriptions.
- Removing a program also cleans AppInit DLLs, Winlogon, IFEO and silent-exit hijacks, per-user
  COM hijacks, Active Setup, BITS jobs and WMI subscriptions. A removed Windows file is put back
  by the System File Checker.
- The pause baseline covers whole registry trees: Defender policies and exclusions, browser
  policies, root certificates, Safe Mode, IFEO, LSA packages, firewall rules for user-writable
  programs, proxy settings and the registrations UAC bypasses use.
- DLL side-loading next to a signed program, and suspicious unsigned downloads, are blocked at
  execution.
- Ctrl+Alt+Shift+T starts turbo from anywhere on the desktop.
- Ransomware protection covers Downloads and more document, photo and media types.
- The installer turns on Microsoft's vulnerable driver blocklist and, on Windows 11 22H2 and
  later, LSA protection (`-SkipSystemHardening` to leave them).
- Turbo also scans ProgramData, all of local AppData, `C:\Windows\Temp`, and the DLLs loaded
  into running programs. It puts back the hosts file, and cleans the Group Policy Run key.
- An option to also catch adware and other potentially unwanted programs.
- Real-time protection can be paused for 1, 5 or 15 minutes from the status page. It comes back
  on by itself and starts a turbo hunt; scripts through AMSI are not checked meanwhile either.
  Pausing asks for administrator approval; ending a pause with turbo does not.
- Turbo freezes every unsigned program started during the pause the moment it starts, kills
  convicted programs only after suspending all their copies, and clears the critical-process flag
  malware sets on itself, so watchdog malware cannot crash Windows as it is removed.
- Turbo puts back what changed since the pause began: the boot record (unless the disk was
  repartitioned), Task Manager, regedit and command prompt lock-outs, Winlogon shell hijacks,
  debugger hijacks, UAC and the wallpaper, and the documents a convicted program changed.
- HTML applications (`.hta`) that create a scripting object next to a command, download or run
  call are flagged.
- RTF documents are read for embedded objects: self-updating linked objects, Equation Editor
  objects, and embedded executables or Office files.
- Windows shortcuts (`.lnk`) are read: one that starts a script interpreter or downloader with
  arguments that fetch, decode or run code, or whose arguments are padded with blanks to hide the
  command, is flagged.
- ClamAV body signatures (`.ndb`) and logical signatures (`.ldb`) are matched natively: about
  399,000 of the 414,000 in the live databases, including entry-point and section offsets,
  match counts, file-size conditions and the `i`, `w`, `a` and `f` modifiers. Anything the
  matcher does not model (regular expressions, macros, alternatives, container conditions) is
  skipped whole and counted by reason in `--update-definitions`.
- Scanning against all of those signatures runs at about 35 MiB/s on a CI runner (it was 14),
  because identical pieces are shared between signatures and counted once.
- Before an unknown program changes a document, a copy is kept; if the program is convicted of
  ransomware the originals are restored.
- Removing a program also removes scheduled tasks, services and Startup-folder items that launch it.
- CI scans a few thousand clean Windows and developer-tool files, with and without the live
  ClamAV signatures, and fails on any detection; it also fails on driver analyzer findings.

### Fixed
- Windows' own Cortana scripts are no longer flagged as `Suspicious.Office.AutoExecShell`: between
  them they name `autoOpen`, `createObject` and `rundll32`. The macro rule now also needs Visual
  Basic (`End Sub`, `End Function` or `Attribute VB_`), which every macro module Office stores has.
- React bundles are no longer taken for HTML smuggling pages. React writes `<script>` into an
  element it creates, so a script built with it that also makes blob downloads and carries a
  base64 asset met every part of the check; Windows' own shell has one. A page now starts with
  markup, or has its first page tag within its first 4 KB.
- A ClamAV logical signature with a piece its expression never uses is loaded, as ClamAV loads
  it, instead of being refused as "pieces and expression disagree". That reason covered 510
  signatures; nearly all of them hold a regular expression, whose trigger piece is the unused
  one, and are now counted under the regular expression they need.
- Real-time scans now always answer the driver before it stops waiting. Every check that can
  stop early stops at a deadline taken from the driver's own wait: an open's 1.5 s, less 375 ms
  for the reply. This covers reading and hashing the file, the ClamAV byte patterns, the archive
  inspection and the YARA rules, so the driver gets an answer built on everything that fitted.
  Before, a scan that ran over left the driver to wait itself out and let the file through with
  nothing checked at all: 136 times in 20 minutes of a two-CPU machine's start-up. A scan cut
  short is marked incomplete, never cached as clean, and finished in the background at sixteen
  times the budget, then quarantined if it convicts. A request waiting on another's scan of the
  same file waits only until its own deadline, and a cut-short answer is not shared with a
  request that has longer to wait.
- YARA rule scans no longer time out at random. YARA-X counts its timeout in ticks of a clock
  that ticks once a second, so the quarter-second timeout ran out at the next tick, anywhere from
  at once to a second later: scans of a few milliseconds failed (2 of 7,738 clean files in one
  run), losing what the rules would have found and leaving a verdict that is never cached. The
  timeout is now two ticks, so every scan gets at least a full second; the rules take 60 ms over
  the largest file they read.
- A file a real-time scan could not analyse completely is analysed again in the background, so
  one built to be slow is still convicted. A scan with the driver waiting keeps its budgets tight
  (one to two seconds for the YARA rules, three quarters of one for an archive, about a second
  of byte patterns), and a file that ran out of one was let through with an incomplete verdict, never
  cached: every later open scanned it again for the same incomplete answer. Such a file is now
  queued, once per version, for a thread below normal priority that analyses it with every budget
  sixteen times as large, caches that verdict, and quarantines and reports a detection as a
  real-time one ("detected on a deeper look").
- Requests for a file that is already being scanned wait for that scan's answer instead of
  scanning it again. Starting a program asks about its file twice almost at once, and a DLL many
  programs load at sign-in is asked about by each; every request missed the cache while the first
  scan ran, so on a two-CPU machine both workers could spend themselves on one large file while
  the requests behind them ran out of time. An answer is shared only for the same version of the
  file under the same definitions, and a scan error is never shared.
- The path that acts on a verdict the driver stopped waiting for is now tested end to end: a
  real-time worker, driven without a driver through an open whose reply finds no one waiting,
  still quarantines the file, records the detection as late, and counts no block.
- Real-time requests are answered soonest deadline first instead of first come. The driver waits
  1.5 s for an open but 30 s for a DLL being mapped, and starting a program maps dozens of them,
  so opens queued behind a program start ran out of time while the DLLs had seconds to spare. A
  request the driver has already let through is still scanned, so its verdict is cached and a
  detection is acted on, but after those that can still be answered in time; answering the stale
  ones first made the fresh ones late as well. Played through two workers: 40 opens arriving
  behind 40 DLL maps went from 40 late to none, and an overload of 150 opens followed by three
  seconds of steady traffic from 200 late answers to 52.
- A full real-time queue makes room for a request the driver is still waiting on by dropping the
  one longest past its deadline, instead of turning the fresh one away. In a flood, requests the
  driver had already let through filled the queue, and new ones it could still have blocked were
  let through unscanned. A dropped request costs only its scan: its verdict was never cached, so
  the file is scanned at its next open. Drops are counted and logged.
- ClamAV signatures of more than one part are found anywhere in a large file again. The matcher's
  step budget, meant to bound the check of one candidate, was shared by the whole scan, and in a
  large program ran out within the first megabyte; from there on every signature with a gap or a
  wildcard run failed silently, and only single runs of bytes were still found. Two benign 57 MB
  programs with a ClamAV signature planted 40 and 50 MB in (Win.Trojan.Kruls-1, Win.Worm.Antim-3)
  were reported clean; both are now found. Each candidate now has a budget of its own, and a scan
  that would cost more than any file is allowed (about a second's work) stops and says so: its
  clean verdict is not cached, and the next open or scan tries again.
- Checking every candidate costs less than checking part of them did. A gap is no longer tried at
  each of up to a million places: the rarest byte of what follows it is found with a SIMD search,
  and what one candidate's search showed is remembered for the next. A signature tied to a place
  in the file is ruled out by its first bytes there before any gap is searched. The signature
  matcher reads the large-file corpus at 912 MiB/s instead of 646 (232 instead of 208 on two
  cores), and the slowest 5% of those files take 615 ms on two cores instead of 735.
- Files over 64 MB (Firefox's 172 MB xul.dll, for one) and archives past their entry limits are
  no longer rescanned on every open. Their clean verdicts were never cached because the analysis
  covered only part of them, though a rescan of the unchanged file under the same definitions
  covers exactly the same part and comes to the same answer; each open took seconds, often past
  the driver's 1.5 s wait. The cache now keeps a verdict whenever a rescan would repeat it, and
  still refuses one that might not: a rule that timed out, an archive inspection cut short by its
  time budget rather than its size limits, a failed AMSI call, or a timeout inside an archive
  entry (until now that last one was cached as clean). A verdict from such an analysis is kept
  only if it blocks.
- A definitions update could no longer file the old engine's clean verdict under the new
  definitions, and a verdict is cached only if the file was unchanged before and after its scan.
- A verdict that reaches the driver after it stopped waiting is logged with how long the request
  queued and scanned, and a detection recorded that way says so. It was, and is, still acted on:
  quarantined, recorded and cached, so the next open is blocked at once.
- The verdict cache takes about a quarter less memory per entry and no longer reserves room for
  all 100,000 entries at start, and a clean open no longer resolves the file's drive-letter path.
- The status page no longer flashes "ClamAV definition download failed" for a few seconds. With
  definitions loaded, a failed download (no network, a mirror down) is recorded in the activity
  list but is no longer the error the page shows. One driver health query that times out under
  load, while the driver stays connected, no longer drops protection out of "ready" either: the
  last answer stands for up to 10 s.
- Real-time checks no longer time out while a scan runs. The hunt after a pause kept every CPU
  busy, so real-time scans missed the driver's deadline and files opened unjudged: 81 times in one
  three-minute hunt on a two-CPU VM. On-demand scan workers now run below normal priority, and
  before each file they hold back, for up to 100 ms, while a real-time request is unanswered.
- Threat names from hash signatures that carry ClamAV's minimum engine level no longer end in it:
  `Win.Trojan.Sality-93158`, not `Win.Trojan.Sality-93158:73`.
- Loading a single hash database file sorted nothing, so its lookups could miss.
- Real-time protection let files through unscanned ("checks skipped") whenever its queue filled,
  though the driver would have waited 1.5 s for an open and longer for anything else: a burst of
  opens behind one large file was enough. A full queue is now waited out for up to half of what
  the driver allows for that kind of request, and real-time workers follow the CPU count (two to
  eight) instead of the "scan workers" setting, which low-resource mode keeps at one on a small
  machine.
- Adware signatures also spare files Microsoft signs directly, not only through Windows'
  catalogs: `PUA.Win.Packer.Lzexe` matched Defender's own engine, `mpengine.dll`, which then
  showed as a threat that could not be removed. The signer is read from the chain Windows
  verified and must be one of Microsoft's own names under a Microsoft root, so third-party
  drivers that Microsoft countersigns are still judged like any other file.
- After a Hyper-V checkpoint saved or restored the VM, the window could be drawn about a title
  bar too high, with the nav bar hidden and clicks landing on the wrong rows, until it was
  resized or reopened. The window now notices that the machine was frozen and rebuilds its
  surface by growing a pixel for one frame.
- When a pause ran out, the window could report "the scan could not start: … local control read
  timed out" even though the hunt went on to run. The service listed every running program and
  every DLL loaded into them before answering, which took longer than the window's three-second
  wait on a busy machine. Quick scans and hunts now find those on the scan's own thread, and the
  service answers at once.
- With "also catch adware" on, ClamAV's `PUA.Win.File.Pemalform` signature matched Windows' own
  `mswsock.dll`, and every program that opened a network socket was refused. Adware signatures now
  never convict a file that a Windows security catalog signs, which is how Windows signs its own
  programs. Malware signatures still apply to every file, signed or not.
- Declining blackshard's "go ahead?" confirmation, or the Windows administrator prompt, left the
  settings page showing the declined change, and the next save sent it again. The page now
  re-reads the service's settings once the administrator helper is done.
- blackshard's own UI and service were flagged as `Suspicious.PowerShell.AMSIBypass` the moment
  they opened: they carried the built-in rules' text, and with it every word the rules look for.
  The rules are now stored encoded, the PowerShell download-and-run rule judges scripts only (a
  program that runs one is judged by its command line), and CI scans blackshard's own files for
  false positives too.
- Windows PowerShell's own engine, `System.Management.Automation.dll`, was flagged as
  `Suspicious.PowerShell.AMSIBypass`: it holds the AMSI code the rule names. The rule now judges
  scripts only, which AMSI still hands it, and CI's clean files include that DLL.
- A suspicious file that was only observed, not blocked, was recorded as blocked, so it raised a
  "threat blocked" notification and counted as a blocked threat.
- The status page showed tens of thousands of "checks skipped under load" on an idle machine.
  Almost all were files Windows opened during boot, before the service was running, and none
  were due to load. It now counts only checks skipped since protection first became ready, labelled
  "checks skipped", with the reason on hover.
- Windows 10's own license driver, `ClipSp.sys`, was flagged as suspicious: each of its four
  encrypted code sections counted as separate evidence, enough together to cross the threshold on
  entropy alone. Encrypted code now counts once per program.
- Installs with `install.ps1` never started the notification helper, so nothing popped up when a
  threat was stopped. It now starts at every sign-in, through the windowless UI program, which the
  MSI uses too instead of the console-subsystem service program.
- Every service start put blackshard's own harmless self-test file in quarantine, counted it as a
  blocked threat and wrote two "detection" entries to the activity list. The driver still blocks
  the test file, which is the test; it is no longer quarantined, counted or listed. The
  "run the harmless protection test" button behaves the same way.
- A file that could not be scanned and was let through (an updater's half-written download, a
  locked file) was listed as a red "detection". It now goes to the service log; the activity list
  shows scan failures only when something was blocked for one.
- The status page warned "built-in rules only" in yellow on every install and never showed the
  ClamAV signatures, though the service had them loaded. It now shows both: the ClamAV daily
  version, and blackshard's own built-in rules as the normal state they are. "Check now" in a
  build without a signed update channel no longer reports a failure.
- The UI fits a 1024 by 768 screen, keeps equal margins at every width instead of touching the
  left edge below about 1,030 pixels, and no longer cuts off the pause buttons on the status page.
- Document rollback never saved anything: it was handed kernel device paths Win32 cannot open.
  The folder pin is now also held for the whole restore.
- The boot-record backup covers the whole GPT partition-entry array.
- Registry repair never deletes a value it could not read, reads values over 64 KiB, and covers
  Microsoft Entra accounts, the 32-bit Winlogon key and program file associations.
- Services, tasks and startup items are removed only when they name the convicted file as a whole
  path, not as part of a longer one. Services hosted in svchost are matched by their DLL.
- The pause countdown appears only once the service has the pause, and turbo waits for a running
  scan to stop instead of being dropped.
- Toggling adware detection reloads signatures without stalling the service.
- 16-bit Windows executables and system DLLs are no longer flagged as malformed or as Office macros.
- Large valid executables and large ordinary archives are no longer flagged Suspicious.
- Every member of a multi-member gzip file is scanned.
- New definition generations are no longer lost when the service is busy.
- The UI opens without a console window.

### Changed
- A PDF's scripts count as running by themselves only where a reader runs them unasked: the
  objects are resolved as a reader resolves them, through every filter and object stream, from
  the opening action, the document-level scripts, a page's opening and closing, an annotation's
  page events, and closing, saving or printing the document. A form field's scripts (formatting,
  keystrokes, validation, totals) no longer count, nor does an opening action that only shows
  the first page; the words alone still count where the objects cannot be resolved. All 150
  fillable forms of a new benign test set were suspicious before, and are clean now.
- Common pieces of ClamAV logical signatures that cannot hold without a rare one (UTF-16 "at"
  beside a 66-byte path, "size" and "info" beside a webshell's marker) are no longer searched
  for in every file but counted once the scan is over, only where the rare one was found, and
  counting stops as soon as the answer is settled: on the clean corpus, 19% fewer anchors found,
  and scans as fast as before the short pieces were added, with identical verdicts.
- The pieces of ClamAV logical signatures that hold only in a file taken out of a container (a
  ZIP, an OLE2 file, an Office document) are no longer checked in files that came out of none,
  where they cannot count: on the clean corpus, 8% fewer such checks, with identical verdicts.
- The status page no longer shows a count of skipped checks. The count stays in the service's
  health file (`checks_skipped_since_ready`) and log for diagnosis.
- A normal `cargo test` runs every test, with none ignored. The test that downloads about 110 MB
  from the live ClamAV mirror is behind the `live-mirror-tests` feature. The report of why
  signatures were skipped is now `blackshard-service --clamav-load-report <databases>`.
- ClamAV body signatures are found 11 times as fast in large files, with identical verdicts:
  the matcher alone reads 25 files of 18 to 172 MB at 656 MiB/s instead of 58 on a 12-core
  machine (289 MiB/s on 2 cores, 172 on one), and a whole scan of them at 154 MiB/s instead of
  51. A 60 MB .NET DLL takes 0.39 s instead of 1.22, a 57 MB Firefox `omni.ja` 0.56 s instead of
  2.7, and the slowest 1% of those files 0.6 s instead of 2.8. A file of 4 MB or more is searched
  in 1 MB chunks on every core at once, joined in order so the answer is the one a single pass
  gives. There is a filter for each kind of file (PE, OLE2, ELF, Mach-O, anything else, each
  whole or cut short), since nearly all logical signatures are for PEs: a font or an archive is
  searched for 40,000 anchors, not a million, and a file cut short skips the pieces of logical
  signatures it is never judged by. Anchors are filed by their bytes as written, not lowercased
  (`55 8B EC 51`, a function's first instructions, looked rare as `u..q` and had 4,337 anchors
  filed under it); UTF-16 text is filed by four letters instead of two; a key many anchors share
  is searched rather than compared entry by entry; and the filter tests three bits per position
  and looks up a block of positions at once, so their cache misses overlap. Loading takes 0.25 s
  longer (2.35 s), and 30 MB more at its peak; the loaded index is the same size.
- The ClamAV database loads in 2.3 s instead of 12 s, and the service needs 460 MB instead of
  770 MB once it has (peak 505 MB instead of 885 MB), with identical verdicts. Database files are
  read in 32 MB batches parsed on every core at once, each merged while the next is parsed; hex,
  anchors and the index are built without an allocation per byte or per window. Body signatures
  and their bytes are kept end to end in one pool, 44 bytes a signature instead of 96 plus two
  allocations and two bytes per byte, and identical pieces of logical signatures are found by a
  hash rather than a copy of every piece. Hash signatures keep each family's name once and only the
  number that tells a signature from the rest of its family: 28 bytes an MD5 instead of 55.
- ClamAV body signatures are found 40% faster with 45% less memory (peak 2.25 GB to 1.24 GB with
  the full database), and the slowest 1% of files scan in 68 ms instead of 112 ms. Each signature
  is found by its least predictable run of bytes, chosen from measured byte-pair statistics of a
  Windows install (`tools/New-AnchorBigrams.ps1`), not a guess at rare bytes that picked words like
  "Windows" in UTF-16: one such run stood in front of 1,209 signatures. A cache-sized filter
  replaces the 900 MB Aho-Corasick automaton, and lowercases the file as it reads instead of
  copying it. `--evaluate-corpus` lists the runs that cost the most.
- The loaded ClamAV database takes 62% less memory at its peak than before these changes (2.25 GB
  to 852 MB) and 42% less once loaded (1.33 GB to 777 MB). Hash signatures store their names end
  to end instead of one allocation each, body signatures are stored at their exact size, and the
  table that shares identical logical-signature pieces is dropped once loading is done.
- "you're protected" is yellow, and a pause is plain white.
- Every running scan reads "hunting", on the status page and the scan page, while the shard and
  the word light up in a sweep. The buttons still say "scan".
- Lines that only explained what the page already shows are gone: under the status headline,
  under the scan buttons, beside each kind of scan, and under the settings sections.
- The shortcut, window, installer and release-page logos are all drawn from the same 7 by 9 grid
  as the shard in the app, by `tools/New-BlackshardIcon.ps1`. They were traced by hand and each
  looked slightly different. Every icon size is drawn natively, and the shard's edges land on
  whole pixels, so the small mark in the nav bar no longer looks thin.
- A quieter UI: one column per page, plain outlined buttons, activity grouped by day with
  process ids and command lines on hover, and no build details on the status page (they are in
  settings).
- The service logs to `State\logs\service.log`.
- The update channel can use TLS 1.3.
- Rust is pinned in `rust-toolchain.toml`; Dependabot proposes new releases.
