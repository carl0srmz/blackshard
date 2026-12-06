#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$WindowsIso,
    [switch]$Finish,
    [switch]$Rebuild,
    [switch]$SkipBuild,
    [switch]$NoRestart,
    [int]$TamperWaitMinutes = 30
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repoUrl = 'https://github.com/carl0srmz/blackshard.git'
$evaluationIsoLink = 'https://go.microsoft.com/fwlink/p/?LinkID=2208844&clcid=0x409&culture=en-us&country=US'
$taskName = 'blackshard-lab-resume'

function Step([string]$Text) { Write-Host "[*] $Text" -ForegroundColor Cyan }
function Good([string]$Text) { Write-Host "[+] $Text" -ForegroundColor Green }
function Warn([string]$Text) { Write-Host "[!] $Text" -ForegroundColor Yellow }

function Update-SessionPath {
    $parts = @(
        [Environment]::GetEnvironmentVariable('Path', 'Machine'),
        [Environment]::GetEnvironmentVariable('Path', 'User'),
        (Join-Path $env:USERPROFILE '.cargo\bin')
    )
    $env:Path = ($parts | Where-Object { $_ }) -join ';'
}

function Install-WingetPackage([string]$Id, [string]$Override) {
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        throw "winget is not available, so $Id can't be installed automatically."
    }
    $arguments = @('install', '--id', $Id, '-e', '--silent', '--accept-package-agreements', '--accept-source-agreements')
    if ($Override) { $arguments += @('--override', $Override) }
    & winget @arguments | Out-Host
    $accepted = @(0, 3010, -1978335189, -1978335215)
    if ($accepted -notcontains $LASTEXITCODE) { throw "winget could not install $Id (exit code $LASTEXITCODE)." }
    Update-SessionPath
}

Update-SessionPath

if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'LabCommon.psm1'))) {
    Step 'Not running from a checkout: cloning blackshard first'
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { Install-WingetPackage 'Git.Git' }
    $target = Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'blackshard'
    if (-not (Test-Path -LiteralPath (Join-Path $target '.git'))) {
        & git clone $repoUrl $target
        if ($LASTEXITCODE) { throw "git clone failed with exit code $LASTEXITCODE." }
    }
    $forward = @{}
    foreach ($key in $PSBoundParameters.Keys) { $forward[$key] = $PSBoundParameters[$key] }
    & (Join-Path $target 'lab\Build-FilmingLab.ps1') @forward
    return
}

Import-Module (Join-Path $PSScriptRoot 'LabCommon.psm1') -Force
Assert-LabAdmin
$cfg = Get-LabConfig
$state = Get-LabStateDir
$repo = Split-Path $PSScriptRoot -Parent
$script:credential = $null

function Register-ResumeTask {
    $arguments = @('-NoExit', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($WindowsIso) { $arguments += @('-WindowsIso', "`"$WindowsIso`"") }
    foreach ($name in 'Rebuild', 'SkipBuild', 'NoRestart') {
        if ((Get-Variable -Name $name -ValueOnly).IsPresent) { $arguments += "-$name" }
    }
    $arguments += @('-TamperWaitMinutes', $TamperWaitMinutes)
    $user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    Register-ScheduledTask -TaskName $taskName -Force `
        -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ($arguments -join ' ') -WorkingDirectory $PSScriptRoot) `
        -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $user) `
        -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest) `
        -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 8)) | Out-Null
}

function Remove-ResumeTask {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
}

function Enable-LabHyperV {
    if ((Get-CimInstance Win32_OperatingSystem).Caption -match 'Home') {
        throw 'Hyper-V needs Windows Pro, Enterprise or Education. This PC runs Windows Home.'
    }
    $feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
    if ($feature.State -eq 'Enabled' -and (Get-Command Get-VM -ErrorAction SilentlyContinue)) { return $true }
    Step 'Enabling Hyper-V'
    Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All -All -NoRestart | Out-Null
    Register-ResumeTask
    if ($NoRestart) {
        Warn 'Restart Windows and sign in: setup continues by itself.'
    }
    else {
        shutdown.exe /r /t 60 /c "Restarting in 1 minute to finish enabling Hyper-V for the blackshard lab. Setup continues after you sign in. Run 'shutdown /a' to cancel."
        Warn 'Windows restarts in 60 seconds (shutdown /a cancels). Sign in afterwards and setup continues by itself.'
    }
    $false
}

function Get-IsoInfo([string]$Path) {
    try {
        $mounted = Mount-DiskImage -ImagePath $Path -PassThru -Access ReadOnly -StorageType ISO
    }
    catch { return $null }
    try {
        $letter = ($mounted | Get-Volume).DriveLetter
        $wim = @("${letter}:\sources\install.wim", "${letter}:\sources\install.esd") |
            Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        if (-not $wim) { return $null }
        $images = @(Get-WindowsImage -ImagePath $wim)
        $detail = Get-WindowsImage -ImagePath $wim -Index $images[0].ImageIndex
        [pscustomobject]@{ Path = $Path; Editions = @($images.ImageName); Build = [version]$detail.Version }
    }
    catch { $null }
    finally { Dismount-DiskImage -ImagePath $Path | Out-Null }
}

function Select-Edition($Info) {
    $names = @($Info.Editions)
    foreach ($pattern in 'Windows 10 Pro', 'Windows 10 Enterprise*', 'Windows 10 Education', 'Windows 10 *') {
        $match = @($names | Where-Object { $_ -like $pattern }) | Select-Object -First 1
        if ($match) { return $match }
    }
    $null
}

function Find-WindowsIso {
    $roots = @(
        (Join-Path $env:USERPROFILE 'Downloads'),
        [Environment]::GetFolderPath('Desktop'),
        [Environment]::GetFolderPath('MyDocuments'),
        'C:\iso'
    ) + @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root })
    $found = foreach ($root in ($roots | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)) {
        Get-ChildItem -LiteralPath $root -Filter *.iso -File -Depth 2 -ErrorAction SilentlyContinue
    }
    @($found | Where-Object { $_.Length -gt 3GB -and $_.Name -notmatch 'payload' } |
        Sort-Object @{ Expression = { $_.Name -match 'win.*10|22h2|1904[45]' }; Descending = $true }, LastWriteTime -Descending |
        Select-Object -ExpandProperty FullName -Unique)
}

function Save-EvaluationIso {
    $downloads = Join-Path $env:USERPROFILE 'Downloads'
    New-Item -ItemType Directory -Force -Path $downloads | Out-Null
    $response = Invoke-WebRequest -Uri $evaluationIsoLink -Method Head -UseBasicParsing
    $final = $response.BaseResponse.ResponseUri.AbsoluteUri
    $size = [int64]$response.Headers['Content-Length']
    $destination = Join-Path $downloads 'Win10_22H2_Enterprise_Evaluation_x64.iso'
    Warn "No Windows 10 ISO found. Downloading Microsoft's Windows 10 Enterprise evaluation ISO ($([math]::Round($size / 1GB, 2)) GB). It works for 90 days; copy a regular Windows 10 22H2 x64 ISO to this PC to avoid that limit."
    $job = Start-BitsTransfer -Source $final -Destination $destination -Asynchronous -DisplayName 'blackshard-lab-iso'
    try {
        while ($job.JobState -in 'Queued', 'Connecting', 'Transferring', 'TransientError') {
            Write-Host ("    {0:N2} / {1:N2} GB" -f ($job.BytesTransferred / 1GB), ($size / 1GB))
            Start-Sleep -Seconds 30
        }
        if ($job.JobState -ne 'Transferred') { throw "The ISO download ended as $($job.JobState)." }
        Complete-BitsTransfer -BitsJob $job
    }
    catch {
        Remove-BitsTransfer -BitsJob $job -ErrorAction SilentlyContinue
        throw
    }
    if ((Get-Item -LiteralPath $destination).Length -ne $size) { throw 'The downloaded ISO is not the expected size.' }
    $destination
}

function Resolve-WindowsIso {
    $candidates = @()
    if ($WindowsIso) {
        $candidates = @((Resolve-Path -LiteralPath $WindowsIso).Path)
    }
    else {
        Step 'Looking for a Windows 10 ISO on this PC'
        $candidates = @(Find-WindowsIso)
    }
    foreach ($candidate in $candidates) {
        $info = Get-IsoInfo $candidate
        if (-not $info) { continue }
        if ($info.Build.Build -ge 22000) { continue }
        $edition = Select-Edition $info
        if ($edition) {
            Good "Using $candidate ($edition, build $($info.Build))"
            return [pscustomobject]@{ Path = $candidate; Edition = $edition }
        }
    }
    if ($WindowsIso) { throw "$WindowsIso is not a usable Windows 10 install ISO." }
    $downloaded = Save-EvaluationIso
    $info = Get-IsoInfo $downloaded
    $edition = if ($info) { Select-Edition $info } else { $null }
    if (-not $edition) { throw 'The downloaded ISO has no Windows 10 edition this lab can install.' }
    [pscustomobject]@{ Path = $downloaded; Edition = $edition }
}

function Build-Dist {
    $dist = Join-Path $repo 'dist'
    if (-not $Rebuild -and (Test-Path -LiteralPath (Join-Path $dist 'blackshard.sys'))) { return $dist }
    if ($SkipBuild) { return $null }
    try {
        Step 'Preparing the build tools (Git, Rust, Visual Studio C++ build tools)'
        if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) { Install-WingetPackage 'Rustlang.Rustup' }
        $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
        $hasCpp = (Test-Path -LiteralPath $vswhere) -and
            (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
        if (-not $hasCpp) {
            Install-WingetPackage 'Microsoft.VisualStudio.2022.BuildTools' '--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
        }
        Push-Location $repo
        try {
            Step 'Building blackshard (deploy.ps1)'
            & rustup toolchain install | Out-Host
            if ($LASTEXITCODE) { throw "rustup failed with exit code $LASTEXITCODE." }
            & (Join-Path $repo 'deploy.ps1') | Out-Host
            if ($LASTEXITCODE) { throw "deploy.ps1 failed with exit code $LASTEXITCODE." }
        }
        finally { Pop-Location }
        return $dist
    }
    catch {
        Warn "The build failed: $($_.Exception.Message). The VM downloads the published testing build instead, which may be older than this checkout."
        return $null
    }
}

function Get-GuestCredential {
    $file = Join-Path $state 'vm-credentials.txt'
    if (-not (Test-Path -LiteralPath $file)) { throw "$file is missing, so the VM's password is unknown." }
    $lines = Get-Content -LiteralPath $file
    $user = ($lines | Where-Object { $_ -match '^user:\s*(\S+)' } | Select-Object -First 1) -replace '^user:\s*', ''
    $password = ($lines | Where-Object { $_ -match '^password:\s*(\S+)' } | Select-Object -First 1) -replace '^password:\s*', ''
    if (-not $user -or -not $password) { throw "Could not read the user and password from $file." }
    New-Object Management.Automation.PSCredential("$($cfg.ComputerName)\$user", (ConvertTo-SecureString $password -AsPlainText -Force))
}

function Invoke-Guest {
    param([Parameter(Mandatory)][scriptblock]$Script, [object[]]$Arguments = @())
    Invoke-Command -VMName $cfg.VmName -Credential $script:credential -ScriptBlock $Script -ArgumentList $Arguments -ErrorAction Stop
}

function Wait-Guest {
    param(
        [Parameter(Mandatory)][scriptblock]$Probe,
        [Parameter(Mandatory)][scriptblock]$Done,
        [Parameter(Mandatory)][int]$Minutes,
        [Parameter(Mandatory)][string]$What
    )
    $deadline = (Get-Date).AddMinutes($Minutes)
    $nextNote = Get-Date
    while ((Get-Date) -lt $deadline) {
        $result = $null
        try { $result = Invoke-Guest -Script $Probe } catch { $result = $null }
        if ($null -ne $result -and (& $Done $result)) { return $result }
        if ((Get-Date) -ge $nextNote) {
            Write-Host ("[{0:HH:mm:ss}] waiting for {1}..." -f (Get-Date), $What)
            $nextNote = (Get-Date).AddMinutes(2)
        }
        Start-Sleep -Seconds 10
    }
    $null
}

function Get-GuestBootTime {
    Invoke-Guest -Script { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') }
}

function Restart-GuestAndWait([string]$Reason) {
    $before = Get-GuestBootTime
    Step "Restarting the VM ($Reason)"
    Restart-VM -Name $cfg.VmName -Force
    $after = Wait-Guest -Minutes 15 -What 'the VM to come back' -Probe { (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o') } -Done { param($boot) $boot -ne $before }
    if (-not $after) { throw 'The VM did not come back after the restart.' }
}

function Get-CheckpointNames {
    @(Get-VMCheckpoint -VMName $cfg.VmName -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
}

function Stop-LabOnLeak([string]$Report) {
    if ($Report -match 'LEAK') {
        Stop-VM -Name $cfg.VmName -TurnOff -Force -ErrorAction SilentlyContinue
        throw "Isolation check failed (the VM reached the host or LAN). The VM was powered off.`n$Report"
    }
}

function Show-FinishNotes {
    Write-Host ''
    Good 'Everything that can be automated is done.'
    Write-Host ''
    Write-Host 'Samples are the one step left, and they only ever arrive by your own hand:'
    Write-Host '  1. In the VM, in an admin PowerShell, get the encrypted sample zips (the BSLAB drive letter may differ):'
    Write-Host '       F:\guest\Get-GauntletSamples.ps1'
    Write-Host '     It asks for your MalwareBazaar Auth-Key; you type that yourself.'
    Write-Host '  2. Pause protection, unzip the samples onto the Desktop, run --evaluate-corpus as your notes describe.'
    Write-Host '  3. Back on this PC, in an admin PowerShell:'
    Write-Host "       $PSCommandPath -Finish"
    Write-Host '     That cuts the VM off from the internet, proves it is isolated, and takes the "ready" checkpoint.'
    Write-Host ''
    Write-Host 'Before every take:'
    Write-Host "       Restore-VMCheckpoint -VMName $($cfg.VmName) -Name ready -Confirm:`$false"
}

function Invoke-FinishMode {
    $vm = Get-VM -Name $cfg.VmName -ErrorAction SilentlyContinue
    if (-not $vm) { throw "There is no VM named $($cfg.VmName). Run this script without -Finish first." }
    if ((Get-CheckpointNames) -notcontains 'base') { throw "The 'base' checkpoint is missing, so setup never finished. Run this script without -Finish first." }
    if ($vm.State -ne 'Running') { Start-VM -VM $vm; Start-Sleep -Seconds 20 }
    $script:credential = Get-GuestCredential
    Step 'Cutting the VM off from the internet'
    & (Join-Path $PSScriptRoot 'Set-LabNetwork.ps1') -Mode Isolated
    $report = (Invoke-Guest -Script { & C:\lab\Test-Isolation.ps1 *>&1 | Out-String })
    Write-Host $report
    Stop-LabOnLeak $report
    if ($report -notmatch 'ISOLATED') {
        Stop-VM -Name $cfg.VmName -TurnOff -Force -ErrorAction SilentlyContinue
        throw 'The VM is not fully isolated, so no "ready" checkpoint was taken. The VM was powered off.'
    }
    $names = Get-CheckpointNames
    if ($names -contains 'ready') {
        if ($names -contains 'ready-old') { Remove-VMCheckpoint -VMName $cfg.VmName -Name 'ready-old' }
        Rename-VMCheckpoint -VMName $cfg.VmName -Name 'ready' -NewName 'ready-old'
    }
    Step "Taking the 'ready' checkpoint"
    Checkpoint-VM -Name $cfg.VmName -SnapshotName 'ready'
    Remove-ResumeTask
    Good "Done. Before every take: Restore-VMCheckpoint -VMName $($cfg.VmName) -Name ready -Confirm:`$false"
}

function Invoke-Setup {
    Step 'Checking this PC'
    if (-not (Enable-LabHyperV | Select-Object -Last 1)) { return }
    Import-Module Hyper-V -ErrorAction SilentlyContinue

    if (Test-Path -LiteralPath (Join-Path $repo '.git')) {
        try { & git -C $repo pull --ff-only 2>&1 | Out-Host } catch { Warn 'Could not update the checkout; building what is here.' }
    }

    $vm = Get-VM -Name $cfg.VmName -ErrorAction SilentlyContinue
    if (-not $vm) {
        $iso = Resolve-WindowsIso
        $dist = Build-Dist
        $parameters = @{ WindowsIso = $iso.Path; Edition = $iso.Edition }
        if ($dist) { $parameters.DistPath = $dist }
        & (Join-Path $PSScriptRoot 'New-BlackshardLab.ps1') @parameters
        $vm = Get-VM -Name $cfg.VmName
    }
    elseif ($vm.State -ne 'Running') {
        Step 'Starting the VM'
        Start-VM -VM $vm
    }

    if ((Get-CheckpointNames) -contains 'base') {
        Good "The 'base' checkpoint already exists, so setup had finished."
        Remove-ResumeTask
        Show-FinishNotes
        return
    }

    $script:credential = Get-GuestCredential

    Step 'Waiting for Windows to install and the lab setup to finish (about 20 to 40 minutes)'
    $setup = Wait-Guest -Minutes 120 -What 'Windows setup and the guest configuration' -Probe {
        [pscustomobject]@{
            Marker      = if (Test-Path C:\lab\setup-done.txt) { (Get-Content C:\lab\setup-done.txt -Raw).Trim() } else { '' }
            Boot        = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToString('o')
            TestSigning = [bool]((& bcdedit.exe /enum '{current}' 2>$null) -match 'testsigning\s+Yes')
        }
    } -Done { param($s) $s.Marker -and $s.Marker -ne $s.Boot -and $s.TestSigning }
    if (-not $setup) { throw 'The VM never finished its first setup. Open it in Hyper-V Manager and read C:\lab\setup.log.' }
    Good 'The guest is configured and test-signing is on.'

    $defender = Invoke-Guest -Script {
        try { $s = Get-MpComputerStatus; [pscustomobject]@{ Tamper = [bool]$s.IsTamperProtected; RealTime = [bool]$s.RealTimeProtectionEnabled } }
        catch { [pscustomobject]@{ Tamper = $false; RealTime = $false } }
    }
    if ($defender.RealTime) {
        if ($defender.Tamper) {
            Write-Host ''
            Warn 'ONE CLICK NEEDED in the VM window: Windows Security is open there. Turn "Tamper Protection" OFF and say Yes.'
            Write-Host '    (Windows only lets a person do this. Everything after it continues by itself.)'
            if (-not (Get-Process vmconnect -ErrorAction SilentlyContinue)) {
                Start-Process vmconnect.exe -ArgumentList 'localhost', $cfg.VmName
            }
            Invoke-Guest -Script {
                $user = "$env:COMPUTERNAME\$((Get-CimInstance Win32_ComputerSystem).UserName -replace '^.*\\')"
                Unregister-ScheduledTask -TaskName 'bs-open-security' -Confirm:$false -ErrorAction SilentlyContinue
                Register-ScheduledTask -TaskName 'bs-open-security' -Force `
                    -Action (New-ScheduledTaskAction -Execute 'explorer.exe' -Argument 'windowsdefender://threatsettings') `
                    -Principal (New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive) | Out-Null
                Start-ScheduledTask -TaskName 'bs-open-security'
            }
            $off = Wait-Guest -Minutes $TamperWaitMinutes -What 'you to turn Tamper Protection off' -Probe {
                try { [bool](Get-MpComputerStatus).IsTamperProtected } catch { $false }
            } -Done { param($tamper) -not $tamper }
            Invoke-Guest -Script { Unregister-ScheduledTask -TaskName 'bs-open-security' -Confirm:$false -ErrorAction SilentlyContinue }
            if ($null -eq $off) {
                Warn "Tamper Protection is still on after $TamperWaitMinutes minutes. Defender stays on in the VM; it will quarantine samples. Turn it off later and run C:\lab\Disable-Defender.ps1 in the VM."
            }
        }
        if (-not (Invoke-Guest -Script { [bool](Get-MpComputerStatus).IsTamperProtected })) {
            Step 'Turning Defender off in the VM'
            Invoke-Guest -Script { & C:\lab\Disable-Defender.ps1 *>&1 | Out-String } | Write-Host
        }
    }

    $installed = Invoke-Guest -Script { [bool](Get-Service 'blackshard-protection-service' -ErrorAction SilentlyContinue) }
    if (-not $installed) {
        $hasDist = Invoke-Guest -Script { Test-Path C:\blackshard-dist\install.ps1 }
        if (-not $hasDist) {
            Step 'Downloading the published testing build inside the VM'
            Invoke-Guest -Script { & C:\lab\Get-BlackshardRelease.ps1 *>&1 | Out-String } | Write-Host
            Restart-GuestAndWait 'test-signing for the downloaded driver'
        }
        Step 'Installing blackshard in the VM'
        Invoke-Guest -Script {
            Set-Location C:\blackshard-dist
            & .\install.ps1 -AllowUnsigned *>&1 | Out-String
        } | Write-Host
        Restart-GuestAndWait 'the driver loads after a restart'
    }

    Step 'Waiting for blackshard to start and download its definitions (needs the internet)'
    $ready = Wait-Guest -Minutes 25 -What 'blackshard and its definitions' -Probe {
        [pscustomobject]@{
            Service     = (Get-Service 'blackshard-protection-service' -ErrorAction SilentlyContinue).Status -eq 'Running'
            Driver      = [bool]((& fltmc.exe filters 2>$null) -match '(?im)^blackshard\s')
            Definitions = [bool](Get-ChildItem 'C:\ProgramData\blackshard\ClamAV\Generations\*\Unpacked' -ErrorAction SilentlyContinue)
        }
    } -Done { param($r) $r.Service -and $r.Driver -and $r.Definitions }
    if ($ready) { Good 'blackshard is running with its driver and definitions.' }
    else { Warn 'blackshard did not report service, driver and definitions in time. Check it in the VM before filming.' }

    Step 'Checking the network walls (online mode: internet yes, host and LAN no)'
    $report = Invoke-Guest -Script { & C:\lab\Test-Isolation.ps1 *>&1 | Out-String }
    Write-Host $report
    Stop-LabOnLeak $report

    Set-VMDvdDrive -VMName $cfg.VmName -ControllerNumber 1 -ControllerLocation 0 -Path $null
    Step "Taking the 'base' checkpoint"
    Checkpoint-VM -Name $cfg.VmName -SnapshotName 'base'
    Remove-ResumeTask
    Show-FinishNotes
}

Start-Transcript -Path (Join-Path $state "build-$(Get-Date -Format 'yyyyMMdd-HHmmss').log") | Out-Null
try {
    if ($Finish) { Invoke-FinishMode } else { Invoke-Setup }
}
finally {
    Stop-Transcript | Out-Null
}
