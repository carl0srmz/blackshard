#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$AllowUnsigned,
    # Install without the kernel minifilter. Real-time coverage then comes from AMSI, which needs
    # no kernel code and therefore no EV certificate or test-signing.
    [switch]$SkipDriver,
    # Leave Windows' own defences as they are: by default the install turns on Microsoft's
    # vulnerable driver blocklist and, on Windows 11 22H2 and later, LSA protection.
    [switch]$SkipSystemHardening,
    # Where the service downloads ClamAV definitions from, for a private mirror. Also settable
    # through the BLACKSHARD_CLAMAV_MIRROR environment variable of the installing process.
    [string]$DefinitionMirror = $env:BLACKSHARD_CLAMAV_MIRROR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$driverName = "blackshard"
$protectionServiceName = "blackshard-protection-service"
$legacyProtectionServiceName = "blackshardprotectionservice"
$sourceDriver = Join-Path $PSScriptRoot "blackshard.sys"
$sourceService = Join-Path $PSScriptRoot "blackshard-service.exe"
$sourceUi = Join-Path $PSScriptRoot "blackshard-ui.exe"
$sourceAmsiX64 = Join-Path $PSScriptRoot "blackshard-amsi-x64.dll"
$sourceAmsiX86 = Join-Path $PSScriptRoot "blackshard-amsi-x86.dll"
$destinationDriver = Join-Path $env:SystemRoot "System32\drivers\blackshard.sys"
$agentDirectory = Join-Path $env:ProgramFiles "blackshard"
$destinationService = Join-Path $agentDirectory "blackshard-service.exe"
$destinationUi = Join-Path $agentDirectory "blackshard-ui.exe"
$destinationAmsiX64 = Join-Path $agentDirectory "blackshard-amsi-x64.dll"
$destinationAmsiX86 = Join-Path $agentDirectory "blackshard-amsi-x86.dll"
# deploy.ps1 makes the icon; an older dist\ without it still installs, with the shortcuts using
# blackshard-ui.exe's (default) icon.
$sourceIcon = Join-Path $PSScriptRoot "blackshard.ico"
$destinationIcon = Join-Path $agentDirectory "blackshard.ico"
# The same shortcuts, at the same paths, as the setup installer (installer\development\vm-setup.ps1),
# so either one replaces the other's instead of adding a second.
$startMenuShortcut = Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\blackshard.lnk"
$commonDesktopDirectory = [Environment]::GetFolderPath("CommonDesktopDirectory")
if ([string]::IsNullOrWhiteSpace($commonDesktopDirectory)) {
    $commonDesktopDirectory = Join-Path $env:PUBLIC "Desktop"
}
$desktopShortcut = Join-Path $commonDesktopDirectory "blackshard.lnk"
$dataDirectory = Join-Path $env:ProgramData "blackshard"
$amsiClsid = "{73A5A75D-BF05-4A2C-8C51-64C1EC8B5C92}"
$runKey = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"
$notificationRunValue = "blackshard-notification-agent"
$serviceRegistryPath = "HKLM:\System\CurrentControlSet\Services\$driverName"
# Safe Mode starts only the drivers and services listed here. Without an entry, rebooting into Safe
# Mode is a way around blackshard; some ransomware does exactly that.
$safeBootRoots = @(
    "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Minimal",
    "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\Network"
)

# The owner of a file or folder, as a SID, whatever language Windows speaks.
function Get-OwnerSid([string]$Path) {
    return (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
}

# Whether $Path is a link of some kind (junction, symbolic link, mount point), even one whose
# target is gone.
function Test-ReparsePoint([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    return ($null -ne $item) -and (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

# A standard user can make ProgramData\blackshard before blackshard is installed: as a link to a
# folder of their own, which the ACLs set below would never reach (icacls changes the link, not
# its target, and does not follow it), or as a folder of their own with links inside. Either way
# the service would keep its settings, keys and quarantine where that user can change them. Such a
# folder is moved aside, untouched, and a new one made. A folder blackshard made before is owned
# by SYSTEM or the administrators, and is kept.
function Move-UntrustedDataDirectory([string]$Path) {
    if (-not (Test-ReparsePoint $Path) -and -not (Test-Path -LiteralPath $Path)) {
        return $null
    }
    $owner = Get-OwnerSid $Path
    if (-not (Test-ReparsePoint $Path) -and ($owner -in @("S-1-5-18", "S-1-5-32-544"))) {
        return $null
    }
    $aside = "$(Split-Path -Leaf $Path).untrusted-$(Get-Date -Format 'yyyyMMddHHmmss')-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
    Rename-Item -LiteralPath $Path -NewName $aside
    Write-Host "[!] $Path was not made by blackshard (owner $owner); moved it aside to $aside." -ForegroundColor Yellow
    return (Join-Path (Split-Path -Parent $Path) $aside)
}

# A link where blackshard expects one of its own folders is removed (the link only: rmdir without
# /s never touches what a link points to), so the folder made in its place is a real one.
function Remove-LinkInPlace([string]$Path) {
    if (Test-ReparsePoint $Path) {
        & cmd.exe /c rmdir "$Path"
        if (Test-ReparsePoint $Path) {
            throw "Could not remove the link at $Path."
        }
        Write-Host "[!] Removed a link at $Path that blackshard did not make." -ForegroundColor Yellow
    }
}

function Test-blackshardFilterLoaded {
    $filterOutput = & fltmc.exe filters 2>$null
    return ($filterOutput -match "(?im)^blackshard\s")
}

function Stop-blackshardServiceForReplacement([string]$Name) {
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($null -eq $service) {
        return
    }

    & sc.exe stop $Name 2>$null | Out-Host
    $deadline = [DateTime]::UtcNow.AddSeconds(45)
    while ([DateTime]::UtcNow -lt $deadline) {
        $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
        if ($null -eq $service -or [string]$service.State -eq "Stopped" -or [uint32]$service.ProcessId -eq 0) {
            break
        }
        Start-Sleep -Milliseconds 500
    }

    if ($null -ne $service -and [uint32]$service.ProcessId -ne 0) {
        $process = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId=$([uint32]$service.ProcessId)" -ErrorAction SilentlyContinue
        $expectedPath = [IO.Path]::GetFullPath($destinationService)
        $actualPath = if ($null -eq $process -or [string]::IsNullOrWhiteSpace([string]$process.ExecutablePath)) {
            ""
        }
        else {
            [IO.Path]::GetFullPath([string]$process.ExecutablePath)
        }
        if (-not $actualPath.Equals($expectedPath, [StringComparison]::OrdinalIgnoreCase)) {
            throw "The $Name service did not stop and its process identity could not be validated."
        }
        Stop-Process -Id ([uint32]$service.ProcessId) -Force -ErrorAction Stop
        Wait-Process -Id ([uint32]$service.ProcessId) -Timeout 15 -ErrorAction SilentlyContinue
    }

    & sc.exe delete $Name 2>$null | Out-Host
    $deleteDeadline = [DateTime]::UtcNow.AddSeconds(15)
    while ([DateTime]::UtcNow -lt $deleteDeadline) {
        if ($null -eq (Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue)) {
            return
        }
        Start-Sleep -Milliseconds 500
    }
    throw "The $Name service registration could not be removed before replacement."
}

# Every PowerShell, Office and script host loads the AMSI provider at startup, including the
# PowerShell running this script, and Windows will not delete or overwrite a loaded DLL. It
# will rename one, so a file in use is moved aside and deleted at the next restart.
if (-not ("blackshard.NativeFile" -as [type])) {
Add-Type -Namespace blackshard -Name NativeFile -MemberDefinition @"
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
public static extern bool MoveFileEx(string existing, string replacement, int flags);
"@
}

function Remove-FileNowOrAtRestart([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return
    }
    try {
        Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        return
    }
    catch [UnauthorizedAccessException], [IO.IOException] {
    }
    $aside = "$Path.$([Guid]::NewGuid().ToString('N')).old"
    [IO.File]::Move($Path, $aside)
    $delayUntilReboot = 4
    if (-not [blackshard.NativeFile]::MoveFileEx($aside, $null, $delayUntilReboot)) {
        Write-Warning "$aside is in use and could not be scheduled for deletion; remove it after a restart."
        return
    }
    Write-Host "[*] $([IO.Path]::GetFileName($Path)) is in use; it will be deleted at the next restart." -ForegroundColor Yellow
}

function Get-DriverLoadDiagnostics {
    $lines = New-Object Collections.Generic.List[string]
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $destinationDriver
        $lines.Add("Installed driver signature: $($signature.Status) - $($signature.StatusMessage)")
    }
    catch {
        $lines.Add("Installed driver signature could not be inspected: $($_.Exception.Message)")
    }

    try {
        $since = (Get-Date).AddMinutes(-5)
        $events = Get-WinEvent -FilterHashtable @{ LogName = "System"; StartTime = $since } -ErrorAction Stop |
            Where-Object {
                $_.ProviderName -match "(?i)(FilterManager|Service Control Manager|CodeIntegrity)" -and
                $_.Message -match "(?i)(blackshard|driver|filter)"
            } |
            Select-Object -First 8
        foreach ($event in $events) {
            $message = ([string]$event.Message -replace "\s+", " ").Trim()
            $lines.Add("System event $($event.Id) [$($event.ProviderName)]: $message")
        }
    }
    catch {
        $lines.Add("Recent driver events could not be read: $($_.Exception.Message)")
    }

    if ($lines.Count -eq 0) {
        return "No relevant Windows driver events were found in the last five minutes."
    }
    return $lines -join "`n"
}

$ciConfigKey = "HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config"
$lsaKey = "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"

# Turns on two of Windows' own defences against what blackshard cannot stop from user mode, and
# notes in the service's Parameters key which ones it turned on, so uninstalling turns off only
# those:
# - Microsoft's vulnerable driver blocklist, which refuses the signed-but-exploitable drivers
#   "bring your own vulnerable driver" tools (AuKill, Terminator) load to kill security software.
# - LSA protection, which runs lsass.exe as a protected process so credential dumpers (Mimikatz)
#   cannot read it. Only on Windows 11 22H2 and later, where value 2 enables it without a UEFI
#   lock; on older Windows the only setting locks it into firmware, which an installer should not
#   do on its own.
function Enable-SystemHardening([string]$ParametersKey) {
    $blocklist = (Get-ItemProperty -Path $ciConfigKey -Name VulnerableDriverBlocklistEnable -ErrorAction SilentlyContinue)
    if (-not $blocklist -or $blocklist.VulnerableDriverBlocklistEnable -ne 1) {
        New-Item -Path $ciConfigKey -Force | Out-Null
        New-ItemProperty -Path $ciConfigKey -Name VulnerableDriverBlocklistEnable -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $ParametersKey -Name EnabledDriverBlocklist -Value 1 -PropertyType DWord -Force | Out-Null
        Write-Host "[+] Microsoft's vulnerable driver blocklist is on." -ForegroundColor Green
    }
    $build = [Environment]::OSVersion.Version.Build
    $lsa = (Get-ItemProperty -Path $lsaKey -Name RunAsPPL -ErrorAction SilentlyContinue)
    if ($build -ge 22621) {
        if (-not $lsa -or $lsa.RunAsPPL -eq 0) {
            New-ItemProperty -Path $lsaKey -Name RunAsPPL -Value 2 -PropertyType DWord -Force | Out-Null
            New-ItemProperty -Path $ParametersKey -Name EnabledLsaProtection -Value 1 -PropertyType DWord -Force | Out-Null
            Write-Host "[+] LSA protection is on from the next restart." -ForegroundColor Green
        }
    }
    elseif (-not $lsa -or $lsa.RunAsPPL -eq 0) {
        Write-Host "    LSA protection is off. On this Windows version it can only be turned on with a UEFI lock; see Microsoft's 'Configure added LSA protection' to do it by hand." -ForegroundColor Gray
    }
}

# Turns off only what Enable-SystemHardening turned on.
function Disable-SystemHardening([string]$ParametersKey) {
    $markers = Get-ItemProperty -Path $ParametersKey -ErrorAction SilentlyContinue
    if (-not $markers) {
        return
    }
    if ($markers.PSObject.Properties['EnabledDriverBlocklist']) {
        New-ItemProperty -Path $ciConfigKey -Name VulnerableDriverBlocklistEnable -Value 0 -PropertyType DWord -Force | Out-Null
    }
    if ($markers.PSObject.Properties['EnabledLsaProtection']) {
        Remove-ItemProperty -Path $lsaKey -Name RunAsPPL -ErrorAction SilentlyContinue
    }
}

function New-blackshardShortcut([string]$Path) {
    New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force | Out-Null
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($Path)
    $shortcut.TargetPath = $destinationUi
    $shortcut.WorkingDirectory = $agentDirectory
    $shortcut.Description = "blackshard antivirus"
    $shortcut.IconLocation = if (Test-Path -LiteralPath $destinationIcon -PathType Leaf) { "$destinationIcon,0" } else { "$destinationUi,0" }
    $shortcut.Save()
}

function Remove-blackshardInstallation {
    Write-Host "[*] Stopping blackshard protection service..." -ForegroundColor Cyan
    foreach ($serviceName in @($protectionServiceName, $legacyProtectionServiceName)) {
        Stop-blackshardServiceForReplacement -Name $serviceName
    }
    # Read before the service, and its Parameters key with the markers, is deleted.
    Disable-SystemHardening -ParametersKey "HKLM:\SYSTEM\CurrentControlSet\Services\$protectionServiceName\Parameters"

    # Writable now: the protection service stopped on purpose above, which lifts the driver's
    # registry protection.
    foreach ($safeBootRoot in $safeBootRoots) {
        foreach ($name in @($driverName, $protectionServiceName)) {
            Remove-Item -LiteralPath (Join-Path $safeBootRoot $name) -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    foreach ($registryView in @("32", "64")) {
        & reg.exe delete "HKLM\Software\Microsoft\AMSI\Providers\$amsiClsid" /f "/reg:$registryView" 2>$null | Out-Null
        & reg.exe delete "HKLM\Software\Classes\CLSID\$amsiClsid" /f "/reg:$registryView" 2>$null | Out-Null
    }
    Remove-ItemProperty -Path $runKey -Name $notificationRunValue -ErrorAction SilentlyContinue
    Get-Process -Name "blackshard-service" -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -and $_.Path.Equals($destinationService, [StringComparison]::OrdinalIgnoreCase) } |
        Stop-Process -Force -ErrorAction SilentlyContinue

    # The minifilter refuses to unload, so a loaded one is only marked for deletion here and its
    # file moved aside: it does not load at the next restart, and Windows removes both then.
    # Its registry key is writable now because the protection service stopped on purpose above.
    $driverStillLoaded = [bool](Test-blackshardFilterLoaded)
    & sc.exe delete $driverName 2>$null | Out-Host
    Start-Sleep -Seconds 1

    Remove-Item -LiteralPath $startMenuShortcut, $desktopShortcut -Force -ErrorAction SilentlyContinue

    Remove-FileNowOrAtRestart $destinationDriver
    # Only blackshard writes here (the directory is administrator-only), so everything in it goes.
    if (Test-Path -LiteralPath $agentDirectory -PathType Container) {
        foreach ($installedFile in @(Get-ChildItem -LiteralPath $agentDirectory -File -Force)) {
            Remove-FileNowOrAtRestart $installedFile.FullName
        }
        if (@(Get-ChildItem -LiteralPath $agentDirectory -Force).Count -eq 0) {
            Remove-Item -LiteralPath $agentDirectory -Force
        }
        else {
            # Only files moved aside remain. Windows deletes them at restart, then the directory.
            [void][blackshard.NativeFile]::MoveFileEx($agentDirectory, $null, 4)
        }
    }

    Write-Host "[+] blackshard was removed." -ForegroundColor Green
    if ($driverStillLoaded) {
        Write-Host "    The minifilter stays loaded until Windows restarts; restart to finish removing it." -ForegroundColor Yellow
    }
}

if ($Uninstall) {
    Remove-blackshardInstallation
    exit 0
}

if (-not [Environment]::Is64BitOperatingSystem) {
    throw "This build supports only 64-bit Windows."
}

$installDriver = -not $SkipDriver
if ($installDriver -and -not (Test-Path -LiteralPath $sourceDriver -PathType Leaf)) {
    Write-Warning "blackshard.sys was not found beside install.ps1; installing without the kernel minifilter."
    $installDriver = $false
}
foreach ($sourceArtifact in @(
    @{ Path = $sourceService; Name = "blackshard-service.exe" },
    @{ Path = $sourceUi; Name = "blackshard-ui.exe" },
    @{ Path = $sourceAmsiX64; Name = "blackshard-amsi-x64.dll" },
    @{ Path = $sourceAmsiX86; Name = "blackshard-amsi-x86.dll" }
)) {
    if (-not (Test-Path -LiteralPath $sourceArtifact.Path -PathType Leaf)) {
        throw "$($sourceArtifact.Name) was not found beside install.ps1. Run deploy.ps1 before copying dist to the VM."
    }
}

if ($installDriver) {
    $signature = Get-AuthenticodeSignature -LiteralPath $sourceDriver
    if ($signature.Status -ne "Valid" -and -not $AllowUnsigned) {
        # Windows would refuse to load it anyway, so fall back rather than abort. The agent is
        # still useful without the driver; it just cannot mediate file system operations.
        Write-Warning @"
blackshard.sys does not have a trusted signature (status: $($signature.Status)), so the kernel
minifilter will not be installed. blackshard will run with AMSI coverage for scripts and macros,
plus on-demand scanning and quarantine.
To use the minifilter, either install a properly signed driver, or on an isolated test VM run
enable-test-signing.ps1, reboot, and re-run install.ps1 with -AllowUnsigned.
"@
        $installDriver = $false
    }
    elseif ($signature.Status -ne "Valid") {
        Write-Warning "Installing an untrusted driver in test mode. Never do this on a production system."
    }
}

# The service only answers its own UI when both are Authenticode-signed, unless the installer
# records otherwise in the service's registry key (writable by administrators alone).
$unsignedComponents = $false
foreach ($sourceExecutable in @($sourceService, $sourceUi)) {
    $executableSignature = Get-AuthenticodeSignature -LiteralPath $sourceExecutable
    if ($executableSignature.Status -ne "Valid") {
        $unsignedComponents = $true
        Write-Warning "$([IO.Path]::GetFileName($sourceExecutable)) is not Authenticode-signed; this is a preview build."
    }
}

foreach ($serviceName in @($protectionServiceName, $legacyProtectionServiceName)) {
    Stop-blackshardServiceForReplacement -Name $serviceName
}
New-Item -ItemType Directory -Path $agentDirectory -Force | Out-Null
foreach ($component in @(
    @{ Source = $sourceService; Destination = $destinationService },
    @{ Source = $sourceUi; Destination = $destinationUi },
    @{ Source = $sourceAmsiX64; Destination = $destinationAmsiX64 },
    @{ Source = $sourceAmsiX86; Destination = $destinationAmsiX86 }
)) {
    # An upgrade finds the old AMSI provider loaded in running processes, and the UI may be open.
    Remove-FileNowOrAtRestart $component.Destination
    Copy-Item -LiteralPath $component.Source -Destination $component.Destination -Force
}
if (Test-Path -LiteralPath $sourceIcon -PathType Leaf) {
    Copy-Item -LiteralPath $sourceIcon -Destination $destinationIcon -Force
}

& icacls.exe $agentDirectory "/inheritance:e" `
    "/grant:r" "*S-1-5-18:(OI)(CI)(F)" `
    "/grant:r" "*S-1-5-32-544:(OI)(CI)(F)" `
    "/grant:r" "*S-1-5-32-545:(OI)(CI)(RX)" `
    "/grant:r" "*S-1-15-2-1:(OI)(CI)(RX)" `
    "/grant:r" "*S-1-15-2-2:(OI)(CI)(RX)" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Could not apply the protected Program Files ACL."
}

# ProgramData is writable by standard users, so the directory may already exist with an owner and
# access entries someone else chose. One that is a link, or that blackshard did not make, is moved
# aside first. Then take ownership, strip every explicit entry below it, and set the protected ACL
# that everything inside inherits.
Move-UntrustedDataDirectory $dataDirectory | Out-Null
New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
& icacls.exe $dataDirectory "/setowner" "*S-1-5-32-544" "/T" "/C" "/Q" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Could not take ownership of $dataDirectory."
}
& icacls.exe $dataDirectory "/reset" "/T" "/C" "/Q" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Could not reset the access entries under $dataDirectory."
}
& icacls.exe $dataDirectory "/inheritance:r" `
    "/grant:r" "*S-1-5-18:(OI)(CI)(F)" `
    "/grant:r" "*S-1-5-32-544:(OI)(CI)(F)" `
    "/grant:r" "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Host
if ($LASTEXITCODE -ne 0) {
    throw "Could not apply the protected ProgramData ACL."
}
foreach ($privateDirectoryName in @("ClamAV", "Keys", "Quarantine", "State", "Updates")) {
    $privateDirectory = Join-Path $dataDirectory $privateDirectoryName
    Remove-LinkInPlace $privateDirectory
    New-Item -ItemType Directory -Path $privateDirectory -Force | Out-Null
    & icacls.exe $privateDirectory "/inheritance:r" `
        "/grant:r" "*S-1-5-18:(OI)(CI)(F)" `
        "/grant:r" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Host
    if ($LASTEXITCODE -ne 0) {
        throw "Could not protect $privateDirectory."
    }
}

foreach ($provider in @(
    @{ View = "64"; Path = $destinationAmsiX64 },
    @{ View = "32"; Path = $destinationAmsiX86 }
)) {
    & reg.exe add "HKLM\Software\Classes\CLSID\$amsiClsid\InprocServer32" /ve /t REG_SZ /d $provider.Path /f "/reg:$($provider.View)" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not register the $($provider.View)-bit AMSI COM server." }
    & reg.exe add "HKLM\Software\Classes\CLSID\$amsiClsid\InprocServer32" /v ThreadingModel /t REG_SZ /d Both /f "/reg:$($provider.View)" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not configure the $($provider.View)-bit AMSI COM server." }
    & reg.exe add "HKLM\Software\Microsoft\AMSI\Providers\$amsiClsid" /ve /t REG_SZ /d "blackshard AMSI provider" /f "/reg:$($provider.View)" | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Could not register the $($provider.View)-bit AMSI provider." }
}

# Drivers since self-protection refuse to unload (`fltmc unload` and `sc stop` both fail), so an
# upgrade over one replaces the file in place and the new driver loads at the next restart. An
# older driver still unloads, and is then reinstalled from scratch as before.
$driverReplacedForRestart = $false
if ($installDriver -and (Test-blackshardFilterLoaded)) {
    & fltmc.exe unload $driverName 2>&1 | Out-Host
    if (Test-blackshardFilterLoaded) {
        Remove-FileNowOrAtRestart $destinationDriver
        Copy-Item -LiteralPath $sourceDriver -Destination $destinationDriver -Force
        $driverReplacedForRestart = $true
        Write-Host "[*] The running minifilter cannot be unloaded; the new one loads when Windows restarts." -ForegroundColor Yellow
    }
}

if ($installDriver -and -not $driverReplacedForRestart) {
    & sc.exe stop $driverName 2>$null | Out-Host
    & sc.exe delete $driverName 2>$null | Out-Host

    $waitLimit = 20
    for ($i = 0; $i -lt $waitLimit; $i++) {
        $query = & sc.exe query $driverName 2>&1
        if ($LASTEXITCODE -ne 0) {
            break
        }
        Start-Sleep -Milliseconds 500
    }
    if (Test-Path -LiteralPath $serviceRegistryPath) {
        Remove-Item -LiteralPath $serviceRegistryPath -Recurse -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
    }

    Copy-Item -LiteralPath $sourceDriver -Destination $destinationDriver -Force

    $createCmd = 'sc.exe create "{0}" type= filesys start= system error= normal binPath= "{1}" group= "FSFilter Anti-Virus" depend= FltMgr' -f $driverName, $destinationDriver
    $createOutput = & cmd.exe /c $createCmd 2>&1
    $createExitCode = $LASTEXITCODE
    $createOutput | Out-Host
    if ($createExitCode -ne 0) {
        throw "Could not create the blackshard driver service (sc.exe exit code $createExitCode)."
    }

    if (-not (Test-Path -LiteralPath $serviceRegistryPath)) {
        New-Item -Path $serviceRegistryPath -Force | Out-Null
    }

    $instanceLayouts = @(
        (Join-Path $serviceRegistryPath "Instances"),
        (Join-Path $serviceRegistryPath "Parameters\Instances")
    )
    foreach ($instancesPath in $instanceLayouts) {
        $instancePath = Join-Path $instancesPath "blackshard Instance"
        New-Item -Path $instancesPath -Force | Out-Null
        New-ItemProperty -Path $instancesPath -Name "DefaultInstance" -Value "blackshard Instance" -PropertyType String -Force | Out-Null
        New-Item -Path $instancePath -Force | Out-Null

        New-ItemProperty -Path $instancePath -Name "Altitude" -Value "320000.4242" -PropertyType String -Force | Out-Null
        New-ItemProperty -Path $instancePath -Name "Flags" -Value 0 -PropertyType DWord -Force | Out-Null
    }

    $parametersPath = Join-Path $serviceRegistryPath "Parameters"
    New-Item -Path $parametersPath -Force | Out-Null
    New-ItemProperty -Path $parametersPath -Name "DebugFlags" -Value 0 -PropertyType DWord -Force | Out-Null
    New-ItemProperty -Path $parametersPath -Name "SupportedFeatures" -Value 3 -PropertyType DWord -Force | Out-Null

    Write-Host "[*] Loading blackshard minifilter..." -ForegroundColor Cyan

    $registryDump = & reg.exe query "HKLM\System\CurrentControlSet\Services\$driverName" /s 2>&1
    $registryDump | Out-Host

    $loadOutput = & fltmc.exe load $driverName 2>&1
    $loadExitCode = $LASTEXITCODE
    $loadOutput | Out-Host
    if ($loadExitCode -ne 0) {
        $loadMessage = ($loadOutput | Out-String).Trim()
        $diagnostics = Get-DriverLoadDiagnostics
        $regDump = ($registryDump | Out-String).Trim()
        throw @"
The service was installed, but Windows refused to load the minifilter (fltmc exit code $loadExitCode).
fltmc output: $loadMessage
$diagnostics
Service registry state:
$regDump
"@
    }

    if (-not (Test-blackshardFilterLoaded)) {
        throw "fltmc reported success, but blackshard is absent from the loaded filter list."
    }
}
elseif (-not $installDriver) {
    Write-Host "[*] Skipping the kernel minifilter; blackshard will run with AMSI coverage." -ForegroundColor Yellow
}
Write-Host "[*] Installing blackshard protection service..." -ForegroundColor Cyan
$null = New-Service `
    -Name $protectionServiceName `
    -BinaryPathName $destinationService `
    -StartupType Automatic `
    -Description "blackshard real-time protection and quarantine service"

$serviceCommand = "`"$destinationService`" --service"
$serviceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$protectionServiceName"
Set-ItemProperty -Path $serviceKey -Name ImagePath -Value $serviceCommand -Type ExpandString
$serviceParameters = Join-Path $serviceKey "Parameters"
New-Item -Path $serviceParameters -Force | Out-Null
if ($unsignedComponents) {
    New-ItemProperty -Path $serviceParameters -Name AllowUnsignedComponents -Value 1 -PropertyType DWord -Force | Out-Null
}
else {
    Remove-ItemProperty -Path $serviceParameters -Name AllowUnsignedComponents -ErrorAction SilentlyContinue
}

if (-not $SkipSystemHardening) {
    Enable-SystemHardening -ParametersKey $serviceParameters
}

if ([string]::IsNullOrWhiteSpace($DefinitionMirror)) {
    Remove-ItemProperty -Path $serviceKey -Name Environment -ErrorAction SilentlyContinue
}
else {
    New-ItemProperty -Path $serviceKey -Name Environment -PropertyType MultiString `
        -Value @("BLACKSHARD_CLAMAV_MIRROR=$DefinitionMirror") -Force | Out-Null
}

& sc.exe failure $protectionServiceName "reset= 86400" "actions= restart/5000/restart/5000/restart/10000" | Out-Host

foreach ($safeBootRoot in $safeBootRoots) {
    New-Item -Path (Join-Path $safeBootRoot $protectionServiceName) -Value "Service" -Force | Out-Null
    if ($installDriver) {
        New-Item -Path (Join-Path $safeBootRoot $driverName) -Value "Driver" -Force | Out-Null
    }
}

# The notification helper pops up a warning when a threat is stopped. It starts at every sign-in,
# through the windowless UI program so no console flashes up. The driver guards this value while
# the service runs, so it is written before the service starts.
New-ItemProperty -Path $runKey -Name $notificationRunValue `
    -Value "`"$destinationUi`" --notification-agent" -PropertyType String -Force | Out-Null
Start-Service -Name $protectionServiceName

$serviceRunning = $false
for ($attempt = 0; $attempt -lt 20; $attempt++) {
    $query = & sc.exe query $protectionServiceName 2>&1
    if ($LASTEXITCODE -eq 0 -and (($query | Out-String) -match '(?im)STATE\s*:\s*4\s+RUNNING')) {
        $serviceRunning = $true
        break
    }
    Start-Sleep -Milliseconds 250
}
if (-not $serviceRunning) {
    throw "The blackshard protection service did not reach RUNNING state."
}

New-blackshardShortcut -Path $startMenuShortcut
New-blackshardShortcut -Path $desktopShortcut
Write-Host "[+] blackshard is in the Start menu and on the desktop." -ForegroundColor Green

if ($installDriver) {
    Write-Host "[+] blackshard minifilter and protection service are running." -ForegroundColor Green
    & fltmc.exe instances -f $driverName | Out-Host
    if ($driverReplacedForRestart) {
        Write-Host "    Restart Windows to load the new minifilter; until then the service may report a protocol mismatch." -ForegroundColor Yellow
    }
}
else {
    Write-Host "[+] blackshard protection service is running with AMSI coverage." -ForegroundColor Green
    Write-Host "    Real-time protection covers scripts and macros. Install the signed driver for file system coverage." -ForegroundColor Gray
}
