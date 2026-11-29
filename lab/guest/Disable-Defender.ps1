#Requires -RunAsAdministrator
<#
  Inside the VM only. Turns every Microsoft Defender Antivirus feature off so blackshard is the
  one acting on camera, and makes sure no sample is uploaded to Microsoft: real-time, behavior,
  download, script and network scanning, cloud protection and sample submission, PUA blocking,
  network protection, controlled folder access, scheduled scans and SmartScreen.
  First turn OFF "Tamper Protection" in Windows Security > Virus & threat protection settings,
  or Windows silently ignores all of this.

  The Defender service itself cannot be stopped from a running Windows. Its engine is left with
  nothing to do: every drive is excluded, so even a manual or scheduled scan skips the samples.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ((Get-MpComputerStatus).IsTamperProtected) {
    throw 'Tamper Protection is still on. Turn it off in Windows Security, then run this again.'
}

$drives = @(Get-PSDrive -PSProvider FileSystem | ForEach-Object { $_.Root })
Set-MpPreference `
    -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true -DisableIOAVProtection $true `
    -DisableScriptScanning $true -DisableIntrusionPreventionSystem $true `
    -DisableBlockAtFirstSeen $true -MAPSReporting 0 -SubmitSamplesConsent 2 -CloudBlockLevel 0 `
    -PUAProtection 0 -EnableNetworkProtection 0 -EnableControlledFolderAccess 0 `
    -DisableArchiveScanning $true -DisableEmailScanning $true -DisableRemovableDriveScanning $true `
    -DisableScanningNetworkFiles $true -DisableScanningMappedNetworkDrivesForFullScan $true `
    -DisableCatchupFullScan $true -DisableCatchupQuickScan $true -ScanScheduleDay 8 `
    -RemediationScheduleDay 8 -SignatureScheduleDay 8 `
    -ExclusionPath $drives

# Policies make it survive restarts and checkpoint reverts.
$root = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
$values = @{
    $root                        = @{ DisableAntiSpyware = 1; DisableAntiVirus = 1; ServiceKeepAlive = 0; PUAProtection = 0 }
    "$root\Real-Time Protection" = @{ DisableRealtimeMonitoring = 1; DisableBehaviorMonitoring = 1; DisableIOAVProtection = 1; DisableScriptScanning = 1; DisableOnAccessProtection = 1; DisableScanOnRealtimeEnable = 1 }
    "$root\Spynet"               = @{ SpynetReporting = 0; SubmitSamplesConsent = 2; DisableBlockAtFirstSeen = 1 }
    "$root\Scan"                 = @{ DisableArchiveScanning = 1; DisableEmailScanning = 1; DisableRemovableDriveScanning = 1; DisableScanningNetworkFiles = 1; ScheduleDay = 8 }
    "$root\MpEngine"             = @{ MpEnablePus = 0; MpCloudBlockLevel = 0 }
    "$root\Windows Defender Exploit Guard\Network Protection" = @{ EnableNetworkProtection = 0 }
    "$root\Windows Defender Exploit Guard\Controlled Folder Access" = @{ EnableControlledFolderAccess = 0 }
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' = @{ EnableSmartScreen = 0 }
    'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\Notifications' = @{ DisableNotifications = 1 }
}
foreach ($key in $values.Keys) {
    New-Item -Path $key -Force | Out-Null
    foreach ($name in $values[$key].Keys) { Set-ItemProperty -Path $key -Name $name -Value $values[$key][$name] -Type DWord }
}
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' -Name SmartScreenEnabled -Value Off

# Defender's own scheduled scans, cache maintenance, cleanup and verification.
Get-ScheduledTask -TaskPath '\Microsoft\Windows\Windows Defender\' -ErrorAction SilentlyContinue |
    Disable-ScheduledTask | Out-Null

$status = Get-MpComputerStatus
$preferences = Get-MpPreference
Write-Host '[+] Defender is off:' -ForegroundColor Green
[pscustomobject]@{
    RealTime          = $status.RealTimeProtectionEnabled
    Behavior          = $status.BehaviorMonitorEnabled
    Downloads         = $status.IoavProtectionEnabled
    OnAccess          = $status.OnAccessProtectionEnabled
    Network           = $status.NISEnabled
    Cloud             = $preferences.MAPSReporting
    SampleSubmission  = $preferences.SubmitSamplesConsent
    PUA               = $preferences.PUAProtection
    ExcludedDrives    = ($preferences.ExclusionPath -join ' ')
    ScheduledTasksOff = @(Get-ScheduledTask -TaskPath '\Microsoft\Windows\Windows Defender\' -ErrorAction SilentlyContinue | Where-Object State -ne 'Disabled').Count -eq 0
} | Format-List
