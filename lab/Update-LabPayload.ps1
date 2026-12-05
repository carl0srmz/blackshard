#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][string]$DistPath)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabCommon.psm1') -Force
Assert-LabAdmin
Assert-LabHyperV
$c = Get-LabConfig

$slot = @{ VMName = $c.VmName; ControllerNumber = 1; ControllerLocation = 1 }
if (-not (Get-VMDvdDrive @slot -ErrorAction SilentlyContinue)) { throw 'The payload DVD drive (IDE 1:1) is missing from the VM.' }
Set-VMDvdDrive @slot -Path $null
$iso = New-LabPayload -DistPath $DistPath
for ($attempt = 1; ; $attempt++) {
    try {
        Set-VMDvdDrive @slot -Path $iso -ErrorAction Stop
        break
    }
    catch {
        if ($attempt -ge 15) { throw }
        Start-Sleep -Seconds 2
    }
}
Write-Host "[+] New payload inserted: $iso" -ForegroundColor Green
