#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$WindowsIso,
    [string]$RepoPath,
    [switch]$Build,
    [string]$DistPath,
    [string]$Edition = 'Windows 10 Pro'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$feature = Get-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All
if ($feature.State -ne 'Enabled' -or -not (Get-Command Get-VM -ErrorAction SilentlyContinue)) {
    & (Join-Path $PSScriptRoot 'Enable-HyperV.ps1')
    Write-Host ''
    Write-Host '[!] Restart Windows, then run exactly the same command again to continue.' -ForegroundColor Yellow
    return
}

Import-Module (Join-Path $PSScriptRoot 'LabCommon.psm1') -Force
$c = Get-LabConfig

if (-not $RepoPath -and -not $DistPath -and (Test-Path -LiteralPath (Join-Path (Split-Path $PSScriptRoot -Parent) 'deploy.ps1'))) {
    $RepoPath = Split-Path $PSScriptRoot -Parent
}
if ($RepoPath) {
    $RepoPath = (Resolve-Path -LiteralPath $RepoPath).Path
    if ($Build) {
        Write-Host "[*] Building blackshard in $RepoPath (deploy.ps1)..." -ForegroundColor Cyan
        Push-Location $RepoPath
        try {
            & rustup toolchain install
            & (Join-Path $RepoPath 'deploy.ps1')
            if ($LASTEXITCODE) { throw "deploy.ps1 failed with exit code $LASTEXITCODE." }
        }
        finally { Pop-Location }
    }
    $repoDist = Join-Path $RepoPath 'dist'
    if (-not $DistPath) {
        if (Test-Path -LiteralPath $repoDist) { $DistPath = $repoDist }
        else { Write-Host "    No dist\ in $RepoPath yet: the VM is set up without blackshard. Add it later with Update-LabPayload.ps1." }
    }
}
if ($DistPath -and -not (Test-Path -LiteralPath $DistPath)) {
    throw "$DistPath does not exist. Build first (-Build) or leave dist out and add it later with Update-LabPayload.ps1."
}

if (Get-VM -Name $c.VmName -ErrorAction SilentlyContinue) {
    Write-Host "[+] $($c.VmName) already exists." -ForegroundColor Green
    if ($DistPath) { & (Join-Path $PSScriptRoot 'Update-LabPayload.ps1') -DistPath $DistPath }
    & (Join-Path $PSScriptRoot 'Set-LabNetwork.ps1')
    return
}
$params = @{ WindowsIso = $WindowsIso; Edition = $Edition }
if ($DistPath) { $params.DistPath = $DistPath }
& (Join-Path $PSScriptRoot 'New-BlackshardLab.ps1') @params
