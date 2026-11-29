<#
.SYNOPSIS
  Checks that the gauntlet folder holds one whole, unopened zip for every family before the
  `ready` checkpoint is taken. Nothing is extracted or run.

.DESCRIPTION
  For each row of gauntlet-sources.csv (next to this script) it checks that exactly one
  NNN-Name.zip exists, that it is a complete zip (its central directory reads and lists at least
  one entry), and that manifest.csv records it under the same name. Anything else in the folder
  is listed too.
#>
param(
    [string]$Folder = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'gauntlet')
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$sources = Import-Csv -LiteralPath (Join-Path $PSScriptRoot 'gauntlet-sources.csv')
$manifestPath = Join-Path $Folder 'manifest.csv'
$manifest = @{}
if (Test-Path -LiteralPath $manifestPath) {
    foreach ($entry in Import-Csv -LiteralPath $manifestPath) {
        if ($manifest.ContainsKey([int]$entry.Number)) {
            Write-Host "[!] manifest.csv lists #$($entry.Number) more than once" -ForegroundColor Red
        }
        $manifest[[int]$entry.Number] = $entry
    }
} else {
    Write-Host "[!] no manifest.csv in $Folder" -ForegroundColor Red
}

$problems = New-Object System.Collections.Generic.List[string]
$expected = @{}
foreach ($row in $sources) {
    $number = [int]$row.Number
    $label = '{0:D3}-{1}' -f $number, ($row.Name -replace '[^A-Za-z0-9]+', '-').Trim('-')
    $expected["$label.zip"] = $true
    $found = @(Get-ChildItem -LiteralPath $Folder -File -Filter ('{0:D3}-*' -f $number))
    if ($found.Count -eq 0) { $problems.Add("#$number $($row.Name): no zip"); continue }
    if ($found.Count -gt 1) {
        $problems.Add("#$number $($row.Name): $($found.Count) files ($($found.Name -join ', '))")
        continue
    }
    $zip = $found[0]
    if ($zip.Name -ne "$label.zip") { $problems.Add("#${number}: named $($zip.Name), expected $label.zip") }

    try {
        $archive = [System.IO.Compression.ZipFile]::OpenRead($zip.FullName)
        try {
            if ($archive.Entries.Count -eq 0) { $problems.Add("#${number} $($zip.Name): empty zip") }
        } finally { $archive.Dispose() }
    } catch {
        $problems.Add("#${number} $($zip.Name): not a readable zip ($($_.Exception.Message))")
        continue
    }

    $record = $manifest[$number]
    if (-not $record) { $problems.Add("#${number} $($zip.Name): missing from manifest.csv"); continue }
    if ($record.Zip -ne $zip.Name) { $problems.Add("#${number}: manifest says $($record.Zip), folder has $($zip.Name)") }
}

foreach ($item in Get-ChildItem -LiteralPath $Folder -Force) {
    if ($item.Name -eq 'manifest.csv' -or $expected.ContainsKey($item.Name)) { continue }
    $problems.Add("unexpected item in the folder: $($item.Name)")
}

$zips = @(Get-ChildItem -LiteralPath $Folder -File -Filter '*.zip').Count
$size = (Get-ChildItem -LiteralPath $Folder -File | Measure-Object Length -Sum).Sum / 1MB
Write-Host ('{0} families expected, {1} zips, {2} manifest rows, {3:N1} MB' -f `
        $sources.Count, $zips, $manifest.Count, $size)
if ($problems.Count -eq 0) {
    Write-Host "GAUNTLET COMPLETE: all $($sources.Count) zips present and whole" -ForegroundColor Green
} else {
    $problems | ForEach-Object { Write-Host "[!] $_" -ForegroundColor Red }
    Write-Host "GAUNTLET INCOMPLETE: $($problems.Count) problem(s)" -ForegroundColor Red
}
