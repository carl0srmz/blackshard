#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$OutputPath = (Join-Path $PSScriptRoot '..\assets\anchor-bigrams.bin'),
    [long]$MaxBinaryBytes = 160MB,
    [long]$MaxTextBytes = 24MB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.IO;
public static class BigramCounter {
    public static readonly long[] Pairs = new long[65536];
    public static readonly long[] Rows = new long[256];
    public static long Add(string path, long budget) {
        byte[] bytes;
        try { bytes = File.ReadAllBytes(path); } catch { return 0; }
        int length = (int)Math.Min(bytes.LongLength, budget);
        for (int i = 1; i < length; i++) {
            Pairs[(bytes[i - 1] << 8) | bytes[i]]++;
            Rows[bytes[i - 1]]++;
        }
        return length;
    }
}
'@

$system32 = Join-Path $env:SystemRoot 'System32'
function Add-Sample([string[]]$Patterns, [long]$Budget, [int]$Every) {
    $files = Get-ChildItem -Path $system32 -File -Include $Patterns -Recurse -Depth 2 `
        -ErrorAction SilentlyContinue | Sort-Object FullName
    $used = 0L
    $count = 0
    for ($index = 0; $index -lt $files.Count -and $used -lt $Budget; $index += $Every) {
        $file = $files[$index]
        if ($file.Length -gt 8MB) { continue }
        $used += [BigramCounter]::Add($file.FullName, $Budget - $used)
        $count++
    }
    [pscustomobject]@{ Files = $count; Bytes = $used }
}

$binaries = Add-Sample @('*.dll', '*.exe', '*.sys') $MaxBinaryBytes 7
$texts = Add-Sample @('*.ps1', '*.psm1', '*.psd1', '*.xml', '*.inf', '*.js', '*.vbs', '*.txt') $MaxTextBytes 3

$table = New-Object byte[] 65536
for ($previous = 0; $previous -lt 256; $previous++) {
    $row = [BigramCounter]::Rows[$previous]
    for ($next = 0; $next -lt 256; $next++) {
        $count = [BigramCounter]::Pairs[($previous -shl 8) -bor $next]
        $probability = ($count + 0.5) / ($row + 128.0)
        $bits = -[Math]::Log($probability, 2)
        $table[($previous -shl 8) -bor $next] = [byte][Math]::Min(255, [Math]::Round($bits * 16))
    }
}
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
[IO.File]::WriteAllBytes($OutputPath, $table)
"Counted {0} binaries ({1:N1} MiB) and {2} text files ({3:N1} MiB) into {4}" -f `
    $binaries.Files, ($binaries.Bytes / 1MB), $texts.Files, ($texts.Bytes / 1MB), $OutputPath
