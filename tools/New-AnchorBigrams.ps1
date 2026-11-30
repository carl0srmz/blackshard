#Requires -Version 5.1

<#
.SYNOPSIS
Builds assets/anchor-bigrams.bin: how surprising each byte is after each other byte in the files
real-time protection sees most, so signature anchors can be chosen by measurement.

.DESCRIPTION
The body-signature matcher finds each signature by one short run of its bytes, its anchor, and
checks the whole signature wherever the anchor turns up. An anchor that is common in ordinary files
costs a full check every time. The old guess at "rare" bytes picked words like "Windows" in UTF-16,
which is in every program's version information: one such anchor stood in front of 1,209
signatures and was found 6,884 times in a 212 MB corpus.

This counts byte pairs in a fixed sample of the machine's own System32 programs, libraries and
text files, and writes, for every pair (previous, next), the surprisal of `next` after `previous`:
-log2 of its probability, times 16, capped at 255, as one byte. 65,536 bytes in all, row-major by
the previous byte. The sample is chosen by name order, so the same Windows image gives the same
table.
#>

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
        # Half a count of smoothing, so a pair never seen is rare but not infinitely so.
        $probability = ($count + 0.5) / ($row + 128.0)
        $bits = -[Math]::Log($probability, 2)
        $table[($previous -shl 8) -bor $next] = [byte][Math]::Min(255, [Math]::Round($bits * 16))
    }
}
$OutputPath = [IO.Path]::GetFullPath($OutputPath)
[IO.File]::WriteAllBytes($OutputPath, $table)
"Counted {0} binaries ({1:N1} MiB) and {2} text files ({3:N1} MiB) into {4}" -f `
    $binaries.Files, ($binaries.Bytes / 1MB), $texts.Files, ($texts.Bytes / 1MB), $OutputPath
