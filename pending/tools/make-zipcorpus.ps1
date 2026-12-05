param([Parameter(Mandatory)][string]$Dest)
$out = $Dest
New-Item -ItemType Directory -Force $out | Out-Null
$roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, "$env:USERPROFILE\.nuget\packages", "$env:USERPROFILE\.gradle\caches", "$env:USERPROFILE\.m2\repository", "$env:LOCALAPPDATA\Programs") | Where-Object { $_ -and (Test-Path $_) }
$extensions = @(".zip", ".jar", ".docx", ".xlsx", ".pptx", ".dotx", ".nupkg", ".vsix", ".whl", ".apk", ".aar", ".xpi", ".egg", ".msix", ".appx", ".war", ".dotm", ".xlsm", ".odt")
$found = foreach ($root in $roots) {
    Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $extensions -contains $_.Extension.ToLowerInvariant() -and $_.Length -le 64MB -and $_.Length -gt 0 }
}
$found = @($found | Sort-Object FullName)
"candidates: $($found.Count)"
$chosen = @()
foreach ($group in ($found | Group-Object { $_.Extension.ToLowerInvariant() })) {
    $items = @($group.Group)
    $step = [Math]::Max(1, [Math]::Floor($items.Count / 150))
    for ($i = 0; $i -lt $items.Count; $i += $step) { $chosen += $items[$i] }
}
$index = 0
$bytes = 0
foreach ($file in $chosen) {
    if ($bytes -gt 1500MB) { break }
    $index++
    Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $out ("{0:d4}_{1}" -f $index, $file.Name)) -ErrorAction SilentlyContinue
    $bytes += $file.Length
}
"copied: $index files, $([Math]::Round($bytes / 1MB)) MiB"
Get-ChildItem $out -File | Group-Object Extension | Sort-Object Count -Descending | ForEach-Object { "{0} {1}" -f $_.Count, $_.Name }
