param([string]$Dest)
New-Item -ItemType Directory -Force $Dest | Out-Null
$sources = @(
  @('C:\Windows\System32', 2, 2200),
  @('C:\Windows\SysWOW64', 1, 900),
  @('C:\Program Files', 6, 2600),
  @('C:\Program Files (x86)', 6, 1300),
  @('C:\Windows\Microsoft.NET', 4, 300),
  @('C:\Windows\INF', 1, 150),
  @('C:\Windows\Fonts', 1, 80),
  @('C:\Windows\Web', 3, 60),
  @('C:\Windows\diagnostics', 5, 200)
)
$maxSize = 120MB
$total = 0; $n = 0
foreach ($s in $sources) {
  $root = $s[0]; $depth = $s[1]; $want = $s[2]
  $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth $depth -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 0 -and $_.Length -le $maxSize -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) })
  $picked = @($files | Get-Random -Count ([Math]::Min($want, $files.Count)) -SetSeed 1234)
  "$root : $($files.Count) candidates, picked $($picked.Count)"
  $tag = $root.Replace(':', '').Replace('\', '_').Replace(' ', '_').Replace('(', '').Replace(')', '')
  foreach ($f in $picked) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\').Replace('\', '__')
    if ($rel.Length -gt 150) { $rel = $rel.Substring($rel.Length - 150) }
    $target = Join-Path $Dest ("{0}__{1}" -f $tag, $rel)
    try {
      Copy-Item -LiteralPath $f.FullName -Destination $target -ErrorAction Stop
      $total += $f.Length; $n++
    } catch {}
  }
}
"copied $n files, {0:N0} MB" -f ($total / 1MB)
