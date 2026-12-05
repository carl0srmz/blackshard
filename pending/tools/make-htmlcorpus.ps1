param([string]$Dest)
New-Item -ItemType Directory -Force $Dest | Out-Null
$roots = @('C:\Program Files', 'C:\Program Files (x86)', 'C:\Windows\Web', 'C:\Windows\Help', 'C:\Windows\System32', 'C:\Windows\SysWOW64', 'C:\Windows\diagnostics', 'C:\Windows\WinSxS')
$patterns = @('*.htm', '*.html', '*.xhtml', '*.hta', '*.mht', '*.mhtml', '*.eml', '*.svg', '*.xml', '*.js')
$n = 0; $total = 0
foreach ($root in $roots) {
  $extensions = @('.htm', '.html', '.xhtml', '.hta', '.mht', '.mhtml', '.eml', '.svg', '.xml', '.js', '.css', '.txt')
  $files = @(Get-ChildItem -LiteralPath $root -File -Recurse -Depth 8 -Force -ErrorAction SilentlyContinue |
    Where-Object { $_.Length -gt 0 -and $_.Length -le 10MB -and ($extensions -contains $_.Extension.ToLowerInvariant()) })
  $picked = @($files | Get-Random -Count ([Math]::Min(1500, $files.Count)) -SetSeed 4321)
  "$root : $($files.Count) candidates, picked $($picked.Count)"
  $tag = $root.Replace(':', '').Replace('\', '_').Replace(' ', '_').Replace('(', '').Replace(')', '')
  foreach ($f in $picked) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\').Replace('\', '__')
    if ($rel.Length -gt 150) { $rel = $rel.Substring($rel.Length - 150) }
    try {
      Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $Dest ("{0}__{1}" -f $tag, $rel)) -ErrorAction Stop
      $n++; $total += $f.Length
    } catch {}
  }
}
"copied $n files, {0:N0} MB" -f ($total / 1MB)
