param([string]$Exe, [string]$Corpus, [string]$Out, [string]$Db)
$sw = [Diagnostics.Stopwatch]::StartNew()
$p = Start-Process -FilePath $Exe -ArgumentList @('--evaluate-corpus', "`"$Corpus`"", "`"$Out`"", "`"$Db`"") -PassThru -NoNewWindow -RedirectStandardOutput "$Out.stdout" -RedirectStandardError "$Out.stderr"
$peak = 0; $final = 0
while (-not $p.HasExited) {
    try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 }; $final = $p.WorkingSet64 } catch {}
    Start-Sleep -Milliseconds 100
}
$sw.Stop()
"{0}: wall {1:N1}s peak {2:N0} MB last {3:N0} MB exit {4}" -f (Split-Path $Exe -Leaf), $sw.Elapsed.TotalSeconds, ($peak/1MB), ($final/1MB), $p.ExitCode
