param(
    [Parameter(Mandatory)][string]$Old,
    [Parameter(Mandatory)][string]$New,
    [Parameter(Mandatory)][string]$Work,
    [Parameter(Mandatory)][string]$Db,
    [string[]]$Corpora = @('corpus', 'fpcorpus', 'fpcorpus2', 'htmlcorpus', 'mailcorpus', 'pdfcorpus', 'zipcorpus', 'bigcorpus'),
    [string]$OutName = 'verify'
)
$out = Join-Path $Work $OutName
New-Item -ItemType Directory -Force $out | Out-Null
$key = { param($r) "$($r.path)|$($r.verdict)|$($r.threat_name)|$($r.risk_score)|$($r.confidence)" }
foreach ($corpus in $Corpora) {
    if (-not (Test-Path (Join-Path $Work $corpus))) { "${corpus}: missing, skipped"; continue }
    foreach ($pair in @(@('old', $Old), @('new', $New))) {
        $tag = "$corpus-$($pair[0])"
        & "$PSScriptRoot\measure.ps1" -Exe $pair[1] -Corpus (Join-Path $Work $corpus) -Out "$out\$tag.json" -Db $Db
        $j = Get-Content "$out\$tag.json" -Raw | ConvertFrom-Json
        "{0}: files {1} clean {2} suspicious {3} malicious {4} errors {5} | {6:N1} MiB/s p50 {7:N0} ms p99 {8:N0} ms" -f $tag, $j.files, $j.clean, $j.suspicious, $j.malicious, $j.errors, $j.throughput_mib_per_second, ($j.latency_p50_micros / 1000), ($j.latency_p99_micros / 1000)
    }
    $a = Get-Content "$out\$corpus-old.json" -Raw | ConvertFrom-Json
    $b = Get-Content "$out\$corpus-new.json" -Raw | ConvertFrom-Json
    $diff = @(Compare-Object ($a.results | ForEach-Object { & $key $_ } | Sort-Object) ($b.results | ForEach-Object { & $key $_ } | Sort-Object))
    "$corpus verdict differences: $($diff.Count)"
    $diff | Select-Object -First 20 | ForEach-Object { "  $($_.SideIndicator) $($_.InputObject)" }
}
