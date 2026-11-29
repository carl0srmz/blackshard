<#
  Inside the filming VM only, while it is on the Online network and before the 'ready'
  checkpoint. Fetches one sample of each family in GAUNTLET.md from MalwareBazaar, as the
  password-protected zips MalwareBazaar serves (password: infected), into one folder.

  Nothing is extracted. blackshard and Defender cannot read inside an encrypted zip, so the
  samples stay inert until you unzip one for its episode.

  MalwareBazaar's API needs a free account's Auth-Key (bazaar.abuse.ch, "API key" on your
  account page). You are asked for it when the script starts; it is not saved anywhere.

  Each family is looked up by the names in gauntlet-sources.csv, first as a MalwareBazaar
  signature, then as a tag, and the newest Windows file is taken. Families with nothing found are
  listed at the end with where else GAUNTLET.md says to look. Run it again to retry those; files
  already downloaded are kept. MalwareBazaar limits downloads per day; if it starts refusing,
  run it again the next day and it picks up where it stopped.

  A sample found by tag rather than signature is only what its uploader called it. Check each
  one with --evaluate-corpus (FILMING.md step 3) before planning an episode around it.
#>
[CmdletBinding()]
param(
    [string]$Destination = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'gauntlet'),
    [string]$Sources = (Join-Path $PSScriptRoot 'gauntlet-sources.csv'),
    # Only these gauntlet numbers, e.g. -Only 1,28,99.
    [int[]]$Only,
    # Download again even if the zip is already there.
    [switch]$Force
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

$api = 'https://mb-api.abuse.ch/api/v1/'
# Windows files, in the order a family's sample is preferred. MalwareBazaar also holds Android and
# Linux samples under some of the same names (Hydra, for one), which are no use here. Archives are
# left out: a zip tagged with a family's name held a GitHub website for Monoxide and an Android
# config for Hydra.
$fileTypes = @('exe', 'dll', 'msi', 'sys', 'scr', 'vbs', 'js', 'hta', 'ps1', 'bat', 'cmd',
    'lnk', 'doc', 'docm', 'xls', 'xlsm', 'rtf', 'jar')

$secure = Read-Host 'MalwareBazaar Auth-Key' -AsSecureString
$key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
    [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
if ([string]::IsNullOrWhiteSpace($key)) { throw 'No Auth-Key was entered.' }
$headers = @{ 'Auth-Key' = $key.Trim() }

function Invoke-Bazaar([hashtable]$Body) {
    $response = Invoke-RestMethod -Uri $api -Method Post -Headers $headers -Body $Body -UseBasicParsing
    if ($response.query_status -in 'no_api_key', 'user_blacklisted', 'unknown_auth_key', 'illegal_auth_key') {
        throw "MalwareBazaar refused the Auth-Key ($($response.query_status))."
    }
    $response
}

function Find-Sample([string]$Name) {
    $lookups = @(
        @{ query = 'get_siginfo'; signature = $Name; limit = 100 },
        @{ query = 'get_taginfo'; tag = $Name; limit = 100 }
    )
    # Uploaders mostly tag in lower case.
    if ($Name -cne $Name.ToLowerInvariant()) {
        $lookups += @{ query = 'get_taginfo'; tag = $Name.ToLowerInvariant(); limit = 100 }
    }
    foreach ($lookup in $lookups) {
        $response = Invoke-Bazaar $lookup
        Start-Sleep -Milliseconds 500
        if ($response.query_status -ne 'ok' -or -not $response.data) { continue }
        foreach ($type in $fileTypes) {
            $match = @($response.data | Where-Object { $_.file_type -eq $type }) | Select-Object -First 1
            if ($match) { return $match }
        }
    }
    $null
}

New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$manifest = Join-Path $Destination 'manifest.csv'
$rows = Import-Csv -LiteralPath $Sources
if ($Only) { $rows = @($rows | Where-Object { [int]$_.Number -in $Only }) }

$downloaded = 0
$kept = 0
$missing = New-Object Collections.Generic.List[string]
foreach ($row in $rows) {
    $label = '{0:D3}-{1}' -f [int]$row.Number, ($row.Name -replace '[^A-Za-z0-9]+', '-').Trim('-')
    $target = Join-Path $Destination "$label.zip"
    if ((Test-Path -LiteralPath $target) -and -not $Force) {
        $kept++
        continue
    }
    $queries = @($row.Queries -split '\|' | Where-Object { $_ })
    if (-not $queries) {
        $missing.Add("#$($row.Number) $($row.Name): not on MalwareBazaar; see GAUNTLET.md")
        continue
    }

    # Each family can take several lookups; without this a long run looks frozen.
    Write-Host "[*] $label ..." -ForegroundColor DarkGray
    $sample = $null
    foreach ($query in $queries) {
        $sample = Find-Sample $query
        if ($sample) { break }
    }
    if (-not $sample) {
        $missing.Add("#$($row.Number) $($row.Name): nothing found for $($queries -join ', ')")
        continue
    }

    $partial = "$target.part"
    Invoke-WebRequest -Uri $api -Method Post -Headers $headers -UseBasicParsing -OutFile $partial `
        -Body @{ query = 'get_file'; sha256_hash = $sample.sha256_hash }
    Start-Sleep -Milliseconds 500
    $head = New-Object byte[] 2
    $stream = [IO.File]::OpenRead($partial)
    try { $read = $stream.Read($head, 0, 2) } finally { $stream.Dispose() }
    if ($read -lt 2 -or $head[0] -ne 0x50 -or $head[1] -ne 0x4B) {
        # An error comes back as JSON instead of a zip.
        $reason = (Get-Content -LiteralPath $partial -Raw -ErrorAction SilentlyContinue)
        Remove-Item -LiteralPath $partial -Force
        $missing.Add("#$($row.Number) $($row.Name): download refused ($reason)")
        continue
    }
    Move-Item -LiteralPath $partial -Destination $target -Force
    [pscustomobject]@{
        Number    = $row.Number
        Name      = $row.Name
        Signature = $sample.signature
        FileName  = $sample.file_name
        FileType  = $sample.file_type
        Sha256    = $sample.sha256_hash
        FirstSeen = $sample.first_seen
        Zip       = Split-Path -Leaf $target
    } | Export-Csv -LiteralPath $manifest -NoTypeInformation -Append
    $downloaded++
    Write-Host ("[+] {0}  {1} ({2}, {3})" -f $label, $sample.file_name, $sample.file_type, $sample.signature)
}

Write-Host ''
Write-Host "[+] $downloaded downloaded, $kept already there, $($missing.Count) not found. Folder: $Destination" -ForegroundColor Green
Write-Host '    Zip password: infected. Do not unzip until the VM is isolated.' -ForegroundColor Yellow
if ($missing.Count) {
    Write-Host ''
    Write-Host 'Not found on MalwareBazaar; get these by hand (sources are in GAUNTLET.md):' -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "    $_" }
}
