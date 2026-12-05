[CmdletBinding()]
param(
    [string]$Destination = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'gauntlet'),
    [string]$Sources = (Join-Path $PSScriptRoot 'gauntlet-sources.csv'),
    [int[]]$Only,
    [switch]$Force
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'

$api = 'https://mb-api.abuse.ch/api/v1/'
$mirrors = @{
    thezoo     = @{ Base = 'https://raw.githubusercontent.com/ytisf/theZoo/master/malware/Binaries/'; Password = 'infected' }
    endermanch = @{ Base = 'https://raw.githubusercontent.com/Endermanch/MalwareDatabase/master/'; Password = 'mysubsarethebest' }
}
$fileTypes = @('exe', 'dll', 'msi', 'sys', 'scr', 'vbs', 'js', 'hta', 'ps1', 'bat', 'cmd',
    'lnk', 'doc', 'docm', 'xls', 'xlsm', 'rtf', 'jar')

$script:headers = $null
function Get-BazaarHeaders {
    if (-not $script:headers) {
        $secure = Read-Host 'MalwareBazaar Auth-Key' -AsSecureString
        $key = [Runtime.InteropServices.Marshal]::PtrToStringBSTR(
            [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure))
        if ([string]::IsNullOrWhiteSpace($key)) { throw 'No Auth-Key was entered.' }
        $script:headers = @{ 'Auth-Key' = $key.Trim() }
    }
    $script:headers
}

function Invoke-Bazaar([hashtable]$Body) {
    $response = Invoke-RestMethod -Uri $api -Method Post -Headers (Get-BazaarHeaders) -Body $Body -UseBasicParsing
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

function Test-IsZip([string]$Path) {
    $head = New-Object byte[] 2
    $stream = [IO.File]::OpenRead($Path)
    try { $read = $stream.Read($head, 0, 2) } finally { $stream.Dispose() }
    $read -eq 2 -and $head[0] -eq 0x50 -and $head[1] -eq 0x4B
}

function Get-Text([string]$Uri) {
    $content = (Invoke-WebRequest -Uri $Uri -UseBasicParsing).Content
    if ($content -is [byte[]]) { $content = [Text.Encoding]::ASCII.GetString($content) }
    $content
}

function Get-FromMirror([string]$Mirror, [string]$Partial, [string]$Password) {
    $kind, $path = $Mirror -split ':', 2
    if (-not $path) { return "unknown mirror '$Mirror'" }
    if ($kind -eq 'manual') { return "download it by hand from $path and zip it as NNN-Name.zip" }
    if ($kind -eq 'url') {
        if ($path -notmatch '^https://') { return "only https:// links are used ('$path')" }
        $source = @{ Password = if ($Password) { $Password } else { '(none)' } }
        $zipUri = $path
    }
    elseif ($kind -eq 'thezoo') {
        $source = $mirrors.thezoo
        $folder = $source.Base + [Uri]::EscapeDataString($path) + '/'
        $zipUri = $folder + [Uri]::EscapeDataString($path) + '.zip'
    }
    elseif ($kind -eq 'endermanch') {
        $source = $mirrors.endermanch
        $zipUri = $source.Base + (($path -split '/' | ForEach-Object { [Uri]::EscapeDataString($_) }) -join '/')
    }
    else {
        return "unknown mirror '$Mirror'"
    }
    Invoke-WebRequest -Uri $zipUri -UseBasicParsing -OutFile $Partial
    if (-not (Test-IsZip $Partial)) { return "the mirror did not return a zip ($zipUri)" }
    $sha256 = (Get-FileHash -LiteralPath $Partial -Algorithm SHA256).Hash.ToLowerInvariant()

    $verified = ''
    if ($kind -eq 'thezoo') {
        foreach ($check in @(
            @{ Ext = '.sha256'; Algorithm = 'SHA256'; Digits = 64 },
            @{ Ext = '.sha'; Algorithm = 'SHA1'; Digits = 40 },
            @{ Ext = '.md5'; Algorithm = 'MD5'; Digits = 32 }
        )) {
            try { $text = Get-Text ($folder + [Uri]::EscapeDataString($path) + $check.Ext) } catch { continue }
            if ($text -notmatch '\.zip') { continue }
            if ($text -notmatch "(?<![0-9A-Fa-f])([0-9A-Fa-f]{$($check.Digits)})(?![0-9A-Fa-f])") { continue }
            $expected = $Matches[1]
            $actual = (Get-FileHash -LiteralPath $Partial -Algorithm $check.Algorithm).Hash
            if (-not $actual.Equals($expected, [StringComparison]::OrdinalIgnoreCase)) {
                return "the zip does not match theZoo's $($check.Ext) file"
            }
            $verified = $check.Ext
            break
        }
        if (-not $verified) {
            Write-Host "    theZoo has no hash of this zip, only of the sample inside it; downloaded over HTTPS unchecked" -ForegroundColor DarkYellow
        }
    }
    [pscustomobject]@{
        Source    = if ($kind -eq 'url') { $path } else { "$kind`:$path" }
        Password  = $source.Password
        Signature = ''
        FileName  = Split-Path -Leaf $path
        FileType  = 'zip'
        Sha256    = $sha256
        FirstSeen = ''
    }
}

function Get-FromBazaar([string[]]$Queries, [string]$Partial) {
    $sample = $null
    foreach ($query in $Queries) {
        $sample = Find-Sample $query
        if ($sample) { break }
    }
    if (-not $sample) { return "nothing found for $($Queries -join ', ')" }
    Invoke-WebRequest -Uri $api -Method Post -Headers (Get-BazaarHeaders) -UseBasicParsing -OutFile $Partial `
        -Body @{ query = 'get_file'; sha256_hash = $sample.sha256_hash }
    Start-Sleep -Milliseconds 500
    if (-not (Test-IsZip $Partial)) {
        return "download refused ($(Get-Content -LiteralPath $Partial -Raw -ErrorAction SilentlyContinue))"
    }
    [pscustomobject]@{
        Source    = 'malwarebazaar'
        Password  = 'infected'
        Signature = $sample.signature
        FileName  = $sample.file_name
        FileType  = $sample.file_type
        Sha256    = $sample.sha256_hash
        FirstSeen = $sample.first_seen
    }
}

New-Item -ItemType Directory -Path $Destination -Force | Out-Null
$manifestPath = Join-Path $Destination 'manifest.csv'
$columns = 'Number', 'Name', 'Source', 'Password', 'Signature', 'FileName', 'FileType', 'Sha256', 'FirstSeen', 'Zip'
$manifest = @{}
if (Test-Path -LiteralPath $manifestPath) {
    foreach ($entry in Import-Csv -LiteralPath $manifestPath) {
        $record = [ordered]@{}
        foreach ($column in $columns) {
            $record[$column] = if ($entry.PSObject.Properties[$column]) { $entry.$column } else { '' }
        }
        if (-not $record.Source) { $record.Source = 'malwarebazaar'; $record.Password = 'infected' }
        $manifest[[int]$entry.Number] = [pscustomobject]$record
    }
}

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
    $mirror = if ($row.PSObject.Properties['Mirror']) { $row.Mirror } else { '' }
    $queries = @($row.Queries -split '\|' | Where-Object { $_ })
    if (-not $mirror -and -not $queries) {
        $missing.Add("#$($row.Number) $($row.Name): no known source")
        continue
    }

    Write-Host "[*] $label ..." -ForegroundColor DarkGray
    $partial = "$target.part"
    $password = if ($row.PSObject.Properties['Password']) { $row.Password } else { '' }
    $result = if ($mirror) { Get-FromMirror $mirror $partial $password } else { Get-FromBazaar $queries $partial }
    if ($result -is [string]) {
        Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
        $missing.Add("#$($row.Number) $($row.Name): $result")
        continue
    }
    Move-Item -LiteralPath $partial -Destination $target -Force
    $record = [ordered]@{ Number = $row.Number; Name = $row.Name }
    foreach ($property in $result.PSObject.Properties) { $record[$property.Name] = $property.Value }
    $record.Zip = Split-Path -Leaf $target
    $manifest[[int]$row.Number] = [pscustomobject]$record
    $manifest.GetEnumerator() | Sort-Object Name | ForEach-Object { $_.Value } |
        Select-Object $columns | Export-Csv -LiteralPath $manifestPath -NoTypeInformation
    $downloaded++
    Write-Host ("[+] {0}  {1} ({2}, {3})" -f $label, $result.FileName, $result.Source, $result.FileType)
}

Write-Host ''
Write-Host "[+] $downloaded downloaded, $kept already there, $($missing.Count) not found. Folder: $Destination" -ForegroundColor Green
Write-Host '    Zip passwords are in manifest.csv (mostly infected; mysubsarethebest for Endermanch).' -ForegroundColor Yellow
Write-Host '    Do not unzip until the VM is isolated.' -ForegroundColor Yellow
if ($missing.Count) {
    Write-Host ''
    Write-Host 'Not found; get these by hand:' -ForegroundColor Yellow
    $missing | ForEach-Object { Write-Host "    $_" }
}
