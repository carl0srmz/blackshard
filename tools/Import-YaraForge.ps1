#Requires -Version 5.1

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$BaseBundlePath,
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,
    [ValidateSet('core', 'extended', 'full')]
    [string]$Tier = 'core',
    [string]$Tag,
    [string]$Namespace = 'yara_forge',
    [string]$BundleId = ('yara-forge-' + [DateTimeOffset]::UtcNow.ToString('yyyyMMddHHmm')),
    [string]$ExcludeLicensePattern,
    [Parameter(Mandatory = $true)]
    [switch]$AcceptReviewedSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $AcceptReviewedSource) {
    throw 'Review the YARA-Forge package licences and false-positive posture before importing.'
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$repository = 'YARAHQ/yara-forge'
$headers = @{ 'User-Agent' = 'blackshard-yara-forge-importer' }

function Remove-RulesByLicense {
    param(
        [Parameter(Mandatory)][string]$InputPath,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$Pattern
    )

    $writer = [IO.StreamWriter]::new($OutputPath, $false, [Text.UTF8Encoding]::new($false))
    $dropped = 0
    try {
        $buffer = [Collections.Generic.List[string]]::new()
        $depth = 0
        $inRule = $false
        $matched = $false

        foreach ($line in [IO.File]::ReadLines($InputPath)) {
            if (-not $inRule) {
                if ($line -match '^rule\s') {
                    $inRule = $true
                    $matched = $false
                    $buffer.Clear()
                }
                else {
                    $writer.WriteLine($line)
                    continue
                }
            }

            $buffer.Add($line)
            if ($line -match '^\s+license\s*=\s*"(.+)"' -and $Matches[1] -match $Pattern) {
                $matched = $true
            }

            $depth += ([regex]::Matches($line, '{')).Count
            $depth -= ([regex]::Matches($line, '}')).Count

            if ($depth -le 0) {
                if ($matched) { $dropped++ } else { $buffer | ForEach-Object { $writer.WriteLine($_) } }
                $inRule = $false
                $depth = 0
            }
        }
    }
    finally {
        $writer.Dispose()
    }
    return $dropped
}

if (-not $Tag) {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repository/releases/latest" -Headers $headers
    $Tag = $release.tag_name
    Write-Host "[*] Latest YARA-Forge release is $Tag"
}
if ($Tag -notmatch '^[A-Za-z0-9._-]{1,64}$') {
    throw "Refusing an implausible release tag: $Tag"
}

$assetName = "yara-forge-rules-$Tier.zip"
$assetUrl = "https://github.com/$repository/releases/download/$Tag/$assetName"

$staging = Join-Path ([IO.Path]::GetTempPath()) ("yara-forge-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $staging -Force | Out-Null

try {
    $archive = Join-Path $staging $assetName
    Write-Host "[*] Downloading $assetUrl"
    Invoke-WebRequest -Uri $assetUrl -OutFile $archive -Headers $headers -UseBasicParsing

    $sha256 = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "[*] Package SHA-256 is $sha256"

    Expand-Archive -LiteralPath $archive -DestinationPath $staging -Force
    $rulePath = Join-Path $staging "packages/$Tier/yara-rules-$Tier.yar"
    if (-not (Test-Path -LiteralPath $rulePath -PathType Leaf)) {
        throw "The YARA-Forge package did not contain the expected rule file: $rulePath"
    }

    $licenses = @(Select-String -LiteralPath $rulePath -Pattern '^\s+license\s*=\s*"(.+)"' -AllMatches |
        ForEach-Object { $_.Matches[0].Groups[1].Value } | Sort-Object -Unique)
    Write-Host "[*] Package carries $($licenses.Count) distinct rule licences:"
    $licenses | ForEach-Object { Write-Host "      $_" }

    if ($ExcludeLicensePattern) {
        $filtered = Join-Path $staging "yara-rules-$Tier-filtered.yar"
        $dropped = Remove-RulesByLicense -InputPath $rulePath -OutputPath $filtered -Pattern $ExcludeLicensePattern
        Write-Host "[*] Excluded $dropped rules whose licence matched /$ExcludeLicensePattern/"
        $rulePath = $filtered
    }

    $ruleCount = @(Select-String -LiteralPath $rulePath -Pattern '^rule\s' -AllMatches).Count
    Write-Host "[*] Importing $ruleCount rules into namespace '$Namespace'"

    & (Join-Path $PSScriptRoot 'Import-YaraSource.ps1') `
        -BaseBundlePath $BaseBundlePath `
        -YaraSourcePath $rulePath `
        -Namespace $Namespace `
        -Provider "YARA-Forge ($Tier)" `
        -SourceUrl $assetUrl `
        -License 'Mixed; per-rule licence retained in each rule''s metadata' `
        -OutputPath $OutputPath `
        -BundleId $BundleId `
        -AcceptReviewedSource

    Write-Host "[+] Wrote $OutputPath" -ForegroundColor Green
}
finally {
    Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
}
