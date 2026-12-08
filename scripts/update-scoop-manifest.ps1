[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$OutputPath,
    [ValidatePattern('^v[0-9]+\.[0-9]+\.[0-9]+$')]
    [string]$Tag,
    [ValidatePattern('^sha256:[0-9a-f]{64}$')]
    [string]$ManifestDigest
)

$ErrorActionPreference = 'Stop'
$repo = '0disoft/mkcert'
$projectUrl = "https://github.com/$repo"
$releaseRef = if ($Tag) { "tags/$Tag" } else { 'latest' }
$releaseJson = gh api "repos/$repo/releases/$releaseRef"
if ($LASTEXITCODE -ne 0) { throw "Could not read the public mkcert release at $releaseRef" }
$release = $releaseJson | ConvertFrom-Json
$releaseTag = $release.tag_name
if ($release.draft -or $release.prerelease -or !$release.published_at -or
    $releaseTag -cnotmatch '^v[0-9]+\.[0-9]+\.[0-9]+$' -or ($Tag -and $releaseTag -cne $Tag)) {
    throw 'Scoop requires a published stable release with a version tag'
}

$downloadUrl = "$projectUrl/releases/download/$releaseTag"
function Get-ReleaseAsset([string]$Name) {
    $assets = @($release.assets | Where-Object name -CEQ $Name)
    if ($assets.Count -ne 1 -or $assets[0].state -ne 'uploaded' -or $assets[0].size -le 0 -or
        $assets[0].browser_download_url -cne "$downloadUrl/$Name" -or
        $assets[0].digest -cnotmatch '^sha256:[0-9a-f]{64}$') {
        throw "Missing or unverified release asset $Name"
    }
    return $assets[0]
}

$checksums = Get-ReleaseAsset SHA256SUMS
if ($ManifestDigest -and $checksums.digest -cne $ManifestDigest) {
    throw 'Published SHA256SUMS changed after selecting the release'
}
$response = Invoke-WebRequest -Uri $checksums.browser_download_url -TimeoutSec 30 -MaximumRetryCount 2
$bytes = $response.RawContentStream.ToArray()
$hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
if ($checksums.digest -cne "sha256:$hash") { throw 'SHA256SUMS does not match the published asset digest' }

$hashes = @{}
foreach ($line in [Text.Encoding]::ASCII.GetString($bytes).TrimEnd() -split '\r?\n') {
    if ($line -cnotmatch '^([0-9a-f]{64})  (mkcert-[0-9A-Za-z.-]+)$' -or $hashes.ContainsKey($Matches[2])) {
        throw 'SHA256SUMS contains a malformed or duplicate entry'
    }
    $hashes[$Matches[2]] = $Matches[1]
}

$targets = [ordered]@{ '64bit' = 'amd64'; arm64 = 'arm64' }
$architecture = [ordered]@{}
foreach ($target in $targets.GetEnumerator()) {
    $name = "mkcert-$releaseTag-windows-$($target.Value).exe"
    $asset = Get-ReleaseAsset $name
    if (!$hashes.ContainsKey($name) -or $asset.digest -cne "sha256:$($hashes[$name])") {
        throw "$name does not match SHA256SUMS"
    }
    $architecture[$target.Key] = [ordered]@{
        url = "$($asset.browser_download_url)#/mkcert-0disoft.exe"
        hash = $hashes[$name]
    }
}

$manifest = [ordered]@{
    version = $releaseTag.Substring(1)
    description = 'Local development TLS certificates with project and CA lifecycle tools.'
    homepage = $projectUrl
    license = 'BSD-3-Clause'
    architecture = $architecture
    bin = 'mkcert-0disoft.exe'
} | ConvertTo-Json -Depth 4
$manifest = ($manifest -replace "`r`n", "`n") + "`n"
Set-Content -LiteralPath $OutputPath -Value $manifest -Encoding utf8NoBOM -NoNewline
