[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$ScoopSource,
    [Parameter(Mandatory)] [string]$CurrentManifest,
    [Parameter(Mandatory)] [string]$CandidateManifest
)

$ErrorActionPreference = 'Stop'
$work = Join-Path $env:RUNNER_TEMP ('mkcert-scoop-' + [guid]::NewGuid().ToString('n'))
$env:SCOOP = Join-Path $work 'scoop'
$env:SCOOP_GLOBAL = Join-Path $work 'global'
$env:SCOOP_CACHE = Join-Path $work 'cache'
$env:XDG_CONFIG_HOME = Join-Path $work 'config'
$bucket = Join-Path $env:SCOOP 'buckets/mkcert-test/bucket'
$manifest = Join-Path $bucket 'mkcert-0disoft.json'
$shim = Join-Path $env:SCOOP 'shims/mkcert-0disoft.exe'
$scoopHome = Join-Path $env:SCOOP 'apps/scoop/current'
$scoop = Join-Path $scoopHome 'bin/scoop.ps1'

function Invoke-Scoop {
    pwsh -NoProfile -File $scoop @args
    if ($LASTEXITCODE -ne 0) { throw "Scoop command failed: $args" }
}

function Assert-InstalledVersion([string]$Version) {
    $actual = & $shim -version
    if ($LASTEXITCODE -ne 0 -or $actual -cne "v$Version") {
        throw "Scoop shim reports '$actual', expected v$Version"
    }
}

$current = (Get-Content -Raw -LiteralPath $CurrentManifest | ConvertFrom-Json).version
$candidate = (Get-Content -Raw -LiteralPath $CandidateManifest | ConvertFrom-Json).version
if ([version]$candidate -lt [version]$current) { throw "Scoop would downgrade from $current to $candidate" }

New-Item -ItemType Directory -Path $bucket, $scoopHome, (Split-Path -Parent $shim) -Force | Out-Null
Get-ChildItem -LiteralPath $ScoopSource -Force | Where-Object Name -NE '.git' |
    Copy-Item -Destination $scoopHome -Recurse
Invoke-Scoop config last_update ([DateTime]::Now.ToString('o'))
Invoke-Scoop config aria2-enabled false
if ([version]$candidate -gt [version]$current) {
    Copy-Item -LiteralPath $CurrentManifest -Destination $manifest
    Invoke-Scoop install mkcert-test/mkcert-0disoft
    Assert-InstalledVersion $current
    Copy-Item -LiteralPath $CandidateManifest -Destination $manifest
    Invoke-Scoop update mkcert-0disoft
} else {
    Copy-Item -LiteralPath $CandidateManifest -Destination $manifest
    Invoke-Scoop install mkcert-test/mkcert-0disoft
}
Assert-InstalledVersion $candidate
