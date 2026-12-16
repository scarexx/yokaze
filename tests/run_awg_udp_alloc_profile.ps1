param(
    [ValidatePattern('^[a-zA-Z0-9][a-zA-Z0-9_-]{0,39}$')]
    [string]$RunId = 'trial'
)
$ErrorActionPreference = 'Stop'

Push-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
try {
    $lock = Get-Content -LiteralPath 'Cargo.lock' -Raw
    $lockedBytes = '776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c'
    if ($lock -notmatch '(?m)^name = "bytes"\r?\nversion = "1\.12\.2"\r?\n' -or -not $lock.Contains($lockedBytes)) {
        throw 'Review the locked bytes version and refresh the baseline.'
    }
    $cargoRoot = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
    $bytes = Get-ChildItem -LiteralPath (Join-Path $cargoRoot 'registry/src') -Directory |
        ForEach-Object { Join-Path $_.FullName 'bytes-1.12.2/src/lib.rs' } |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $bytes) { throw 'Locked offline bytes source unavailable.' }
    $archive = Get-ChildItem -LiteralPath (Join-Path $cargoRoot 'registry/cache') -Directory |
        ForEach-Object { Join-Path $_.FullName 'bytes-1.12.2.crate' } |
        Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $archive -or (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $lockedBytes) {
        throw 'The offline bytes crate does not match Cargo.lock.'
    }
    $out = Join-Path 'target/awg-profile' $RunId
    if (Test-Path -LiteralPath $out) { throw 'RunId already exists; choose a new one.' }
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    $rlib = Join-Path $out 'libbytes.rlib'
    $count = Join-Path $out 'awg-count.exe'
    $time = Join-Path $out 'awg-time.exe'
    rustc --edition 2021 --crate-name bytes --crate-type rlib --cfg 'feature="std"' -C opt-level=3 $bytes -o $rlib
    if ($LASTEXITCODE -ne 0) { throw 'bytes compile failed.' }
    rustc --edition 2024 --cfg awg_count_alloc -C opt-level=3 --extern "bytes=$rlib" tests/awg_udp_alloc_profile.rs -o $count
    if ($LASTEXITCODE -ne 0) { throw 'Allocation profile compile failed.' }
    rustc --edition 2024 -C opt-level=3 --extern "bytes=$rlib" tests/awg_udp_alloc_profile.rs -o $time
    if ($LASTEXITCODE -ne 0) { throw 'CPU profile compile failed.' }
    & $count | Out-File -Encoding utf8 -LiteralPath (Join-Path $out 'count.csv')
    if ($LASTEXITCODE -ne 0) { throw 'Allocation profile failed.' }
    & $time | Out-File -Encoding utf8 -LiteralPath (Join-Path $out 'time.csv')
    if ($LASTEXITCODE -ne 0) { throw 'CPU profile failed.' }
    Write-Output $out
} finally {
    Pop-Location
}
