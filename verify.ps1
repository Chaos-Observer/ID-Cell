# Run from any working directory. Build C in an isolated directory to preserve tracked binaries.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$cargo = (Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (!$cargo) {
    $cargo = Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe'
    if (!(Test-Path -LiteralPath $cargo)) { throw 'Cargo is required to run verification' }
}
$work = Join-Path ([IO.Path]::GetTempPath()) ("idcell-verify-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$previousTarget = $env:CARGO_TARGET_DIR
Push-Location (Join-Path $root 'id-cell-lab')
try {
    if (!$env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path $work 'rust' }
    & $cargo test --workspace --locked
    if ($LASTEXITCODE) { throw 'Rust tests failed' }
    $generated = & $cargo run --quiet --locked -p idcell-core --example golden_dump -- --c
    if ($LASTEXITCODE) { throw 'Golden vector export failed' }
    $header = Join-Path $root 'id-cell-refimpl/tests/idcell_golden_vectors.h'
    $newline = [string][char]10
    $expectedHeader = [IO.File]::ReadAllText($header).Replace(([string][char]13 + $newline), $newline)
    if (([string]::Join($newline, $generated) + $newline) -cne $expectedHeader) {
        throw 'Shared golden vector header is stale. Regenerate it with golden_dump -- --c'
    }
    Write-Host 'Shared golden vector header matches Rust fixtures'
    & $cargo build --locked -p idcell-lab
    if ($LASTEXITCODE) { throw 'CLI build failed' }
    $cli = Join-Path $env:CARGO_TARGET_DIR 'debug/idcell-lab.exe'
    $cases = @(Get-ChildItem -Path scenarios -Recurse -File -Filter '*.json')
    if (!$cases.Count) { throw 'No scenarios found' }
    foreach ($case in $cases) {
        $result = & $cli run $case.FullName --json
        if ($LASTEXITCODE) { throw "Scenario failed $($case.FullName) $result" }
    }
    Write-Host "$($cases.Count) scenarios passed"
    $ref = Join-Path $root 'id-cell-refimpl'
    foreach ($item in 'include','src','examples','tools','tests','build.ps1') {
        Copy-Item -LiteralPath (Join-Path $ref $item) -Destination $work -Recurse
    }
    & (Join-Path $work 'build.ps1')
    if ($LASTEXITCODE) { throw 'C build failed' }
    foreach ($test in 'capability','capability-write','capability-command','quickstart','selftest','selftest-wire','golden-vectors','selftest-source','source-monitor') {
        $result = & (Join-Path $work "build/$test.exe")
        if ($LASTEXITCODE) { throw "$test failed $result" }
        Write-Host "$test passed"
        if ($test -in 'capability','capability-write','capability-command') { $result }
    }
    & $cargo run --locked -p idcell-scenario --example source_compare -- (Join-Path $work 'build/selftest-source.exe')
    if ($LASTEXITCODE) { throw 'Rust/C comparison failed' }
    & $cargo run --locked -p idcell-scenario --example command_compare -- (Join-Path $work 'build/command-peer.exe')
    if ($LASTEXITCODE) { throw 'Rust/C command exchange failed' }
    & $cargo run --locked -p idcell-scenario --example session_compare -- (Join-Path $work 'build/session-provider.exe')
    if ($LASTEXITCODE) { throw 'Rust/C session exchange failed' }
    Write-Host 'ID-CELL verification passed'
} finally {
    Pop-Location
    $env:CARGO_TARGET_DIR = $previousTarget
    $resolved = (Resolve-Path -LiteralPath $work).Path
    if ($resolved -eq [IO.Path]::GetFullPath($work) -and
        (Split-Path -Leaf $resolved) -match '^idcell-verify-[a-f0-9]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
