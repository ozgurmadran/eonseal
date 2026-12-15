# T7(c), INTENT.md K1: the `age` crate must be built with exactly the features `armor` and `legacy-decrypt`.
# `legacy` (encryption to non-PQ recipients) and `ssh` must never appear, in any build, dev builds included.
$ErrorActionPreference = 'Stop'

$tree = cargo tree --workspace -e features -i age
if ($LASTEXITCODE -ne 0) { throw "cargo tree failed" }
$features = $tree |
    Select-String -Pattern '[^A-Za-z0-9_-]age feature "([^"]+)"' -AllMatches |
    ForEach-Object { $_.Matches } |
    ForEach-Object { $_.Groups[1].Value } |
    Sort-Object -Unique
$joined = ($features -join ' ')

Write-Output "age features: $joined"
if ($joined -ne 'armor legacy-decrypt') {
    Write-Error "T7(c) FAILED: expected exactly 'armor legacy-decrypt', got '$joined'"
    exit 1
}
Write-Output "T7(c) passed"
