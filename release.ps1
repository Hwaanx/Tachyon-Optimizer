<#
.SYNOPSIS
    Prepares a verified Tachyon Optimizer release bundle and SHA-256 checksum.
.DESCRIPTION
    Single repeatable command that:
      1. Builds dist/TachyonOptimizer.ps1 and dist/TachyonOptimizer.ps1.sha256 via build.ps1
      2. Runs the Pester test suite (tests/ValidateAllTweaksAndScripts.Tests.ps1)
      3. Verifies the SHA-256 checksum matches the built bundle
      4. Prints the exact git tag / GitHub release commands to publish
.PARAMETER Version
    Release version string without leading 'v' (e.g. "3.2").
.PARAMETER RepoOwner
    GitHub repository owner (defaults to "Hwaanx").
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^\d+\.\d+(?:\.\d+)?$')]
    [string]$Version,
    [string]$RepoOwner = "Hwaanx"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location -LiteralPath $Root

Write-Host "=== Tachyon Optimizer v$Version Release Check ===" -ForegroundColor Cyan

# 1. Build self-contained bundle + SHA-256
& (Join-Path $Root "build.ps1") -Version $Version -RepoOwner $RepoOwner
if ($LASTEXITCODE -and $LASTEXITCODE -ne 0) {
    throw "build.ps1 failed with exit code $LASTEXITCODE."
}

# 2. Verify SHA-256 checksum file
$distFile = Join-Path $Root "dist\TachyonOptimizer.ps1"
$shaFile  = "$distFile.sha256"
if (-not (Test-Path -LiteralPath $shaFile)) {
    throw "Missing checksum file: $shaFile"
}
$expectedHash = ((Get-Content -LiteralPath $shaFile -Raw) -split '\s+')[0].Trim().ToLowerInvariant()
$actualHash   = (Get-FileHash -LiteralPath $distFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($expectedHash -ne $actualHash) {
    throw "SHA-256 mismatch! Expected $expectedHash, got $actualHash"
}
Write-Host "[OK] SHA-256 verified: $actualHash" -ForegroundColor Green

# 3. Run Pester suite (supports Pester 5.x and legacy 3.x/4.x)
$testPath = Join-Path $Root "tests\ValidateAllTweaksAndScripts.Tests.ps1"
if (Get-Command -Name New-PesterConfiguration -ErrorAction SilentlyContinue) {
    $cfg = New-PesterConfiguration
    $cfg.Run.Path = $testPath
    $cfg.Run.PassThru = $true
    $pesterResult = Invoke-Pester -Configuration $cfg
} else {
    $pesterResult = Invoke-Pester -Script $testPath -PassThru
}
if ($pesterResult.FailedCount -gt 0) {
    throw "Release aborted: $($pesterResult.FailedCount) Pester test(s) failed."
}

# 4. Print next-step release commands
Write-Host ""
Write-Host "[READY] Tachyon Optimizer v$Version passed build, checksum, and tests." -ForegroundColor Green
Write-Host "Publish steps:"
Write-Host "  git add -A"
Write-Host "  git commit -m `"Release v$Version`""
Write-Host "  git tag v$Version"
Write-Host "  git push origin main --tags"
Write-Host "  gh release create v$Version dist\TachyonOptimizer.ps1 dist\TachyonOptimizer.ps1.sha256 --title `"Tachyon Optimizer v$Version`" --generate-notes"
