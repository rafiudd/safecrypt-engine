# verify_manifest.ps1 - re-hashes every file this folder ships and diffs
# against MANIFEST.json. Run this after touching anything in
# vendor\dokan-redist\ (or before a release) to confirm the vendored
# files still match what MANIFEST.json says they should be - if
# everything reports MATCH, there's nothing to re-vendor.
#
# To regenerate MANIFEST.json after a real Dokan upgrade, re-run the
# hash step below and paste the new values in by hand (see MANIFEST.json's
# own _comment for why this isn't automatic - a deliberate, reviewed step
# each time Dokan is upgraded, not blind trust in whatever's on disk).

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$manifestPath = Join-Path $scriptDir "MANIFEST.json"
$manifest = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json

Write-Output "=================================================="
Write-Output "Verifying vendor\dokan-redist against MANIFEST.json"
Write-Output "(source: $($manifest.source_version))"
Write-Output "=================================================="
Write-Output ""

$allMatch = $true
foreach ($fileName in $manifest.files.PSObject.Properties.Name) {
    $expected = $manifest.files.$fileName
    $filePath = Join-Path $scriptDir ($fileName -replace '/', '\')

    if (-not (Test-Path $filePath)) {
        Write-Output "[MISSING] $fileName - not found at $filePath"
        $allMatch = $false
        continue
    }

    $actualHash = (Get-FileHash -Path $filePath -Algorithm SHA256).Hash
    $actualSize = (Get-Item $filePath).Length

    if (($actualHash -eq $expected.sha256) -and ($actualSize -eq $expected.size)) {
        Write-Output "[MATCH]   $fileName"
    } else {
        Write-Output "[MISMATCH] $fileName"
        Write-Output "    expected: size=$($expected.size) sha256=$($expected.sha256)"
        Write-Output "    actual:   size=$actualSize sha256=$actualHash"
        $allMatch = $false
    }
}

Write-Output ""
if ($allMatch) {
    Write-Output "All files match MANIFEST.json - nothing to re-vendor."
} else {
    Write-Output "Mismatch(es) found above - either these files were locally modified, or a Dokan upgrade needs the manifest regenerated to match."
}
