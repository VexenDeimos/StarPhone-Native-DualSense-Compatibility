# Windows PowerShell 5.1 compatible. Build and package only; never deploy or upload.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][ValidateSet('Build','Package')][string]$Action)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$version = '1.0.3'
$target = 'SAD_StarPhoneCompatibility'
$dll = Join-Path $root 'build\windows\x64\releasedbg\SAD_StarPhoneCompatibility.dll'
$work = Join-Path $root 'release-work'
$receipt = Join-Path $work 'build-receipt.json'
$dist = Join-Path $root 'dist'
function Invoke-Xmake {
    param([string[]]$Arguments)
    & xmake @Arguments
    if ($LASTEXITCODE -ne 0) { throw "xmake failed (exit $LASTEXITCODE): $($Arguments -join ' ')" }
}
Push-Location $root
try {
    if ($Action -eq 'Build') {
        if (-not (Test-Path '..\starfield-phone\plugin\lib\commonlibsf\xmake.lua')) { throw 'Initialized adjacent CommonLibSF checkout not found.' }
        New-Item -ItemType Directory -Force -Path $work | Out-Null
        if (Test-Path $receipt) { Remove-Item -LiteralPath $receipt -Force }
        Invoke-Xmake -Arguments @('config','-c','-y','--mode=releasedbg','--toolchain=msvc','--signature_scan_test=n')
        foreach ($test in 'starphone-profile-tests','starphone-startup-tests') {
            Invoke-Xmake -Arguments @('build','-y',$test)
            Invoke-Xmake -Arguments @('run',$test)
        }
        Invoke-Xmake -Arguments @('build','-r','-y',$target)
        if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw "Expected release DLL not found: $dll" }
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($dll)
        $actualFile = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
        $actualProduct = "$($info.ProductMajorPart).$($info.ProductMinorPart).$($info.ProductBuildPart).$($info.ProductPrivatePart)"
        if ($actualFile -ne "${version}.0" -or $actualProduct -ne "${version}.0") {
            throw "Unexpected DLL version. File $actualFile, Product $actualProduct, expected ${version}.0."
        }
        Write-Host "PASS  File and product versions $actualFile"
        $hash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
        [ordered]@{version=$version; signature_scan_test=$false; sha256=$hash; dll=$dll; builtUtc=[DateTime]::UtcNow.ToString('o')} | ConvertTo-Json | Set-Content -LiteralPath $receipt -Encoding UTF8
        Write-Host "Production DLL built: $dll"
        Write-Host "SHA256: $hash"
        Write-Host 'Install this DLL and complete the smoke test before packaging.'
    } else {
        if (-not (Test-Path -LiteralPath $receipt -PathType Leaf)) { throw 'No production build receipt. Run -Action Build first.' }
        $r = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
        if ($r.version -ne $version -or $r.signature_scan_test -ne $false) { throw 'Not a production release receipt.' }
        if (-not (Test-Path -LiteralPath $dll -PathType Leaf)) { throw 'Production DLL is missing.' }
        $hash = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne $r.sha256) { throw 'DLL differs from recorded production build. Rebuild and retest.' }
        $confirmed = Read-Host 'Have you smoke-tested this exact production DLL and confirmed that forced signature scanning is OFF? Type YES to package'
        if ($confirmed -cne 'YES') { throw 'Packaging cancelled.' }
        New-Item -ItemType Directory -Force -Path $dist | Out-Null
        $stage = Join-Path $work ('stage-' + [Guid]::NewGuid().ToString('N'))
        $plugins = Join-Path $stage 'SFSE\Plugins'
        New-Item -ItemType Directory -Force -Path $plugins | Out-Null
        try {
            Copy-Item -LiteralPath $dll -Destination (Join-Path $plugins "$target.dll")
            Copy-Item -LiteralPath (Join-Path $root 'README.txt') -Destination (Join-Path $stage 'README.txt')
            $zip = Join-Path $dist "StarPhone_Pro_Max_Native_DualSense_Compatibility_v$version.zip"
            Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zip -CompressionLevel Optimal -Force
            $zipHash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
            "$zipHash  $([IO.Path]::GetFileName($zip))" | Set-Content -LiteralPath "$zip.sha256" -Encoding ASCII
            Write-Host "Nexus-ready archive: $zip"
            Write-Host "SHA256: $zipHash"
        } finally { Remove-Item -LiteralPath $stage -Recurse -Force }
    }
} finally { Pop-Location }
