<#
.SYNOPSIS
Installs OpenUWF binaries, restricted ACL directories, default configuration, WMI MOF schema, and Session 0 service.
#>
#requires -Version 5.1
#requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\OpenUWF",
    [string]$DataDir = "$env:ProgramData\OpenUWF",
    [string]$SourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path,
    [string]$BinDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($BinDir)) {
    $BinDir = Join-Path $SourceRoot 'target\release'
}

$profilesDir = Join-Path $DataDir 'profiles'
$certsDir = Join-Path $DataDir 'certs'

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir, $profilesDir, $certsDir | Out-Null

# Lock down ProgramData\OpenUWF strictly to NT AUTHORITY\SYSTEM and BUILTIN\Administrators
# before placing configuration, passphrase verifiers, break-glass secrets, or TLS/PSK keys.
& icacls.exe $DataDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply restrictive ACLs to DataDir '$DataDir' (icacls exit code $LASTEXITCODE)."
}

# Restrict ProgramFiles\OpenUWF write access to SYSTEM and Administrators (Users get Read & Execute only).
& icacls.exe $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to apply restrictive ACLs to InstallDir '$InstallDir' (icacls exit code $LASTEXITCODE)."
}

foreach ($bin in @('openuwf-service.exe', 'ouwfctl.exe', 'openuwf-ui.exe')) {
    $src = Join-Path $BinDir $bin
    if (Test-Path -LiteralPath $src) {
        Copy-Item -Force -LiteralPath $src -Destination (Join-Path $InstallDir $bin)
    }
    else {
        Write-Warning "Binary not found at '$src'; skipping copy."
    }
}

$cfgSrc = Join-Path $SourceRoot 'deploy\config.example.toml'
$cfgDest = Join-Path $DataDir 'config.toml'
if (-not (Test-Path -LiteralPath $cfgDest) -and (Test-Path -LiteralPath $cfgSrc)) {
    Copy-Item -LiteralPath $cfgSrc -Destination $cfgDest
}

$srcProfiles = Join-Path $SourceRoot 'deploy\profiles'
if (Test-Path -LiteralPath $srcProfiles) {
    Copy-Item -Force -Path (Join-Path $srcProfiles '*.toml') -Destination $profilesDir
}

$mofPath = Join-Path $SourceRoot 'mof\openuwf.mof'
if (Test-Path -LiteralPath $mofPath) {
    & mofcomp.exe $mofPath
    if ($LASTEXITCODE -ne 0) {
        throw "mofcomp.exe failed with exit code $LASTEXITCODE"
    }
}
else {
    Write-Warning "MOF schema not found at '$mofPath'; skipping WMI registration."
}

$svcBin = Join-Path $InstallDir 'openuwf-service.exe'
if (Test-Path -LiteralPath $svcBin) {
    $existing = Get-Service -Name 'OpenUWFService' -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-Service -Name 'OpenUWFService' `
            -BinaryPathName "`"$svcBin`" --config `"$cfgDest`"" `
            -DisplayName 'OpenUWF Workstation State Service' `
            -StartupType Automatic | Out-Null
    }
}

Write-Output "OpenUWF installation completed. SourceRoot=$SourceRoot InstallDir=$InstallDir DataDir=$DataDir"
