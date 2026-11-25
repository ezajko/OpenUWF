<#
.SYNOPSIS
Installs OpenUWF directories, default configuration, WMI MOF schema, and Session 0 service.
#>
#requires -RunAsAdministrator
param(
    [string]$InstallDir = "$env:ProgramFiles\OpenUWF",
    [string]$DataDir = "$env:ProgramData\OpenUWF",
    [string]$BinDir = ".\target\release"
)

$ErrorActionPreference = 'Stop'

New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir, "$DataDir\profiles", "$DataDir\certs" | Out-Null

foreach ($bin in @('openuwf-service.exe', 'ouwfctl.exe', 'openuwf-ui.exe')) {
    $src = Join-Path $BinDir $bin
    if (Test-Path $src) {
        Copy-Item -Force $src (Join-Path $InstallDir $bin)
    }
}

$cfgDest = Join-Path $DataDir 'config.toml'
if (-not (Test-Path $cfgDest) -and (Test-Path '.\deploy\config.example.toml')) {
    Copy-Item '.\deploy\config.example.toml' $cfgDest
}

if (Test-Path '.\deploy\profiles') {
    Copy-Item -Force '.\deploy\profiles\*.toml' "$DataDir\profiles\"
}

if (Test-Path '.\mof\openuwf.mof') {
    & mofcomp.exe '.\mof\openuwf.mof'
    if ($LASTEXITCODE -ne 0) { throw "mofcomp.exe failed with exit code $LASTEXITCODE" }
}

$svcBin = Join-Path $InstallDir 'openuwf-service.exe'
if (Test-Path $svcBin) {
    $existing = Get-Service -Name 'OpenUWFService' -ErrorAction SilentlyContinue
    if (-not $existing) {
        New-Service -Name 'OpenUWFService' `
            -BinaryPathName "`"$svcBin`" --config `"$cfgDest`"" `
            -DisplayName 'OpenUWF Workstation State Service' `
            -StartupType Automatic | Out-Null
    }
}

Write-Output "OpenUWF installation completed. InstallDir=$InstallDir DataDir=$DataDir"
