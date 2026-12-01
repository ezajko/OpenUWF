<#
.SYNOPSIS
Configures a Windows 10/11 VM for Tier 3 OpenUWF kernel driver testing (testsigning, KDNET, Driver Verifier).
#>
#requires -Version 5.1
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [ValidateNotNullOrEmpty()] [string]$HostIp,
    [ValidateRange(1, 65535)] [int]$KdPort = 50000,
    [ValidateNotNullOrEmpty()] [string]$KdKey = '1.2.3.4'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

& bcdedit.exe /set testsigning on
if ($LASTEXITCODE -ne 0) { throw "bcdedit /set testsigning on failed with exit code $LASTEXITCODE" }

& bcdedit.exe /debug on
if ($LASTEXITCODE -ne 0) { throw "bcdedit /debug on failed with exit code $LASTEXITCODE" }

& bcdedit.exe /dbgsettings net "hostip:$HostIp" "port:$KdPort" "key:$KdKey"
if ($LASTEXITCODE -ne 0) { throw "bcdedit /dbgsettings net failed with exit code $LASTEXITCODE" }

& verifier.exe /standard /driver openuwf.sys
if ($LASTEXITCODE -ne 0) { throw "verifier.exe failed with exit code $LASTEXITCODE" }

Write-Output "Test-signing, KDNET ($HostIp`:$KdPort), and Driver Verifier configured. Reboot required."
