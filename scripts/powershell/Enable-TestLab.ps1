<#
.SYNOPSIS
Configures a Windows 10/11 VM for Tier 3 OpenUWF kernel driver testing (testsigning, KDNET, Driver Verifier).
#>
#requires -RunAsAdministrator
param(
    [Parameter(Mandatory)] [string]$HostIp,
    [int]$KdPort = 50000,
    [string]$KdKey = '1.2.3.4'
)

$ErrorActionPreference = 'Stop'

bcdedit.exe /set testsigning on
bcdedit.exe /debug on
bcdedit.exe /dbgsettings net "hostip:$HostIp" "port:$KdPort" "key:$KdKey"
verifier.exe /standard /driver openuwf.sys

Write-Output "Test-signing, KDNET ($HostIp`:$KdPort), and Driver Verifier configured. Reboot required."
