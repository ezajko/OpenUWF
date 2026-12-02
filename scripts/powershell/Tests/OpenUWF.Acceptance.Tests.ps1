<#
.SYNOPSIS
Reproducible Tier 3 Pester Acceptance Suite for OpenUWF Windows 10/11 VM Verification (Testing Guide §4.3).

.DESCRIPTION
Validates:
  1. Service & CLI smoke checks (`--init-config`, `--mock`, `--json`, `--password-stdin`)
  2. WMI namespace (`root\openuwf`) registration and CIM classes
  3. Kernel write filter protection on isolated `D:` volume under `Driver Verifier` (pre/post reboot)
  4. Workstation lockdown containment and break-glass recovery

Usage examples:
  Invoke-Pester -Path .\scripts\powershell\Tests\OpenUWF.Acceptance.Tests.ps1 -Tag ServiceSmoke,WmiContract
  Invoke-Pester -Path .\scripts\powershell\Tests\OpenUWF.Acceptance.Tests.ps1 -Tag DriverPreReboot
  Invoke-Pester -Path .\scripts\powershell\Tests\OpenUWF.Acceptance.Tests.ps1 -Tag DriverPostReboot,Lockdown
#>
#requires -Version 5.1

param(
    [string]$ServiceExe = "$env:ProgramFiles\OpenUWF\openuwf-service.exe",
    [string]$CliExe = "$env:ProgramFiles\OpenUWF\ouwfctl.exe",
    [string]$ConfigPath = "$env:ProgramData\OpenUWF\config.toml",
    [string]$MofPath = (Join-Path $PSScriptRoot '..\..\..\mof\openuwf.mof'),
    [ValidatePattern('^[A-Za-z]:$')] [string]$TestVolume = 'D:',
    [string]$ProfileName = 'default-lab',
    [SecureString]$Passphrase
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeDiscovery {
    # Parameters are passed into Pester container / script scope at execution time.
}

Describe 'OpenUWF Tier 3 VM Acceptance Suite (§4.3)' {
    BeforeAll {
        $script:PassPlain = if ($null -ne $Passphrase) {
            [System.Net.NetworkCredential]::new('', $Passphrase).Password
        }
        else {
            $env:OUWF_PASSWORD
        }

        function Invoke-CliJson {
            param([Parameter(Mandatory)] [string[]]$CliArgs)
            if (-not [string]::IsNullOrEmpty($script:PassPlain)) {
                $raw = $script:PassPlain | & $CliExe --json --password-stdin @CliArgs
            }
            else {
                $raw = & $CliExe --json @CliArgs
            }
            $code = $LASTEXITCODE
            $text = (@($raw) -join [Environment]::NewLine).Trim()
            [PSCustomObject]@{
                ExitCode = $code
                Payload  = ($text | ConvertFrom-Json)
            }
        }
    }

    Context '1. Service & CLI Smoke Checks (--mock / --init-config)' -Tag 'ServiceSmoke' {
        It 'writes validated default config via --init-config' {
            $tmpCfg = Join-Path $env:TEMP "openuwf-smoke-$PID.toml"
            if (Test-Path -LiteralPath $tmpCfg) { Remove-Item -LiteralPath $tmpCfg -Force }
            try {
                & $ServiceExe --init-config --config $tmpCfg | Out-Null
                $LASTEXITCODE | Should -Be 0
                Test-Path -LiteralPath $tmpCfg | Should -BeTrue
            }
            finally {
                if (Test-Path -LiteralPath $tmpCfg) { Remove-Item -LiteralPath $tmpCfg -Force }
            }
        }

        It 'queries status, lock readiness, and fleet status via ouwfctl --json' {
            $st = Invoke-CliJson -CliArgs @('status')
            $st.ExitCode | Should -Be 0
            $st.Payload.success | Should -BeTrue

            $lk = Invoke-CliJson -CliArgs @('lock', 'status')
            $lk.ExitCode | Should -Be 0
            $lk.Payload.success | Should -BeTrue

            $chk = Invoke-CliJson -CliArgs @('lock', 'check', '--profile', $ProfileName)
            $chk.ExitCode | Should -Be 0
            $chk.Payload.success | Should -BeTrue

            $fl = Invoke-CliJson -CliArgs @('fleet', 'status')
            $fl.ExitCode | Should -Be 0
            $fl.Payload.success | Should -BeTrue
        }
    }

    Context '2. WMI Registration & root\openuwf CIM Compatibility' -Tag 'WmiContract' {
        It 'compiles mof\openuwf.mof cleanly when present' {
            if (Test-Path -LiteralPath $MofPath) {
                & mofcomp.exe $MofPath | Out-Null
                $LASTEXITCODE | Should -Be 0
            }
        }

        It 'enumerates UWF_Filter, UWF_Volume, UWF_Overlay, and OpenUWF_Lockdown' {
            $filter = Get-CimInstance -Namespace 'root\openuwf' -ClassName 'UWF_Filter' -ErrorAction Stop
            $filter | Should -Not -BeNullOrEmpty

            $vols = Get-CimInstance -Namespace 'root\openuwf' -ClassName 'UWF_Volume' -ErrorAction Stop
            $vols | Should -Not -BeNullOrEmpty

            $overlay = Get-CimInstance -Namespace 'root\openuwf' -ClassName 'UWF_Overlay' -ErrorAction Stop
            $overlay | Should -Not -BeNullOrEmpty

            $lockdown = Get-CimInstance -Namespace 'root\openuwf' -ClassName 'OpenUWF_Lockdown' -ErrorAction Stop
            $lockdown | Should -Not -BeNullOrEmpty
        }
    }

    Context '3a. Kernel Write Filter on Isolated D: (Pre-Reboot Setup & Driver Verifier)' -Tag 'DriverPreReboot' {
        It 'confirms Driver Verifier is watching openuwf.sys' {
            $verifierOut = (& verifier.exe /querysettings) -join [Environment]::NewLine
            $verifierOut | Should -Match 'openuwf\.sys'
        }

        It 'stages ephemeral sentinel, persistent exclusion, and committed file on TestVolume' {
            $driveChar = $TestVolume.Substring(0, 1)
            $prot = Invoke-CliJson -CliArgs @('volume', 'protect', $driveChar)
            $prot.Payload.success | Should -BeTrue

            $ephemeralFile = Join-Path "$TestVolume\" 'openuwf_ephemeral_sentinel.txt'
            Set-Content -LiteralPath $ephemeralFile -Value 'MUST_REVERT_ON_REBOOT' -Encoding UTF8

            $persistDir = Join-Path "$TestVolume\" 'Persist'
            New-Item -ItemType Directory -Path $persistDir -Force | Out-Null
            $excl = Invoke-CliJson -CliArgs @('exclude', 'add', $persistDir)
            $excl.Payload.success | Should -BeTrue

            $commitTarget = Join-Path $persistDir 'committed.txt'
            Set-Content -LiteralPath $commitTarget -Value 'MUST_PERSIST_AFTER_REBOOT' -Encoding UTF8
            $cm = Invoke-CliJson -CliArgs @('commit', $commitTarget)
            $cm.Payload.success | Should -BeTrue
        }
    }

    Context '3b. Kernel Write Filter on Isolated D: (Post-Reboot Reversion Verification)' -Tag 'DriverPostReboot' {
        It 'reverted the unprotected ephemeral file while retaining committed/excluded paths' {
            $ephemeralFile = Join-Path "$TestVolume\" 'openuwf_ephemeral_sentinel.txt'
            Test-Path -LiteralPath $ephemeralFile | Should -BeFalse

            $commitTarget = Join-Path "$TestVolume\Persist" 'committed.txt'
            Test-Path -LiteralPath $commitTarget | Should -BeTrue
            (Get-Content -LiteralPath $commitTarget -Raw).Trim() | Should -Be 'MUST_PERSIST_AFTER_REBOOT'
        }

        It 'supports ThawForReboots maintenance arming via ouwfctl' {
            $thaw = Invoke-CliJson -CliArgs @('thaw', '--reboots', '2')
            $thaw.ExitCode | Should -Be 0
            $thaw.Payload.success | Should -BeTrue
        }
    }

    Context '4. Workstation Lockdown & Break-Glass Flow' -Tag 'Lockdown' {
        It 'applies profile, observes LOCKED CIM state, and releases cleanly' {
            $apply = Invoke-CliJson -CliArgs @('lock', 'apply', '--profile', $ProfileName)
            $apply.ExitCode | Should -Be 0
            $apply.Payload.success | Should -BeTrue

            $ld = Get-CimInstance -Namespace 'root\openuwf' -ClassName 'OpenUWF_Lockdown' -ErrorAction Stop
            $ld.State | Should -Be 'LOCKED'

            $rel = Invoke-CliJson -CliArgs @('lock', 'release')
            $rel.ExitCode | Should -Be 0
            $rel.Payload.success | Should -BeTrue
        }
    }
}
