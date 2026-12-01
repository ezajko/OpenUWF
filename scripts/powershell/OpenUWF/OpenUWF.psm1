#requires -Version 5.1
Set-StrictMode -Version Latest

function Resolve-OuwfCtlPath {
    [CmdletBinding()]
    param()

    $exe = Get-Command ouwfctl.exe -ErrorAction SilentlyContinue
    if ($null -ne $exe) {
        return $exe.Source
    }

    $fallback = Join-Path $env:ProgramFiles 'OpenUWF\ouwfctl.exe'
    if (Test-Path -LiteralPath $fallback) {
        return $fallback
    }

    throw "ouwfctl.exe not found in PATH or '$fallback'."
}

function Invoke-OuwfCtlJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string[]]$Arguments,
        [SecureString]$Passphrase
    )

    $exePath = Resolve-OuwfCtlPath

    if ($null -ne $Passphrase) {
        $plainPass = [System.Net.NetworkCredential]::new('', $Passphrase).Password
        try {
            $raw = $plainPass | & $exePath --json --password-stdin @Arguments
            $exitCode = $LASTEXITCODE
        }
        finally {
            $plainPass = $null
        }
    }
    else {
        $raw = & $exePath --json @Arguments
        $exitCode = $LASTEXITCODE
    }

    # Join line array into a single string so Windows PowerShell 5.1 ConvertFrom-Json handles multi-line JSON cleanly.
    $rawText = (@($raw) -join [Environment]::NewLine).Trim()
    if ([string]::IsNullOrWhiteSpace($rawText)) {
        throw "ouwfctl.exe produced no output (exit code $exitCode)."
    }

    $parsed = $rawText | ConvertFrom-Json
    $hasErrorProp = $null -ne $parsed.PSObject.Properties['error']
    $hasDataProp = $null -ne $parsed.PSObject.Properties['data']

    if (-not $parsed.success) {
        $msg = if ($hasErrorProp -and $null -ne $parsed.error) {
            $parsed.error.message
        }
        else {
            "ouwfctl failed with exit code $($parsed.exit_code)"
        }
        throw $msg
    }

    if ($hasDataProp) {
        return $parsed.data
    }
}

function Get-OpenUwfStatus {
    [CmdletBinding()] param()
    Get-CimInstance -Namespace 'root\openuwf' -ClassName 'UWF_Filter' -ErrorAction Stop
}

function Get-OpenUwfOverlay {
    [CmdletBinding()] param()
    Get-CimInstance -Namespace 'root\openuwf' -ClassName 'UWF_Overlay' -ErrorAction Stop
}

function Enable-OpenUwf {
    [CmdletBinding()]
    param(
        [switch]$Now,
        [SecureString]$Passphrase
    )
    $cmdArgs = @('enable')
    if ($Now) { $cmdArgs += '--now' }
    Invoke-OuwfCtlJson -Arguments $cmdArgs -Passphrase $Passphrase
}

function Disable-OpenUwf {
    [CmdletBinding()]
    param(
        [switch]$Now,
        [SecureString]$Passphrase
    )
    $cmdArgs = @('disable')
    if ($Now) { $cmdArgs += '--now' }
    Invoke-OuwfCtlJson -Arguments $cmdArgs -Passphrase $Passphrase
}

function Set-OpenUwfThaw {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidateRange(1, 100)] [uint32]$Reboots,
        [SecureString]$Passphrase
    )
    Invoke-OuwfCtlJson -Arguments @('thaw', '--reboots', $Reboots.ToString()) -Passphrase $Passphrase
}

function Protect-OpenUwfVolume {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]$')] [string]$DriveLetter,
        [SecureString]$Passphrase
    )
    Invoke-OuwfCtlJson -Arguments @('volume', 'protect', $DriveLetter) -Passphrase $Passphrase
}

function Unprotect-OpenUwfVolume {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]$')] [string]$DriveLetter,
        [SecureString]$Passphrase
    )
    Invoke-OuwfCtlJson -Arguments @('volume', 'unprotect', $DriveLetter) -Passphrase $Passphrase
}

function Add-OpenUwfExclusion {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Path,
        [SecureString]$Passphrase
    )
    Invoke-OuwfCtlJson -Arguments @('exclude', 'add', $Path) -Passphrase $Passphrase
}

function Test-OpenUwfLockdown {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$Profile)
    Invoke-OuwfCtlJson -Arguments @('lock', 'check', '--profile', $Profile)
}

function Start-OpenUwfLockdown {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Profile,
        [uint32]$DurationMinutes = 0,
        [SecureString]$Passphrase
    )
    $cmdArgs = @('lock', 'apply', '--profile', $Profile)
    if ($DurationMinutes -gt 0) {
        $cmdArgs += @('--duration-minutes', $DurationMinutes.ToString())
    }
    Invoke-OuwfCtlJson -Arguments $cmdArgs -Passphrase $Passphrase
}

function Stop-OpenUwfLockdown {
    [CmdletBinding()]
    param(
        [string]$Token,
        [SecureString]$Passphrase
    )
    $cmdArgs = @('lock', 'release')
    if ($Token) { $cmdArgs += @('--token', $Token) }
    Invoke-OuwfCtlJson -Arguments $cmdArgs -Passphrase $Passphrase
}
