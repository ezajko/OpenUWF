#requires -Version 5.1
Set-StrictMode -Version Latest

function Invoke-OuwfCtlJson {
    param(
        [Parameter(Mandatory)] [string[]]$Arguments
    )
    $exe = Get-Command ouwfctl.exe -ErrorAction SilentlyContinue
    if (-not $exe) {
        throw "ouwfctl.exe not found in PATH."
    }
    $raw = & $exe.Source --json @Arguments
    $parsed = $raw | ConvertFrom-Json
    if (-not $parsed.success) {
        $msg = if ($parsed.error) { $parsed.error.message } else { "ouwfctl failed with exit code $($parsed.exit_code)" }
        throw $msg
    }
    return $parsed.data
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
    [CmdletBinding()] param([switch]$Now)
    $args = @('enable')
    if ($Now) { $args += '--now' }
    Invoke-OuwfCtlJson -Arguments $args
}

function Disable-OpenUwf {
    [CmdletBinding()] param([switch]$Now)
    $args = @('disable')
    if ($Now) { $args += '--now' }
    Invoke-OuwfCtlJson -Arguments $args
}

function Set-OpenUwfThaw {
    [CmdletBinding()] param([Parameter(Mandatory)] [ValidateRange(1, 100)] [uint32]$Reboots)
    Invoke-OuwfCtlJson -Arguments @('thaw', '--reboots', $Reboots.ToString())
}

function Protect-OpenUwfVolume {
    [CmdletBinding()] param([Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]$')] [string]$DriveLetter)
    Invoke-OuwfCtlJson -Arguments @('volume', 'protect', $DriveLetter)
}

function Unprotect-OpenUwfVolume {
    [CmdletBinding()] param([Parameter(Mandatory)] [ValidatePattern('^[A-Za-z]$')] [string]$DriveLetter)
    Invoke-OuwfCtlJson -Arguments @('volume', 'unprotect', $DriveLetter)
}

function Add-OpenUwfExclusion {
    [CmdletBinding()] param([Parameter(Mandatory)] [string]$Path)
    Invoke-OuwfCtlJson -Arguments @('exclude', 'add', $Path)
}

function Test-OpenUwfLockdown {
    [CmdletBinding()] param([Parameter(Mandatory)] [string]$Profile)
    Invoke-OuwfCtlJson -Arguments @('lock', 'check', '--profile', $Profile)
}

function Start-OpenUwfLockdown {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$Profile,
        [uint32]$DurationMinutes = 0
    )
    $args = @('lock', 'apply', '--profile', $Profile)
    if ($DurationMinutes -gt 0) {
        $args += @('--duration-minutes', $DurationMinutes.ToString())
    }
    Invoke-OuwfCtlJson -Arguments $args
}

function Stop-OpenUwfLockdown {
    [CmdletBinding()] param([string]$Token)
    $args = @('lock', 'release')
    if ($Token) { $args += @('--token', $Token) }
    Invoke-OuwfCtlJson -Arguments $args
}
