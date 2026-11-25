@{
    RootModule        = 'OpenUWF.psm1'
    ModuleVersion     = '0.1.0'
    GUID              = '9f4c3c1e-8c7b-4f9e-9a4a-6b2d8e4a1f01'
    Author            = 'Ernedin Zajko <ezajko@root.ba>'
    CompanyName       = 'OpenUWF'
    Copyright         = 'Copyright (c) 2026 Ernedin Zajko. Licensed under GPL-3.0-or-later.'
    Description       = 'PowerShell administrative wrappers for OpenUWF (WMI root\openuwf and ouwfctl).'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Get-OpenUwfStatus',
        'Get-OpenUwfOverlay',
        'Enable-OpenUwf',
        'Disable-OpenUwf',
        'Set-OpenUwfThaw',
        'Protect-OpenUwfVolume',
        'Unprotect-OpenUwfVolume',
        'Add-OpenUwfExclusion',
        'Test-OpenUwfLockdown',
        'Start-OpenUwfLockdown',
        'Stop-OpenUwfLockdown'
    )
}
