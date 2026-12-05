#Requires -Version 7.0
<#
    Active Directory Module for Windows PowerShell

    Opens a PowerShell 7 window with the ActiveDirectory module loaded and every
    AD cmdlet defaulting to -Server <domain controller>, so commands like
    Get-ADUser work without adding -Server each time.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Active Directory Module for Windows PowerShell'
$dc   = Get-DomainController -User $account.UserName

# Commands to run in the new window. The AD: drive is skipped on load because
# it tries to connect to this PC's own (non-existent) domain.
$startup = @"
`$env:ADPS_LoadDefaultDrive = 0
Import-Module ActiveDirectory
`$PSDefaultParameterValues['*-AD*:Server'] = '$dc'
Write-Host 'ActiveDirectory module loaded. AD cmdlets will use -Server $dc by default.' -ForegroundColor Green
"@

# Encode the commands so they pass to the new window without quoting problems.
$encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($startup))

Start-DomainTool -Account $account -Program "pwsh.exe -NoExit -EncodedCommand $encoded"
