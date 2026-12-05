#Requires -Version 7.0
<#
    Active Directory Users and Computers

    Opens focused on a domain controller found from the username's domain.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Active Directory Users and Computers'

$dc   = Get-DomainController -User $account.UserName

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\dsa.msc /server=$dc"
