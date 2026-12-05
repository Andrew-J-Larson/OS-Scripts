#Requires -Version 7.0
<#
    Active Directory Sites and Services

    Opens focused on a domain controller found from the username's domain.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Active Directory Sites and Services'

$dc   = Get-DomainController -User $account.UserName

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\dssite.msc /server=$dc"
