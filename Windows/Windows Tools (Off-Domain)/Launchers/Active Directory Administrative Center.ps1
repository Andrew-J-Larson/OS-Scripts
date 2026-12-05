#Requires -Version 7.0
<#
    Active Directory Administrative Center

    ADAC has no server switch. Dismiss the 'default domain' error, then use
    Manage > Add Navigation Nodes (or Connect to...) and enter a DC or the domain name.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Active Directory Administrative Center'

Start-DomainTool -Account $account -Program "$env:windir\system32\dsac.exe"
