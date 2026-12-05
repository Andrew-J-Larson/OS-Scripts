#Requires -Version 7.0
<#
    Remote Access Management

    Use 'Manage a Remote Server' in the Tasks pane and enter the Remote Access server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Remote Access Management'

Start-DomainTool -Account $account -Program "$env:windir\system32\RAMgmtUI.exe"
