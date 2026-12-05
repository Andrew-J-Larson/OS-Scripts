#Requires -Version 7.0
<#
    Server Manager

    Use Manage > Add Servers > DNS tab to add servers by name.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Server Manager'

Start-DomainTool -Account $account -Program "$env:windir\system32\ServerManager.exe"
