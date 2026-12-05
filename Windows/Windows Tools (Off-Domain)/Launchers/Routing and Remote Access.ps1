#Requires -Version 7.0
<#
    Routing and Remote Access

    Right-click Server Status > Add Server... and enter the RRAS server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Routing and Remote Access'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\rrasmgmt.msc"
