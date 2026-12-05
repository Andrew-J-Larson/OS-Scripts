#Requires -Version 7.0
<#
    Print Management

    Right-click Print Servers > Add/Remove Servers... and add the print server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Print Management'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\printmanagement.msc"
