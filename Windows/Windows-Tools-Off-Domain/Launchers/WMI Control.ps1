#Requires -Version 7.0
<#
    WMI Control

    Right-click WMI Control > Change target computer... and enter the remote computer.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'WMI Control'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\wmimgmt.msc"
