#Requires -Version 7.0
<#
    Component Services

    Expand Component Services > right-click Computers > New > Computer... and enter the remote computer.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Component Services'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\comexp.msc"
