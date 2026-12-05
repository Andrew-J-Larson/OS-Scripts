#Requires -Version 7.0
<#
    Registry Editor

    Use File > Connect Network Registry... and enter the remote computer.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Registry Editor'

Start-DomainTool -Account $account -Program "$env:windir\regedit.exe"
