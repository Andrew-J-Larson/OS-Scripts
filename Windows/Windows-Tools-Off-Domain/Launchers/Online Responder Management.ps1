#Requires -Version 7.0
<#
    Online Responder Management

    Right-click Online Responder > Connect to another Online Responder... and enter the server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Online Responder Management'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\ocsp.msc"
