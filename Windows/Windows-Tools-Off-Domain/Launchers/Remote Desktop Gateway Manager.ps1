#Requires -Version 7.0
<#
    Remote Desktop Gateway Manager

    Right-click RD Gateway Manager > Connect to RD Gateway Server... and enter the server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Remote Desktop Gateway Manager'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\tsgateway.msc"
