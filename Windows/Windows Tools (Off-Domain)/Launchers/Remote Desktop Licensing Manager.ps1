#Requires -Version 7.0
<#
    Remote Desktop Licensing Manager

    Use Action > Connect... and enter the RD license server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Remote Desktop Licensing Manager'

Start-DomainTool -Account $account -Program "$env:windir\system32\licmgr.exe"
