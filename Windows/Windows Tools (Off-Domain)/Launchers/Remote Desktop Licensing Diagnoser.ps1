#Requires -Version 7.0
<#
    Remote Desktop Licensing Diagnoser

    Use Action > Provide Server Name... to check an RD Session Host other than this PC.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Remote Desktop Licensing Diagnoser'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\lsdiag.msc"
