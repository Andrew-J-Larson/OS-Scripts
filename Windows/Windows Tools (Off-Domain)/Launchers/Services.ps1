#Requires -Version 7.0
<#
    Services

    Optionally opens focused on a remote computer; otherwise use
    Action > Connect to another computer...
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Services'

$computer = Read-TargetComputer

$program = "mmc.exe $env:windir\system32\services.msc"
if ($computer) { $program += " /computer=$computer" }

Start-DomainTool -Account $account -Program $program
