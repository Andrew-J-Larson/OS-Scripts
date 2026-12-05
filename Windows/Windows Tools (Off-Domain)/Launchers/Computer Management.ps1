#Requires -Version 7.0
<#
    Computer Management

    Optionally opens focused on a remote computer; otherwise use
    Action > Connect to another computer...
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Computer Management'

$computer = Read-TargetComputer

$program = "mmc.exe $env:windir\system32\compmgmt.msc"
if ($computer) { $program += " /computer=$computer" }

Start-DomainTool -Account $account -Program $program
