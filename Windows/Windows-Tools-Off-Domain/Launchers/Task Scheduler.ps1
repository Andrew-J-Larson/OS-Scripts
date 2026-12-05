#Requires -Version 7.0
<#
    Task Scheduler

    Optionally opens focused on a remote computer; otherwise use
    Action > Connect to Another Computer...
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Task Scheduler'

$computer = Read-TargetComputer

$program = "mmc.exe $env:windir\system32\taskschd.msc"
if ($computer) { $program += " /computer=$computer" }

Start-DomainTool -Account $account -Program $program
