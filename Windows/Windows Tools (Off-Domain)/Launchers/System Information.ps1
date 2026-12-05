#Requires -Version 7.0
<#
    System Information

    Optionally opens focused on a remote computer; otherwise use
    View > Remote Computer...
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'System Information'

$computer = Read-TargetComputer

$program = "$env:windir\system32\msinfo32.exe"
if ($computer) { $program += " /computer $computer" }

Start-DomainTool -Account $account -Program $program
