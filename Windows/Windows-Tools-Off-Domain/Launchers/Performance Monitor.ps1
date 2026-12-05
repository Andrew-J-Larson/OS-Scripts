#Requires -Version 7.0
<#
    Performance Monitor

    To add counters from another computer: Performance Monitor > Add Counters (+),
    then enter the computer under 'Select counters from computer'.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Performance Monitor'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\perfmon.msc /s"
