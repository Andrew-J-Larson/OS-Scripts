#Requires -Version 7.0
<#
    DFS Management

    Right-click Namespaces > Add Namespaces to Display..., or
    Replication > Add Replication Groups to Display..., and enter the domain.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'DFS Management'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\dfsmgmt.msc"
