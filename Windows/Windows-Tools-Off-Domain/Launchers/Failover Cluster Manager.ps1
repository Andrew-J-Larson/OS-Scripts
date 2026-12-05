#Requires -Version 7.0
<#
    Failover Cluster Manager

    Use Action > Connect to Cluster... and enter the cluster name.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Failover Cluster Manager'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\Cluadmin.msc"
