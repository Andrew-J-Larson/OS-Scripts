#Requires -Version 7.0
<#
    Cluster-Aware Updating

    Enter the failover cluster's name in the box at the top and click Connect.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Cluster-Aware Updating'

Start-DomainTool -Account $account -Program "$env:windir\system32\ClusterUpdateUI.exe"
