#Requires -Version 7.0
<#
    Network Load Balancing Manager

    Use Cluster > Connect to Existing... and enter a cluster host.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Network Load Balancing Manager'

Start-DomainTool -Account $account -Program "$env:windir\system32\nlbmgr.exe"
