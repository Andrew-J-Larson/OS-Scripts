#Requires -Version 7.0
<#
    File Server Resource Manager

    Right-click File Server Resource Manager (Local) > Connect to Another Computer...
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'File Server Resource Manager'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\fsrm.msc"
