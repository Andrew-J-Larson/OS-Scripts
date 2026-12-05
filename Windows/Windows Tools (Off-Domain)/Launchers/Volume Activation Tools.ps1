#Requires -Version 7.0
<#
    Volume Activation Tools

    Choose the activation type, then enter the KMS host or the AD forest to configure.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Volume Activation Tools'

Start-DomainTool -Account $account -Program "$env:windir\system32\vmw.exe"
