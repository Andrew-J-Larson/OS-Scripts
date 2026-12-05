#Requires -Version 7.0
<#
    Microsoft Management Console

    Opens an empty MMC console. Use File > Add/Remove Snap-in..., and for snap-ins
    that ask, choose 'Another computer' (for example Windows Defender Firewall,
    Certificates, Shared Folders or Local Users and Groups).
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Microsoft Management Console'

Start-DomainTool -Account $account -Program "$env:windir\system32\mmc.exe"
