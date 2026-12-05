#Requires -Version 7.0
<#
    DHCP

    Right-click DHCP > Add Server... and enter the DHCP server's name or IP.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'DHCP'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\dhcpmgmt.msc"
