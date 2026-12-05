#Requires -Version 7.0
<#
    DNS

    The console asks which DNS server to connect to when it opens.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'DNS'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\dnsmgmt.msc"
