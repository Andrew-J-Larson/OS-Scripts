#Requires -Version 7.0
<#
    Certification Authority

    If it doesn't prompt for a CA, right-click Certification Authority > Retarget Certification Authority.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Certification Authority'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\certsrv.msc"
