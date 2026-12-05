#Requires -Version 7.0
<#
    Group Policy Management

    If it can't find a domain on open, right-click Group Policy Management > Add Forest.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Group Policy Management'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\gpmc.msc"
