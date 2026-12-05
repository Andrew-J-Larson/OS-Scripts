#Requires -Version 7.0
<#
    Windows Server Update Services

    Use Actions > Connect to Server... and enter the WSUS server and port.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Windows Server Update Services'

Start-DomainTool -Account $account -Program "mmc.exe `"$env:ProgramFiles\Update Services\AdministrationSnapin\wsus.msc`""
