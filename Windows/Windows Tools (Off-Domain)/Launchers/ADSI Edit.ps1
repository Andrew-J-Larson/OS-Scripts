#Requires -Version 7.0
<#
    ADSI Edit

    Use Action > Connect to... and enter a domain controller under 'Select or type a domain or server'.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'ADSI Edit'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\adsiedit.msc"
