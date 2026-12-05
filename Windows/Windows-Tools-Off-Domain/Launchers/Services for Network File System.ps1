#Requires -Version 7.0
<#
    Services for Network File System (NFS)

    In the console, right-click Services for NFS > Connect to another computer...
    and enter the NFS server.
#>

. "$PSScriptRoot\Launcher-Functions.ps1"
Hide-ConsoleWindow

$account = Get-DomainAccount -ToolName 'Services for Network File System'

Start-DomainTool -Account $account -Program "mmc.exe $env:windir\system32\nfsmgmt.msc"
