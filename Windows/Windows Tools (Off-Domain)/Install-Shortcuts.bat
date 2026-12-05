<# : Batch part. Runs the rest of this file in PowerShell 7, then stops.
@echo off
rem cmd treats the first line as a label and skips it. PowerShell treats
rem everything between the two comment markers as a comment, so each one
rem only runs its own part of this file.
set "PSFile=%~f0"
set "PSArgs=%*"
where pwsh.exe >nul 2>&1 || (
    echo PowerShell 7 ^(pwsh.exe^) is required but was not found.
    echo Install PowerShell 7, then try again.
    pause
    exit /b 1
)
pwsh.exe -NoProfile -ExecutionPolicy Bypass -Command "Invoke-Expression (Get-Content -LiteralPath $env:PSFile -Raw)"
exit /b
#>

<#
    Install the domain tool shortcuts for all users of this PC.

      1. Copies the tool launch scripts (Launchers), the uninstaller and
         Package-Settings.json to Program Files, in a folder named the way
         Windows shows the Administrative Tools folder on this PC plus the
         suffix, for example "Windows Tools (Off-Domain)".
      2. Creates the shortcuts in their own Start Menu folder
         (an Off-Domain folder next to each original, for example
         Administrative Tools\Off-Domain and Administrative Tools\Remote
         Desktop Services\Off-Domain; shown in Windows Tools and in Start
         search). Each one starts
         PowerShell 7 directly with its tool's script, hidden.
      3. Adds an entry to Programs and Features so it can be uninstalled
         from there (Settings > Apps > Installed apps).

    Shortcuts are only created for tools installed on this PC: a tool is
    matched to its original shortcut in Administrative Tools (subfolders
    included), or for a few tools, to the program file it needs. Each
    shortcut copies the original's icon, and is named the way Windows shows
    the original on this PC (so it follows the PC's language) plus
    the suffix from Package-Settings.json, for example " (Off-Domain)".

    Names, version and folders come from Package-Settings.json.

    Run it again at any time, for example after installing more RSAT tools
    or after updating the scripts, to update the installed copy and rebuild
    the shortcuts.

    The PowerShell is inside this .bat (open it in Notepad to read it); it
    reads Package-Settings.json from the same folder.
#>

# This file's path and folder, and any arguments (set by the batch part above).
$ThisFile   = $env:PSFile
$ThisFolder = Split-Path $ThisFile -Parent
$Arguments  = "$env:PSArgs".Trim()

# ---------------------------------------------------------------------------
# Restart as administrator if needed: runs this .bat again, elevated, with
# the same arguments.
# ---------------------------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $restart = @{ FilePath = $ThisFile; Verb = 'RunAs' }
    if ($Arguments) { $restart.ArgumentList = $Arguments }
    Start-Process @restart
    exit
}

function Stop-WithError {
    # Shows an error and waits, so the window doesn't close before it can be read.
    param([Parameter(Mandatory)][string]$Message)
    Write-Host $Message -ForegroundColor Red
    Read-Host 'Press Enter to close'
    exit 1
}

# ---------------------------------------------------------------------------
# Settings, from Package-Settings.json next to this file
# ---------------------------------------------------------------------------
$settingsFile = Join-Path $ThisFolder 'Package-Settings.json'
if (-not (Test-Path $settingsFile)) { Stop-WithError "Settings file not found: $settingsFile" }
$settings = Get-Content $settingsFile -Raw | ConvertFrom-Json

$PackageVersion    = $settings.Version
$PackagePublisher  = $settings.Publisher
$StartMenuPrograms = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs"
$AdminToolsDir     = Join-Path $StartMenuPrograms 'Administrative Tools'
$UninstallKey      = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($settings.UninstallKeyName)"
$Suffix            = $settings.ShortcutSuffix     # added to each shortcut and subfolder name

# Install folder in Program Files: the Administrative Tools folder's name as
# Windows shows it on this PC ("Windows Tools" on Windows 11, translated on
# other languages), plus the suffix, for example
# "C:\Program Files\Windows Tools (Off-Domain)".
$adminToolsName = $null
try { $adminToolsName = (New-Object -ComObject Shell.Application).Namespace($StartMenuPrograms).ParseName('Administrative Tools').Name } catch { }
if ([string]::IsNullOrWhiteSpace($adminToolsName)) { $adminToolsName = 'Administrative Tools' }
foreach ($char in [IO.Path]::GetInvalidFileNameChars()) { $adminToolsName = $adminToolsName.Replace([string]$char, '_') }
$InstallDir        = Join-Path $env:ProgramFiles "$adminToolsName$Suffix"
$PackageName       = "$adminToolsName$Suffix"     # shown in Settings > Apps > Installed apps, e.g. "Windows Tools (Off-Domain)"

# Main folder for the shortcuts, inside the Administrative Tools folder (shown
# as Windows Tools on Windows 11), so it appears there with the other tools. Tools whose originals are in a subfolder
# get an Off-Domain folder inside that subfolder instead.
$StartMenuDir      = Join-Path $AdminToolsDir $settings.StartMenuFolderName

$sourceRoot = $ThisFolder
$system32   = "$env:SystemRoot\System32"
$pwshPath   = (Get-Process -Id $PID).Path   # the PowerShell 7 running this script

# The shortcuts start this PowerShell 7 directly. The Microsoft Store version
# is installed per user, so its path wouldn't work for other users.
if ($pwshPath -like '*\WindowsApps\*') {
    Write-Host "Warning: PowerShell 7 here is the Microsoft Store version ($pwshPath)." -ForegroundColor Yellow
    Write-Host 'The shortcuts may only work for you. The standard PowerShell 7 installer avoids this.' -ForegroundColor Yellow
    Write-Host ''
}

# If an earlier install used a different folder (for example before the
# PC's language changed), remove it; the new copy goes in $InstallDir.
$previousInstall = (Get-ItemProperty $UninstallKey -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
if ($previousInstall -and $previousInstall -ne $InstallDir -and (Test-Path $previousInstall) -and $previousInstall -ne $sourceRoot) {
    Remove-Item $previousInstall -Recurse -Force
    Write-Host "Removed old install folder: $previousInstall" -ForegroundColor Yellow
}

if ($sourceRoot -eq $InstallDir) {
    Stop-WithError 'This is the installed copy. Run Install-Shortcuts.bat from the original package folder instead.'
}

# Name     = the tool's script name (Launchers\<Name>.ps1).
# Original = the original shortcut file name in Administrative Tools.
# Or, for tools matched by file instead:
#   RequiredFile = create the shortcut only if this file exists
#   Icon         = icon to use if no original shortcut opens that file
$tools = @(
    # --- RSAT tools ---
    @{ Name = 'Active Directory Administrative Center';         Original = 'Active Directory Administrative Center.lnk' }
    @{ Name = 'Active Directory Domains and Trusts';            Original = 'Active Directory Domains and Trusts.lnk' }
    @{ Name = 'Active Directory Module for Windows PowerShell'; Original = 'Active Directory PowerShell Snap-In.lnk' }
    @{ Name = 'Active Directory Sites and Services';            Original = 'Active Directory Sites and Services.lnk' }
    @{ Name = 'Active Directory Users and Computers';           Original = 'Active Directory Users and Computers.lnk' }
    @{ Name = 'ADSI Edit';                                      Original = 'ADSIEdit.lnk' }
    @{ Name = 'Certification Authority';                        Original = 'Certification Authority.lnk' }
    @{ Name = 'DHCP';                                           Original = 'dhcp.lnk' }
    @{ Name = 'DNS';                                            Original = 'DNS.lnk' }
    @{ Name = 'Group Policy Management';                        Original = 'Group Policy Management.lnk' }
    @{ Name = 'Online Responder Management';                    Original = 'ocspresponder.lnk' }
    @{ Name = 'Server Manager';                                 Original = 'Server Manager.lnk' }
    @{ Name = 'Cluster-Aware Updating';                         Original = 'Cluster-Aware Updating.lnk' }
    @{ Name = 'DFS Management';                                 Original = 'DFS Management.lnk' }
    @{ Name = 'Failover Cluster Manager';                       Original = 'Failover Cluster Manager.lnk' }
    @{ Name = 'File Server Resource Manager';                   Original = 'File Server Resource Manager.lnk' }
    @{ Name = 'Network Load Balancing Manager';                 Original = 'Network Load Balancing Manager.lnk' }
    @{ Name = 'Remote Access Management';                       Original = 'DirectAccess Management.lnk' }
    @{ Name = 'Routing and Remote Access';                      Original = 'Routing and Remote Access.lnk' }
    @{ Name = 'Volume Activation Tools';                        Original = 'VATools.LNK' }
    @{ Name = 'Windows Server Update Services';                 Original = 'Windows Server Update Services.lnk' }

    # --- RSAT tools in the Remote Desktop Services subfolder ---
    @{ Name = 'Remote Desktop Gateway Manager';                 Original = 'RD Gateway Manager.lnk' }
    @{ Name = 'Remote Desktop Licensing Manager';               Original = 'RD Licensing Manager.lnk' }
    @{ Name = 'Remote Desktop Licensing Diagnoser';             Original = 'Remote Desktop Licensing Diagnosis.lnk' }

    # --- Separate optional features ---
    @{ Name = 'Print Management';                               Original = 'Print Management.lnk' }
    @{ Name = 'Services for Network File System';               Original = 'Services For Network File System.lnk' }

    # --- Built into Windows ---
    @{ Name = 'Component Services';                             Original = 'Component Services.lnk' }
    @{ Name = 'Computer Management';                            Original = 'Computer Management.lnk' }
    @{ Name = 'Event Viewer';                                   Original = 'Event Viewer.lnk' }
    @{ Name = 'Performance Monitor';                            Original = 'Performance Monitor.lnk' }
    @{ Name = 'Registry Editor';                                Original = 'Registry Editor.lnk' }
    @{ Name = 'Services';                                       Original = 'services.lnk' }
    @{ Name = 'System Information';                             Original = 'System Information.lnk' }
    @{ Name = 'Task Scheduler';                                 Original = 'Task Scheduler.lnk' }

    # --- Built into Windows, no original shortcut ---
    @{ Name = 'Microsoft Management Console'; RequiredFile = "$system32\mmc.exe";     Icon = "$system32\mmc.exe,0" }
    @{ Name = 'WMI Control';                  RequiredFile = "$system32\wmimgmt.msc"; Icon = "$system32\mmc.exe,0" }
)

# ---------------------------------------------------------------------------
# 1. Copy files to Program Files
# ---------------------------------------------------------------------------
Write-Host "Installing to: $InstallDir" -ForegroundColor Cyan

# Clear out a previous install so removed or renamed files don't linger.
foreach ($item in 'Launchers', 'Uninstall-Shortcuts.bat', 'Package-Settings.json') {
    $path = Join-Path $InstallDir $item
    if (Test-Path $path) { Remove-Item $path -Recurse -Force }
}
New-Item -ItemType Directory -Path "$InstallDir\Launchers" -Force | Out-Null

# Tool launch scripts and their shared functions.
Copy-Item "$sourceRoot\Launchers\*.ps1" "$InstallDir\Launchers"

# The uninstaller and the settings it reads. This installer stays in the
# package; it isn't needed once installed.
Copy-Item "$sourceRoot\Uninstall-Shortcuts.bat", "$sourceRoot\Package-Settings.json" $InstallDir

Copy-Item "$sourceRoot\Uninstall-Shortcuts.bat" $InstallDir

# Remove the "downloaded from the internet" mark, if the package had one.
Get-ChildItem $InstallDir -Recurse -File | Unblock-File

Write-Host 'Files copied.' -ForegroundColor Green
Write-Host ''

# ---------------------------------------------------------------------------
# 2. Create the shortcuts
# ---------------------------------------------------------------------------
# Each shortcut goes into an "Off-Domain" folder (StartMenuFolderName in
# Package-Settings.json) next to its original: Administrative Tools\Off-Domain
# for most tools, Administrative Tools\Remote Desktop Services\Off-Domain for
# the Remote Desktop tools, and so on. They show in Windows Tools (Control
# Panel, the Administrative Tools folder) next to the originals, and in Start
# search.
$folderName = $settings.StartMenuFolderName
Write-Host "Creating shortcuts in '$folderName' folders inside: $AdminToolsDir" -ForegroundColor Cyan

# Every original shortcut in Administrative Tools, including subfolders
# (some RSAT tools install into one, such as Remote Desktop Services), but
# not this package's own folders.
$originals = Get-ChildItem $AdminToolsDir -Recurse -Filter '*.lnk' |
             Where-Object { $_.Directory.Name -ne $folderName }

$shell    = New-Object -ComObject WScript.Shell
$shellApp = New-Object -ComObject Shell.Application   # reads the names Windows displays
$expected = @()   # full paths of the shortcuts that should exist

function Get-DisplayName {
    # The name Windows shows for a file or folder, in this PC's language
    # (for example services.lnk shows as "Services"). Falls back to $Default.
    param([string]$Path, [string]$Default)
    try {
        $name = $shellApp.Namespace((Split-Path $Path -Parent)).ParseName((Split-Path $Path -Leaf)).Name
        if ($name) { $name = $name -replace '\.lnk$', '' }
    }
    catch { $name = $null }
    if ([string]::IsNullOrWhiteSpace($name)) { $name = $Default }
    # Keep it usable as a file name.
    foreach ($char in [IO.Path]::GetInvalidFileNameChars()) { $name = $name.Replace([string]$char, '_') }
    return $name
}

foreach ($tool in $tools) {
    $scriptPath = Join-Path "$InstallDir\Launchers" "$($tool.Name).ps1"
    if (-not (Test-Path $scriptPath)) {
        Write-Host "Skipped (script missing): $scriptPath" -ForegroundColor Yellow
        continue
    }

    if ($tool.Original) {
        # Match the original shortcut by file name, in any subfolder.
        $original = $originals | Where-Object Name -eq $tool.Original | Select-Object -First 1
        if (-not $original) {
            Write-Host "Skipped (tool not installed): $($tool.Name)" -ForegroundColor DarkGray
            continue
        }

        # Reuse the original's icon.
        $originalShortcut = $shell.CreateShortcut($original.FullName)
        $icon = $originalShortcut.IconLocation
        if ([string]::IsNullOrWhiteSpace($icon) -or $icon.StartsWith(',')) {
            # No icon set on the original: it uses its target's icon. A .msc
            # console file has no icon of its own, so use MMC's for those.
            $icon = if ($originalShortcut.TargetPath -like '*.msc') { "$system32\mmc.exe,0" }
                    else { "$($originalShortcut.TargetPath),0" }
        }

        # Named the way Windows shows the original on this PC, so it matches
        # the PC's language; placed in an Off-Domain folder next to it.
        $displayName = Get-DisplayName -Path $original.FullName -Default $tool.Name
        $targetDir   = Join-Path $original.DirectoryName $folderName
    }
    else {
        if (-not (Test-Path $tool.RequiredFile)) {
            Write-Host "Skipped (not on this PC): $($tool.Name)" -ForegroundColor DarkGray
            continue
        }

        # No original shortcut: goes in Administrative Tools\Off-Domain.
        # Uses the icon of an original shortcut that opens the same console
        # file, if any. Only for .msc files: many shortcuts open mmc.exe.
        $fileName    = Split-Path $tool.RequiredFile -Leaf
        $icon        = $tool.Icon
        $displayName = $tool.Name
        $targetDir   = $StartMenuDir
        $lookFor     = if ($fileName -like '*.msc') { $originals } else { @() }
        foreach ($candidate in $lookFor) {
            $candidateShortcut = $shell.CreateShortcut($candidate.FullName)
            $opens = "$($candidateShortcut.TargetPath) $($candidateShortcut.Arguments)"
            if ($opens -like "*\$fileName*" -and
                -not [string]::IsNullOrWhiteSpace($candidateShortcut.IconLocation) -and
                -not $candidateShortcut.IconLocation.StartsWith(',')) {
                $icon        = $candidateShortcut.IconLocation
                $displayName = Get-DisplayName -Path $candidate.FullName -Default $tool.Name
                break
            }
        }
    }

    # Starts PowerShell 7 directly with the tool's script, hidden and
    # minimized, so no window shows before the sign-in prompts.
    $shortcutPath = Join-Path $targetDir "$displayName$Suffix.lnk"
    $isNew        = -not (Test-Path $shortcutPath)
    New-Item -ItemType Directory -Path $targetDir -Force | Out-Null

    $shortcut = $shell.CreateShortcut($shortcutPath)
    $shortcut.TargetPath       = $pwshPath
    $shortcut.Arguments        = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$scriptPath`""
    $shortcut.WorkingDirectory = "$InstallDir\Launchers"
    $shortcut.IconLocation     = $icon
    $shortcut.WindowStyle      = 7   # start minimized
    $shortcut.Description      = "Run $displayName with a domain account, from a PC that isn't joined to the domain"
    $shortcut.Save()

    $label = [IO.Path]::GetRelativePath($AdminToolsDir, $shortcutPath) -replace '\.lnk$', ''
    Write-Host "$(if ($isNew) { 'Created' } else { 'Updated' }): $label" -ForegroundColor Green
    $expected += $shortcutPath
}

# --- Clean up ---
# The folders are synced, not wiped: shortcuts above were created or updated
# in place (so pins aren't disturbed). Now delete this package's shortcuts
# that are no longer wanted (tool removed or renamed), from every Off-Domain
# folder in Administrative Tools and any folder an earlier install recorded,
# then remove those folders if they're left empty.
$recorded   = (Get-ItemProperty $UninstallKey -Name StartMenuFolders -ErrorAction SilentlyContinue).StartMenuFolders
$ourFolders = @(Get-ChildItem $AdminToolsDir -Recurse -Directory | Where-Object Name -eq $folderName | ForEach-Object FullName) +
              @($recorded) |
              Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique

foreach ($folder in $ourFolders) {
    Get-ChildItem $folder -Filter "*$Suffix.lnk" |
        Where-Object { $_.FullName -notin $expected } |
        ForEach-Object {
            Remove-Item $_.FullName -Force
            Write-Host "Removed: $([IO.Path]::GetRelativePath($AdminToolsDir, $_.FullName) -replace '\.lnk$', '')" -ForegroundColor Yellow
        }
    if (-not (Get-ChildItem $folder -Force)) { Remove-Item $folder -Force }
}

# The folders now holding shortcuts, recorded for the uninstaller.
$StartMenuFolders = @($expected | ForEach-Object { Split-Path $_ -Parent } | Sort-Object -Unique)

Write-Host "$($expected.Count) shortcut(s) in place."
Write-Host ''

# ---------------------------------------------------------------------------
# 3. Register in Programs and Features
# ---------------------------------------------------------------------------
Write-Host 'Registering in Programs and Features' -ForegroundColor Cyan

# Runs the installed Uninstall-Shortcuts.bat through cmd.exe. The doubled
# quotes keep the path intact when cmd.exe reads it.
$uninstallBat    = "$InstallDir\Uninstall-Shortcuts.bat"
$uninstallCmd    = "`"$system32\cmd.exe`" /c `"`"$uninstallBat`"`""
$quietCmd        = "`"$system32\cmd.exe`" /c `"`"$uninstallBat`" -Quiet`""
$sizeKB          = [int][Math]::Ceiling((Get-ChildItem $InstallDir -Recurse -File | Measure-Object Length -Sum).Sum / 1KB)

New-Item -Path $UninstallKey -Force | Out-Null
$values = [ordered]@{
    DisplayName          = $PackageName
    DisplayVersion       = $PackageVersion
    Publisher            = $PackagePublisher
    Comments             = 'Shortcuts that run admin tools with a domain account from PCs not joined to the domain.'
    InstallLocation      = $InstallDir
    InstallDate          = (Get-Date -Format 'yyyyMMdd')
    DisplayIcon          = "$system32\mmc.exe,0"
    UninstallString      = $uninstallCmd
    QuietUninstallString = $quietCmd
}
foreach ($name in $values.Keys) {
    New-ItemProperty -Path $UninstallKey -Name $name -Value $values[$name] -PropertyType String -Force | Out-Null
}
foreach ($name in 'NoModify', 'NoRepair') {
    New-ItemProperty -Path $UninstallKey -Name $name -Value 1 -PropertyType DWord -Force | Out-Null
}
New-ItemProperty -Path $UninstallKey -Name 'EstimatedSize' -Value $sizeKB -PropertyType DWord -Force | Out-Null
# The shortcut folders this install created, read by the uninstaller.
New-ItemProperty -Path $UninstallKey -Name 'StartMenuFolders' -Value ([string[]]$StartMenuFolders) -PropertyType MultiString -Force | Out-Null

Write-Host "Registered as: $PackageName $PackageVersion" -ForegroundColor Green
Write-Host ''
Write-Host 'Install complete.' -ForegroundColor Green
Read-Host 'Press Enter to close'
