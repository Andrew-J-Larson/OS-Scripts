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
    Uninstall the Windows Tools (Off-Domain) shortcuts from this PC.

    Removes the Start Menu shortcuts, the Programs and Features entry, the
    remembered sign-in choices (last username and account choice) for the
    Windows user running it, and the installed files in Program Files. The
    original Administrative Tools shortcuts and the RSAT tools themselves
    are not touched. Names and folders come from Package-Settings.json.

    Runs from the package folder, from the installed copy, or from
    Settings > Apps > Installed apps. -Quiet skips the confirmation and the
    final pause:  Uninstall-Shortcuts.bat -Quiet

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

# Main folder for the shortcuts, inside Administrative Tools. Tools whose
# originals are in a subfolder have an Off-Domain folder inside that subfolder.
$StartMenuDir      = Join-Path $AdminToolsDir $settings.StartMenuFolderName

$Quiet = $Arguments -match '(^|\s)[-/]Quiet(\s|$)'

if (-not $Quiet) {
    $answer = Read-Host "Uninstall $PackageName from this PC? (Y/N)"
    if ($answer -notmatch '^(y|yes)$') { exit }
}

# Read before the Programs and Features entry is removed below.
# Use the install folder the installer recorded, in case its name differs
# from now (for example if the PC's language changed since).
$recordedInstall = (Get-ItemProperty $UninstallKey -Name InstallLocation -ErrorAction SilentlyContinue).InstallLocation
if ($recordedInstall) { $InstallDir = $recordedInstall }

# --- Shortcuts ---
# Every folder the installer recorded, plus any Off-Domain folder inside
# Administrative Tools (in case the record is missing).
$recorded = (Get-ItemProperty $UninstallKey -Name StartMenuFolders -ErrorAction SilentlyContinue).StartMenuFolders
$folders  = @($recorded) +
            @(Get-ChildItem $AdminToolsDir -Recurse -Directory -ErrorAction SilentlyContinue |
              Where-Object Name -eq $settings.StartMenuFolderName | ForEach-Object FullName) |
            Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique
foreach ($folder in $folders) {
    Remove-Item $folder -Recurse -Force
    Write-Host "Removed shortcuts: $folder" -ForegroundColor Green
}

# --- Programs and Features entry ---
if (Test-Path $UninstallKey) {
    Remove-Item $UninstallKey -Recurse -Force
    Write-Host 'Removed Programs and Features entry.' -ForegroundColor Green
}

# --- Remembered sign-in choices for the current Windows user ---
$userSettings = 'HKCU:\Software\Windows Tools (Off-Domain)'
if (Test-Path $userSettings) {
    Remove-Item $userSettings -Recurse -Force
    Write-Host 'Removed remembered sign-in choices.' -ForegroundColor Green
}

$removeFiles = Test-Path $InstallDir
if ($removeFiles) { Write-Host "Removing files: $InstallDir" -ForegroundColor Green }

Write-Host ''
Write-Host 'Uninstall complete.' -ForegroundColor Green
if (-not $Quiet) { Read-Host 'Press Enter to close' }

# --- Installed files ---
# Done last: this .bat may be running from inside the install folder, so a
# hidden cmd.exe deletes the folder a few seconds after this window closes.
if ($removeFiles) {
    Set-Location $env:SystemRoot
    Start-Process cmd.exe -WindowStyle Hidden -ArgumentList "/c timeout /t 3 /nobreak >nul & rmdir /s /q `"$InstallDir`""
}
