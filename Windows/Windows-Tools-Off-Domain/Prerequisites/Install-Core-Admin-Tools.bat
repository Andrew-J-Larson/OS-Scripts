<# : Batch part. Runs the rest of this file in PowerShell 7, then stops.
@echo off
rem cmd treats the first line as a label and skips it. PowerShell treats
rem everything between the two comment markers as a comment, so each one
rem only runs its own part of this file.
set "PSFile=%~f0"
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
    Install a core set of admin tools on this PC, instead of all of RSAT:

      - AD DS and AD LDS tools (ADUC, ADAC, Sites and Services, Domains and
        Trusts, ADSI Edit, AD PowerShell module)
      - BitLocker Recovery (tab in ADUC)
      - Certificate Services tools
      - DHCP and DNS tools
      - File Services tools (DFS Management, File Server Resource Manager)
      - Group Policy Management
      - Server Manager
      - Print Management (not part of RSAT)

    If other RSAT tools are installed, it offers to remove them so only the
    core set is left. Edit $coreTools below to change the set. Tools that
    are already installed are skipped.
    Installs from a Languages and Optional Features ISO if one is mounted, or
    if an .iso file is in this folder; otherwise downloads from Windows Update.

    Self-contained: the PowerShell is inside this .bat, no other files needed.
#>

# This file's path and folder (set by the batch part above).
$ThisFile   = $env:PSFile
$ThisFolder = Split-Path $ThisFile -Parent

# ---------------------------------------------------------------------------
# Restart as administrator if needed: runs this .bat again, elevated.
# ---------------------------------------------------------------------------
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process -FilePath $ThisFile -Verb RunAs
    exit
}

# ---------------------------------------------------------------------------
# Install helpers
# ---------------------------------------------------------------------------
function Test-PendingRestart {
    # True if Windows is waiting for a restart to finish installing updates or
    # features. Checks the same flags Windows sets for this.
    $flags = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach ($flag in $flags) { if (Test-Path $flag) { return $true } }
    return $false
}

function Import-DismModule {
    # Loads the DISM module. If it won't load natively in PowerShell 7 on this
    # build of Windows, loads it through Windows PowerShell compatibility instead.
    if (Get-Module Dism) { return }
    try   { Import-Module Dism -ErrorAction Stop }
    catch { Import-Module Dism -UseWindowsPowerShell -WarningAction SilentlyContinue }
}

function Find-FeatureFolder {
    # Returns the folder of feature packages on a mounted Languages and
    # Optional Features (LOF) ISO, or $null.
    param([Parameter(Mandatory)][string]$Root)

    foreach ($folder in (Join-Path $Root 'LanguagesAndOptionalFeatures'), $Root) {
        # Recognized by its Feature on Demand package files, which is what
        # RSAT tools and Print Management install from.
        if (Get-ChildItem $folder -Filter '*FoD-Package*.cab' -File -ErrorAction SilentlyContinue | Select-Object -First 1) {
            return $folder
        }
    }
    return $null
}

function Get-FeatureSource {
    # Looks for a Languages and Optional Features ISO to install from: one
    # that's already mounted, or an .iso file in this folder (mounted here).
    # Returns @{ Path; MountedIso } or $null.
    foreach ($volume in Get-Volume | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.DriveLetter }) {
        $folder = Find-FeatureFolder -Root "$($volume.DriveLetter):\"
        if ($folder) { return @{ Path = $folder; MountedIso = $null } }
    }

    foreach ($iso in Get-ChildItem $ThisFolder -Filter '*.iso' -File -ErrorAction SilentlyContinue) {
        try {
            $letter = (Mount-DiskImage -ImagePath $iso.FullName -PassThru -ErrorAction Stop | Get-Volume).DriveLetter
            $folder = Find-FeatureFolder -Root "$($letter):\"
            if ($folder) { return @{ Path = $folder; MountedIso = $iso.FullName } }
            Dismount-DiskImage -ImagePath $iso.FullName | Out-Null   # not a LOF ISO
        }
        catch { }
    }
    return $null
}

function Install-Capabilities {
    # Installs the Windows features whose names match the patterns, skipping
    # ones already installed. Uses the ISO if found, else Windows Update.
    param([Parameter(Mandatory)][string[]]$NamePatterns)

    Import-DismModule
    $ProgressPreference = 'SilentlyContinue'

    $capabilities = Get-WindowsCapability -Online | Where-Object {
        $name = $_.Name
        $NamePatterns | Where-Object { $name -like $_ }
    }

    # Installed, or installed and waiting for a restart to finish (Windows
    # reports that as InstallPending): both are skipped.
    $toInstall = $capabilities | Where-Object { "$($_.State)" -notin 'Installed', 'InstallPending' }
    foreach ($capability in $capabilities) {
        switch ("$($capability.State)") {
            'Installed'      { Write-Host "Already installed: $($capability.Name)" }
            'InstallPending' { Write-Host "Already installed, finishes after a restart: $($capability.Name)" -ForegroundColor Yellow; $script:RestartNeeded = $true }
        }
    }
    if (-not $toInstall) { return }

    $source = Get-FeatureSource
    if ($source) { Write-Host "Installing from ISO: $($source.Path)" -ForegroundColor Cyan }
    else { Write-Host 'No Languages and Optional Features ISO found. Downloading from Windows Update (can take 15+ minutes per feature).' -ForegroundColor Cyan }
    Write-Host ''

    try {
        foreach ($capability in $toInstall) {
            Write-Host "Installing: $($capability.Name)"
            $installed = $false
            if ($source) {
                try {
                    $result = Add-WindowsCapability -Online -Name $capability.Name -Source $source.Path -LimitAccess -ErrorAction Stop
                    if ($result.RestartNeeded) { $script:RestartNeeded = $true }
                    $installed = $true
                }
                catch { Write-Host 'Not on the ISO, or it failed from there. Trying Windows Update...' -ForegroundColor Yellow }
            }
            if (-not $installed) {
                try {
                    $result = Add-WindowsCapability -Online -Name $capability.Name -ErrorAction Stop
                    if ($result.RestartNeeded) { $script:RestartNeeded = $true }
                    $installed = $true
                }
                catch { Write-Host "Failed: $($_.Exception.Message)" -ForegroundColor Red }
            }
            if ($installed) { Write-Host 'Success.' -ForegroundColor Green }
            Write-Host ''
        }
    }
    finally {
        if ($source -and $source.MountedIso) { Dismount-DiskImage -ImagePath $source.MountedIso | Out-Null }
    }
}

function Get-InstalledCapabilities {
    # Returns the installed Windows optional features (capabilities) whose
    # names match any of the given patterns.
    param([Parameter(Mandatory)][string[]]$NamePatterns)

    Import-DismModule
    Get-WindowsCapability -Online | Where-Object {
        $name = $_.Name
        "$($_.State)" -eq 'Installed' -and ($NamePatterns | Where-Object { $name -like $_ })
    }
}

function Uninstall-Capabilities {
    # Removes the given Windows optional features (capabilities) by exact name.
    # No automatic restart.
    param([Parameter(Mandatory)][string[]]$Names)

    Import-DismModule
    $ProgressPreference = 'SilentlyContinue'

    foreach ($name in $Names) {
        Write-Host "Removing: $name"
        try {
            $result = Remove-WindowsCapability -Online -Name $name -ErrorAction Stop
            Write-Host 'Removed.' -ForegroundColor Green
            if ($result.RestartNeeded) { $script:RestartNeeded = $true }
        }
        catch {
            Write-Host "Failed: $($_.Exception.Message)" -ForegroundColor Red
        }
        Write-Host ''
    }
}

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
$script:RestartNeeded = $false   # set when anything waits for a restart

# Warn first if a restart is pending: Windows may refuse to install features
# until the PC restarts, which shows up as errors like 0x800f0950.
if (Test-PendingRestart) {
    Write-Host 'A restart is pending on this PC. Installs may fail (for example with error' -ForegroundColor Yellow
    Write-Host '0x800f0950) until it restarts. Restarting first is recommended.' -ForegroundColor Yellow
    if ((Read-Host 'Continue anyway? (Y/N)') -notmatch '^(y|yes)$') { exit }
    Write-Host ''
}

# Capability names without their version suffix (~~~~0.0.1.0); the * matches it.
$coreTools = @(
    'Rsat.ActiveDirectory.DS-LDS.Tools*'
    'Rsat.BitLocker.Recovery.Tools*'
    'Rsat.CertificateServices.Tools*'
    'Rsat.DHCP.Tools*'
    'Rsat.Dns.Tools*'
    'Rsat.FileServices.Tools*'
    'Rsat.GroupPolicy.Management.Tools*'
    'Rsat.ServerManager.Tools*'
    'Print.Management.Console*'
)

# --- Step 1: find installed RSAT tools that aren't in the core set ---
Write-Host 'Step 1: Checking for installed RSAT features outside the core set...' -ForegroundColor Cyan
$nonCore = Get-InstalledCapabilities -NamePatterns 'RSAT*' | Where-Object {
    $name = $_.Name
    -not ($coreTools | Where-Object { $name -like $_ })
}

# Ask first, so the rest can run without waiting on anyone.
$removeNonCore = $false
if ($nonCore) {
    Write-Host ''
    Write-Host 'These installed RSAT tools are not in the core set:' -ForegroundColor Yellow
    $nonCore | ForEach-Object { Write-Host "  - $($_.DisplayName)" }
    Write-Host ''
    $removeNonCore = (Read-Host 'Remove them, leaving only the core set? (Y/N)') -match '^(y|yes)$'
}
else {
    Write-Host 'None found.'
}
Write-Host ''

# --- Step 2: install the core set ---
Write-Host 'Step 2: Installing the core set (features already installed are skipped)...' -ForegroundColor Cyan
Install-Capabilities -NamePatterns $coreTools
Write-Host ''

# --- Step 3: remove the others, if chosen ---
if ($removeNonCore) {
    Write-Host 'Step 3: Removing RSAT features outside the core set...' -ForegroundColor Cyan
    Uninstall-Capabilities -Names $nonCore.Name
}

# Shortcuts only change when Install-Shortcuts.bat runs.
Write-Host ''
if ($script:RestartNeeded) {
    Write-Host 'Restart the PC to finish installing. Tools waiting for the restart get their'      -ForegroundColor Yellow
    Write-Host 'normal shortcuts only after it, so run Install-Shortcuts.bat again afterwards.' -ForegroundColor Yellow
}
else {
    Write-Host 'If the Off-Domain shortcuts are installed, run Install-Shortcuts.bat again to update them.' -ForegroundColor Cyan
}
Read-Host 'Done. Press Enter to close'
