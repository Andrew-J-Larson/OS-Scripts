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
    Install the Services for NFS admin tools on this PC.

    These aren't part of RSAT; they're a Windows optional feature
    (NFS-Administration, under "Services for NFS" in Turn Windows features
    on or off). Only the admin tools are installed, not the NFS client.
    Built into Windows, so no download is needed. Skips the install if it's
    already there.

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

function Install-OptionalFeatures {
    # Turns on Windows optional features (the "Turn Windows features on or off"
    # kind) by exact name, plus any parent features they need. Features that
    # are already on are skipped. No automatic restart.
    param([Parameter(Mandatory)][string[]]$FeatureNames)

    Import-DismModule
    $ProgressPreference = 'SilentlyContinue'

    foreach ($featureName in $FeatureNames) {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName $featureName -ErrorAction SilentlyContinue
        if (-not $feature) {
            Write-Host "Not available on this PC: $featureName" -ForegroundColor Yellow
            continue
        }
        if ("$($feature.State)" -eq 'Enabled') {
            Write-Host "Already installed: $featureName"
            continue
        }
        if ("$($feature.State)" -eq 'EnablePending') {
            # Turned on, but waiting for a restart to finish.
            Write-Host "Already installed, finishes after a restart: $featureName" -ForegroundColor Yellow
            $script:RestartNeeded = $true
            continue
        }

        Write-Host "Installing: $featureName"
        try {
            $result = Enable-WindowsOptionalFeature -Online -FeatureName $featureName -All -NoRestart -ErrorAction Stop
            Write-Host 'Success.' -ForegroundColor Green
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

Install-OptionalFeatures -FeatureNames 'NFS-Administration'

Write-Host ''
if ($script:RestartNeeded) {
    Write-Host 'Restart the PC to finish installing. Tools waiting for the restart get their'      -ForegroundColor Yellow
    Write-Host 'normal shortcuts only after it, so run Install-Shortcuts.bat again afterwards.' -ForegroundColor Yellow
}
Read-Host 'Done. Press Enter to close'
