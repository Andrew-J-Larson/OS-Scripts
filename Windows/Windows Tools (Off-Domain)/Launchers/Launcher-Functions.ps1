<#
    Shared functions for the tool launch scripts in this folder.
    Each one loads this file with:  . "$PSScriptRoot\Launcher-Functions.ps1"

    Each tool asks for the domain account in Windows' sign-in window, checks
    it against a domain controller, then starts the tool the same way
    "runas /netonly" does: as you on this PC, but using the domain account for
    every network connection it makes. That lets a PC that isn't joined to
    the domain manage the domain.
#>

# Title for this package's pop-up windows: the Administrative Tools folder's
# name as Windows shows it ("Windows Tools" on Windows 11, translated on other
# languages) plus the shortcut suffix from Package-Settings.json, for example
# "Windows Tools (Off-Domain)".
$AppTitle = $null
try { $AppTitle = (New-Object -ComObject Shell.Application).Namespace("$env:ProgramData\Microsoft\Windows\Start Menu\Programs").ParseName('Administrative Tools').Name } catch { }
if ([string]::IsNullOrWhiteSpace($AppTitle)) { $AppTitle = 'Windows Tools' }
$titleSuffix = ' (Off-Domain)'
try { $titleSuffix = (Get-Content (Join-Path (Split-Path $PSScriptRoot -Parent) 'Package-Settings.json') -Raw -ErrorAction Stop | ConvertFrom-Json).ShortcutSuffix } catch { }
$AppTitle = "$AppTitle$titleSuffix"

# ---------------------------------------------------------------------------
# Windows functions for the sign-in window and for starting tools.
#
# PowerShell 7 can't show Windows' own sign-in window, and runas.exe can't be
# handed a password. These declarations (C#, compiled in memory on first use)
# tell PowerShell how to call the Windows functions that do both. All the
# logic stays in PowerShell below.
# ---------------------------------------------------------------------------
function Initialize-NetOnlyNative {
    if ('NetOnly.Native' -as [type]) { return }

    Add-Type -Namespace NetOnly -Name Native -UsingNamespace System.Text -MemberDefinition @'
[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct CREDUI_INFO { public int cbSize; public IntPtr hwndParent; public string pszMessageText; public string pszCaptionText; public IntPtr hbmBanner; }

[DllImport("credui.dll", CharSet = CharSet.Unicode)]
public static extern int CredUIPromptForWindowsCredentials(ref CREDUI_INFO info, int authError, ref uint authPackage,
    IntPtr inBuffer, uint inBufferSize, out IntPtr outBuffer, out uint outBufferSize, ref bool save, int flags);

[DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool CredPackAuthenticationBuffer(int flags, string userName, string password, IntPtr packed, ref int packedSize);

[DllImport("credui.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool CredUnPackAuthenticationBuffer(int flags, IntPtr buffer, uint bufferSize,
    StringBuilder user, ref int userLength, StringBuilder domain, ref int domainLength, IntPtr password, ref int passwordLength);

[DllImport("ole32.dll")] public static extern void CoTaskMemFree(IntPtr ptr);

[StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
public struct STARTUPINFO { public int cb; public string lpReserved, lpDesktop, lpTitle;
    public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError; }

[StructLayout(LayoutKind.Sequential)]
public struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }

[DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern bool CreateProcessWithLogonW(string user, string domain, IntPtr password, int logonFlags,
    string appName, StringBuilder commandLine, int creationFlags, IntPtr environment, string currentDirectory,
    ref STARTUPINFO startupInfo, out PROCESS_INFORMATION processInfo);

// Starts a program with network-only credentials and returns 0, or the
// Windows error code, read right away so nothing else can overwrite it.
public static int StartNetOnly(string user, string domain, IntPtr password, string appName,
    string commandLine, IntPtr environment, string currentDirectory, out PROCESS_INFORMATION processInfo) {
    var startup = new STARTUPINFO(); startup.cb = Marshal.SizeOf(startup);
    int flags = 0x10;                                     // own console window
    if (environment != IntPtr.Zero) { flags |= 0x400; }   // environment block is Unicode
    if (CreateProcessWithLogonW(user, domain, password, 2 /* network credentials only, like runas /netonly */,
        appName, new StringBuilder(commandLine), flags, environment,
        currentDirectory, ref startup, out processInfo)) { return 0; }
    return Marshal.GetLastWin32Error();
}

[DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr handle);
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")]   public static extern bool ShowWindow(IntPtr window, int command);
[DllImport("user32.dll")]   public static extern bool SetForegroundWindow(IntPtr window);
[DllImport("user32.dll")]   public static extern bool AllowSetForegroundWindow(int processId);
[DllImport("user32.dll")]   public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")]   public static extern int GetWindowThreadProcessId(IntPtr window, IntPtr processId);
[DllImport("user32.dll")]   public static extern bool AttachThreadInput(int fromThread, int toThread, bool attach);
[DllImport("user32.dll")]   public static extern bool BringWindowToTop(IntPtr window);
[DllImport("kernel32.dll")] public static extern int GetCurrentThreadId();
'@
}

function Hide-ConsoleWindow {
    # Hides this script's own window. The tool scripts only show windows
    # (sign-in, prompts, errors), so the terminal isn't needed.
    Initialize-NetOnlyNative
    $window = [NetOnly.Native]::GetConsoleWindow()
    if ($window -ne [IntPtr]::Zero) { [void][NetOnly.Native]::ShowWindow($window, 0) }
}

function Show-Message {
    # Shows a message in a pop-up window.
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Error', 'Warning', 'Information')][string]$Icon = 'Information'
    )

    Add-Type -AssemblyName System.Windows.Forms
    [void][System.Windows.Forms.MessageBox]::Show($Message, $AppTitle, 'OK', $Icon)
}

function Stop-WithError {
    # Shows an error in a pop-up window, then stops the script.
    param([Parameter(Mandatory)][string]$Message)

    Show-Message -Message $Message -Icon Error
    exit 1
}

function Read-TargetComputer {
    # Asks which computer to manage, in a small window.
    # Blank (or Cancel) means "choose it later inside the console".
    Add-Type -AssemblyName Microsoft.VisualBasic
    $computer = [Microsoft.VisualBasic.Interaction]::InputBox(
        "Computer to manage.`n`nLeave blank to choose it inside the console.",
        $AppTitle, '')
    return "$computer".Trim()
}

function Get-DomainController {
    # Finds a domain controller for the username's domain.
    # Tries the DC service (SRV) record first, which returns a DC name; if that
    # fails, falls back to the domain's own A record, which returns a DC IP.
    param([Parameter(Mandatory)][string]$User)

    $domain = ([System.Net.Mail.MailAddress]$User).Host

    try {
        $srv = Resolve-DnsName "_ldap._tcp.dc._msdcs.$domain" -Type SRV -ErrorAction Stop |
               Where-Object NameTarget |
               Sort-Object Priority, Weight |
               Select-Object -First 1
        if ($srv) { return $srv.NameTarget }
    }
    catch { }

    try {
        $a = Resolve-DnsName $domain -Type A -ErrorAction Stop |
             Where-Object IPAddress |
             Select-Object -First 1
        if ($a) { return $a.IPAddress }
    }
    catch { }

    Stop-WithError "Could not find a domain controller for $domain.`n`nCheck that this PC can resolve the domain in DNS (VPN connected?)."
}

function Test-DomainCredential {
    # Checks a username and password against a domain controller.
    # Returns 0 if they work, or if the DC can't be reached to check (the tool
    # itself will then report the connection problem). Otherwise returns the
    # Windows reason the sign-in failed, such as 1326 for a wrong user name or
    # password, which the sign-in window can show.
    param(
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][string]$Server
    )

    # Wrong password, account restrictions, expired or locked out, and similar.
    $signInErrors = 1326, 1327, 1328, 1329, 1330, 1331, 1793, 1907, 1909

    $entry = $null
    try {
        # The directory lookup needs the password as plain text; it's only held for this check.
        $entry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$Server",
            $Credential.UserName, $Credential.GetNetworkCredential().Password)
        $entry.RefreshCache()
        return 0
    }
    catch {
        $exception = $_.Exception
        while ($exception.InnerException) { $exception = $exception.InnerException }

        # Windows errors arrive as 0x8007xxxx, where xxxx is the reason code.
        $isWindowsError = (($exception.HResult -shr 16) -band 0xFFFF) -eq 0x8007
        $code           = $exception.HResult -band 0xFFFF
        if ($isWindowsError -and $code -in $signInErrors) { return $code }
        return 0
    }
    finally {
        if ($entry) { $entry.Dispose() }
    }
}

# Where the last-used username is remembered, per Windows user.
$UserSettingsKey = 'HKCU:\Software\Windows Tools (Off-Domain)'

function Get-DomainCredential {
    # Asks for the domain account in Windows' sign-in window, checks it against
    # a domain controller, and returns it. Shows the window again, with the
    # reason, until it works. Cancel stops the script.
    param([Parameter(Mandatory)][string]$ToolName)

    Initialize-NetOnlyNative
    $marshal = [Runtime.InteropServices.Marshal]

    # The signed-in account's domain, added to usernames typed without one
    # (for example "admin" becomes "admin@nwpump.com"). None for a local account.
    $currentUser   = Get-CurrentUserUpn
    $defaultDomain = if ($currentUser) { ($currentUser -split '@', 2)[1] } else { $null }
    $accountHint   = if ($defaultDomain) { "Domain: $defaultDomain. Enter just the username, or username@domain.local for another domain." }
                     else { 'Enter your domain account as username@domain.local.' }

    $baseMessage = "$accountHint`n`n" +
                   "$ToolName uses it to connect to domain servers. It's not used to sign in to this PC."
    $message   = $baseMessage
    $authError = 0
    $userName  = (Get-ItemProperty $UserSettingsKey -Name LastUserName -ErrorAction SilentlyContinue).LastUserName

    while ($true) {
        # --- Show the sign-in window, with the username filled in if known ---
        $info = [NetOnly.Native+CREDUI_INFO]::new()
        $info.cbSize         = $marshal::SizeOf($info)
        $info.pszCaptionText = "Domain sign-in for $ToolName"
        $info.pszMessageText = $message

        # Fill in the username: just the name if it's in the detected domain
        # (for example "drew"), otherwise the full user@domain.
        $prefill = $userName
        if ($prefill -and $defaultDomain -and $prefill.EndsWith("@$defaultDomain", [StringComparison]::OrdinalIgnoreCase)) {
            $prefill = $prefill.Substring(0, $prefill.Length - $defaultDomain.Length - 1)
        }

        $inBuffer = [IntPtr]::Zero; $inSize = 0
        if ($prefill) {
            # 4 = plain username/password format, matching the window below
            [void][NetOnly.Native]::CredPackAuthenticationBuffer(4, $prefill, '', [IntPtr]::Zero, [ref]$inSize)
            $inBuffer = $marshal::AllocCoTaskMem($inSize)
            if (-not [NetOnly.Native]::CredPackAuthenticationBuffer(4, $prefill, '', $inBuffer, [ref]$inSize)) {
                $marshal::FreeCoTaskMem($inBuffer); $inBuffer = [IntPtr]::Zero; $inSize = 0
            }
        }

        $package = [uint32]0; $save = $false; $outBuffer = [IntPtr]::Zero; $outSize = [uint32]0
        $result = [NetOnly.Native]::CredUIPromptForWindowsCredentials([ref]$info, $authError, [ref]$package,
            $inBuffer, [uint32]$inSize, [ref]$outBuffer, [ref]$outSize, [ref]$save,
            0x1)   # 0x1 = plain username/password, not tied to this PC's sign-in
        if ($inBuffer -ne [IntPtr]::Zero) { $marshal::FreeCoTaskMem($inBuffer) }
        if ($result -eq 1223) { exit }   # Cancel
        if ($result -ne 0) { Stop-WithError "The sign-in window couldn't be shown (error $result)." }

        # --- Read the username, and the password straight into a SecureString ---
        $userText   = [Text.StringBuilder]::new(513); $userLength   = 513
        $domainText = [Text.StringBuilder]::new(337); $domainLength = 337
        $passwordLength = 256
        $passwordBuffer = $marshal::AllocHGlobal(512)
        try {
            $unpacked = [NetOnly.Native]::CredUnPackAuthenticationBuffer(0, $outBuffer, $outSize,
                $userText, [ref]$userLength, $domainText, [ref]$domainLength, $passwordBuffer, [ref]$passwordLength)

            $password = [securestring]::new()
            if ($unpacked) {
                for ($i = 0; $i -lt $passwordLength; $i++) {
                    $char = [char]$marshal::ReadInt16($passwordBuffer, $i * 2)
                    if ($char -eq [char]0) { break }
                    $password.AppendChar($char)
                }
            }
            $password.MakeReadOnly()
        }
        finally {
            # Wipe the password from memory.
            for ($i = 0; $i -lt 512; $i++) { $marshal::WriteByte($passwordBuffer, $i, 0) }
            $marshal::FreeHGlobal($passwordBuffer)
            for ($i = 0; $i -lt $outSize; $i++) { $marshal::WriteByte($outBuffer, $i, 0) }
            [NetOnly.Native]::CoTaskMemFree($outBuffer)
        }
        if (-not $unpacked) { Stop-WithError "The sign-in details couldn't be read." }

        $userName = $userText.ToString().Trim()
        if ($domainText.Length -gt 0) { $userName = "$($domainText.ToString())\$userName" }

        # --- Add the signed-in account's domain if none was typed ---
        if ($defaultDomain -and $userName -and $userName -notmatch '[@\\]') {
            $userName = "$userName@$defaultDomain"
        }

        # --- Check the username format ---
        if ($userName -notlike '*@*.*') {
            $message   = "That username format isn't supported.`n`n$baseMessage"
            $authError = 0
            continue
        }
        $message    = $baseMessage
        $credential = [pscredential]::new($userName, $password)

        # --- Check the password against a domain controller ---
        $dc        = Get-DomainController -User $userName
        $authError = Test-DomainCredential -Credential $credential -Server $dc
        if ($authError -ne 0) { continue }   # the window shows Windows' reason, e.g. wrong password

        # --- Remember the username for next time ---
        if (-not (Test-Path $UserSettingsKey)) { New-Item $UserSettingsKey -Force | Out-Null }
        Set-ItemProperty $UserSettingsKey -Name LastUserName -Value $userName

        return $credential
    }
}

function Start-NetOnly {
    # Starts a program with network-only credentials, the same as
    # "runas /netonly": it runs as you on this PC, but uses the domain
    # account for every network connection it makes.
    #
    # By default the tool runs with your normal rights, without asking to
    # elevate: consoles like MMC ask for admin rights, which would need a UAC
    # prompt (and fail from here with error 740). Managing the domain doesn't
    # need local admin rights. -AllowElevation lets a tool that truly needs
    # them ask for them.
    param(
        [Parameter(Mandatory)][pscredential]$Credential,
        [Parameter(Mandatory)][string]$Program,
        [switch]$AllowElevation
    )

    Initialize-NetOnlyNative
    $marshal = [Runtime.InteropServices.Marshal]

    # Environment for the tool: a copy of this one, plus RunAsInvoker, which
    # tells Windows to run it with the current rights instead of elevating.
    $environment = [IntPtr]::Zero
    if (-not $AllowElevation) {
        $variables = [Environment]::GetEnvironmentVariables()
        $variables['__COMPAT_LAYER'] = 'RunAsInvoker'
        $block = (($variables.Keys | Sort-Object | ForEach-Object { "$_=$($variables[$_])" }) -join "`0") + "`0`0"
        $environment = $marshal::StringToHGlobalUni($block)
    }

    # Split off the program file and find its full path, so Windows
    # doesn't have to search for it.
    $file, $arguments = $Program -split ' ', 2
    $filePath = (Get-Command $file -CommandType Application -ErrorAction SilentlyContinue |
                 Select-Object -First 1).Source
    if (-not $filePath) { Stop-WithError "Couldn't find $file on this PC." }
    $commandLine = "`"$filePath`" $arguments".Trim()

    $user = $Credential.UserName; $domain = $null
    if ($user -match '^([^\\]+)\\(.+)$') { $domain = $Matches[1]; $user = $Matches[2] }

    # Let the tool come to the front when it opens. This script was just
    # showing the sign-in window, so Windows lets it pass that permission on.
    [void][NetOnly.Native]::AllowSetForegroundWindow(-1)

    $process = [NetOnly.Native+PROCESS_INFORMATION]::new()
    $passwordPointer = $marshal::SecureStringToGlobalAllocUnicode($Credential.Password)
    try {
        $errorCode = [NetOnly.Native]::StartNetOnly($user, $domain, $passwordPointer,
            $filePath, $commandLine, $environment, $env:SystemRoot, [ref]$process)
    }
    finally {
        $marshal::ZeroFreeGlobalAllocUnicode($passwordPointer)   # wipes the password copy
        if ($environment -ne [IntPtr]::Zero) { $marshal::FreeHGlobal($environment) }
    }

    if ($errorCode -ne 0) {
        Stop-WithError "Couldn't start the tool:`n$commandLine`n`n$([ComponentModel.Win32Exception]::new($errorCode).Message) (error $errorCode)"
    }
    [void][NetOnly.Native]::CloseHandle($process.hThread)
    [void][NetOnly.Native]::CloseHandle($process.hProcess)

    Show-ToolWindow -ProcessId $process.dwProcessId
}

function Show-ToolWindow {
    # Brings a tool's window to the front as soon as it appears. Checks every
    # 0.2 seconds, and gives up after 15 seconds if the window never shows.
    param([Parameter(Mandatory)][int]$ProcessId)

    try {
        $tool     = Get-Process -Id $ProcessId -ErrorAction Stop
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline -and -not $tool.HasExited) {
            $tool.Refresh()
            if ($tool.MainWindowHandle -ne [IntPtr]::Zero) {
                Set-ForegroundWindowForced -Window $tool.MainWindowHandle
                break
            }
            Start-Sleep -Milliseconds 200
        }
    }
    catch { }
}

function Set-ForegroundWindowForced {
    # Brings a window to the front and makes it the active window.
    # Windows normally refuses this for background scripts, so this briefly
    # ties the script to the currently active window, which Windows accepts.
    # Retries for up to 2 seconds until the window is actually in front.
    param([Parameter(Mandatory)][IntPtr]$Window)

    $native   = [NetOnly.Native]
    $deadline = (Get-Date).AddSeconds(2)
    do {
        $foreground = $native::GetForegroundWindow()
        if ($foreground -eq $Window) { return }

        $thisThread       = $native::GetCurrentThreadId()
        $foregroundThread = $native::GetWindowThreadProcessId($foreground, [IntPtr]::Zero)
        $attached = ($foregroundThread -ne 0 -and $foregroundThread -ne $thisThread) -and
                    $native::AttachThreadInput($thisThread, $foregroundThread, $true)
        try {
            [void]$native::ShowWindow($Window, 9)   # 9 = restore if minimized, and show
            [void]$native::BringWindowToTop($Window)
            [void]$native::SetForegroundWindow($Window)
        }
        finally {
            if ($attached) { [void]$native::AttachThreadInput($thisThread, $foregroundThread, $false) }
        }
        Start-Sleep -Milliseconds 200
    } while ((Get-Date) -lt $deadline)
}

function Get-CurrentUserUpn {
    # The signed-in user's account name in user@domain form (for example
    # drew@nwpump.com), or $null for a local account that isn't in a domain.
    $upn = (& "$env:SystemRoot\System32\whoami.exe" /upn 2>$null | Select-Object -First 1)
    if ("$upn" -like '*@*.*') { return "$upn".Trim() }
    return $null
}

function Select-DomainAccount {
    # Asks which account to use for the domain, in a Windows choice window:
    # the signed-in account, or a different domain account.
    # Returns 'Current' or 'Other'. Cancel stops the script.
    param(
        [Parameter(Mandatory)][string]$ToolName,
        [Parameter(Mandatory)][string]$CurrentUser,
        [string]$Default = 'Current'
    )

    Add-Type -AssemblyName System.Windows.Forms
    [System.Windows.Forms.Application]::EnableVisualStyles()

    try {
        $page = [System.Windows.Forms.TaskDialogPage]::new()
        $page.Caption     = "Domain sign-in for $ToolName"
        $page.Heading     = "Which account should $ToolName use for the domain?"
        $page.Text        = "It's used to connect to domain servers. It doesn't change who is signed in to this PC."
        $page.AllowCancel = $true

        $current = [System.Windows.Forms.TaskDialogCommandLinkButton]::new(
            'My current account', "$CurrentUser`nNo password needed.")
        $other   = [System.Windows.Forms.TaskDialogCommandLinkButton]::new(
            'A different domain account', 'For example your admin account. You''ll enter its username and password next.')
        $page.Buttons.Add($current)
        $page.Buttons.Add($other)
        $page.Buttons.Add([System.Windows.Forms.TaskDialogButton]::Cancel)
        $page.DefaultButton = if ($Default -eq 'Other') { $other } else { $current }

        $choice = [System.Windows.Forms.TaskDialog]::ShowDialog($page,
            [System.Windows.Forms.TaskDialogStartupLocation]::CenterScreen)
        $result = if ($choice -eq $current) { 'Current' } elseif ($choice -eq $other) { 'Other' } else { 'Cancel' }
    }
    catch {
        # Fallback if the choice window can't be shown: a simple Yes/No/Cancel pop-up.
        $answer = [System.Windows.Forms.MessageBox]::Show(
            "Use your current account ($CurrentUser) for the domain?`n`nYes: current account, no password needed.`nNo: a different domain account, such as your admin account.",
            "Domain sign-in for $ToolName", 'YesNoCancel', 'Question')
        $result = switch ("$answer") { 'Yes' { 'Current' } 'No' { 'Other' } default { 'Cancel' } }
    }

    if ($result -eq 'Cancel') { exit }
    return $result
}

function Test-CurrentAccountAccess {
    # Checks that the signed-in account can reach a domain controller without a
    # password (single sign-on, the same way mapped drives connect).
    param([Parameter(Mandatory)][string]$Server)

    $entry = $null
    try {
        $entry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$Server")
        $entry.RefreshCache()
        return $true
    }
    catch { return $false }
    finally { if ($entry) { $entry.Dispose() } }
}

function Get-DomainAccount {
    # Decides which account a tool uses for the domain and returns it as
    # @{ UserName = 'user@domain'; Credential = <credential, or $null for the
    # signed-in account> }.
    #   - If you're signed in with a domain (or hybrid AD + Entra) account, asks
    #     whether to use it or a different account. Remembers the last choice.
    #   - The signed-in account is checked against a DC first; if it can't
    #     connect, offers a different account instead.
    #   - A different account is entered in Windows' sign-in window.
    param([Parameter(Mandatory)][string]$ToolName)

    $currentUser = Get-CurrentUserUpn
    if ($currentUser) {
        $lastChoice = (Get-ItemProperty $UserSettingsKey -Name LastAccountChoice -ErrorAction SilentlyContinue).LastAccountChoice
        $choice     = Select-DomainAccount -ToolName $ToolName -CurrentUser $currentUser -Default $lastChoice

        if (-not (Test-Path $UserSettingsKey)) { New-Item $UserSettingsKey -Force | Out-Null }
        Set-ItemProperty $UserSettingsKey -Name LastAccountChoice -Value $choice

        if ($choice -eq 'Current') {
            $dc = Get-DomainController -User $currentUser
            if (Test-CurrentAccountAccess -Server $dc) {
                return [pscustomobject]@{ UserName = $currentUser; Credential = $null }
            }

            Add-Type -AssemblyName System.Windows.Forms
            $answer = [System.Windows.Forms.MessageBox]::Show(
                "Your current account ($currentUser) couldn't connect to the domain from this PC.`n`n" +
                "Sign in with a different domain account instead?",
                "Domain sign-in for $ToolName", 'YesNo', 'Warning')
            if ("$answer" -ne 'Yes') { exit }
        }
    }

    $credential = Get-DomainCredential -ToolName $ToolName
    return [pscustomobject]@{ UserName = $credential.UserName; Credential = $credential }
}

function Start-DomainTool {
    # Starts a tool with the account from Get-DomainAccount:
    #   - a different account: network-only, like runas /netonly (Start-NetOnly)
    #   - the signed-in account: started normally, so it uses single sign-on
    # Either way the tool runs with your normal rights, without a UAC prompt.
    param(
        [Parameter(Mandatory)]$Account,
        [Parameter(Mandatory)][string]$Program
    )

    if ($Account.Credential) {
        Start-NetOnly -Credential $Account.Credential -Program $Program
        return
    }

    $file, $arguments = $Program -split ' ', 2
    $start = @{ FilePath = $file; PassThru = $true; ErrorAction = 'Stop' }
    if ($arguments) { $start.ArgumentList = $arguments }

    # RunAsInvoker: run with normal rights instead of asking to elevate.
    $env:__COMPAT_LAYER = 'RunAsInvoker'
    try   { $tool = Start-Process @start }
    catch { Stop-WithError "Couldn't start the tool:`n$Program`n`n$($_.Exception.Message)" }
    finally { Remove-Item Env:\__COMPAT_LAYER -ErrorAction SilentlyContinue }

    Show-ToolWindow -ProcessId $tool.Id
}
