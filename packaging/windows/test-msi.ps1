# Installs, runs and uninstalls the MSI silently, as the account that runs it. The windows-msi workflow runs this as a
# standard user, who has no administrator rights to fall back on. Prints what it did; the last line is OK or FAILED.
param([string]$Msi, [string]$Version)
$ErrorActionPreference = 'Stop'
try {
    $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if ($me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'run this as a standard user' }
    "user: $([Environment]::UserName), not an administrator"
    # Started from another account, this process has that account's environment: use this account's own profile.
    $sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $h = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid").ProfileImagePath
    $env:USERPROFILE = $h
    $env:APPDATA = "$h\AppData\Roaming"
    $env:LOCALAPPDATA = "$h\AppData\Local"
    $env:TEMP = $env:TMP = "$h\AppData\Local\Temp"
    $dir = "$env:LOCALAPPDATA\Programs\BorderCheck"
    $lnk = "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\BorderCheck - check this computer.lnk"
    $log = Join-Path $env:TEMP 'msi.log'
    "folders: $dir | $lnk"
    function Msi([string]$what) {
        $p = Start-Process msiexec -ArgumentList $what, "`"$Msi`"", '/qn', '/norestart', '/l*v', "`"$log`"" -Wait -PassThru
        if ($p.ExitCode -ne 0) { Get-Content $log -Tail 40; throw "msiexec $what exited $($p.ExitCode)" }
    }
    function Entry {
        # Windows Installer may list a per-user product in either hive.
        foreach ($k in Get-ChildItem 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall' -ErrorAction SilentlyContinue) {
            if ($k.GetValue('DisplayName') -eq 'BorderCheck') {
                [pscustomobject]@{ Key = $k.Name; Version = $k.GetValue('DisplayVersion'); Publisher = $k.GetValue('Publisher') }
            }
        }
    }

    Msi '/i'
    $out = & "$dir\bordercheck.exe" -version
    if ($out -notmatch [regex]::Escape($Version)) { throw "the installed exe says '$out'" }
    "installed: $out in $dir"
    $e = Entry
    if (-not $e -or $e.Version -ne $Version) { throw 'not in the list of installed apps' }
    "listed: $($e.Version), $($e.Publisher), $($e.Key)"
    if (-not (Test-Path $lnk)) { throw "no shortcut at $lnk" }
    $sc = (New-Object -ComObject WScript.Shell).CreateShortcut($lnk)
    "shortcut: $($sc.TargetPath) $($sc.Arguments) in $($sc.WorkingDirectory)"
    # What the shortcut does, with /c for /k so that it ends. 0 or 1 is a finished check, 2 an error.
    Push-Location $sc.WorkingDirectory
    & $sc.TargetPath /c ($sc.Arguments -replace '^/k ', '')
    $code = $LASTEXITCODE
    Pop-Location
    if ($code -notin 0, 1) { throw "the check exited $code" }
    if (Get-ScheduledTask -TaskName bordercheck -ErrorAction SilentlyContinue) { throw 'the MSI set up the hourly task' }

    Msi '/x'
    if ((Test-Path $dir) -or (Test-Path $lnk) -or (Entry)) { throw 'uninstalling left something behind' }
    'uninstalled cleanly'
    'OK'
} catch { "$_"; 'FAILED' }
