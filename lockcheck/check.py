"""If this computer were lost or stolen today, what would the finder get? Reads settings only.
A fact that could not be read is reported as unknown, never as fine."""
import platform
import subprocess

from .alerts import make


def run(*cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def ps(command):
    return run("powershell", "-NoProfile", "-NonInteractive", "-Command", command)


def number(v):
    return int(v) if v and v.lstrip("-").isdigit() else None


def windows():
    vol = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus")
    auto = ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon').AutoAdminLogon")
    idle = ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').InactivityTimeoutSecs")
    saver = ps("$d=Get-ItemProperty 'HKCU:\\Control Panel\\Desktop'; if($d.ScreenSaveActive -eq '1' -and $d.ScreenSaverIsSecure -eq '1'){$d.ScreenSaveTimeOut}else{0}")
    fw = ps("(Get-NetFirewallProfile | Where-Object {-not $_.Enabled}).Count")
    lock = number(idle) or number(saver)
    return {"disk_encrypted": None if vol is None else vol == "On",
            "auto_login": None if auto is None else auto == "1",
            "lock_seconds": lock if lock is not None else None,
            "firewall_on": None if fw is None else fw == "0"}


def mac():
    fv, fw = run("fdesetup", "status"), run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    auto = run("defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser")
    return {"disk_encrypted": None if fv is None else "FileVault is On" in fv,
            "auto_login": bool(auto), "lock_seconds": None,
            "firewall_on": None if fw is None else "enabled" in fw.lower()}


def linux():
    src = run("findmnt", "-no", "SOURCE", "/")
    types = run("lsblk", "-nso", "TYPE", src.split("[")[0]) if src and src.startswith("/dev/") else None
    idle = run("gsettings", "get", "org.gnome.desktop.session", "idle-delay")
    locks = run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled")
    lock = None
    if idle and locks:
        lock = number(idle.split()[-1]) if locks == "true" else 0
    return {"disk_encrypted": None if types is None else "crypt" in types.split(),
            "auto_login": None, "lock_seconds": lock, "firewall_on": None}


def collect():
    return {"Windows": windows, "Darwin": mac}.get(platform.system(), linux)()


def check(facts):
    out = []

    def alert(sev, title, step):
        out.append(make(sev, title, "", entity="this computer", next_step=step))

    enc, auto, lock, fw = (facts.get(k) for k in ("disk_encrypted", "auto_login", "lock_seconds", "firewall_on"))
    if enc is False:
        alert("high", "The system disk is not encrypted", "Turn on BitLocker, FileVault or LUKS and save the recovery key elsewhere.")
    if auto is True:
        alert("high", "The computer signs in by itself at start-up", "Turn automatic sign-in off.")
    if lock == 0:
        alert("medium", "The screen never locks by itself", "Lock after five minutes or less.")
    elif isinstance(lock, int) and lock > 600:
        alert("low", f"The screen waits {lock // 60} minutes before locking", "Lock after five minutes or less.")
    if fw is False:
        alert("medium", "A firewall profile is off", "Turn the firewall on, especially for public Wi-Fi.")
    unknown = [n for n, v in (("disk encryption", enc), ("automatic sign-in", auto), ("screen lock", lock), ("firewall", fw)) if v is None]
    if unknown:
        alert("low", "Not checked: " + ", ".join(unknown), "Run again as administrator, or look at these settings yourself.")
    return out
