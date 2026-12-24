"""If this computer were lost or stolen today, what would the finder get? Reads settings only.
A fact that could not be read is reported as unknown, never as fine."""
import os
import platform
import re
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


def soonest(*timers):
    """The first timer to lock the screen wins. 0 means that one is off; None means unread.
    "Never locks" (0) is said only when every timer was read."""
    on = [t for t in timers if t]
    return min(on) if on else (None if None in timers else 0)


def timer(v):
    """An answer of "" means the command worked and the value is not set, so that timer is off."""
    return 0 if v == "" else number(v)


def mac_auto_login():
    try:
        p = subprocess.run(["defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"],
                           capture_output=True, text=True, errors="replace", timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode == 0:
        return bool(p.stdout.strip())
    return False if "does not exist" in p.stderr else None


def mac_firewall(text):
    if text is None:
        return None
    state = re.search(r"State = (\d)", text)
    if state:
        return state.group(1) != "0"
    low = text.lower()
    return False if "disabled" in low else True if "enabled" in low else None


def windows():
    vol = ps("(Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus")
    auto = ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon').AutoAdminLogon")
    idle = ps("(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System').InactivityTimeoutSecs")
    saver = ps("$d=Get-ItemProperty 'HKCU:\\Control Panel\\Desktop'; if($d.ScreenSaveActive -eq '1' -and $d.ScreenSaverIsSecure -eq '1'){$d.ScreenSaveTimeOut}else{0}")
    fw = ps("(Get-NetFirewallProfile | Where-Object {-not $_.Enabled}).Count")
    lock = soonest(timer(idle), timer(saver))
    return {"disk_encrypted": None if vol is None else vol == "On",
            "auto_login": None if auto is None else auto == "1",
            "lock_seconds": lock,
            "firewall_on": None if fw is None else fw == "0"}


def mac():
    fv, fw = run("fdesetup", "status"), run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    return {"disk_encrypted": None if fv is None else "FileVault is On" in fv,
            "auto_login": mac_auto_login(), "lock_seconds": None, "firewall_on": mac_firewall(fw)}


def linux_lock():
    # Under sudo, or outside GNOME, gsettings answers with settings that are not the ones in use.
    if os.geteuid() == 0 or "GNOME" not in os.environ.get("XDG_CURRENT_DESKTOP", "").upper():
        return None
    idle = run("gsettings", "get", "org.gnome.desktop.session", "idle-delay")
    locks = run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-enabled")
    delay = run("gsettings", "get", "org.gnome.desktop.screensaver", "lock-delay")
    if not idle or locks not in ("true", "false"):
        return None
    wait = number(idle.split()[-1])
    if locks == "false" or wait == 0:
        return 0
    extra = number(delay.split()[-1]) if delay else None
    return None if wait is None or extra is None else wait + extra


def linux():
    src = run("findmnt", "-no", "SOURCE", "/")
    types = run("lsblk", "-nso", "TYPE", src.split("[")[0]) if src and src.startswith("/dev/") else None
    return {"disk_encrypted": None if types is None else "crypt" in types.split(),
            "auto_login": None, "lock_seconds": linux_lock(), "firewall_on": None}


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
        alert("low", "Not checked: " + ", ".join(unknown), "Some need administrator rights; the Linux screen lock must be read as yourself. Or look at them yourself.")
    return out
