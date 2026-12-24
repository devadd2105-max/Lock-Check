<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Lock-Check: what a thief would get" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Lock-Check/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Lock-Check

If your laptop were lost or stolen today, what would the finder get? This reads four settings on Windows, macOS or Linux: disk encryption, automatic sign-in, screen locking and the firewall. It changes nothing. Python 3.10+, no other packages.

```
python3 -m lockcheck --facts
```

Run it as administrator on Windows to read BitLocker. Anything it cannot read is listed as not checked. Each alert's `host` is this computer's name.

A workflow in this repo runs it on real machines supplied by GitHub. The latest version passed on Windows and Linux; macOS passed on the version before it.

## Limits
- It cannot stop a theft, find the device or wipe it. Turn on your system's find-my-device feature yourself.
- Screen lock on macOS, and automatic sign-in and firewall on Linux, are not read yet.
- Encryption does not protect a computer that is stolen while unlocked.
