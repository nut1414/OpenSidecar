# Reproduce OpenSidecar: Windows build, macOS identity clone, live session

> **Using a Snapdragon PC?** Follow the [Windows ARM64 guide](surface-pro-12.md)
> for the Surface kit, encoder test, driver prerequisites and ARM64 paths.
> The build examples on this page target x64.

[Overview](../README.md) · [Illustrated report](OpenSidecar-Research.pdf) · [Architecture](architecture.md) · [Status](status.md)

This is the complete reproduction path published with the project. It has three
levels and each one ends with its own evidence:

| Level | Command or entry point | Expected result | Needs a Mac or iPad |
|---|---|---|---|
| Offline kit | `Check.cmd` in `Windows-x64` | `PASS 45 local checks` | No |
| Source build | `.\scripts\bootstrap.ps1` | `Bootstrap complete`, both native checks exit `0` | No |
| Live session | `.\scripts\start-first-frame-probe-task.ps1` | Gate fields in `first-frame-current-usb.log` and the desktop on the iPad | **Yes** |

The live level needs a Mac that **already trusts your iPad**. That is the "clone":
an export of the Rapport identity your Mac already uses with that iPad, imported
on Windows under your Windows user's DPAPI. It is not a virtual machine, not a
copy of macOS, and it cannot create a new trust relationship.

> Use only hardware and accounts you own. The clone contains a private key; the
> USB path binds a test-signed kernel driver. A disposable Windows test machine
> is strongly recommended.

---

## 1. What you need

### Windows host

| Item | Detail |
|---|---|
| OS | Windows 11 x64 |
| Shell | PowerShell 7 (`pwsh`) |
| Compiler | Visual Studio 2026, **Desktop development with C++** |
| SDK | Windows SDK 10.0.28000 |
| Driver kit | WDK 10.1.28000 and the Spectre-mitigated x64 runtime |
| Python | 3.10 or newer, for the helper tools |
| Hardware | One iPad you own, a USB-C data cable, no hub if possible |

`cl` and `msbuild` do not need to be on `PATH`: every build script calls
`scripts/resolve-windows-build-toolchain.ps1`, which locates Visual Studio and
the WDK with `vswhere`.

### Mac (identity clone only)

| Item | Detail |
|---|---|
| OS | macOS 14 or newer, signed in to iCloud, login keychain unlocked |
| Permission | Terminal in **System Settings › Privacy & Security › Full Disk Access** |
| Python | 3, installed by `xcode-select --install` |
| Relationship | The Mac has already used Sidecar with that iPad |
| Optional | `python3 -m pip install --user pyobjc-framework-Cocoa` for the most reliable export |

### iPad

Unlocked, Auto-Lock set to **Never**, connected directly by USB-C. Close iTunes
and the Apple Devices app, which can hold the device. The finger icon in the
Sidecar bar must be enabled for touch input.

---

## 2. Get the source

### On Windows

```powershell
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
```

`external/libsodium` is vendored, so the build does not need network access.

### On the Mac

```sh
xcode-select --install
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
```

Only `tools/macos-lab/` is needed on the Mac. Copy that folder from an existing
clone if you prefer.

---

## 3. Level 1: run the prebuilt kit (no compiler)

1. Download `Windows-x64.zip` and compare its SHA-256 with the published
   checksum, for example `Get-FileHash .\Windows-x64.zip -Algorithm SHA256`.
2. Extract **all** files to a short local folder such as `C:\OSC`. Do not run
   inside the ZIP.
3. Run `Check.cmd`. Expect `PASS 45 local checks` (23 core checks described in
   the report, 22 extended checks).
4. Run `Video.cmd` on a machine with Direct3D 11 and Media Foundation. It
   encodes a 640 × 360, 30 fps pattern, decodes 60 frames and checks that the
   pixels change.
5. Optionally open `build\x64\Release\OpenSidecarUi.exe` and look at the
   controls. Closing the window ends the preview.

The kit does not capture your desktop, install a driver, enroll a device or
start a live session. Its binaries are unsigned.

---

## 4. Level 2: build from source on Windows

### 4.1 One-step bootstrap

```powershell
.\scripts\bootstrap.ps1
```

The script creates `.venv-native-identity`, installs `cryptography`, builds both
native probe outputs and runs the offline suite: the native self-tests, the
`tools/native-sidecar` Python tests and the `tools/macos-lab` Python tests.
Success ends with `Bootstrap complete. Offline path is ready.`

### 4.2 The two native checks

Both must exit `0` before any hardware step:

```powershell
.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

### 4.3 Optional components

```powershell
# Control panel
.\scripts\build-sidecar-ui.ps1
.\build\x64\Release\OpenSidecarUi.exe

# User-mode WinUSB/NCM session host
.\scripts\build-session-host.ps1 -Configuration Release

# Virtual display driver package
.\scripts\build.ps1 -Configuration Release
```

### 4.4 Optional offline checks

```powershell
pwsh -File .\scripts\test-sidecar-connection.ps1   # USB loss, retry, shutdown policy
.\build\x64\Release\OpenSidecarUi.exe --self-test    # panel layout and status model
python -m unittest discover -s tools/native-sidecar -p "test_*.py" -v
python -m unittest discover -s tools/macos-lab -p "test_*.py" -v
```

A clean offline run proves parsing, crypto vectors, state machines and the UI
layout. It does not prove that an iPad accepted a session.

---

## 5. Level 3a: make the identity clone on macOS

The iPad only starts Sidecar for a host identity it already trusts. Exporting
your Mac's identity is the published answer; it takes about ten minutes, once
per Windows machine.

### 5.1 Prepare the Mac

1. Sign in to iCloud and unlock the login keychain.
2. Add **Terminal** to Full Disk Access.
3. Install the command-line tools and, optionally, the PyObjC bridge:

```sh
xcode-select --install
python3 -m pip install --user pyobjc-framework-Cocoa
```

### 5.2 Run the capture

**Finder:** open `tools/macos-lab/` and double-click
`Capture-OpenSidecar-Identity.command`.

**Terminal:**

```sh
./tools/macos-lab/capture-mac-identity.sh
```

The script stops at the first real problem. A good run prints:

```text
== Exporting the local Rapport identity
== Validating the identity capture
PASS  identity JSON is well formed
PASS  Ed25519 public key matches the private seed
PASS  local IRK: present
== Reading the Companion Link advertisement
== Building the transfer folder
```

### 5.3 Read the output

Everything goes to `~/Desktop/OpenSidecar-Captures/` with mode 0700:

| File | Meaning | Secret |
|---|---|---|
| `mac-identity-<stamp>.json` | Rapport identity: UUID, Ed25519 seed and public key, optional IRK | **yes** |
| `host-profile-<stamp>.json` | `rpMac` / `rpFl` policy values from `_companion-link._tcp` | no |
| `companion-link-<stamp>.txt` | Raw Bonjour capture; contains local hostnames | private |
| `Transfer-<stamp>/` | The two files Windows needs, plus `README.txt` and `SHA256SUMS.txt` | mixed |
| `OpenSidecar-Transfer-<stamp>.zip` | Password-protected archive of the transfer folder | mixed |

### 5.4 Re-check a capture without running it

```sh
python3 tools/macos-lab/verify_identity_capture.py \
    --identity mac-identity-<stamp>.json \
    --profile  host-profile-<stamp>.json
```

The validator checks the UUID shape, both key lengths, that the Ed25519 public
key belongs to the seed, the optional IRK length and the host-profile key set.
It prints no key value, identifier or hostname.

### 5.5 Move it to Windows

Use a channel you control: a local USB drive, a direct SCP to your own Windows
machine, or the encrypted archive with the password sent separately.

```sh
scp ~/Desktop/OpenSidecar-Captures/OpenSidecar-Transfer-<stamp>.zip you@windows:Downloads/
```

Never use chat, email, a public paste, a shared cloud folder or a screenshot.

---

## 6. Level 3b: import on Windows

With the iPad connected through the normal Apple `usbccgp` composite driver, from
an ordinary PowerShell in the repository root:

```powershell
# 1. Measure this host's USB target (writes artifacts\usb-debug\credential-target.json)
.\scripts\refresh-native-credential-target.ps1

# 2. Import the bundle: extract, verify SHA256SUMS.txt, check the keys,
#    re-encrypt with this user's DPAPI.
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

Expected: `{"status": "import_prepared", ...}`. The import writes, under
`.phase-a-private/` (ACL-restricted, never committed):

```text
pairing-export/identity-rapport-self-clone.dpapi
windows-import/host-irk-clone.dpapi      (when the Mac supplied an IRK)
windows-import/host-profile.json         (when a profile was captured)
windows-import/target.json
```

The Companion host advertisement runs only when both `host-profile.json` and
`host-irk-clone.dpapi` are present. Otherwise the runner skips it and
Pair-Verify still proceeds.

---

## 7. Generate the display-init profile from your own Mac

`Dinit` carries an AVC offer built from your Mac's media blob and endpoint
information, so the profile is not shipped with the repository. Without it the
run stops after the Display accept (`init_sent=false`) and no video starts.

**Option A — capture from Windows over SSH (supported path).** Enable Remote
Login on the Mac, then on Windows:

```powershell
$env:OPENSIDECAR_MAC_SSH_TARGET = 'you@your-mac'
$env:OPENSIDECAR_MAC_SSH_KEY    = "$env:USERPROFILE\.ssh\id_ed25519"

# Stop Sidecar on the Mac first; the capture waits for the relay to start.
.\scripts\capture-sidecar-relay-bytes.ps1
```

When it prints `CAPTURE READY`, start Sidecar **once** on the Mac and pick the
iPad. The observer detaches by itself and writes a sanitized log under
`run-logs\`. Then build and validate the profile:

```powershell
python .\tools\macos-lab\make_display_init_profile.py
Copy-Item .\run-logs\display-init-profile.json .\profiles\display-init-profile.json
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile .\profiles\display-init-profile.json
```

The generator reuses the captured media blob and endpoint identity, generates a
fresh CallID and writes `run-logs/display-init-profile.json`. The copy in
`profiles/` is git-ignored on purpose.

**Option B — capture on the Mac.** Run the same observer under `lldb` on the Mac,
save its output, copy the file to Windows and pass it as the first argument to
`make_display_init_profile.py`. The parser accepts both the bare JSON log and the
`OS2_BYTES {...}` lines. If LLDB cannot attach to Apple's relay process, the log
records `access_denied` and nothing else happens.

Without a profile you can still prove transport, authentication and the Display
accept. Video needs the profile.

---

## 8. Build and bind the USB diagnostic driver (once, elevated)

```powershell
# Normal PowerShell
.\scripts\build-usb-diagnostic.ps1

# Administrator PowerShell
.\scripts\usb-diagnostic-bind.ps1
```

The bind rejects an iPad whose Apple instance or driver changed, imports a
freshly generated test certificate for the duration, snapshots the previous
state under `%ProgramData%\OpenSidecarUsbDiagnostic` and applies the INF.
Expected: `Diagnostic binding applied; restart requested by Windows: ... No
restart performed.` Restart if asked, then reconnect the iPad and check:

```powershell
.\scripts\usb-diagnostic-bind.ps1 -CheckOnly
.\scripts\check-pairverify-usb-readiness.ps1
```

Restore Apple's stack when you finish:

```powershell
.\scripts\usb-diagnostic-bind.ps1 -Restore
```

Then unplug and replug the iPad and confirm the Apple composite device returns.

---

## 9. Run the live session

```powershell
# Administrator PowerShell, once
.\scripts\register-first-frame-probe-task.ps1

# Normal PowerShell, iPad unlocked and connected
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

The registered task runs `scripts\run-first-frame-probe-elevated.ps1`: mode
selection, NCM4 startup, the lockdown pre-trigger, the authenticated Companion
and RDLink sessions, then the Display request. It waits for the session, retries
after a replug and always releases the USB pipes in its `finally` block.

---

## 10. Read the gates

Open `artifacts\usb-debug\first-frame-current-usb.log` and look for, in order:

| Gate | Field |
|---|---|
| Host advertisement | `post_auth_companion_host_adv` with `txt_keys` 6, or 8 with HomeKit fields |
| Authentication | `{"rdlink_tcp":"connected","rdlink_pairverify":"verified",...}` |
| Admission | `matching_relay_packets > 0` and `display_accept_correlated: true` |
| Negotiation | `avc_answer_correlated: true`, `rdlink_display_start` |
| Video | `aus`, `frames`, RTP/RTCP counters **and** the desktop visible on the iPad |
| Input | `hidrelay_input` counters after typing or touching |
| Multi-touch | `hidrelay_multitouch_stats`: `second_slot5`, `second_touch5`, `touch_frames` |
| Gestures | `gesture6`, `zoom_ticks`, `scroll_ticks` |
| Reconnect | `USB_RESUME=waiting`, then `USB_RESUME=ncm_ready` and a fresh authenticated link |

Do not promote one gate to the next: transport is not admission, admission is
not a picture, a picture is not input.

---

## 11. Tune without rebuilding

Local settings live in `artifacts\usb-debug\` and are git-ignored:

| File | Effect |
|---|---|
| `input-kind.txt` | `both` / `all` / `desktop`, `trackpad`, `pointer` / `mouse` / `on`; empty disables injection |
| `pointer-gain-kind.txt` | cursor convergence, percent of the remaining distance (10-100) |
| `pointer-deadband-kind.txt` | jitter radius in 1/1000 pixel |
| `gestures-kind.txt` | `0` disables Ctrl+wheel zoom and two-finger scroll |
| `avc-encoder-kind.txt` | `nvenc`, `mf`, `x264` where available |
| `avc-fps-kind.txt`, `avc-bitrate-kind.txt`, `avc-gop-kind.txt` | encoder targets |
| `rtp-batch-kind.txt`, `rtp-pace-kind.txt`, `rtcp-interval-kind.txt` | pacing and RTCP cadence |
| `sidecar-bar-kind.txt` | `show` / `hide` the iPad Sidecar bar |
| `session-stop.txt` | create it (or press Disconnect) to stop cleanly |

Optional host identity values, if you prefer your own Mac's strings:

```powershell
$env:OPENSIDECAR_HOST_MODEL = 'MacBookPro18,3'
$env:OPENSIDECAR_HOST_BUILD = '23A344'
$env:OPENSIDECAR_HOST_OS    = '14.1.0'
```

---

## 12. Troubleshooting

| Symptom | First thing to check |
|---|---|
| `python3: command not found` | `xcode-select --install`, then run the capture again |
| Mac export fails with a keychain notice | Full Disk Access for Terminal, unlocked login keychain, normal user |
| `FAIL host_public_key does not belong to host_private_seed` | Only the `security` CLI path worked; install `pyobjc-framework-Cocoa` and re-run |
| `No Companion Link TXT record was observed` | The Mac is not advertising `_companion-link._tcp`; the profile is optional |
| `USB target not measured` | Run `refresh-native-credential-target.ps1` with the iPad on the Apple driver |
| `Target measurement requires exactly one present Apple iPad USB device` | Disconnect other Apple USB devices or fix the PnP state |
| `output files already exist` | The import never overwrites; remove `.phase-a-private` to re-import |
| No `SET_MODE` / config 5 | Diagnostic driver bound, iPad not on a hub or another port; `-CheckOnly` |
| NCM4 up, no mDNS | Control-interface interrupt-IN drain; another process holding the device |
| `rdlink_tcp=connected` never appears | RDLink endpoint changes per attachment; let the runner rediscover |
| Authentication fails | Re-import the identity; the DPAPI blob is bound to this user and machine |
| Display request silent | The iPad does not trust this identity, or the host profile is missing |
| Display accept, no AVC answer | Regenerate the display-init profile from your own Mac |
| Video packets, frozen picture | Presentation (`vdisp`) and RDLink liveness |
| Input missing | `input-kind.txt`, the iPad finger icon, `hidrelay_input` counters |
| Works, then drops | Reconnect handling, USB write stalls; read `session-stop.txt` and the resume fields |
| `DPAPI` cannot decrypt after a reinstall | Expected; capture and import again |

More detail: [troubleshooting.md](troubleshooting.md),
[macos-identity-capture.md](macos-identity-capture.md),
[usb-runbook.md](usb-runbook.md).

---

## 13. Clean up

```powershell
# Stop any running session
'stop' | Set-Content .\artifacts\usb-debug\session-stop.txt

# Restore Apple's USB stack (Administrator)
.\scripts\usb-diagnostic-bind.ps1 -Restore

# If this machine will not be used again
Remove-Item .\.phase-a-private -Recurse -Force
```

On the Mac, delete the capture directory once the import has succeeded:

```sh
rm -rf ~/Desktop/OpenSidecar-Captures
```

The Windows DPAPI identity stays valid for the next session on the same account
and machine. A different account, a reinstalled system or a different iPad needs
a new capture and a new import.

---

## 14. What this does not establish

- **No independent trust path.** A brand-new iPad with no prior Sidecar
  relationship is not supported by the clone path.
- **No multi-device matrix.** One iPad, one Windows machine, one USB controller.
- **No 60 fps claim.** Long sessions are stable but not smooth in every window.
- **No signing claim.** The USB diagnostic driver is test-signed.
- **No Apple code.** Everything is independently implemented from observed
  interoperability.

The gate-by-gate evidence is in [research.md](research.md) and
[status.md](status.md). For a guided, checkpoint-by-checkpoint walkthrough
written for an AI agent or a helper, read
[`easy_agent_setup.md`](../easy_agent_setup.md).
