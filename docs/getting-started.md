# Getting started: a working Sidecar in one sitting

> **Using a Snapdragon PC?** Follow the [Windows ARM64 guide](surface-pro-12.md)
> for the Surface kit, encoder test, driver prerequisites and ARM64 paths.
> The build examples on this page target x64.

This is the complete path from a clean clone to a desk with the Windows desktop
on the iPad. It is written for a first run on hardware you own. Every layer has
its own gate; the figures and counters are in [research.md](research.md), and
the safety contract is in [../DISCLAIMER.md](../DISCLAIMER.md).

The longer version, with the prebuilt kit, the macOS clone detail, the
display-init profile and the troubleshooting matrix, is
[reproduce.md](reproduce.md). For a guided, checkpoint-by-checkpoint version
written for an AI agent or a helper, use
[../easy_agent_setup.md](../easy_agent_setup.md).

> A disposable Windows test machine is strongly recommended: the USB path binds
> a test-signed kernel driver.

---

## 0. Checklist

| Need | Detail |
|---|---|
| Windows 11 x64 | Visual Studio 2026, Windows SDK 10.0.28000, WDK 10.1.28000, PowerShell 7, Python 3.10+ |
| iPad you own | USB-C cable, unlocked, it has already used **Sidecar with your Mac** |
| Mac you own | The Mac that paired with that iPad; macOS 14+, iCloud signed in |
| Time | ~15 minutes the first time, mostly the Mac captures |

The repo's `scripts/` locate Visual Studio and the WDK automatically.

---

## 1. Build on Windows

```powershell
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
.\scripts\bootstrap.ps1
```

`bootstrap.ps1` creates `.venv-native-identity`, builds both probe outputs and
runs the offline suite. Success ends with `Bootstrap complete`; both native
checks must exit `0`.

Optional control panel:

```powershell
.\scripts\build-sidecar-ui.ps1
.\build\x64\Release\OpenSidecarUi.exe
```

---

## 2. Prepare the iPad

- Unlock it and set **Settings > Display & Brightness > Auto-Lock > Never**.
- Connect it **directly** to the PC (no hub) with a data cable.
- Accept the "Trust This Computer" prompt if it appears.
- Close iTunes and the Apple Devices app: they can hold the USB device.
- Leave the normal Apple `usbccgp` composite driver active for the next step.

The session needs the *finger* icon in the iPad Sidecar bar for touch input,
and the iPad must already trust the Mac identity you are about to import.

---

## 3. Import the trust identity from your Mac (one time)

The iPad only starts a Sidecar session for a host it already trusts. You export
that identity from your own Mac and import it under your Windows user's DPAPI.

**On the Mac:**

```sh
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
./tools/macos-lab/capture-mac-identity.sh
```

That writes `~/Desktop/OpenSidecar-Captures/OpenSidecar-Transfer-<stamp>.zip`
and validates the keys before offering it. Move the archive to Windows over a
channel you control (USB drive, direct SCP, password zip).

**On Windows, with the iPad connected and unlocked:**

```powershell
.\scripts\refresh-native-credential-target.ps1
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

Expected: `{"status": "import_prepared", ...}` and the four files under
`.phase-a-private/`. Never commit or copy that directory between accounts or
machines. Full detail, including the Finder double-click path and the
troubleshooting table: [macos-identity-capture.md](macos-identity-capture.md).

---

## 4. Generate the display-init profile from your own Mac

`Dinit` carries an AVC offer built from **your Mac's** media blob and endpoint
information, so the profile is not shipped with the repository. Without it the
run stops after the Display accept (`init_sent=false`) and no video starts.

**Option A - capture from Windows over SSH (supported path).** On the Mac, enable
Remote Login, then on Windows:

```powershell
$env:OPENSIDECAR_MAC_SSH_TARGET = 'you@your-mac'
$env:OPENSIDECAR_MAC_SSH_KEY    = "$env:USERPROFILE\.ssh\id_ed25519"

# Stop Sidecar on the Mac first. The capture waits for the relay to start.
.\scripts\capture-sidecar-relay-bytes.ps1
```

When it prints `CAPTURE READY`, start Sidecar **once** on the Mac and pick the
iPad. The observer detaches by itself and writes a sanitized log
`run-logs\sidecar-relay-bytes-<stamp>.log`. Then build the profile; with no
arguments the generator picks the newest capture:

```powershell
python .\tools\macos-lab\make_display_init_profile.py
Copy-Item .\run-logs\display-init-profile.json .\profiles\display-init-profile.json
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile .\profiles\display-init-profile.json
```

The generator reuses the captured media blob and endpoint identity, generates a
fresh CallID, and writes `run-logs/display-init-profile.json`. The copy in
`profiles/` is git-ignored on purpose.

**Option B - capture on the Mac.** Run the same observer under `lldb` on the
Mac, save its output to a file, copy the file to Windows and pass it as the
first argument to `make_display_init_profile.py`. The parser accepts both the
bare JSON log and the `OS2_BYTES {...}` lines the observer prints.

LLDB must be allowed to attach to Apple's relay process; if it is not, the log
records `access_denied` and nothing else happens. The capture changes no setting
and sends no message of its own.

**Without a profile** you can still prove gates 1-3 (transport, authentication,
Display accept) with `start-first-frame-probe-task.ps1`; video needs the profile.

---

## 5. Build and bind the USB diagnostic driver (once, elevated)

From an Administrator PowerShell in the repository root:

```powershell
.\scripts\build-usb-diagnostic.ps1     # normal PowerShell is fine
$digest = Read-Host 'Reviewed USB test certificate SHA256 from the original build log'
.\scripts\usb-diagnostic-bind.ps1 -ReviewedCertificateSha256 $digest
```

The build writes `build\usb-diagnostic-package\` (SYS, INF, CAT, public CER,
control EXE, manifest). The bind:

1. rejects an iPad whose Apple instance or driver changed,
2. imports the freshly generated test certificate into the local machine stores
   for the duration and snapshots the previous state under
   `%ProgramData%\OpenSidecarUsbDiagnostic`,
3. applies the INF and reports whether Windows wants a restart.

Expected: `Diagnostic binding applied; restart requested by Windows: ... No
restart performed.` Restart if asked, then reconnect the iPad and check:

```powershell
.\scripts\usb-diagnostic-bind.ps1 -CheckOnly
.\scripts\check-pairverify-usb-readiness.ps1
```

Restoring the Apple stack (do this when you finish):

```powershell
.\scripts\usb-diagnostic-bind.ps1 -Restore
```

Then unplug and replug the iPad and confirm the Apple composite device returns.

---

## 6. Run the session

Register the elevated runner once:

```powershell
# Administrator PowerShell, once
.\scripts\register-first-frame-probe-task.ps1
```

Then, with the iPad unlocked and connected, from a normal PowerShell:

```powershell
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

The registered task runs `scripts\run-first-frame-probe-elevated.ps1`, which
performs mode selection, NCM4 startup, the lockdown pre-trigger, the
authenticated Companion + RDLink sessions and the Display request, then waits
for the session and retries after a replug. It releases the USB pipes in its
`finally` block.

---

## 7. Read the gates

Open `artifacts\usb-debug\first-frame-current-usb.log` and look for, in order:

| Gate | Field |
|---|---|
| Host advertisement | `post_auth_companion_host_adv` with `txt_keys` 6, or 8 when HomeKit fields were provisioned |
| Authentication | `{"rdlink_tcp":"connected","rdlink_pairverify":"verified",...}` |
| Admission | `matching_relay_packets > 0` and `display_accept_correlated: true` |
| Negotiation | `avc_answer_correlated: true`, `rdlink_display_start` |
| Video | `aus`, `frames`, RTP/RTCP counters **and** the desktop visible on the iPad |
| Input | `hidrelay_input` counters after typing or touching |
| Multi-touch (new) | `hidrelay_multitouch_stats`: `second_slot5`, `second_touch5`, `touch_frames` |
| Gestures (new) | `gesture6`, `zoom_ticks`, `scroll_ticks` for trackpad pinch and scroll |
| Reconnect | `USB_RESUME=waiting`, then `USB_RESUME=ncm_ready` and a fresh authenticated link |

Do not promote one gate to the next: transport is not admission, admission is
not a picture, a picture is not input.

---

## 8. Tune it without rebuilding

Local settings live in `artifacts\usb-debug\` and are git-ignored:

| File | Effect |
|---|---|
| `input-kind.txt` | `both` / `all` / `desktop`, `trackpad`, `pointer` / `mouse` / `on`, or the UI's `v1-KMFTPDS` token; empty disables injection |
| `pointer-gain-kind.txt` | cursor convergence, percent of the remaining distance (10-100) |
| `pointer-deadband-kind.txt` | jitter radius in 1/1000 pixel |
| `gestures-kind.txt` | `0` disables Ctrl+wheel zoom and two-finger scroll |
| `avc-encoder-kind.txt` | `nvenc`, `mf`, `x264` where available |
| `avc-fps-kind.txt`, `avc-bitrate-kind.txt`, `avc-gop-kind.txt` | encoder targets |
| `rtp-batch-kind.txt`, `rtp-pace-kind.txt`, `rtcp-interval-kind.txt` | pacing and RTCP cadence |
| `sidecar-bar-kind.txt` | `show` / `hide` the iPad Sidecar bar |
| `session-stop.txt` | create it (or press Disconnect in the UI) to stop cleanly |

Optional host identity values, if you prefer your own Mac's strings instead of
the compatibility reference:

```powershell
$env:OPENSIDECAR_HOST_MODEL = 'MacBookPro18,3'
$env:OPENSIDECAR_HOST_BUILD = '23A344'
$env:OPENSIDECAR_HOST_OS    = '14.1.0'
```

---

## 9. If a gate fails

| Where it stops | First thing to check |
|---|---|
| No `SET_MODE` / config 5 | The diagnostic driver is bound, the iPad is not on another port or hub; `usb-diagnostic-bind.ps1 -CheckOnly` |
| NCM4 up, no mDNS | The control-interface interrupt-IN drain; another process holding the device |
| `rdlink_tcp=connected` never appears | Fresh RDLink endpoint per attachment; the runner performs discovery again on each run |
| Authentication fails | Re-import the identity; the DPAPI blob is bound to this user and machine |
| Display request silent | Identity/advertisement category: the iPad does not trust this host identity, or the host profile is missing |
| Display accept, no AVC answer | The display-init profile: regenerate it from your own Mac (step 4) |
| Video packets, frozen picture | Presentation (`vdisp`) and RDLink liveness; see [architecture.md](architecture.md#media) |
| Input missing | `input-kind.txt`, the iPad finger icon, and `hidrelay_input` counters |
| Everything works, then drops | Reconnect handling and USB write stalls; read `session-stop.txt` and the resume fields |

More: [troubleshooting.md](troubleshooting.md) and the live sequence in
[usb-runbook.md](usb-runbook.md).

---

## 10. Clean up

```powershell
# Stop any running session
'stop' | Set-Content .\artifacts\usb-debug\session-stop.txt

# Restore Apple's USB stack
.\scripts\usb-diagnostic-bind.ps1 -Restore   # Administrator

# If this machine will not be used again for OpenSidecar
Remove-Item .\.phase-a-private -Recurse -Force
```

Delete the Mac capture folder and the transfer archive too. The Windows DPAPI
identity stays valid for the next session on the same account and machine.
