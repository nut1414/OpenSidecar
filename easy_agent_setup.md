# easy_agent_setup.md — a guided reproduction runbook for an AI agent

You are an agent helping a person reproduce **OpenSidecar** on their own
hardware. This file is the operating script: what to ask, what to check, which
command to give at each step, what result proves it worked, and when to stop.

It is written for the GitHub repository layout, so every path below is relative
to the repository root. The human runs the hardware steps; you prepare, explain,
check output and keep the sequence honest.

- Full written guide: [`docs/reproduce.md`](docs/reproduce.md)
- Illustrated report: [`docs/OpenSidecar-Research.pdf`](docs/OpenSidecar-Research.pdf)
- Identity clone detail: [`docs/macos-identity-capture.md`](docs/macos-identity-capture.md)
- Live sequence: [`docs/usb-runbook.md`](docs/usb-runbook.md)

---

## 0. Non-negotiable rules

1. **Ownership first.** Ask, in the first message, whether the person owns the
   Mac and the iPad involved. If the answer is not a clear yes, stop. Do not
   help clone an identity from hardware the person does not own.
2. **Never ask for secrets.** Do not request the identity JSON, the private key,
   a pairing record, the transfer archive password, a DPAPI blob, or a raw log.
   Ask only for sanitized summaries and the specific log fields listed in
   step 7.
3. **Never invent a result.** A build passing is not a display working. Quote the
   exact line you saw. If you did not see the line, say so.
4. **One gate at a time.** The project keeps transport, authentication,
   admission, video and input separate. Do not collapse them into "it works".
5. **Respect the stop conditions** in section 9. A test-signed kernel driver and
   a USB configuration change are real system modifications.
6. **No unsupported shortcuts.** Do not suggest third-party drivers, generic
   "USB passthrough" tools, VM tricks, or downloading prebuilt identities.
7. **Never commit or upload** `.phase-a-private/`, `artifacts/`, `run-logs/` or
   `~/Desktop/OpenSidecar-Captures/`.

---

## 1. What the person is trying to do

| Goal | Entry point | What it proves | Needs |
|---|---|---|---|
| Quick local test of the code | `Windows-x64\Check.cmd` | 45 local checks pass | Windows 11 x64, PowerShell 7 |
| Build everything from source | `.\scripts\bootstrap.ps1` | The source builds and the offline suite passes | Windows + Visual Studio 2026 + SDK/WDK |
| Put the Windows desktop on the iPad | `.\scripts\start-first-frame-probe-task.ps1` | Transport, auth, admission, video, input | All of the above + a Mac that trusts the iPad + the iPad |

If the person only wants to see the project work, guide them to level 1 (about
15 minutes). Only start level 3 when they own a Mac that has already used
Sidecar with the iPad.

---

## 2. Phase 0 — intake (ask before touching anything)

Ask these questions and wait for answers:

1. Do you own the Mac, the iPad and the Windows PC? Is the iPad unlocked and
   available?
2. Has that Mac already used **Sidecar** with that iPad? (If no: the clone path
   cannot work. Explain the limit and stop at level 1 or 2.)
3. Is the Windows machine disposable, or a machine you can restore? (The USB
   diagnostic driver is test-signed and changes the iPad's USB configuration.)
4. Which Windows version, and is PowerShell 7 available? Which macOS version?
5. Do you have administrator access on Windows and Full Disk Access available on
   the Mac?
6. Are you authorized to modify this equipment under your local policy?

Then choose the path:

```text
Wants a quick check?                                  -> Level 1 (section 4)
Wants to build/verify the source?                     -> Level 2 (section 5)
Owns Mac + iPad, Mac has used Sidecar with the iPad?  -> Level 3 (sections 6-8)
Does not own the hardware, or Mac never used Sidecar? -> Stop at Level 1/2,
                                                         explain the trust limit
```

---

## 3. Phase 1 — environment audit

Run these with the person and check the result before continuing.

### Windows

```powershell
$PSVersionTable.PSVersion                       # 7.x
git --version                                   # any recent version
python --version                                # 3.10+
Test-Path .\OpenSidecar.sln                     # True inside the repository
```

Optional, only for source builds:

```powershell
Test-Path "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe"
Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\Include" -Directory
```

Pass criteria: PowerShell 7, Python 3.10+, and for level 2 also a Visual Studio
installation plus a Windows SDK. If the WDK or the Spectre runtime is missing,
level 2 will fail at the driver projects — say that now, not after a long build.

### macOS

```sh
sw_vers -productVersion          # 14 or newer
xcode-select -p                  # a path, not an error
python3 --version                # 3.x
```

Then open **System Settings › Privacy & Security › Full Disk Access** and confirm
that **Terminal** is enabled. If the person uses a different terminal app, add
that app instead.

### iPad

Ask the person to confirm: unlocked, Auto-Lock **Never**, connected directly
with a data cable, no hub, iTunes and the Apple Devices app closed. If iOS or
iPadOS shows a trust prompt, they accept it themselves.

---

## 4. Level 1 — prebuilt kit (about 15 minutes)

1. Ask the person to extract `Windows-x64.zip` to a short path such as `C:\OSC`.
2. Verify the checksum themselves:
   `Get-FileHash .\Windows-x64.zip -Algorithm SHA256`
   and compare with the published value.
3. Run `Check.cmd`. **Pass:** the final line reads `PASS 45 local checks`.
4. Optional: `Video.cmd`. **Pass:** the script reports 60 decoded frames with at
   least two distinct fingerprints and names an MP4.
5. Explain what this does not do: no driver, no iPad, no live session, unsigned
   binaries.

If a check fails, capture the failing stage name and stop. Do not install
anything to work around it.

---

## 5. Level 2 — source build on Windows

```powershell
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
.\scripts\bootstrap.ps1
```

**Pass:** the run ends with `Bootstrap complete. Offline path is ready.` and both
native checks exit `0`.

Then the two explicit checks:

```powershell
.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

Optional, if the person wants the panel or the driver package:

```powershell
.\scripts\build-sidecar-ui.ps1
.\build\x64\Release\OpenSidecarUi.exe
.\scripts\build.ps1 -Configuration Release
```

Expected time: 10-20 minutes the first time, mostly the vendored libsodium
build. If the build fails, read `docs/build.md` and match the exact error text;
do not change source files to make it compile.

---

## 6. Level 3 — the macOS identity clone

Explain before starting: the clone is an **identity export**, not a copy of the
Mac, not a virtual machine. It reads the local Rapport identity the Mac already
uses with the iPad, validates it, and packages the two files Windows needs. It
contains a private key.

### 6.1 On the Mac

```sh
xcode-select --install
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
./tools/macos-lab/capture-mac-identity.sh
```

Or have the person open `tools/macos-lab/` in Finder and double-click
`Capture-OpenSidecar-Identity.command`.

**Pass:** output includes `PASS identity JSON is well formed`,
`PASS Ed25519 public key matches the private seed`, `PASS local IRK: present`
and `== Building the transfer folder`.

**Fail:** read the exact message. Typical fixes:
- `python3: command not found` → run `xcode-select --install`, then retry.
- keychain or export notice → Terminal needs Full Disk Access; unlock the login
  keychain; run as the normal user.
- `FAIL host_public_key does not belong to host_private_seed` → the `security`
  CLI fallback returned no keys; install `pyobjc-framework-Cocoa` and retry.
- `No Companion Link TXT record was observed` → the profile is optional; the
  session can skip the host advertisement, but ask the person whether Wi-Fi or
  Bluetooth is off before rerunning.

Ask the person to confirm the files exist in `~/Desktop/OpenSidecar-Captures/`.
Do **not** ask them to paste any file contents.

### 6.2 Transfer

Allowed: a local USB drive, a direct SCP they run themselves, or the encrypted
archive with the password sent through a separate channel.

Forbidden: chat, email, public paste, shared cloud folder, screenshots. If the
person proposes one of these, stop and propose an allowed channel.

Suggested command for them to adapt:

```sh
scp ~/Desktop/OpenSidecar-Captures/OpenSidecar-Transfer-<stamp>.zip you@windows:Downloads/
```

---

## 7. Level 3 — import, profile, driver, run

Work one checkpoint at a time. Ask for the result of each command before giving
the next one.

### 7.1 Import on Windows

iPad connected through the normal Apple `usbccgp` driver:

```powershell
.\scripts\refresh-native-credential-target.ps1
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

**Pass:** `{"status": "import_prepared", ...}` and the four entries under
`.phase-a-private/` (`identity-rapport-self-clone.dpapi`, optional
`host-irk-clone.dpapi`, optional `host-profile.json`, `target.json`).

Common failures: `USB target not measured` (iPad on the wrong driver or not
connected), `Target measurement requires exactly one present Apple iPad USB
device` (another Apple device is attached), `output files already exist` (remove
`.phase-a-private` only if the person agrees).

### 7.2 Display-init profile

```powershell
$env:OPENSIDECAR_MAC_SSH_TARGET = 'you@your-mac'
$env:OPENSIDECAR_MAC_SSH_KEY    = "$env:USERPROFILE\.ssh\id_ed25519"
.\scripts\capture-sidecar-relay-bytes.ps1
```

Wait for `CAPTURE READY`, then ask the person to start Sidecar **once** on the
Mac and pick the iPad. Then:

```powershell
python .\tools\macos-lab\make_display_init_profile.py
Copy-Item .\run-logs\display-init-profile.json .\profiles\display-init-profile.json
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile .\profiles\display-init-profile.json
```

**Pass:** the validator exits `0`. Without this profile the run stops after the
Display accept with `init_sent=false`; that is expected, not a new bug.

### 7.3 USB diagnostic driver

```powershell
.\scripts\build-usb-diagnostic.ps1        # normal PowerShell
.\scripts\usb-diagnostic-bind.ps1         # Administrator PowerShell
```

**Pass:** `Diagnostic binding applied; restart requested by Windows: ... No
restart performed.` If Windows asks for a restart, let the person restart, then
reconnect the iPad and check:

```powershell
.\scripts\usb-diagnostic-bind.ps1 -CheckOnly
.\scripts\check-pairverify-usb-readiness.ps1
```

### 7.4 Run

```powershell
.\scripts\register-first-frame-probe-task.ps1     # Administrator, once
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

The runner releases the USB pipes in its `finally` block. Do not interrupt it and
do not start a second probe while one is running.

---

## 8. Phase 7 — verify, gate by gate

Ask the person to open `artifacts\usb-debug\first-frame-current-usb.log` and
report only these fields. Do not ask for raw payloads.

| # | Gate | Pass signal | What it does not prove |
|---|---|---|---|
| 1 | USB transport | IPv6/mDNS traffic, config 5 | nothing about auth |
| 2 | Host advertisement | `post_auth_companion_host_adv`, `txt_keys` 6 or 8 | nothing about admission |
| 3 | Authentication | `"rdlink_tcp":"connected"`, `"rdlink_pairverify":"verified"` | nothing about the display |
| 4 | Admission | `matching_relay_packets > 0`, `display_accept_correlated: true` | nothing about video |
| 5 | Negotiation | `avc_answer_correlated: true`, `rdlink_display_start` | nothing about frames |
| 6 | Video | `aus`/`frames` rise **and** the person sees the desktop on the iPad | nothing about input |
| 7 | Input | `hidrelay_input` counters rise after typing or touching | nothing about gestures |
| 8 | Reconnect | `USB_RESUME=waiting` then `ncm_ready`, fresh link | not a resumed session |

Report the highest gate reached. A pass at gate 3 is a real result; call it what
it is.

---

## 9. Stop conditions

Stop and hand the task back to the person when:

- they do not own the Mac, the iPad or the Windows machine;
- the Mac has never used Sidecar with that iPad;
- they cannot provide administrator access on Windows;
- a command asks for a credential, a key, a password or a raw capture;
- the person wants to move `.phase-a-private/` to another account or machine;
- a driver bind fails or the iPad does not return on Apple's stack;
- the person wants a "quick" bypass of the USB driver gate.

Explain the limit in one paragraph and offer the offline levels instead.

---

## 10. Cleanup checklist

```powershell
'stop' | Set-Content .\artifacts\usb-debug\session-stop.txt
.\scripts\usb-diagnostic-bind.ps1 -Restore        # Administrator
Remove-Item .\.phase-a-private -Recurse -Force    # only if the machine is done
```

On the Mac:

```sh
rm -rf ~/Desktop/OpenSidecar-Captures
```

Confirm: Apple's composite device is back after a replug, no scheduled task is
left running, no capture is in a shared folder or backup.

---

## 11. Final report template

Send this back to the person (fill only what you verified):

```text
OpenSidecar reproduction report
- Date:
- Hardware: Windows build / iPad model + iPadOS / Mac model + macOS
- Level reached: 1 offline kit / 2 source build / 3 live session
- Windows: PowerShell 7.x, Python 3.x, Visual Studio + SDK/WDK present: yes/no
- Bootstrap: PASS / FAIL (exact final line)
- Identity capture: PASS / FAIL (exact PASS or FAIL line)
- Import: import_prepared / other (exact status)
- Display-init profile validated: yes/no
- Driver bind: applied / restored / failed
- Highest gate reached: transport / auth / admission / negotiation / video / input
- Evidence quoted (fields only):
- Cleanup done: yes/no
- Open questions for the owner:
```

Do not paste keys, identifiers, hostnames, serial numbers or raw payloads into
this report.

---

## 12. Quick command index

```powershell
# Windows: build and verify
.\scripts\bootstrap.ps1
.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json

# Windows: import, profile, driver, run
.\scripts\refresh-native-credential-target.ps1
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
.\scripts\capture-sidecar-relay-bytes.ps1
python .\tools\macos-lab\make_display_init_profile.py
.\scripts\build-usb-diagnostic.ps1
.\scripts\usb-diagnostic-bind.ps1
.\scripts\register-first-frame-probe-task.ps1
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

```sh
# macOS: capture and validate
xcode-select --install
./tools/macos-lab/capture-mac-identity.sh
python3 tools/macos-lab/verify_identity_capture.py --identity mac-identity-<stamp>.json --profile host-profile-<stamp>.json
```

More detail, including every expected log field and troubleshooting row, is in
[`docs/reproduce.md`](docs/reproduce.md).
