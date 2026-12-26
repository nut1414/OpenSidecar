# USB runbook

This is the live hardware sequence. Read `docs/status.md` first and keep the
gate names separate in your notes: transport, authentication, admission, video,
input.

## Safety

- Use a disposable Windows test machine if possible.
- The USB path binds a test-signed kernel driver and changes the iPad's USB
  configuration. Keep the Apple composite driver restore path available.
- The runner releases USB pipes in its `finally` block. Do not remove or
  short-circuit that cleanup.
- Do not run a second probe while a session is active.

For a new test signer, take the USB test certificate SHA256 from the original
build log. The first bind requires `-ReviewedCertificateSha256` with that
verified value. Windows must validate both signatures before the device
binding changes. Keep the full matching package until restore. See the
[Surface instructions](surface-pro-12.md) for the ARM64 paths and checks.

## 1. Prepare Windows

```powershell
# Native probe + USB-trigger output
.\scripts\build-native-probe.ps1 -Configuration Release
.\scripts\build-native-probe.ps1 -Configuration Release -UsbTriggerBuild

# Optional: full display driver package
.\scripts\build.ps1 -Configuration Release
```

Run the offline checks from `docs/build.md`. Both must exit `0`.

## 2. Prepare the iPad and credentials

- Unlock the iPad and keep it unlocked during the run.
- Connect it directly by USB (no hub, if possible).
- Confirm the normal Apple `usbccgp` composite stack is active.
- Import the Mac identity once: `docs/macos-identity-capture.md`.

The live runner expects:

```text
.phase-a-private/windows-import/target.json
.phase-a-private/pairing-export/identity-rapport-self-clone.dpapi
.phase-a-private/windows-import/host-profile.json   (optional)
.phase-a-private/windows-import/host-irk-clone.dpapi (optional)
```

The Companion host advertisement is enabled only when both `host-profile.json`
and `host-irk-clone.dpapi` are present. If either is missing, the runner skips
the advertisement (the same effect as `-SkipHostAdvertise`); Pair-Verify and the
rest of the session can still run.

## 3. Read-only readiness check

From a normal PowerShell:

```powershell
.\scripts\check-pairverify-usb-readiness.ps1
```

Expected:

- exactly one present Apple USB device (`VID_05AC&PID_12AB`),
- `DiagnosticDriverGatePassed` reflects the current driver state,
- the target is measurable while `usbccgp` is active.

If the iPad is on the diagnostic driver, restore the Apple stack first with
`.\scripts\usb-diagnostic-bind.ps1 -Restore` (Administrator PowerShell).

## 4. Register the elevated runner (one time)

From an **Administrator** PowerShell:

```powershell
.\scripts\register-first-frame-probe-task.ps1
```

The task name is `OpenSidecar-FirstFrame-Probe`. It is an on-demand task, not a
boot task.

## 5. Run the live sequence

From a normal PowerShell, with the iPad connected and unlocked:

```powershell
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

The elevated runner:

1. checks `GET_MODE`, sends one `SET_MODE3` when needed, waits for `05030300`,
2. selects configuration 5 and activates NCM2/NCM4,
3. starts the `MI_01` lockdown/NotificationProxy/AFC pre-trigger (optional),
4. runs `OpenSidecarNativeProbe.exe --rdlink-host-relay-display-ncm4` with the
   imported DPAPI identity and host profile,
5. always releases the USB pipes in `finally`.

If the iPad is on a busy Wi-Fi/cellular route and the USB path is ambiguous,
the runner supports an operator Wi-Fi toggle prompt:

```powershell
.\scripts\start-first-frame-probe-task.ps1 -WifiTogglePrompt
```

This is a test workaround, not part of the protocol.

## 6. Read the milestones

The primary log is:

```text
artifacts\usb-debug\first-frame-current-usb.log
```

Adjacent files may include `.rdlink-verify.out`, `.imported-verify.out`, and
`.err`. Read the sanitized aggregate fields, not raw payloads.

Suggested order:

1. `post_auth_companion_host_adv` - `txt_keys` is `6` without HomeKit fields or
   `8` with `rpHA`/`rpHI`.
2. `{"rdlink_tcp":"connected","rdlink_pairverify":"verified",...}`
3. `matching_relay_packets > 0` and `display_accept_correlated: true`
4. `sidecar_admitted: true`
5. Video counters (`aus`, `frames`, RTP/RTCP counters) and the visible iPad
   picture.
6. `hidrelay_input` aggregate counters for keyboard/touch/pen.
7. `hidrelay_multitouch_stats` / `hidrelay_multitouch` while touching two
   fingers or pinching; `zoom_ticks` and `scroll_ticks` for report-6 gestures.
8. After a replug: `USB_RESUME=waiting` / `USB_RESUME=ncm_ready`, then a fresh
   `rdlink_tcp=connected` with the same display session identity.

Input behaviour is selected by `artifacts\usb-debug\input-kind.txt`. Accepted
tokens are `both` / `all` / `desktop`, `trackpad`, `pointer` / `mouse` / `on`,
or the exact `v1-KMFTPDS` token the control panel writes; an empty or malformed
file disables injection. Pointer feel and gestures can be tuned without editing
scripts through `pointer-gain-kind.txt`, `pointer-deadband-kind.txt` and
`gestures-kind.txt` in the same directory. Finger input also requires the finger
icon in the iPad Sidecar bar.

While a session is running, `artifacts\usb-debug\session-stop.txt` requests a
clean stop; the runner releases the USB pipes on its way out. Creating the file
again is what the UI Disconnect command does.

If the runner stops after the display request with no relay packets, the
Companion identity or host advertisement is the first thing to inspect. If
admission succeeds but the picture is static, inspect media pacing/RTP loss
rather than re-doing authentication.

## 7. Restore the Apple USB stack

When finished, from Administrator PowerShell:

```powershell
.\scripts\usb-diagnostic-bind.ps1 -Restore
```

Then unplug/replug the iPad and confirm the Apple composite device returns. If
the device is stuck, use `scripts/recover-pairverify-usb-device.ps1` and the
Windows Device Manager.

## 8. Clean up local secrets

The DPAPI identity remains in `.phase-a-private` for the next run. If you are
done with the test machine:

```powershell
Remove-Item .\.phase-a-private -Recurse -Force
```

Also delete the Mac-side identity capture. Do not put either in a backup that is
shared with another person or machine.
