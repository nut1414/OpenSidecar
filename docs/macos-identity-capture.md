# Mac identity capture (the clone path)

The iPad only accepts a Sidecar session from a host identity it already trusts.
This page exports that identity from **your own Mac** (a Mac that has already
used Sidecar with that iPad) and imports it on Windows under your Windows user's
DPAPI.

> **Use only hardware you own.** The capture contains a private key. Never
> commit, paste, email, or share it, and delete the Mac copy after the import.

Total time: about 10 minutes, one time per Windows machine.

---

## What you need

| On the Mac | On Windows |
|---|---|
| macOS 14 or newer, signed in to iCloud | The repository cloned |
| Terminal in **System Settings > Privacy & Security > Full Disk Access** | PowerShell 7 and the build prerequisites from [build.md](build.md) |
| The iPad, with the USB cable you will use | The iPad connected with the normal Apple USB driver |
| Python 3 (`xcode-select --install` provides it) | Python 3 for the helper tools |

---

## Step 1 - get the capture tools on the Mac

```sh
git clone https://github.com/opensidecar/OpenSidecar.git
cd OpenSidecar
```

Only `tools/macos-lab/` is needed on the Mac. If you prefer, copy that folder
from an existing clone instead of cloning again.

## Step 2 - run the capture

**Finder:** open `tools/macos-lab/` and double-click
`Capture-OpenSidecar-Identity.command`.

**Terminal:**

```sh
./tools/macos-lab/capture-mac-identity.sh
```

The script stops at the first real problem, so every line it prints matters:

```text
== Exporting the local Rapport identity
== Validating the identity capture
PASS  identity JSON is well formed
PASS  Ed25519 public key matches the private seed
PASS  local IRK: present
== Reading the Companion Link advertisement
== Building the transfer folder
```

Output goes to `~/Desktop/OpenSidecar-Captures/` (mode 0700):

| File | Meaning | Secret |
|---|---|---|
| `mac-identity-<stamp>.json` | Rapport identity: UUID, Ed25519 seed and public key, optional IRK | **yes** |
| `host-profile-<stamp>.json` | `rpMac` / `rpFl` policy values from `_companion-link._tcp` | no |
| `companion-link-<stamp>.txt` | Raw Bonjour capture. Stays on the Mac; it contains local hostnames | private |
| `Transfer-<stamp>/` | Exactly the two files Windows needs, plus `README.txt` and `SHA256SUMS.txt` | mixed |
| `OpenSidecar-Transfer-<stamp>.zip` | Password-protected archive of `Transfer-<stamp>/` | mixed |

If the identity export fails, grant Terminal Full Disk Access, sign in to
iCloud, unlock the login keychain, then run it again. Install the optional
PyObjC bridge for the most reliable path:

```sh
python3 -m pip install --user pyobjc-framework-Cocoa
```

## Step 3 - move it to Windows

Use a channel you control:

- a local USB drive (simplest),
- a direct SCP to your own Windows machine,
- the password-protected zip, with the password sent separately.

Do **not** use chat, email, a public paste, a shared cloud folder, or a
screenshot of the file.

```sh
scp ~/Desktop/OpenSidecar-Captures/OpenSidecar-Transfer-<stamp>.zip you@windows:Downloads/
```

## Step 4 - import on Windows

With the iPad connected through the normal Apple USB driver (`usbccgp`), from an
ordinary PowerShell in the repository root:

```powershell
# 1. Measure this host's USB target (writes artifacts\usb-debug\credential-target.json)
.\scripts\refresh-native-credential-target.ps1

# 2. Import the bundle. The archive is extracted, SHA256SUMS.txt is verified,
#    the keys are checked, and everything is re-encrypted with your DPAPI.
.\scripts\import-mac-identity.ps1 -TransferBundle .\OpenSidecar-Transfer-<stamp>.zip
```

The import writes, under `.phase-a-private/` (ACL-restricted, never committed):

```text
pairing-export/identity-rapport-self-clone.dpapi
windows-import/host-irk-clone.dpapi     (when the Mac supplied an IRK)
windows-import/host-profile.json        (when a profile was captured)
windows-import/target.json
```

Then start the session:

```powershell
.\scripts\start-first-frame-probe-task.ps1 -TimeoutSeconds 300
```

The runner measures the target again, selects configuration 5, starts NCM4,
authenticates both sessions and sends the display request. See
[usb-runbook.md](usb-runbook.md) for the milestones to read.

Video also needs the **display-init profile**, which is built from your own
Mac's AVC offer and is therefore not shipped with the repository. Generate it as
described in [getting-started.md](getting-started.md#4-generate-the-display-init-profile-from-your-own-mac).

## Step 5 - clean up

On the Mac, after the import succeeded:

```sh
rm -rf ~/Desktop/OpenSidecar-Captures/Transfer-<stamp>
rm -f  ~/Desktop/OpenSidecar-Captures/mac-identity-<stamp>.json
rm -f  ~/Desktop/OpenSidecar-Captures/OpenSidecar-Transfer-<stamp>.zip
```

On Windows, `.phase-a-private/` stays for the next run. It is bound to the
current Windows user and machine: a different account, a reinstalled system or a
different iPad needs a new capture and a new import.

---

## Re-check a capture without running it

The Mac script validates automatically. You can run the same validation again on
either platform; it prints no key value, identifier or hostname:

```sh
python3 tools/macos-lab/verify_identity_capture.py \
    --identity  mac-identity-<stamp>.json \
    --profile   host-profile-<stamp>.json
```

It checks the UUID shape, both key lengths, that the Ed25519 public key really
belongs to the seed, the optional IRK length, and that the host profile has
exactly the key set the Windows parser accepts.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `python3: command not found` | `xcode-select --install`, then run the capture again |
| Export fails with a keychain notice | Add Terminal to Full Disk Access, unlock the login keychain, run as your normal user |
| `FAIL host_public_key does not belong to host_private_seed` | Only the `security` CLI path worked and returned no keys. Install `pyobjc-framework-Cocoa` or grant Full Disk Access, then re-run |
| `No Companion Link TXT record was observed` | The Mac is not advertising `_companion-link._tcp`. Wi-Fi/Bluetooth off, or the capture ran mid-transition. The profile is optional: the session skips the host advertisement |
| `The bundle is incomplete` / checksum mismatch | The transfer was corrupted. Copy the folder again, or re-run the capture |
| `USB target not measured` | Run `.\scripts\refresh-native-credential-target.ps1` with the iPad on the Apple driver |
| `Target measurement requires exactly one present Apple iPad USB device` | Disconnect other Apple USB devices, or fix the PnP state |
| `output files already exist` | The import never overwrites. Remove `.phase-a-private` if you intend to re-import |
| iPad stays silent after the display request | The identity is not the one the iPad trusts, or it was imported under another Windows user. See [status.md](status.md) |
| `DPAPI` cannot decrypt after a reinstall | Expected. DPAPI is bound to the user and machine; capture and import again |

## Security checklist

- [ ] The capture ran on a Mac you own, for an iPad you own.
- [ ] The archive was moved over a channel you control.
- [ ] `.phase-a-private/` is not in any backup that is shared with someone else.
- [ ] The Mac copy and the archive were deleted after the import.
- [ ] No key, identifier or raw capture was pasted into an issue, a chat or a log.
