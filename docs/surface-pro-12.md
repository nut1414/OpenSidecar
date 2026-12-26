# Surface Pro 12 inch with Snapdragon X Plus

This fork builds OpenSidecar for Windows 11 ARM64. Start by checking the H.264
encoder. You can do that without an iPad, a Mac identity, administrator access
or a driver installation.

**Live USB is experimental.** The included driver has a test signature. The
USB runner requires a Windows test environment that already permits it.
A Surface with Secure Boot enabled will stop at that check. Leave the boot
settings on your everyday computer alone. See Microsoft's
[driver signing guidance](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option).

## Check the encoder

Download `OpenSidecar-Surface-Pro-12-ARM64` from a successful
[Windows build on main](https://github.com/nut1414/OpenSidecar/actions/workflows/windows.yml?query=branch%3Amain)
and extract the entire archive to a short path like `C:\OpenSidecar`. The
[build guide](build.md#windows-on-arm) covers building from source.

From the extracted folder, run these commands as your normal user in Windows
PowerShell 5.1 (included with Windows 11) or PowerShell 7.

```powershell
.\scripts\get-arm64-ffmpeg.ps1
.\scripts\check-surface-pro.ps1
```

If the portable encoder is already included, double click `Check-Snapdragon.cmd`
for a five second video test using Auto. Look for `"qualcomm_encoded":true`.
This shortcut uses the bundled executables directly and needs no PowerShell
or Python installation.

The first command downloads and verifies a pinned ARM64 FFmpeg build. If the
same build is present it only verifies the executable. The second uses
synthetic frames and reads Windows device and boot information. It shows
counts and readiness flags without printing serial numbers or identities.

| Result | Meaning |
|---|---|
| `Encoder = h264_mf` and `QualcommEncoded = True` | FFmpeg selected the Qualcomm transform and the probe processed three H.264 pictures through the Sidecar packetizer. |
| `Encoder = h264_mf` and `QualcommEncoded = False` | Hardware encoding passed. FFmpeg did not identify the selected transform as Qualcomm. |
| `QualcommRegistered = True` | Windows lists a Qualcomm H.264 hardware encoder. This alone cannot prove successful encoding. |
| `Encoder = libx264` | The CPU encoded the video. In Auto, `HardwareError` records why the hardware test failed. |
| `TestDriverBootReady = False` or blank | Stop before the live USB steps. Encoder tests work independently. |
| `UsbPackageVerified = True` | The USB package matches the build inputs and signer. Windows boot policy and a compatible iPad are separate requirements. |
| `ImportedMacIdentityPresent = True` | Both local pairing files exist. This check reads file attributes only. |
| `NativePairingPresent = True` | Windows has a direct pairing record and a measured USB target. The iPad must still accept each new display session. |
| `DisplayProfilePresent = True` | The configured media file exists. Validate it with the probe before connecting. |

To **require hardware** for the test, run the first command below. A failure
returns an error. The second command tests software explicitly.

```powershell
.\scripts\test-video-encoder.ps1 -Mode Hardware
.\scripts\test-video-encoder.ps1 -Mode Software
```

For a longer check, run `.\scripts\test-video-encoder.ps1 -Mode Hardware -Seconds 5`.
At 30 fps that checks 150 frames. `first_frame_ms` includes FFmpeg startup
and the time until a complete picture reaches the reader. `sample_fps`
measures subsequent picture arrivals at the requested input rate. The
ARM64 test limits [FFmpeg's initial burst](https://ffmpeg.org/ffmpeg.html#Main-options)
to 1 ms to keep short samples close to that rate. Check `keyframes` and
`max_slices` to see how the driver grouped the pictures.
This test excludes desktop capture, USB and iPad decoding.

If `hardware_mfts` is `0`, check for Surface firmware and graphics driver
updates through Windows Update. A value of `-1` means the inventory query
failed. With `unsupported_format`, try the default size first. A driver can
accept one size or frame rate and reject another. You can test a larger
profile before choosing it in the panel.

```powershell
.\scripts\test-video-encoder.ps1 -Mode Hardware -Width 1920 -Height 1440 -Fps 30 -Bitrate 18000000
```

## Choose the encoder in the app

Open `.\build\ARM64\Release\OpenSidecarUi.exe`. Under **Profile** the default
is **Auto**, 1440 × 1080 at 30 fps, 12 Mbps and **Fit**. This is a starting
point for an iPad. Fit preserves the Surface display's aspect ratio.
**Native** uses the selected monitor's pixels. When mirroring the built-in
panel in landscape, try the following check before selecting Native.

```powershell
.\scripts\test-video-encoder.ps1 -Mode Hardware -Width 2196 -Height 1464 -Seconds 5
```

| Control | What it does |
|---|---|
| **Auto** | Tries the hardware path on startup. Falls back to x264 if the synthetic frame check fails. |
| **HW** or **Hardware** in settings | Requires a Windows H.264 hardware encoder. A failed check stops startup. |
| **CPU** | Uses libx264. Try this if the iPad shows a black screen with hardware encoding. |

Reconnect to apply changes. During a session the panel shows **Hardware /
H.264** or **CPU / x264**. Desktop capture still uses Windows GDI, so CPU
activity is normal. Auto checks the chosen video settings at startup. It
cannot tell whether the iPad subsequently displays a picture.

## Why these settings work on Snapdragon

[Microsoft lists the X1P-42-100 and 2196 × 1464 panel](https://learn.microsoft.com/surface/tech-specs/surface-pro-copilot-plus-pc-12inch-tech-specs)
for this Surface. The [Qualcomm product brief, page 2](https://www.qualcomm.com/content/dam/qcomm-martech/dm-assets/documents/Snapdragon-X-Plus-8-Core-Product-Brief.pdf#page=2)
lists an Adreno video processing unit with 8 bit H.264, HEVC and AV1 recording
up to 4K at 30 fps. The current Sidecar stream uses H.264. That recording
limit does not predict the frame rate or latency of this complete USB path.

The Windows encoder uses `-c:v h264_mf -hw_encoding 1 -pix_fmt nv12`.
[The FFmpeg version used here](https://github.com/FFmpeg/FFmpeg/blob/945159fc5ba05803b630b64bfe62ace6d50b85ad/libavcodec/mf_utils.c#L569-L637)
requests hardware transforms only with the hardware flag and reports the
selected transform by name. It [unlocks the asynchronous encoder](https://github.com/FFmpeg/FFmpeg/blob/945159fc5ba05803b630b64bfe62ace6d50b85ad/libavcodec/mfenc.c#L1175-L1196)
before encoding. [Microsoft documents asynchronous processing for hardware transforms](https://learn.microsoft.com/en-us/windows/win32/api/mfapi/nf-mfapi-mftenumex).
An [independent Surface Pro X Elite test](https://arm64lab.com/en/log/ffmpeg-arm64-windows-hardware-h264/)
reported that NV12 allowed the Qualcomm encoder to start where YUV420P failed.
Run the check above to verify the driver on your X Plus.

OpenSidecar requests H.264 High profile, no B frames, constant bitrate and
low delay. It [removes existing delimiters and filler](https://ffmpeg.org/ffmpeg-bitstream-filters.html#filter_005funits)
before [adding one delimiter per picture](https://ffmpeg.org/ffmpeg-bitstream-filters.html#h264_005fmetadata).
This prevents two adjacent delimiters from looking like an empty frame.
Both paths limit RTP packets to 930 bytes. The test
requires a keyframe, configuration data and one to eight slices per picture.
A passing run covers local encoding
and packetization. A physical iPad is needed to verify playback and input.

## Run a live session on a prepared test machine

Keep all files from the same trusted build together. Save the original kit
until the Apple driver has been restored. Rebuilding can replace its test
certificate. The following steps are only for an authorized lab machine
where `TestDriverBootReady` is true.

1. Install ARM64 CPython 3.13 and use PowerShell 7 to run
   `.\scripts\bootstrap.ps1 -SkipBuild`. This creates the local Python environment
   and runs the offline checks against the prebuilt executables.
2. With the Apple driver still active, connect one unlocked, trusted iPad
   over a USB data cable. The diagnostic path currently requires
   `VID_05AC&PID_12AB`. Measure the iPad as described under
   [Test the iPad USB connection](#test-the-ipad-usb-connection). Keep the target
   file and any existing pairing private.
3. Prepare and validate the display profile as described below.

For a separate extended display, the optional `.\scripts\install.ps1` installs
the virtual display and trusts its test certificate system wide. With no
virtual display the capture can mirror the primary monitor.

## Prepare the display profile

On your Mac, run this command from the fork root with Python 3 and the Xcode
command line tools installed.

```sh
python3 tools/macos-lab/make_display_init_profile.py --local
```

This experimental path asks macOS for an iPad Companion media offer without
a Sidecar recording. It uses a private framework whose interface may change.
Transfer `run-logs/display-init-profile.json` privately to
`profiles\display-init-profile.json` in your Windows kit. If you already have a
working profile, keep it and use a different filename for testing. Set
`OPENSIDECAR_DISPLAY_INIT_PROFILE` to its full path or a path relative to the
kit root in the environment that launches the session.

Run the following from the Windows kit root to check the default location.

```powershell
.\build\ARM64\Release\OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile .\profiles\display-init-profile.json
```

Look for `"profile_valid":true` and `"device_accessed":false`. This checks the
file format offline. The media offer still needs live testing on the iPad.
The [generator](../tools/macos-lab/README.md#make_display_init_profilepy) can
also read an existing relay log.

**Connect** checks for an iPad pairing and a display profile before
requesting elevation. **iPad pairing needed** means neither a complete Mac
import nor a confirmed Windows pairing was found. Trusting Windows over USB
is a separate step. The runner checks the media file before preparing USB.

## Test the iPad USB connection

You can test USB before starting a display session. Measure the iPad once
with the healthy Apple driver using `.\scripts\refresh-native-credential-target.ps1`.
Keep Apple Devices open for measurement, then close it once syncing finishes.
For an iPad already using the OpenSidecar driver, keep the existing target
record and the original kit.

Read the [USB runbook](usb-runbook.md). The install action replaces the iPad's
USB driver and trusts a test certificate for the whole computer. Apple Devices
will lose access to this iPad until you restore the original binding. Obtain
the **USB test certificate SHA256** from **Build and validate USB package**
in the trusted workflow run for your kit or your original local build log.

Run the default check as your normal user in Windows PowerShell. It verifies
the package, certificate digest, boot policy and exact iPad match.

```powershell
$digest = Read-Host 'Reviewed USB test certificate SHA256 from the build log'
.\scripts\test-surface-usb.ps1 -ReviewedCertificateSha256 $digest
```

For an installed OpenSidecar driver, wait for **InterfaceReady = True**.
Windows can show the new driver as healthy while Apple still owns the USB
connection. If **RestartRequired = True**, unplug the iPad, reconnect it
unlocked and run the check again. If the restart flag persists, save your
work and restart Windows. The check requires one active diagnostic interface
on the measured iPad. A blank interface result is normal on the Apple driver.

Choose the command that matches the reported service.

| Service | Command |
|---|---|
| `usbccgp` | `.\scripts\test-surface-usb.ps1 -Action InstallAndTest -ReviewedCertificateSha256 $digest` |
| `OpenSidecarUsbDriver` | `.\scripts\test-surface-usb.ps1 -Action Test -ReviewedCertificateSha256 $digest` |

Press Enter when ready for the Windows administrator prompt. Keep the iPad
unlocked and connected. The test checks the installed driver and the recovery
file, requests the USB mode at most once, starts both NCM interfaces and
releases them. The test leaves the driver and certificate installed. A pass
covers these USB controls only. The test does not authenticate or send video.

If the iPad disconnected during a previous mode change, use **Resume**.
It requires a fresh confirmation of the requested mode on the same iPad and
stops if a new mode change would be needed. Add the optional **ProbeData**
switch to check service discovery over the iPad's USB link for eight seconds.
This can open a local TCP connection. It does not sign in. Keep the detailed
logs local because they may contain routing information.

```powershell
.\scripts\test-surface-usb.ps1 -Action Resume -ProbeData -ReviewedCertificateSha256 $digest
```

If the test stops, check the latest `artifacts/usb-debug/surface-usb-*.json`.
A blank `BindingSnapshotExists` means the check could not confirm whether
the recovery file exists. A value of `false` means the file was missing.
Keep the original kit and review the failure before retrying. The
`native-config5-*.log` file records individual interface checks if they ran.

If Windows requests a restart, restart and use **Test**. Once USB passes,
keep any existing working pairing. Otherwise, the following experimental
check can ask the iPad whether it accepts a new Windows pairing.

## Request a direct iPad pairing

This is an attended test. The iPad decides whether to offer a pairing code.
A successful Companion pairing still requires separate permission from
iPadOS to start Sidecar. This path has no access to the Mac's private key.

Keep the iPad unlocked and the tested USB mode active. From the kit root,
use a normal Windows PowerShell window and the same reviewed certificate
digest as the USB check. Run the preparation check first.

```powershell
.\scripts\pair-surface-ipad.ps1 -ReviewedCertificateSha256 $digest -PrepareOnly
```

Preparation validates the measured iPad, checks the ARM64 OpenSSL runtime
and confirms that Windows can supply its own host information. It can copy
the verified DLL from the offline kit's Python distribution into the Release
directory. For a source build see [OpenSSL setup](build.md#openssl-runtime-optional).
The check sends no pairing request. To request pairing once, run the command
below and approve elevation with the same Windows account.

```powershell
.\scripts\pair-surface-ipad.ps1 -ReviewedCertificateSha256 $digest
```

If unplugging the iPad reset its USB mode, add `-PrepareUsbMode` to that
command. This allows one mode request on the previously measured iPad.
Windows may briefly lose the device. Pairing waits for the same device and
driver to return. Leave the cable connected throughout the attempt.

The launcher starts only NCM4 for pairing. After discovery it waits up to
30 seconds for the first challenge. A TCP acknowledgement only confirms
transport delivery. The iPad may close the connection or never offer a code.
Windows USB trust and administrator approval cannot authorize Sidecar.

If the iPad displays a **new pairing code**, enter it in the local Windows
console only. Typing stays hidden. Never use the device unlock passcode.
If Windows asks for a code and the iPad shows none, press Enter on a blank
line. A refusal or delay stops the attempt. Respect any delay shown on the
iPad. The launcher does not repeat requests or change the USB driver.

`Activated = True` means the probe verified the new pairing, received the
Companion session reply and released the USB interfaces. Windows protects
the enrollment for the current account. Pending files cannot start video.
The latest `artifacts/usb-debug/surface-pairing-*.json` reports the stage
and outcome without the pairing code or device identifiers. It also records
the probe duration and USB release result. A nonzero release result means
cleanup failed. Check USB readiness before starting another session.

## Connect and disconnect

Once a pairing and display profile are ready, open the UI as your normal
user, select the encoder, then click **Connect**. A failed direct display
request stops after one attempt. The established Mac import takes precedence
if both types of pairing are present.
Windows may request elevation for the runner. The existing on demand task
described in [the session guide](getting-started.md#6-run-the-session) is optional.

Disconnect before cleanup. From the same administrator account and kit, run
`.\scripts\usb-diagnostic-bind.ps1 -Restore`. Reconnect the cable and verify
that the Apple device works. If you installed the optional virtual display,
remove it with `.\scripts\uninstall.ps1 -RemoveCertificate`. If you registered
the task, remove it with `.\scripts\register-first-frame-probe-task.ps1 -Remove`.
