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
   `VID_05AC&PID_12AB`. Follow [the iPad and Mac identity steps](getting-started.md#2-prepare-the-ipad)
   using your own Mac and iPad. Keep transfer archives and private files local.
3. Follow [display profile capture](getting-started.md#4-generate-the-display-init-profile-from-your-own-mac).
   After collecting your own relay log, use these ARM64 commands from the kit root.

```powershell
.\.venv-native-identity\Scripts\python.exe .\tools\macos-lab\make_display_init_profile.py
Copy-Item .\run-logs\display-init-profile.json .\profiles\display-init-profile.json
.\build\ARM64\Release\OpenSidecarNativeProbe.exe --validate-sidecar-display-init-profile .\profiles\display-init-profile.json
```

For a separate extended display, the optional `.\scripts\install.ps1` installs
the virtual display and trusts its test certificate system wide. With no
virtual display the capture can mirror the primary monitor.

The USB binding operation temporarily replaces the Apple USB driver and adds
test certificate trust for the computer. Read the [USB runbook](usb-runbook.md)
first. In an **administrator Windows PowerShell 5.1** window, run
`.\scripts\usb-diagnostic-bind.ps1 -CheckOnly`. Confirm `TestDriverBootReady`
and exactly one supported iPad. For an unfamiliar test signer, obtain the
`USB test certificate SHA256` value from **Build and validate USB package**
in the matching trusted workflow run or your original local build log.
Verify the source of the build before trusting that value. Check the package
and certificate before switching drivers.

```powershell
$digest = Read-Host 'Reviewed USB test certificate SHA256 from the build log'
.\scripts\usb-diagnostic-bind.ps1 -CheckOnly -ReviewedCertificateSha256 $digest
```

Continue only after that check succeeds and the iPad target has been measured.

```powershell
.\scripts\usb-diagnostic-bind.ps1 -ReviewedCertificateSha256 $digest
.\scripts\check-pairverify-usb-readiness.ps1
```

Follow any Windows restart request. Once the diagnostic driver reports ready,
open the UI as your normal user, select the encoder, then click **Connect**.
Windows may request elevation for the runner. The existing on demand task
described in [the session guide](getting-started.md#6-run-the-session) is optional.

Disconnect before cleanup. From the same administrator account and kit, run
`.\scripts\usb-diagnostic-bind.ps1 -Restore`. Reconnect the cable and verify
that the Apple device works. If you installed the optional virtual display,
remove it with `.\scripts\uninstall.ps1 -RemoveCertificate`. If you registered
the task, remove it with `.\scripts\register-first-frame-probe-task.ps1 -Remove`.
