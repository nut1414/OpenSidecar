# OpenSidecar UI

Native Windows control panel for the OpenSidecar USB-to-iPad Sidecar probe. The app is a
single small C++17 Win32 executable: Direct2D + DirectWrite rendering, DirectComposition
transparency, DWM Mica on Windows 11, and an acrylic/opaque fallback on Windows 10.

The panel runs as the signed-in user. Connect tries the registered
`OpenSidecar-FirstFrame-Probe` task. If the task is unavailable, Windows may
prompt to run the PowerShell launcher as administrator. Cancel to leave it stopped.

## Build

```powershell
.\scripts\build-sidecar-ui.ps1
```

The script resolves Visual Studio/MSBuild and the Windows SDK the same way
`scripts/build-native-probe.ps1` does, then builds `ui\OpenSidecarUi.vcxproj` (Release ARM64 or x64,
`/W4 /WX`, C++17) to:

```text
build\ARM64\Release\OpenSidecarUi.exe
build\x64\Release\OpenSidecarUi.exe
```

Use the directory that matches your Windows installation. The examples below
use x64. See the [Surface guide](../docs/surface-pro-12.md) for ARM64.

`Debug` is also supported:

```powershell
.\scripts\build-sidecar-ui.ps1 -Configuration Debug
```

## Run

```powershell
.\build\x64\Release\OpenSidecarUi.exe
```

The window can be resized; the minimum client size is 720 x 520 DIPs. The live counters stay above the two-column profile controls. Connecting or launching a motion test leaves both sections in place. The app follows the Windows light/dark app theme
live (`WM_SETTINGCHANGE`), is Per-Monitor DPI v2 aware, and recreates its Direct2D device if
the GPU device is lost.

For visual checks, a theme override is available without changing the system setting:

```powershell
.\build\x64\Release\OpenSidecarUi.exe --theme dark
.\build\x64\Release\OpenSidecarUi.exe --theme light
```

## Self-test

Because the control panel is a Windows GUI executable, use a waiting launcher when you need
the exit code and captured output:

```powershell
$out = Join-Path $env:TEMP 'OpenSidecarUi-self-test.out'
$err = Join-Path $env:TEMP 'OpenSidecarUi-self-test.err'
$test = Start-Process -FilePath .\build\x64\Release\OpenSidecarUi.exe `
    -ArgumentList '--self-test' -Wait -PassThru `
    -RedirectStandardOutput $out -RedirectStandardError $err
Get-Content $out
$test.ExitCode
```

The self-test exercises the JSON parser with valid and malformed probe-line fixtures, the
status/layout model, log-line sanitisation, and layout invariants for client widths
600/900/1400 at DPI 1.0/1.5/2.0. It requires no hardware, scheduled task, or elevation and
exits 0 on success.

## Using the panel

* **Profile** controls the next connection. On x64, select GDI for desktop
  capture with NVENC, MFT for the built-in encoder, or GPU for Desktop
  Duplication with NVENC. GPU selects the iPad's negotiated desktop size and
  suggests 36 Mbps at 30 FPS or 40 Mbps at 50 or 60 FPS. You can override the
  bitrate. Changing to a scaled resolution or test source switches GPU back to
  GDI. A 60 FPS target is experimental.
* On ARM64 the default is **Auto**, 1440 × 1080 at 30 fps, 12 Mbps and Fit.
  Auto tries the Windows H.264 hardware encoder first and uses x264 if the
  frame check fails. Select **Hardware** (HW on the main panel) to require
  hardware, or **CPU** to use x264. Reconnect after changing video settings.
  The live status reports **Hardware / H.264** or **CPU / x264**. The saved
  capture choice stays at CPU because capture and encoding are separate.
  See the [Surface guide](../docs/surface-pro-12.md) for the offline check.
* **All settings > Input** changes live on the updated USB runner. Select
  Desk (keyboard, mouse and trackpad), Draw (keyboard, Pencil and touch), All
  or Off. Change any option independently. Each selection is saved in
  input-kind.txt without rewriting the video settings. Existing modes load
  unchanged until you choose a new setting. With no saved profile, input
  starts disabled.
* **Trackpad** offers iPad only, Swipe and Relative. Swipe preserves local
  alignment and crosses to an adjacent display on a quick outward motion.
  High sensitivity reduces the travel needed. Long drag hold tolerates longer
  hover gaps. Relative uses Windows mouse deltas from the iPad position.
  Its travel stops when iPadOS stops reporting movement. Finger and trackpad
  share a report, so the bridge uses hover history to distinguish them.
  Enable the iPad finger icon manually for touch. The Mouse switch covers
  separate mouse reports and declared wheel fields.
* **Apple Pencil** uses Windows Ink for pressure or Mouse for pointer-only
  applications. Keyboard follows the current Windows layout.
* **All settings > Video** includes fit, source and Sidecar bar. The GUI and a parameterless
  elevated launcher read the same files in `artifacts/usb-debug`. Capture is
  saved in `avc-capture-kind.txt`, with fps, bitrate and geometry in their
  respective `avc-*-kind.txt` files. Explicit diagnostic switches override
  saved profiles. Build the current USB executable with
  `scripts/build-native-probe.ps1 -UsbTriggerBuild` before first use.
* **Mini mode** collapses the panel to a compact always-on-top capsule. Use the
  native caption minimize button or the **Mini** button in the header. The bar
  uses icon controls: play/stop, auto (bolt), full settings (gear) and close.
  Its sidecar glyph shows connection state: green connected, yellow connecting,
  red unavailable. Drag the capsule background to move it; **Esc** restores the
  full window. The probe keeps running while the bar is visible.
* **All settings > Connection** has two independent options, off by default.
  **Start with Windows** opens the mini bar at interactive sign-in for the
  current account. Turning it off removes this app's startup entry.
  **Auto-connect over USB** starts a session when the panel detects one
  supported iPad with the diagnostic driver, including an iPad already
  plugged in at launch. **Auto** on the mini bar controls the same preference.
  Leave the panel or mini bar open for new automatic connections.
* **Auto** requires the existing on-demand task. If the task is unavailable,
  Connect still offers interactive elevation. For unattended operation an
  administrator can register the task once with
  `scripts/register-first-frame-probe-task.ps1`. Registration and driver
  installation are separate from the startup option.
* **All settings > Appearance** controls the surface glass. **Solid** keeps the
  window opaque, **Tinted** adds a light Mica/acrylic transparency, and **Glass**
  reveals more of the desktop. The choice is saved in
  `artifacts/usb-debug/glass-kind.txt`. The mini bar always uses a stronger glass
  tint than the main surface.
* **Reconnection** works during both manual and automatic sessions. The
  runner waits for the iPad without a five-minute cutoff. Reattaching starts
  a fresh authenticated display connection with the same session settings.
  Failed attempts back off from two to thirty seconds. The panel shows
  Waiting or Reconnecting, and a reopened panel can stop a waiting session.
  **Disconnect** cancels the runner and pauses Auto for this attachment.
  Use Connect to start again immediately, toggle Auto back on, or unplug for
  a few seconds and reconnect.
* **Windows / USB** reports present devices using SetupAPI. A generic Apple
  device remains unidentified unless the device name or known iPad product
  ID matches. Streaming status comes from new video data.
* **Live stats** shows the rolling sender rate and payload Mbps from differences
  in cumulative access units and octets divided by elapsed time. The longest
  gap and skips cover the same latest five intervals. The first interval is
  used as a baseline. iPad RX FPS, decoded frames, erasures, stall time and
  jitter queue come directly from the latest VideoReceiver report. Stall time
  can persist across reports. Error callbacks count only while monitoring.
  Missing data shows a dash. Sender readings expire after 3.2 seconds and
  receiver readings after 12 seconds. Neither rate measures screen presentation.
* **Motion test** runs the same native executable with `--motion-test`. It
  opens fullscreen on the OpenSidecar monitor if found. Otherwise move the
  window to the intended display and press F11. The number tracks elapsed
  time at 60 ticks per second. The draw counter measures local render calls.
  Compare both moving dots and the static text near the pointer. Space pauses
  motion for a flicker check. Esc closes the test. The main panel remains usable.
* **Logs** opens the sanitized log viewer. Closing the panel leaves the
  current runner and its recovery loop active. Disconnect waits for cleanup
  so that the next connection can acquire the USB interfaces.

## Visual design

* Assets in `ui/assets` are copied from the approved OpenSidecar brand kit v1.0:
  the color and dark symbols, the favicon, and red/green/yellow sidecar status
  marks generated from the production symbol. Keep them in sync with the kit.
* Brand kit v1.0 tokens: deep teal `#084653`, coral `#FF6C4B`, warm orange
  `#FF9752`, cream `#FAF5EE`, and white. Deep teal anchors structure and text;
  coral marks primary actions, selected segments and the iPad in the hero
  illustration.
* The production sidecar symbol is embedded as a resource (`RCDATA`) and drawn
  with WIC/Direct2D. The color mark is used on light surfaces and the light
  variant on deep teal. The same symbol supplies the window and taskbar icon.
* The header wordmark is set as two runs (`Open` in the theme text color,
  `Sidecar` in coral) at the symbol's side.
* Lato when installed, otherwise Segoe UI Variable Display/Text, otherwise
  Segoe UI.
* 8 px spacing grid, 20-24 px card radii, a deep-teal hero card and warm cream
  surfaces. Hero text uses the brand cream and peach accent.
* The hero paired-device illustration scales with the card and remains visible at
  the minimum window size. A coral iPad and green link dot mean the iPad is
  connected; a muted tablet, slash and grey dot mean no iPad is detected.
* The mini bar is a borderless capsule with icon-only controls. It uses a
  shaped blur behind the capsule so there is no rectangular glass edge, and its
  radius tracks the bar height at every DPI. The sidecar glyph is colored by
  connection state (green/yellow/red).
* Surface glass: Solid, Tinted and Glass adjust the alpha of the window and cards.
  The mini bar keeps a stronger tint; modal cards stay nearly opaque for
  readability. Settings and logs use the same brand palette over the scrim.
* DWM `DWMWA_SYSTEMBACKDROP_TYPE` Mica (main window) with a `SetWindowCompositionAttribute`
  acrylic fallback; an opaque painted background is used if neither is available.
* Windows 11 caption colors follow the brand (cream/deep teal) through
  `DWMWA_CAPTION_COLOR`, `DWMWA_TEXT_COLOR` and `DWMWA_BORDER_COLOR`.
* 150 ms hover interpolation on custom-drawn buttons and segmented controls.
  Primary actions warm toward brand orange on hover.
* Keyboard support: Tab/Shift+Tab focus, Enter/Space activate, Esc closes Settings.

## Source map

| File | Purpose |
|---|---|
| `main.cpp` | app entry, DPI awareness, window creation, message loop, self-test switch |
| `App.h/.cpp` | window messages, task state, polling, drawing, hit testing, theme |
| `BrandAssets.h` | embedded resource IDs and production symbol aspect ratio |
| `assets/OpenSidecarUi.rc` | app icon, color/dark symbols and red/green/yellow sidecar status marks |
| `LiveStats.h` | USB presence, sender deltas and iPad report parsing |
| `MotionTest.cpp` | fullscreen motion and static-detail test |
| `Theme.h/.cpp` | palettes, accent/success/warning/danger constants, theme detection |
| `GlassRenderer.h/.cpp` | D3D11/DXGI/DirectComposition swap chain, D2D/DWrite primitives, WIC image resources |
| `Layout.h/.cpp` | DPI-independent responsive layout, hit targets, invariant validation |
| `StatusModel.h/.cpp` | derived state, metrics, FPS estimate, sanitised recent log lines |
| `JsonLineParser.h/.cpp` | strict flat JSON parser, incremental log tailer, UTF-8 helpers |
| `TaskController.h/.cpp` | scheduled launch, sign-in registration, session ownership and settings |
| `ConnectionPolicy.h` | USB arrival timing and manual disconnect suppression |
| `UiSelfTest.cpp` | `--self-test` fixtures and layout invariants |

## Known limitations (v1)

* No embedded video preview. Live video remains on the iPad; the UI shows the probe's
  metrics and log activity only.
* Video settings apply to the next session. Input changes apply live.
* Older runners have no session lock. The panel uses recent video activity
  to recognize them. End the old session before testing a new runner.
* Graphics require DirectComposition (Windows 10 1803+); on systems without it the app falls
  back to an opaque Direct2D window, but if that also fails an error is shown at startup.
* The UI does not install or rebind USB drivers.

## Manual verification checklist

1. Run `--self-test` and confirm exit code 0.
2. Launch the app from a normal (non-elevated) shell. Confirm it renders with the system
   theme and that the title bar/window is not elevated.
3. Verify both card grids and all three footer buttons at minimum size.
4. Switch Windows app theme (Settings > Personalization > Colors), or send
   `WM_SETTINGCHANGE` with `ImmersiveColorSet`, and confirm the UI updates without a restart.
5. Move the window between 100% and 150%/200% displays and confirm crisp text and layout.
6. Close the window and confirm the process exits cleanly. A running probe is left running.
7. Run `pwsh -File scripts/test-sidecar-connection.ps1` to simulate USB loss,
   retry and shutdown offline. The UI self-test also never starts the probe.
8. For an approved live test, start with Auto off, connect, unplug, reopen
   the panel and reconnect the cable. Verify fresh video and input. Disconnect
   during recovery and confirm it stays stopped. Enable both options, then
   verify a single mini bar and one connection after the next sign-in.
