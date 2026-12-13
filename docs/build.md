# Build guide

## Toolchain

- Windows 11 x64.
- PowerShell 7 (`pwsh`).
- Visual Studio 2026 with the **Desktop development with C++** workload.
- Windows SDK 10.0.28000.
- Windows Driver Kit (WDK) 10.1.28000.
- Spectre-mitigated x64 runtime libraries (required by the driver projects).
- Python 3.10+ for the helper tools.

`cl` and `msbuild` do not need to be on `PATH`. Every build script calls
`scripts/resolve-windows-build-toolchain.ps1`, which locates Visual Studio and
the WDK with `vswhere`.

If the installed MSVC PDB manager is incomplete, the resolver sets
`ForceImportAfterCppTargets=disable-debug-database.targets`; the build still
succeeds but omits PDBs. This is a local toolchain workaround, not a source
change.

## One-step bootstrap

```powershell
.\scripts\bootstrap.ps1
```

This creates `.venv-native-identity`, installs `cryptography`, builds both probe
outputs, and runs the offline self-tests and Python suites. It does not touch
USB hardware, drivers, or credentials.

## Build targets

From the repository root:

```powershell
# Native probe, both output directories.
.\scripts\build-native-probe.ps1 -Configuration Release
.\scripts\build-native-probe.ps1 -Configuration Release -UsbTriggerBuild

# User-mode WinUSB/NCM session host.
.\scripts\build-session-host.ps1 -Configuration Release

# Kernel USB config-plan library + descriptor unit test.
.\scripts\build-usb-component.ps1

# Virtual display driver, control CLI, session host, installable package.
.\scripts\build.ps1 -Configuration Release

# Control panel.
.\scripts\build-sidecar-ui.ps1

# Media/encoder harnesses.
.\scripts\build-encoder.ps1
.\scripts\build-desktop-encoder.ps1
.\scripts\build-live-avc.ps1
.\scripts\build-iddcx-avc-consumer.ps1
```

Typical outputs:

| Script | Output |
|---|---|
| `build-native-probe.ps1` | `build\x64\Release\OpenSidecarNativeProbe.exe` |
| `build-native-probe.ps1 -UsbTriggerBuild` | `build\usb-trigger\Release\OpenSidecarNativeProbe.exe` |
| `build-session-host.ps1` | `build\x64\Release\OpenSidecarSessionHost.exe` |
| `build.ps1` | `build\package\Release\` |
| `build-sidecar-ui.ps1` | `build\x64\Release\OpenSidecarUi.exe` |

The native probe build first builds the pinned libsodium source in
`external\libsodium`. The first build takes longer.

## OpenSSL runtime (optional)

Companion Pair-Setup / SRP uses `libcrypto-3-x64.dll` at runtime. It is not
committed. Either:

- pass `-OpenSslCryptoDll C:\path\to\libcrypto-3-x64.dll` to
  `build-native-probe.ps1`, or
- place the DLL at `external\openssl\libcrypto-3-x64.dll`.

Discovery and the imported-clone path work without it. The probe fails closed
before USB requests if an operation needs the runtime and it is absent.

## Offline verification

Run these after a protocol/advertisement/media change:

```powershell
.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

Python suites:

```powershell
python -m unittest discover -s tools/native-sidecar -p "test_*.py" -v
python -m unittest discover -s tools/macos-lab -p "test_*.py" -v
```

The Python tests use synthetic identities and fixed vectors. They must never
read a real capture.

Connection policy (no hardware, no task, no privileged call):

```powershell
pwsh -File .\scripts\test-sidecar-connection.ps1
```

This simulates an unrelated Apple device, one ready parent, arrival-time
normalization, USB loss, retry and shutdown against synthetic PnP fixtures.

Control panel self-test:

```powershell
.\scripts\build-sidecar-ui.ps1
.\build\x64\Release\OpenSidecarUi.exe --self-test
```

The UI self-test renders and checks the layout, status model and task controller
without starting a probe.

## Clean rebuild

```powershell
Remove-Item .\build -Recurse -Force -ErrorAction SilentlyContinue
.\scripts\build-native-probe.ps1 -Configuration Release
```

Do not delete `.phase-a-private` or `artifacts` unless you intend to lose the
imported credential and capture reports.

## Common build failures

| Symptom | Cause / fix |
|---|---|
| `Visual Studio 2026 was not found` | Install the C++ desktop workload and the Windows SDK/WDK. |
| `MSBuild is missing` | Use the Visual Studio installer; the script needs `MSBuild\Current\Bin\amd64`. |
| `WDK ... not found` | Install the WDK matching the Windows SDK version. |
| `spectre-mitigated libraries are missing` | Add the Spectre x64 runtime component in the Visual Studio installer. |
| `Pinned libsodium source is missing` | The `external/libsodium` directory is incomplete; restore the submodule/copy. |
| `ForceImportAfterCppTargets` warning | Local PDB manager issue; build continues without PDBs. |
| `libcrypto-3-x64.dll not found` | Optional; pass `-OpenSslCryptoDll` or place it under `external\openssl\`. |

## Signing and driver packages

The build scripts create per-user test certificates and sign the catalog. They
do not install the driver. Installation and binding are separate, privileged
operations described in `docs/usb-runbook.md` and `scripts/install.ps1`.
