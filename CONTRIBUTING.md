# Contributing

Thanks for helping. This is a hardware-heavy project, so small, reproducible
changes are much easier to review than large rewrites.

## Before you start

- Read `README.md`, `docs/architecture.md`, and `docs/status.md`.
- Use only hardware you own. See `DISCLAIMER.md`.
- Do not include credentials, captures, device identifiers, or personal data
  in commits, issues, pull requests, or test fixtures.

## Build and test

The quickest path is:

```powershell
.\scripts\bootstrap.ps1
.\scripts\scan-repo.ps1
```

Manual build/test:

```powershell
.\scripts\build-native-probe.ps1 -Configuration Release
.\scripts\build-native-probe.ps1 -Configuration Release -UsbTriggerBuild
.\build\x64\Release\OpenSidecarNativeProbe.exe --rdlink-verify-wifi-selftest
.\build\x64\Release\OpenSidecarNativeProbe.exe --validate-nwpath-stream-profile .\profiles\nwpath-stream-profile-control.json
```

Run the Python tests relevant to the area you touched:

```powershell
python -m unittest discover -s tools/native-sidecar -p "test_*.py" -v
python -m unittest discover -s tools/macos-lab -p "test_*.py" -v
```

Offline checks that need no hardware:

```powershell
pwsh -File .\scripts\test-sidecar-connection.ps1   # USB loss/retry/shutdown policy
.\build\x64\Release\OpenSidecarUi.exe --self-test   # control panel layout and model
```

## Pull requests

- Keep the change focused and describe the hardware/software configuration
  used for any live result.
- Separate offline tests from live hardware claims.
- Do not claim admission or video success from logs that only show transport.
- Include the exact commands and exit codes you ran.
- Preserve existing safety gates (credential binding, USB release, package
  hash checks, driver restore paths).

## Style

- C++: match the surrounding C++17/20 style; keep `/W4 /WX` clean.
- PowerShell: PowerShell 7, `Set-StrictMode`-friendly, no hardcoded user
  names, hostnames, IP addresses, or keys.
- Python: standard library unless an optional tool explicitly documents a
  dependency.
- Docs: English, short sentences, no lab-specific addresses.

## Commit hygiene

The `.gitignore` excludes builds, artifacts, captures, virtual environments,
DPAPI files, and the private local directory. Verify with:

```powershell
git status --short
git grep -n -I -E "(C:\\\\Users\\\\|/Users/|@[0-9.]+|192\.168\.|10\.[0-9]+\.[0-9]+\.)"
```

If that finds a real value, remove it before committing.
