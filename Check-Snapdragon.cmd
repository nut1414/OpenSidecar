@echo off
setlocal
set "bin=%~dp0build\ARM64"
set "rc=1"
if not exist "%bin%\Release\OpenSidecarNativeProbe.exe" (
    echo Extract the complete Surface ARM64 kit or build the native probe first.
    goto done
)
if not exist "%bin%\ffmpeg\ffmpeg.exe" (
    echo Open Windows PowerShell in the kit folder and run .\scripts\get-arm64-ffmpeg.ps1 first.
    goto done
)
echo Testing 150 synthetic frames at 1440 x 1080. No desktop capture or USB access.
"%bin%\Release\OpenSidecarNativeProbe.exe" --test-video-encoder "%bin%\ffmpeg\ffmpeg.exe" Auto 1440 1080 30 12000000 15 5
set "rc=%errorlevel%"
echo.
if "%rc%"=="0" (
    echo Look for "qualcomm_encoded":true to confirm the Snapdragon encoder.
    echo If the encoder is libx264, Auto used the CPU. See docs\surface-pro-12.md.
) else (
    echo The local encoder test failed. See docs\surface-pro-12.md.
)
:done
if /i not "%~1"=="/batch" pause
exit /b %rc%
