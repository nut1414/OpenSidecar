. (Join-Path $PSScriptRoot 'windows-platform.ps1')

# Shared helpers for the OpenSidecar scripts. Dot-source this file: . "$PSScriptRoot\common.ps1"

$script:RepoRoot = Split-Path $PSScriptRoot -Parent
$script:StateRoot = Join-Path $env:ProgramData 'OpenSidecar'
$script:LogRoot = Join-Path $StateRoot 'Logs'
$script:InstalledCtl = Join-Path $StateRoot 'bin\OpenSidecarCtl.exe'
$script:StateFile = Join-Path $StateRoot 'install-state.json'
$script:DriverLog = Join-Path $LogRoot 'OpenSidecarDriver.log'
$script:EtwProviderGuid = '{8B5C0F6E-3B2D-4C47-9E1A-6D0F4A2B7C31}'
$script:HardwareId = 'Root\OpenSidecarVirtualDisplay'

function Test-Administrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Administrator {
    if (!(Test-Administrator)) {
        throw 'This script must run from an elevated PowerShell (Run as administrator).'
    }
}

# Runs OpenSidecarCtl and returns @{ ExitCode; Output; Values } where Values holds the key=value lines.
function Invoke-OpenSidecarCtl {
    param([Parameter(Mandatory)][string]$Ctl, [Parameter(Mandatory)][string[]]$Arguments)
    $output = & $Ctl @Arguments 2>&1 | ForEach-Object { "$_" }
    $exitCode = $LASTEXITCODE
    $values = [ordered]@{}
    foreach ($line in $output) {
        if ($line -match '^([^=\s]+)=(.*)$') { $values[$Matches[1]] = $Matches[2] }
    }
    return [pscustomobject]@{ ExitCode = $exitCode; Output = $output; Values = $values }
}

function Find-Ctl {
    param([string]$PackagePath)
    $candidates = @()
    if ($PackagePath) { $candidates += Join-Path $PackagePath 'OpenSidecarCtl.exe' }
    $candidates += $InstalledCtl
    $candidates += Join-Path (Get-OpenSidecarPackageRoot $RepoRoot) 'package\Release\OpenSidecarCtl.exe'
    $candidates += Join-Path (Get-OpenSidecarPackageRoot $RepoRoot) 'package\Debug\OpenSidecarCtl.exe'
    foreach ($candidate in $candidates) { if (Test-Path $candidate) { return $candidate } }
    throw 'OpenSidecarCtl.exe not found. Build first (scripts\build.ps1) or pass -PackagePath.'
}

# Waits until the device reports started without a problem. Returns the last status.
function Wait-DeviceStarted {
    param([Parameter(Mandatory)][string]$Ctl, [int]$TimeoutSeconds = 30)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $status = Invoke-OpenSidecarCtl -Ctl $Ctl -Arguments 'status'
        if ($status.ExitCode -eq 0) { return $status }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    return $status
}

function Resolve-OpenSidecarInstalledDll {
    param([string]$PublishedInf, [string]$PackageInf)
    if ($PublishedInf -notmatch '^oem\d+\.inf$') { throw "Unexpected active INF: $PublishedInf" }
    $active = Join-Path $env:WINDIR "INF\$PublishedInf"
    $hash = (Get-FileHash -LiteralPath $active -Algorithm SHA256).Hash
    if ($hash -ne (Get-FileHash -LiteralPath $PackageInf -Algorithm SHA256).Hash) {
        throw "The active display INF $PublishedInf does not match the requested package."
    }
    # DIRID 13 loads the driver directly from the selected Driver Store package.
    if ((Get-Content -LiteralPath $active -Raw) -match '(?im)^\s*ServiceBinary\s*=\s*%13%\\OpenSidecarDriver\.dll\s*$') {
        $repository = Join-Path $env:WINDIR 'System32\DriverStore\FileRepository'
        $matchesInf = @(Get-ChildItem -Path "$repository\opensidecardriver.inf_*\OpenSidecarDriver.inf" -File |
            Where-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash -eq $hash })
        if ($matchesInf.Count -ne 1) { throw "Cannot uniquely resolve $PublishedInf in the Driver Store." }
        return (Join-Path $matchesInf[0].DirectoryName 'OpenSidecarDriver.dll')
    }
    return (Join-Path $env:WINDIR 'System32\drivers\UMDF\OpenSidecarDriver.dll')
}

# Driver store packages that came from OpenSidecarDriver.inf, as oemNN.inf names.
function Get-OpenSidecarDriverPackages {
    Get-WindowsDriver -Online |
        Where-Object { $_.OriginalFileName -like '*\opensidecardriver.inf' } |
        ForEach-Object { $_.Driver }
}

# Win32 display interop used by the tests and the log collector (no elevation needed).
if (-not ('OpenSidecar.DisplayInterop' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace OpenSidecar
{
    public static class DisplayInterop
    {
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DISPLAY_DEVICE
        {
            public int cb;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
            public int StateFlags;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        public struct DEVMODE
        {
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
            public short dmSpecVersion;
            public short dmDriverVersion;
            public short dmSize;
            public short dmDriverExtra;
            public int dmFields;
            public int dmPositionX;
            public int dmPositionY;
            public int dmDisplayOrientation;
            public int dmDisplayFixedOutput;
            public short dmColor;
            public short dmDuplex;
            public short dmYResolution;
            public short dmTTOption;
            public short dmCollate;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
            public short dmLogPixels;
            public int dmBitsPerPel;
            public int dmPelsWidth;
            public int dmPelsHeight;
            public int dmDisplayFlags;
            public int dmDisplayFrequency;
            public int dmICMMethod;
            public int dmICMIntent;
            public int dmMediaType;
            public int dmDitherType;
            public int dmReserved1;
            public int dmReserved2;
            public int dmPanningWidth;
            public int dmPanningHeight;
        }

        public const int DISPLAY_DEVICE_ATTACHED_TO_DESKTOP = 0x1;
        public const int DISPLAY_DEVICE_PRIMARY_DEVICE = 0x4;
        public const int ENUM_CURRENT_SETTINGS = -1;
        public const int DM_PELSWIDTH = 0x80000;
        public const int DM_PELSHEIGHT = 0x100000;
        public const int DM_DISPLAYFREQUENCY = 0x400000;
        public const int CDS_UPDATEREGISTRY = 0x1;

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool EnumDisplayDevices(string lpDevice, int iDevNum, ref DISPLAY_DEVICE lpDisplayDevice, int dwFlags);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern bool EnumDisplaySettingsEx(string lpszDeviceName, int iModeNum, ref DEVMODE lpDevMode, int dwFlags);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        static extern int ChangeDisplaySettingsEx(string lpszDeviceName, ref DEVMODE lpDevMode, IntPtr hwnd, int dwflags, IntPtr lParam);

        public static List<DISPLAY_DEVICE> Adapters()
        {
            var result = new List<DISPLAY_DEVICE>();
            for (int i = 0; ; i++)
            {
                var d = new DISPLAY_DEVICE();
                d.cb = Marshal.SizeOf(d);
                if (!EnumDisplayDevices(null, i, ref d, 0)) break;
                result.Add(d);
            }
            return result;
        }

        public static List<DISPLAY_DEVICE> Monitors(string adapterName)
        {
            var result = new List<DISPLAY_DEVICE>();
            for (int i = 0; ; i++)
            {
                var d = new DISPLAY_DEVICE();
                d.cb = Marshal.SizeOf(d);
                if (!EnumDisplayDevices(adapterName, i, ref d, 0)) break;
                result.Add(d);
            }
            return result;
        }

        static DEVMODE NewDevMode()
        {
            var m = new DEVMODE();
            m.dmSize = (short)Marshal.SizeOf(typeof(DEVMODE));
            return m;
        }

        public static DEVMODE? Current(string deviceName)
        {
            var m = NewDevMode();
            if (EnumDisplaySettingsEx(deviceName, ENUM_CURRENT_SETTINGS, ref m, 0)) return m;
            return null;
        }

        public static List<DEVMODE> Modes(string deviceName)
        {
            var result = new List<DEVMODE>();
            for (int i = 0; ; i++)
            {
                var m = NewDevMode();
                if (!EnumDisplaySettingsEx(deviceName, i, ref m, 0)) break;
                result.Add(m);
            }
            return result;
        }

        // Returns the DISP_CHANGE code (0 = DISP_CHANGE_SUCCESSFUL).
        public static int SetMode(string deviceName, int width, int height, int frequency)
        {
            var m = NewDevMode();
            m.dmPelsWidth = width;
            m.dmPelsHeight = height;
            m.dmDisplayFrequency = frequency;
            m.dmFields = DM_PELSWIDTH | DM_PELSHEIGHT | DM_DISPLAYFREQUENCY;
            return ChangeDisplaySettingsEx(deviceName, ref m, IntPtr.Zero, CDS_UPDATEREGISTRY, IntPtr.Zero);
        }
    }
}
'@
}

# The \\.\DISPLAYn adapter whose device string is the OpenSidecar device name, or $null.
function Get-OpenSidecarDisplay {
    foreach ($adapter in [OpenSidecar.DisplayInterop]::Adapters()) {
        if ($adapter.DeviceString -like '*OpenSidecar*') {
            $monitors = [OpenSidecar.DisplayInterop]::Monitors($adapter.DeviceName)
            return [pscustomobject]@{
                DeviceName       = $adapter.DeviceName
                AdapterString    = $adapter.DeviceString
                AttachedToDesktop = [bool]($adapter.StateFlags -band 1)
                Primary          = [bool]($adapter.StateFlags -band 4)
                MonitorNames     = @($monitors | ForEach-Object { $_.DeviceString })
            }
        }
    }
    return $null
}

function Get-DisplaySummary {
    foreach ($adapter in [OpenSidecar.DisplayInterop]::Adapters()) {
        $current = [OpenSidecar.DisplayInterop]::Current($adapter.DeviceName)
        [pscustomobject]@{
            DeviceName = $adapter.DeviceName
            Adapter    = $adapter.DeviceString
            Attached   = [bool]($adapter.StateFlags -band 1)
            Primary    = [bool]($adapter.StateFlags -band 4)
            Monitors   = (@([OpenSidecar.DisplayInterop]::Monitors($adapter.DeviceName) | ForEach-Object { $_.DeviceString }) -join '; ')
            Current    = if ($current) { '{0}x{1}@{2} at ({3},{4})' -f $current.dmPelsWidth, $current.dmPelsHeight, $current.dmDisplayFrequency, $current.dmPositionX, $current.dmPositionY } else { '' }
        }
    }
}
