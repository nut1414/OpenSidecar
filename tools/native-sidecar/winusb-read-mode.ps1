[CmdletBinding()]
param(
    [Guid]$InterfaceGuid = '664be590-54bd-4964-8a8c-6cd1314f6dc2',
    [switch]$OpenOnly,
    [switch]$ShareReadWrite,
    [switch]$NoAccessOpen,
    [switch]$NoExit
)

$ErrorActionPreference = 'Stop'

# Apple GET_MODE-only probe through the already-bound WinUSB MI_01 interface.
# It never sends SET_MODE or selects a configuration. WinUsb_Initialize may
# issue standard device/configuration descriptor queries and resets this
# interface's pipe-policy settings to defaults; this is not passive and can
# affect another user of the interface.
# The four-byte response is discarded after its length is validated; its raw
# value is never emitted because the response encoding is not yet established.
$source = @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

public static class OpenSidecarWinUsbReadMode
{
    private const uint DigcfPresent = 0x2;
    private const uint DigcfDeviceInterface = 0x10;
    private const uint GenericRead = 0x80000000;
    private const uint ShareNone = 0;
    private const uint ShareRead = 0x1;
    private const uint ShareWrite = 0x2;
    private const uint OpenExisting = 3;
    private const uint FileFlagOverlapped = 0x40000000;

    [StructLayout(LayoutKind.Sequential)]
    private struct DeviceInterfaceData
    {
        public uint Size;
        public Guid InterfaceClassGuid;
        public uint Flags;
        public UIntPtr Reserved;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct SetupPacket
    {
        public byte RequestType;
        public byte Request;
        public ushort Value;
        public ushort Index;
        public ushort Length;
    }

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr SetupDiGetClassDevsW(ref Guid classGuid,
        IntPtr enumerator, IntPtr hwndParent, uint flags);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInterfaces(IntPtr set,
        IntPtr deviceInfoData, ref Guid interfaceClassGuid, uint memberIndex,
        ref DeviceInterfaceData interfaceData);

    [DllImport("setupapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool SetupDiGetDeviceInterfaceDetailW(IntPtr set,
        ref DeviceInterfaceData interfaceData, IntPtr detail, uint detailSize,
        out uint requiredSize, IntPtr deviceInfoData);

    [DllImport("setupapi.dll")]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateFileW(string name, uint access,
        uint share, IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("winusb.dll", SetLastError = true)]
    private static extern bool WinUsb_Initialize(IntPtr fileHandle,
        out IntPtr interfaceHandle);

    [DllImport("winusb.dll", SetLastError = true)]
    private static extern bool WinUsb_ControlTransfer(IntPtr interfaceHandle,
        SetupPacket setup, byte[] buffer, uint bufferLength,
        out uint transferred, IntPtr overlapped);

    [DllImport("winusb.dll")]
    private static extern bool WinUsb_Free(IntPtr interfaceHandle);

    private static List<string> FindPresentIpadInterfaces(Guid interfaceGuid)
    {
        IntPtr set = SetupDiGetClassDevsW(ref interfaceGuid, IntPtr.Zero,
            IntPtr.Zero, DigcfPresent | DigcfDeviceInterface);
        if (set == new IntPtr(-1))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "SetupDiGetClassDevsW");

        var paths = new List<string>();
        try
        {
            for (uint index = 0; ; index++)
            {
                var data = new DeviceInterfaceData();
                data.Size = (uint)Marshal.SizeOf(typeof(DeviceInterfaceData));
                if (!SetupDiEnumDeviceInterfaces(set, IntPtr.Zero,
                    ref interfaceGuid, index, ref data))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 259) break; // ERROR_NO_MORE_ITEMS
                    throw new Win32Exception(error, "SetupDiEnumDeviceInterfaces");
                }

                uint required;
                SetupDiGetDeviceInterfaceDetailW(set, ref data, IntPtr.Zero,
                    0, out required, IntPtr.Zero);
                int errorDetail = Marshal.GetLastWin32Error();
                if (required < 6 || (errorDetail != 122 && errorDetail != 0))
                    throw new Win32Exception(errorDetail, "SetupDiGetDeviceInterfaceDetailW(size)");

                IntPtr detail = Marshal.AllocHGlobal((int)required);
                try
                {
                    // SP_DEVICE_INTERFACE_DETAIL_DATA_W is 8 bytes on x64,
                    // 6 bytes on x86; the path starts at offset 4 on both.
                    Marshal.WriteInt32(detail, IntPtr.Size == 8 ? 8 : 6);
                    if (!SetupDiGetDeviceInterfaceDetailW(set, ref data, detail,
                        required, out required, IntPtr.Zero))
                        throw new Win32Exception(Marshal.GetLastWin32Error(),
                            "SetupDiGetDeviceInterfaceDetailW(path)");
                    string path = Marshal.PtrToStringUni(IntPtr.Add(detail, 4));
                    if (Regex.IsMatch(path, @"VID_05AC&PID_12AB.*&MI_01", RegexOptions.IgnoreCase))
                        paths.Add(path);
                }
                finally { Marshal.FreeHGlobal(detail); }
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return paths;
    }

    public static string Read(Guid interfaceGuid, bool openOnly, bool shareReadWrite, bool noAccessOpen)
    {
        if (noAccessOpen && !openOnly)
            throw new ArgumentException("NoAccessOpen requires OpenOnly.");
        List<string> paths = FindPresentIpadInterfaces(interfaceGuid);
        if (paths.Count != 1)
            throw new InvalidOperationException("Expected exactly one present iPad MI_01 WinUSB interface; found " + paths.Count + ".");

        // Keep the interface path (which may contain a device serial) in memory only.
        uint shareMode = shareReadWrite ? ShareRead | ShareWrite : ShareNone;
        uint desiredAccess = noAccessOpen ? 0u : GenericRead;
        IntPtr file = CreateFileW(paths[0], desiredAccess, shareMode,
            IntPtr.Zero, OpenExisting, FileFlagOverlapped, IntPtr.Zero);
        if (file == new IntPtr(-1))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateFileW on WinUSB interface");

        IntPtr winusb = IntPtr.Zero;
        try
        {
            if (openOnly) return String.Empty;
            if (!WinUsb_Initialize(file, out winusb))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WinUsb_Initialize");

            // bmRequestType 0xC0 = device-to-host, vendor, device recipient.
            // Apple GET_MODE 0x45 returns four raw bytes; do not infer a mode
            // from their encoding without protocol evidence.
            var setup = new SetupPacket { RequestType = 0xC0, Request = 0x45,
                Value = 0, Index = 0, Length = 4 };
            var data = new byte[4];
            try
            {
                uint transferred;
                if (!WinUsb_ControlTransfer(winusb, setup, data, (uint)data.Length,
                    out transferred, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "WinUsb_ControlTransfer(GET_MODE)");
                if (transferred != 4)
                    throw new InvalidOperationException("GET_MODE returned " + transferred + " bytes; expected 4.");
                return transferred.ToString();
            }
            finally { Array.Clear(data, 0, data.Length); }
        }
        finally
        {
            if (winusb != IntPtr.Zero) WinUsb_Free(winusb);
            CloseHandle(file);
        }
    }
}
'@

Add-Type -TypeDefinition $source -Language CSharp
try {
    $reply = [OpenSidecarWinUsbReadMode]::Read($InterfaceGuid, [bool]$OpenOnly, [bool]$ShareReadWrite, [bool]$NoAccessOpen)
    if ($OpenOnly) {
        # StateChanged is retained for compatibility and means USB mode or
        # configuration changes only; see InterfacePipePolicyReset separately.
        [pscustomobject]@{
            Result = 'Open-only succeeded'
            Operation = 'Open-only'
            Interface = 'Apple iPad MI_01 via existing WinUSB binding'
            ProcessId = $PID
            ShareReadWrite = [bool]$ShareReadWrite
            NoAccessOpen = [bool]$NoAccessOpen
            ControlRequestSent = $false
            WinUsbInitialized = $false
            InterfacePipePolicyReset = 'not_invoked'
            StandardDescriptorQueriesMayOccur = $false
            UsbModeChanged = $false
            UsbConfigurationChanged = $false
            RawResponseBytesEmitted = $false
            ModeValueDecoded = $false
            StateChanged = $false
        } | ConvertTo-Json -Compress
    } else {
        # GET_MODE itself writes no mode/configuration. WinUsb_Initialize has
        # already reset MI_01's interface pipe policies to their defaults.
        [pscustomobject]@{
            Result = 'GET_MODE succeeded'
            Operation = 'GET_MODE'
            Interface = 'Apple iPad MI_01 via existing WinUSB binding'
            ShareReadWrite = [bool]$ShareReadWrite
            NoAccessOpen = [bool]$NoAccessOpen
            ResponseLength = [int]$reply
            ControlRequestSent = $true
            WinUsbInitialized = $true
            InterfacePipePolicyReset = 'reset_to_default'
            StandardDescriptorQueriesMayOccur = $true
            UsbModeChanged = $false
            UsbConfigurationChanged = $false
            RawResponseBytesEmitted = $false
            ModeValueDecoded = $false
            StateChanged = $false
        } | ConvertTo-Json -Compress
    }
}
catch {
    $exception = $_.Exception
    while ($exception.InnerException) { $exception = $exception.InnerException }
    $nativeCode = if ($exception -is [System.ComponentModel.Win32Exception]) { $exception.NativeErrorCode } else { $null }
    $operation = if ($OpenOnly) { 'Open-only' } else { 'GET_MODE' }
    $result = [pscustomobject]@{
        Result = "$operation unavailable"
        Operation = $operation
        ErrorType = $exception.GetType().Name
        Error = $exception.Message
        NativeErrorCode = $nativeCode
        ShareReadWrite = [bool]$ShareReadWrite
        NoAccessOpen = [bool]$NoAccessOpen
        ControlRequestSent = if ($OpenOnly) { $false } else { $null }
        WinUsbInitialized = if ($OpenOnly) { $false } else { $null }
        InterfacePipePolicyReset = if ($OpenOnly) { 'not_invoked' } else { 'may_have_reset' }
        StandardDescriptorQueriesMayOccur = !$OpenOnly
        UsbModeChanged = $false
        UsbConfigurationChanged = $false
        RawResponseBytesEmitted = $false
        ModeValueDecoded = $false
        StateChanged = $false
    }
    $result | ConvertTo-Json -Compress
    if ($NoExit) { return }
    exit 1
}
