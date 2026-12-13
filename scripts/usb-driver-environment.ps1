function Get-UsbDriverEnvironment {
    if (!('OpenSidecarCodeIntegrity' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarCodeIntegrity {
    [StructLayout(LayoutKind.Sequential)] public struct INFO { public uint Length; public uint Options; }
    [DllImport("ntdll.dll")] static extern int NtQuerySystemInformation(int cls, ref INFO info, int len, out int returned);
    public static uint Options() {
        INFO i = new INFO(); i.Length = (uint)Marshal.SizeOf(i); int returned;
        int status = NtQuerySystemInformation(103, ref i, Marshal.SizeOf(i), out returned);
        if (status != 0 || returned != Marshal.SizeOf(i)) throw new InvalidOperationException("Cannot read Code Integrity state");
        return i.Options;
    }
}
'@
    }
    $ciOptions = [OpenSidecarCodeIntegrity]::Options()
    $secureBoot = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State' -Name UEFISecureBootEnabled -ErrorAction Stop).UEFISecureBootEnabled
    $deviceInventorySource = 'Get-PnpDevice'
    try {
        $devices = @(Get-PnpDevice -PresentOnly -ErrorAction Stop | Where-Object {
            $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\'
        })
    } catch {
        # Some managed shells cannot create the CIM session used by
        # Get-PnpDevice. PnPUtil's connected-device listing is read-only and
        # already has a redacting parser used by the preflight path.
        if (!(Get-Command Get-OpenSidecarPnPUtilUsbInventory -ErrorAction SilentlyContinue)) {
            . (Join-Path $PSScriptRoot 'readonly-pnp-inventory.ps1')
        }
        $inventory = Get-OpenSidecarPnPUtilUsbInventory
        $devices = @($inventory.Candidates | Where-Object MatchesCurrentDiagnosticProduct)
        $deviceInventorySource = $inventory.Source + '_read_only_fallback'
    }
    [pscustomobject]@{
        SecureBoot = [bool]$secureBoot
        CodeIntegrityOptions = $ciOptions
        TestSignedCodeAllowed = [bool]($ciOptions -band 2)
        ExactIpadCount = $devices.Count
        DeviceInventorySource = $deviceInventorySource
        TestDriverBootReady = (!$secureBoot -and [bool]($ciOptions -band 2))
    }
}
