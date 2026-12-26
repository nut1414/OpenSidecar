#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Restore,
    [switch]$CheckOnly,
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ReviewedCertificateSha256
)
$ErrorActionPreference = 'Stop'
# Bind and restore can run in separate administrator sessions.
. (Join-Path $PSScriptRoot 'usb-package-validation.ps1')
$repoRoot = Split-Path $PSScriptRoot -Parent
$package = Join-Path (Get-OpenSidecarPackageRoot $repoRoot) 'usb-diagnostic-package'
$commonDataDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if (!$commonDataDirectory -or [IO.Path]::GetFullPath($commonDataDirectory) -ine [IO.Path]::GetFullPath($env:ProgramData)) {
    throw 'Process ProgramData does not match the system CommonApplicationData path'
}
$commonDataItem = Get-Item -LiteralPath $commonDataDirectory -Force
if (!$commonDataItem.PSIsContainer -or ($commonDataItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'System CommonApplicationData path is not a regular directory'
}
$stateDirectory = Join-Path $commonDataDirectory 'OpenSidecarUsbDiagnostic'
$statePath = Join-Path $stateDirectory 'diagnostic-binding.json'
# Each builder produces a distinct test certificate. Bind only to the signer
# recorded in this package, and require the catalog and manifest to match it.
$packageCertificate = Join-Path $package 'OpenSidecarUsbDriver.cer'
if (!(Test-Path -LiteralPath $packageCertificate -PathType Leaf)) {
    throw 'Diagnostic package certificate is missing. Build the package before binding.'
}
$expectedUsbDiagnosticSigner = ([Security.Cryptography.X509Certificates.X509Certificate2]::new(
    $packageCertificate)).Thumbprint
. (Join-Path $PSScriptRoot 'usb-driver-environment.ps1')
$environment = Get-UsbDriverEnvironment
if ($CheckOnly) {
    if ($ReviewedCertificateSha256) {
        Test-UsbDiagnosticPackage -RepoRoot $repoRoot | Out-Null
        Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $expectedUsbDiagnosticSigner `
            -ReviewedCertificateSha256 $ReviewedCertificateSha256
    }
    $environment
    return
}
Add-Type -AssemblyName System.Security
function Protect-BindingSnapshotDirectory {
    param([switch]$Create)
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $acl.SetOwner($admins)
    foreach ($sid in @($admins, $system)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    if (!(Test-Path -LiteralPath $stateDirectory)) {
        if (!$Create) { throw 'Protected binding snapshot directory is missing' }
        [IO.Directory]::CreateDirectory($stateDirectory, $acl) | Out-Null
    }
    $directoryItem = Get-Item -LiteralPath $stateDirectory -Force
    if (!$directoryItem.PSIsContainer -or ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Protected binding snapshot path is not a regular directory'
    }
    $currentAcl = Get-Acl -LiteralPath $stateDirectory
    $ownerSid = $currentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $allowedSids = @($admins.Value, $system.Value)
    if (!$currentAcl.AreAccessRulesProtected -or $ownerSid -notin $allowedSids -or @($currentAcl.Access).Count -ne 2) {
        throw 'Binding snapshot directory ACL is not restricted to SYSTEM and Administrators'
    }
    foreach ($rule in $currentAcl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($sid -notin $allowedSids -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
            $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) {
            throw 'Binding snapshot directory ACL contains an unexpected access rule'
        }
    }
}
function Protect-BindingSnapshotFile {
    param([switch]$ValidateOnly)
    $item = Get-Item -LiteralPath $statePath -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Binding snapshot is not a regular file'
    }
    $admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $allowedSids = @($admins.Value, $system.Value)
    if (!$ValidateOnly) {
        $fileAcl = New-Object System.Security.AccessControl.FileSecurity
        $fileAcl.SetAccessRuleProtection($true, $false)
        $fileAcl.SetOwner($admins)
        foreach ($sid in @($admins, $system)) {
            $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid,
                [Security.AccessControl.FileSystemRights]::FullControl,
                [Security.AccessControl.AccessControlType]::Allow)
            $fileAcl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $statePath -AclObject $fileAcl
    }
    $currentAcl = Get-Acl -LiteralPath $statePath
    $ownerSid = $currentAcl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (!$currentAcl.AreAccessRulesProtected -or $ownerSid -notin $allowedSids -or @($currentAcl.Access).Count -ne 2) {
        throw 'Binding snapshot file ACL is not restricted to SYSTEM and Administrators'
    }
    foreach ($rule in $currentAcl.Access) {
        $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if ($sid -notin $allowedSids -or $rule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow -or
            $rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) {
            throw 'Binding snapshot file ACL contains an unexpected access rule'
        }
    }
}
function Assert-AllowedLowerFiltersData {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Data)
    if (($Data.Length % 2) -ne 0) { throw 'LowerFilters is not a valid UTF-16 REG_MULTI_SZ value' }
    if ($Data.Length -eq 0) { return }
    $decoded = [Text.Encoding]::Unicode.GetString($Data)
    $terminator = ([string][char]0) + ([string][char]0)
    if (!$decoded.EndsWith($terminator, [StringComparison]::Ordinal)) {
        throw 'LowerFilters lacks a canonical REG_MULTI_SZ terminator'
    }
    $body = $decoded.Substring(0, $decoded.Length - 2)
    if ($body.Length -eq 0) { return }
    $names = $body.Split([char]0)
    if ($names.Count -ne 1 -or $names[0] -cne 'AppleLowerFilter') {
        throw 'LowerFilters contains an unknown or malformed filter entry'
    }
}
Protect-BindingSnapshotDirectory -Create:(!$Restore)
function Get-UsbDiagnosticDriverStorePackage {
    param([Parameter(Mandatory)][string]$InfHash,
          [Parameter(Mandatory)][string]$SysHash,
          [Parameter(Mandatory)][string]$CatalogHash)
    foreach ($driver in Get-WindowsDriver -Online) {
        if ($driver.Driver -notmatch '^oem[0-9]+\.inf$' -or !$driver.OriginalFileName -or
            [IO.Path]::GetFileName($driver.OriginalFileName) -ine 'OpenSidecarUsbDriver.inf') { continue }
        $inf = [IO.Path]::GetFullPath($driver.OriginalFileName)
        $driverStoreRoot = [IO.Path]::GetFullPath((Join-Path $env:windir 'System32/DriverStore/FileRepository')).TrimEnd('\') + '\'
        if (!$inf.StartsWith($driverStoreRoot, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'A same-name online driver package has an unexpected source path; identity is ambiguous'
        }
        $directory = Split-Path -Parent $inf
        $rootItem = Get-Item -LiteralPath $driverStoreRoot -Force
        $directoryItem = Get-Item -LiteralPath $directory -Force
        if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'A same-name online driver package is under a reparse-point directory; identity is ambiguous'
        }
        $files = @(
            [pscustomobject]@{ Path=$inf; Hash=$InfHash },
            [pscustomobject]@{ Path=(Join-Path $directory 'OpenSidecarUsbDriver.sys'); Hash=$SysHash },
            [pscustomobject]@{ Path=(Join-Path $directory 'opensidecarusbdriver.cat'); Hash=$CatalogHash }
        )
        foreach ($file in $files) {
            if (!(Test-Path -LiteralPath $file.Path -PathType Leaf)) {
                throw 'A same-name online driver package is incomplete; identity is ambiguous'
            }
            $item = Get-Item -LiteralPath $file.Path -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'A same-name online driver package contains a reparse-point file; identity is ambiguous'
            }
            if ((Get-FileHash -LiteralPath $file.Path -Algorithm SHA256).Hash -ine $file.Hash) {
                throw 'A same-name online driver package has different contents; identity is ambiguous'
            }
        }
        [pscustomobject]@{ PublishedInf=$driver.Driver; OriginalInf=$inf }
    }
}
function Get-UsbDiagnosticDriverStoreInventory {
    $driverStoreRoot = [IO.Path]::GetFullPath((Join-Path $env:windir 'System32/DriverStore/FileRepository')).TrimEnd('\') + '\'
    $rootItem = Get-Item -LiteralPath $driverStoreRoot -Force
    if ($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw 'DriverStore root is a reparse point; package identity is ambiguous'
    }
    foreach ($driver in Get-WindowsDriver -Online) {
        if ($driver.Driver -notmatch '^oem[0-9]+\.inf$' -or !$driver.OriginalFileName -or
            [IO.Path]::GetFileName($driver.OriginalFileName) -ine 'OpenSidecarUsbDriver.inf') { continue }
        $inf = [IO.Path]::GetFullPath($driver.OriginalFileName)
        if (!$inf.StartsWith($driverStoreRoot, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'A same-name online driver package has an unexpected source path; identity is ambiguous'
        }
        $directory = Split-Path -Parent $inf
        $directoryItem = Get-Item -LiteralPath $directory -Force
        if ($directoryItem.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A same-name online driver package is under a reparse-point directory; identity is ambiguous'
        }
        $paths = [ordered]@{
            Inf = $inf
            Sys = (Join-Path $directory 'OpenSidecarUsbDriver.sys')
            Catalog = (Join-Path $directory 'opensidecarusbdriver.cat')
        }
        $hashes = [ordered]@{}
        foreach ($entry in $paths.GetEnumerator()) {
            if (!(Test-Path -LiteralPath $entry.Value -PathType Leaf)) {
                throw 'A same-name online driver package is incomplete; identity is ambiguous'
            }
            $item = Get-Item -LiteralPath $entry.Value -Force
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw 'A same-name online driver package contains a reparse-point file; identity is ambiguous'
            }
            $hashes[$entry.Key] = (Get-FileHash -LiteralPath $entry.Value -Algorithm SHA256).Hash
        }
        [pscustomobject]@{
            PublishedInf = $driver.Driver
            InfHash = $hashes.Inf
            SysHash = $hashes.Sys
            CatalogHash = $hashes.Catalog
        }
    }
}
function Get-AppleParentChildInventory {
    param([Parameter(Mandatory)][string]$ParentInstanceId)
    $pattern = '^USB\\VID_05AC&PID_12AB&MI_([0-9A-F]{2})\\'
    $children = @()
    foreach ($device in (Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match $pattern })) {
        $match = [regex]::Match($device.InstanceId, $pattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if (!$match.Success) { throw 'A matching Apple child devnode could not be classified' }
        $parent = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Parent' -ErrorAction Stop).Data
        if ([string]$parent -ine $ParentInstanceId) {
            throw 'A matching Apple child devnode has an unexpected parent'
        }
        $service = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_Service' -ErrorAction Stop).Data
        $inf = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath' -ErrorAction Stop).Data
        $problem = (Get-PnpDeviceProperty -InstanceId $device.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode' -ErrorAction Stop).Data
        if ($device.Status -ne 'OK' -or [int]$problem -ne 0 -or
            [string]::IsNullOrWhiteSpace([string]$service) -or
            [string]::IsNullOrWhiteSpace([string]$inf)) {
            throw 'An Apple child devnode is incomplete or unhealthy'
        }
        $children += [pscustomobject]@{
            Function = ('MI_' + $match.Groups[1].Value.ToUpperInvariant())
            Service = [string]$service
            Inf = [string]$inf
            Status = [string]$device.Status
            ProblemCode = [int]$problem
        }
    }
    if ($children.Count -eq 0) { throw 'No present Apple child devnodes were available for the rollback baseline' }
    $duplicateFunctions = @($children | Group-Object Function | Where-Object Count -ne 1)
    if ($duplicateFunctions.Count -ne 0) { throw 'Duplicate Apple child functions make the rollback baseline ambiguous' }
    return @($children | Sort-Object Function)
}
$targets = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\VID_05AC&PID_12AB\\' })
if ($targets.Count -ne 1) { throw 'Expected exactly one whole measured iPad, no MI child' }
$target = $targets[0]
$infName = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data
$service = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
if (!('OpenSidecarUsbBind' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class OpenSidecarUsbBind {
    [StructLayout(LayoutKind.Sequential)] struct DEVINFO { public int Size; public Guid Class; public int DevInst; public IntPtr Reserved; }
    [DllImport("setupapi.dll", SetLastError=true)] static extern IntPtr SetupDiCreateDeviceInfoList(IntPtr cls, IntPtr hwnd);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool SetupDiOpenDeviceInfoW(IntPtr set, string id, IntPtr hwnd, uint flags, ref DEVINFO info);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr set, ref DEVINFO info, uint property, out uint type, byte[] buffer, uint size, out uint required);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool SetupDiSetDeviceRegistryPropertyW(IntPtr set, ref DEVINFO info, uint property, byte[] buffer, uint size);
    [DllImport("setupapi.dll", SetLastError=true)] static extern IntPtr SetupDiOpenDevRegKey(IntPtr set, ref DEVINFO info, uint scope, uint profile, uint keyType, uint samDesired);
    [DllImport("setupapi.dll")] static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern int RegQueryValueExW(IntPtr key, string name, IntPtr reserved, out uint type, byte[] data, ref uint size);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern int RegSetValueExW(IntPtr key, string name, uint reserved, uint type, byte[] data, uint size);
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern int RegDeleteValueW(IntPtr key, string name);
    [DllImport("advapi32.dll", SetLastError=true)] static extern int RegCloseKey(IntPtr key);
    [DllImport("cfgmgr32.dll")] static extern uint CM_Reenumerate_DevNode(uint devInst, uint flags);
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool UpdateDriverForPlugAndPlayDevicesW(IntPtr hwnd, string id, string inf, uint flags, out bool reboot);
    public static bool Apply(string inf) {
        bool reboot;
        if (!UpdateDriverForPlugAndPlayDevicesW(IntPtr.Zero, @"USB\VID_05AC&PID_12AB", inf, 1, out reboot))
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        return reboot;
    }
    static IntPtr Open(string id, out DEVINFO info) {
        var set = SetupDiCreateDeviceInfoList(IntPtr.Zero, IntPtr.Zero);
        if (set == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        info = new DEVINFO(); info.Size = Marshal.SizeOf(info);
        if (!SetupDiOpenDeviceInfoW(set, id, IntPtr.Zero, 0, ref info)) {
            int error = Marshal.GetLastWin32Error(); SetupDiDestroyDeviceInfoList(set);
            throw new System.ComponentModel.Win32Exception(error);
        }
        return set;
    }
    public static byte[] Security(string id) {
        DEVINFO info; var set = Open(id, out info);
        try {
            uint type, required;
            bool ok = SetupDiGetDeviceRegistryPropertyW(set, ref info, 23, out type, null, 0, out required);
            int error = Marshal.GetLastWin32Error();
            if (!ok && error == 13) return null; // no explicit per-device descriptor
            if (!ok && error != 122) throw new System.ComponentModel.Win32Exception(error);
            if (required == 0 || required > 65536) throw new InvalidOperationException("Invalid security descriptor size");
            byte[] bytes = new byte[required];
            if (!SetupDiGetDeviceRegistryPropertyW(set, ref info, 23, out type, bytes, required, out required))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            if (type != 3) throw new InvalidOperationException("Unexpected security descriptor registry type");
            return bytes;
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
    public static void RestoreSecurity(string id, byte[] bytes) {
        DEVINFO info; var set = Open(id, out info);
        try {
            if (!SetupDiSetDeviceRegistryPropertyW(set, ref info, 23, bytes, bytes == null ? 0 : (uint)bytes.Length)) {
                int error = Marshal.GetLastWin32Error();
                if (!(bytes == null && error == 13)) throw new System.ComponentModel.Win32Exception(error);
            }
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
    public sealed class DeviceValue {
        public bool Present;
        public uint Type;
        public byte[] Data;
    }
    static IntPtr OpenHardwareKey(string id, uint access, out IntPtr set) {
        DEVINFO info; set = Open(id, out info);
        IntPtr key = SetupDiOpenDevRegKey(set, ref info, 1, 0, 1, access); // DICS_FLAG_GLOBAL, DIREG_DEV
        if (key == new IntPtr(-1)) {
            int error = Marshal.GetLastWin32Error(); SetupDiDestroyDeviceInfoList(set);
            throw new System.ComponentModel.Win32Exception(error);
        }
        return key;
    }
    public static DeviceValue ReadHardwareValue(string id, string name) {
        IntPtr set, key = OpenHardwareKey(id, 1, out set); // KEY_QUERY_VALUE
        try {
            uint type, size = 0;
            int result = RegQueryValueExW(key, name, IntPtr.Zero, out type, null, ref size);
            if (result == 2) return new DeviceValue { Present = false, Type = 0, Data = null }; // ERROR_FILE_NOT_FOUND
            if (result != 0 && result != 234) throw new System.ComponentModel.Win32Exception(result);
            if (size > 65536) throw new InvalidOperationException("Device registry value exceeds snapshot limit");
            byte[] data = new byte[(int)size];
            result = RegQueryValueExW(key, name, IntPtr.Zero, out type, data, ref size);
            if (result != 0) throw new System.ComponentModel.Win32Exception(result);
            if (size != data.Length) Array.Resize(ref data, (int)size);
            return new DeviceValue { Present = true, Type = type, Data = data };
        } finally { RegCloseKey(key); SetupDiDestroyDeviceInfoList(set); }
    }
    public static void WriteHardwareValue(string id, string name, bool present, uint type, byte[] data) {
        IntPtr set, key = OpenHardwareKey(id, 2, out set); // KEY_SET_VALUE
        try {
            int result;
            if (present) {
                if (data == null || data.Length > 65536) throw new InvalidOperationException("Invalid saved device registry data");
                result = RegSetValueExW(key, name, 0, type, data, (uint)data.Length);
            } else {
                result = RegDeleteValueW(key, name);
                if (result == 2) result = 0;
            }
            if (result != 0) throw new System.ComponentModel.Win32Exception(result);
        } finally { RegCloseKey(key); SetupDiDestroyDeviceInfoList(set); }
    }
    public static void ReenumerateDevice(string id) {
        DEVINFO info; IntPtr set = Open(id, out info);
        try {
            uint result = CM_Reenumerate_DevNode((uint)info.DevInst, 1); // CM_REENUMERATE_SYNCHRONOUS
            if (result != 0) throw new InvalidOperationException("CM_Reenumerate_DevNode failed with CONFIGRET " + result);
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
}
'@
}
if ($Restore) {
    if (!(Test-Path -LiteralPath $statePath)) { throw 'No saved Apple binding snapshot' }
    Protect-BindingSnapshotFile -ValidateOnly
    try {
        $envelope = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($envelope.EnvelopeVersion -ne 1 -or $envelope.Payload -isnot [string]) {
            throw 'Legacy or unauthenticated snapshots cannot be used for elevated restore'
        }
        $entropy = [Text.Encoding]::UTF8.GetBytes('OpenSidecar USB diagnostic binding snapshot v1')
        $protectedBytes = [Convert]::FromBase64String($envelope.Payload)
        $plainBytes = [Security.Cryptography.ProtectedData]::Unprotect($protectedBytes, $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
        $state = [Text.Encoding]::UTF8.GetString($plainBytes) | ConvertFrom-Json
    } catch { throw 'Binding snapshot authentication failed; no restore changes were made' }
    # Validate the snapshot and constrain the original INF to a direct child
    # of %windir%\INF before hashing or passing it to SetupAPI.
    if ($state.Version -notin @(6, 7, 8) -or $state.OriginalService -ne 'usbccgp' -or
        $state.InstanceId -ine $target.InstanceId -or
        $state.InstanceId -notmatch '^USB\\VID_05AC&PID_12AB\\[^\\]+$') {
        throw 'Saved Apple binding snapshot does not match the expected device/schema'
    }
    if ($state.OriginalInf -isnot [string] -or
        $state.OriginalInf -notmatch '^[A-Za-z0-9_.-]+\.inf$' -or
        [IO.Path]::GetFileName($state.OriginalInf) -cne $state.OriginalInf -or
        $state.OriginalInfHash -isnot [string] -or
        $state.OriginalInfHash -notmatch '^[A-Fa-f0-9]{64}$') {
        throw 'Saved Apple INF metadata is invalid'
    }
    if ($state.SecurityPresent -isnot [bool] -or
        ($state.SecurityPresent -and ($state.SecurityBytes -isnot [string] -or
            $state.SecurityBytes.Length -gt 87384)) -or
        (!$state.SecurityPresent -and $null -ne $state.SecurityBytes)) {
        throw 'Saved device security metadata is invalid'
    }
    $savedSecurityBytes = $null
    if ($state.SecurityPresent) {
        try { $savedSecurityBytes = [Convert]::FromBase64String($state.SecurityBytes) }
        catch { throw 'Saved device security data is not valid base64' }
        if ($savedSecurityBytes.Length -eq 0 -or $savedSecurityBytes.Length -gt 65536) {
            throw 'Saved device security data has an invalid length'
        }
        try { $null = [Security.AccessControl.RawSecurityDescriptor]::new($savedSecurityBytes, 0) }
        catch { throw 'Saved device security data is not a valid descriptor' }
    }
    if ($state.Version -in @(6, 7, 8)) {
        if ($state.UsbSignerThumbprint -cne $expectedUsbDiagnosticSigner -or
            $state.RootWasTrusted -isnot [bool] -or $state.PublisherWasTrusted -isnot [bool] -or
            $state.PackageInfHash -notmatch '^[A-Fa-f0-9]{64}$' -or
            $state.PackageSysHash -notmatch '^[A-Fa-f0-9]{64}$' -or
            $state.PackageCatalogHash -notmatch '^[A-Fa-f0-9]{64}$' -or
            $state.PreExistingPublishedInfs -isnot [array]) {
            throw 'Saved USB signer/trust metadata is invalid; no restore changes were made'
        }
        foreach ($publishedInf in $state.PreExistingPublishedInfs) {
            if ($publishedInf -isnot [string] -or $publishedInf -notmatch '^oem[0-9]+\.inf$') {
                throw 'Saved DriverStore baseline is invalid; no restore changes were made'
            }
        }
        if ($state.Version -in @(7, 8)) {
            if ($state.PreExistingDriverStorePackages -isnot [array]) {
                throw 'Saved complete DriverStore baseline is invalid; no restore changes were made'
            }
            $baselineNames = @{}
            foreach ($savedPackage in $state.PreExistingDriverStorePackages) {
                if ($savedPackage.PublishedInf -isnot [string] -or
                    $savedPackage.PublishedInf -notmatch '^oem[0-9]+\.inf$' -or
                    $savedPackage.InfHash -notmatch '^[A-Fa-f0-9]{64}$' -or
                    $savedPackage.SysHash -notmatch '^[A-Fa-f0-9]{64}$' -or
                    $savedPackage.CatalogHash -notmatch '^[A-Fa-f0-9]{64}$' -or
                    $baselineNames.ContainsKey($savedPackage.PublishedInf)) {
                    throw 'Saved complete DriverStore package identity is invalid; no restore changes were made'
                }
                $baselineNames[$savedPackage.PublishedInf] = $true
            }
            if (@($state.PreExistingPublishedInfs).Count -ne $baselineNames.Count -or
                @(Compare-Object @($state.PreExistingPublishedInfs) @($baselineNames.Keys)).Count -ne 0) {
                throw 'Saved DriverStore baseline names do not match their package identities'
            }
        }
        if ($state.Version -eq 8) {
            if ($state.OriginalChildren -isnot [array] -or $state.OriginalChildren.Count -eq 0) {
                throw 'Saved Apple child-device baseline is invalid; no restore changes were made'
            }
            $childFunctions = @{}
            foreach ($child in $state.OriginalChildren) {
                if ($child.Function -isnot [string] -or $child.Function -notmatch '^MI_[0-9A-F]{2}$' -or
                    $child.Service -isnot [string] -or [string]::IsNullOrWhiteSpace($child.Service) -or
                    $child.Inf -isnot [string] -or $child.Inf -notmatch '^[A-Za-z0-9_.-]+\.inf$' -or
                    $child.Status -cne 'OK' -or
                    ($child.ProblemCode -isnot [int] -and $child.ProblemCode -isnot [long]) -or
                    [int]$child.ProblemCode -ne 0 -or
                    $childFunctions.ContainsKey($child.Function)) {
                    throw 'Saved Apple child-device identity is invalid; no restore changes were made'
                }
                $childFunctions[$child.Function] = $true
            }
        }
    }
    $savedDeviceValues = @()
    if ($state.Version -in @(6, 7, 8)) {
        foreach ($value in @(
            [pscustomobject]@{ Name = 'LowerFilters'; Prefix = 'LowerFilters'; ExpectedType = 7 },
            [pscustomobject]@{ Name = 'OriginalConfigurationValue'; Prefix = 'OriginalConfigurationValue'; ExpectedType = 4 }
        )) {
            $presentField = "$($value.Prefix)Present"
            $typeField = "$($value.Prefix)Type"
            $dataField = "$($value.Prefix)Data"
            $present = $state.$presentField
            $type = $state.$typeField
            $encoded = $state.$dataField
            if ($present -isnot [bool] -or ($type -isnot [int] -and $type -isnot [long]) -or
                ($present -and ($type -ne $value.ExpectedType -or $encoded -isnot [string] -or $encoded.Length -gt 87384)) -or
                (!$present -and ($type -ne 0 -or $null -ne $encoded))) {
                throw "Saved $($value.Name) metadata is invalid; no restore changes were made"
            }
            $bytes = $null
            if ($present) {
                try { $bytes = [Convert]::FromBase64String($encoded) }
                catch { throw "Saved $($value.Name) data is not valid base64" }
                if ($bytes.Length -gt 65536 -or ($value.Name -eq 'OriginalConfigurationValue' -and $bytes.Length -ne 4) -or
                    ($value.Name -eq 'LowerFilters' -and ($bytes.Length % 2) -ne 0)) {
                    throw "Saved $($value.Name) data has an invalid length"
                }
                if ($value.Name -eq 'LowerFilters') { Assert-AllowedLowerFiltersData -Data $bytes }
            }
            $savedDeviceValues += [pscustomobject]@{ Name = $value.Name; Present = [bool]$present; Type = [uint32]$type; Data = $bytes }
        }
    }
    if ($service -ne 'OpenSidecarUsbDriver' -and $service -ne 'usbccgp') {
        throw 'Current device uses an unexpected driver service; no restore changes were made'
    }
    $infDirectory = [IO.Path]::GetFullPath((Join-Path $env:windir 'INF')).TrimEnd('\')
    $originalInf = [IO.Path]::GetFullPath((Join-Path $infDirectory $state.OriginalInf))
    if (!$originalInf.StartsWith($infDirectory + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Saved Apple INF escapes the Windows INF directory'
    }
    $infItem = Get-Item -LiteralPath $originalInf -Force
    if ($infItem.PSIsContainer -or ($infItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Saved Apple INF is not a regular file'
    }
    if ((Get-FileHash -LiteralPath $originalInf -Algorithm SHA256).Hash -ne $state.OriginalInfHash) {
        throw 'Saved Apple INF has changed'
    }
    $currentInf = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data
    if ($service -eq 'usbccgp' -and [string]$currentInf -ine [string]$state.OriginalInf) {
        throw 'Apple service is active on an unexpected INF; no restore changes were made'
    }
    if ($service -eq 'OpenSidecarUsbDriver') {
        # Verify trust before the first device change. Restore never accepts a new signer.
        Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $expectedUsbDiagnosticSigner
    }
    # Restore the pre-test descriptor before PnP recreates Apple's device object.
    if ($state.SecurityPresent) {
        [OpenSidecarUsbBind]::RestoreSecurity($target.InstanceId, $savedSecurityBytes)
    } else {
        [OpenSidecarUsbBind]::RestoreSecurity($target.InstanceId, $null)
    }
    $reboot = $false
    if ($service -eq 'OpenSidecarUsbDriver') {
        $reboot = [OpenSidecarUsbBind]::Apply($originalInf)
    }
    if ($reboot) {
        throw 'Windows requested a restart to restore Apple binding. Trust cleanup was deferred; keep the snapshot and verify after restart.'
    }
    $restoredService = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
    $restoredInf = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data
    if ($restoredService -ne 'usbccgp' -or [string]$restoredInf -ine [string]$state.OriginalInf) {
        throw 'Apple binding could not be verified; trust cleanup was deferred and the snapshot was retained'
    }
    foreach ($saved in $savedDeviceValues) {
        [OpenSidecarUsbBind]::WriteHardwareValue($target.InstanceId, $saved.Name, $saved.Present, $saved.Type, $saved.Data)
    }
    [OpenSidecarUsbBind]::ReenumerateDevice($target.InstanceId)
    $restoredService = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_Service').Data
    $restoredInf = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_DriverInfPath').Data
    if ($restoredService -ne 'usbccgp' -or [string]$restoredInf -ine [string]$state.OriginalInf) {
        throw 'Apple binding changed after device re-enumeration; trust cleanup was deferred and snapshot retained'
    }
    foreach ($saved in $savedDeviceValues) {
        $actual = [OpenSidecarUsbBind]::ReadHardwareValue($target.InstanceId, $saved.Name)
        if ($actual.Present -ne $saved.Present -or ($saved.Present -and
            ($actual.Type -ne $saved.Type -or [Convert]::ToBase64String($actual.Data) -cne [Convert]::ToBase64String($saved.Data)))) {
            throw "Device hardware value $($saved.Name) was not exactly restored; trust cleanup was deferred and snapshot retained"
        }
    }
    $restoredSecurityBytes = [OpenSidecarUsbBind]::Security($target.InstanceId)
    if ($state.SecurityPresent) {
        if ($null -eq $restoredSecurityBytes -or
            [Convert]::ToBase64String($restoredSecurityBytes) -cne $state.SecurityBytes) {
            throw 'Device security descriptor was not exactly restored; trust cleanup was deferred and snapshot retained'
        }
    } elseif ($null -ne $restoredSecurityBytes) {
        throw 'Device security descriptor is present but was absent in the snapshot; trust cleanup was deferred and snapshot retained'
    }
    $restoredDevice = Get-PnpDevice -PresentOnly -InstanceId $target.InstanceId
    $restoredProblem = (Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_ProblemCode').Data
    if ($restoredDevice.Status -ne 'OK' -or [int]$restoredProblem -ne 0) {
        throw 'Apple binding is selected but the re-enumerated iPad devnode is not healthy; trust cleanup was deferred and snapshot retained'
    }
    if ($state.Version -eq 8) {
        $restoredChildren = @(Get-AppleParentChildInventory -ParentInstanceId $target.InstanceId)
        if ($restoredChildren.Count -ne $state.OriginalChildren.Count) {
            throw 'Apple child-device inventory did not return to its saved baseline; trust cleanup was deferred and snapshot retained'
        }
        foreach ($savedChild in $state.OriginalChildren) {
            $matchingChildren = @($restoredChildren | Where-Object Function -eq $savedChild.Function)
            if ($matchingChildren.Count -ne 1 -or
                $matchingChildren[0].Service -cne $savedChild.Service -or
                $matchingChildren[0].Inf -cne $savedChild.Inf -or
                $matchingChildren[0].Status -cne $savedChild.Status -or
                [int]$matchingChildren[0].ProblemCode -ne [int]$savedChild.ProblemCode) {
                throw 'An Apple child devnode was not exactly restored; trust cleanup was deferred and snapshot retained'
            }
        }
    }
    if ($state.Version -in @(6, 7, 8)) {
        if ($state.Version -eq 6) {
            # Version 6 stored only exact-package INF names. Keep the package
            # helper's strict ambiguity behavior: if same-name content differs,
            # stop and retain the snapshot rather than claim exact restoration.
            $packages = @(Get-UsbDiagnosticDriverStorePackage -InfHash $state.PackageInfHash -SysHash $state.PackageSysHash -CatalogHash $state.PackageCatalogHash)
            $newPackages = @($packages | Where-Object { $state.PreExistingPublishedInfs -notcontains $_.PublishedInf })
            if ($newPackages.Count -gt 1) {
                throw 'Multiple new exact USB diagnostic packages are present; package cleanup and trust removal stopped'
            }
            if ($newPackages.Count -eq 1) {
                $publishedInf = $newPackages[0].PublishedInf
                $delete = Start-Process -FilePath (Join-Path $env:windir 'System32/pnputil.exe') `
                    -ArgumentList @('/delete-driver', $publishedInf) -Wait -PassThru -WindowStyle Hidden
                if ($delete.ExitCode -ne 0) {
                    $remaining = @(Get-UsbDiagnosticDriverStorePackage -InfHash $state.PackageInfHash -SysHash $state.PackageSysHash -CatalogHash $state.PackageCatalogHash |
                        Where-Object { $_.PublishedInf -eq $publishedInf })
                    if ($remaining.Count -ne 0) { throw 'Exact diagnostic package deletion failed; signer trust and snapshot were retained' }
                }
                $remaining = @(Get-UsbDiagnosticDriverStorePackage -InfHash $state.PackageInfHash -SysHash $state.PackageSysHash -CatalogHash $state.PackageCatalogHash |
                    Where-Object { $_.PublishedInf -eq $publishedInf })
                if ($remaining.Count -ne 0) { throw 'Exact diagnostic package remains in DriverStore; signer trust and snapshot were retained' }
            }
        } else {
            $baselineByInf = @{}
            foreach ($savedPackage in $state.PreExistingDriverStorePackages) {
                $baselineByInf[$savedPackage.PublishedInf] = $savedPackage
            }
            $currentPackages = @(Get-UsbDiagnosticDriverStoreInventory)
            $currentByInf = @{}
            foreach ($currentPackage in $currentPackages) {
                if ($currentByInf.ContainsKey($currentPackage.PublishedInf)) {
                    throw 'Duplicate published INF in DriverStore inventory; package cleanup stopped'
                }
                $currentByInf[$currentPackage.PublishedInf] = $currentPackage
            }
            foreach ($savedPackage in $state.PreExistingDriverStorePackages) {
                if (!$currentByInf.ContainsKey($savedPackage.PublishedInf)) {
                    throw 'A pre-existing same-name DriverStore package is missing; trust cleanup stopped'
                }
                $currentPackage = $currentByInf[$savedPackage.PublishedInf]
                if ($currentPackage.InfHash -ine $savedPackage.InfHash -or
                    $currentPackage.SysHash -ine $savedPackage.SysHash -or
                    $currentPackage.CatalogHash -ine $savedPackage.CatalogHash) {
                    throw 'A pre-existing same-name DriverStore package changed; trust cleanup stopped'
                }
            }
            $newPackages = @($currentPackages | Where-Object { !$baselineByInf.ContainsKey($_.PublishedInf) })
            if ($newPackages.Count -gt 1) {
                throw 'Multiple new same-name DriverStore packages are present; cleanup stopped'
            }
            if ($newPackages.Count -eq 1) {
                $newPackage = $newPackages[0]
                if ($newPackage.InfHash -ine $state.PackageInfHash -or
                    $newPackage.SysHash -ine $state.PackageSysHash -or
                    $newPackage.CatalogHash -ine $state.PackageCatalogHash) {
                    throw 'A new same-name DriverStore package does not match the diagnostic package; trust cleanup stopped'
                }
                $publishedInf = $newPackage.PublishedInf
                $delete = Start-Process -FilePath (Join-Path $env:windir 'System32/pnputil.exe') `
                    -ArgumentList @('/delete-driver', $publishedInf) -Wait -PassThru -WindowStyle Hidden
                $afterDelete = @(Get-UsbDiagnosticDriverStoreInventory)
                if (@($afterDelete | Where-Object { $_.PublishedInf -eq $publishedInf }).Count -ne 0) {
                    throw 'Exact diagnostic package deletion failed; signer trust and snapshot were retained'
                }
                if ($delete.ExitCode -ne 0 -and $afterDelete.Count -ge $currentPackages.Count) {
                    throw 'DriverStore package deletion reported failure; signer trust and snapshot were retained'
                }
                $currentPackages = $afterDelete
            }
            if ($currentPackages.Count -ne $state.PreExistingDriverStorePackages.Count) {
                throw 'DriverStore does not match the saved package baseline; signer trust and snapshot were retained'
            }
            foreach ($savedPackage in $state.PreExistingDriverStorePackages) {
                $restoredPackage = @($currentPackages | Where-Object { $_.PublishedInf -eq $savedPackage.PublishedInf })
                if ($restoredPackage.Count -ne 1 -or
                    $restoredPackage[0].InfHash -ine $savedPackage.InfHash -or
                    $restoredPackage[0].SysHash -ine $savedPackage.SysHash -or
                    $restoredPackage[0].CatalogHash -ine $savedPackage.CatalogHash) {
                    throw 'DriverStore package baseline was not exactly restored; signer trust and snapshot were retained'
                }
            }
        }
        foreach ($store in @(
            [pscustomobject]@{ Name = 'Root'; WasTrusted = [bool]$state.RootWasTrusted },
            [pscustomobject]@{ Name = 'TrustedPublisher'; WasTrusted = [bool]$state.PublisherWasTrusted }
        )) {
            $certificatePath = "Cert:\LocalMachine\$($store.Name)\$expectedUsbDiagnosticSigner"
            if (!$store.WasTrusted -and (Test-Path -LiteralPath $certificatePath)) {
                $installedCertificate = Get-Item -LiteralPath $certificatePath
                if ($installedCertificate.Thumbprint -cne $expectedUsbDiagnosticSigner) {
                    throw "Unexpected certificate at LocalMachine\$($store.Name); trust cleanup stopped"
                }
                Remove-Item -LiteralPath $certificatePath -Force
            }
            $isTrustedNow = Test-Path -LiteralPath $certificatePath
            if ($isTrustedNow -ne $store.WasTrusted) {
                throw "USB signer trust state did not return to its saved value in LocalMachine\$($store.Name)"
            }
        }
    } else {
        Write-Warning 'Legacy snapshot lacks pre-test trust-store state; restored Apple binding but left USB signer trust unchanged.'
    }
    Write-Output 'Apple binding, healthy iPad devnode, saved hardware values and security descriptor, new diagnostic package removal, and recorded signer trust state restored. Verify usbmux before removing the saved snapshot.'
    return
}
if (!$environment.TestDriverBootReady) {
    throw 'Test-signed kernel driver cannot be tested in current boot policy. Secure Boot/test-signing changes require a separately arranged test environment; this script never changes them.'
}
if ($service -ne 'usbccgp') { throw 'Expected Apple/inbox composite binding before test; restore other USB capture drivers first' }
$lowerFilters = @((Get-PnpDeviceProperty -InstanceId $target.InstanceId -KeyName 'DEVPKEY_Device_LowerFilters').Data)
if (@($lowerFilters | Where-Object { $_ -and $_ -ne 'AppleLowerFilter' }).Count -gt 0) {
    throw 'Unrecognized device lower filters: do not replace the stack until reviewed'
}
if (Test-Path -LiteralPath $statePath) { throw 'Existing binding snapshot must be reviewed/restored before another install' }
Test-UsbDiagnosticPackage -RepoRoot $repoRoot | Out-Null
$manifest = Get-Content (Join-Path $package 'manifest.json') -Raw | ConvertFrom-Json
$certPath = Join-Path $package 'OpenSidecarUsbDriver.cer'
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certPath)
if ($cert.Thumbprint -cne $expectedUsbDiagnosticSigner -or $cert.Thumbprint -ne $manifest.Signer) {
    throw 'USB certificate changed during package verification.'
}
Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $expectedUsbDiagnosticSigner `
    -ReviewedCertificateSha256 $ReviewedCertificateSha256
$packageIdentity = [pscustomobject]@{
    InfHash = $manifest.Hashes.PSObject.Properties['OpenSidecarUsbDriver.inf'].Value
    SysHash = $manifest.Hashes.PSObject.Properties['OpenSidecarUsbDriver.sys'].Value
    CatalogHash = $manifest.Hashes.PSObject.Properties['opensidecarusbdriver.cat'].Value
}
$preExistingPackages = @(Get-UsbDiagnosticDriverStoreInventory)
$originalInf = Join-Path $env:windir "INF/$infName"
$securityValue = [OpenSidecarUsbBind]::Security($target.InstanceId)
$lowerFiltersValue = [OpenSidecarUsbBind]::ReadHardwareValue($target.InstanceId, 'LowerFilters')
$originalConfigurationValue = [OpenSidecarUsbBind]::ReadHardwareValue($target.InstanceId, 'OriginalConfigurationValue')
if (($lowerFiltersValue.Present -and $lowerFiltersValue.Type -ne 7) -or
    ($originalConfigurationValue.Present -and ($originalConfigurationValue.Type -ne 4 -or $originalConfigurationValue.Data.Length -ne 4))) {
    throw 'Apple device hardware-key values have unexpected registry types; no changes were made'
}
if ($lowerFiltersValue.Present) {
    Assert-AllowedLowerFiltersData -Data $lowerFiltersValue.Data
}
$snapshot = [ordered]@{Version=8;InstanceId=$target.InstanceId;OriginalInf=$infName;
    OriginalInfHash=(Get-FileHash $originalInf).Hash;OriginalService=$service;
    UsbSignerThumbprint=$expectedUsbDiagnosticSigner;
    PackageInfHash=$packageIdentity.InfHash;PackageSysHash=$packageIdentity.SysHash;PackageCatalogHash=$packageIdentity.CatalogHash;
    PreExistingPublishedInfs=@($preExistingPackages | ForEach-Object { $_.PublishedInf });
    PreExistingDriverStorePackages=@($preExistingPackages | ForEach-Object {
        [ordered]@{PublishedInf=$_.PublishedInf;InfHash=$_.InfHash;SysHash=$_.SysHash;CatalogHash=$_.CatalogHash}
    });
    OriginalChildren=@(Get-AppleParentChildInventory -ParentInstanceId $target.InstanceId | ForEach-Object {
        [ordered]@{Function=$_.Function;Service=$_.Service;Inf=$_.Inf;Status=$_.Status;ProblemCode=$_.ProblemCode}
    });
    RootWasTrusted=(Test-Path "Cert:\LocalMachine\Root\$expectedUsbDiagnosticSigner");
    PublisherWasTrusted=(Test-Path "Cert:\LocalMachine\TrustedPublisher\$expectedUsbDiagnosticSigner");
    LowerFiltersPresent=$lowerFiltersValue.Present;LowerFiltersType=[int]$lowerFiltersValue.Type;
    LowerFiltersData=$(if ($lowerFiltersValue.Present) { [Convert]::ToBase64String($lowerFiltersValue.Data) } else { $null });
    OriginalConfigurationValuePresent=$originalConfigurationValue.Present;OriginalConfigurationValueType=[int]$originalConfigurationValue.Type;
    OriginalConfigurationValueData=$(if ($originalConfigurationValue.Present) { [Convert]::ToBase64String($originalConfigurationValue.Data) } else { $null });
    SecurityPresent=($null -ne $securityValue);SecurityBytes=$null;Created=(Get-Date).ToString('o')}
if ($null -ne $securityValue) { $snapshot.SecurityBytes = [Convert]::ToBase64String($securityValue) }
New-Item -ItemType Directory -Force (Split-Path $statePath) | Out-Null
$snapshotJson = $snapshot | ConvertTo-Json -Depth 8 -Compress
$entropy = [Text.Encoding]::UTF8.GetBytes('OpenSidecar USB diagnostic binding snapshot v1')
$protectedBytes = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($snapshotJson), $entropy, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[ordered]@{EnvelopeVersion=1;Payload=[Convert]::ToBase64String($protectedBytes)} | ConvertTo-Json -Compress | Set-Content -LiteralPath $statePath
Protect-BindingSnapshotFile
foreach ($store in 'Cert:\LocalMachine\Root','Cert:\LocalMachine\TrustedPublisher') {
    Import-Certificate -FilePath $certPath -CertStoreLocation $store | Out-Null
}
# Require ordinary Windows trust after the recorded certificate imports.
# If verification fails, keep the protected snapshot for -Restore.
Assert-UsbDiagnosticBindingSigner -PackagePath $package -ExpectedSigner $expectedUsbDiagnosticSigner
$reboot = [OpenSidecarUsbBind]::Apply((Join-Path $package 'OpenSidecarUsbDriver.inf'))
Write-Output "Diagnostic binding applied; restart requested by Windows: $reboot. No restart performed. Saved snapshot: $statePath"
