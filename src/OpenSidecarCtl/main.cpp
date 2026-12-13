//
// OpenSidecarCtl - creates, inspects and removes the OpenSidecar Virtual Display device.
//
// The device is a root-enumerated devnode with hardware ID Root\OpenSidecarVirtualDisplay (the same mechanism as
// "devcon install"). PnP keeps root devnodes across reboots, so unlike the Microsoft sample's SwDeviceCreate app no
// process has to stay running for the display to exist.
//
//   OpenSidecarCtl install <path\to\OpenSidecarDriver.inf>   create the device if missing, then install the driver
//   OpenSidecarCtl remove                                    remove every OpenSidecar device
//   OpenSidecarCtl status                                    print device state as key=value lines
//
// install and remove need an elevated prompt. Exit code 0 means success (status: exactly one started device).
//

#include <windows.h>
#include <setupapi.h>
#include <newdev.h>
#include <cfgmgr32.h>
#include <devguid.h>

#include "../OpenSidecarEncoder/NativeSidecarPnpReadiness.h"

#include <stdio.h>
#include <string>
#include <vector>

namespace
{
    constexpr wchar_t c_HardwareId[] = L"Root\\OpenSidecarVirtualDisplay";

    enum ExitCode
    {
        ExitSuccess = 0,
        ExitNotFound = 1,
        ExitProblem = 2,
        ExitUsage = 3,
        ExitFailure = 4,
    };

    struct DeviceList
    {
        HDEVINFO Set = INVALID_HANDLE_VALUE;
        std::vector<SP_DEVINFO_DATA> Devices;

        ~DeviceList()
        {
            if (Set != INVALID_HANDLE_VALUE)
            {
                SetupDiDestroyDeviceInfoList(Set);
            }
        }
    };

    void PrintError(const wchar_t* What, DWORD Error)
    {
        wchar_t* Message = nullptr;
        FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, Error, 0, (LPWSTR)&Message, 0, nullptr);
        fwprintf(stderr, L"error: %s failed: 0x%08lX %s\n", What, Error, Message ? Message : L"");
        if (Message)
        {
            LocalFree(Message);
        }
    }

    bool HasOurHardwareId(HDEVINFO Set, SP_DEVINFO_DATA& Data)
    {
        wchar_t Buffer[1024] = {};
        DWORD Type = 0;
        if (!SetupDiGetDeviceRegistryPropertyW(Set, &Data, SPDRP_HARDWAREID, &Type, (BYTE*)Buffer, sizeof(Buffer) - 2 * sizeof(wchar_t), nullptr))
        {
            return false;
        }

        for (const wchar_t* Id = Buffer; *Id; Id += wcslen(Id) + 1)
        {
            if (_wcsicmp(Id, c_HardwareId) == 0)
            {
                return true;
            }
        }
        return false;
    }

    // All OpenSidecar devices, including non-present (phantom) ones.
    bool FindDevices(DeviceList& List)
    {
        List.Set = SetupDiGetClassDevsW(&GUID_DEVCLASS_DISPLAY, nullptr, nullptr, 0);
        if (List.Set == INVALID_HANDLE_VALUE)
        {
            PrintError(L"SetupDiGetClassDevs", GetLastError());
            return false;
        }

        SP_DEVINFO_DATA Data = { sizeof(Data) };
        for (DWORD i = 0; SetupDiEnumDeviceInfo(List.Set, i, &Data); i++)
        {
            if (HasOurHardwareId(List.Set, Data))
            {
                List.Devices.push_back(Data);
            }
        }
        return true;
    }

    std::wstring InstanceId(HDEVINFO Set, SP_DEVINFO_DATA& Data)
    {
        wchar_t Id[MAX_DEVICE_ID_LEN] = {};
        if (!SetupDiGetDeviceInstanceIdW(Set, &Data, Id, ARRAYSIZE(Id), nullptr))
        {
            return L"<unknown>";
        }
        return Id;
    }

    std::wstring DriverValue(HDEVINFO Set, SP_DEVINFO_DATA& Data, const wchar_t* Name)
    {
        HKEY Key = SetupDiOpenDevRegKey(Set, &Data, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
        if (Key == INVALID_HANDLE_VALUE)
        {
            return L"";
        }

        wchar_t Value[512] = {};
        DWORD Size = sizeof(Value) - sizeof(wchar_t);
        DWORD Type = 0;
        std::wstring Result;
        if (RegQueryValueExW(Key, Name, nullptr, &Type, (BYTE*)Value, &Size) == ERROR_SUCCESS && Type == REG_SZ)
        {
            Result = Value;
        }
        RegCloseKey(Key);
        return Result;
    }

    std::wstring FriendlyName(HDEVINFO Set, SP_DEVINFO_DATA& Data)
    {
        wchar_t Name[512] = {};
        if (SetupDiGetDeviceRegistryPropertyW(Set, &Data, SPDRP_FRIENDLYNAME, nullptr, (BYTE*)Name, sizeof(Name) - sizeof(wchar_t), nullptr) ||
            SetupDiGetDeviceRegistryPropertyW(Set, &Data, SPDRP_DEVICEDESC, nullptr, (BYTE*)Name, sizeof(Name) - sizeof(wchar_t), nullptr))
        {
            return Name;
        }
        return L"";
    }

    bool RemoveDevice(HDEVINFO Set, SP_DEVINFO_DATA& Data)
    {
        const std::wstring Id = InstanceId(Set, Data);
        if (!SetupDiCallClassInstaller(DIF_REMOVE, Set, &Data))
        {
            PrintError((L"remove " + Id).c_str(), GetLastError());
            return false;
        }
        wprintf(L"removed=%s\n", Id.c_str());
        return true;
    }

    int Status()
    {
        DeviceList List;
        if (!FindDevices(List))
        {
            return ExitFailure;
        }

        wprintf(L"hardwareId=%s\n", c_HardwareId);
        wprintf(L"deviceCount=%zu\n", List.Devices.size());

        OpenSidecar::NativeSidecarPnpReadinessSnapshot UsbReadiness{};
        (void)OpenSidecar::QueryNativeSidecarPnpReadiness(UsbReadiness);
        if (FAILED(UsbReadiness.EnumerationResult))
        {
            const DWORD Error = HRESULT_FACILITY(UsbReadiness.EnumerationResult) == FACILITY_WIN32
                ? HRESULT_CODE(UsbReadiness.EnumerationResult) : ERROR_GEN_FAILURE;
            wprintf(L"usbPnpScanError=%lu\n", static_cast<unsigned long>(Error));
        }
        else
        {
            wprintf(L"appleUsbDeviceCount=%lu\n", static_cast<unsigned long>(UsbReadiness.AppleUsbDeviceCount));
            wprintf(L"ncmMI04Present=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi04PresentCount));
            wprintf(L"ncmMI04ProblemFree=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi04ProblemFreeCount));
            wprintf(L"ncmMI04ProblemUnknown=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi04ProblemUnknownCount));
            wprintf(L"ncmMI05Present=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi05PresentCount));
            wprintf(L"ncmMI05ProblemFree=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi05ProblemFreeCount));
            wprintf(L"ncmMI05ProblemUnknown=%lu\n", static_cast<unsigned long>(UsbReadiness.Mi05ProblemUnknownCount));
            wprintf(L"ncm02ParentPairCount=%lu\n", static_cast<unsigned long>(UsbReadiness.Ncm02ParentPairCount));
            wprintf(L"ncm02HealthyParentPairCount=%lu\n", static_cast<unsigned long>(UsbReadiness.HealthyNcm02ParentPairCount));
            wprintf(L"ncmParentCorrelationUnknown=%lu\n", static_cast<unsigned long>(UsbReadiness.NcmParentCorrelationUnknownCount));
            wprintf(L"ncmParentPairCount=%lu\n", static_cast<unsigned long>(UsbReadiness.NcmParentPairCount));
            wprintf(L"ncmHealthyParentPairCount=%lu\n", static_cast<unsigned long>(UsbReadiness.HealthyNcmParentPairCount));
            wprintf(L"usbPnpInstanceIdReadFailures=%lu\n", static_cast<unsigned long>(UsbReadiness.DeviceInstanceReadFailureCount));
            wprintf(L"winUsbNcmInterfaceCount=%lu\n", static_cast<unsigned long>(UsbReadiness.BoundNcmInterfaceCount));
        }
        if (FAILED(UsbReadiness.BoundInterfaceResult))
        {
            const DWORD Error = HRESULT_FACILITY(UsbReadiness.BoundInterfaceResult) == FACILITY_WIN32
                ? HRESULT_CODE(UsbReadiness.BoundInterfaceResult) : ERROR_GEN_FAILURE;
            wprintf(L"winUsbNcmScanError=%lu\n", static_cast<unsigned long>(Error));
        }

        int Result = List.Devices.empty() ? ExitNotFound : ExitSuccess;
        if (List.Devices.size() > 1)
        {
            Result = ExitProblem;
        }

        for (size_t i = 0; i < List.Devices.size(); i++)
        {
            SP_DEVINFO_DATA& Data = List.Devices[i];
            ULONG NodeStatus = 0, Problem = 0;
            CONFIGRET Cr = CM_Get_DevNode_Status(&NodeStatus, &Problem, Data.DevInst, 0);
            const bool Present = (Cr == CR_SUCCESS);
            const bool Started = Present && (NodeStatus & DN_STARTED) != 0;
            const bool HasProblem = Present && (NodeStatus & DN_HAS_PROBLEM) != 0;

            wprintf(L"device[%zu].instanceId=%s\n", i, InstanceId(List.Set, Data).c_str());
            wprintf(L"device[%zu].name=%s\n", i, FriendlyName(List.Set, Data).c_str());
            wprintf(L"device[%zu].present=%d\n", i, Present ? 1 : 0);
            wprintf(L"device[%zu].started=%d\n", i, Started ? 1 : 0);
            wprintf(L"device[%zu].problemCode=%lu\n", i, HasProblem ? Problem : 0);
            wprintf(L"device[%zu].infPath=%s\n", i, DriverValue(List.Set, Data, L"InfPath").c_str());
            wprintf(L"device[%zu].driverVersion=%s\n", i, DriverValue(List.Set, Data, L"DriverVersion").c_str());

            if (!Started || HasProblem)
            {
                Result = ExitProblem;
            }
        }

        return Result;
    }

    int Remove()
    {
        DeviceList List;
        if (!FindDevices(List))
        {
            return ExitFailure;
        }

        int Result = ExitSuccess;
        for (SP_DEVINFO_DATA& Data : List.Devices)
        {
            if (!RemoveDevice(List.Set, Data))
            {
                Result = ExitFailure;
            }
        }
        wprintf(L"removedCount=%zu\n", List.Devices.size());
        return Result;
    }

    int Install(const wchar_t* InfArgument)
    {
        wchar_t InfPath[MAX_PATH] = {};
        if (!GetFullPathNameW(InfArgument, ARRAYSIZE(InfPath), InfPath, nullptr) ||
            GetFileAttributesW(InfPath) == INVALID_FILE_ATTRIBUTES)
        {
            fwprintf(stderr, L"error: INF not found: %s\n", InfArgument);
            return ExitUsage;
        }

        DeviceList List;
        if (!FindDevices(List))
        {
            return ExitFailure;
        }

        // Keep exactly one device. Extra ones (e.g. from an interrupted earlier install) would show up as extra
        // monitors.
        for (size_t i = 1; i < List.Devices.size(); i++)
        {
            RemoveDevice(List.Set, List.Devices[i]);
        }

        if (List.Devices.empty())
        {
            GUID ClassGuid;
            wchar_t ClassName[MAX_CLASS_NAME_LEN];
            if (!SetupDiGetINFClassW(InfPath, &ClassGuid, ClassName, ARRAYSIZE(ClassName), nullptr))
            {
                PrintError(L"SetupDiGetINFClass", GetLastError());
                return ExitFailure;
            }

            HDEVINFO NewSet = SetupDiCreateDeviceInfoList(&ClassGuid, nullptr);
            if (NewSet == INVALID_HANDLE_VALUE)
            {
                PrintError(L"SetupDiCreateDeviceInfoList", GetLastError());
                return ExitFailure;
            }

            SP_DEVINFO_DATA NewData = { sizeof(NewData) };
            bool Ok = SetupDiCreateDeviceInfoW(NewSet, ClassName, &ClassGuid, nullptr, nullptr, DICD_GENERATE_ID, &NewData);
            if (!Ok)
            {
                PrintError(L"SetupDiCreateDeviceInfo", GetLastError());
            }

            if (Ok)
            {
                // REG_MULTI_SZ: the ID, its terminator, and the list terminator.
                wchar_t HardwareIds[ARRAYSIZE(c_HardwareId) + 1] = {};
                wcscpy_s(HardwareIds, c_HardwareId);
                Ok = SetupDiSetDeviceRegistryPropertyW(NewSet, &NewData, SPDRP_HARDWAREID, (const BYTE*)HardwareIds, sizeof(HardwareIds));
                if (!Ok)
                {
                    PrintError(L"SetupDiSetDeviceRegistryProperty", GetLastError());
                }
            }

            if (Ok)
            {
                Ok = SetupDiCallClassInstaller(DIF_REGISTERDEVICE, NewSet, &NewData);
                if (!Ok)
                {
                    PrintError(L"DIF_REGISTERDEVICE", GetLastError());
                }
                else
                {
                    wprintf(L"created=%s\n", InstanceId(NewSet, NewData).c_str());
                }
            }

            SetupDiDestroyDeviceInfoList(NewSet);
            if (!Ok)
            {
                return ExitFailure;
            }
        }
        else
        {
            wprintf(L"existing=%s\n", InstanceId(List.Set, List.Devices[0]).c_str());
        }

        // Installs (or updates to) this package's driver on every device with our hardware ID.
        BOOL RebootRequired = FALSE;
        if (!UpdateDriverForPlugAndPlayDevicesW(nullptr, c_HardwareId, InfPath, INSTALLFLAG_FORCE, &RebootRequired))
        {
            PrintError(L"UpdateDriverForPlugAndPlayDevices", GetLastError());
            return ExitFailure;
        }

        wprintf(L"driverInstalled=1\n");
        wprintf(L"rebootRequired=%d\n", RebootRequired ? 1 : 0);
        return ExitSuccess;
    }

    void Usage()
    {
        fwprintf(stderr,
            L"usage:\n"
            L"  OpenSidecarCtl install <path\\to\\OpenSidecarDriver.inf>\n"
            L"  OpenSidecarCtl remove\n"
            L"  OpenSidecarCtl status\n");
    }
}

int __cdecl wmain(int argc, wchar_t* argv[])
{
    if (argc == 3 && _wcsicmp(argv[1], L"install") == 0)
    {
        return Install(argv[2]);
    }
    if (argc == 2 && _wcsicmp(argv[1], L"remove") == 0)
    {
        return Remove();
    }
    if (argc == 2 && _wcsicmp(argv[1], L"status") == 0)
    {
        return Status();
    }

    Usage();
    return ExitUsage;
}
