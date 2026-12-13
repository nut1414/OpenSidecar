#pragma once

#include "NcmBulkChannel.h"
#include "..\OpenSidecarUsb\NcmPlan.h"

#include <Windows.h>
#include <SetupAPI.h>
#include <cfgmgr32.h>
#include <devpkey.h>
#include <devpropdef.h>
#include <winioctl.h>
#include <usbioctl.h>
#include <winusb.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <iterator>
#include <limits>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // Register this GUID on every already-bound function PDO eligible for
    // descriptor-derived NCM discovery. The retained legacy setup scripts
    // currently register only their measured MI_04/MI_05 nodes.
    inline constexpr GUID WinUsbNcmDeviceInterfaceGuid = {
        0x06D2E94A, 0x7A17, 0x4F62,
        { 0xA6, 0xE5, 0x97, 0x32, 0xD5, 0xB9, 0x4A, 0x80 } };

    inline bool IsSupportedNcmFunctionMetadata(
        const opensidecar::usb::NcmFunctionMetadata& metadata) noexcept
    {
        // Keep the measured active configuration/capability policy, while
        // allowing its CDC Union interface numbers to come from descriptors.
        return metadata.configurationValue == 5 &&
            metadata.controlInterfaceNumber != metadata.dataInterfaceNumber &&
            metadata.ncmVersion == 0x0100 && metadata.ethernetMaxSegment >= 1514;
    }

    struct WinUsbNcmNegotiatedParameters final
    {
        std::array<uint8_t, 28> Raw{};
        NcmNtb16Limits Input{};
        NcmNtb16Limits Output{};
        UCHAR ControlInterfaceNumber = 0;
        UCHAR DataInterfaceNumber = 0;
    };

    // Result of draining the CDC control interface's interrupt-IN notification
    // pipe. The host must consume these notifications for the Apple NCM gadget
    // to flip the data-interface link up and open its bulk FIFO; leaving them
    // unread is the suspected cause of the Windows NCM2 bulk-write timeout
    // (research/windows-ncm-interrupt-notification-gap-20261205.md).
    struct NcmNotificationDrainResult final
    {
        bool PipePresent = false;             // an interrupt-IN pipe was found
        UCHAR InterruptEndpointCount = 0;     // interrupt-IN endpoints on iface
        ULONG Drained = 0;                    // notification transfers consumed
        ULONG NetworkConnection = 0;          // 0x00 NETWORK_CONNECTION
        ULONG ConnectionSpeedChange = 0;      // 0x2A CONNECTION_SPEED_CHANGE
        ULONG Other = 0;                      // any other / short notification
        UCHAR LastNetworkConnectValue = 0xFF; // wValue of last NETWORK_CONNECTION (1=up)
        DWORD LastError = ERROR_SUCCESS;      // last non-timeout read error

        void Record(const UCHAR* bytes, ULONG size, UCHAR controlInterface) noexcept
        {
            ++Drained;
            // CDC notifications carry an eight-byte, little-endian setup header.
            if (size >= 8 && bytes[0] == 0xA1 && bytes[4] == controlInterface &&
                bytes[5] == 0 && bytes[3] == 0 && bytes[7] == 0)
            {
                if (bytes[1] == 0 && bytes[2] <= 1 && bytes[6] == 0 && size == 8)
                {
                    ++NetworkConnection;
                    LastNetworkConnectValue = bytes[2];
                    return;
                }
                if (bytes[1] == 0x2A && bytes[2] == 0 && bytes[6] == 8 && size == 16)
                {
                    ++ConnectionSpeedChange;
                    return;
                }
            }
            ++Other;
        }
    };

    struct WinUsbNcmControlConfig final
    {
        // The measured-mode default is MI_04; production supplies the
        // descriptor-derived interface number. This class never changes USB
        // configuration or binds a driver.
        std::wstring ControlInterfacePath;
        UCHAR ExpectedControlInterfaceNumber = 4;
        opensidecar::usb::NcmFunctionMetadata DescriptorMetadata{};
    };

    // Negotiates the CDC-NCM side of the measured Apple interface pair. The
    // configuration-5 capability and max-segment values must come from the
    // per-attachment parent-hub snapshot, not a WinUSB configuration index.
    // Data transfers remain the bulk channel's responsibility.
    class WinUsbNcmControlNegotiator final
    {
    public:
        WinUsbNcmControlNegotiator() = default;
        ~WinUsbNcmControlNegotiator() { Close(); }
        WinUsbNcmControlNegotiator(const WinUsbNcmControlNegotiator&) = delete;
        WinUsbNcmControlNegotiator& operator=(const WinUsbNcmControlNegotiator&) = delete;

        bool Open(const WinUsbNcmControlConfig& config, DWORD& error)
        {
            Close();
            m_DeviceStateMayHaveChanged = false;
            error = ERROR_SUCCESS;
            m_FailureStage = L"argument-validation";
            if (config.ControlInterfacePath.empty() ||
                !IsSupportedNcmFunctionMetadata(config.DescriptorMetadata) ||
                config.DescriptorMetadata.controlInterfaceNumber !=
                    config.ExpectedControlInterfaceNumber ||
                config.DescriptorMetadata.controlInterfaceNumber ==
                    config.DescriptorMetadata.dataInterfaceNumber)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }

            m_FailureStage = L"control-interface-open";
            HANDLE file = CreateFileW(config.ControlInterfacePath.c_str(),
                GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr);
            if (file == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }

            WINUSB_INTERFACE_HANDLE interfaceHandle = nullptr;
            m_FailureStage = L"winusb-initialize";
            if (!WinUsb_Initialize(file, &interfaceHandle))
            {
                error = GetLastError();
                CloseHandle(file);
                return false;
            }

            USB_DEVICE_DESCRIPTOR device{};
            ULONG descriptorBytes = 0;
            USB_INTERFACE_DESCRIPTOR control{};
            m_FailureStage = L"control-interface-validation";
            if (!WinUsb_GetDescriptor(interfaceHandle, USB_DEVICE_DESCRIPTOR_TYPE,
                    0, 0, reinterpret_cast<PUCHAR>(&device), sizeof(device),
                    &descriptorBytes))
            {
                error = GetLastError();
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (descriptorBytes != sizeof(device) || device.idVendor != 0x05AC ||
                device.idProduct != 0x12AB)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (!WinUsb_QueryInterfaceSettings(interfaceHandle, 0, &control))
            {
                error = GetLastError();
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (control.bInterfaceNumber != config.ExpectedControlInterfaceNumber ||
                control.bAlternateSetting != 0 || control.bInterfaceClass != 0x02 ||
                control.bInterfaceSubClass != 0x0D || control.bInterfaceProtocol != 0)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }

            const auto& metadata = config.DescriptorMetadata;
            m_FailureStage = L"parent-hub-configuration-evidence";
            if (!IsSupportedNcmFunctionMetadata(metadata) ||
                metadata.controlInterfaceNumber != control.bInterfaceNumber ||
                metadata.dataInterfaceNumber == control.bInterfaceNumber)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }

            // Locate the control interface's interrupt-IN notification endpoint
            // (alt setting 0). Absence is recorded, not fatal: the endpoint-free
            // NCM variant activates without it, and recording the count is itself
            // the device-free evidence step of the drain plan.
            m_NotificationPipe = 0;
            m_NotificationMaxPacket = 0;
            m_NotificationEndpointCount = 0;
            for (UCHAR index = 0; index < control.bNumEndpoints; ++index)
            {
                WINUSB_PIPE_INFORMATION pipe{};
                if (!WinUsb_QueryPipe(interfaceHandle, 0, index, &pipe))
                    continue;
                if (pipe.PipeType == UsbdPipeTypeInterrupt && (pipe.PipeId & 0x80))
                {
                    ++m_NotificationEndpointCount;
                    if (m_NotificationPipe == 0)
                    {
                        m_NotificationPipe = pipe.PipeId;
                        m_NotificationMaxPacket = pipe.MaximumPacketSize;
                    }
                }
            }

            m_File = file;
            m_Interface = interfaceHandle;
            m_InterfaceNumber = control.bInterfaceNumber;
            m_DataInterfaceNumber = metadata.dataInterfaceNumber;
            m_Capabilities = metadata.ncmCapabilities;
            m_MaxSegment = metadata.ethernetMaxSegment;
            m_FailureStage = L"";
            return true;
        }

        void Close() noexcept
        {
            m_Negotiated = false;
            m_InterfaceNumber = m_Capabilities = 0;
            m_DataInterfaceNumber = 0;
            m_MaxSegment = 0;
            m_NotificationPipe = 0;
            m_NotificationMaxPacket = 0;
            m_NotificationEndpointCount = 0;
            if (m_Interface)
            {
                WinUsb_Free(m_Interface);
                m_Interface = nullptr;
            }
            if (m_File != INVALID_HANDLE_VALUE)
            {
                CloseHandle(m_File);
                m_File = INVALID_HANDLE_VALUE;
            }
        }

        bool IsOpen() const noexcept
        { return m_Interface != nullptr && m_File != INVALID_HANDLE_VALUE; }
        const wchar_t* FailureStage() const noexcept { return m_FailureStage; }
        bool DeviceStateMayHaveChanged() const noexcept
        { return m_DeviceStateMayHaveChanged; }

        bool Negotiate(WinUsbNcmNegotiatedParameters& output, DWORD& error)
        {
            if (!IsOpen() || m_Negotiated || m_DeviceStateMayHaveChanged)
            {
                output = {};
                error = ERROR_INVALID_STATE;
                m_FailureStage = m_DeviceStateMayHaveChanged
                    ? L"reconnect-required" : L"argument-validation";
                return false;
            }
            const bool success = NegotiateRequests(m_InterfaceNumber, m_Capabilities,
                m_DataInterfaceNumber, m_MaxSegment,
                [this](const WINUSB_SETUP_PACKET& setup, PUCHAR data, ULONG& transferred,
                    DWORD& transferError)
                { return ControlTransfer(setup, data, transferred, transferError); },
                output, m_DeviceStateMayHaveChanged, m_FailureStage, error);
            m_Negotiated = success;
            return success;
        }

        bool HasNotificationPipe() const noexcept { return m_NotificationPipe != 0; }
        UCHAR NotificationEndpointCount() const noexcept
        { return m_NotificationEndpointCount; }

        // Best-effort: consume any pending interrupt-IN notifications on the
        // control interface so the gadget's connection-state URB is read and it
        // can flip link-up / open the bulk FIFO. Bounded by budgetMs; never
        // changes configuration or alt settings. Returns false only on a real
        // read error (partial counts still reported in out); a transfer timeout
        // with nothing queued is success.
        bool DrainNotifications(DWORD budgetMs, NcmNotificationDrainResult& out,
            DWORD& error)
        {
            out = {};
            error = ERROR_SUCCESS;
            out.InterruptEndpointCount = m_NotificationEndpointCount;
            out.PipePresent = m_NotificationPipe != 0;
            if (!IsOpen() || budgetMs == 0)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (m_NotificationPipe == 0)
                return true; // endpoint-free NCM variant: nothing to drain

            DWORD perRead = budgetMs < 50 ? budgetMs : 50;
            if (!SetNotificationTimeout(perRead, error))
                return false;

            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            std::array<UCHAR, 64> buffer{};
            for (;;)
            {
                ULONG transferred = 0;
                if (!WinUsb_ReadPipe(m_Interface, m_NotificationPipe, buffer.data(),
                        static_cast<ULONG>(buffer.size()), &transferred, nullptr))
                {
                    const DWORD readError = GetLastError();
                    if (readError == ERROR_SEM_TIMEOUT)
                        break; // nothing (more) queued within the per-read window
                    out.LastError = readError;
                    error = readError;
                    return false;
                }
                if (transferred == 0)
                    break;
                out.Record(buffer.data(), transferred, m_InterfaceNumber);
                if (GetTickCount64() >= deadline)
                    break;
            }
            return true;
        }

        static bool BuildLimits(const uint8_t* parameters, size_t size,
            const opensidecar::usb::NcmPlan& plan, UCHAR controlInterface,
            UCHAR dataInterface,
            WinUsbNcmNegotiatedParameters& output)
        {
            output = {};
            if (!parameters || size != output.Raw.size() ||
                controlInterface == dataInterface ||
                plan.format != 0 || plan.inputSize > 65535 || plan.outputSize > 65535)
                return false;
            std::copy(parameters, parameters + size, output.Raw.begin());
            if (!ParseNcmNtb16InputLimits(parameters, size, plan.inputSize,
                    plan.inputDatagrams, plan.maxFrame, output.Input))
                return false;
            output.Output.MaxSize = plan.outputSize;
            output.Output.Divisor = plan.outputDivisor;
            output.Output.Remainder = plan.outputRemainder;
            output.Output.Alignment = plan.outputAlignment;
            output.Output.MaxDatagrams = plan.outputDatagrams;
            output.Output.MaxFrame = plan.maxFrame;
            output.ControlInterfaceNumber = controlInterface;
            output.DataInterfaceNumber = dataInterface;
            return ValidNcmLimits(output.Input) && ValidNcmLimits(output.Output);
        }

        template<class Transfer>
        static bool NegotiateRequests(UCHAR interfaceNumber, UCHAR capabilities,
            UCHAR dataInterface, USHORT maxSegment, Transfer&& transfer,
            WinUsbNcmNegotiatedParameters& output, bool& deviceStateMayHaveChanged,
            const wchar_t*& failureStage, DWORD& error)
        {
            output = {};
            deviceStateMayHaveChanged = false;
            error = ERROR_SUCCESS;
            if (interfaceNumber == dataInterface || maxSegment < 1514)
            {
                error = ERROR_INVALID_PARAMETER;
                failureStage = L"argument-validation";
                return false;
            }
            auto issue = [&](UCHAR requestType, UCHAR request, USHORT value,
                PUCHAR data, USHORT length)
            {
                WINUSB_SETUP_PACKET setup{};
                setup.RequestType = requestType;
                setup.Request = request;
                setup.Value = value;
                setup.Index = interfaceNumber;
                setup.Length = length;
                ULONG transferred = 0;
                const bool ok = transfer(setup, data, transferred, error);
                if (!ok && error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
                if (!ok) return false;
                if (transferred != setup.Length)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                return true;
            };

            WinUsbNcmNegotiatedParameters negotiated{};
            failureStage = L"get-ntb-parameters";
            if (!issue(0xA1, 0x80, 0, negotiated.Raw.data(),
                    static_cast<USHORT>(negotiated.Raw.size())))
                return false;

            opensidecar::usb::NcmPlan plan{};
            failureStage = L"ntb-plan-validation";
            if (!opensidecar::usb::MakeNcmPlan(negotiated.Raw.data(),
                    negotiated.Raw.size(), capabilities, maxSegment, plan))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            std::array<UCHAR, 8> inputSize{};
            inputSize[0] = static_cast<UCHAR>(plan.inputSize);
            inputSize[1] = static_cast<UCHAR>(plan.inputSize >> 8);
            inputSize[2] = static_cast<UCHAR>(plan.inputSize >> 16);
            inputSize[3] = static_cast<UCHAR>(plan.inputSize >> 24);
            if (plan.extendedInput)
            {
                inputSize[4] = static_cast<UCHAR>(plan.inputDatagrams);
                inputSize[5] = static_cast<UCHAR>(plan.inputDatagrams >> 8);
            }
            const USHORT inputLength = plan.extendedInput ? 8 : 4;
            std::array<UCHAR, 8> readback{};
            failureStage = L"set-ntb-input-size";
            // A failed control transfer can still have reached the device.
            deviceStateMayHaveChanged = true;
            if (!issue(0x21, 0x86, 0, inputSize.data(), inputLength)) return false;
            failureStage = L"get-ntb-input-size";
            if (!issue(0xA1, 0x85, 0, readback.data(), inputLength)) return false;
            if (Le32(readback.data()) != plan.inputSize ||
                (plan.extendedInput && (Le16(readback.data() + 4) != plan.inputDatagrams ||
                    Le16(readback.data() + 6) != 0)))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            if (capabilities & 8)
            {
                std::array<UCHAR, 2> maxDatagram = {
                    static_cast<UCHAR>(plan.maxFrame),
                    static_cast<UCHAR>(plan.maxFrame >> 8) };
                failureStage = L"set-max-datagram-size";
                if (!issue(0x21, 0x88, 0, maxDatagram.data(),
                        static_cast<USHORT>(maxDatagram.size())))
                    return false;
                failureStage = L"get-max-datagram-size";
                readback = {};
                if (!issue(0xA1, 0x87, 0, readback.data(), 2) ||
                    Le16(readback.data()) != plan.maxFrame)
                {
                    if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                    return false;
                }
            }

            if (capabilities & 16)
            {
                failureStage = L"set-crc-mode";
                if (!issue(0x21, 0x8A, 0, nullptr, 0)) return false;
                failureStage = L"get-crc-mode";
                readback = {};
                if (!issue(0xA1, 0x89, 0, readback.data(), 2) ||
                    Le16(readback.data()) != 0)
                {
                    if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                    return false;
                }
            }

            if (capabilities & 1)
            {
                failureStage = L"set-ethernet-packet-filter";
                if (!issue(0x21, 0x43, 0x000E, nullptr, 0)) return false;
            }

            failureStage = L"negotiated-limit-validation";
            // BuildLimits clears its output first, so pass a separate copy to
            // avoid invalidating the input when both refer to negotiated.Raw.
            const auto rawParameters = negotiated.Raw;
            if (!BuildLimits(rawParameters.data(), rawParameters.size(),
                    plan, interfaceNumber, dataInterface, negotiated))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            output = std::move(negotiated);
            failureStage = L"";
            return true;
        }

    private:
        static bool ValidNcmLimits(const NcmNtb16Limits& limits) noexcept
        {
            return limits.MaxSize >= 32 && limits.MaxSize <= 65535 &&
                limits.Divisor != 0 && limits.Remainder < limits.Divisor &&
                limits.Alignment >= 4 && (limits.Alignment & (limits.Alignment - 1)) == 0 &&
                limits.MaxFrame >= 14;
        }

        static uint16_t Le16(const UCHAR* bytes) noexcept
        { return static_cast<uint16_t>(bytes[0] | (static_cast<uint16_t>(bytes[1]) << 8)); }
        static uint32_t Le32(const UCHAR* bytes) noexcept
        { return static_cast<uint32_t>(Le16(bytes)) | (static_cast<uint32_t>(Le16(bytes + 2)) << 16); }

        bool ControlTransfer(const WINUSB_SETUP_PACKET& setup, PUCHAR data,
            ULONG& transferred, DWORD& error)
        {
            transferred = 0;
            if (!m_Interface || setup.Index != m_InterfaceNumber)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (!WinUsb_ControlTransfer(m_Interface, setup, data, setup.Length,
                    &transferred, nullptr))
            {
                error = GetLastError();
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

        bool SetNotificationTimeout(DWORD timeoutMs, DWORD& error)
        {
            if (!WinUsb_SetPipePolicy(m_Interface, m_NotificationPipe,
                    PIPE_TRANSFER_TIMEOUT, sizeof(timeoutMs), &timeoutMs))
            {
                error = GetLastError();
                return false;
            }
            return true;
        }

        HANDLE m_File = INVALID_HANDLE_VALUE;
        WINUSB_INTERFACE_HANDLE m_Interface = nullptr;
        UCHAR m_InterfaceNumber = 0;
        UCHAR m_DataInterfaceNumber = 0;
        UCHAR m_Capabilities = 0;
        USHORT m_MaxSegment = 0;
        UCHAR m_NotificationPipe = 0;
        USHORT m_NotificationMaxPacket = 0;
        UCHAR m_NotificationEndpointCount = 0;
        bool m_Negotiated = false;
        bool m_DeviceStateMayHaveChanged = false;
        const wchar_t* m_FailureStage = L"";
    };

    struct WinUsbNcmBulkChannelConfig final
    {
        // Path to the already-bound WinUSB NCM data-interface PDO. Production
        // supplies its number from a validated CDC Union join; the caller
        // performs control-interface negotiation before opening data alt 1.
        std::wstring DataInterfacePath;
        NcmNtb16Limits Input{};
        NcmNtb16Limits Output{};
        UCHAR DataAlternateSetting = 1;
        UCHAR ExpectedDataInterfaceNumber = 5;
        uint16_t FirstOutputSequence = 0;
    };

    // User-mode bulk transport for an NCM data interface already negotiated by
    // its separate CDC control interface. It never selects a USB configuration,
    // binds a driver, or sends CDC control requests. Close restores alt 0 and
    // releases only the WinUSB handle it opened.
    class WinUsbNcmBulkChannel final : public NcmBulkChannel
    {
    public:
        WinUsbNcmBulkChannel() = default;
        ~WinUsbNcmBulkChannel() override { Close(); }
        WinUsbNcmBulkChannel(const WinUsbNcmBulkChannel&) = delete;
        WinUsbNcmBulkChannel& operator=(const WinUsbNcmBulkChannel&) = delete;

        bool Open(const WinUsbNcmBulkChannelConfig& config, DWORD& error)
        {
            Close();
            error = ERROR_SUCCESS;
            if (m_LastRestoreError != ERROR_SUCCESS)
            {
                error = m_LastRestoreError;
                m_FailureStage = L"alternate-setting-restore-before-open";
                return false;
            }
            m_LastRestoreError = ERROR_SUCCESS;
            m_FailureStage = L"argument-validation";
            if (config.DataInterfacePath.empty() || config.DataAlternateSetting != 1 ||
                !ValidLimits(config.Input) || !ValidLimits(config.Output) ||
                config.Input.MaxSize > 65535 || config.Output.MaxSize > 65535)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }

            m_FailureStage = L"data-interface-open";
            HANDLE file = CreateFileW(config.DataInterfacePath.c_str(),
                GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr);
            if (file == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }

            WINUSB_INTERFACE_HANDLE interfaceHandle = nullptr;
            m_FailureStage = L"winusb-initialize";
            if (!WinUsb_Initialize(file, &interfaceHandle))
            {
                error = GetLastError();
                CloseHandle(file);
                return false;
            }

            USB_DEVICE_DESCRIPTOR device{};
            ULONG descriptorBytes = 0;
            m_FailureStage = L"device-identity-validation";
            if (!WinUsb_GetDescriptor(interfaceHandle, USB_DEVICE_DESCRIPTOR_TYPE,
                    0, 0, reinterpret_cast<PUCHAR>(&device), sizeof(device),
                    &descriptorBytes))
            {
                error = GetLastError();
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (descriptorBytes != sizeof(device) || device.idVendor != 0x05AC ||
                device.idProduct != 0x12AB)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }

            USB_INTERFACE_DESCRIPTOR inactive{};
            USB_INTERFACE_DESCRIPTOR active{};
            m_FailureStage = L"alternate-descriptor-validation";
            if (!WinUsb_QueryInterfaceSettings(interfaceHandle, 0, &inactive))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (inactive.bNumEndpoints != 0)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (!WinUsb_QueryInterfaceSettings(interfaceHandle,
                    config.DataAlternateSetting, &active))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (active.bNumEndpoints != 2)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (inactive.bInterfaceNumber != config.ExpectedDataInterfaceNumber ||
                active.bInterfaceNumber != config.ExpectedDataInterfaceNumber ||
                inactive.bInterfaceClass != 0x0A || inactive.bInterfaceSubClass != 0 ||
                inactive.bInterfaceProtocol != 1 || active.bInterfaceClass != 0x0A ||
                active.bInterfaceSubClass != 0 || active.bInterfaceProtocol != 1)
            {
                error = ERROR_INVALID_DATA;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }

            m_FailureStage = L"alternate-setting-select";
            if (!WinUsb_SetCurrentAlternateSetting(interfaceHandle,
                    config.DataAlternateSetting))
            {
                error = GetLastError();
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            m_AlternateSelected = true;

            UCHAR inputPipe = 0, outputPipe = 0;
            USHORT inputPacketSize = 0, outputPacketSize = 0;
            m_FailureStage = L"bulk-pipe-enumeration";
            if (!SelectBulkPipes(interfaceHandle, config.DataAlternateSetting,
                    active.bNumEndpoints, inputPipe, outputPipe,
                    inputPacketSize, outputPacketSize, error))
            {
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                const DWORD operationError = error;
                if (!TryRestoreAlternateSetting(interfaceHandle))
                {
                    m_FailureStage = L"alternate-setting-restore-after-pipe-enumeration";
                    error = m_LastRestoreError;
                }
                else error = operationError;
                m_AlternateSelected = false;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }
            if (config.Input.MaxSize % inputPacketSize != 0)
            {
                error = ERROR_INVALID_DATA;
                if (!TryRestoreAlternateSetting(interfaceHandle))
                {
                    m_FailureStage = L"alternate-setting-restore-after-packet-size-validation";
                    error = m_LastRestoreError;
                }
                m_AlternateSelected = false;
                WinUsb_Free(interfaceHandle);
                CloseHandle(file);
                return false;
            }

            m_File = file;
            m_Interface = interfaceHandle;
            m_InputPipe = inputPipe;
            m_OutputPipe = outputPipe;
            m_InputPacketSize = inputPacketSize;
            m_OutputPacketSize = outputPacketSize;
            m_InputLimits = config.Input;
            m_OutputLimits = config.Output;
            m_OutputSequencer.Reset(config.FirstOutputSequence);
            m_FailureStage = L"";
            return true;
        }

        // The owner must stop and join all transfer callers before Close.
        // WinUSB handles and the selected alternate setting are shared by the
        // read and write operations for this channel.
        void Close() noexcept
        {
            if (m_Interface)
            {
                if (m_AlternateSelected)
                {
                    if (!TryRestoreAlternateSetting(m_Interface))
                        m_FailureStage = L"alternate-setting-restore-on-close";
                }
                m_AlternateSelected = false;
                WinUsb_Free(m_Interface);
                m_Interface = nullptr;
            }
            if (m_File != INVALID_HANDLE_VALUE)
            {
                CloseHandle(m_File);
                m_File = INVALID_HANDLE_VALUE;
            }
            m_InputPipe = m_OutputPipe = 0;
            m_InputPacketSize = m_OutputPacketSize = 0;
            m_InputLimits = {};
            m_OutputLimits = {};
            m_OutputSequencer.Reset();
        }

        bool IsOpen() const noexcept override
        { return m_Interface != nullptr && m_File != INVALID_HANDLE_VALUE; }
        const NcmNtb16Limits& InputLimits() const noexcept override { return m_InputLimits; }
        const NcmNtb16Limits& OutputLimits() const noexcept override { return m_OutputLimits; }
        uint16_t NextOutputSequence() const noexcept override
        { return m_OutputSequencer.NextSequence(); }
        const wchar_t* FailureStage() const noexcept { return m_FailureStage; }
        DWORD LastRestoreError() const noexcept { return m_LastRestoreError; }
        UCHAR InputPipe() const noexcept { return m_InputPipe; }
        UCHAR OutputPipe() const noexcept { return m_OutputPipe; }
        USHORT InputPacketSize() const noexcept { return m_InputPacketSize; }
        USHORT OutputPacketSize() const noexcept { return m_OutputPacketSize; }

        bool ReadTransfer(DWORD timeoutMs, NcmBulkReadResult& result,
            DWORD& error) override
        {
            result = {};
            error = ERROR_SUCCESS;
            if (!IsOpen() || timeoutMs < 10 || timeoutMs > 30000)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            try { result.Bytes.resize(m_InputLimits.MaxSize); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }

            if (!SetTransferTimeout(m_InputPipe, timeoutMs, error))
            {
                result.Bytes.clear();
                return false;
            }
            ULONG transferred = 0;
            if (!WinUsb_ReadPipe(m_Interface, m_InputPipe, result.Bytes.data(),
                    static_cast<ULONG>(result.Bytes.size()), &transferred, nullptr))
            {
                error = GetLastError();
                result.Bytes.clear();
                if (error == ERROR_SEM_TIMEOUT)
                {
                    result.Status = NcmBulkReadResult::Outcome::TimedOut;
                    error = ERROR_SUCCESS;
                    return true;
                }
                return false;
            }
            if (transferred > result.Bytes.size())
            {
                result.Bytes.clear();
                error = ERROR_READ_FAULT;
                return false;
            }
            result.Bytes.resize(transferred);
            result.Actual = transferred;
            // Match the diagnostic URB contract: a short completion means the
            // USB read ended before its requested buffer was filled.
            result.ShortPacket = transferred < m_InputLimits.MaxSize;
            return true;
        }

        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) override
        {
            error = ERROR_SUCCESS;
            if (!IsOpen() || !bytes || size < 12 || size > m_OutputLimits.MaxSize ||
                size > (std::numeric_limits<ULONG>::max)())
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            std::vector<uint8_t> block;
            try { block.assign(bytes, bytes + size); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }

            const auto result = m_OutputSequencer.Write(block.data(), block.size(),
                m_OutputLimits, [&](uint8_t* output, size_t outputSize)
                {
                    DWORD timeout = 3000;
                    if (!SetTransferTimeout(m_OutputPipe, timeout, error)) return false;
                    ULONG transferred = 0;
                    if (!WinUsb_WritePipe(m_Interface, m_OutputPipe,
                            output, static_cast<ULONG>(outputSize),
                            &transferred, nullptr))
                    {
                        error = GetLastError();
                        return false;
                    }
                    if (transferred != outputSize)
                    {
                        error = ERROR_WRITE_FAULT;
                        return false;
                    }
                    return true;
                });
            if (result == NcmNtb16OutputSequencer::Result::InvalidBlock)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            if (result == NcmNtb16OutputSequencer::Result::WriteFailed)
            {
                if (error == ERROR_SUCCESS) error = ERROR_WRITE_FAULT;
                return false;
            }
            return true;
        }

        static bool SelectBulkPipes(WINUSB_INTERFACE_HANDLE interfaceHandle,
            UCHAR alternateSetting, UCHAR endpointCount, UCHAR& inputPipe,
            UCHAR& outputPipe, USHORT& inputPacketSize, USHORT& outputPacketSize,
            DWORD& error)
        {
            error = ERROR_SUCCESS;
            if (!interfaceHandle || alternateSetting == 0 || endpointCount != 2)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            std::array<WINUSB_PIPE_INFORMATION, 2> pipes{};
            for (UCHAR index = 0; index < endpointCount; ++index)
            {
                if (!WinUsb_QueryPipe(interfaceHandle, alternateSetting, index,
                        &pipes[index]))
                {
                    error = GetLastError();
                    return false;
                }
            }
            if (!SelectBulkPipeInformation(pipes.data(), pipes.size(), inputPipe,
                    outputPipe, inputPacketSize, outputPacketSize))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            return true;
        }

        static bool SelectBulkPipeInformation(const WINUSB_PIPE_INFORMATION* pipes,
            size_t count, UCHAR& inputPipe, UCHAR& outputPipe,
            USHORT& inputPacketSize, USHORT& outputPacketSize) noexcept
        {
            inputPipe = outputPipe = 0;
            inputPacketSize = outputPacketSize = 0;
            if (!pipes || count != 2) return false;
            unsigned inputCount = 0, outputCount = 0;
            for (size_t index = 0; index < count; ++index)
            {
                const auto& pipe = pipes[index];
                if (pipe.PipeType != UsbdPipeTypeBulk || pipe.MaximumPacketSize == 0 ||
                    (pipe.PipeId & 0x0F) == 0 || (pipe.PipeId & 0x70) != 0)
                    return false;
                if (pipe.PipeId & 0x80)
                {
                    ++inputCount;
                    inputPipe = pipe.PipeId;
                    inputPacketSize = pipe.MaximumPacketSize;
                }
                else
                {
                    ++outputCount;
                    outputPipe = pipe.PipeId;
                    outputPacketSize = pipe.MaximumPacketSize;
                }
            }
            return inputCount == 1 && outputCount == 1;
        }

        static DWORD NormalizeAlternateRestoreError(BOOL restored,
            DWORD apiError) noexcept
        {
            return restored ? ERROR_SUCCESS :
                (apiError == ERROR_SUCCESS ? ERROR_GEN_FAILURE : apiError);
        }

        template<class Setter>
        static bool TryRestoreAlternateSettingWith(Setter&& setter,
            WINUSB_INTERFACE_HANDLE interfaceHandle, DWORD& error) noexcept
        {
            const BOOL restored = setter(interfaceHandle, 0);
            const DWORD apiError = restored ? ERROR_SUCCESS : GetLastError();
            error = NormalizeAlternateRestoreError(restored, apiError);
            return restored != FALSE;
        }

    private:
        bool TryRestoreAlternateSetting(WINUSB_INTERFACE_HANDLE interfaceHandle) noexcept
        {
            return TryRestoreAlternateSettingWith(
                [](WINUSB_INTERFACE_HANDLE handle, UCHAR alternate)
                { return WinUsb_SetCurrentAlternateSetting(handle, alternate); },
                interfaceHandle, m_LastRestoreError);
        }

        static bool ValidLimits(const NcmNtb16Limits& limits) noexcept
        {
            return limits.MaxSize >= 32 && limits.MaxSize <= 65535 &&
                limits.Divisor != 0 && limits.Remainder < limits.Divisor &&
                limits.Alignment >= 4 && (limits.Alignment & (limits.Alignment - 1)) == 0 &&
                limits.MaxFrame >= 14;
        }

        bool SetTransferTimeout(UCHAR pipe, DWORD timeoutMs, DWORD& error)
        {
            if (!WinUsb_SetPipePolicy(m_Interface, pipe, PIPE_TRANSFER_TIMEOUT,
                    sizeof(timeoutMs), &timeoutMs))
            {
                error = GetLastError();
                return false;
            }
            return true;
        }

        HANDLE m_File = INVALID_HANDLE_VALUE;
        WINUSB_INTERFACE_HANDLE m_Interface = nullptr;
        bool m_AlternateSelected = false;
        DWORD m_LastRestoreError = ERROR_SUCCESS;
        UCHAR m_InputPipe = 0;
        UCHAR m_OutputPipe = 0;
        USHORT m_InputPacketSize = 0;
        USHORT m_OutputPacketSize = 0;
        NcmNtb16Limits m_InputLimits{};
        NcmNtb16Limits m_OutputLimits{};
        NcmNtb16OutputSequencer m_OutputSequencer;
        const wchar_t* m_FailureStage = L"";
    };

    struct WinUsbNcmInterfacePair final
    {
        std::wstring ControlPath;
        std::wstring DataPath;
        std::wstring DeviceInstanceId;
        GUID ContainerId{};
        UCHAR ControlInterfaceNumber = 0;
        UCHAR DataInterfaceNumber = 0;
        // Complete parent-hub CDC Union/NCM evidence used to join these PDOs.
        // A pair without this metadata is not eligible for the generic path.
        opensidecar::usb::NcmFunctionMetadata DescriptorMetadata{};
    };

    // Aggregate result of a bounded, standard-only parent-hub descriptor
    // walk. It contains no descriptor bytes or device identifiers.
    struct WinUsbUsbDescriptorTopologySummary final
    {
        UCHAR ActiveConfiguration = 0;
        UCHAR AdvertisedConfigurationCount = 0;
        bool ConfigurationValue5Present = false;
        ULONG CdcNcmFunctionalDescriptorCount = 0;
        ULONG CdcUnionDescriptorCount = 0;
    };

    inline bool IsAppleNcmParentInstanceId(std::wstring_view instanceId) noexcept;

    // Transient evidence read from the live parent hub. It is deliberately
    // acquired for each open and is never persisted or logged.
    class WinUsbNcmParentHubDescriptorReader final
    {
        struct Attachment final
        {
            std::wstring ParentInstanceId;
            std::wstring HubInstanceId;
            std::wstring HubPath;
            GUID ContainerId{};
            DWORD Port = 0;
        };

    public:
        // Sanitized location of a ReadDescriptorTopology failure: a step,
        // the configuration ordinal (when relevant) and two small numbers
        // whose meaning depends on the step. Never descriptor bytes or IDs.
        enum class TopologyStep : uint32_t
        {
            None = 0,
            Cancelled = 1,
            NotAppleParentId = 2,
            ResolveBefore = 3,
            ContainerMismatchBefore = 4,
            HubOpen = 5,
            ConnectionRead = 6,
            ConnectionNotExpected = 7,
            CurrentConfigurationZero = 8,
            DeviceDescriptorRead = 9,
            DeviceDescriptorSize = 10,
            DeviceIdentity = 11,
            ConfigHeaderRead = 12,
            ConfigHeaderShape = 13,       // Expected=9 / Actual=size or type
            ConfigTotalLength = 14,       // Actual=wTotalLength
            ConfigValue = 15,             // Actual=bConfigurationValue (0 or repeated)
            ConfigFullRead = 16,
            ConfigFullShape = 17,         // Expected=wTotalLength / Actual=bytes
            DescriptorTruncated = 18,     // Actual=offset
            DescriptorLength = 19,        // Expected=offset / Actual=bLength
            SecondConfigDescriptor = 20,  // Actual=offset
            InterfaceEndpointCount = 21,  // Expected=bNumEndpoints / Actual=counted
            InterfaceLength = 22,         // Actual=bLength
            EndpointOrphanOrShort = 23,   // Actual=bLength
            EndpointExcess = 24,          // Expected=bNumEndpoints / Actual=counted
            ClassSpecificOrphanOrShort = 25,
            TrailingEndpointCount = 26,   // Expected=bNumEndpoints / Actual=counted
            InterfaceNumberCount = 27,    // Expected=bNumInterfaces / Actual=distinct numbers
            AlternateZeroCount = 28,      // Expected=bNumInterfaces / Actual=alt-0 count
            ActiveConfigurationNotFound = 29, // Actual=current configuration value
            ConnectionReadAfter = 30,
            ConnectionNotExpectedAfter = 31,
            ConnectionChangedAfter = 32,
            ResolveAfter = 33,
            AttachmentChangedAfter = 34,
        };
        static constexpr uint32_t c_TopologyStepMax = 34;
        struct TopologyFailure final
        {
            uint32_t Step = 0;
            uint32_t Ordinal = 0;
            uint32_t Expected = 0;
            uint32_t Actual = 0;
        };

        // Captures all advertised configurations from one bracketed Apple
        // parent attachment. This is a read-only standard GET_DESCRIPTOR walk;
        // it does not require configuration 5, open a function PDO, or select
        // a USB configuration. All raw IDs/descriptors remain transient.
        // failure, when supplied, records which check stopped the walk.
        static bool ReadDescriptorTopology(std::wstring_view parentInstanceId,
            const GUID& expectedContainerId,
            WinUsbUsbDescriptorTopologySummary& output, DWORD& error,
            HANDLE cancellationEvent = nullptr,
            TopologyFailure* failure = nullptr)
        {
            output = {};
            error = ERROR_SUCCESS;
            if (failure) *failure = TopologyFailure{};
            const auto mark = [failure](TopologyStep step, uint32_t ordinal = 0,
                uint32_t expected = 0, uint32_t actual = 0) noexcept
            {
                if (failure)
                    *failure = TopologyFailure{ static_cast<uint32_t>(step), ordinal,
                        expected, actual };
            };
            if (IsCancellationRequested(cancellationEvent, error))
            { mark(TopologyStep::Cancelled); return false; }
            if (!IsAppleNcmParentInstanceId(parentInstanceId))
            {
                mark(TopologyStep::NotAppleParentId);
                error = ERROR_INVALID_PARAMETER;
                return false;
            }

            WinUsbNcmInterfacePair attachmentKey{};
            try { attachmentKey.DeviceInstanceId.assign(parentInstanceId); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            // Resolve compares the device's ContainerId with the key's. The
            // key used to be left zero, so Resolve always failed with
            // ERROR_INVALID_DATA (Stage A7/A8 baselines; topology probe
            // 2026-11-04: descriptor_step=3).
            attachmentKey.ContainerId = expectedContainerId;
            Attachment before{}, after{};
            if (!Resolve(attachmentKey, before, error))
            { mark(TopologyStep::ResolveBefore); return false; }
            if (IsCancellationRequested(cancellationEvent, error))
            { mark(TopologyStep::Cancelled); return false; }
            if (!IsEqualGUID(before.ContainerId, expectedContainerId))
            {
                mark(TopologyStep::ContainerMismatchBefore);
                error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }

            HANDLE hub = CreateFileW(before.HubPath.c_str(), 0,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hub == INVALID_HANDLE_VALUE)
            {
                mark(TopologyStep::HubOpen);
                error = GetLastError();
                return false;
            }
            auto fail = [&](DWORD failureCode, TopologyStep step, uint32_t ordinal = 0,
                uint32_t expected = 0, uint32_t actual = 0) noexcept
            {
                CloseHandle(hub);
                mark(step, ordinal, expected, actual);
                error = failureCode == ERROR_SUCCESS ? ERROR_INVALID_DATA : failureCode;
                return false;
            };

            alignas(ULONG) BYTE connectionBytes[
                sizeof(USB_NODE_CONNECTION_INFORMATION_EX)]{};
            auto* connection = reinterpret_cast<PUSB_NODE_CONNECTION_INFORMATION_EX>(
                connectionBytes);
            if (!ReadConnection(hub, before.Port, connection, error,
                    cancellationEvent))
                return fail(error, TopologyStep::ConnectionRead);
            if (!IsExpectedConnection(*connection, error))
                return fail(error, TopologyStep::ConnectionNotExpected, 0, 0,
                    static_cast<uint32_t>(connection->ConnectionStatus));
            if (connection->CurrentConfigurationValue == 0)
                return fail(ERROR_INVALID_DATA, TopologyStep::CurrentConfigurationZero);

            std::vector<uint8_t> deviceBytes;
            if (!ReadDescriptor(hub, before.Port, USB_DEVICE_DESCRIPTOR_TYPE, 0,
                    sizeof(USB_DEVICE_DESCRIPTOR), deviceBytes, error,
                    cancellationEvent))
                return fail(error, TopologyStep::DeviceDescriptorRead);
            if (deviceBytes.size() != sizeof(USB_DEVICE_DESCRIPTOR))
                return fail(ERROR_INVALID_DATA, TopologyStep::DeviceDescriptorSize, 0,
                    static_cast<uint32_t>(sizeof(USB_DEVICE_DESCRIPTOR)),
                    static_cast<uint32_t>(deviceBytes.size()));
            USB_DEVICE_DESCRIPTOR device{};
            memcpy(&device, deviceBytes.data(), sizeof(device));
            if (device.idVendor != 0x05AC || device.idProduct != 0x12AB ||
                device.bNumConfigurations == 0)
                return fail(ERROR_INVALID_DATA, TopologyStep::DeviceIdentity, 0, 0,
                    device.bNumConfigurations);

            std::array<bool, 256> configurationValues{};
            bool activeConfigurationFound = false;
            ULONG ncmCount = 0;
            ULONG unionCount = 0;
            for (UCHAR ordinal = 0; ordinal < device.bNumConfigurations; ++ordinal)
            {
                std::vector<uint8_t> header;
                if (!ReadDescriptor(hub, before.Port,
                        USB_CONFIGURATION_DESCRIPTOR_TYPE, ordinal, 9, header, error,
                        cancellationEvent))
                    return fail(error, TopologyStep::ConfigHeaderRead, ordinal);
                if (header.size() != 9 || header[0] != 9 || header[1] != 2)
                    return fail(ERROR_INVALID_DATA, TopologyStep::ConfigHeaderShape,
                        ordinal, 9, header.size() != 9
                            ? static_cast<uint32_t>(header.size()) : header[0]);
                const USHORT totalLength = opensidecar::usb::Le16(header.data() + 2);
                const UCHAR configurationValue = header[5];
                if (totalLength < 9 || totalLength > 4096)
                    return fail(ERROR_INVALID_DATA, TopologyStep::ConfigTotalLength,
                        ordinal, 4096, totalLength);
                if (configurationValue == 0 || configurationValues[configurationValue])
                    return fail(ERROR_INVALID_DATA, TopologyStep::ConfigValue, ordinal, 0,
                        configurationValue);
                configurationValues[configurationValue] = true;
                if (configurationValue == connection->CurrentConfigurationValue)
                    activeConfigurationFound = true;

                std::vector<uint8_t> full;
                if (!ReadDescriptor(hub, before.Port,
                        USB_CONFIGURATION_DESCRIPTOR_TYPE, ordinal,
                        totalLength, full, error, cancellationEvent))
                    return fail(error, TopologyStep::ConfigFullRead, ordinal, totalLength);
                if (full.size() != totalLength || full[0] != 9 || full[1] != 2 ||
                    opensidecar::usb::Le16(full.data() + 2) != totalLength ||
                    full[5] != configurationValue)
                    return fail(ERROR_INVALID_DATA, TopologyStep::ConfigFullShape, ordinal,
                        totalLength, static_cast<uint32_t>(full.size()));

                size_t offset = 0;
                std::array<bool, 256> interfaceNumbers{};
                std::array<bool, 256> alternateZeroInterfaces{};
                ULONG interfaceNumberCount = 0;
                ULONG alternateZeroCount = 0;
                bool haveCurrentInterface = false;
                UCHAR expectedEndpointCount = 0;
                UCHAR actualEndpointCount = 0;
                UCHAR currentInterfaceClass = 0;
                UCHAR currentInterfaceSubclass = 0;
                while (offset < full.size())
                {
                    if (full.size() - offset < 2)
                        return fail(ERROR_INVALID_DATA, TopologyStep::DescriptorTruncated,
                            ordinal, 0, static_cast<uint32_t>(offset));
                    const size_t descriptorLength = full[offset];
                    if (descriptorLength < 2 || descriptorLength > full.size() - offset)
                        return fail(ERROR_INVALID_DATA, TopologyStep::DescriptorLength,
                            ordinal, static_cast<uint32_t>(offset),
                            static_cast<uint32_t>(descriptorLength));
                    const UCHAR descriptorType = full[offset + 1];
                    if (descriptorType == USB_CONFIGURATION_DESCRIPTOR_TYPE &&
                        offset != 0)
                        return fail(ERROR_INVALID_DATA, TopologyStep::SecondConfigDescriptor,
                            ordinal, 0, static_cast<uint32_t>(offset));
                    if (descriptorType == USB_INTERFACE_DESCRIPTOR_TYPE)
                    {
                        if (haveCurrentInterface &&
                            actualEndpointCount != expectedEndpointCount)
                            return fail(ERROR_INVALID_DATA,
                                TopologyStep::InterfaceEndpointCount, ordinal,
                                expectedEndpointCount, actualEndpointCount);
                        if (descriptorLength != sizeof(USB_INTERFACE_DESCRIPTOR))
                            return fail(ERROR_INVALID_DATA, TopologyStep::InterfaceLength,
                                ordinal, static_cast<uint32_t>(sizeof(USB_INTERFACE_DESCRIPTOR)),
                                static_cast<uint32_t>(descriptorLength));
                        const UCHAR number = full[offset + 2];
                        const UCHAR alternate = full[offset + 3];
                        if (!interfaceNumbers[number])
                        {
                            interfaceNumbers[number] = true;
                            ++interfaceNumberCount;
                        }
                        if (alternate == 0 && !alternateZeroInterfaces[number])
                        {
                            alternateZeroInterfaces[number] = true;
                            ++alternateZeroCount;
                        }
                        expectedEndpointCount = full[offset + 4];
                        actualEndpointCount = 0;
                        currentInterfaceClass = full[offset + 5];
                        currentInterfaceSubclass = full[offset + 6];
                        haveCurrentInterface = true;
                    }
                    else if (descriptorType == USB_ENDPOINT_DESCRIPTOR_TYPE)
                    {
                        if (!haveCurrentInterface ||
                            descriptorLength < sizeof(USB_ENDPOINT_DESCRIPTOR))
                            return fail(ERROR_INVALID_DATA,
                                TopologyStep::EndpointOrphanOrShort, ordinal,
                                haveCurrentInterface ? 1u : 0u,
                                static_cast<uint32_t>(descriptorLength));
                        if (++actualEndpointCount > expectedEndpointCount)
                            return fail(ERROR_INVALID_DATA, TopologyStep::EndpointExcess,
                                ordinal, expectedEndpointCount, actualEndpointCount);
                    }
                    else if (descriptorType == 0x24)
                    {
                        if (!haveCurrentInterface || descriptorLength < 3)
                            return fail(ERROR_INVALID_DATA,
                                TopologyStep::ClassSpecificOrphanOrShort, ordinal,
                                haveCurrentInterface ? 1u : 0u,
                                static_cast<uint32_t>(descriptorLength));
                        if (currentInterfaceClass == 0x02)
                        {
                            if (full[offset + 2] == 0x1a &&
                                currentInterfaceSubclass == 0x0d)
                                ++ncmCount;
                            if (full[offset + 2] == 0x06) ++unionCount;
                        }
                    }
                    offset += descriptorLength;
                }
                if (haveCurrentInterface && actualEndpointCount != expectedEndpointCount)
                    return fail(ERROR_INVALID_DATA, TopologyStep::TrailingEndpointCount,
                        ordinal, expectedEndpointCount, actualEndpointCount);
                if (interfaceNumberCount != full[4])
                    return fail(ERROR_INVALID_DATA, TopologyStep::InterfaceNumberCount,
                        ordinal, full[4], interfaceNumberCount);
                if (alternateZeroCount != full[4])
                    return fail(ERROR_INVALID_DATA, TopologyStep::AlternateZeroCount,
                        ordinal, full[4], alternateZeroCount);
            }

            if (!activeConfigurationFound)
                return fail(ERROR_INVALID_DATA, TopologyStep::ActiveConfigurationNotFound,
                    0, device.bNumConfigurations, connection->CurrentConfigurationValue);

            alignas(ULONG) BYTE afterConnectionBytes[
                sizeof(USB_NODE_CONNECTION_INFORMATION_EX)]{};
            auto* afterConnection = reinterpret_cast<PUSB_NODE_CONNECTION_INFORMATION_EX>(
                afterConnectionBytes);
            if (!ReadConnection(hub, before.Port, afterConnection, error,
                    cancellationEvent))
                return fail(error, TopologyStep::ConnectionReadAfter);
            if (!IsExpectedConnection(*afterConnection, error))
                return fail(error, TopologyStep::ConnectionNotExpectedAfter, 0, 0,
                    static_cast<uint32_t>(afterConnection->ConnectionStatus));
            if (afterConnection->DeviceAddress != connection->DeviceAddress ||
                afterConnection->CurrentConfigurationValue !=
                    connection->CurrentConfigurationValue)
                return fail(ERROR_INVALID_DATA, TopologyStep::ConnectionChangedAfter, 0,
                    connection->CurrentConfigurationValue,
                    afterConnection->CurrentConfigurationValue);
            if (IsCancellationRequested(cancellationEvent, error))
                return fail(error, TopologyStep::Cancelled);
            if (!Resolve(attachmentKey, after, error))
                return fail(error, TopologyStep::ResolveAfter);
            if (!SameAttachment(before, after) ||
                !IsEqualGUID(after.ContainerId, expectedContainerId))
                return fail(ERROR_INVALID_DATA, TopologyStep::AttachmentChangedAfter);

            CloseHandle(hub);
            output.ActiveConfiguration = connection->CurrentConfigurationValue;
            output.AdvertisedConfigurationCount = device.bNumConfigurations;
            output.ConfigurationValue5Present = configurationValues[5];
            output.CdcNcmFunctionalDescriptorCount = ncmCount;
            output.CdcUnionDescriptorCount = unionCount;
            error = ERROR_SUCCESS;
            return true;
        }
        static bool Read(const WinUsbNcmInterfacePair& pair,
            opensidecar::usb::NcmFunctionMetadata& output, DWORD& error)
        {
            output = {};
            std::vector<opensidecar::usb::NcmFunctionMetadata> functions;
            if (!ReadAll(pair.DeviceInstanceId, pair.ContainerId, functions, error))
                return false;
            const opensidecar::usb::NcmFunctionMetadata* match = nullptr;
            for (const auto& function : functions)
            {
                if (function.controlInterfaceNumber != pair.ControlInterfaceNumber)
                    continue;
                if (function.dataInterfaceNumber != pair.DataInterfaceNumber || match)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                match = &function;
            }
            if (!match || match->ncmVersion != 0x0100 ||
                match->ethernetMaxSegment < 1514)
            {
                error = match ? ERROR_INVALID_DATA : ERROR_NOT_FOUND;
                return false;
            }
            output = *match;
            error = ERROR_SUCCESS;
            return true;
        }

        // Returns the full descriptor-derived NCM function map from the one
        // current config-5 attachment. It selects no MI pair and does not open
        // a WinUSB function path. Callers must join these records to registered
        // PnP interfaces under the same parent/container before choosing a
        // transport.
        static bool ReadAll(std::wstring_view parentInstanceId,
            const GUID& expectedContainerId,
            std::vector<opensidecar::usb::NcmFunctionMetadata>& output,
            DWORD& error)
        {
            output.clear();
            error = ERROR_SUCCESS;
            if (!IsAppleNcmParentInstanceId(parentInstanceId))
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            WinUsbNcmInterfacePair attachmentKey{};
            try { attachmentKey.DeviceInstanceId.assign(parentInstanceId); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            // Same defect as ReadDescriptorTopology: Resolve needs the key's
            // ContainerId, which was left zero.
            attachmentKey.ContainerId = expectedContainerId;
            Attachment before{}, after{};
            if (!Resolve(attachmentKey, before, error)) return false;
            if (!IsEqualGUID(before.ContainerId, expectedContainerId))
            {
                error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            HANDLE hub = CreateFileW(before.HubPath.c_str(), 0,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hub == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }

            alignas(ULONG) BYTE connectionBytes[sizeof(USB_NODE_CONNECTION_INFORMATION_EX)]{};
            auto* connection = reinterpret_cast<PUSB_NODE_CONNECTION_INFORMATION_EX>(
                connectionBytes);
            if (!ReadConnection(hub, before.Port, connection, error) ||
                !IsExpectedConnection(*connection, error))
            {
                CloseHandle(hub);
                return false;
            }
            if (connection->CurrentConfigurationValue != 5)
            {
                CloseHandle(hub);
                error = ERROR_NOT_SUPPORTED;
                return false;
            }

            USB_DEVICE_DESCRIPTOR device{};
            std::vector<uint8_t> descriptor;
            if (!ReadDescriptor(hub, before.Port, USB_DEVICE_DESCRIPTOR_TYPE, 0,
                    sizeof(device), descriptor, error) ||
                descriptor.size() != sizeof(device))
            {
                CloseHandle(hub);
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            memcpy(&device, descriptor.data(), sizeof(device));
            if (device.idVendor != 0x05AC || device.idProduct != 0x12AB ||
                device.bNumConfigurations == 0)
            {
                CloseHandle(hub);
                error = ERROR_INVALID_DATA;
                return false;
            }

            unsigned configurationMatches = 0;
            std::vector<opensidecar::usb::NcmFunctionMetadata> functions;
            for (UCHAR ordinal = 0; ordinal < device.bNumConfigurations; ++ordinal)
            {
                std::vector<uint8_t> headerBytes;
                if (!ReadDescriptor(hub, before.Port,
                        USB_CONFIGURATION_DESCRIPTOR_TYPE, ordinal, 9,
                        headerBytes, error))
                {
                    CloseHandle(hub);
                    return false;
                }
                if (headerBytes.size() != 9 || headerBytes[0] != 9 ||
                    headerBytes[1] != USB_CONFIGURATION_DESCRIPTOR_TYPE)
                {
                    CloseHandle(hub);
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (headerBytes[5] != 5) continue;
                ++configurationMatches;
                if (configurationMatches != 1) continue;

                const USHORT totalLength = opensidecar::usb::Le16(headerBytes.data() + 2);
                if (totalLength < 9)
                {
                    CloseHandle(hub);
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                std::vector<uint8_t> full;
                if (!ReadDescriptor(hub, before.Port,
                        USB_CONFIGURATION_DESCRIPTOR_TYPE, ordinal,
                        totalLength, full, error))
                {
                    CloseHandle(hub);
                    return false;
                }
                if (full.size() != totalLength || full[0] != 9 || full[1] != 2 ||
                    opensidecar::usb::Le16(full.data() + 2) != totalLength ||
                    full[5] != 5)
                {
                    CloseHandle(hub);
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                std::vector<opensidecar::usb::CdcUnionParseWorkspace> workspace;
                std::vector<opensidecar::usb::CdcUnionConfiguration> parsed;
                try { workspace.resize(1); parsed.resize(1); }
                catch (...) { CloseHandle(hub); error = ERROR_NOT_ENOUGH_MEMORY; return false; }
                opensidecar::usb::NcmFunctionMetadata projected[255]{};
                size_t projectedCount = 0;
                if (!opensidecar::usb::ParseCdcUnionConfiguration(full.data(),
                        full.size(), workspace[0], parsed[0]) ||
                    !opensidecar::usb::GetNcmFunctionsMetadata(parsed[0],
                        projected, std::size(projected), projectedCount))
                {
                    CloseHandle(hub);
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                try { functions.assign(projected, projected + projectedCount); }
                catch (...) { CloseHandle(hub); error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            }

            if (configurationMatches != 1)
            {
                CloseHandle(hub);
                error = ERROR_INVALID_DATA;
                return false;
            }

            alignas(ULONG) BYTE afterConnectionBytes[
                sizeof(USB_NODE_CONNECTION_INFORMATION_EX)]{};
            auto* afterConnection =
                reinterpret_cast<PUSB_NODE_CONNECTION_INFORMATION_EX>(
                    afterConnectionBytes);
            if (!ReadConnection(hub, before.Port, afterConnection, error) ||
                !IsExpectedConnection(*afterConnection, error) ||
                afterConnection->CurrentConfigurationValue != 5 ||
                afterConnection->DeviceAddress != connection->DeviceAddress ||
                !Resolve(attachmentKey, after, error) ||
                !SameAttachment(before, after) ||
                !IsEqualGUID(after.ContainerId, expectedContainerId))
            {
                CloseHandle(hub);
                if (error == ERROR_SUCCESS) error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            CloseHandle(hub);
            output = std::move(functions);
            error = ERROR_SUCCESS;
            return true;
        }

    private:
        static bool IsCancellationRequested(HANDLE cancellationEvent,
            DWORD& error) noexcept
        {
            if (!cancellationEvent) return false;
            const DWORD result = WaitForSingleObject(cancellationEvent, 0);
            if (result == WAIT_TIMEOUT) return false;
            error = result == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return true;
        }

        static bool SameText(const std::wstring& a, const std::wstring& b) noexcept
        {
            return a.size() == b.size() && CompareStringOrdinal(a.data(),
                static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()),
                TRUE) == CSTR_EQUAL;
        }

        static bool SameAttachment(const Attachment& a, const Attachment& b) noexcept
        {
            return SameText(a.ParentInstanceId, b.ParentInstanceId) &&
                SameText(a.HubInstanceId, b.HubInstanceId) &&
                SameText(a.HubPath, b.HubPath) && a.Port == b.Port &&
                IsEqualGUID(a.ContainerId, b.ContainerId);
        }

        static bool ReadProperty(HDEVINFO devices, SP_DEVINFO_DATA& info,
            const DEVPROPKEY& key, DEVPROPTYPE expectedType, void* output,
            DWORD outputBytes, DWORD& error)
        {
            DEVPROPTYPE type = 0;
            DWORD bytes = 0;
            SetLastError(ERROR_SUCCESS);
            const BOOL sizingCallSucceeded = SetupDiGetDevicePropertyW(
                devices, &info, &key, &type, nullptr, 0, &bytes, 0);
            const DWORD sizingError = sizingCallSucceeded ? ERROR_SUCCESS : GetLastError();
            if (sizingCallSucceeded || sizingError != ERROR_INSUFFICIENT_BUFFER)
            {
                error = sizingError;
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if (bytes != outputBytes)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            SetLastError(ERROR_SUCCESS);
            if (!SetupDiGetDevicePropertyW(devices, &info, &key, &type,
                    static_cast<PBYTE>(output), outputBytes, &bytes, 0))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            if ((type != expectedType &&
                    !(expectedType == DEVPROP_TYPE_UINT32 &&
                        type == DEVPROP_TYPE_INT32 && outputBytes == sizeof(DWORD))) ||
                bytes != outputBytes ||
                (type == DEVPROP_TYPE_INT32 &&
                    static_cast<LONG>(*static_cast<DWORD*>(output)) < 0))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            return true;
        }

        static bool Resolve(const WinUsbNcmInterfacePair& pair,
            Attachment& output, DWORD& error)
        {
            output = {};
            try { output.ParentInstanceId = pair.DeviceInstanceId; }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            HDEVINFO devices = SetupDiCreateDeviceInfoList(nullptr, nullptr);
            if (devices == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }
            SP_DEVINFO_DATA info{};
            info.cbSize = sizeof(info);
            bool ok = SetupDiOpenDeviceInfoW(devices, pair.DeviceInstanceId.c_str(),
                nullptr, 0, &info) != FALSE;
            if (!ok) error = GetLastError();
            const DEVPROPKEY containerKey = DEVPKEY_Device_ContainerId;
            if (ok) ok = ReadProperty(devices, info, containerKey,
                DEVPROP_TYPE_GUID, &output.ContainerId, sizeof(output.ContainerId), error);
            // For USB, DEVPKEY_Device_Address is the bus-specific port
            // number, used as the hub ConnectionIndex. The returned
            // USB_NODE_CONNECTION_INFORMATION_EX.DeviceAddress is a
            // separate USB-assigned device address and must not be confused
            // with this hub-port index.
            DWORD port = 0;
            if (ok) ok = ReadProperty(devices, info, DEVPKEY_Device_Address,
                DEVPROP_TYPE_UINT32, &port, sizeof(port), error);
            SetupDiDestroyDeviceInfoList(devices);
            if (!ok) return false;
            if (port == 0 || port > 255 || !IsEqualGUID(output.ContainerId, pair.ContainerId))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            output.Port = port;

            DEVINST child = 0, hub = 0;
            CONFIGRET cr = CM_Locate_DevNodeW(&child,
                const_cast<DEVINSTID_W>(pair.DeviceInstanceId.c_str()),
                0);
            if (cr != CR_SUCCESS || CM_Get_Parent(&hub, child, 0) != CR_SUCCESS)
            {
                error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            ULONG chars = 0;
            cr = CM_Get_Device_ID_Size(&chars, hub, 0);
            if (cr != CR_SUCCESS || chars == 0 || chars >= 32767)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<wchar_t> hubId;
            try { hubId.resize(static_cast<size_t>(chars) + 1); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (CM_Get_Device_IDW(hub, hubId.data(),
                    static_cast<ULONG>(hubId.size()), 0) != CR_SUCCESS)
            {
                error = ERROR_GEN_FAILURE;
                return false;
            }
            try { output.HubInstanceId.assign(hubId.data()); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }

            GUID hubGuid{ 0xf18a0e88, 0xc30c, 0x11d0,
                { 0x88, 0x15, 0x00, 0xa0, 0xc9, 0x06, 0xbe, 0xd8 } };
            ULONG pathChars = 0;
            cr = CM_Get_Device_Interface_List_SizeW(&pathChars, &hubGuid,
                hubId.data(), CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
            if (cr != CR_SUCCESS || pathChars < 2 || pathChars > 32768)
            {
                error = cr == CR_SUCCESS ? ERROR_INVALID_DATA : ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            std::vector<wchar_t> paths;
            try { paths.resize(pathChars); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            cr = CM_Get_Device_Interface_ListW(&hubGuid, hubId.data(), paths.data(),
                pathChars, CM_GET_DEVICE_INTERFACE_LIST_PRESENT);
            if (cr != CR_SUCCESS)
            {
                error = cr == CR_BUFFER_SMALL ? ERROR_RETRY : ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            const wchar_t* cursor = paths.data();
            const wchar_t* end = paths.data() + paths.size();
            unsigned count = 0;
            while (cursor < end && *cursor)
            {
                const wchar_t* stop = std::find(cursor, end, L'\0');
                if (stop == end) { error = ERROR_INVALID_DATA; return false; }
                ++count;
                if (count == 1)
                {
                    try { output.HubPath.assign(cursor, stop); }
                    catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
                }
                cursor = stop + 1;
            }
            if (count != 1)
            {
                error = count ? ERROR_DUP_NAME : ERROR_NOT_FOUND;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

        static bool ReadConnection(HANDLE hub, DWORD port,
            PUSB_NODE_CONNECTION_INFORMATION_EX connection, DWORD& error,
            HANDLE cancellationEvent = nullptr)
        {
            if (!connection)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (IsCancellationRequested(cancellationEvent, error)) return false;
            ZeroMemory(connection, sizeof(*connection));
            connection->ConnectionIndex = port;
            DWORD returned = 0;
            if (!DeviceIoControl(hub, IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX,
                    connection, sizeof(*connection), connection, sizeof(*connection),
                    &returned, nullptr))
            {
                error = GetLastError();
                return false;
            }
            // DeviceAddress and CurrentConfigurationValue precede
            // ConnectionStatus in the SDK structure; require all fields used
            // by this snapshot before reading them.
            if (returned < offsetof(USB_NODE_CONNECTION_INFORMATION_EX,
                    ConnectionStatus) + sizeof(USB_CONNECTION_STATUS))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            return true;
        }

        static bool IsExpectedConnection(
            const USB_NODE_CONNECTION_INFORMATION_EX& connection, DWORD& error)
        {
            if (connection.ConnectionStatus != DeviceConnected ||
                connection.DeviceDescriptor.idVendor != 0x05AC ||
                connection.DeviceDescriptor.idProduct != 0x12AB)
            {
                error = ERROR_DEVICE_NOT_CONNECTED;
                return false;
            }
            return true;
        }

        static bool ReadDescriptor(HANDLE hub, DWORD port, UCHAR type, UCHAR index,
            size_t requested, std::vector<uint8_t>& output, DWORD& error,
            HANDLE cancellationEvent = nullptr)
        {
            output.clear();
            constexpr size_t header = offsetof(USB_DESCRIPTOR_REQUEST, Data);
            if (requested == 0 || requested > 0xffff)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (IsCancellationRequested(cancellationEvent, error)) return false;
            std::vector<uint8_t> bytes;
            try { bytes.resize(header + requested); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            auto* request = reinterpret_cast<PUSB_DESCRIPTOR_REQUEST>(bytes.data());
            request->ConnectionIndex = port;
            request->SetupPacket.bmRequest = 0x80;
            request->SetupPacket.bRequest = USB_REQUEST_GET_DESCRIPTOR;
            request->SetupPacket.wValue = static_cast<USHORT>((type << 8) | index);
            request->SetupPacket.wIndex = 0;
            request->SetupPacket.wLength = static_cast<USHORT>(requested);
            DWORD returned = 0;
            if (!DeviceIoControl(hub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
                    request, static_cast<DWORD>(bytes.size()), request,
                    static_cast<DWORD>(bytes.size()), &returned, nullptr))
            {
                error = GetLastError();
                return false;
            }
            if (returned < header + 2 || returned > bytes.size())
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            const size_t actual = returned - header;
            if (request->Data[0] < 2 || request->Data[0] > actual ||
                request->Data[1] != type)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            try { output.assign(request->Data, request->Data + actual); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            return true;
        }
    };

    struct WinUsbNcmInterfaceCandidate final
    {
        std::wstring Path;
        // Parent USB device instance ID (not the interface child ID).
        std::wstring DeviceInstanceId;
        GUID ContainerId{};
        UCHAR InterfaceNumber = 0;
    };

    inline bool TryGetAppleNcmInterfaceNumber(
        std::wstring_view interfaceInstanceId, UCHAR& interfaceNumber) noexcept
    {
        constexpr std::wstring_view prefix =
            L"USB\\VID_05AC&PID_12AB&MI_";
        interfaceNumber = 0;
        if (interfaceInstanceId.size() <= prefix.size() + 3 ||
            _wcsnicmp(interfaceInstanceId.data(), prefix.data(), prefix.size()) != 0 ||
            interfaceInstanceId[prefix.size() + 2] != L'\\')
            return false;
        const auto hex = [](wchar_t value) noexcept -> int
        {
            if (value >= L'0' && value <= L'9') return value - L'0';
            if (value >= L'a' && value <= L'f') return value - L'a' + 10;
            if (value >= L'A' && value <= L'F') return value - L'A' + 10;
            return -1;
        };
        const int high = hex(interfaceInstanceId[prefix.size()]);
        const int low = hex(interfaceInstanceId[prefix.size() + 1]);
        if (high < 0 || low < 0 || interfaceInstanceId.back() == L'\\')
            return false;
        interfaceNumber = static_cast<UCHAR>((high << 4) | low);
        return true;
    }

    struct WinUsbNcmJoinedFunctionCandidate final
    {
        WinUsbNcmInterfacePair Pair{};
        opensidecar::usb::NcmFunctionMetadata DescriptorMetadata{};
    };

    enum class WinUsbNcmCandidateJoinStatus : uint8_t
    {
        NoFunctionPathMatch = 0,
        IncompletePathMatch = 1,
        AmbiguousPathMatch = 2,
        DescriptorInterfaceOverlap = 3,
        ExactlyOnePathPerInterface = 4,
    };

    // Sanitized projection of one descriptor-derived function candidate.
    // It deliberately has no device/path/container/address or peer fields.
    struct WinUsbNcmFunctionCandidateStatus final
    {
        opensidecar::usb::NcmFunctionMetadata DescriptorMetadata{};
        uint32_t ControlPathMatchCount = 0;
        uint32_t DataPathMatchCount = 0;
        WinUsbNcmCandidateJoinStatus JoinStatus =
            WinUsbNcmCandidateJoinStatus::NoFunctionPathMatch;
    };

    // This is an inventory projection only. Selection is always unattempted;
    // no row is a route decision or permission to open a candidate path.
    struct WinUsbNcmCandidateInventoryStatus final
    {
        // True when every descriptor function in the supplied snapshots was
        // projected. This does not attest how the inputs were captured.
        bool Complete = false;
        bool SelectionAttempted = false;
        std::vector<WinUsbNcmFunctionCandidateStatus> Functions;
    };

    // Projects every parsed descriptor function independently. Unlike the
    // fail-closed session join below, a missing or duplicate interface path
    // affects only its row, so other function candidates remain visible.
    // This is pure over captured inputs: it sends no USB requests and opens no
    // paths. Parent/container matching is exact; path strings are never copied
    // into the result.
    inline bool SummarizeWinUsbNcmCandidateInventory(
        const std::vector<WinUsbNcmInterfaceCandidate>& interfaces,
        const std::vector<opensidecar::usb::NcmFunctionMetadata>& functions,
        std::wstring_view requiredParentInstanceId, const GUID& requiredContainerId,
        WinUsbNcmCandidateInventoryStatus& output, DWORD& error)
    {
        output = {};
        error = ERROR_SUCCESS;
        if (!IsAppleNcmParentInstanceId(requiredParentInstanceId))
        { error = ERROR_INVALID_PARAMETER; return false; }
        const GUID emptyContainer{};
        if (IsEqualGUID(requiredContainerId, emptyContainer))
        { error = ERROR_INVALID_DATA; return false; }

        for (const auto& candidate : interfaces)
        {
            if (candidate.Path.empty() ||
                !IsAppleNcmParentInstanceId(candidate.DeviceInstanceId))
            { error = ERROR_INVALID_DATA; return false; }
            const bool sameParent = CompareStringOrdinal(candidate.DeviceInstanceId.data(),
                    static_cast<int>(candidate.DeviceInstanceId.size()),
                    requiredParentInstanceId.data(),
                    static_cast<int>(requiredParentInstanceId.size()), TRUE) == CSTR_EQUAL;
            if (sameParent && (IsEqualGUID(candidate.ContainerId, emptyContainer) ||
                !IsEqualGUID(candidate.ContainerId, requiredContainerId)))
            { error = ERROR_INVALID_DATA; return false; }
        }

        try
        {
            output.Functions.reserve(functions.size());
            for (const auto& function : functions)
            {
                if (function.configurationValue != 5 ||
                    function.controlInterfaceNumber == function.dataInterfaceNumber)
                { output = {}; error = ERROR_INVALID_DATA; return false; }
                WinUsbNcmFunctionCandidateStatus row{};
                row.DescriptorMetadata = function;
                for (const auto& candidate : interfaces)
                {
                    if (CompareStringOrdinal(candidate.DeviceInstanceId.data(),
                            static_cast<int>(candidate.DeviceInstanceId.size()),
                            requiredParentInstanceId.data(),
                            static_cast<int>(requiredParentInstanceId.size()), TRUE) != CSTR_EQUAL ||
                        !IsEqualGUID(candidate.ContainerId, requiredContainerId))
                        continue;
                    if (candidate.InterfaceNumber == function.controlInterfaceNumber &&
                        row.ControlPathMatchCount != (std::numeric_limits<uint32_t>::max)())
                        ++row.ControlPathMatchCount;
                    if (candidate.InterfaceNumber == function.dataInterfaceNumber &&
                        row.DataPathMatchCount != (std::numeric_limits<uint32_t>::max)())
                        ++row.DataPathMatchCount;
                }

                bool descriptorInterfaceOverlap = false;
                for (const auto& other : functions)
                {
                    if (&other == &function) continue;
                    descriptorInterfaceOverlap |=
                        function.controlInterfaceNumber == other.controlInterfaceNumber ||
                        function.controlInterfaceNumber == other.dataInterfaceNumber ||
                        function.dataInterfaceNumber == other.controlInterfaceNumber ||
                        function.dataInterfaceNumber == other.dataInterfaceNumber;
                }

                if (descriptorInterfaceOverlap)
                    row.JoinStatus = WinUsbNcmCandidateJoinStatus::DescriptorInterfaceOverlap;
                else if (!row.ControlPathMatchCount && !row.DataPathMatchCount)
                    row.JoinStatus = WinUsbNcmCandidateJoinStatus::NoFunctionPathMatch;
                else if (row.ControlPathMatchCount > 1 || row.DataPathMatchCount > 1)
                    row.JoinStatus = WinUsbNcmCandidateJoinStatus::AmbiguousPathMatch;
                else if (row.ControlPathMatchCount != 1 || row.DataPathMatchCount != 1)
                    row.JoinStatus = WinUsbNcmCandidateJoinStatus::IncompletePathMatch;
                else
                    row.JoinStatus = WinUsbNcmCandidateJoinStatus::ExactlyOnePathPerInterface;
                output.Functions.push_back(row);
            }
        }
        catch (...)
        { output = {}; error = ERROR_NOT_ENOUGH_MEMORY; return false; }
        output.Complete = true;
        return true;
    }

    // Topology-only join. Does not open paths, apply NCM capability policy, or
    // choose which valid function Sidecar routes over.
    inline bool JoinWinUsbNcmInterfaceCandidates(
        const std::vector<WinUsbNcmInterfaceCandidate>& interfaces,
        const std::vector<opensidecar::usb::NcmFunctionMetadata>& functions,
        std::wstring_view requiredParentInstanceId, const GUID& requiredContainerId,
        std::vector<WinUsbNcmJoinedFunctionCandidate>& output, DWORD& error)
    {
        output.clear();
        error = ERROR_SUCCESS;
        if (!IsAppleNcmParentInstanceId(requiredParentInstanceId))
        {
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        const GUID emptyContainer{};
        if (IsEqualGUID(requiredContainerId, emptyContainer))
        { error = ERROR_INVALID_DATA; return false; }
        for (const auto& function : functions)
        {
            if (function.configurationValue != 5 ||
                function.controlInterfaceNumber == function.dataInterfaceNumber)
            {
                output.clear(); error = ERROR_INVALID_DATA; return false;
            }
            const WinUsbNcmInterfaceCandidate* control = nullptr;
            const WinUsbNcmInterfaceCandidate* data = nullptr;
            unsigned controls = 0, datas = 0;
            for (const auto& candidate : interfaces)
            {
                if (candidate.Path.empty() ||
                    !IsAppleNcmParentInstanceId(candidate.DeviceInstanceId))
                {
                    output.clear(); error = ERROR_INVALID_DATA; return false;
                }
                if (CompareStringOrdinal(candidate.DeviceInstanceId.data(),
                        static_cast<int>(candidate.DeviceInstanceId.size()),
                        requiredParentInstanceId.data(),
                        static_cast<int>(requiredParentInstanceId.size()), TRUE) != CSTR_EQUAL ||
                    !IsEqualGUID(candidate.ContainerId, requiredContainerId))
                    continue;
                if (candidate.InterfaceNumber == function.controlInterfaceNumber)
                { control = &candidate; ++controls; }
                if (candidate.InterfaceNumber == function.dataInterfaceNumber)
                { data = &candidate; ++datas; }
            }
            if (controls != 1 || datas != 1)
            {
                output.clear(); error = (controls > 1 || datas > 1)
                    ? ERROR_DUP_NAME : ERROR_NOT_FOUND;
                return false;
            }
            for (const auto& existing : output)
            {
                if (existing.Pair.ControlInterfaceNumber == function.controlInterfaceNumber ||
                    existing.Pair.ControlInterfaceNumber == function.dataInterfaceNumber ||
                    existing.Pair.DataInterfaceNumber == function.controlInterfaceNumber ||
                    existing.Pair.DataInterfaceNumber == function.dataInterfaceNumber)
                { output.clear(); error = ERROR_DUP_NAME; return false; }
            }
            WinUsbNcmJoinedFunctionCandidate joined{};
            try
            {
                joined.Pair.ControlPath = control->Path;
                joined.Pair.DataPath = data->Path;
                joined.Pair.DeviceInstanceId.assign(requiredParentInstanceId);
                joined.Pair.ContainerId = requiredContainerId;
                joined.Pair.ControlInterfaceNumber = function.controlInterfaceNumber;
                joined.Pair.DataInterfaceNumber = function.dataInterfaceNumber;
                joined.Pair.DescriptorMetadata = function;
                joined.DescriptorMetadata = function;
                output.push_back(std::move(joined));
            }
            catch (...)
            { output.clear(); error = ERROR_NOT_ENOUGH_MEMORY; return false; }
        }
        if (output.empty()) { error = ERROR_NOT_FOUND; return false; }
        return true;
    }

    inline bool IsAppleNcmParentInstanceId(std::wstring_view instanceId) noexcept
    {
        constexpr std::wstring_view prefix = L"USB\\VID_05AC&PID_12AB\\";
        if (instanceId.size() <= prefix.size() ||
            _wcsnicmp(instanceId.data(), prefix.data(), prefix.size()) != 0)
            return false;
        const size_t serialLength = instanceId.size() - prefix.size();
        if (serialLength < 16 || serialLength > 40) return false;
        for (const wchar_t value : instanceId.substr(prefix.size()))
        {
            const bool hex = (value >= L'0' && value <= L'9') ||
                (value >= L'a' && value <= L'f') || (value >= L'A' && value <= L'F');
            if (!hex && value != L'-') return false;
        }
        return true;
    }

    inline bool SelectWinUsbNcmInterfacePair(
        const std::vector<WinUsbNcmInterfaceCandidate>& candidates,
        UCHAR controlInterface, WinUsbNcmInterfacePair& output, DWORD& error,
        std::wstring_view requiredDeviceInstanceId = {})
    {
        output = {};
        error = ERROR_SUCCESS;
        UCHAR dataInterface = 0;
        if (!opensidecar::usb::GetMeasuredNcmDataInterface(
                controlInterface, dataInterface))
        {
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!requiredDeviceInstanceId.empty() &&
            !IsAppleNcmParentInstanceId(requiredDeviceInstanceId))
        {
            error = ERROR_INVALID_PARAMETER;
            return false;
        }

        const auto matchesRequiredDevice = [requiredDeviceInstanceId](
            const std::wstring& deviceInstanceId)
        {
            return requiredDeviceInstanceId.empty() ||
                CompareStringOrdinal(deviceInstanceId.data(),
                    static_cast<int>(deviceInstanceId.size()),
                    requiredDeviceInstanceId.data(),
                    static_cast<int>(requiredDeviceInstanceId.size()), TRUE) == CSTR_EQUAL;
        };
        unsigned pairCount = 0;
        for (const auto& control : candidates)
        {
            if (control.InterfaceNumber != controlInterface) continue;
            if (control.Path.empty() ||
                !IsAppleNcmParentInstanceId(control.DeviceInstanceId))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            if (!matchesRequiredDevice(control.DeviceInstanceId)) continue;

            unsigned controlCount = 0;
            unsigned dataCount = 0;
            const WinUsbNcmInterfaceCandidate* matchedData = nullptr;
            for (const auto& candidate : candidates)
            {
                if (!IsEqualGUID(control.ContainerId, candidate.ContainerId) ||
                    (candidate.InterfaceNumber != controlInterface &&
                        candidate.InterfaceNumber != dataInterface))
                    continue;
                if (candidate.Path.empty() ||
                    !IsAppleNcmParentInstanceId(candidate.DeviceInstanceId))
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (candidate.InterfaceNumber == controlInterface)
                    ++controlCount;
                else
                {
                    ++dataCount;
                    matchedData = &candidate;
                }
            }

            if (matchedData && !matchesRequiredDevice(matchedData->DeviceInstanceId))
                continue;
            if (matchedData && _wcsicmp(control.DeviceInstanceId.c_str(),
                    matchedData->DeviceInstanceId.c_str()) != 0)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            if (controlCount > 1 || dataCount > 1)
            {
                error = ERROR_DUP_NAME;
                return false;
            }
            if (controlCount != 1 || dataCount != 1) continue;

            ++pairCount;
            if (pairCount > 1)
            {
                output = {};
                error = ERROR_DUP_NAME;
                return false;
            }
            try
            {
                output.ControlPath = control.Path;
                output.DataPath = matchedData->Path;
                output.DeviceInstanceId = control.DeviceInstanceId;
                output.ContainerId = control.ContainerId;
                output.ControlInterfaceNumber = controlInterface;
                output.DataInterfaceNumber = dataInterface;
            }
            catch (const std::bad_alloc&)
            {
                output = {};
                error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            catch (...)
            {
                output = {};
                error = ERROR_GEN_FAILURE;
                return false;
            }
        }

        if (pairCount != 1)
        {
            output = {};
            error = pairCount == 0 ? ERROR_NOT_FOUND : ERROR_DUP_NAME;
            return false;
        }
        return true;
    }

    // Read-only discovery of one already-present, already-WinUSB-bound NCM
    // interface pair. SetupAPI ContainerId matching prevents paths from two
    // attached Apple devices from being combined into one session.
    class WinUsbNcmInterfaceDiscovery final
    {
    public:
        // Enumerates every registered Apple NCM GUID path with a parseable MI
        // number. The MI is inventory data only; role comes from CDC Union.
        // SetupAPI enumeration is a snapshot and is not atomic with ReadAll.
        static bool EnumerateForDevice(std::wstring_view requiredDeviceInstanceId,
            std::vector<WinUsbNcmInterfaceCandidate>& output, DWORD& error)
        {
            output.clear(); error = ERROR_SUCCESS;
            if (!IsAppleNcmParentInstanceId(requiredDeviceInstanceId))
            { error = ERROR_INVALID_PARAMETER; return false; }
            const DEVPROPKEY containerIdKey = {
                { 0x8C7ED206, 0x3F8A, 0x4827,
                    { 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C } }, 2 };
            const DEVPROPKEY parentIdKey = {
                { 0x4340A6C5, 0x93FA, 0x4706,
                    { 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7 } }, 8 };
            HDEVINFO devices = SetupDiGetClassDevsW(&WinUsbNcmDeviceInterfaceGuid,
                nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
            if (devices == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }
            DWORD enumerationError = ERROR_SUCCESS;
            for (DWORD index = 0;; ++index)
            {
                SP_DEVICE_INTERFACE_DATA interfaceData{};
                interfaceData.cbSize = sizeof(interfaceData);
                if (!SetupDiEnumDeviceInterfaces(devices, nullptr,
                        &WinUsbNcmDeviceInterfaceGuid, index, &interfaceData))
                { enumerationError = GetLastError(); break; }
                DWORD required = 0; SetLastError(ERROR_SUCCESS);
                (void)SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                    nullptr, 0, &required, nullptr);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required <
                        sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
                { enumerationError = GetLastError(); if (!enumerationError) enumerationError = ERROR_INVALID_DATA; break; }
                std::vector<BYTE> detailBytes;
                try { detailBytes.resize(required); }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
                auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(detailBytes.data());
                detail->cbSize = sizeof(*detail);
                SP_DEVINFO_DATA deviceInfo{}; deviceInfo.cbSize = sizeof(deviceInfo);
                if (!SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                        detail, required, nullptr, &deviceInfo))
                { enumerationError = GetLastError(); break; }
                DWORD chars = 0;
                (void)SetupDiGetDeviceInstanceIdW(devices, &deviceInfo, nullptr, 0, &chars);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || chars < 2)
                { enumerationError = GetLastError(); if (!enumerationError) enumerationError = ERROR_INVALID_DATA; break; }
                std::vector<wchar_t> childId;
                try { childId.resize(chars); }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
                if (!SetupDiGetDeviceInstanceIdW(devices, &deviceInfo, childId.data(), chars, nullptr))
                { enumerationError = GetLastError(); break; }
                constexpr std::wstring_view appleMiPrefix =
                    L"USB\\VID_05AC&PID_12AB&MI_";
                const std::wstring_view childInstanceId(childId.data());
                UCHAR interfaceNumber = 0;
                if (!TryGetAppleNcmInterfaceNumber(childInstanceId, interfaceNumber))
                {
                    if (childInstanceId.size() >= appleMiPrefix.size() &&
                        _wcsnicmp(childInstanceId.data(), appleMiPrefix.data(),
                            appleMiPrefix.size()) == 0)
                    { enumerationError = ERROR_INVALID_DATA; break; }
                    continue;
                }
                GUID container{}; DEVPROPTYPE type = 0; DWORD bytes = 0;
                if (!SetupDiGetDevicePropertyW(devices, &deviceInfo, &containerIdKey,
                        &type, reinterpret_cast<PBYTE>(&container), sizeof(container), &bytes, 0))
                { enumerationError = GetLastError(); break; }
                if (type != DEVPROP_TYPE_GUID || bytes != sizeof(container))
                { enumerationError = ERROR_INVALID_DATA; break; }
                wchar_t parent[512]{}; type = 0; bytes = 0;
                if (!SetupDiGetDevicePropertyW(devices, &deviceInfo, &parentIdKey,
                        &type, reinterpret_cast<PBYTE>(parent), sizeof(parent), &bytes, 0))
                { enumerationError = GetLastError(); break; }
                if (type != DEVPROP_TYPE_STRING || bytes < sizeof(wchar_t) * 2 ||
                    bytes > sizeof(parent) || bytes % sizeof(wchar_t) ||
                    parent[bytes / sizeof(wchar_t) - 1] != L'\0' ||
                    !IsAppleNcmParentInstanceId(parent))
                { enumerationError = ERROR_INVALID_DATA; break; }
                if (CompareStringOrdinal(parent, -1, requiredDeviceInstanceId.data(),
                        static_cast<int>(requiredDeviceInstanceId.size()), TRUE) != CSTR_EQUAL)
                    continue;
                try { output.push_back({ detail->DevicePath, parent, container, interfaceNumber }); }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
            }
            SetupDiDestroyDeviceInfoList(devices);
            if (enumerationError != ERROR_NO_MORE_ITEMS)
            { output.clear(); error = enumerationError; return false; }
            if (output.empty()) { error = ERROR_NOT_FOUND; return false; }
            return true;
        }

        // Orchestrates the separate read-only snapshots without opening a
        // function path. ReadAll uses standard parent-hub GET_DESCRIPTOR
        // requests. The two SetupAPI inventories must match exactly around
        // that read; this narrows, but cannot eliminate, device-state races.
        static bool DiscoverJoinedCandidatesForDevice(
            std::wstring_view requiredDeviceInstanceId,
            std::vector<WinUsbNcmJoinedFunctionCandidate>& output, DWORD& error,
            WinUsbNcmCandidateInventoryStatus* sanitizedStatus = nullptr)
        {
            output.clear(); error = ERROR_SUCCESS;
            if (sanitizedStatus) *sanitizedStatus = {};
            std::vector<WinUsbNcmInterfaceCandidate> before, after;
            if (!EnumerateForDevice(requiredDeviceInstanceId, before, error)) return false;
            const GUID container = before.front().ContainerId;
            const GUID emptyContainer{};
            if (IsEqualGUID(container, emptyContainer))
            { error = ERROR_INVALID_DATA; return false; }
            for (const auto& candidate : before)
            {
                if (!IsEqualGUID(candidate.ContainerId, container))
                { error = ERROR_DUP_NAME; return false; }
            }
            std::vector<opensidecar::usb::NcmFunctionMetadata> functions;
            if (!WinUsbNcmParentHubDescriptorReader::ReadAll(
                    requiredDeviceInstanceId, container, functions, error))
                return false;
            if (!EnumerateForDevice(requiredDeviceInstanceId, after, error)) return false;

            const auto order = [](const WinUsbNcmInterfaceCandidate& left,
                const WinUsbNcmInterfaceCandidate& right) noexcept
            {
                if (left.InterfaceNumber != right.InterfaceNumber)
                    return left.InterfaceNumber < right.InterfaceNumber;
                return CompareStringOrdinal(left.Path.data(),
                    static_cast<int>(left.Path.size()), right.Path.data(),
                    static_cast<int>(right.Path.size()), TRUE) == CSTR_LESS_THAN;
            };
            std::sort(before.begin(), before.end(), order);
            std::sort(after.begin(), after.end(), order);
            const auto duplicateEntry = [](const WinUsbNcmInterfaceCandidate& left,
                const WinUsbNcmInterfaceCandidate& right) noexcept
            {
                return left.InterfaceNumber == right.InterfaceNumber &&
                    CompareStringOrdinal(left.Path.data(), static_cast<int>(left.Path.size()),
                        right.Path.data(), static_cast<int>(right.Path.size()), TRUE) == CSTR_EQUAL &&
                    IsEqualGUID(left.ContainerId, right.ContainerId) &&
                    CompareStringOrdinal(left.DeviceInstanceId.data(),
                        static_cast<int>(left.DeviceInstanceId.size()),
                        right.DeviceInstanceId.data(), static_cast<int>(right.DeviceInstanceId.size()),
                        TRUE) == CSTR_EQUAL;
            };
            for (size_t index = 1; index < before.size(); ++index)
            {
                if (duplicateEntry(before[index - 1], before[index]))
                { error = ERROR_DUP_NAME; return false; }
            }
            for (size_t index = 1; index < after.size(); ++index)
            {
                if (duplicateEntry(after[index - 1], after[index]))
                { error = ERROR_DUP_NAME; return false; }
            }
            if (before.size() != after.size())
            { error = ERROR_DEVICE_NOT_CONNECTED; return false; }
            for (size_t index = 0; index < before.size(); ++index)
            {
                const auto& left = before[index];
                const auto& right = after[index];
                if (left.InterfaceNumber != right.InterfaceNumber ||
                    !IsEqualGUID(left.ContainerId, right.ContainerId) ||
                    CompareStringOrdinal(left.DeviceInstanceId.data(),
                        static_cast<int>(left.DeviceInstanceId.size()),
                        right.DeviceInstanceId.data(),
                        static_cast<int>(right.DeviceInstanceId.size()), TRUE) != CSTR_EQUAL ||
                    CompareStringOrdinal(left.Path.data(), static_cast<int>(left.Path.size()),
                        right.Path.data(), static_cast<int>(right.Path.size()), TRUE) != CSTR_EQUAL)
                { error = ERROR_DEVICE_NOT_CONNECTED; return false; }
            }
            if (sanitizedStatus && !SummarizeWinUsbNcmCandidateInventory(
                    after, functions, requiredDeviceInstanceId, container,
                    *sanitizedStatus, error))
                return false;
            if (!JoinWinUsbNcmInterfaceCandidates(after, functions,
                    requiredDeviceInstanceId, container, output, error))
            { output.clear(); return false; }
            return true;
        }

        static bool Discover(UCHAR controlInterface, WinUsbNcmInterfacePair& output,
            DWORD& error, std::wstring_view requiredDeviceInstanceId = {})
        {
            output = {};
            error = ERROR_SUCCESS;
            UCHAR dataInterface = 0;
            if (!opensidecar::usb::GetMeasuredNcmDataInterface(
                    controlInterface, dataInterface))
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (!requiredDeviceInstanceId.empty() &&
                !IsAppleNcmParentInstanceId(requiredDeviceInstanceId))
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }

            const DEVPROPKEY containerIdKey = {
                { 0x8C7ED206, 0x3F8A, 0x4827,
                    { 0xB3, 0xAB, 0xAE, 0x9E, 0x1F, 0xAE, 0xFC, 0x6C } }, 2 };
            const DEVPROPKEY parentIdKey = {
                { 0x4340A6C5, 0x93FA, 0x4706,
                    { 0x97, 0x2C, 0x7B, 0x64, 0x80, 0x08, 0xA5, 0xA7 } }, 8 };
            HDEVINFO devices = SetupDiGetClassDevsW(&WinUsbNcmDeviceInterfaceGuid,
                nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
            if (devices == INVALID_HANDLE_VALUE)
            {
                error = GetLastError();
                return false;
            }

            std::vector<WinUsbNcmInterfaceCandidate> candidates;
            DWORD enumerationError = ERROR_SUCCESS;
            const std::wstring controlPrefix = controlInterface == 2
                ? L"USB\\VID_05AC&PID_12AB&MI_02\\"
                : L"USB\\VID_05AC&PID_12AB&MI_04\\";
            const std::wstring dataPrefix = dataInterface == 3
                ? L"USB\\VID_05AC&PID_12AB&MI_03\\"
                : L"USB\\VID_05AC&PID_12AB&MI_05\\";

            for (DWORD index = 0;; ++index)
            {
                SP_DEVICE_INTERFACE_DATA interfaceData{};
                interfaceData.cbSize = sizeof(interfaceData);
                if (!SetupDiEnumDeviceInterfaces(devices, nullptr,
                        &WinUsbNcmDeviceInterfaceGuid, index, &interfaceData))
                {
                    enumerationError = GetLastError();
                    break;
                }

                DWORD required = 0;
                SetLastError(ERROR_SUCCESS);
                (void)SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                    nullptr, 0, &required, nullptr);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required <
                        sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
                {
                    enumerationError = GetLastError();
                    if (enumerationError == ERROR_SUCCESS)
                        enumerationError = ERROR_INVALID_DATA;
                    break;
                }

                std::vector<BYTE> detailBytes;
                try { detailBytes.resize(required); }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
                auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(
                    detailBytes.data());
                detail->cbSize = sizeof(*detail);
                SP_DEVINFO_DATA deviceInfo{};
                deviceInfo.cbSize = sizeof(deviceInfo);
                if (!SetupDiGetDeviceInterfaceDetailW(devices, &interfaceData,
                        detail, required, nullptr, &deviceInfo))
                {
                    enumerationError = GetLastError();
                    break;
                }

                DWORD instanceChars = 0;
                (void)SetupDiGetDeviceInstanceIdW(devices, &deviceInfo, nullptr,
                    0, &instanceChars);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || instanceChars < 2)
                {
                    enumerationError = GetLastError();
                    if (enumerationError == ERROR_SUCCESS)
                        enumerationError = ERROR_INVALID_DATA;
                    break;
                }
                std::vector<wchar_t> instanceId;
                try { instanceId.resize(instanceChars); }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
                if (!SetupDiGetDeviceInstanceIdW(devices, &deviceInfo,
                        instanceId.data(), instanceChars, nullptr))
                {
                    enumerationError = GetLastError();
                    break;
                }

                const std::wstring_view id(instanceId.data());
                const bool isControl = id.size() > controlPrefix.size() &&
                    _wcsnicmp(id.data(), controlPrefix.c_str(), controlPrefix.size()) == 0;
                const bool isData = id.size() > dataPrefix.size() &&
                    _wcsnicmp(id.data(), dataPrefix.c_str(), dataPrefix.size()) == 0;
                if (!isControl && !isData) continue;

                GUID container{};
                DEVPROPTYPE propertyType = 0;
                DWORD propertyBytes = 0;
                if (!SetupDiGetDevicePropertyW(devices, &deviceInfo,
                        &containerIdKey, &propertyType,
                        reinterpret_cast<PBYTE>(&container), sizeof(container),
                        &propertyBytes, 0))
                {
                    enumerationError = GetLastError();
                    break;
                }
                if (propertyType != DEVPROP_TYPE_GUID || propertyBytes != sizeof(container))
                {
                    enumerationError = ERROR_INVALID_DATA;
                    break;
                }

                wchar_t parentId[512]{};
                DEVPROPTYPE parentType = 0;
                DWORD parentBytes = 0;
                if (!SetupDiGetDevicePropertyW(devices, &deviceInfo, &parentIdKey,
                        &parentType, reinterpret_cast<PBYTE>(parentId),
                        static_cast<DWORD>(sizeof(parentId)), &parentBytes, 0))
                {
                    enumerationError = GetLastError();
                    break;
                }
                if (parentType != DEVPROP_TYPE_STRING || parentBytes < sizeof(wchar_t) * 2 ||
                    parentBytes > sizeof(parentId) || parentBytes % sizeof(wchar_t) != 0 ||
                    parentId[parentBytes / sizeof(wchar_t) - 1] != L'\0' ||
                    !IsAppleNcmParentInstanceId(parentId))
                {
                    enumerationError = ERROR_INVALID_DATA;
                    break;
                }
                if (!requiredDeviceInstanceId.empty() &&
                    CompareStringOrdinal(parentId, -1, requiredDeviceInstanceId.data(),
                        static_cast<int>(requiredDeviceInstanceId.size()), TRUE) != CSTR_EQUAL)
                    continue;
                try
                {
                    candidates.push_back({ detail->DevicePath, parentId, container,
                        static_cast<UCHAR>(isControl ? controlInterface : dataInterface) });
                }
                catch (...) { enumerationError = ERROR_NOT_ENOUGH_MEMORY; break; }
            }
            SetupDiDestroyDeviceInfoList(devices);
            if (enumerationError != ERROR_NO_MORE_ITEMS)
            {
                error = enumerationError;
                return false;
            }

            return SelectWinUsbNcmInterfacePair(candidates, controlInterface,
                output, error, requiredDeviceInstanceId);
        }

        static bool DiscoverForDevice(UCHAR controlInterface,
            std::wstring_view deviceInstanceId, WinUsbNcmInterfacePair& output,
            DWORD& error)
        {
            if (deviceInstanceId.empty())
            {
                output = {};
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            return Discover(controlInterface, output, error, deviceInstanceId);
        }
    };

    // One already-bound control/data interface pair exposed as the common NCM
    // channel. Opens and negotiates control before selecting data alt 1; Close
    // restores data alt 0 before releasing the control handle.
    class WinUsbNcmSession final : public NcmBulkChannel
    {
    public:
        WinUsbNcmSession() = default;
        ~WinUsbNcmSession() override { Close(); }
        WinUsbNcmSession(const WinUsbNcmSession&) = delete;
        WinUsbNcmSession& operator=(const WinUsbNcmSession&) = delete;

        bool OpenDiscovered(UCHAR controlInterface, uint16_t firstOutputSequence,
            DWORD& error)
        {
            Close();
            error = ERROR_SUCCESS;
            if (m_Bulk.LastRestoreError() != ERROR_SUCCESS)
            {
                error = m_Bulk.LastRestoreError();
                m_FailureStage = L"alternate-setting-restore-before-reopen";
                return false;
            }
            m_DeviceStateMayHaveChanged = false;
            WinUsbNcmInterfacePair pair{};
            if (!WinUsbNcmInterfaceDiscovery::Discover(controlInterface, pair, error))
            {
                m_FailureStage = L"interface-discovery";
                return false;
            }
            return OpenDiscoveredPair(std::move(pair), firstOutputSequence, error);
        }

        // Lets a persistent worker open the exact pair it validated before
        // issuing NCM control requests.
        bool OpenDiscoveredPair(WinUsbNcmInterfacePair pair,
            uint16_t firstOutputSequence, DWORD& error)
        {
            Close();
            m_DeviceStateMayHaveChanged = false;
            error = ERROR_SUCCESS;
            if (m_Bulk.LastRestoreError() != ERROR_SUCCESS)
            {
                error = m_Bulk.LastRestoreError();
                m_FailureStage = L"alternate-setting-restore-before-reopen";
                return false;
            }
            if (!IsSupportedNcmFunctionMetadata(pair.DescriptorMetadata) ||
                pair.DescriptorMetadata.controlInterfaceNumber !=
                    pair.ControlInterfaceNumber ||
                pair.DescriptorMetadata.dataInterfaceNumber !=
                    pair.DataInterfaceNumber ||
                pair.ControlPath.empty() || pair.DataPath.empty() ||
                !IsAppleNcmParentInstanceId(pair.DeviceInstanceId))
            {
                error = ERROR_INVALID_PARAMETER;
                m_FailureStage = L"discovered-pair-validation";
                return false;
            }

            const auto sameOrdinalPath = [](const std::wstring& left,
                const std::wstring& right) noexcept
            {
                return left.size() == right.size() &&
                    CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
                        right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
            };
            const auto sameMetadata = [](const auto& left, const auto& right) noexcept
            {
                return left.configurationValue == right.configurationValue &&
                    left.controlInterfaceNumber == right.controlInterfaceNumber &&
                    left.dataInterfaceNumber == right.dataInterfaceNumber &&
                    left.ncmCapabilities == right.ncmCapabilities &&
                    left.ncmVersion == right.ncmVersion &&
                    left.ethernetMaxSegment == right.ethernetMaxSegment;
            };
            const auto snapshotMatchesPair = [&](DWORD& snapshotError)
            {
                std::vector<WinUsbNcmJoinedFunctionCandidate> current;
                if (!WinUsbNcmInterfaceDiscovery::DiscoverJoinedCandidatesForDevice(
                        pair.DeviceInstanceId, current, snapshotError))
                    return false;
                if (current.size() != 1)
                { snapshotError = ERROR_DUP_NAME; return false; }
                const auto& observed = current.front().Pair;
                const bool matches =
                    sameOrdinalPath(pair.ControlPath, observed.ControlPath) &&
                    sameOrdinalPath(pair.DataPath, observed.DataPath) &&
                    sameOrdinalPath(pair.DeviceInstanceId, observed.DeviceInstanceId) &&
                    IsEqualGUID(pair.ContainerId, observed.ContainerId) &&
                    pair.ControlInterfaceNumber == observed.ControlInterfaceNumber &&
                    pair.DataInterfaceNumber == observed.DataInterfaceNumber &&
                    sameMetadata(pair.DescriptorMetadata, observed.DescriptorMetadata);
                if (!matches) snapshotError = ERROR_DEVICE_NOT_CONNECTED;
                return matches;
            };

            // Re-derive the complete current CDC Union-to-PDO join after the
            // manager snapshot, and require a unique function and exact pair.
            m_FailureStage = L"discovered-union-pair-revalidation";
            if (!snapshotMatchesPair(error)) return false;

            // Repeat the full descriptor/PnP join immediately before opening
            // either PDO; a detach can still race after this check.
            m_FailureStage = L"post-descriptor-union-pair-revalidation";
            if (!snapshotMatchesPair(error)) return false;

            WinUsbNcmControlConfig control{};
            control.ControlInterfacePath = std::move(pair.ControlPath);
            control.ExpectedControlInterfaceNumber = pair.ControlInterfaceNumber;
            control.DescriptorMetadata = pair.DescriptorMetadata;
            if (!OpenPaths(control, std::move(pair.DataPath), firstOutputSequence, error))
                return false;
            m_DeviceInstanceId = std::move(pair.DeviceInstanceId);
            m_BindingMetadata = pair.DescriptorMetadata;
            m_BindingMetadataValid = true;
            return true;
        }

    public:
        void Close() noexcept
        {
            m_Bulk.Close();
            const DWORD restoreError = m_Bulk.LastRestoreError();
            m_Control.Close();
            m_DeviceInstanceId.clear();
            m_BindingMetadata = {};
            m_BindingMetadataValid = false;
            m_LastNotificationDrain = {};
            m_NotificationDrainError = ERROR_SUCCESS;
            m_FailureStage = restoreError == ERROR_SUCCESS
                ? L"" : L"alternate-setting-restore-on-close";
        }

        bool IsOpen() const noexcept override { return m_Bulk.IsOpen(); }
        const NcmNtb16Limits& InputLimits() const noexcept override
        { return m_Bulk.InputLimits(); }
        const NcmNtb16Limits& OutputLimits() const noexcept override
        { return m_Bulk.OutputLimits(); }
        uint16_t NextOutputSequence() const noexcept override
        { return m_Bulk.NextOutputSequence(); }
        bool ReadTransfer(DWORD timeoutMs, NcmBulkReadResult& result,
            DWORD& error) override
        { return m_Bulk.ReadTransfer(timeoutMs, result, error); }
        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) override
        { return m_Bulk.WriteNtb(bytes, size, error); }
        const wchar_t* FailureStage() const noexcept { return m_FailureStage; }
        const std::wstring& DeviceInstanceId() const noexcept { return m_DeviceInstanceId; }
        bool ReadValidatedBindingMetadata(
            opensidecar::usb::NcmFunctionMetadata& output) const noexcept
        {
            output = {};
            if (!m_BindingMetadataValid || !IsOpen()) return false;
            output = m_BindingMetadata;
            return true;
        }
        bool DeviceStateMayHaveChanged() const noexcept
        { return m_DeviceStateMayHaveChanged; }
        DWORD LastRestoreError() const noexcept { return m_Bulk.LastRestoreError(); }
        const NcmNotificationDrainResult& LastNotificationDrain() const noexcept
        { return m_LastNotificationDrain; }
        DWORD NotificationDrainError() const noexcept { return m_NotificationDrainError; }

    private:
        bool OpenPaths(const WinUsbNcmControlConfig& control,
            std::wstring dataPath, uint16_t firstOutputSequence, DWORD& error)
        {
            Close();
            error = ERROR_SUCCESS;
            if (m_Bulk.LastRestoreError() != ERROR_SUCCESS)
            {
                error = m_Bulk.LastRestoreError();
                m_FailureStage = L"alternate-setting-restore-before-reopen";
                return false;
            }
            if (dataPath.empty())
            {
                error = ERROR_INVALID_PARAMETER;
                m_FailureStage = L"argument-validation";
                return false;
            }
            if (!m_Control.Open(control, error))
            {
                m_FailureStage = m_Control.FailureStage();
                return false;
            }
            WinUsbNcmNegotiatedParameters negotiated{};
            if (!m_Control.Negotiate(negotiated, error))
            {
                m_FailureStage = m_Control.FailureStage();
                m_DeviceStateMayHaveChanged = m_Control.DeviceStateMayHaveChanged();
                m_Control.Close();
                return false;
            }
            m_DeviceStateMayHaveChanged = m_Control.DeviceStateMayHaveChanged();

            WinUsbNcmBulkChannelConfig bulk{};
            bulk.DataInterfacePath = std::move(dataPath);
            bulk.Input = negotiated.Input;
            bulk.Output = negotiated.Output;
            bulk.ExpectedDataInterfaceNumber = negotiated.DataInterfaceNumber;
            bulk.FirstOutputSequence = firstOutputSequence;
            if (!m_Bulk.Open(bulk, error))
            {
                m_FailureStage = m_Bulk.FailureStage();
                m_Bulk.Close();
                m_Control.Close();
                return false;
            }

            // The data-interface alt setting is now selected; the Apple NCM
            // gadget appears to withhold link-up (and stall the first bulk
            // writes) until the host reads its interrupt-IN connection
            // notification. Consume it now, before any WriteNtb. Best-effort:
            // a drain failure is recorded but does not fail the open, since the
            // link may still come up (e.g. the endpoint-free variant).
            DWORD drainError = ERROR_SUCCESS;
            if (m_Control.DrainNotifications(300, m_LastNotificationDrain, drainError))
                m_NotificationDrainError = ERROR_SUCCESS;
            else
                m_NotificationDrainError = drainError;

            m_FailureStage = L"";
            return true;
        }

        WinUsbNcmControlNegotiator m_Control;
        WinUsbNcmBulkChannel m_Bulk;
        std::wstring m_DeviceInstanceId;
        opensidecar::usb::NcmFunctionMetadata m_BindingMetadata{};
        bool m_BindingMetadataValid = false;
        bool m_DeviceStateMayHaveChanged = false;
        NcmNotificationDrainResult m_LastNotificationDrain{};
        DWORD m_NotificationDrainError = ERROR_SUCCESS;
        const wchar_t* m_FailureStage = L"";
    };
}
