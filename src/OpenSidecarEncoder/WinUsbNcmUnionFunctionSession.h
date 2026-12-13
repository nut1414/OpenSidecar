#pragma once

// Additive adapter for a single WinUSB PDO representing one CDC-NCM Union
// function. This does not discover or create that PDO and does not select a
// USB configuration or change the device's mode.
#include "WinUsbNcmBulkChannel.h"

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    struct WinUsbNcmUnionFunctionSessionConfig final
    {
        // Exactly one grouped function-interface path. The default WinUSB
        // handle must report ExpectedControlInterfaceNumber; the validated
        // CDC Union relation must name ExpectedDataInterfaceNumber.
        std::wstring FunctionInterfacePath;
        // The caller supplies the current in-memory attachment scope. Open
        // resolves FunctionInterfacePath through SetupAPI and requires its
        // parent and ContainerId to match these values before CreateFile.
        // These values are never retained by the session or emitted.
        std::wstring ExpectedParentInstanceId;
        GUID ExpectedContainerId{};
        UCHAR ExpectedControlInterfaceNumber = 0;
        UCHAR ExpectedDataInterfaceNumber = 0;
        UCHAR DataAlternateSetting = 1;
        uint16_t FirstOutputSequence = 0;
    };

    // Descriptor-only evidence for a candidate grouped function PDO. These
    // values describe what this WinUSB path exposed during one inspection;
    // they do not establish a CDC Union edge on another path or a working NCM
    // transport.
    struct WinUsbNcmUnionFunctionInspection final
    {
        UCHAR ConfigurationValue = 0;
        UCHAR ControlInterfaceNumber = 0;
        UCHAR DataInterfaceNumber = 0;
        UCHAR NcmControlInterfaceNumber = 0;
        UCHAR NcmCapabilities = 0;
        USHORT NcmVersion = 0;
        USHORT EthernetMaxSegment = 0;
        UCHAR DataAssociatedInterfaceIndex = 0;
        UCHAR DataAlternateZeroEndpointCount = 0;
        UCHAR DataAlternateOneEndpointCount = 0;
    };

    // A one-file/one-default-handle NCM session with one associated data
    // interface handle. The owning worker must cancel and join all transfer
    // callers before Close, as it does for WinUsbNcmBulkChannel.
    class WinUsbNcmUnionFunctionSession final : public NcmBulkChannel
    {
    public:
        WinUsbNcmUnionFunctionSession() = default;
        ~WinUsbNcmUnionFunctionSession() override { Close(); }
        WinUsbNcmUnionFunctionSession(const WinUsbNcmUnionFunctionSession&) = delete;
        WinUsbNcmUnionFunctionSession& operator=(
            const WinUsbNcmUnionFunctionSession&) = delete;

        // Inspect a candidate without issuing NCM class requests or changing
        // alternate settings. WinUsb_Initialize can reset WinUSB interface
        // policy defaults, so this is not a passive query; use only in an
        // approved diagnostic window with a closed, single-owner instance.
        // A descriptor-visible candidate is not assumed to be transport-ready.
        bool InspectCandidate(const WinUsbNcmUnionFunctionSessionConfig& config,
            WinUsbNcmUnionFunctionInspection& inspection, DWORD& error)
        {
            inspection = {};
            error = ERROR_SUCCESS;
            if (m_File != INVALID_HANDLE_VALUE || m_DefaultInterface ||
                m_DataInterface || m_DataAlternateMayBeNonzero ||
                m_LastRestoreError != ERROR_SUCCESS)
            {
                error = ERROR_BUSY;
                m_FailureStage = L"inspection-requires-closed-session";
                return false;
            }

            m_FailureStage = L"";
            m_LastError = ERROR_SUCCESS;
            m_DeviceStateMayHaveChanged = false;
            m_DataAssociatedInterfaceIndex = 0;

            m_FailureStage = L"inspection-argument-validation";
            if (config.FunctionInterfacePath.empty() ||
                config.ExpectedParentInstanceId.empty() ||
                !IsAppleNcmParentInstanceId(config.ExpectedParentInstanceId) ||
                IsZeroGuid(config.ExpectedContainerId) ||
                config.DataAlternateSetting != 1 ||
                config.ExpectedControlInterfaceNumber ==
                    config.ExpectedDataInterfaceNumber)
                return Fail(L"inspection-argument-validation",
                    ERROR_INVALID_PARAMETER, error);

            m_FailureStage = L"inspection-function-path-scope-validation";
            if (!ValidateFunctionPathScope(config.FunctionInterfacePath,
                    config.ExpectedParentInstanceId, config.ExpectedContainerId, error))
                return Fail(L"inspection-function-path-scope-validation", error, error);

            m_FailureStage = L"inspection-function-interface-open";
            m_File = CreateFileW(config.FunctionInterfacePath.c_str(),
                GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr);
            if (m_File == INVALID_HANDLE_VALUE)
                return Fail(L"inspection-function-interface-open", GetLastError(), error);

            m_FailureStage = L"inspection-winusb-initialize";
            if (!WinUsb_Initialize(m_File, &m_DefaultInterface))
                return Fail(L"inspection-winusb-initialize", GetLastError(), error);

            USB_DEVICE_DESCRIPTOR device{};
            ULONG descriptorBytes = 0;
            m_FailureStage = L"inspection-device-descriptor-validation";
            if (!WinUsb_GetDescriptor(m_DefaultInterface,
                    USB_DEVICE_DESCRIPTOR_TYPE, 0, 0,
                    reinterpret_cast<PUCHAR>(&device), sizeof(device),
                    &descriptorBytes))
                return Fail(L"inspection-device-descriptor-validation",
                    GetLastError(), error);
            if (descriptorBytes != sizeof(device) || device.idVendor != 0x05AC ||
                device.idProduct != 0x12AB || device.bNumConfigurations == 0)
                return Fail(L"inspection-device-descriptor-validation",
                    ERROR_INVALID_DATA, error);

            USB_INTERFACE_DESCRIPTOR control{};
            m_FailureStage = L"inspection-default-control-interface-validation";
            if (!WinUsb_QueryInterfaceSettings(m_DefaultInterface, 0, &control))
                return Fail(L"inspection-default-control-interface-validation",
                    GetLastError(), error);
            if (control.bInterfaceNumber != config.ExpectedControlInterfaceNumber ||
                control.bAlternateSetting != 0 || control.bInterfaceClass != 0x02 ||
                control.bInterfaceSubClass != 0x0D || control.bInterfaceProtocol != 0)
                return Fail(L"inspection-default-control-interface-validation",
                    ERROR_INVALID_DATA, error);

            opensidecar::usb::NcmFunctionPlan functionPlan{};
            m_FailureStage = L"inspection-union-function-descriptor-validation";
            if (!ReadAndValidateFunctionDescriptor(device.bNumConfigurations,
                    config.ExpectedControlInterfaceNumber,
                    config.ExpectedDataInterfaceNumber, functionPlan, error))
                return Fail(L"inspection-union-function-descriptor-validation",
                    error, error);

            USB_INTERFACE_DESCRIPTOR dataAltZero{};
            USB_INTERFACE_DESCRIPTOR dataAltOne{};
            if (!AcquireAndValidateAssociatedDataInterface(
                    config.ExpectedDataInterfaceNumber, dataAltZero, dataAltOne, error))
                return Fail(m_FailureStage, error, error);

            inspection.ConfigurationValue = 5;
            inspection.ControlInterfaceNumber = config.ExpectedControlInterfaceNumber;
            inspection.DataInterfaceNumber = functionPlan.dataInterfaceNumber;
            inspection.NcmControlInterfaceNumber = functionPlan.controlInterfaceNumber;
            inspection.NcmCapabilities = functionPlan.ncmCapabilities;
            inspection.NcmVersion = 0x0100;
            inspection.EthernetMaxSegment = functionPlan.maxSegment;
            inspection.DataAssociatedInterfaceIndex = m_DataAssociatedInterfaceIndex;
            inspection.DataAlternateZeroEndpointCount = dataAltZero.bNumEndpoints;
            inspection.DataAlternateOneEndpointCount = dataAltOne.bNumEndpoints;

            // No class request or alternate-setting change was submitted.
            // WinUsb_Initialize may reset host-side interface policies.
            ReleaseHandles();
            m_FailureStage = L"";
            m_LastError = ERROR_SUCCESS;
            m_DeviceStateMayHaveChanged = false;
            error = ERROR_SUCCESS;
            return true;
        }

        bool Open(const WinUsbNcmUnionFunctionSessionConfig& config, DWORD& error)
        {
            // Release an earlier session first. A failed alt-0 restoration
            // prevents reusing this object for a fresh open.
            ReleaseHandles();
            error = ERROR_SUCCESS;
            if (m_LastRestoreError != ERROR_SUCCESS)
            {
                BeginFailure(L"alternate-setting-restore-before-open",
                    m_LastRestoreError);
                error = m_LastRestoreError;
                return false;
            }

            m_FailureStage = L"";
            m_LastError = ERROR_SUCCESS;
            m_DeviceStateMayHaveChanged = false;
            m_LastRestoreError = ERROR_SUCCESS;
            m_InputLimits = {};
            m_OutputLimits = {};
            m_OutputSequencer.Reset();
            m_BindingMetadata = {};
            m_BindingMetadataValid = false;

            m_FailureStage = L"argument-validation";
            if (config.FunctionInterfacePath.empty() ||
                config.ExpectedParentInstanceId.empty() ||
                !IsAppleNcmParentInstanceId(config.ExpectedParentInstanceId) ||
                IsZeroGuid(config.ExpectedContainerId) ||
                config.DataAlternateSetting != 1 ||
                config.ExpectedControlInterfaceNumber ==
                    config.ExpectedDataInterfaceNumber)
            {
                return Fail(L"argument-validation", ERROR_INVALID_PARAMETER, error);
            }

            m_FailureStage = L"function-path-scope-validation";
            if (!ValidateFunctionPathScope(config.FunctionInterfacePath,
                    config.ExpectedParentInstanceId, config.ExpectedContainerId, error))
                return Fail(L"function-path-scope-validation", error, error);

            m_FailureStage = L"function-interface-open";
            m_File = CreateFileW(config.FunctionInterfacePath.c_str(),
                GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OVERLAPPED, nullptr);
            if (m_File == INVALID_HANDLE_VALUE)
                return Fail(L"function-interface-open", GetLastError(), error);

            m_FailureStage = L"winusb-initialize";
            if (!WinUsb_Initialize(m_File, &m_DefaultInterface))
                return Fail(L"winusb-initialize", GetLastError(), error);

            USB_DEVICE_DESCRIPTOR device{};
            ULONG descriptorBytes = 0;
            m_FailureStage = L"device-descriptor-validation";
            if (!WinUsb_GetDescriptor(m_DefaultInterface,
                    USB_DEVICE_DESCRIPTOR_TYPE, 0, 0,
                    reinterpret_cast<PUCHAR>(&device), sizeof(device),
                    &descriptorBytes))
                return Fail(L"device-descriptor-validation", GetLastError(), error);
            if (descriptorBytes != sizeof(device) || device.idVendor != 0x05AC ||
                device.idProduct != 0x12AB || device.bNumConfigurations == 0)
                return Fail(L"device-descriptor-validation", ERROR_INVALID_DATA, error);

            USB_INTERFACE_DESCRIPTOR control{};
            m_FailureStage = L"default-control-interface-validation";
            if (!WinUsb_QueryInterfaceSettings(m_DefaultInterface, 0, &control))
                return Fail(L"default-control-interface-validation", GetLastError(), error);
            if (control.bInterfaceNumber != config.ExpectedControlInterfaceNumber ||
                control.bAlternateSetting != 0 || control.bInterfaceClass != 0x02 ||
                control.bInterfaceSubClass != 0x0D || control.bInterfaceProtocol != 0)
                return Fail(L"default-control-interface-validation",
                    ERROR_INVALID_DATA, error);

            opensidecar::usb::NcmFunctionPlan functionPlan{};
            m_FailureStage = L"union-function-descriptor-validation";
            if (!ReadAndValidateFunctionDescriptor(device.bNumConfigurations,
                    config.ExpectedControlInterfaceNumber,
                    config.ExpectedDataInterfaceNumber, functionPlan, error))
                return Fail(L"union-function-descriptor-validation", error, error);

            USB_INTERFACE_DESCRIPTOR dataAltZero{};
            USB_INTERFACE_DESCRIPTOR dataAltOne{};
            if (!AcquireAndValidateAssociatedDataInterface(
                    config.ExpectedDataInterfaceNumber, dataAltZero, dataAltOne, error))
                return Fail(m_FailureStage, error, error);

            WinUsbNcmNegotiatedParameters negotiated{};
            m_FailureStage = L"ncm-control-negotiation";
            const bool negotiatedOk = WinUsbNcmControlNegotiator::NegotiateRequests(
                config.ExpectedControlInterfaceNumber,
                functionPlan.ncmCapabilities,
                config.ExpectedDataInterfaceNumber,
                functionPlan.maxSegment,
                [this, config](const WINUSB_SETUP_PACKET& setup, PUCHAR data,
                    ULONG& transferred, DWORD& transferError)
                {
                    transferred = 0;
                    if (!m_DefaultInterface ||
                        setup.Index != config.ExpectedControlInterfaceNumber)
                    {
                        transferError = ERROR_INVALID_PARAMETER;
                        return false;
                    }
                    if (!WinUsb_ControlTransfer(m_DefaultInterface, setup, data,
                            setup.Length, &transferred, nullptr))
                    {
                        transferError = GetLastError();
                        return false;
                    }
                    transferError = ERROR_SUCCESS;
                    return true;
                }, negotiated, m_DeviceStateMayHaveChanged,
                m_FailureStage, error);
            if (!negotiatedOk)
                return Fail(m_FailureStage, error, error);

            if (negotiated.ControlInterfaceNumber != config.ExpectedControlInterfaceNumber ||
                negotiated.DataInterfaceNumber != config.ExpectedDataInterfaceNumber)
                return Fail(L"negotiated-interface-correlation",
                    ERROR_INVALID_DATA, error);

            // Set the flag before submission: even a failed call may have
            // reached the device and requires a best-effort alt-0 restore.
            m_DeviceStateMayHaveChanged = true;
            m_DataAlternateMayBeNonzero = true;
            m_FailureStage = L"data-alternate-setting-select";
            if (!WinUsb_SetCurrentAlternateSetting(m_DataInterface,
                    config.DataAlternateSetting))
                return Fail(L"data-alternate-setting-select", GetLastError(), error);

            UCHAR inputPipe = 0;
            UCHAR outputPipe = 0;
            USHORT inputPacketSize = 0;
            USHORT outputPacketSize = 0;
            m_FailureStage = L"data-bulk-endpoint-validation";
            if (!WinUsbNcmBulkChannel::SelectBulkPipes(m_DataInterface,
                    config.DataAlternateSetting, dataAltOne.bNumEndpoints,
                    inputPipe, outputPipe, inputPacketSize, outputPacketSize, error))
            {
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return Fail(L"data-bulk-endpoint-validation", error, error);
            }
            if (inputPacketSize == 0 || outputPacketSize == 0 ||
                negotiated.Input.MaxSize % inputPacketSize != 0)
                return Fail(L"data-bulk-endpoint-limits", ERROR_INVALID_DATA, error);

            m_InputPipe = inputPipe;
            m_OutputPipe = outputPipe;
            m_InputPacketSize = inputPacketSize;
            m_OutputPacketSize = outputPacketSize;
            m_InputLimits = negotiated.Input;
            m_OutputLimits = negotiated.Output;
            m_OutputSequencer.Reset(config.FirstOutputSequence);
            m_BindingMetadata = {
                5,
                functionPlan.controlInterfaceNumber,
                functionPlan.dataInterfaceNumber,
                functionPlan.ncmCapabilities,
                0x0100,
                functionPlan.maxSegment };
            m_BindingMetadataValid = true;
            m_FailureStage = L"";
            m_LastError = ERROR_SUCCESS;
            error = ERROR_SUCCESS;
            return true;
        }

        void Close() noexcept
        {
            ReleaseHandles();
            if (m_LastRestoreError != ERROR_SUCCESS && m_FailureStage[0] == L'\0')
            {
                m_FailureStage = L"alternate-setting-restore-on-close";
                m_LastError = m_LastRestoreError;
            }
            m_InputPipe = m_OutputPipe = 0;
            m_InputPacketSize = m_OutputPacketSize = 0;
            m_InputLimits = {};
            m_OutputLimits = {};
            m_OutputSequencer.Reset();
            m_BindingMetadata = {};
            m_BindingMetadataValid = false;
        }

        bool IsOpen() const noexcept override
        {
            return m_File != INVALID_HANDLE_VALUE && m_DefaultInterface &&
                m_DataInterface && m_InputPipe != 0 && m_OutputPipe != 0;
        }
        const NcmNtb16Limits& InputLimits() const noexcept override
        { return m_InputLimits; }
        const NcmNtb16Limits& OutputLimits() const noexcept override
        { return m_OutputLimits; }
        uint16_t NextOutputSequence() const noexcept override
        { return m_OutputSequencer.NextSequence(); }

        const wchar_t* FailureStage() const noexcept { return m_FailureStage; }
        DWORD LastError() const noexcept { return m_LastError; }
        DWORD LastRestoreError() const noexcept { return m_LastRestoreError; }
        bool DeviceStateMayHaveChanged() const noexcept
        { return m_DeviceStateMayHaveChanged; }
        bool ReadValidatedBindingMetadata(
            opensidecar::usb::NcmFunctionMetadata& output) const noexcept
        {
            output = {};
            if (!m_BindingMetadataValid || !IsOpen()) return false;
            output = m_BindingMetadata;
            return true;
        }
        UCHAR DataAssociatedInterfaceIndex() const noexcept
        { return m_DataAssociatedInterfaceIndex; }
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
            if (!WinUsb_ReadPipe(m_DataInterface, m_InputPipe,
                    result.Bytes.data(), static_cast<ULONG>(result.Bytes.size()),
                    &transferred, nullptr))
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
                m_OutputLimits, [this, &error](uint8_t* output, size_t outputSize)
                {
                    constexpr DWORD timeoutMs = 3000;
                    if (!SetTransferTimeout(m_OutputPipe, timeoutMs, error))
                        return false;
                    ULONG transferred = 0;
                    if (!WinUsb_WritePipe(m_DataInterface, m_OutputPipe, output,
                            static_cast<ULONG>(outputSize), &transferred, nullptr))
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

    private:
        static DWORD NormalizeApiError(DWORD error) noexcept
        { return error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error; }

        static bool IsZeroGuid(const GUID& value) noexcept
        {
            return value.Data1 == 0 && value.Data2 == 0 && value.Data3 == 0 &&
                value.Data4[0] == 0 && value.Data4[1] == 0 &&
                value.Data4[2] == 0 && value.Data4[3] == 0 &&
                value.Data4[4] == 0 && value.Data4[5] == 0 &&
                value.Data4[6] == 0 && value.Data4[7] == 0;
        }

        static bool ValidateFunctionPathScope(std::wstring_view functionPath,
            const std::wstring& expectedParent, const GUID& expectedContainer,
            DWORD& error)
        {
            error = ERROR_SUCCESS;
            if (functionPath.empty() || expectedParent.empty() ||
                !IsAppleNcmParentInstanceId(expectedParent) ||
                IsZeroGuid(expectedContainer))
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

            bool found = false;
            DWORD enumerationError = ERROR_SUCCESS;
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

                if (CompareStringOrdinal(detail->DevicePath, -1,
                        functionPath.data(), static_cast<int>(functionPath.size()),
                        TRUE) != CSTR_EQUAL)
                    continue;

                // A duplicate path in the expected interface class is
                // ambiguous and must not be opened.
                if (found)
                {
                    enumerationError = ERROR_DUP_NAME;
                    break;
                }
                found = true;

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
                if (propertyType != DEVPROP_TYPE_GUID ||
                    propertyBytes != sizeof(container) ||
                    !IsEqualGUID(container, expectedContainer))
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
                if (parentType != DEVPROP_TYPE_STRING ||
                    parentBytes < sizeof(wchar_t) * 2 || parentBytes > sizeof(parentId) ||
                    parentBytes % sizeof(wchar_t) != 0 ||
                    parentId[parentBytes / sizeof(wchar_t) - 1] != L'\0' ||
                    !IsAppleNcmParentInstanceId(parentId) ||
                    CompareStringOrdinal(parentId, -1, expectedParent.c_str(), -1,
                        TRUE) != CSTR_EQUAL)
                {
                    enumerationError = ERROR_INVALID_DATA;
                    break;
                }
            }

            SetupDiDestroyDeviceInfoList(devices);
            if (enumerationError != ERROR_NO_MORE_ITEMS)
            {
                error = NormalizeApiError(enumerationError);
                return false;
            }
            if (!found)
            {
                error = ERROR_NOT_FOUND;
                return false;
            }
            return true;
        }

        bool ReadAndValidateFunctionDescriptor(UCHAR configurationCount,
            UCHAR controlInterface, UCHAR dataInterface,
            opensidecar::usb::NcmFunctionPlan& plan, DWORD& error)
        {
            plan = {};
            error = ERROR_SUCCESS;
            if (!m_DefaultInterface || configurationCount == 0)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            // WinUSB documents only the first configuration. Accepting a
            // function-specific projection here is a candidate compatibility
            // path only: WinUsb_GetDescriptor does not document the partial
            // projection that USBCCGP documents for WDM descriptor URBs.
            // Do not treat this parser branch as evidence that a callback-
            // created function PDO exposes this shape.
            USB_CONFIGURATION_DESCRIPTOR header{};
            ULONG transferred = 0;
            if (!WinUsb_GetDescriptor(m_DefaultInterface,
                    USB_CONFIGURATION_DESCRIPTOR_TYPE, 0, 0,
                    reinterpret_cast<PUCHAR>(&header), sizeof(header), &transferred))
            {
                error = GetLastError();
                return false;
            }
            if (transferred != sizeof(header) || header.bLength != sizeof(header) ||
                header.bDescriptorType != USB_CONFIGURATION_DESCRIPTOR_TYPE ||
                header.bConfigurationValue != 5 || header.wTotalLength < sizeof(header) ||
                header.wTotalLength > 4096)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            std::vector<uint8_t> descriptor;
            try { descriptor.resize(header.wTotalLength); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            transferred = 0;
            if (!WinUsb_GetDescriptor(m_DefaultInterface,
                    USB_CONFIGURATION_DESCRIPTOR_TYPE, 0, 0, descriptor.data(),
                    static_cast<ULONG>(descriptor.size()), &transferred))
            {
                error = GetLastError();
                return false;
            }
            if (transferred != descriptor.size())
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            if (descriptor.size() < sizeof(USB_CONFIGURATION_DESCRIPTOR) ||
                descriptor[1] != USB_CONFIGURATION_DESCRIPTOR_TYPE ||
                descriptor[5] != 5)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }

            if (descriptor[4] == 6)
            {
                // A complete configuration contains the authoritative CDC
                // Union relations. Derive the requested function's data MI
                // from that descriptor, then require it to match the caller's
                // attachment-scoped candidate before any NCM request is sent.
                opensidecar::usb::CdcUnionParseWorkspace workspace{};
                opensidecar::usb::CdcUnionConfiguration parsed{};
                opensidecar::usb::NcmFunctionMetadata metadata{};
                if (!opensidecar::usb::ParseCdcUnionConfiguration(
                        descriptor.data(), descriptor.size(), workspace, parsed) ||
                    !opensidecar::usb::GetNcmFunctionMetadata(
                        parsed, controlInterface, metadata) ||
                    metadata.configurationValue != 5 ||
                    metadata.controlInterfaceNumber != controlInterface ||
                    metadata.dataInterfaceNumber != dataInterface ||
                    metadata.ncmVersion != 0x0100 ||
                    metadata.ethernetMaxSegment < 1514)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                plan.controlInterfaceNumber = controlInterface;
                plan.dataInterfaceNumber = metadata.dataInterfaceNumber;
                plan.ncmCapabilities = metadata.ncmCapabilities;
                plan.maxSegment = metadata.ethernetMaxSegment;
                plan.dataInterfacePresent = true;
            }
            else
            {
                UCHAR measuredDataInterface = 0;
                if (!opensidecar::usb::GetMeasuredNcmDataInterface(
                        controlInterface, measuredDataInterface) ||
                    measuredDataInterface != dataInterface)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (!opensidecar::usb::ParseNcmFunctionDescriptor(descriptor.data(),
                        descriptor.size(), controlInterface, plan))
                {
                    error = ERROR_INVALID_DATA;
                    plan = {};
                    return false;
                }
                if (!plan.dataInterfacePresent)
                {
                    // Keep malformed descriptor data distinct from a valid
                    // control-function projection that omits its Union data
                    // interface. The latter is a useful USBCCGP/PDO boundary
                    // diagnostic and does not imply why the projection is
                    // incomplete.
                    m_FailureStage = L"ncm-data-interface-absent-from-function-descriptor";
                    error = ERROR_INVALID_DATA;
                    plan = {};
                    return false;
                }
            }

            if (!plan.dataInterfacePresent ||
                plan.controlInterfaceNumber != controlInterface ||
                plan.dataInterfaceNumber != dataInterface || plan.maxSegment < 1514)
            {
                error = ERROR_INVALID_DATA;
                plan = {};
                return false;
            }
            return true;
        }

        bool AcquireAndValidateAssociatedDataInterface(UCHAR expectedDataInterface,
            USB_INTERFACE_DESCRIPTOR& dataAltZero,
            USB_INTERFACE_DESCRIPTOR& dataAltOne, DWORD& error)
        {
            error = ERROR_SUCCESS;
            dataAltZero = {};
            dataAltOne = {};
            if (!m_DefaultInterface)
            {
                error = ERROR_INVALID_HANDLE;
                m_FailureStage = L"associated-interface-enumeration";
                return false;
            }

            unsigned matches = 0;
            bool sawEnd = false;
            for (unsigned index = 0; index <= (std::numeric_limits<UCHAR>::max)(); ++index)
            {
                WINUSB_INTERFACE_HANDLE associated = nullptr;
                if (!WinUsb_GetAssociatedInterface(m_DefaultInterface,
                        static_cast<UCHAR>(index), &associated))
                {
                    const DWORD apiError = GetLastError();
                    if (apiError == ERROR_NO_MORE_ITEMS)
                    {
                        sawEnd = true;
                        break;
                    }
                    error = NormalizeApiError(apiError);
                    m_FailureStage = L"associated-interface-enumeration";
                    return false;
                }
                if (!associated)
                {
                    error = ERROR_INVALID_DATA;
                    m_FailureStage = L"associated-interface-handle-validation";
                    return false;
                }

                USB_INTERFACE_DESCRIPTOR descriptor{};
                if (!WinUsb_QueryInterfaceSettings(associated, 0, &descriptor))
                {
                    error = NormalizeApiError(GetLastError());
                    WinUsb_Free(associated);
                    m_FailureStage = L"associated-interface-descriptor-query";
                    return false;
                }
                if (descriptor.bInterfaceNumber != expectedDataInterface || matches != 0)
                {
                    // Any unmeasured extra interface, duplicate number, or
                    // second associated interface makes the grouping ambiguous.
                    error = ERROR_INVALID_DATA;
                    WinUsb_Free(associated);
                    m_FailureStage = L"unexpected-associated-interface";
                    return false;
                }
                if (descriptor.bAlternateSetting != 0 || descriptor.bNumEndpoints != 0 ||
                    descriptor.bInterfaceClass != 0x0A ||
                    descriptor.bInterfaceSubClass != 0 ||
                    descriptor.bInterfaceProtocol != 1)
                {
                    error = ERROR_INVALID_DATA;
                    WinUsb_Free(associated);
                    m_FailureStage = L"associated-data-interface-validation";
                    return false;
                }

                USB_INTERFACE_DESCRIPTOR active{};
                if (!WinUsb_QueryInterfaceSettings(associated, 1, &active))
                {
                    error = NormalizeApiError(GetLastError());
                    WinUsb_Free(associated);
                    m_FailureStage = L"associated-data-alt1-query";
                    return false;
                }
                if (active.bInterfaceNumber != expectedDataInterface ||
                    active.bAlternateSetting != 1 || active.bNumEndpoints != 2 ||
                    active.bInterfaceClass != 0x0A ||
                    active.bInterfaceSubClass != 0 || active.bInterfaceProtocol != 1)
                {
                    error = ERROR_INVALID_DATA;
                    WinUsb_Free(associated);
                    m_FailureStage = L"associated-data-alt1-validation";
                    return false;
                }

                m_DataInterface = associated;
                m_DataAssociatedInterfaceIndex = static_cast<UCHAR>(index);
                dataAltZero = descriptor;
                dataAltOne = active;
                ++matches;
            }

            if (!sawEnd || matches != 1)
            {
                error = matches == 0 ? ERROR_NOT_FOUND : ERROR_INVALID_DATA;
                m_FailureStage = L"associated-interface-cardinality";
                return false;
            }
            return true;
        }

        bool SetTransferTimeout(UCHAR pipe, DWORD timeoutMs, DWORD& error)
        {
            if (!m_DataInterface || !WinUsb_SetPipePolicy(m_DataInterface, pipe,
                    PIPE_TRANSFER_TIMEOUT, sizeof(timeoutMs), &timeoutMs))
            {
                error = m_DataInterface ? GetLastError() : ERROR_INVALID_HANDLE;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

        void BeginFailure(const wchar_t* stage, DWORD error) noexcept
        {
            if (!m_FailureStage || m_FailureStage[0] == L'\0')
                m_FailureStage = stage;
            if (m_LastError == ERROR_SUCCESS) m_LastError = NormalizeApiError(error);
        }

        bool Fail(const wchar_t* stage, DWORD error, DWORD& outputError) noexcept
        {
            BeginFailure(stage, error);
            outputError = NormalizeApiError(error);
            ReleaseHandles();
            return false;
        }

        void ReleaseHandles() noexcept
        {
            if (m_DataInterface)
            {
                if (m_DataAlternateMayBeNonzero)
                {
                    const BOOL restored = WinUsb_SetCurrentAlternateSetting(
                        m_DataInterface, 0);
                    const DWORD apiError = restored ? ERROR_SUCCESS : GetLastError();
                    m_LastRestoreError = restored ? ERROR_SUCCESS : NormalizeApiError(apiError);
                    if (restored) m_DataAlternateMayBeNonzero = false;
                }
                WinUsb_Free(m_DataInterface);
                m_DataInterface = nullptr;
            }
            if (m_DefaultInterface)
            {
                WinUsb_Free(m_DefaultInterface);
                m_DefaultInterface = nullptr;
            }
            if (m_File != INVALID_HANDLE_VALUE)
            {
                CloseHandle(m_File);
                m_File = INVALID_HANDLE_VALUE;
            }
            m_DataAssociatedInterfaceIndex = 0;
        }

        HANDLE m_File = INVALID_HANDLE_VALUE;
        WINUSB_INTERFACE_HANDLE m_DefaultInterface = nullptr;
        WINUSB_INTERFACE_HANDLE m_DataInterface = nullptr;
        bool m_DataAlternateMayBeNonzero = false;
        bool m_DeviceStateMayHaveChanged = false;
        DWORD m_LastError = ERROR_SUCCESS;
        DWORD m_LastRestoreError = ERROR_SUCCESS;
        UCHAR m_DataAssociatedInterfaceIndex = 0;
        UCHAR m_InputPipe = 0;
        UCHAR m_OutputPipe = 0;
        USHORT m_InputPacketSize = 0;
        USHORT m_OutputPacketSize = 0;
        NcmNtb16Limits m_InputLimits{};
        NcmNtb16Limits m_OutputLimits{};
        NcmNtb16OutputSequencer m_OutputSequencer;
        opensidecar::usb::NcmFunctionMetadata m_BindingMetadata{};
        bool m_BindingMetadataValid = false;
        const wchar_t* m_FailureStage = L"";
    };
}
