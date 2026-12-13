#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <winioctl.h>
#include <SetupAPI.h>

#include "../OpenSidecarUsb/DiagnosticProtocol.h"
#include "NcmBulkChannel.h"
#include "NcmNtb16.h"

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <vector>

namespace OpenSidecar
{
    using DiagnosticNcmBulkReadResult = NcmBulkReadResult;

    // User-mode bridge to the diagnostic whole-device driver. It deliberately
    // refuses to change mode, configuration or NCM alternate settings; a
    // separately authorized setup step must leave config 5 and one NCM
    // function active before this channel can be opened.
    class DiagnosticNcmBulkChannel final : public NcmBulkChannel
    {
    public:
        DiagnosticNcmBulkChannel() = default;
        ~DiagnosticNcmBulkChannel() { Close(); }
        DiagnosticNcmBulkChannel(const DiagnosticNcmBulkChannel&) = delete;
        DiagnosticNcmBulkChannel& operator=(const DiagnosticNcmBulkChannel&) = delete;

        bool Open(unsigned function, DWORD& error, const std::wstring* reattachedInstance = nullptr)
        {
            Close();
            m_FailureStage = L"interface-enumeration";
            error = ERROR_SUCCESS;
            if (function > 1) { error = ERROR_INVALID_PARAMETER; return false; }

            HDEVINFO devices = SetupDiGetClassDevsW(&opensidecar::usb::DiagnosticInterface,
                nullptr, nullptr, DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
            if (devices == INVALID_HANDLE_VALUE) { error = GetLastError(); return false; }

            struct DevicePath final { std::wstring Path; std::wstring InstanceId; };
            std::vector<DevicePath> paths;
            for (DWORD index = 0;; ++index)
            {
                SP_DEVICE_INTERFACE_DATA info{};
                info.cbSize = sizeof(info);
                if (!SetupDiEnumDeviceInterfaces(devices, nullptr,
                        &opensidecar::usb::DiagnosticInterface, index, &info))
                {
                    error = GetLastError();
                    break;
                }
                DWORD required = 0;
                SetupDiGetDeviceInterfaceDetailW(devices, &info, nullptr, 0, &required, nullptr);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER ||
                    required < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W))
                {
                    error = GetLastError();
                    break;
                }
                std::vector<BYTE> bytes;
                try { bytes.resize(required); paths.reserve(paths.size() + 1); }
                catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; break; }
                auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(bytes.data());
                detail->cbSize = sizeof(*detail);
                SP_DEVINFO_DATA deviceInfo{};
                deviceInfo.cbSize = sizeof(deviceInfo);
                if (!SetupDiGetDeviceInterfaceDetailW(devices, &info, detail,
                        required, nullptr, &deviceInfo))
                {
                    error = GetLastError();
                    break;
                }
                DWORD instanceRequired = 0;
                SetupDiGetDeviceInstanceIdW(devices, &deviceInfo, nullptr, 0, &instanceRequired);
                if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || instanceRequired < 2)
                {
                    error = GetLastError();
                    break;
                }
                std::vector<wchar_t> instanceId;
                try { instanceId.resize(instanceRequired); }
                catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; break; }
                if (!SetupDiGetDeviceInstanceIdW(devices, &deviceInfo,
                        instanceId.data(), instanceRequired, nullptr))
                {
                    error = GetLastError();
                    break;
                }
                try { paths.push_back({ detail->DevicePath, instanceId.data() }); }
                catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; break; }
            }
            SetupDiDestroyDeviceInfoList(devices);
            if (error != ERROR_NO_MORE_ITEMS || paths.size() != 1)
            {
                if (error == ERROR_NO_MORE_ITEMS) error = paths.empty() ? ERROR_NOT_FOUND : ERROR_DUP_NAME;
                return false;
            }

            bool overlappedHandle = false;
            HANDLE handle = INVALID_HANDLE_VALUE;
            wchar_t pidEnv[32]{}, handleEnv[32]{};
            const DWORD pidLen = GetEnvironmentVariableW(L"OPENSIDECAR_USB_DUP_PID", pidEnv, 32);
            const DWORD hLen = GetEnvironmentVariableW(L"OPENSIDECAR_USB_DUP_HANDLE", handleEnv, 32);
            if (reattachedInstance && paths[0].InstanceId != *reattachedInstance)
            {
                error = ERROR_NO_SUCH_DEVICE;
                return false;
            }
            if (!reattachedInstance && pidLen > 0 && pidLen < 32 && hLen > 0 && hLen < 32)
            {
                const DWORD srcPid = static_cast<DWORD>(std::wcstoul(pidEnv, nullptr, 10));
                const uintptr_t srcVal = static_cast<uintptr_t>(std::wcstoull(handleEnv, nullptr, 10));
                HANDLE srcProc = srcPid ? OpenProcess(PROCESS_DUP_HANDLE, FALSE, srcPid) : nullptr;
                if (!srcProc || !DuplicateHandle(srcProc, reinterpret_cast<HANDLE>(srcVal),
                        GetCurrentProcess(), &handle, 0, FALSE, DUPLICATE_SAME_ACCESS))
                {
                    error = GetLastError();
                    if (srcProc) CloseHandle(srcProc);
                    m_FailureStage = L"device-dup-open";
                    return false;
                }
                CloseHandle(srcProc);
                overlappedHandle = true;
            }
            else
            {
                // The original usbmux handle belongs to the removed device.
                // Keep simultaneous control and media I/O on the new handle.
                overlappedHandle = reattachedInstance != nullptr;
                handle = CreateFileW(paths[0].Path.c_str(), GENERIC_READ | GENERIC_WRITE,
                    0, nullptr, OPEN_EXISTING, overlappedHandle ? FILE_FLAG_OVERLAPPED : FILE_ATTRIBUTE_NORMAL, nullptr);
                if (handle == INVALID_HANDLE_VALUE) { error = GetLastError(); m_FailureStage = L"device-open"; return false; }
            }

            opensidecar::usb::DiagnosticReply status{};
            DWORD actual = 0;
            m_FailureStage = L"device-query";
            if (!SyncDeviceIoControl(handle, overlappedHandle, opensidecar::usb::Query, nullptr, 0,
                    &status, sizeof(status), actual, error))
            {
                CloseHandle(handle);
                return false;
            }
            m_FailureStage = L"device-state-validation";
            if (actual != sizeof(status) || status.size != sizeof(status) || status.version != 2 ||
                status.vid != 0x05ac || status.pid != 0x12ab ||
                status.operationStatus & 0x80000000UL ||
                status.phase != opensidecar::usb::Phase::Configured || status.configuration != 5)
            {
                error = ERROR_NOT_READY;
                CloseHandle(handle);
                return false;
            }

            // Query already contains the NCM state, parameters and endpoints
            // cached by the successful StartNcm operation. Do not repeat the
            // device's GET_NTB_PARAMETERS control request after alt 1 is active:
            // some iPad builds reject that request in the active state.
            const opensidecar::usb::DiagnosticReply& ncm = status;
            const auto& state = ncm.ncm[function];
            m_FailureStage = L"ncm-state-validation";
            if (ncm.size != sizeof(ncm) || ncm.version != 2 ||
                ncm.vid != 0x05ac || ncm.pid != 0x12ab || ncm.phase != opensidecar::usb::Phase::Configured ||
                ncm.configuration != 5 || ncm.operationStatus & 0x80000000UL ||
                ncm.ntbParametersLength != sizeof(ncm.ntbParameters) || state.alternate != 1 ||
                state.format != 0 || state.crc != 0 || state.maxFrame < 14 ||
                state.inputSize < 32 || state.inputSize > opensidecar::usb::BulkMaximum ||
                state.outputSize < 32 || state.outputSize > opensidecar::usb::BulkMaximum ||
                !state.outputDatagrams || !state.outputDivisor || state.outputRemainder >= state.outputDivisor ||
                state.outputAlignment < 4 || (state.outputAlignment & (state.outputAlignment - 1)) != 0)
            {
                error = ERROR_INVALID_DATA;
                std::fwprintf(stderr,
                    L"NCM snapshot rejected: size=%lu version=%lu phase=%lu configuration=%u operation=0x%08lX "
                    L"ntb_length=%lu function=%u format=%u crc=%u alternate=%u input=%lu output=%lu "
                    L"input_datagrams=%u output_datagrams=%u max_frame=%u divisor=%u remainder=%u alignment=%u.\n",
                    static_cast<unsigned long>(ncm.size), static_cast<unsigned long>(ncm.version),
                    static_cast<unsigned long>(ncm.phase), static_cast<unsigned>(ncm.configuration),
                    static_cast<unsigned long>(ncm.operationStatus),
                    static_cast<unsigned long>(ncm.ntbParametersLength), function,
                    static_cast<unsigned>(state.format), static_cast<unsigned>(state.crc),
                    static_cast<unsigned>(state.alternate), static_cast<unsigned long>(state.inputSize),
                    static_cast<unsigned long>(state.outputSize),
                    static_cast<unsigned>(state.inputDatagrams), static_cast<unsigned>(state.outputDatagrams),
                    static_cast<unsigned>(state.maxFrame), static_cast<unsigned>(state.outputDivisor),
                    static_cast<unsigned>(state.outputRemainder), static_cast<unsigned>(state.outputAlignment));
                CloseHandle(handle);
                return false;
            }

            opensidecar::usb::PipeReply pipes{};
            actual = 0;
            m_FailureStage = L"pipe-query";
            if (!SyncDeviceIoControl(handle, overlappedHandle, opensidecar::usb::QueryPipes, nullptr, 0,
                    &pipes, sizeof(pipes), actual, error))
            {
                CloseHandle(handle);
                return false;
            }
            const ULONG inSlot = function == 0 ? 2 : 4;
            const ULONG outSlot = function == 0 ? 3 : 5;
            m_FailureStage = L"pipe-validation";
            if (actual != sizeof(pipes) || pipes.version != 1 || !pipes.packetSizes[inSlot] ||
                !pipes.packetSizes[outSlot] || state.inputSize % pipes.packetSizes[inSlot] != 0)
            {
                error = ERROR_INVALID_DATA;
                CloseHandle(handle);
                return false;
            }

            NcmNtb16Limits inputLimits{};
            m_FailureStage = L"ntb-parameters-validation";
            if (!ParseNcmNtb16InputLimits(ncm.ntbParameters, ncm.ntbParametersLength,
                    state.inputSize, state.inputDatagrams, state.maxFrame, inputLimits))
            {
                error = ERROR_INVALID_DATA;
                CloseHandle(handle);
                return false;
            }

            m_Handle = handle;
            m_OverlappedHandle = overlappedHandle;
            m_DeviceInstanceId = std::move(paths[0].InstanceId);
            m_Function = function;
            m_InputSlot = inSlot;
            m_OutputSlot = outSlot;
            m_InputCapacity = state.inputSize;
            m_OutputCapacity = state.outputSize;
            m_InputLimits = inputLimits;
            m_OutputLimits = { state.outputSize, state.outputDivisor, state.outputRemainder,
                state.outputAlignment, state.outputDatagrams, state.maxFrame };
            m_InputPacketSize = pipes.packetSizes[inSlot];
            m_OutputPacketSize = pipes.packetSizes[outSlot];
            m_UsbmuxInputPacketSize = pipes.packetSizes[0];
            m_UsbmuxOutputPacketSize = pipes.packetSizes[1];
            m_OutputSequencer.Reset();
            m_FailureStage = L"";
            return true;
        }

        bool IsOpen() const noexcept override { return m_Handle != INVALID_HANDLE_VALUE; }
        const wchar_t* FailureStage() const noexcept { return m_FailureStage; }
        unsigned Function() const noexcept { return m_Function; }
        const NcmNtb16Limits& InputLimits() const noexcept override { return m_InputLimits; }
        const NcmNtb16Limits& OutputLimits() const noexcept override { return m_OutputLimits; }
        uint16_t NextOutputSequence() const noexcept override
        {
            std::lock_guard<std::mutex> lock(m_OutputMutex);
            return m_OutputSequencer.NextSequence();
        }
        const std::wstring& DeviceInstanceId() const noexcept { return m_DeviceInstanceId; }
        USHORT InputPacketSize() const noexcept { return m_InputPacketSize; }
        USHORT OutputPacketSize() const noexcept { return m_OutputPacketSize; }

        // Adapter for NcmNtbWriteCallback, allowing the native media sender to
        // write its completed NTBs through this already-open channel directly.
        static bool CALLBACK WriteNtbCallback(
            const uint8_t* bytes, size_t size, DWORD& error, void* context)
        {
            auto* channel = static_cast<DiagnosticNcmBulkChannel*>(context);
            if (!channel)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            return channel->WriteNtb(bytes, size, error);
        }

        static bool DecodeBulkReadCompletion(const uint8_t* transfer, DWORD transferLength,
            DWORD capacity, USHORT expectedPacketSize, std::vector<uint8_t>& bytes,
            bool& shortPacket)
        {
            bytes.clear();
            shortPacket = false;
            DiagnosticNcmBulkReadResult result{};
            if (!DecodeBulkReadCompletion(transfer, transferLength, capacity,
                    expectedPacketSize, result)) return false;
            if (result.Status != DiagnosticNcmBulkReadResult::Outcome::Completed) return false;
            bytes = std::move(result.Bytes);
            shortPacket = result.ShortPacket;
            return true;
        }

        static bool DecodeBulkReadCompletion(const uint8_t* transfer, DWORD transferLength,
            DWORD capacity, USHORT expectedPacketSize, DiagnosticNcmBulkReadResult& output)
        {
            output = {};
            if (!transfer || transferLength < sizeof(opensidecar::usb::BulkReply) ||
                !capacity || !expectedPacketSize) return false;
            opensidecar::usb::BulkReply reply{};
            std::memcpy(&reply, transfer, sizeof(reply));
            if (reply.version != 1 || reply.actual > capacity ||
                reply.flags & ~opensidecar::usb::BulkShortPacket ||
                reply.packetSize != expectedPacketSize ||
                ((reply.flags & opensidecar::usb::BulkShortPacket) && reply.actual >= capacity))
                return false;
            output.OperationStatus = reply.operationStatus;
            output.UsbStatus = reply.usbStatus;
            output.Actual = reply.actual;
            if (reply.operationStatus == 0xC00000B5UL && reply.usbStatus == 0xC0010000UL &&
                reply.actual == 0 && reply.flags == 0 && transferLength == sizeof(reply))
            {
                output.Status = DiagnosticNcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            if (reply.operationStatus != 0 || reply.usbStatus != 0 ||
                transferLength != sizeof(reply) + reply.actual) return false;
            try { output.Bytes.assign(transfer + sizeof(reply), transfer + transferLength); }
            catch (...) { output = {}; return false; }
            output.ShortPacket = (reply.flags & opensidecar::usb::BulkShortPacket) != 0;
            return true;
        }

        static bool ValidateBulkWriteCompletion(const opensidecar::usb::BulkReply& reply,
            DWORD returnedBytes, size_t requestedBytes, USHORT expectedPacketSize) noexcept
        {
            return returnedBytes == sizeof(reply) && reply.version == 1 &&
                !(reply.operationStatus & 0x80000000UL) && reply.usbStatus == 0 &&
                requestedBytes != 0 && reply.actual == requestedBytes &&
                expectedPacketSize != 0 && reply.packetSize == expectedPacketSize && reply.flags == 0;
        }

        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) override
        {
            // Media RTP and authenticated TCP control may write concurrently.
            // Keep NTB sequence assignment and the backing USB bulk-OUT IOCTL
            // atomic across those producers.
            std::lock_guard<std::mutex> lock(m_OutputMutex);
            error = ERROR_SUCCESS;
            if (!IsOpen() || !bytes || size < 12 || size > m_OutputCapacity ||
                size > opensidecar::usb::BulkMaximum ||
                size > (std::numeric_limits<DWORD>::max)() - sizeof(opensidecar::usb::BulkRequest))
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            std::vector<uint8_t> requestBytes;
            try { requestBytes.resize(sizeof(opensidecar::usb::BulkRequest) + size); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            const opensidecar::usb::BulkRequest request{ 1, m_OutputSlot,
                static_cast<ULONG>(size), 3000 };
            std::memcpy(requestBytes.data(), &request, sizeof(request));
            uint8_t* ntb = requestBytes.data() + sizeof(request);
            std::memcpy(ntb, bytes, size);
            const auto result = m_OutputSequencer.Write(ntb, size, m_OutputLimits,
                [&](const uint8_t*, size_t) {
                    opensidecar::usb::BulkReply reply{};
                    DWORD actual = 0;
                    DWORD ioctlError = ERROR_SUCCESS;
                    const BOOL sent = SyncDeviceIoControl(m_Handle, m_OverlappedHandle,
                        opensidecar::usb::BulkWrite,
                        requestBytes.data(), static_cast<DWORD>(requestBytes.size()),
                        &reply, sizeof(reply), actual, ioctlError) ? TRUE : FALSE;
                    if (!sent || !ValidateBulkWriteCompletion(reply, actual, size, m_OutputPacketSize))
                    {
                        error = sent ? ERROR_WRITE_FAULT : ioctlError;
                        std::printf("{\"usb_bulk_write_failure\":true,\"control_interface\":%u,\"slot\":%lu,\"ioctl_completed\":%s,\"win32_error\":%lu,\"reply_bytes\":%lu,\"version\":%lu,\"operation_status\":\"0x%08lX\",\"usb_status\":\"0x%08lX\",\"actual_bytes\":%lu,\"expected_bytes\":%llu,\"packet_size\":%lu,\"expected_packet_size\":%u,\"flags\":%lu}\n",
                            m_Function == 0 ? 2u : 4u, static_cast<unsigned long>(m_OutputSlot),
                            sent ? "true" : "false", static_cast<unsigned long>(error),
                            static_cast<unsigned long>(actual), static_cast<unsigned long>(reply.version),
                            static_cast<unsigned long>(reply.operationStatus), static_cast<unsigned long>(reply.usbStatus),
                            static_cast<unsigned long>(reply.actual), static_cast<unsigned long long>(size),
                            static_cast<unsigned long>(reply.packetSize), static_cast<unsigned>(m_OutputPacketSize),
                            static_cast<unsigned long>(reply.flags));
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

        // Return one actual USB bulk-IN completion, preserving the driver's
        // proven short-packet bit for the caller's NCM/TCP receiver.
        bool ReadTransfer(DWORD timeoutMs, std::vector<uint8_t>& bytes,
            bool& shortPacket, DWORD& error)
        {
            DiagnosticNcmBulkReadResult result{};
            if (!ReadTransfer(timeoutMs, result, error))
            {
                bytes.clear();
                shortPacket = false;
                return false;
            }
            if (result.Status != DiagnosticNcmBulkReadResult::Outcome::Completed)
            {
                bytes.clear();
                shortPacket = false;
                error = ERROR_TIMEOUT;
                return false;
            }
            bytes = std::move(result.Bytes);
            shortPacket = result.ShortPacket;
            return true;
        }

        // Preserves the one exact, expected zero-byte WDF timeout as a normal
        // poll outcome; all other USB/driver errors remain terminal.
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
            std::vector<uint8_t> transfer;
            try { transfer.resize(sizeof(opensidecar::usb::BulkReply) + m_InputCapacity); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            opensidecar::usb::BulkRequest request{ 1, m_InputSlot, m_InputCapacity, timeoutMs };
            DWORD actual = 0;
            if (!SyncDeviceIoControl(m_Handle, m_OverlappedHandle, opensidecar::usb::BulkRead,
                    &request, sizeof(request), transfer.data(), static_cast<DWORD>(transfer.size()),
                    actual, error))
                return false;
            if (!DecodeBulkReadCompletion(transfer.data(), actual, m_InputCapacity,
                    m_InputPacketSize, result))
            {
                error = ERROR_READ_FAULT;
                return false;
            }
            return true;
        }

        bool ReadUsbmux(DWORD timeoutMs, NcmBulkReadResult& result, DWORD& error)
        {
            result = {};
            error = ERROR_SUCCESS;
            if (!IsOpen() || !m_UsbmuxInputPacketSize || timeoutMs < 10 || timeoutMs > 30000)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            constexpr DWORD kUsbmuxReadCap = 16384u;
            std::vector<uint8_t> transfer;
            try { transfer.resize(sizeof(opensidecar::usb::BulkReply) + kUsbmuxReadCap); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            opensidecar::usb::BulkRequest request{ 1, 0u, kUsbmuxReadCap, timeoutMs };
            DWORD actual = 0;
            if (!SyncDeviceIoControl(m_Handle, m_OverlappedHandle, opensidecar::usb::BulkRead,
                    &request, sizeof(request), transfer.data(), static_cast<DWORD>(transfer.size()),
                    actual, error))
                return false;
            if (!DecodeBulkReadCompletion(transfer.data(), actual, kUsbmuxReadCap,
                    m_UsbmuxInputPacketSize, result))
            {
                error = ERROR_READ_FAULT;
                return false;
            }
            return true;
        }

        void Close() noexcept
        {
            if (m_Handle != INVALID_HANDLE_VALUE) CloseHandle(m_Handle);
            m_Handle = INVALID_HANDLE_VALUE;
            m_OverlappedHandle = false;
            m_Function = 0;
            m_InputSlot = m_OutputSlot = 0;
            m_InputCapacity = m_OutputCapacity = 0;
            m_InputLimits = {};
            m_OutputLimits = {};
            m_InputPacketSize = m_OutputPacketSize = 0;
            m_UsbmuxInputPacketSize = m_UsbmuxOutputPacketSize = 0;
            m_OutputSequencer.Reset();
            m_DeviceInstanceId.clear();
        }

    private:
        static bool SyncDeviceIoControl(HANDLE handle, bool overlapped, DWORD code,
            const void* inBuf, DWORD inSize, void* outBuf, DWORD outSize,
            DWORD& actual, DWORD& error) noexcept
        {
            actual = 0;
            error = ERROR_SUCCESS;
            if (!overlapped)
            {
                if (!DeviceIoControl(handle, code, const_cast<void*>(inBuf), inSize,
                        outBuf, outSize, &actual, nullptr))
                {
                    error = GetLastError();
                    return false;
                }
                return true;
            }
            OVERLAPPED ov{};
            ov.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ov.hEvent)
            {
                error = GetLastError();
                return false;
            }
            BOOL ok = DeviceIoControl(handle, code, const_cast<void*>(inBuf), inSize,
                outBuf, outSize, &actual, &ov);
            if (!ok)
            {
                const DWORD ioErr = GetLastError();
                if (ioErr != ERROR_IO_PENDING)
                {
                    error = ioErr;
                    CloseHandle(ov.hEvent);
                    return false;
                }
                ok = GetOverlappedResult(handle, &ov, &actual, TRUE);
                if (!ok) error = GetLastError();
            }
            CloseHandle(ov.hEvent);
            return ok != FALSE;
        }

        HANDLE m_Handle = INVALID_HANDLE_VALUE;
        bool m_OverlappedHandle = false;
        unsigned m_Function = 0;
        ULONG m_InputSlot = 0;
        ULONG m_OutputSlot = 0;
        ULONG m_InputCapacity = 0;
        ULONG m_OutputCapacity = 0;
        NcmNtb16Limits m_InputLimits{};
        NcmNtb16Limits m_OutputLimits{};
        NcmNtb16OutputSequencer m_OutputSequencer;
        mutable std::mutex m_OutputMutex;
        USHORT m_InputPacketSize = 0;
        USHORT m_OutputPacketSize = 0;
        USHORT m_UsbmuxInputPacketSize = 0;
        USHORT m_UsbmuxOutputPacketSize = 0;
        const wchar_t* m_FailureStage = L"";
        std::wstring m_DeviceInstanceId;
    };
}
