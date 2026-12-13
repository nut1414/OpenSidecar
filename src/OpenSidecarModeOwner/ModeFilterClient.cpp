#include "ModeFilterClient.h"

#include "../OpenSidecarUsbModeFilter/ModeRequestFilterProtocol.h"

#include <vector>

namespace OpenSidecar::ModeOwner
{
    namespace
    {
        constexpr wchar_t c_ModeFilterPath[] = L"\\\\.\\OpenSidecarModeRequest";

        class ReplyWiper final
        {
        public:
            explicit ReplyWiper(OpenSidecarModeFilterReply& value) noexcept
                : m_Value(value) {}
            ~ReplyWiper() { SecureZeroMemory(&m_Value, sizeof(m_Value)); }
            ReplyWiper(const ReplyWiper&) = delete;
            ReplyWiper& operator=(const ReplyWiper&) = delete;
        private:
            OpenSidecarModeFilterReply& m_Value;
        };

        class UniqueHandle final
        {
        public:
            explicit UniqueHandle(HANDLE value = INVALID_HANDLE_VALUE) noexcept
                : m_Value(value) {}
            ~UniqueHandle()
            {
                if (m_Value != INVALID_HANDLE_VALUE && m_Value != nullptr)
                    CloseHandle(m_Value);
            }
            UniqueHandle(const UniqueHandle&) = delete;
            UniqueHandle& operator=(const UniqueHandle&) = delete;
            HANDLE Get() const noexcept { return m_Value; }

        private:
            HANDLE m_Value;
        };

        bool GetWellKnownSid(WELL_KNOWN_SID_TYPE type,
            std::vector<BYTE>& storage, PSID& sid) noexcept
        {
            DWORD size = SECURITY_MAX_SID_SIZE;
            try { storage.resize(size); }
            catch (...) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return false; }
            sid = storage.data();
            if (!CreateWellKnownSid(type, nullptr, sid, &size)) return false;
            return true;
        }

        bool IsUnimpersonatedLocalSystem(DWORD& error) noexcept
        {
            HANDLE threadToken = nullptr;
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &threadToken))
            {
                CloseHandle(threadToken);
                error = ERROR_ACCESS_DENIED;
                return false;
            }
            if (GetLastError() != ERROR_NO_TOKEN)
            {
                error = GetLastError();
                return false;
            }

            HANDLE processToken = nullptr;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &processToken))
            {
                error = GetLastError();
                return false;
            }
            UniqueHandle token(processToken);
            DWORD required = 0;
            (void)GetTokenInformation(processToken, TokenUser, nullptr, 0, &required);
            if (required < sizeof(TOKEN_USER))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<BYTE> tokenBuffer;
            try { tokenBuffer.resize(required); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (!GetTokenInformation(processToken, TokenUser, tokenBuffer.data(),
                    required, &required))
            {
                error = GetLastError();
                return false;
            }

            std::vector<BYTE> systemStorage;
            PSID systemSid = nullptr;
            if (!GetWellKnownSid(WinLocalSystemSid, systemStorage, systemSid))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            const auto* user = reinterpret_cast<const TOKEN_USER*>(tokenBuffer.data());
            if (!EqualSid(user->User.Sid, systemSid))
            {
                error = ERROR_ACCESS_DENIED;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

    }

    bool ModeFilterClient::CaptureGetModeReply(
        const BracketedPreTransitionTopology& topology,
        HANDLE cancellationEvent,
        CapturedGetModeFilterReply& output,
        DWORD& error,
        GetModeBaselineDiagnostics* diagnostics) noexcept
    {
        output.Reset();
        if (!topology.Valid() || topology.m_AttachmentGeneration == 0)
        {
            SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::PreTopology);
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        const uint64_t attachmentGeneration = topology.m_AttachmentGeneration;

        if (cancellationEvent)
        {
            const DWORD wait = WaitForSingleObject(cancellationEvent, 0);
            if (wait != WAIT_TIMEOUT)
            {
                SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::Cancelled);
                error = wait == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
                return false;
            }
        }

        if (!IsUnimpersonatedLocalSystem(error))
        {
            SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::ServiceIdentity);
            return false;
        }

        UniqueHandle device(CreateFileW(c_ModeFilterPath, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr));
        if (device.Get() == INVALID_HANDLE_VALUE)
        {
            SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::FilterOpen);
            error = GetLastError();
            return false;
        }

        if (cancellationEvent)
        {
            const DWORD wait = WaitForSingleObject(cancellationEvent, 0);
            if (wait != WAIT_TIMEOUT)
            {
                SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::Cancelled);
                error = wait == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
                return false;
            }
        }

        OpenSidecarModeFilterReply reply{};
        ReplyWiper replyWiper(reply);
        DWORD bytesReturned = 0;
        const BOOL succeeded = DeviceIoControl(device.Get(),
            IOCTL_OPENSIDECAR_MODE_FILTER_GET_MODE,
            nullptr, 0, &reply, sizeof(reply), &bytesReturned, nullptr);
        const DWORD ioError = succeeded ? ERROR_SUCCESS : GetLastError();
        if (diagnostics)
        {
            // Counts and the inner NTSTATUS only; never reply or token bytes.
            diagnostics->FilterBytesReturned = bytesReturned;
            if (succeeded && bytesReturned == sizeof(reply))
            {
                diagnostics->FilterOperationStatus = reply.OperationStatus;
                diagnostics->FilterBytesTransferred = reply.BytesTransferred;
            }
        }
        if (cancellationEvent)
        {
            const DWORD wait = WaitForSingleObject(cancellationEvent, 0);
            if (wait != WAIT_TIMEOUT)
            {
                SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::Cancelled);
                error = wait == WAIT_OBJECT_0 ? ERROR_OPERATION_ABORTED : GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
                return false;
            }
        }
        if (!succeeded)
        {
            SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::FilterIoctl);
            error = ioError;
            return false;
        }

        // Do not retain even a structurally incomplete reply. The journal's
        // validator independently checks these fields before it can arm.
        if (bytesReturned != sizeof(reply) || reply.Size != sizeof(reply) ||
            reply.Version != OPENSIDECAR_MODE_FILTER_REPLY_VERSION ||
            reply.Operation != static_cast<ULONG>(OpenSidecarModeFilterOperation::GetMode))
        {
            SetFailurePoint(diagnostics, GetModeBaselineFailurePoint::FilterReplyShape);
            error = ERROR_INVALID_DATA;
            return false;
        }

        output.m_OuterWin32Error = ERROR_SUCCESS;
        output.m_Size = reply.Size;
        output.m_Version = reply.Version;
        output.m_Operation = reply.Operation;
        output.m_OperationStatus = reply.OperationStatus;
        output.m_BytesReturned = bytesReturned;
        output.m_BytesTransferred = reply.BytesTransferred;
        output.m_ModeBeforeRequestBytes = reply.ModeBeforeRequestBytes;
        output.m_Flags = reply.Flags;
        memcpy(output.m_ModeBeforeRequest, reply.ModeBeforeRequest,
            sizeof(output.m_ModeBeforeRequest));
        memcpy(output.m_Reply, reply.Data, sizeof(output.m_Reply));
        memcpy(output.m_AttachmentToken, reply.AttachmentToken,
            sizeof(output.m_AttachmentToken));
        output.m_AttachmentGeneration = attachmentGeneration;
        output.m_Valid = true;
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeFilterClient::OpenSetMode3Device(
        HANDLE& output, DWORD& error) noexcept
    {
        output = INVALID_HANDLE_VALUE;
        if (!IsUnimpersonatedLocalSystem(error)) return false;
        const HANDLE device = CreateFileW(c_ModeFilterPath, GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
        if (device == INVALID_HANDLE_VALUE)
        {
            error = GetLastError();
            if (error == ERROR_SUCCESS) error = ERROR_GEN_FAILURE;
            return false;
        }
        output = device;
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeFilterClient::SendSetMode3(
        HANDLE device, SetMode3SendPermit& permit,
        const std::atomic<uint64_t>& attachmentGeneration, SetMode3Reply& output,
        DWORD& error) noexcept
    {
        output = {};
        output.OuterWin32Error = ERROR_GEN_FAILURE;
        if (device == INVALID_HANDLE_VALUE || device == nullptr || !permit.Valid())
        {
            error = ERROR_INVALID_PARAMETER;
            output.OuterWin32Error = error;
            return false;
        }
        if (!IsUnimpersonatedLocalSystem(error))
        {
            output.OuterWin32Error = error;
            return false;
        }

        OpenSidecarModeFilterSetMode3Input input{};
        memcpy(input.ExpectedModeReply, permit.m_ExpectedModeReply,
            sizeof(input.ExpectedModeReply));
        memcpy(input.ExpectedAttachmentToken, permit.m_ExpectedAttachmentToken,
            sizeof(input.ExpectedAttachmentToken));
        OpenSidecarModeFilterReply reply{};
        ReplyWiper replyWiper(reply);
        DWORD bytesReturned = 0;

        // This is deliberately the last local operation before the one IOCTL.
        // A stale permit is consumed and cannot be retried.
        if (!permit.MarkIoctlInvoked(attachmentGeneration, error))
        {
            output.OuterWin32Error = error;
            SecureZeroMemory(input.ExpectedModeReply, sizeof(input.ExpectedModeReply));
            SecureZeroMemory(input.ExpectedAttachmentToken,
                sizeof(input.ExpectedAttachmentToken));
            return false;
        }

        const BOOL succeeded = DeviceIoControl(device,
            IOCTL_OPENSIDECAR_MODE_FILTER_SET_MODE3,
            &input, sizeof(input), &reply, sizeof(reply), &bytesReturned, nullptr);
        const DWORD ioError = succeeded ? ERROR_SUCCESS : GetLastError();
        SecureZeroMemory(input.ExpectedModeReply, sizeof(input.ExpectedModeReply));
        SecureZeroMemory(input.ExpectedAttachmentToken,
            sizeof(input.ExpectedAttachmentToken));
        output.OuterWin32Error = succeeded ? ERROR_SUCCESS
            : (ioError == ERROR_SUCCESS ? ERROR_GEN_FAILURE : ioError);
        output.OuterBytesReturned = bytesReturned;
        if (!succeeded)
        {
            // The transfer flag is unavailable on an outer failure. Journal
            // the ambiguity without examining or returning partial bytes.
            error = ERROR_SUCCESS;
            return true;
        }

        if (bytesReturned != sizeof(reply) || reply.Size != sizeof(reply) ||
            reply.Version != OPENSIDECAR_MODE_FILTER_REPLY_VERSION ||
            reply.Operation != static_cast<ULONG>(OpenSidecarModeFilterOperation::SetMode3))
        {
            output.OuterWin32Error = ERROR_INVALID_DATA;
            error = ERROR_SUCCESS;
            SecureZeroMemory(&reply, sizeof(reply));
            return true;
        }

        output.ReplyValid = true;
        output.Size = reply.Size;
        output.Version = reply.Version;
        output.Operation = reply.Operation;
        output.OperationStatus = reply.OperationStatus;
        output.TransferInvokedKnown = true;
        output.TransferInvoked =
            (reply.Flags & OPENSIDECAR_MODE_FILTER_REPLY_FLAG_SETMODE3_TRANSFER_INVOKED) != 0;
        output.BytesTransferred = reply.BytesTransferred;
        output.ModeBeforeRequestBytes = reply.ModeBeforeRequestBytes;
        output.Flags = reply.Flags;
        memcpy(output.ModeBeforeRequest, reply.ModeBeforeRequest,
            sizeof(output.ModeBeforeRequest));
        memcpy(output.Data, reply.Data, sizeof(output.Data));
        memcpy(output.AttachmentToken, reply.AttachmentToken,
            sizeof(output.AttachmentToken));
        error = ERROR_SUCCESS;
        SecureZeroMemory(&reply, sizeof(reply));
        return true;
    }
}
