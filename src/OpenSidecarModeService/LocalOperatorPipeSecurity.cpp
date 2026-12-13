#include "LocalOperatorPipeSecurity.h"

#include <algorithm>
#include <iterator>
#include <sddl.h>

#pragma comment(lib, "advapi32.lib")

namespace OpenSidecar::ModeService
{
    namespace
    {
        template<size_t N>
        bool HasPaddedConfirmation(const OperatorRequest& request,
            const wchar_t (&expected)[N]) noexcept
        {
            static_assert(N <= std::size(request.Confirmation));
            return std::equal(std::begin(expected), std::end(expected),
                    std::begin(request.Confirmation)) &&
                std::all_of(std::begin(request.Confirmation) + N,
                    std::end(request.Confirmation),
                    [](wchar_t value) { return value == 0; });
        }

        bool HasValidRequestEnvelope(const OperatorRequest& request,
            DWORD bytesRead, OperatorRequestKind kind) noexcept
        {
            return bytesRead == sizeof(request) &&
                request.Size == sizeof(request) &&
                request.Version == c_OperatorPipeProtocolVersion &&
                request.Operation == static_cast<uint32_t>(kind) &&
                request.RequestId != 0 && request.Reserved == 0;
        }

        bool IsElevatedAdministrator(HANDLE token, DWORD& error) noexcept
        {
            TOKEN_ELEVATION elevation{};
            DWORD returned = 0;
            if (!GetTokenInformation(token, TokenElevation, &elevation,
                    sizeof(elevation), &returned))
            {
                error = GetLastError();
                return false;
            }
            if (returned != sizeof(elevation) || elevation.TokenIsElevated == 0)
            {
                error = ERROR_ACCESS_DENIED;
                return false;
            }

            BYTE administratorsStorage[SECURITY_MAX_SID_SIZE]{};
            DWORD administratorsBytes = sizeof(administratorsStorage);
            if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr,
                    administratorsStorage, &administratorsBytes))
            {
                error = GetLastError();
                return false;
            }

            BOOL isAdministrator = FALSE;
            if (!CheckTokenMembership(token, administratorsStorage, &isAdministrator))
            {
                error = GetLastError();
                return false;
            }
            if (!isAdministrator)
            {
                error = ERROR_ACCESS_DENIED;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }
    }

    HANDLE CreateLocalOperatorPipe(DWORD& error) noexcept
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
                &descriptor, nullptr))
        {
            error = GetLastError();
            return INVALID_HANDLE_VALUE;
        }

        SECURITY_ATTRIBUTES security{};
        security.nLength = sizeof(security);
        security.lpSecurityDescriptor = descriptor;
        security.bInheritHandle = FALSE;

        HANDLE pipe = CreateNamedPipeW(c_LocalOperatorPipeName,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT |
                PIPE_REJECT_REMOTE_CLIENTS,
            1, static_cast<DWORD>(c_OperatorPipeMaxResponseBytes), sizeof(OperatorRequest),
            0, &security);
        const DWORD createError = pipe == INVALID_HANDLE_VALUE
            ? GetLastError() : ERROR_SUCCESS;
        LocalFree(descriptor);
        error = createError;
        return pipe;
    }

    bool ValidateElevatedLocalOperator(
        HANDLE connectedPipe, bool& fatalRevertFailure, DWORD& error) noexcept
    {
        fatalRevertFailure = false;
        if (connectedPipe == nullptr || connectedPipe == INVALID_HANDLE_VALUE)
        {
            error = ERROR_INVALID_HANDLE;
            return false;
        }

        if (!ImpersonateNamedPipeClient(connectedPipe))
        {
            error = GetLastError();
            return false;
        }

        HANDLE clientToken = nullptr;
        bool valid = false;
        DWORD validationError = ERROR_SUCCESS;
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &clientToken))
        {
            validationError = GetLastError();
        }
        else
        {
            valid = IsElevatedAdministrator(clientToken, validationError);
            CloseHandle(clientToken);
        }

        if (!RevertToSelf())
        {
            fatalRevertFailure = true;
            error = GetLastError();
            return false;
        }
        error = valid ? ERROR_SUCCESS :
            (validationError == ERROR_SUCCESS ? ERROR_ACCESS_DENIED : validationError);
        return valid;
    }

    bool IsValidStatusRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        return HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::QueryServiceStatus) &&
            request.ExpectedSequence == 0 &&
            std::all_of(std::begin(request.Confirmation),
                std::end(request.Confirmation), [](wchar_t value) { return value == 0; });
    }

    bool IsValidBaselineRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        return HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::CaptureReadOnlyModeBaseline) &&
            request.ExpectedSequence == 0 &&
            HasPaddedConfirmation(request, L"ARM MODE3");
    }

    bool IsValidArmMode3Request(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        if (!HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::ArmMode3) || request.ExpectedSequence != 0)
            return false;
        return HasPaddedConfirmation(request, L"ARM MODE3") ||
            HasPaddedConfirmation(request, L"REARM MODE3");
    }

    bool IsValidCommitMode3Request(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        return HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::CommitMode3) &&
            request.ExpectedSequence == 0 &&
            HasPaddedConfirmation(request, L"COMMIT MODE3");
    }

    bool IsValidRecoveryStatusRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        return HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::QueryMode3Recovery) &&
            request.ExpectedSequence == 0 &&
            std::all_of(std::begin(request.Confirmation),
                std::end(request.Confirmation), [](wchar_t value) { return value == 0; });
    }

    bool IsValidPostMode3TopologyRequest(const OperatorRequest& request,
        DWORD bytesRead) noexcept
    {
        return HasValidRequestEnvelope(request, bytesRead,
                OperatorRequestKind::CapturePostMode3Topology) &&
            request.ExpectedSequence != 0 &&
            std::all_of(std::begin(request.Confirmation),
                std::end(request.Confirmation), [](wchar_t value) { return value == 0; });
    }
}
