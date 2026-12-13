#pragma once

#include "AvcAccessUnitIpc.h"

#include <Windows.h>
#include <sddl.h>

#include <algorithm>
#include <limits>
#include <memory>
#include <new>
#include <string>

#pragma comment(lib, "advapi32.lib")

namespace OpenSidecar
{
    inline constexpr wchar_t kAvcAccessUnitIpcPipeName[] =
        L"\\\\.\\pipe\\OpenSidecar.AvcAccessUnit.v1";

    namespace Detail
    {
        inline bool IsLocalAvcPipeName(const wchar_t* name) noexcept
        {
            static constexpr wchar_t prefix[] = L"\\\\.\\pipe\\OpenSidecar.AvcAccessUnit.";
            if (!name || wcsncmp(name, prefix, ARRAYSIZE(prefix) - 1) != 0) return false;
            const size_t length = wcslen(name);
            if (length <= ARRAYSIZE(prefix) - 1 || length > 240) return false;
            for (size_t i = ARRAYSIZE(prefix) - 1; i < length; ++i)
                if (name[i] == L'/' || name[i] == L'\\' || name[i] == L':') return false;
            return true;
        }

        inline bool IsUmdfPipeClient(HANDLE pipe) noexcept
        {
            ULONG processId = 0;
            if (!GetNamedPipeClientProcessId(pipe, &processId) || processId == 0) return false;

            HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
            if (!process) return false;
            HANDLE token = nullptr;
            bool trusted = false;
            if (OpenProcessToken(process, TOKEN_QUERY, &token))
            {
                BYTE localServiceStorage[SECURITY_MAX_SID_SIZE]{};
                DWORD localServiceSize = sizeof(localServiceStorage);
                PSID umdfSid = nullptr;
                const bool localSidReady = CreateWellKnownSid(WinLocalServiceSid, nullptr,
                    localServiceStorage, &localServiceSize) != FALSE;
                const bool umdfSidReady = ConvertStringSidToSidW(
                    L"S-1-5-84-0-0-0-0-0", &umdfSid) != FALSE;

                BOOL isLocalService = FALSE, isUmdf = FALSE;
                if (localSidReady && umdfSidReady &&
                    CheckTokenMembership(token, localServiceStorage, &isLocalService) &&
                    CheckTokenMembership(token, umdfSid, &isUmdf))
                {
                    // Process paths can be long; keep the buffer off the small
                    // UMDF host stack and avoid throwing from this noexcept gate.
                    std::unique_ptr<wchar_t[]> imagePath(new (std::nothrow) wchar_t[32768]{});
                    DWORD pathLength = imagePath ? 32768 : 0;
                    if (imagePath && isLocalService && isUmdf &&
                        QueryFullProcessImageNameW(process, 0, imagePath.get(), &pathLength))
                    {
                        const wchar_t* leaf = wcsrchr(imagePath.get(), L'\\');
                        leaf = leaf ? leaf + 1 : imagePath.get();
                        trusted = _wcsicmp(leaf, L"WUDFHost.exe") == 0;
                    }
                }
                if (umdfSid) LocalFree(umdfSid);
                CloseHandle(token);
            }
            CloseHandle(process);
            return trusted;
        }
    }

    // Native-session process endpoint. Create this only after authenticated
    // Companion negotiation and native media-session initialization succeed.
    class AvcAccessUnitNamedPipeServer final
    {
    public:
        explicit AvcAccessUnitNamedPipeServer(
            const wchar_t* name = kAvcAccessUnitIpcPipeName)
            : m_Name(name ? name : L"") {}

        AvcAccessUnitNamedPipeServer(const AvcAccessUnitNamedPipeServer&) = delete;
        AvcAccessUnitNamedPipeServer& operator=(const AvcAccessUnitNamedPipeServer&) = delete;
        ~AvcAccessUnitNamedPipeServer() { Close(); }

        HRESULT Create()
        {
            if (m_Pipe != INVALID_HANDLE_VALUE || !Detail::IsLocalAvcPipeName(m_Name.c_str()))
                return E_INVALIDARG;

            PSECURITY_DESCRIPTOR descriptor = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    L"D:P(A;;GA;;;OW)(A;;GW;;;UD)", SDDL_REVISION_1, &descriptor, nullptr))
                return HRESULT_FROM_WIN32(GetLastError());

            SECURITY_ATTRIBUTES attributes{};
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = descriptor;
            attributes.bInheritHandle = FALSE;
            m_Pipe = CreateNamedPipeW(m_Name.c_str(),
                PIPE_ACCESS_INBOUND | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1, 0, 64 * 1024, 0, &attributes);
            const DWORD error = m_Pipe == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
            LocalFree(descriptor);
            return m_Pipe == INVALID_HANDLE_VALUE ? HRESULT_FROM_WIN32(error) : S_OK;
        }

        // Blocking call; run it on a session worker so the Rapport pump remains
        // responsive. Rejects non-UMDF processes even if they share the user SID.
        HRESULT AcceptUmdfClient(bool* rejectedClient = nullptr)
        {
            if (rejectedClient) *rejectedClient = false;
            if (m_Pipe == INVALID_HANDLE_VALUE || m_Connected) return E_UNEXPECTED;
            if (!ConnectNamedPipe(m_Pipe, nullptr))
            {
                const DWORD error = GetLastError();
                if (error != ERROR_PIPE_CONNECTED) return HRESULT_FROM_WIN32(error);
            }
            if (!Detail::IsUmdfPipeClient(m_Pipe))
            {
                DisconnectNamedPipe(m_Pipe);
                if (rejectedClient) *rejectedClient = true;
                return E_ACCESSDENIED;
            }
            m_Connected = true;
            return S_OK;
        }
        HANDLE Get() const noexcept { return m_Pipe; }
        bool Connected() const noexcept { return m_Connected; }

        void Close() noexcept
        {
            if (m_Pipe == INVALID_HANDLE_VALUE) return;
            if (m_Connected) DisconnectNamedPipe(m_Pipe);
            CloseHandle(m_Pipe);
            m_Pipe = INVALID_HANDLE_VALUE;
            m_Connected = false;
        }

    private:
        std::wstring m_Name;
        HANDLE m_Pipe = INVALID_HANDLE_VALUE;
        bool m_Connected = false;
    };

    // Driver-side endpoint. The caller owns this object through the entire
    // AvcFrameConsumer lifetime; failed writes are fail-closed.
    class AvcAccessUnitNamedPipeClient final
    {
    public:
        explicit AvcAccessUnitNamedPipeClient(
            const wchar_t* name = kAvcAccessUnitIpcPipeName)
            : m_Name(name ? name : L"") {}

        AvcAccessUnitNamedPipeClient(const AvcAccessUnitNamedPipeClient&) = delete;
        AvcAccessUnitNamedPipeClient& operator=(const AvcAccessUnitNamedPipeClient&) = delete;
        ~AvcAccessUnitNamedPipeClient() { Close(); }

        HRESULT Connect(DWORD timeoutMs = 0)
        {
            if (m_Pipe != INVALID_HANDLE_VALUE) return S_OK;
            if (!Detail::IsLocalAvcPipeName(m_Name.c_str())) return E_INVALIDARG;
            const ULONGLONG deadline = GetTickCount64() + timeoutMs;
            HANDLE pipe = INVALID_HANDLE_VALUE;
            DWORD error = ERROR_SUCCESS;
            for (;;)
            {
                pipe = CreateFileW(m_Name.c_str(), GENERIC_WRITE, 0, nullptr,
                    OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (pipe != INVALID_HANDLE_VALUE) break;
                error = GetLastError();

                if (timeoutMs != 0 && GetTickCount64() >= deadline)
                    return HRESULT_FROM_WIN32(ERROR_SEM_TIMEOUT);

                if (error == ERROR_PIPE_BUSY)
                {
                    DWORD waitMs = 0;
                    if (timeoutMs != 0)
                    {
                        const ULONGLONG now = GetTickCount64();
                        waitMs = static_cast<DWORD>((std::min)(deadline - now,
                            static_cast<ULONGLONG>((std::numeric_limits<DWORD>::max)())));
                    }
                    if (!WaitNamedPipeW(m_Name.c_str(), waitMs))
                    {
                        error = GetLastError();
                        if (error != ERROR_SEM_TIMEOUT && error != ERROR_FILE_NOT_FOUND)
                            return HRESULT_FROM_WIN32(error);
                    }
                }

                if (timeoutMs == 0 || (error != ERROR_FILE_NOT_FOUND &&
                    error != ERROR_PIPE_BUSY && error != ERROR_SEM_TIMEOUT))
                    return HRESULT_FROM_WIN32(error);
                if (timeoutMs == 0) return HRESULT_FROM_WIN32(error);
                const ULONGLONG now = GetTickCount64();
                if (now >= deadline) return HRESULT_FROM_WIN32(ERROR_SEM_TIMEOUT);
                Sleep(static_cast<DWORD>((std::min)(deadline - now,
                    static_cast<ULONGLONG>(10))));
            }

            try { m_Writer = std::make_unique<AvcAccessUnitIpcStreamWriter>(pipe); }
            catch (const std::bad_alloc&) { CloseHandle(pipe); return E_OUTOFMEMORY; }
            catch (...) { CloseHandle(pipe); return E_FAIL; }
            m_Pipe = pipe;
            return S_OK;
        }

        HRESULT Push(const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns)
        {
            if (!m_Writer) return HRESULT_FROM_WIN32(ERROR_PIPE_NOT_CONNECTED);
            const HRESULT hr = m_Writer->Push(data, size, isIdr, timeHns);
            if (FAILED(hr)) Close();
            return hr;
        }

        bool Connected() const noexcept { return m_Pipe != INVALID_HANDLE_VALUE; }

        void Close() noexcept
        {
            m_Writer.reset();
            if (m_Pipe != INVALID_HANDLE_VALUE) CloseHandle(m_Pipe);
            m_Pipe = INVALID_HANDLE_VALUE;
        }

    private:
        std::wstring m_Name;
        HANDLE m_Pipe = INVALID_HANDLE_VALUE;
        std::unique_ptr<AvcAccessUnitIpcStreamWriter> m_Writer;
    };
}
