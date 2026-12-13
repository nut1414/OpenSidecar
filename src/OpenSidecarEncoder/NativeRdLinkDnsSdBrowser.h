#pragma once

#include <Windows.h>
#include <windns.h>

#include <algorithm>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    enum class NativeSidecarDnsSdService { RdLink, Companion };
    // Performs a bounded native Windows DNS-SD browse for RDLink instances.
    // It returns service names only; callers must resolve and authenticate an
    // endpoint before opening an application session.
    class NativeRdLinkDnsSdBrowser final
    {
    public:
        NativeRdLinkDnsSdBrowser() = default;
        ~NativeRdLinkDnsSdBrowser() { CloseEvents(); }
        NativeRdLinkDnsSdBrowser(const NativeRdLinkDnsSdBrowser&) = delete;
        NativeRdLinkDnsSdBrowser& operator=(const NativeRdLinkDnsSdBrowser&) = delete;

        HRESULT Browse(DWORD durationMs, std::vector<std::wstring>& instances,
            ULONG interfaceIndex = 0, const char** failureStage = nullptr,
            NativeSidecarDnsSdService service = NativeSidecarDnsSdService::RdLink)
        {
            if (failureStage) *failureStage = "none";
            instances.clear();
            if (m_active || durationMs == 0 || durationMs > 60000 ||
                (service != NativeSidecarDnsSdService::RdLink &&
                    service != NativeSidecarDnsSdService::Companion))
            {
                if (failureStage) *failureStage = "invalid_arguments";
                return E_INVALIDARG;
            }

            m_cancelComplete = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_cancelComplete)
            {
                if (failureStage) *failureStage = "event_creation";
                return HRESULT_FROM_WIN32(GetLastError());
            }
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_instances.clear();
                m_callbackStatus = ERROR_SUCCESS;
            }

            m_request = {};
            m_request.Version = DNS_QUERY_REQUEST_VERSION1;
            m_request.InterfaceIndex = interfaceIndex;
            m_request.QueryName = service == NativeSidecarDnsSdService::Companion
                ? L"_companion-link._tcp.local" : L"_rdlink._tcp.local";
            m_request.pBrowseCallback = &OnBrowse;
            m_request.pQueryContext = this;

            const DNS_STATUS startStatus = DnsServiceBrowse(&m_request, &m_cancel);
            if (startStatus != DNS_REQUEST_PENDING)
            {
                if (failureStage) *failureStage = "browse_start";
                CloseEvents();
                m_request = {};
                m_cancel = {};
                return HRESULT_FROM_WIN32(startStatus);
            }
            m_active = true;

            // Browse for the requested interval, then cancel and wait for the
            // API's final callback before releasing callback context storage.
            (void)WaitForSingleObject(m_cancelComplete, durationMs);
            const DNS_STATUS cancelStatus = DnsServiceBrowseCancel(&m_cancel);
            if (cancelStatus != ERROR_SUCCESS)
            {
                if (failureStage) *failureStage = "browse_cancel";
                return HRESULT_FROM_WIN32(cancelStatus);
            }
            const DWORD cancelWait = WaitForSingleObject(m_cancelComplete, INFINITE);
            if (cancelWait != WAIT_OBJECT_0)
            {
                if (failureStage) *failureStage = "cancel_callback_wait";
                return HRESULT_FROM_WIN32(GetLastError());
            }
            m_active = false;

            HRESULT result = S_OK;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (m_callbackStatus != ERROR_SUCCESS)
                {
                    if (failureStage) *failureStage = "browse_callback";
                    result = HRESULT_FROM_WIN32(m_callbackStatus);
                }
                else
                    instances = m_instances;
            }
            m_request = {};
            m_cancel = {};
            CloseEvents();
            if (FAILED(result) && failureStage) *failureStage = "browse_callback";
            return result;
        }

    private:
        static VOID WINAPI OnBrowse(DWORD status, PVOID context, PDNS_RECORD records)
        {
            auto* self = static_cast<NativeRdLinkDnsSdBrowser*>(context);
            if (!self)
            {
                if (records) DnsRecordListFree(records, DnsFreeRecordListDeep);
                return;
            }

            if (records)
            {
                try
                {
                    std::lock_guard<std::mutex> lock(self->m_mutex);
                    for (PDNS_RECORD record = records; record; record = record->pNext)
                    {
                        if (record->wType != DNS_TYPE_PTR || !record->Data.PTR.pNameHost)
                            continue;
                        std::wstring instance(record->Data.PTR.pNameHost);
                        if (instance.empty()) continue;
                        if (std::find(self->m_instances.begin(), self->m_instances.end(), instance) ==
                            self->m_instances.end())
                            self->m_instances.push_back(std::move(instance));
                    }
                }
                catch (...)
                {
                    std::lock_guard<std::mutex> lock(self->m_mutex);
                    self->m_callbackStatus = ERROR_NOT_ENOUGH_MEMORY;
                }
                DnsRecordListFree(records, DnsFreeRecordListDeep);
            }

            if (status == ERROR_CANCELLED && self->m_cancelComplete)
                SetEvent(self->m_cancelComplete);
            else if (status != ERROR_SUCCESS)
            {
                std::lock_guard<std::mutex> lock(self->m_mutex);
                if (self->m_callbackStatus == ERROR_SUCCESS)
                    self->m_callbackStatus = status;
            }
        }

        void CloseEvents() noexcept
        {
            if (m_cancelComplete) CloseHandle(m_cancelComplete);
            m_cancelComplete = nullptr;
        }

        DNS_SERVICE_BROWSE_REQUEST m_request{};
        DNS_SERVICE_CANCEL m_cancel{};
        HANDLE m_cancelComplete = nullptr;
        std::mutex m_mutex;
        std::vector<std::wstring> m_instances;
        DWORD m_callbackStatus = ERROR_SUCCESS;
        bool m_active = false;
    };

    struct NativeRdLinkDnsSdEndpoint
    {
        std::wstring instanceName;
        std::wstring hostName;
        WORD port = 0;
        ULONG interfaceIndex = 0;
        std::vector<std::wstring> addresses;
        std::vector<std::pair<std::wstring, std::wstring>> properties;
    };

    inline bool IsNativeIpv6LinkLocalText(std::wstring_view address) noexcept
    {
        if (address.size() < 4) return false;
        auto nibble = [](wchar_t c) noexcept -> int
        {
            if (c >= L'0' && c <= L'9') return c - L'0';
            if (c >= L'a' && c <= L'f') return c - L'a' + 10;
            if (c >= L'A' && c <= L'F') return c - L'A' + 10;
            return -1;
        };
        const int a = nibble(address[0]), b = nibble(address[1]);
        const int c = nibble(address[2]), d = nibble(address[3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        const uint16_t firstWord = static_cast<uint16_t>((a << 12) | (b << 8) | (c << 4) | d);
        return (firstWord & 0xffc0) == 0xfe80; // fe80::/10
    }

    // Select exactly one current iPad-side RDLink endpoint from a completed
    // browse/resolve. Link-local IPv6 addresses need an interface scope before
    // a socket can use them; callers must supply that same discovered index.
    inline HRESULT SelectNativeSidecarRdLinkEndpoint(
        const std::vector<NativeRdLinkDnsSdEndpoint>& endpoints, ULONG requiredInterfaceIndex,
        std::wstring_view requiredVersion,
        NativeRdLinkDnsSdEndpoint& selected)
    {
        selected = {};
        if (!requiredInterfaceIndex || requiredVersion.empty()) return E_INVALIDARG;
        const NativeRdLinkDnsSdEndpoint* match = nullptr;
        for (const auto& endpoint : endpoints)
        {
            const auto version = std::find_if(endpoint.properties.begin(), endpoint.properties.end(),
                [](const auto& item) { return item.first == L"rpVr"; });
            const auto hasIdentity = std::any_of(endpoint.properties.begin(), endpoint.properties.end(),
                [](const auto& item) { return item.first == L"rpAD"; });
            const bool hasLinkLocalV6 = std::any_of(endpoint.addresses.begin(), endpoint.addresses.end(),
                [](const std::wstring& address) { return IsNativeIpv6LinkLocalText(address); });
            if (endpoint.port == 0 || endpoint.interfaceIndex != requiredInterfaceIndex ||
                version == endpoint.properties.end() || version->second != requiredVersion ||
                !hasIdentity || !hasLinkLocalV6) continue;
            if (match) return HRESULT_FROM_WIN32(ERROR_DUP_NAME);
            match = &endpoint;
        }
        if (!match) return HRESULT_FROM_WIN32(ERROR_NOT_FOUND);
        selected = *match;
        return S_OK;
    }

    // Resolves a single DNS-SD instance into its advertised endpoint. This is
    // discovery only; callers still need an accepted peer identity and the
    // authenticated Sidecar session handoff.
    class NativeRdLinkDnsSdResolver final
    {
    public:
        NativeRdLinkDnsSdResolver() = default;
        ~NativeRdLinkDnsSdResolver() { CloseEvents(); }
        NativeRdLinkDnsSdResolver(const NativeRdLinkDnsSdResolver&) = delete;
        NativeRdLinkDnsSdResolver& operator=(const NativeRdLinkDnsSdResolver&) = delete;

        HRESULT Resolve(const std::wstring& instanceName, DWORD durationMs,
            std::vector<NativeRdLinkDnsSdEndpoint>& endpoints, ULONG interfaceIndex = 0,
            void (*reportStage)(const wchar_t*) = nullptr)
        {
            endpoints.clear();
            if (m_active || instanceName.empty() || durationMs == 0 || durationMs > 60000)
                return E_INVALIDARG;

            m_cancelComplete = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_cancelComplete) return HRESULT_FROM_WIN32(GetLastError());
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                m_endpoints.clear();
                m_callbackStatus = ERROR_SUCCESS;
            }

            m_request = {};
            m_request.Version = DNS_QUERY_REQUEST_VERSION1;
            m_request.InterfaceIndex = interfaceIndex;
            m_request.QueryName = const_cast<PWSTR>(instanceName.c_str());
            m_request.pResolveCompletionCallback = &OnResolve;
            m_request.pQueryContext = this;

            if (reportStage) reportStage(L"resolve_start");
            const DNS_STATUS startStatus = DnsServiceResolve(&m_request, &m_cancel);
            if (startStatus != DNS_REQUEST_PENDING)
            {
                CloseEvents();
                m_request = {};
                m_cancel = {};
                return HRESULT_FROM_WIN32(startStatus);
            }
            m_active = true;

            // Resolve can report more than one address/result. Keep the query
            // alive for the bounded interval, then wait for the cancellation
            // callback before releasing its request and callback context.
            if (reportStage) reportStage(L"resolve_wait");
            (void)WaitForSingleObject(m_cancelComplete, durationMs);
            if (reportStage) reportStage(L"resolve_cancel");
            const DNS_STATUS cancelStatus = DnsServiceResolveCancel(&m_cancel);
            if (cancelStatus != ERROR_SUCCESS)
                return HRESULT_FROM_WIN32(cancelStatus);
            if (reportStage) reportStage(L"resolve_cancel_callback_wait");
            const DWORD cancelWait = WaitForSingleObject(m_cancelComplete, INFINITE);
            if (cancelWait != WAIT_OBJECT_0)
                return HRESULT_FROM_WIN32(GetLastError());
            m_active = false;

            HRESULT result = S_OK;
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                if (m_callbackStatus != ERROR_SUCCESS)
                    result = HRESULT_FROM_WIN32(m_callbackStatus);
                else
                    endpoints = m_endpoints;
            }
            m_request = {};
            m_cancel = {};
            CloseEvents();
            return result;
        }

    private:
        static std::wstring FormatIpv4(const IP4_ADDRESS& address)
        {
            const auto* bytes = reinterpret_cast<const BYTE*>(&address);
            wchar_t text[32]{};
            swprintf_s(text, L"%u.%u.%u.%u", bytes[0], bytes[1], bytes[2], bytes[3]);
            return text;
        }

        static std::wstring FormatIpv6(const IP6_ADDRESS& address)
        {
            wchar_t text[40]{};
            swprintf_s(text, L"%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                address.IP6Byte[0], address.IP6Byte[1], address.IP6Byte[2], address.IP6Byte[3],
                address.IP6Byte[4], address.IP6Byte[5], address.IP6Byte[6], address.IP6Byte[7],
                address.IP6Byte[8], address.IP6Byte[9], address.IP6Byte[10], address.IP6Byte[11],
                address.IP6Byte[12], address.IP6Byte[13], address.IP6Byte[14], address.IP6Byte[15]);
            return text;
        }

        static VOID WINAPI OnResolve(DWORD status, PVOID context, PDNS_SERVICE_INSTANCE instance)
        {
            auto* self = static_cast<NativeRdLinkDnsSdResolver*>(context);
            if (!self)
            {
                if (instance) DnsServiceFreeInstance(instance);
                return;
            }

            if (instance)
            {
                try
                {
                    NativeRdLinkDnsSdEndpoint endpoint;
                    if (instance->pszInstanceName) endpoint.instanceName = instance->pszInstanceName;
                    if (instance->pszHostName) endpoint.hostName = instance->pszHostName;
                    endpoint.port = instance->wPort;
                    endpoint.interfaceIndex = instance->dwInterfaceIndex;
                    if (instance->ip4Address)
                        endpoint.addresses.push_back(FormatIpv4(*instance->ip4Address));
                    if (instance->ip6Address)
                        endpoint.addresses.push_back(FormatIpv6(*instance->ip6Address));
                    for (DWORD i = 0; i < instance->dwPropertyCount; ++i)
                    {
                        const std::wstring key = instance->keys && instance->keys[i]
                            ? instance->keys[i] : L"";
                        const std::wstring value = instance->values && instance->values[i]
                            ? instance->values[i] : L"";
                        endpoint.properties.emplace_back(key, value);
                    }

                    std::lock_guard<std::mutex> lock(self->m_mutex);
                    self->m_endpoints.push_back(std::move(endpoint));
                }
                catch (...)
                {
                    std::lock_guard<std::mutex> lock(self->m_mutex);
                    self->m_callbackStatus = ERROR_NOT_ENOUGH_MEMORY;
                }
                DnsServiceFreeInstance(instance);
            }

            if (status == ERROR_CANCELLED && self->m_cancelComplete)
                SetEvent(self->m_cancelComplete);
            else if (status != ERROR_SUCCESS)
            {
                std::lock_guard<std::mutex> lock(self->m_mutex);
                if (self->m_callbackStatus == ERROR_SUCCESS)
                    self->m_callbackStatus = status;
            }
        }

        void CloseEvents() noexcept
        {
            if (m_cancelComplete) CloseHandle(m_cancelComplete);
            m_cancelComplete = nullptr;
        }

        DNS_SERVICE_RESOLVE_REQUEST m_request{};
        DNS_SERVICE_CANCEL m_cancel{};
        HANDLE m_cancelComplete = nullptr;
        std::mutex m_mutex;
        std::vector<NativeRdLinkDnsSdEndpoint> m_endpoints;
        DWORD m_callbackStatus = ERROR_SUCCESS;
        bool m_active = false;
    };
}
