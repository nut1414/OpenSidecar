#pragma once

#include "RapportCompanionLinkAdvertisement.h"

#include <windns.h>

#include <atomic>
#include <string>

namespace OpenSidecar
{
    // Publishes one caller-sourced Companion Link profile on a selected
    // interface. The caller owns the TCP listener and must supply its actual
    // bound port, address, host name and complete local TXT profile.
    class NativeCompanionLinkDnsSdPublisher final
    {
    public:
        NativeCompanionLinkDnsSdPublisher() = default;
        ~NativeCompanionLinkDnsSdPublisher() { Stop(); }
        NativeCompanionLinkDnsSdPublisher(const NativeCompanionLinkDnsSdPublisher&) = delete;
        NativeCompanionLinkDnsSdPublisher& operator=(const NativeCompanionLinkDnsSdPublisher&) = delete;

        HRESULT Start(const std::wstring& instanceLabel, const std::wstring& hostName,
            const IP6_ADDRESS& address, uint16_t port, uint32_t interfaceIndex,
            const RapportCompanionLinkAdvertisement& advertisement,
            DWORD registrationTimeoutMs = 10000)
        {
            if (m_instance || m_completion || instanceLabel.empty() || instanceLabel.size() > 63 ||
                instanceLabel.find_first_of(L".\r\n\t") != std::wstring::npos || hostName.empty() ||
                port == 0 || interfaceIndex == 0 ||
                !ValidateRapportCompanionLinkAdvertisement(advertisement))
                return E_INVALIDARG;
            try
            {
                m_keys.reserve(advertisement.TxtItems.size());
                m_values.reserve(advertisement.TxtItems.size());
                for (const auto& item : advertisement.TxtItems)
                {
                    m_keys.push_back(item.first);
                    m_values.push_back(item.second);
                }
                m_keyPointers.reserve(m_keys.size());
                m_valuePointers.reserve(m_values.size());
                for (const auto& key : m_keys) m_keyPointers.push_back(key.c_str());
                for (const auto& value : m_values) m_valuePointers.push_back(value.c_str());
            }
            catch (const std::bad_alloc&)
            {
                ClearTxt();
                return E_OUTOFMEMORY;
            }

            m_completion = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!m_completion)
            {
                ClearTxt();
                return HRESULT_FROM_WIN32(GetLastError());
            }
            IP6_ADDRESS addressCopy = address;
            const std::wstring instanceName = instanceLabel + L"._companion-link._tcp.local";
            m_instance = DnsServiceConstructInstance(instanceName.c_str(), hostName.c_str(),
                nullptr, &addressCopy, port, 0, 0,
                static_cast<ULONG>(m_keys.size()), m_keyPointers.data(), m_valuePointers.data());
            if (!m_instance)
            {
                const HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
                CloseEvent();
                ClearTxt();
                return hr;
            }
            m_request = {};
            m_request.Version = DNS_QUERY_REQUEST_VERSION1;
            m_request.InterfaceIndex = interfaceIndex;
            m_request.pServiceInstance = m_instance;
            m_request.pRegisterCompletionCallback = &OnComplete;
            m_request.pQueryContext = this;
            m_request.unicastEnabled = FALSE;
            ResetEvent(m_completion);
            m_callbackStatus.store(ERROR_IO_PENDING, std::memory_order_relaxed);
            const DWORD status = DnsServiceRegister(&m_request, &m_cancel);
            if (status != DNS_REQUEST_PENDING)
            {
                FreeInstance();
                CloseEvent();
                ClearTxt();
                return HRESULT_FROM_WIN32(status);
            }
            m_registrationPending = true;
            return WaitForRegistration(registrationTimeoutMs);
        }

        HRESULT WaitForRegistration(DWORD timeoutMs)
        {
            if (m_registered && !m_deregistering) return S_OK;
            if (!m_registrationPending || !m_completion) return E_UNEXPECTED;
            const DWORD wait = WaitForSingleObject(m_completion, timeoutMs);
            if (wait == WAIT_TIMEOUT) return HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            if (wait != WAIT_OBJECT_0) return HRESULT_FROM_WIN32(GetLastError());
            m_registrationPending = false;
            const DWORD status = m_callbackStatus.load(std::memory_order_acquire);
            if (m_deregistering)
            {
                m_deregistering = false;
                if (status == ERROR_SUCCESS)
                {
                    FreeInstance();
                    CloseEvent();
                    ClearTxt();
                    return S_OK;
                }
                m_registered = true;
                return HRESULT_FROM_WIN32(status);
            }
            if (status != ERROR_SUCCESS)
            {
                FreeInstance();
                CloseEvent();
                ClearTxt();
                return HRESULT_FROM_WIN32(status);
            }
            m_registered = true;
            return S_OK;
        }

        HRESULT Stop()
        {
            if (!m_instance)
            {
                CloseEvent();
                ClearTxt();
                return S_OK;
            }
            if (m_registrationPending)
            {
                const HRESULT waitHr = WaitForRegistration(INFINITE);
                if (FAILED(waitHr) && !m_instance) return waitHr;
            }
            if (m_registered)
            {
                ResetEvent(m_completion);
                m_callbackStatus.store(ERROR_IO_PENDING, std::memory_order_relaxed);
                m_deregistering = true;
                const DWORD status = DnsServiceDeRegister(&m_request, nullptr);
                if (status != DNS_REQUEST_PENDING)
                {
                    m_deregistering = false;
                    return HRESULT_FROM_WIN32(status);
                }
                m_registrationPending = true;
                return WaitForRegistration(INFINITE);
            }
            FreeInstance();
            CloseEvent();
            ClearTxt();
            return S_OK;
        }

        bool IsRegistered() const noexcept { return m_registered; }

    private:
        static VOID WINAPI OnComplete(DWORD status, PVOID context, PDNS_SERVICE_INSTANCE instance)
        {
            if (instance) DnsServiceFreeInstance(instance);
            auto* self = static_cast<NativeCompanionLinkDnsSdPublisher*>(context);
            if (!self) return;
            self->m_callbackStatus.store(status, std::memory_order_release);
            if (self->m_completion) SetEvent(self->m_completion);
        }

        void FreeInstance() noexcept
        {
            if (m_instance) DnsServiceFreeInstance(m_instance);
            m_instance = nullptr;
            m_request = {};
            m_cancel = {};
            m_registered = false;
            m_registrationPending = false;
        }

        void CloseEvent() noexcept
        {
            if (m_completion) CloseHandle(m_completion);
            m_completion = nullptr;
        }

        void ClearTxt() noexcept
        {
            m_keyPointers.clear();
            m_valuePointers.clear();
            m_keys.clear();
            m_values.clear();
        }

        DNS_SERVICE_REGISTER_REQUEST m_request{};
        DNS_SERVICE_CANCEL m_cancel{};
        PDNS_SERVICE_INSTANCE m_instance = nullptr;
        HANDLE m_completion = nullptr;
        std::atomic<DWORD> m_callbackStatus{ ERROR_SUCCESS };
        std::vector<std::wstring> m_keys;
        std::vector<std::wstring> m_values;
        std::vector<PCWSTR> m_keyPointers;
        std::vector<PCWSTR> m_valuePointers;
        bool m_registered = false;
        bool m_registrationPending = false;
        bool m_deregistering = false;
    };
}
