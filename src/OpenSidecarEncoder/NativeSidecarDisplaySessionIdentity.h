#pragma once

#include "NativeSidecarSessionUuid.h"
#include "Suite5RtpTransform.h"

#include <set>

namespace OpenSidecar
{
    // Owns the locally generated identity shared by the SidecarCore init
    // transfer and the media runtime. This only correlates our own messages;
    // it does not prove peer admission or that a live peer accepted the UUID.
    class NativeSidecarDisplaySessionIdentity final
    {
    public:
        NativeSidecarDisplaySessionIdentity() = default;
        NativeSidecarDisplaySessionIdentity(const NativeSidecarDisplaySessionIdentity&) = delete;
        NativeSidecarDisplaySessionIdentity& operator=(const NativeSidecarDisplaySessionIdentity&) = delete;
        NativeSidecarDisplaySessionIdentity(NativeSidecarDisplaySessionIdentity&&) noexcept = default;
        NativeSidecarDisplaySessionIdentity& operator=(NativeSidecarDisplaySessionIdentity&&) noexcept = default;

        HRESULT Acquire(NativeSidecarSessionUuidRegistry& registry) noexcept
        {
            if (m_Lease.IsValid()) return E_UNEXPECTED;
            return registry.Generate(m_Lease);
        }

        // Reuse a caller-generated session UUID so a reconnect keeps the same
        // Sidecar display request identity (the iPad resumes that session
        // instead of treating the connection as a new display request).
        HRESULT Acquire(const SidecarSessionId& uuid,
            NativeSidecarSessionUuidRegistry& registry) noexcept
        {
            if (m_Lease.IsValid()) return E_UNEXPECTED;
            return registry.TryAcquire(uuid, m_Lease);
        }

        bool IsValid() const noexcept { return m_Lease.IsValid(); }
        uint32_t RequestId() const noexcept { return m_Lease.RequestId(); }
        const SidecarSessionId& Uuid() const noexcept { return m_Lease.Uuid(); }

        // SidecarCore allocates transfer IDs as collision-checked random
        // 31-bit map handles within a request's transfer map. Keep each ID
        // reserved for this display-session identity's lifetime.
        HRESULT GenerateTransferId(uint32_t& transferId) noexcept
        {
            transferId = 0;
            if (!m_Lease.IsValid()) return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
            for (unsigned int attempt = 0; attempt < 64; ++attempt)
            {
                uint32_t candidate = 0;
                const NTSTATUS status = BCryptGenRandom(nullptr,
                    reinterpret_cast<PUCHAR>(&candidate), sizeof(candidate),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG);
                if (status < 0) return HRESULT_FROM_NT(status);
                candidate &= 0x7FFFFFFFu;
                if (candidate == 0) continue;
                try
                {
                    if (m_ActiveTransferIds.insert(candidate).second)
                    {
                        transferId = candidate;
                        return S_OK;
                    }
                }
                catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
                catch (...) { return E_FAIL; }
            }
            return HRESULT_FROM_WIN32(ERROR_RETRY);
        }

        // The lease is authoritative for both outputs. Any caller-provided
        // init UUID is replaced so the transfer builder and media adapter
        // cannot accidentally use different local values.
        HRESULT BuildInitTransferMessages(SidecarDisplayInit init,
            uint32_t transferId, std::vector<RapportOpackValue>& messages) const
        {
            if (!m_Lease.IsValid()) return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
            init.SessionUuid = m_Lease.Uuid();
            return BuildSidecarDisplayInitTransferMessages(init, transferId, messages);
        }

        HRESULT CreateMediaSessionId(CallerSuppliedSidecarSessionId& output) const noexcept
        {
            output.Clear();
            if (!m_Lease.IsValid()) return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
            return CallerSuppliedSidecarSessionId::FromBytes(m_Lease.Uuid(), output);
        }

    private:
        NativeSidecarSessionUuidRegistry::Lease m_Lease;
        std::set<uint32_t> m_ActiveTransferIds;
    };
}
