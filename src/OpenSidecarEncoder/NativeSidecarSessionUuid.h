#pragma once

#include <array>
#include <bcrypt.h>
#include <cstdint>
#include <memory>
#include <mutex>
#include <new>
#include <set>
#include <windows.h>

#include "RapportOpackStreamStart.h"

namespace OpenSidecar
{
    // Generates a fresh, canonical-order UUID for a locally initiated
    // Sidecar display session. Bytes are serialized in NSUUID getUUIDBytes
    // order (the same order expected by the init message and suite-5 KDF),
    // not by copying the in-memory layout of a Windows GUID.
    inline HRESULT GenerateNativeSidecarSessionUuid(
        std::array<uint8_t, 16>& uuid) noexcept
    {
        uuid.fill(0);
        const NTSTATUS status = BCryptGenRandom(nullptr, uuid.data(),
            static_cast<ULONG>(uuid.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0)
        {
            SecureZeroMemory(uuid.data(), uuid.size());
            return HRESULT_FROM_NT(status);
        }

        // NSUUID creates random UUIDs. Set the conventional version/variant
        // bits while keeping the 16-byte protocol representation unchanged.
        uuid[6] = static_cast<uint8_t>((uuid[6] & 0x0F) | 0x40);
        uuid[8] = static_cast<uint8_t>((uuid[8] & 0x3F) | 0x80);
        return S_OK;
    }

    // Tracks the 32-bit request-ID namespace for simultaneous host sessions.
    // macOS regenerates a UUID when its first four bytes collide with another
    // live SidecarRequest. Keep the same invariant for a long-lived Windows
    // host; the lease must live until that request/session is torn down.
    class NativeSidecarSessionUuidRegistry final
    {
        struct State final
        {
            std::mutex Mutex;
            std::set<uint32_t> ActiveRequestIds;
        };

    public:
        class Lease final
        {
        public:
            Lease() = default;
            Lease(const Lease&) = delete;
            Lease& operator=(const Lease&) = delete;
            Lease(Lease&& other) noexcept
                : m_State(std::move(other.m_State)), m_Uuid(other.m_Uuid),
                  m_RequestId(other.m_RequestId)
            {
                other.m_Uuid.fill(0);
                other.m_RequestId = 0;
            }
            Lease& operator=(Lease&& other) noexcept
            {
                if (this != &other)
                {
                    Reset();
                    m_State = std::move(other.m_State);
                    m_Uuid = other.m_Uuid;
                    m_RequestId = other.m_RequestId;
                    other.m_Uuid.fill(0);
                    other.m_RequestId = 0;
                }
                return *this;
            }
            ~Lease() { Reset(); }

            bool IsValid() const noexcept { return static_cast<bool>(m_State); }
            const std::array<uint8_t, 16>& Uuid() const noexcept { return m_Uuid; }
            uint32_t RequestId() const noexcept { return m_RequestId; }

            void Reset() noexcept
            {
                if (m_State)
                {
                    try
                    {
                        std::lock_guard<std::mutex> lock(m_State->Mutex);
                        m_State->ActiveRequestIds.erase(m_RequestId);
                    }
                    catch (...) {}
                    m_State.reset();
                }
                m_Uuid.fill(0);
                m_RequestId = 0;
            }

        private:
            friend class NativeSidecarSessionUuidRegistry;
            Lease(std::shared_ptr<State> state,
                const std::array<uint8_t, 16>& uuid, uint32_t requestId) noexcept
                : m_State(std::move(state)), m_Uuid(uuid), m_RequestId(requestId) {}

            std::shared_ptr<State> m_State;
            std::array<uint8_t, 16> m_Uuid{};
            uint32_t m_RequestId = 0;
        };

        NativeSidecarSessionUuidRegistry()
            : m_State(std::make_shared<State>()) {}
        NativeSidecarSessionUuidRegistry(const NativeSidecarSessionUuidRegistry&) = delete;
        NativeSidecarSessionUuidRegistry& operator=(const NativeSidecarSessionUuidRegistry&) = delete;

        // Reserve a known UUID. A collision is checked on the actual 32-bit
        // Sidecar request ID, not on all 128 UUID bits.
        HRESULT TryAcquire(const std::array<uint8_t, 16>& uuid, Lease& lease) noexcept
        {
            if (lease.IsValid()) return E_UNEXPECTED;
            const uint32_t requestId = SidecarRequestIdFromSessionUuid(uuid);
            if (requestId == 0) return E_INVALIDARG;
            try
            {
                std::lock_guard<std::mutex> lock(m_State->Mutex);
                if (!m_State->ActiveRequestIds.insert(requestId).second)
                    return HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS);
                lease = Lease(m_State, uuid, requestId);
                return S_OK;
            }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }
        }

        HRESULT Generate(Lease& lease) noexcept
        {
            if (lease.IsValid()) return E_UNEXPECTED;
            for (unsigned int attempt = 0; attempt < 64; ++attempt)
            {
                std::array<uint8_t, 16> uuid{};
                const HRESULT generated = GenerateNativeSidecarSessionUuid(uuid);
                if (FAILED(generated)) return generated;
                const HRESULT acquired = TryAcquire(uuid, lease);
                SecureZeroMemory(uuid.data(), uuid.size());
                if (acquired == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)) continue;
                if (acquired == E_INVALIDARG) continue; // zero is reserved by the transfer API
                return acquired;
            }
            return HRESULT_FROM_WIN32(ERROR_RETRY);
        }

    private:
        std::shared_ptr<State> m_State;
    };

    // Device workers share one request-ID namespace, even when Windows
    // attaches more than one compatible device at the same time.
    inline NativeSidecarSessionUuidRegistry& NativeSidecarProcessSessionUuidRegistry()
    {
        static NativeSidecarSessionUuidRegistry registry;
        return registry;
    }
}
