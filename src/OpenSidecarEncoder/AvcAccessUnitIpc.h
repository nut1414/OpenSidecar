#pragma once

// Versioned byte-stream framing for moving encoded AVC access units from the
// IddCx encoder worker to the native Sidecar sender process. This is transport
// framing only; pipe creation, authentication and lifecycle are owned by the
// caller.

#include <Windows.h>

#include <array>
#include <algorithm>
#include <cstdint>
#include <limits>
#include <mutex>
#include <new>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    constexpr uint16_t kAvcAccessUnitIpcVersion = 1;
    constexpr size_t kAvcAccessUnitIpcHeaderSize = 32;
    constexpr uint32_t kAvcAccessUnitIpcMaxPayloadBytes = 8 * 1024 * 1024;
    constexpr uint32_t kAvcAccessUnitIpcFlagIdr = 0x1;

    struct AvcAccessUnitIpcRecord
    {
        uint64_t Sequence = 0;
        int64_t TimeHns = 0;
        bool IsIdr = false;
        std::vector<uint8_t> AnnexB;
    };

    namespace Detail
    {
        inline void StoreIpcU16(uint8_t* out, uint16_t value) noexcept
        {
            out[0] = static_cast<uint8_t>(value);
            out[1] = static_cast<uint8_t>(value >> 8);
        }

        inline void StoreIpcU32(uint8_t* out, uint32_t value) noexcept
        {
            for (size_t i = 0; i < 4; ++i) out[i] = static_cast<uint8_t>(value >> (8 * i));
        }

        inline void StoreIpcU64(uint8_t* out, uint64_t value) noexcept
        {
            for (size_t i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>(value >> (8 * i));
        }

        inline uint16_t LoadIpcU16(const uint8_t* in) noexcept
        {
            return static_cast<uint16_t>(in[0] | (static_cast<uint16_t>(in[1]) << 8));
        }

        inline uint32_t LoadIpcU32(const uint8_t* in) noexcept
        {
            uint32_t value = 0;
            for (size_t i = 0; i < 4; ++i) value |= static_cast<uint32_t>(in[i]) << (8 * i);
            return value;
        }

        inline uint64_t LoadIpcU64(const uint8_t* in) noexcept
        {
            uint64_t value = 0;
            for (size_t i = 0; i < 8; ++i) value |= static_cast<uint64_t>(in[i]) << (8 * i);
            return value;
        }

        inline bool IsValidIpcAnnexB(const uint8_t* data, size_t size) noexcept
        {
            return data && size >= 5 && size <= kAvcAccessUnitIpcMaxPayloadBytes &&
                data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 1;
        }

        inline HRESULT TransferIpcBytes(HANDLE pipe, uint8_t* bytes, size_t size,
            bool write, bool allowCleanEof = false) noexcept
        {
            size_t offset = 0;
            while (offset < size)
            {
                const DWORD request = static_cast<DWORD>((std::min)(
                size - offset, static_cast<size_t>((std::numeric_limits<DWORD>::max)())));
                DWORD transferred = 0;
                const BOOL ok = write
                    ? WriteFile(pipe, bytes + offset, request, &transferred, nullptr)
                    : ReadFile(pipe, bytes + offset, request, &transferred, nullptr);
                if (!ok)
                {
                    const DWORD error = GetLastError();
                    if (!write && allowCleanEof && offset == 0 &&
                        (error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF)) return S_FALSE;
                    return HRESULT_FROM_WIN32(error);
                }
                if (transferred == 0)
                {
                    if (!write && allowCleanEof && offset == 0) return S_FALSE;
                    return HRESULT_FROM_WIN32(write ? ERROR_WRITE_FAULT : ERROR_HANDLE_EOF);
                }
                offset += transferred;
            }
            return S_OK;
        }
    }

    inline HRESULT WriteAvcAccessUnitIpcRecord(HANDLE byteStream,
        const AvcAccessUnitIpcRecord& record)
    {
        if (!byteStream || byteStream == INVALID_HANDLE_VALUE || record.TimeHns < 0 ||
            !Detail::IsValidIpcAnnexB(record.AnnexB.data(), record.AnnexB.size()))
            return E_INVALIDARG;

        std::array<uint8_t, kAvcAccessUnitIpcHeaderSize> header{};
        header[0] = 'O'; header[1] = 'S'; header[2] = 'A'; header[3] = 'U';
        Detail::StoreIpcU16(header.data() + 4, kAvcAccessUnitIpcVersion);
        Detail::StoreIpcU16(header.data() + 6, static_cast<uint16_t>(header.size()));
        Detail::StoreIpcU32(header.data() + 8, record.IsIdr ? kAvcAccessUnitIpcFlagIdr : 0);
        Detail::StoreIpcU32(header.data() + 12, static_cast<uint32_t>(record.AnnexB.size()));
        Detail::StoreIpcU64(header.data() + 16, static_cast<uint64_t>(record.TimeHns));
        Detail::StoreIpcU64(header.data() + 24, record.Sequence);

        HRESULT hr = Detail::TransferIpcBytes(byteStream, header.data(), header.size(), true);
        if (FAILED(hr)) return hr;
        return Detail::TransferIpcBytes(byteStream,
            const_cast<uint8_t*>(record.AnnexB.data()), record.AnnexB.size(), true);
    }

    inline HRESULT ReadAvcAccessUnitIpcRecord(HANDLE byteStream, AvcAccessUnitIpcRecord& record)
    {
        if (!byteStream || byteStream == INVALID_HANDLE_VALUE) return E_INVALIDARG;
        std::array<uint8_t, kAvcAccessUnitIpcHeaderSize> header{};
        const HRESULT readHeader = Detail::TransferIpcBytes(
            byteStream, header.data(), header.size(), false, true);
        if (readHeader != S_OK) return readHeader;

        const uint32_t flags = Detail::LoadIpcU32(header.data() + 8);
        const uint32_t payloadSize = Detail::LoadIpcU32(header.data() + 12);
        const uint64_t timeHns = Detail::LoadIpcU64(header.data() + 16);
        if (header[0] != 'O' || header[1] != 'S' || header[2] != 'A' || header[3] != 'U' ||
            Detail::LoadIpcU16(header.data() + 4) != kAvcAccessUnitIpcVersion ||
            Detail::LoadIpcU16(header.data() + 6) != kAvcAccessUnitIpcHeaderSize ||
            (flags & ~kAvcAccessUnitIpcFlagIdr) != 0 || payloadSize < 5 ||
            payloadSize > kAvcAccessUnitIpcMaxPayloadBytes ||
            timeHns > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        AvcAccessUnitIpcRecord parsed{};
        parsed.Sequence = Detail::LoadIpcU64(header.data() + 24);
        parsed.TimeHns = static_cast<int64_t>(timeHns);
        parsed.IsIdr = (flags & kAvcAccessUnitIpcFlagIdr) != 0;
        try { parsed.AnnexB.resize(payloadSize); }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }

        const HRESULT readPayload = Detail::TransferIpcBytes(
            byteStream, parsed.AnnexB.data(), parsed.AnnexB.size(), false);
        if (FAILED(readPayload)) return readPayload;
        if (!Detail::IsValidIpcAnnexB(parsed.AnnexB.data(), parsed.AnnexB.size()))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        record = std::move(parsed);
        return S_OK;
    }

    // Thread-safe callback adapter for AvcFrameConsumer. The HANDLE must be a
    // connected local byte stream; its creator owns access control and lifetime.
    class AvcAccessUnitIpcStreamWriter final
    {
    public:
        explicit AvcAccessUnitIpcStreamWriter(HANDLE byteStream) noexcept
            : m_ByteStream(byteStream) {}

        HRESULT Push(const uint8_t* data, size_t size, bool isIdr, LONGLONG timeHns)
        {
            if (!Detail::IsValidIpcAnnexB(data, size) || timeHns < 0)
                return E_INVALIDARG;
            std::lock_guard<std::mutex> lock(m_Mutex);
            if (FAILED(m_Failure)) return m_Failure;
            if (m_NextSequence == (std::numeric_limits<uint64_t>::max)())
                return HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW);

            AvcAccessUnitIpcRecord record{};
            record.Sequence = m_NextSequence;
            record.TimeHns = timeHns;
            record.IsIdr = isIdr;
            try { record.AnnexB.assign(data, data + size); }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
            catch (...) { return E_FAIL; }

            m_Failure = WriteAvcAccessUnitIpcRecord(m_ByteStream, record);
            if (FAILED(m_Failure)) return m_Failure;
            ++m_NextSequence;
            return S_OK;
        }

        uint64_t NextSequence() const noexcept
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            return m_NextSequence;
        }

    private:
        HANDLE m_ByteStream = INVALID_HANDLE_VALUE;
        mutable std::mutex m_Mutex;
        uint64_t m_NextSequence = 0;
        HRESULT m_Failure = S_OK;
    };

    // Session-side adapter. It rejects gaps/replays before a record can reach
    // the native sender; clean EOF is reported as S_FALSE.
    class AvcAccessUnitIpcStreamReader final
    {
    public:
        explicit AvcAccessUnitIpcStreamReader(HANDLE byteStream) noexcept
            : m_ByteStream(byteStream) {}

        HRESULT Read(AvcAccessUnitIpcRecord& record)
        {
            if (m_Failed) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            AvcAccessUnitIpcRecord parsed{};
            const HRESULT hr = ReadAvcAccessUnitIpcRecord(m_ByteStream, parsed);
            if (hr == S_FALSE) return S_FALSE;
            if (FAILED(hr))
            {
                m_Failed = true;
                return hr;
            }
            if (hr != S_OK)
            {
                m_Failed = true;
                return E_UNEXPECTED;
            }
            if (parsed.Sequence != m_NextSequence ||
                m_NextSequence == (std::numeric_limits<uint64_t>::max)())
            {
                m_Failed = true;
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            ++m_NextSequence;
            record = std::move(parsed);
            return S_OK;
        }

        uint64_t NextSequence() const noexcept { return m_NextSequence; }

    private:
        HANDLE m_ByteStream = INVALID_HANDLE_VALUE;
        uint64_t m_NextSequence = 0;
        bool m_Failed = false;
    };
}
