#pragma once

#include "NativeNcmDiscoveryPump.h"
#include "NativeNcmTcpActiveOpen.h"
#include "NcmBulkChannel.h"
#include "NcmIpv6TcpDuplexStream.h"
#include "ReferenceHostIdentity.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace OpenSidecar::RemoteXpc
{
    inline constexpr uint16_t kDefaultRsdPort = 58783u; // 0xE59F observed in macOS remoted
    inline constexpr uint32_t kWrapperMagic = 0x29B00B92u;
    inline constexpr uint32_t kWrapperFlagAlwaysSet = 0x00000001u;
    inline constexpr uint32_t kWrapperFlagData = 0x00000100u;
    inline constexpr uint32_t kWrapperFlagChannelReady = 0x00000200u;
    inline constexpr uint32_t kWrapperFlagInitHandshake = 0x00400000u;

    inline constexpr uint32_t kXpcMagic = 0x42133742u;
    inline constexpr uint32_t kXpcVersion = 5u;

    enum class XpcType : uint32_t
    {
        Null = 0x00001000u,
        Bool = 0x00002000u,
        Int64 = 0x00003000u,
        Uint64 = 0x00004000u,
        Double = 0x00005000u,
        Date = 0x00007000u,
        Data = 0x00008000u,
        String = 0x00009000u,
        Uuid = 0x0000A000u,
        Array = 0x0000E000u,
        Dictionary = 0x0000F000u,
    };

    struct XpcDictEntry;

    struct XpcValue
    {
        XpcType Type = XpcType::Null;
        bool BoolValue = false;
        int64_t Int64Value = 0;
        uint64_t Uint64Value = 0;
        double DoubleValue = 0.0;
        std::array<uint8_t, 16> UuidValue{};
        std::string StringValue;
        std::vector<uint8_t> DataValue;
        std::vector<XpcValue> ArrayValue;
        std::vector<XpcDictEntry> DictValue;

        static XpcValue MakeBool(bool v)
        {
            XpcValue x;
            x.Type = XpcType::Bool;
            x.BoolValue = v;
            return x;
        }
        static XpcValue MakeInt64(int64_t v)
        {
            XpcValue x;
            x.Type = XpcType::Int64;
            x.Int64Value = v;
            return x;
        }
        static XpcValue MakeUint64(uint64_t v)
        {
            XpcValue x;
            x.Type = XpcType::Uint64;
            x.Uint64Value = v;
            return x;
        }
        static XpcValue MakeString(std::string s)
        {
            XpcValue x;
            x.Type = XpcType::String;
            x.StringValue = std::move(s);
            return x;
        }
        static XpcValue MakeUuid(const std::array<uint8_t, 16>& u)
        {
            XpcValue x;
            x.Type = XpcType::Uuid;
            x.UuidValue = u;
            return x;
        }
        static XpcValue MakeData(std::vector<uint8_t> d)
        {
            XpcValue x;
            x.Type = XpcType::Data;
            x.DataValue = std::move(d);
            return x;
        }
        static inline XpcValue MakeDict(std::vector<XpcDictEntry> entries = {});
        inline const XpcValue* Find(std::string_view key) const noexcept;
    };

    struct XpcDictEntry
    {
        std::string Key;
        XpcValue Value;
    };

    inline XpcValue XpcValue::MakeDict(std::vector<XpcDictEntry> entries)
    {
        XpcValue x;
        x.Type = XpcType::Dictionary;
        x.DictValue = std::move(entries);
        return x;
    }

    inline const XpcValue* XpcValue::Find(std::string_view key) const noexcept
    {
        if (Type != XpcType::Dictionary) return nullptr;
        for (const auto& entry : DictValue)
        {
            if (entry.Key == key) return &entry.Value;
        }
        return nullptr;
    }

    namespace Detail
    {
        inline void AppendLe32(std::vector<uint8_t>& out, uint32_t v)
        {
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
        }

        inline void AppendLe64(std::vector<uint8_t>& out, uint64_t v)
        {
            for (int i = 0; i < 8; ++i)
                out.push_back(static_cast<uint8_t>((v >> (8 * i)) & 0xFFu));
        }

        inline void AppendBe24(std::vector<uint8_t>& out, uint32_t v)
        {
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
        }

        inline void AppendBe32(std::vector<uint8_t>& out, uint32_t v)
        {
            out.push_back(static_cast<uint8_t>((v >> 24) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 16) & 0xFFu));
            out.push_back(static_cast<uint8_t>((v >> 8) & 0xFFu));
            out.push_back(static_cast<uint8_t>(v & 0xFFu));
        }

        inline uint32_t ReadLe32(const uint8_t* p) noexcept
        {
            return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
                (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
        }

        inline uint64_t ReadLe64(const uint8_t* p) noexcept
        {
            uint64_t v = 0;
            for (int i = 0; i < 8; ++i) v |= uint64_t(p[i]) << (8 * i);
            return v;
        }

        inline uint32_t ReadBe24(const uint8_t* p) noexcept
        {
            return (uint32_t(p[0]) << 16) | (uint32_t(p[1]) << 8) | uint32_t(p[2]);
        }

        inline uint32_t ReadBe32(const uint8_t* p) noexcept
        {
            return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        }

        inline size_t Align4(size_t n) noexcept
        {
            return (n + 3u) & ~size_t(3u);
        }

        inline void AppendCStringAligned4(std::vector<uint8_t>& out, std::string_view s)
        {
            const size_t rawLen = s.size() + 1u;
            out.insert(out.end(), s.begin(), s.end());
            out.push_back(0);
            const size_t aligned = Align4(rawLen);
            for (size_t i = rawLen; i < aligned; ++i) out.push_back(0);
        }

        inline bool EncodeXpcBody(const XpcValue& val, std::vector<uint8_t>& out, int depth)
        {
            if (depth > 16) return false;
            AppendLe32(out, static_cast<uint32_t>(val.Type));
            switch (val.Type)
            {
            case XpcType::Null:
                return true;
            case XpcType::Bool:
                AppendLe32(out, val.BoolValue ? 1u : 0u);
                return true;
            case XpcType::Int64:
            case XpcType::Date:
                AppendLe64(out, static_cast<uint64_t>(val.Int64Value));
                return true;
            case XpcType::Uint64:
                AppendLe64(out, val.Uint64Value);
                return true;
            case XpcType::Double:
            {
                uint64_t bits = 0;
                std::memcpy(&bits, &val.DoubleValue, sizeof(bits));
                AppendLe64(out, bits);
                return true;
            }
            case XpcType::Data:
            {
                if (val.DataValue.size() > 0x0FFFFFFFu) return false;
                AppendLe32(out, static_cast<uint32_t>(val.DataValue.size()));
                out.insert(out.end(), val.DataValue.begin(), val.DataValue.end());
                const size_t aligned = Align4(val.DataValue.size());
                for (size_t i = val.DataValue.size(); i < aligned; ++i) out.push_back(0);
                return true;
            }
            case XpcType::String:
            {
                if (val.StringValue.size() > 0x0FFFFFFEu) return false;
                AppendLe32(out, static_cast<uint32_t>(val.StringValue.size() + 1u));
                AppendCStringAligned4(out, val.StringValue);
                return true;
            }
            case XpcType::Uuid:
                out.insert(out.end(), val.UuidValue.begin(), val.UuidValue.end());
                return true;
            case XpcType::Array:
            {
                std::vector<uint8_t> inner;
                AppendLe32(inner, static_cast<uint32_t>(val.ArrayValue.size()));
                for (const auto& item : val.ArrayValue)
                {
                    if (!EncodeXpcBody(item, inner, depth + 1)) return false;
                }
                AppendLe32(out, static_cast<uint32_t>(inner.size()));
                out.insert(out.end(), inner.begin(), inner.end());
                return true;
            }
            case XpcType::Dictionary:
            {
                std::vector<uint8_t> inner;
                AppendLe32(inner, static_cast<uint32_t>(val.DictValue.size()));
                for (const auto& entry : val.DictValue)
                {
                    AppendCStringAligned4(inner, entry.Key);
                    if (!EncodeXpcBody(entry.Value, inner, depth + 1)) return false;
                }
                AppendLe32(out, static_cast<uint32_t>(inner.size()));
                out.insert(out.end(), inner.begin(), inner.end());
                return true;
            }
            default:
                return false;
            }
        }

        inline bool DecodeXpcBody(const uint8_t* data, size_t size, size_t& offset,
            XpcValue& out, int depth)
        {
            if (depth > 16 || size - offset < 4) return false;
            const uint32_t rawType = ReadLe32(data + offset);
            offset += 4;
            out = {};
            out.Type = static_cast<XpcType>(rawType);
            switch (out.Type)
            {
            case XpcType::Null:
                return true;
            case XpcType::Bool:
                if (size - offset < 4) return false;
                out.BoolValue = ReadLe32(data + offset) != 0;
                offset += 4;
                return true;
            case XpcType::Int64:
            case XpcType::Date:
                if (size - offset < 8) return false;
                out.Int64Value = static_cast<int64_t>(ReadLe64(data + offset));
                offset += 8;
                return true;
            case XpcType::Uint64:
                if (size - offset < 8) return false;
                out.Uint64Value = ReadLe64(data + offset);
                offset += 8;
                return true;
            case XpcType::Double:
            {
                if (size - offset < 8) return false;
                const uint64_t bits = ReadLe64(data + offset);
                std::memcpy(&out.DoubleValue, &bits, sizeof(out.DoubleValue));
                offset += 8;
                return true;
            }
            case XpcType::Data:
            {
                if (size - offset < 4) return false;
                const uint32_t len = ReadLe32(data + offset);
                offset += 4;
                const size_t aligned = Align4(len);
                if (aligned < len || size - offset < aligned) return false;
                out.DataValue.assign(data + offset, data + offset + len);
                offset += aligned;
                return true;
            }
            case XpcType::String:
            {
                if (size - offset < 4) return false;
                const uint32_t len = ReadLe32(data + offset);
                offset += 4;
                const size_t aligned = Align4(len);
                if (aligned < len || size - offset < aligned) return false;
                size_t textLen = len;
                while (textLen > 0 && data[offset + textLen - 1] == 0) --textLen;
                out.StringValue.assign(reinterpret_cast<const char*>(data + offset), textLen);
                offset += aligned;
                return true;
            }
            case XpcType::Uuid:
                if (size - offset < 16) return false;
                std::copy_n(data + offset, 16, out.UuidValue.begin());
                offset += 16;
                return true;
            case XpcType::Array:
            {
                if (size - offset < 8) return false;
                const uint32_t byteLen = ReadLe32(data + offset);
                offset += 4;
                if (size - offset < byteLen || byteLen < 4) return false;
                const size_t endOff = offset + byteLen;
                const uint32_t count = ReadLe32(data + offset);
                offset += 4;
                if (count > 4096) return false;
                out.ArrayValue.reserve(count);
                for (uint32_t i = 0; i < count; ++i)
                {
                    XpcValue elem;
                    if (!DecodeXpcBody(data, endOff, offset, elem, depth + 1)) return false;
                    out.ArrayValue.push_back(std::move(elem));
                }
                offset = endOff;
                return true;
            }
            case XpcType::Dictionary:
            {
                if (size - offset < 8) return false;
                const uint32_t byteLen = ReadLe32(data + offset);
                offset += 4;
                if (size - offset < byteLen || byteLen < 4) return false;
                const size_t endOff = offset + byteLen;
                const uint32_t count = ReadLe32(data + offset);
                offset += 4;
                if (count > 4096) return false;
                out.DictValue.reserve(count);
                for (uint32_t i = 0; i < count; ++i)
                {
                    size_t nulPos = offset;
                    while (nulPos < endOff && data[nulPos] != 0) ++nulPos;
                    if (nulPos >= endOff) return false;
                    std::string key(reinterpret_cast<const char*>(data + offset), nulPos - offset);
                    const size_t keyAligned = Align4((nulPos - offset) + 1u);
                    if (endOff - offset < keyAligned) return false;
                    offset += keyAligned;
                    XpcValue val;
                    if (!DecodeXpcBody(data, endOff, offset, val, depth + 1)) return false;
                    out.DictValue.push_back(XpcDictEntry{ std::move(key), std::move(val) });
                }
                offset = endOff;
                return true;
            }
            default:
                return false;
            }
        }
    }

    inline bool EncodeXpcRoot(const XpcValue& root, std::vector<uint8_t>& out)
    {
        out.clear();
        Detail::AppendLe32(out, kXpcMagic);
        Detail::AppendLe32(out, kXpcVersion);
        return Detail::EncodeXpcBody(root, out, 0);
    }

    inline bool DecodeXpcRoot(const uint8_t* data, size_t size, XpcValue& out)
    {
        if (!data || size < 12) return false;
        if (Detail::ReadLe32(data) != kXpcMagic || Detail::ReadLe32(data + 4) != kXpcVersion)
            return false;
        size_t offset = 8;
        return Detail::DecodeXpcBody(data, size, offset, out, 0) && offset <= size;
    }

    inline std::vector<uint8_t> WrapMessage(uint32_t flags, uint64_t msgId,
        const std::vector<uint8_t>& body)
    {
        std::vector<uint8_t> out;
        out.reserve(24 + body.size());
        Detail::AppendLe32(out, kWrapperMagic);
        Detail::AppendLe32(out, flags);
        Detail::AppendLe64(out, body.size());
        Detail::AppendLe64(out, msgId);
        out.insert(out.end(), body.begin(), body.end());
        return out;
    }

    inline void AppendHttp2Frame(std::vector<uint8_t>& out, uint8_t type, uint8_t flags,
        uint32_t streamId, const uint8_t* payload = nullptr, size_t len = 0)
    {
        Detail::AppendBe24(out, static_cast<uint32_t>(len));
        out.push_back(type);
        out.push_back(flags);
        Detail::AppendBe32(out, streamId & 0x7FFFFFFFu);
        if (len > 0 && payload) out.insert(out.end(), payload, payload + len);
    }

    inline std::vector<uint8_t> BuildClientPreambleBytes()
    {
        static constexpr char kH2Preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        std::vector<uint8_t> out(kH2Preface, kH2Preface + 24);

        // SETTINGS: MAX_CONCURRENT_STREAMS (3) = 100, INITIAL_WINDOW_SIZE (4) = 1048576
        const uint8_t settingsPayload[] = {
            0x00, 0x03, 0x00, 0x00, 0x00, 0x64,
            0x00, 0x04, 0x00, 0x10, 0x00, 0x00
        };
        AppendHttp2Frame(out, 0x04, 0x00, 0, settingsPayload, sizeof(settingsPayload));

        // WINDOW_UPDATE (stream 0): 983041
        const uint8_t winUpdatePayload[] = { 0x00, 0x0f, 0x00, 0x01 };
        AppendHttp2Frame(out, 0x08, 0x00, 0, winUpdatePayload, sizeof(winUpdatePayload));

        // Stream 1: HEADERS(END_HEADERS) + empty dict (0x00000001) + channel-ready (0x00000201)
        AppendHttp2Frame(out, 0x01, 0x04, 1);
        std::vector<uint8_t> emptyDict;
        EncodeXpcRoot(XpcValue::MakeDict(), emptyDict);
        const auto rootInit = WrapMessage(kWrapperFlagAlwaysSet, 0, emptyDict);
        AppendHttp2Frame(out, 0x00, 0x00, 1, rootInit.data(), rootInit.size());
        const auto rootReady = WrapMessage(kWrapperFlagAlwaysSet | kWrapperFlagChannelReady, 0, {});
        AppendHttp2Frame(out, 0x00, 0x00, 1, rootReady.data(), rootReady.size());

        // Stream 3: HEADERS(END_HEADERS) + InitHandshake|AlwaysSet (0x00400001)
        AppendHttp2Frame(out, 0x01, 0x04, 3);
        const auto replyInit = WrapMessage(kWrapperFlagInitHandshake | kWrapperFlagAlwaysSet, 0, {});
        AppendHttp2Frame(out, 0x00, 0x00, 3, replyInit.data(), replyInit.size());
        return out;
    }

    inline bool IsSafeAsciiKey(std::string_view s) noexcept
    {
        if (s.empty() || s.size() > 80)
            return false;
        for (char c : s)
        {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    inline bool IsSafeReverseDnsName(std::string_view s) noexcept
    {
        if (s.size() < 11 || s.size() > 80 || s.rfind("com.apple.", 0) != 0)
            return false;
        for (char c : s)
        {
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            if (!ok) return false;
        }
        return true;
    }

    inline std::vector<uint8_t> BuildRsdHandshakeFrame(
        const std::array<uint8_t, 16>& hostUuid, uint64_t msgId = 1)
    {
        XpcValue props = XpcValue::MakeDict({
            { "AppleInternal", XpcValue::MakeBool(false) },
            { "BootSessionUUID", XpcValue::MakeUuid(hostUuid) },
            { "BuildVersion", XpcValue::MakeString(ReferenceHostBuild()) },
            { "DeviceClass", XpcValue::MakeString("Mac") },
            { "OSInstallEnvironment", XpcValue::MakeBool(false) },
            { "OSVersion", XpcValue::MakeString(ReferenceHostOSVersion()) },
            { "ProductType", XpcValue::MakeString(ReferenceHostModel()) },
            { "RemoteXPCVersionFlags", XpcValue::MakeUint64(0x100000000000006ULL) },
            { "SensitivePropertiesVisible", XpcValue::MakeBool(false) },
            { "ThinningProductType", XpcValue::MakeString(ReferenceHostModel()) }
        });
        XpcValue dict = XpcValue::MakeDict({
            { "MessageType", XpcValue::MakeString("Handshake") },
            { "MessagingProtocolVersion", XpcValue::MakeUint64(3) },
            { "Services", XpcValue::MakeDict() },
            { "Properties", std::move(props) },
            { "UUID", XpcValue::MakeUuid(hostUuid) }
        });
        std::vector<uint8_t> body;
        EncodeXpcRoot(dict, body);
        const auto wrapped = WrapMessage(kWrapperFlagData | kWrapperFlagAlwaysSet, msgId, body);
        std::vector<uint8_t> frame;
        AppendHttp2Frame(frame, 0x00, 0x00, 1, wrapped.data(), wrapped.size());
        return frame;
    }

    struct RemoteXpcRsdStatus
    {
        bool PreambleSent = false;
        bool PeerSettingsReceived = false;
        bool SettingsAckSent = false;
        bool PeerSettingsAckReceived = false;
        bool PeerRootChannelReady = false;
        bool PeerReplyChannelReady = false;
        bool HandshakeSent = false;
        bool HandshakeReceived = false;
        bool PeerGoAway = false;
        bool PeerRstStream = false;
        bool ProtocolError = false;
        uint64_t PeerProtocolVersion = 0;
        size_t ServiceCount = 0;
        std::vector<std::string> ServiceNames;
        bool HasLockdownUntrusted = false;
        uint16_t LockdownUntrustedPort = 0;
        bool HasCoreDeviceTunnel = false;
        uint16_t CoreDeviceTunnelPort = 0;
        bool HasRemoteDisplayService = false;
        size_t PingCount = 0;
        size_t XpcMessagesDecoded = 0;
        size_t HeartbeatsReceived = 0;
        size_t HeartbeatsReplied = 0;
        size_t HeartbeatsSent = 0;
        std::string FirstXpcMessageType;
        std::vector<std::string> FirstXpcKeys;
        std::vector<std::string> LastXpcKeys;
        std::vector<std::string> LastXpcNestedKeys;
        uint8_t LastSendStage = 0;
        uint32_t RstStreamId = 0;
        uint32_t RstStreamError = 0;
        bool PeerRstStream1 = false;
        bool PeerRstStream3 = false;
        bool PeerEndStream1 = false;
        bool PeerEndStream3 = false;
    };

    // Drives a client-side Apple RemoteXPC (HTTP/2 + XPC wrapper) RSD Handshake
    // over any byte stream (NcmIpv6TcpDuplexStream or loopback tests).
    class RemoteXpcRsdSession
    {
    public:
        void BeginClient(const std::array<uint8_t, 16>& hostUuid, std::vector<uint8_t>& initialTcpOut,
            bool sendRsdHandshake = true)
        {
            m_HostUuid = hostUuid;
            m_SendRsdHandshake = sendRsdHandshake;
            m_Status = {};
            m_RxBuffer.clear();
            m_Stream1Buffer.clear();
            m_Stream3Buffer.clear();
            initialTcpOut = BuildClientPreambleBytes();
            m_Status.PreambleSent = true;
        }

        const RemoteXpcRsdStatus& Status() const noexcept { return m_Status; }
        void NoteHeartbeatSent() noexcept { ++m_Status.HeartbeatsSent; }

        bool ForceSendHandshakeIfReady(std::vector<uint8_t>& tcpOut)
        {
            tcpOut.clear();
            if (!m_Status.PeerSettingsReceived || m_Status.HandshakeSent || m_Status.ProtocolError)
                return false;
            tcpOut = BuildRsdHandshakeFrame(m_HostUuid, 1);
            m_Status.HandshakeSent = true;
            return true;
        }

        bool OnTcpReceived(const uint8_t* data, size_t size, std::vector<uint8_t>& tcpOut)
        {
            tcpOut.clear();
            if (size > 0 && data)
                m_RxBuffer.insert(m_RxBuffer.end(), data, data + size);

            while (m_RxBuffer.size() >= 9)
            {
                const uint32_t len = Detail::ReadBe24(m_RxBuffer.data());
                const uint8_t type = m_RxBuffer[3];
                const uint8_t flags = m_RxBuffer[4];
                const uint32_t streamId = Detail::ReadBe32(m_RxBuffer.data() + 5) & 0x7FFFFFFFu;
                if (len > (1u << 22))
                {
                    m_Status.ProtocolError = true;
                    return false;
                }
                if (m_RxBuffer.size() < 9u + len) break;

                const uint8_t* payload = m_RxBuffer.data() + 9;
                if (!HandleHttp2Frame(type, flags, streamId, payload, len, tcpOut))
                {
                    m_Status.ProtocolError = true;
                    return false;
                }
                m_RxBuffer.erase(m_RxBuffer.begin(), m_RxBuffer.begin() + 9u + len);
            }

            if (m_SendRsdHandshake && !m_Status.HandshakeSent && m_Status.PeerSettingsReceived &&
                (m_Status.PeerRootChannelReady || m_Status.PeerReplyChannelReady || m_Status.HandshakeReceived))
            {
                auto hs = BuildRsdHandshakeFrame(m_HostUuid, 1);
                tcpOut.insert(tcpOut.end(), hs.begin(), hs.end());
                m_Status.HandshakeSent = true;
            }
            return true;
        }

    private:
        bool HandleHttp2Frame(uint8_t type, uint8_t flags, uint32_t streamId,
            const uint8_t* payload, size_t len, std::vector<uint8_t>& tcpOut)
        {
            switch (type)
            {
            case 0x04: // SETTINGS
                if (flags & 0x01u)
                {
                    m_Status.PeerSettingsAckReceived = true;
                }
                else
                {
                    m_Status.PeerSettingsReceived = true;
                    AppendHttp2Frame(tcpOut, 0x04, 0x01, 0);
                    m_Status.SettingsAckSent = true;
                }
                return true;
            case 0x06: // PING
                if (len != 8) return false;
                ++m_Status.PingCount;
                if ((flags & 0x01u) == 0)
                    AppendHttp2Frame(tcpOut, 0x06, 0x01, 0, payload, 8);
                return true;
            case 0x07: // GOAWAY
                m_Status.PeerGoAway = true;
                return true;
            case 0x03: // RST_STREAM
                m_Status.PeerRstStream = true;
                m_Status.RstStreamId = streamId;
                if (streamId == 1) m_Status.PeerRstStream1 = true;
                if (streamId == 3) m_Status.PeerRstStream3 = true;
                if (len == 4)
                    m_Status.RstStreamError = (uint32_t(payload[0]) << 24) |
                        (uint32_t(payload[1]) << 16) | (uint32_t(payload[2]) << 8) | payload[3];
                return true;
            case 0x01: // HEADERS
                if (flags & 0x01u)
                {
                    if (streamId == 1) m_Status.PeerEndStream1 = true;
                    if (streamId == 3) m_Status.PeerEndStream3 = true;
                }
                return true;
            case 0x08: // WINDOW_UPDATE
                return true;
            case 0x00: // DATA
            {
                if (flags & 0x01u)
                {
                    if (streamId == 1) m_Status.PeerEndStream1 = true;
                    if (streamId == 3) m_Status.PeerEndStream3 = true;
                }
                if (len > 0)
                {
                    uint8_t winPayload[4]{};
                    winPayload[0] = static_cast<uint8_t>((len >> 24) & 0x7Fu);
                    winPayload[1] = static_cast<uint8_t>((len >> 16) & 0xFFu);
                    winPayload[2] = static_cast<uint8_t>((len >> 8) & 0xFFu);
                    winPayload[3] = static_cast<uint8_t>(len & 0xFFu);
                    AppendHttp2Frame(tcpOut, 0x08, 0x00, 0, winPayload, 4);
                    if (streamId != 0)
                        AppendHttp2Frame(tcpOut, 0x08, 0x00, streamId, winPayload, 4);

                    if (streamId == 1 || streamId == 3 || streamId == 5)
                    {
                        auto& buf = (streamId == 1) ? m_Stream1Buffer :
                            (streamId == 3 ? m_Stream3Buffer : m_Stream5Buffer);
                        buf.insert(buf.end(), payload, payload + len);
                        return DrainStreamXpcFrames(buf, tcpOut);
                    }
                }
                return true;
            }
            default:
                return true;
            }
        }

        bool DrainStreamXpcFrames(std::vector<uint8_t>& buf, std::vector<uint8_t>& tcpOut)
        {
            while (buf.size() >= 24)
            {
                const uint32_t magic = Detail::ReadLe32(buf.data());
                if (magic != kWrapperMagic) return false;
                const uint32_t flags = Detail::ReadLe32(buf.data() + 4);
                const uint64_t bodyLen = Detail::ReadLe64(buf.data() + 8);
                if (bodyLen > (1u << 22)) return false;
                if (buf.size() < 24u + bodyLen) break;

                if ((flags & kWrapperFlagChannelReady) != 0)
                    m_Status.PeerRootChannelReady = true;
                if ((flags & kWrapperFlagInitHandshake) != 0)
                    m_Status.PeerReplyChannelReady = true;

                if (bodyLen > 0)
                {
                    XpcValue root;
                    if (!DecodeXpcRoot(buf.data() + 24, static_cast<size_t>(bodyLen), root))
                        return false;
                    ++m_Status.XpcMessagesDecoded;
                    const XpcValue* msgType = root.Find("MessageType");
                    if (root.Type == XpcType::Dictionary)
                    {
                        m_Status.LastXpcKeys.clear();
                        m_Status.LastXpcNestedKeys.clear();
                        for (const auto& entry : root.DictValue)
                        {
                            if (IsSafeAsciiKey(entry.Key) && m_Status.LastXpcKeys.size() < 16)
                                m_Status.LastXpcKeys.push_back(entry.Key);
                            if (entry.Value.Type == XpcType::Dictionary)
                            {
                                for (const auto& sub : entry.Value.DictValue)
                                {
                                    std::string nested = entry.Key + "." + sub.Key;
                                    if (IsSafeAsciiKey(nested) && m_Status.LastXpcNestedKeys.size() < 16)
                                        m_Status.LastXpcNestedKeys.push_back(std::move(nested));
                                    if (sub.Value.Type == XpcType::Dictionary)
                                    {
                                        for (const auto& sub2 : sub.Value.DictValue)
                                        {
                                            std::string nested2 = entry.Key + "." + sub.Key + "." + sub2.Key;
                                            if (IsSafeAsciiKey(nested2) && m_Status.LastXpcNestedKeys.size() < 16)
                                                m_Status.LastXpcNestedKeys.push_back(std::move(nested2));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (m_Status.XpcMessagesDecoded == 1 && root.Type == XpcType::Dictionary)
                    {
                        if (msgType && msgType->Type == XpcType::String && IsSafeAsciiKey(msgType->StringValue))
                            m_Status.FirstXpcMessageType = msgType->StringValue;
                        for (const auto& entry : root.DictValue)
                        {
                            if (IsSafeAsciiKey(entry.Key) && m_Status.FirstXpcKeys.size() < 16)
                                m_Status.FirstXpcKeys.push_back(entry.Key);
                        }
                    }
                    if (msgType && msgType->Type == XpcType::String &&
                        msgType->StringValue == "Heartbeat")
                    {
                        ++m_Status.HeartbeatsReceived;
                        std::vector<XpcDictEntry> hbEntries;
                        hbEntries.push_back({ "MessageType", XpcValue::MakeString("Heartbeat") });
                        if (const XpcValue* seq = root.Find("SequenceNumber"))
                        {
                            if (seq->Type == XpcType::Uint64)
                                hbEntries.push_back({ "SequenceNumber", XpcValue::MakeUint64(seq->Uint64Value) });
                            else if (seq->Type == XpcType::Int64)
                                hbEntries.push_back({ "SequenceNumber", XpcValue::MakeInt64(seq->Int64Value) });
                        }
                        std::vector<uint8_t> hbBody;
                        EncodeXpcRoot(XpcValue::MakeDict(std::move(hbEntries)), hbBody);
                        const auto wrapped = WrapMessage(kWrapperFlagData | kWrapperFlagAlwaysSet, m_NextHeartbeatMsgId++, hbBody);
                        AppendHttp2Frame(tcpOut, 0x00, 0x00, 1, wrapped.data(), wrapped.size());
                        ++m_Status.HeartbeatsReplied;
                    }
                    if (msgType && msgType->Type == XpcType::String &&
                        msgType->StringValue == "Handshake")
                    {
                        m_Status.HandshakeReceived = true;
                        if (const XpcValue* ver = root.Find("MessagingProtocolVersion");
                            ver && ver->Type == XpcType::Uint64)
                        {
                            m_Status.PeerProtocolVersion = ver->Uint64Value;
                        }
                        if (const XpcValue* services = root.Find("Services");
                            services && services->Type == XpcType::Dictionary)
                        {
                            m_Status.ServiceCount = services->DictValue.size();
                            m_Status.ServiceNames.clear();
                            for (const auto& svc : services->DictValue)
                            {
                                uint16_t svcPort = 0;
                                if (svc.Value.Type == XpcType::Dictionary)
                                {
                                    if (const XpcValue* p = svc.Value.Find("Port"))
                                    {
                                        if (p->Type == XpcType::String && !p->StringValue.empty())
                                        {
                                            uint32_t parsed = 0;
                                            bool validDigits = true;
                                            for (char ch : p->StringValue)
                                            {
                                                if (ch < '0' || ch > '9') { validDigits = false; break; }
                                                parsed = parsed * 10u + static_cast<uint32_t>(ch - '0');
                                                if (parsed > 65535u) { validDigits = false; break; }
                                            }
                                            if (validDigits && parsed > 0u) svcPort = static_cast<uint16_t>(parsed);
                                        }
                                        else if (p->Type == XpcType::Uint64 && p->Uint64Value > 0 && p->Uint64Value <= 65535)
                                            svcPort = static_cast<uint16_t>(p->Uint64Value);
                                        else if (p->Type == XpcType::Int64 && p->Int64Value > 0 && p->Int64Value <= 65535)
                                            svcPort = static_cast<uint16_t>(p->Int64Value);
                                    }
                                }
                                if (IsSafeReverseDnsName(svc.Key) && m_Status.ServiceNames.size() < 16)
                                    m_Status.ServiceNames.push_back(svc.Key);
                                if (svc.Key == "com.apple.mobile.lockdown.remote.untrusted")
                                {
                                    m_Status.HasLockdownUntrusted = true;
                                    m_Status.LockdownUntrustedPort = svcPort;
                                }
                                if (svc.Key.find("coredevice") != std::string::npos ||
                                    svc.Key.find("tunnelservice") != std::string::npos)
                                {
                                    m_Status.HasCoreDeviceTunnel = true;
                                    m_Status.CoreDeviceTunnelPort = svcPort;
                                }
                                if (svc.Key.find("remotedisplay") != std::string::npos ||
                                    svc.Key.find("RemoteDisplay") != std::string::npos)
                                    m_Status.HasRemoteDisplayService = true;
                            }
                        }
                    }
                }
                buf.erase(buf.begin(), buf.begin() + 24u + static_cast<size_t>(bodyLen));
            }
            return true;
        }

        std::array<uint8_t, 16> m_HostUuid{};
        bool m_SendRsdHandshake = true;
        RemoteXpcRsdStatus m_Status{};
        uint64_t m_NextHeartbeatMsgId = 2;
        std::vector<uint8_t> m_RxBuffer;
        std::vector<uint8_t> m_Stream1Buffer;
        std::vector<uint8_t> m_Stream3Buffer;
        std::vector<uint8_t> m_Stream5Buffer;
    };

    // Offline unit/loopback self-test: verifies macOS XPC wire format and full
    // client<->server HTTP/2 RemoteXPC RSD Handshake exchange.
    inline bool RunRemoteXpcRsdSelfTest()
    {
        const std::array<uint8_t, 16> hostUuid{
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00
        };

        // 1. Verify exact empty-dictionary XPC wire bytes (20 bytes) captured on macOS.
        std::vector<uint8_t> encodedEmpty;
        if (!EncodeXpcRoot(XpcValue::MakeDict(), encodedEmpty) || encodedEmpty.size() != 20)
            return false;
        const std::array<uint8_t, 20> expectedEmpty{
            0x42, 0x37, 0x13, 0x42, 0x05, 0x00, 0x00, 0x00,
            0x00, 0xF0, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00
        };
        if (!std::equal(expectedEmpty.begin(), expectedEmpty.end(), encodedEmpty.begin()))
            return false;

        // 2. Verify client preamble length (195 bytes) matching macOS RemoteXPC capture.
        const auto preamble = BuildClientPreambleBytes();
        if (preamble.size() != 195) return false;

        // 3. Round-trip nested XPC types (bool, int64, uint64, data, string, uuid, array, dict).
        XpcValue sample = XpcValue::MakeDict({
            { "MessageType", XpcValue::MakeString("Handshake") },
            { "MessagingProtocolVersion", XpcValue::MakeUint64(3) },
            { "Flag", XpcValue::MakeBool(true) },
            { "Signed", XpcValue::MakeInt64(-42) },
            { "Bytes", XpcValue::MakeData({ 1, 2, 3 }) },
            { "UUID", XpcValue::MakeUuid(hostUuid) }
        });
        std::vector<uint8_t> encodedSample;
        XpcValue decodedSample;
        if (!EncodeXpcRoot(sample, encodedSample) ||
            !DecodeXpcRoot(encodedSample.data(), encodedSample.size(), decodedSample))
            return false;
        const auto* mt = decodedSample.Find("MessageType");
        const auto* ver = decodedSample.Find("MessagingProtocolVersion");
        const auto* flg = decodedSample.Find("Flag");
        const auto* sgn = decodedSample.Find("Signed");
        if (!mt || mt->StringValue != "Handshake" || !ver || ver->Uint64Value != 3 ||
            !flg || !flg->BoolValue || !sgn || sgn->Int64Value != -42)
            return false;

        // 4. Simulate server response frames and verify Handshake completion.
        RemoteXpcRsdSession client;
        std::vector<uint8_t> out;
        client.BeginClient(hostUuid, out);
        if (out.size() != 195) return false;

        std::vector<uint8_t> serverToClient;
        const uint8_t settingsPayload[] = {
            0x00, 0x03, 0x00, 0x00, 0x00, 0x64,
            0x00, 0x04, 0x00, 0x10, 0x00, 0x00
        };
        AppendHttp2Frame(serverToClient, 0x04, 0x00, 0, settingsPayload, sizeof(settingsPayload));
        AppendHttp2Frame(serverToClient, 0x04, 0x01, 0);
        AppendHttp2Frame(serverToClient, 0x01, 0x04, 1);
        const auto srvRootInit = WrapMessage(kWrapperFlagAlwaysSet, 0, encodedEmpty);
        AppendHttp2Frame(serverToClient, 0x00, 0x00, 1, srvRootInit.data(), srvRootInit.size());
        const auto srvRootReady = WrapMessage(kWrapperFlagAlwaysSet | kWrapperFlagChannelReady, 0, {});
        AppendHttp2Frame(serverToClient, 0x00, 0x00, 1, srvRootReady.data(), srvRootReady.size());
        AppendHttp2Frame(serverToClient, 0x01, 0x04, 3);
        const auto srvReplyInit = WrapMessage(kWrapperFlagInitHandshake | kWrapperFlagAlwaysSet, 0, {});
        AppendHttp2Frame(serverToClient, 0x00, 0x00, 3, srvReplyInit.data(), srvReplyInit.size());

        std::vector<uint8_t> replyFromClient;
        // Feed in small fragmented slices to verify stream reassembly.
        for (size_t i = 0; i < serverToClient.size(); i += 7)
        {
            const size_t chunk = (std::min)(size_t(7), serverToClient.size() - i);
            std::vector<uint8_t> stepOut;
            if (!client.OnTcpReceived(serverToClient.data() + i, chunk, stepOut))
                return false;
            replyFromClient.insert(replyFromClient.end(), stepOut.begin(), stepOut.end());
        }
        if (!client.Status().PeerSettingsReceived || !client.Status().HandshakeSent ||
            replyFromClient.empty())
            return false;

        // Build simulated peer Handshake reply with sample services.
        XpcValue peerServices = XpcValue::MakeDict({
            { "com.apple.mobile.lockdown.remote.untrusted", XpcValue::MakeDict({
                { "Port", XpcValue::MakeString("50100") }
            }) },
            { "com.apple.internal.dt.coredevice.untrusted.tunnelservice", XpcValue::MakeDict({
                { "Port", XpcValue::MakeString("50200") }
            }) }
        });
        XpcValue peerHandshake = XpcValue::MakeDict({
            { "MessageType", XpcValue::MakeString("Handshake") },
            { "MessagingProtocolVersion", XpcValue::MakeUint64(3) },
            { "Services", std::move(peerServices) },
            { "Properties", XpcValue::MakeDict() }
        });
        std::vector<uint8_t> peerBody;
        if (!EncodeXpcRoot(peerHandshake, peerBody)) return false;
        const auto wrappedReply = WrapMessage(kWrapperFlagData | kWrapperFlagAlwaysSet, 1, peerBody);
        std::vector<uint8_t> replyFrame;
        AppendHttp2Frame(replyFrame, 0x00, 0x00, 1, wrappedReply.data(), wrappedReply.size());

        std::vector<uint8_t> ackOut;
        if (!client.OnTcpReceived(replyFrame.data(), replyFrame.size(), ackOut))
            return false;

        const auto& st = client.Status();
        return st.HandshakeReceived && st.PeerProtocolVersion == 3 &&
            st.ServiceCount == 2 && st.ServiceNames.size() == 2 &&
            st.HasLockdownUntrusted && st.LockdownUntrustedPort == 50100 &&
            st.HasCoreDeviceTunnel && st.CoreDeviceTunnelPort == 50200 && !st.ProtocolError;
    }

    inline std::string FormatSafeServiceNamesJson(const std::vector<std::string>& names)
    {
        std::string out = "[";
        for (size_t i = 0; i < names.size(); ++i)
        {
            if (!IsSafeReverseDnsName(names[i])) continue;
            if (out.size() > 1) out.push_back(',');
            out.push_back('"');
            out.append(names[i]);
            out.push_back('"');
        }
        out.push_back(']');
        return out;
    }

    struct NativeNcmRemoteXpcRsdResult
    {
        bool Attempted = false;
        uint16_t Port = 0;
        bool TcpConnected = false;
        bool SynReset = false;
        DWORD Win32Error = ERROR_SUCCESS;
        size_t InputTransfers = 0;
        size_t OutputNtbs = 0;
        RemoteXpcRsdStatus Rsd{};
        std::unique_ptr<NcmIpv6TcpDuplexStream> Stream;
        RemoteXpcRsdSession Session;
    };

    // Completes the RemoteXPC HTTP/2 Handshake over an already-established NcmIpv6TcpDuplexStream
    // and keeps the stream open inside `outResult.Stream` for caller keepalive.
    template<class Channel, class ExistingFlow>
    inline bool CompleteRemoteXpcHandshakeOnStream(
        Channel& channel,
        std::unique_ptr<NcmIpv6TcpDuplexStream> stream,
        uint16_t port,
        const std::array<uint8_t, 16>& hostUuid,
        DWORD budgetMs,
        NativeNcmRemoteXpcRsdResult& result,
        ExistingFlow* existingFlow = nullptr,
        bool allowAnyXpcReply = false)
    {
        result.Attempted = true;
        result.Port = port;
        result.TcpConnected = true;
        result.Stream = std::move(stream);

        std::vector<uint8_t> initTcp;
        result.Session.BeginClient(hostUuid, initTcp, !allowAnyXpcReply);

        std::vector<uint8_t> outNtb;
        if (!result.Stream->Append(initTcp.data(), initTcp.size(), outNtb))
        {
            result.Win32Error = ERROR_INVALID_DATA;
            return false;
        }
        if (!outNtb.empty())
        {
            if (!channel.WriteNtb(outNtb.data(), outNtb.size(), result.Win32Error))
                return false;
            result.Stream->OutputWriteCompleted();
            ++result.OutputNtbs;
        }

        const ULONGLONG startTick = GetTickCount64();
        const ULONGLONG deadline = startTick + budgetMs;
        ULONGLONG settingsSeenTick = 0;
        ULONGLONG lastRetryTick = startTick;

        while (GetTickCount64() < deadline)
        {
            result.Rsd = result.Session.Status();
            if ((result.Rsd.HandshakeSent && result.Rsd.HandshakeReceived) ||
                (allowAnyXpcReply && result.Rsd.PeerRootChannelReady &&
                    result.Rsd.PeerReplyChannelReady && result.Rsd.XpcMessagesDecoded > 0))
                return true;
            if (result.Stream->IsPeerClosed() || result.Rsd.PeerGoAway || result.Rsd.ProtocolError)
            {
                result.Win32Error = ERROR_CONNECTION_ABORTED;
                return false;
            }

            if (result.Rsd.PeerSettingsReceived && !result.Rsd.HandshakeSent)
            {
                if (settingsSeenTick == 0) settingsSeenTick = GetTickCount64();
                else if (GetTickCount64() - settingsSeenTick >= 250)
                {
                    std::vector<uint8_t> hsTcp;
                    if (result.Session.ForceSendHandshakeIfReady(hsTcp) && !hsTcp.empty())
                    {
                        std::vector<uint8_t> hsNtb;
                        if (result.Stream->Append(hsTcp.data(), hsTcp.size(), hsNtb) && !hsNtb.empty())
                        {
                            if (!channel.WriteNtb(hsNtb.data(), hsNtb.size(), result.Win32Error))
                                return false;
                            result.Stream->OutputWriteCompleted();
                            ++result.OutputNtbs;
                        }
                    }
                }
            }

            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(100, read, result.Win32Error))
                return false;
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut)
            {
                const ULONGLONG now = GetTickCount64();
                if (now - lastRetryTick >= 250)
                {
                    lastRetryTick = now;
                    std::vector<uint8_t> retryNtb;
                    if (result.Stream->PrepareRetransmission(retryNtb) && !retryNtb.empty())
                    {
                        if (!channel.WriteNtb(retryNtb.data(), retryNtb.size(), result.Win32Error))
                            return false;
                        result.Stream->OutputWriteCompleted();
                        ++result.OutputNtbs;
                    }
                }
                continue;
            }

            ++result.InputTransfers;
            if constexpr (!std::is_same_v<ExistingFlow, std::nullptr_t>)
            {
                if (existingFlow)
                {
                    std::vector<uint8_t> flowOut;
                    if (!existingFlow->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, flowOut))
                    {
                        result.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                    if (!flowOut.empty())
                    {
                        if (!channel.WriteNtb(flowOut.data(), flowOut.size(), result.Win32Error))
                            return false;
                        existingFlow->OutputWriteCompleted();
                    }
                    if (!existingFlow->AdvanceAfterWrite(flowOut) || !flowOut.empty())
                    {
                        result.Win32Error = ERROR_INVALID_DATA;
                        return false;
                    }
                }
            }

            std::vector<uint8_t> tcpAckNtb;
            if (!result.Stream->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, tcpAckNtb))
            {
                result.Win32Error = ERROR_CONNECTION_ABORTED;
                return false;
            }
            if (!tcpAckNtb.empty())
            {
                if (!channel.WriteNtb(tcpAckNtb.data(), tcpAckNtb.size(), result.Win32Error))
                    return false;
                result.Stream->OutputWriteCompleted();
                ++result.OutputNtbs;
            }

            std::vector<uint8_t> rxAppBytes;
            result.Stream->DrainReceived(rxAppBytes);
            if (!rxAppBytes.empty())
            {
                std::vector<uint8_t> replyTcpBytes;
                const bool parsed = result.Session.OnTcpReceived(
                    rxAppBytes.data(), rxAppBytes.size(), replyTcpBytes);
                result.Rsd = result.Session.Status();
                if (!parsed)
                {
                    result.Win32Error = ERROR_INVALID_DATA;
                    return false;
                }
                if (!replyTcpBytes.empty())
                {
                    // Chunk to stay comfortably within single NTB Ethernet frame limits.
                    for (size_t off = 0; off < replyTcpBytes.size(); off += 1024)
                    {
                        const size_t chunk = (std::min)(size_t(1024), replyTcpBytes.size() - off);
                        std::vector<uint8_t> replyNtb;
                        if (!result.Stream->Append(replyTcpBytes.data() + off, chunk, replyNtb))
                        {
                            result.Win32Error = ERROR_INVALID_DATA;
                            return false;
                        }
                        if (!replyNtb.empty())
                        {
                            if (!channel.WriteNtb(replyNtb.data(), replyNtb.size(), result.Win32Error))
                                return false;
                            result.Stream->OutputWriteCompleted();
                            ++result.OutputNtbs;
                        }
                    }
                }
            }
            result.Rsd = result.Session.Status();
            if ((result.Rsd.HandshakeSent && result.Rsd.HandshakeReceived) ||
                (allowAnyXpcReply && result.Rsd.PeerRootChannelReady &&
                    result.Rsd.PeerReplyChannelReady && result.Rsd.XpcMessagesDecoded > 0))
                return true;
        }

        result.Rsd = result.Session.Status();
        result.Win32Error = ERROR_TIMEOUT;
        return false;
    }

    inline bool BuildRemoteXpcRsdEndpoint(const NativeNcmDiscoveryReport& report,
        uint16_t port, Ipv6TcpEthernetConfig& endpoint) noexcept
    {
        endpoint = {};
        if (port == 0 || !IsIpv6LinkLocalAddress(report.LocalAddress) ||
            !IsUnicastEthernetAddress(report.LocalMac))
            return false;
        std::array<uint8_t, 16> peerAddr{};
        std::array<uint8_t, 6> peerMac{};
        if (report.RemoteDisplayNeighborResolved)
        {
            peerAddr = report.RemoteDisplayPeerAddress;
            peerMac = report.RemoteDisplayPeerMac;
        }
        else if (report.NeighborResolved)
        {
            peerAddr = report.ResolvedPeerAddress;
            peerMac = report.ResolvedPeerMac;
        }
        else
        {
            return false;
        }
        if (!IsIpv6LinkLocalAddress(peerAddr) || peerAddr == report.LocalAddress ||
            !IsUnicastEthernetAddress(peerMac) || peerMac == report.LocalMac)
            return false;
        endpoint.SourceMac = report.LocalMac;
        endpoint.DestinationMac = peerMac;
        endpoint.SourceAddress = report.LocalAddress;
        endpoint.DestinationAddress = peerAddr;
        endpoint.DestinationPort = port;
        return true;
    }

    // Opens RemoteXPC over port 58783 (falling back to mDNS _remoted._tcp port on SYN+RST)
    // and completes the HTTP/2 RSD Handshake while optionally multiplexing with ExistingFlow.
    template<class Channel, class ExistingFlow>
    inline bool OpenAndCompleteRemoteXpcHandshake(
        Channel& channel,
        const NativeNcmDiscoveryReport& discoveryReport,
        uint16_t sourcePort,
        uint32_t initialSequence,
        uint16_t firstOutputSequence,
        const std::array<uint8_t, 16>& hostUuid,
        DWORD handshakeBudgetMs,
        NativeNcmRemoteXpcRsdResult& outResult,
        ExistingFlow* existingFlow = nullptr,
        uint16_t targetPort = 0)
    {
        outResult = {};
        std::vector<uint16_t> candidatePorts;
        if (targetPort != 0)
        {
            candidatePorts.push_back(targetPort);
        }
        else
        {
            candidatePorts.push_back(kDefaultRsdPort);
            if (discoveryReport.RemoteDisplayPort != 0 &&
                discoveryReport.RemoteDisplayPort != kDefaultRsdPort)
            {
                candidatePorts.push_back(discoveryReport.RemoteDisplayPort);
            }
        }

        uint16_t portOffset = 0;
        for (uint16_t port : candidatePorts)
        {
            Ipv6TcpEthernetConfig endpoint{};
            if (!BuildRemoteXpcRsdEndpoint(discoveryReport, port, endpoint))
            {
                outResult.Win32Error = ERROR_NETWORK_UNREACHABLE;
                return false;
            }
            endpoint.SourcePort = static_cast<uint16_t>(sourcePort + portOffset);
            ++portOffset;
            outResult.Attempted = true;
            outResult.Port = port;

            NativeNcmTcpActiveOpenReport opened{};
            if constexpr (std::is_same_v<ExistingFlow, std::nullptr_t>)
            {
                opened = RunNativeNcmTcpActiveOpen(channel, endpoint,
                    initialSequence, handshakeBudgetMs, firstOutputSequence);
            }
            else
            {
                opened = existingFlow
                    ? RunNativeNcmTcpActiveOpen(channel, endpoint,
                        initialSequence, handshakeBudgetMs, firstOutputSequence, *existingFlow)
                    : RunNativeNcmTcpActiveOpen(channel, endpoint,
                        initialSequence, handshakeBudgetMs, firstOutputSequence);
            }
            outResult.InputTransfers += opened.InputTransferCount;
            outResult.OutputNtbs += opened.OutputNtbCount;
            if (opened.Status != NativeNcmTcpActiveOpenReport::Result::Connected || !opened.Stream)
            {
                outResult.Win32Error = opened.Win32Error;
                outResult.SynReset = opened.SynResetReceived;
                if (opened.SynResetReceived) continue;
                return false;
            }
            return CompleteRemoteXpcHandshakeOnStream(channel, std::move(opened.Stream),
                port, hostUuid, handshakeBudgetMs, outResult, existingFlow, targetPort != 0);
        }
        return false;
    }

    inline bool BuildXpcDataFrame(const XpcValue& root, uint64_t msgId,
        std::vector<uint8_t>& outHttp2Frame, uint32_t streamId = 1, bool sendHeaders = false)
    {
        outHttp2Frame.clear();
        std::vector<uint8_t> body;
        if (!EncodeXpcRoot(root, body)) return false;
        if (sendHeaders)
            AppendHttp2Frame(outHttp2Frame, 0x01, 0x04, streamId);
        const auto wrapped = WrapMessage(kWrapperFlagData | kWrapperFlagAlwaysSet, msgId, body);
        AppendHttp2Frame(outHttp2Frame, 0x00, 0x00, streamId, wrapped.data(), wrapped.size());
        return true;
    }

    template<class Channel, class ExistingFlow>
    inline bool SendXpcRequestAndWaitReply(
        Channel& channel,
        NativeNcmRemoteXpcRsdResult& state,
        const XpcValue& request,
        uint64_t msgId,
        DWORD budgetMs,
        size_t& outputNtbsDelta,
        DWORD& outError,
        ExistingFlow* existingFlow = nullptr,
        uint32_t streamId = 1,
        bool sendHeaders = false)
    {
        outError = ERROR_SUCCESS;
        outputNtbsDelta = 0;
        if (!state.Stream || state.Stream->IsPeerClosed() || state.Rsd.ProtocolError)
        {
            outError = ERROR_INVALID_STATE;
            return false;
        }
        std::vector<uint8_t> http2Frame;
        if (!BuildXpcDataFrame(request, msgId, http2Frame, streamId, sendHeaders))
        {
            state.Rsd.LastSendStage = 1;
            outError = ERROR_INVALID_DATA;
            return false;
        }
        for (size_t off = 0; off < http2Frame.size(); off += 1024)
        {
            const size_t chunk = (std::min)(size_t(1024), http2Frame.size() - off);
            std::vector<uint8_t> ntb;
            const ULONGLONG appendDeadline = GetTickCount64() + 1500;
            while (!state.Stream->Append(http2Frame.data() + off, chunk, ntb))
            {
                if (GetTickCount64() >= appendDeadline)
                {
                    state.Rsd.LastSendStage = 2;
                    outError = ERROR_INVALID_DATA;
                    return false;
                }
                NcmBulkReadResult read{};
                if (!channel.ReadTransfer(100, read, outError))
                {
                    state.Rsd.LastSendStage = 12;
                    return false;
                }
                if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
                ++state.InputTransfers;
                if constexpr (!std::is_same_v<ExistingFlow, std::nullptr_t>)
                {
                    if (existingFlow)
                    {
                        std::vector<uint8_t> flowOut;
                        if (!existingFlow->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, flowOut))
                        {
                            state.Rsd.LastSendStage = 13;
                            outError = ERROR_INVALID_DATA;
                            return false;
                        }
                        if (!flowOut.empty())
                        {
                            if (!channel.WriteNtb(flowOut.data(), flowOut.size(), outError))
                                return false;
                            existingFlow->OutputWriteCompleted();
                            ++outputNtbsDelta;
                        }
                    }
                }
                std::vector<uint8_t> ackNtb;
                if (!state.Stream->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, ackNtb))
                {
                    state.Rsd.LastSendStage = 14;
                    outError = ERROR_CONNECTION_ABORTED;
                    return false;
                }
                if (!ackNtb.empty())
                {
                    if (!channel.WriteNtb(ackNtb.data(), ackNtb.size(), outError))
                        return false;
                    state.Stream->OutputWriteCompleted();
                    ++outputNtbsDelta;
                }
            }
            if (!ntb.empty())
            {
                if (!channel.WriteNtb(ntb.data(), ntb.size(), outError))
                {
                    state.Rsd.LastSendStage = 7;
                    return false;
                }
                state.Stream->OutputWriteCompleted();
                ++outputNtbsDelta;
            }
        }

        const size_t initialDecoded = state.Rsd.XpcMessagesDecoded;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            const ULONGLONG now = GetTickCount64();
            const DWORD sliceMs = static_cast<DWORD>((std::min)(ULONGLONG(250), deadline - now));
            NcmBulkReadResult read{};
            if (!channel.ReadTransfer(sliceMs ? sliceMs : 1u, read, outError))
            {
                state.Rsd.LastSendStage = 8;
                return false;
            }
            if (read.Status == NcmBulkReadResult::Outcome::TimedOut) continue;
            ++state.InputTransfers;
            if constexpr (!std::is_same_v<ExistingFlow, std::nullptr_t>)
            {
                if (existingFlow)
                {
                    std::vector<uint8_t> flowOut;
                    if (!existingFlow->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, flowOut))
                    {
                        state.Rsd.LastSendStage = 3;
                        outError = ERROR_INVALID_DATA;
                        return false;
                    }
                    if (!flowOut.empty())
                    {
                        if (!channel.WriteNtb(flowOut.data(), flowOut.size(), outError))
                        {
                            state.Rsd.LastSendStage = 9;
                            return false;
                        }
                        existingFlow->OutputWriteCompleted();
                        ++outputNtbsDelta;
                    }
                    if (!existingFlow->AdvanceAfterWrite(flowOut) || !flowOut.empty())
                    {
                        state.Rsd.LastSendStage = 4;
                        outError = ERROR_INVALID_DATA;
                        return false;
                    }
                }
            }
            std::vector<uint8_t> tcpAckNtb;
            if (!state.Stream->ReadCompleted(read.Bytes.data(), read.Bytes.size(), read.ShortPacket, tcpAckNtb))
            {
                state.Rsd.LastSendStage = 15;
                outError = ERROR_CONNECTION_ABORTED;
                return false;
            }
            if (!tcpAckNtb.empty())
            {
                if (!channel.WriteNtb(tcpAckNtb.data(), tcpAckNtb.size(), outError))
                {
                    state.Rsd.LastSendStage = 10;
                    return false;
                }
                state.Stream->OutputWriteCompleted();
                ++outputNtbsDelta;
            }
            std::vector<uint8_t> rxAppBytes;
            state.Stream->DrainReceived(rxAppBytes);
            if (!rxAppBytes.empty())
            {
                std::vector<uint8_t> replyTcpBytes;
                const bool parsed = state.Session.OnTcpReceived(rxAppBytes.data(), rxAppBytes.size(), replyTcpBytes);
                state.Rsd = state.Session.Status();
                if (!parsed)
                {
                    state.Rsd.LastSendStage = 5;
                    outError = ERROR_INVALID_DATA;
                    return false;
                }
                if (!replyTcpBytes.empty())
                {
                    for (size_t off = 0; off < replyTcpBytes.size(); off += 1024)
                    {
                        const size_t chunk = (std::min)(size_t(1024), replyTcpBytes.size() - off);
                        std::vector<uint8_t> replyNtb;
                        if (!state.Stream->Append(replyTcpBytes.data() + off, chunk, replyNtb))
                        {
                            state.Rsd.LastSendStage = 6;
                            outError = ERROR_INVALID_DATA;
                            return false;
                        }
                        if (!replyNtb.empty())
                        {
                            if (!channel.WriteNtb(replyNtb.data(), replyNtb.size(), outError))
                            {
                                state.Rsd.LastSendStage = 11;
                                return false;
                            }
                            state.Stream->OutputWriteCompleted();
                            ++outputNtbsDelta;
                        }
                    }
                }
                if (state.Rsd.XpcMessagesDecoded > initialDecoded)
                    return true;
            }
            state.Rsd = state.Session.Status();
            if (state.Rsd.PeerGoAway || (state.Rsd.PeerRstStream && state.Rsd.RstStreamId == streamId) || state.Stream->IsPeerClosed())
            {
                state.Rsd.LastSendStage = 16;
                outError = ERROR_CONNECTION_ABORTED;
                return false;
            }
        }
        outError = ERROR_TIMEOUT;
        return false;
    }

    // Services an already-established RemoteXPC stream on an incoming NCM read frame
    // (TCP ACK + HTTP/2 PING/WINDOW_UPDATE keepalive) without blocking.
    template<class Channel>
    inline bool PumpRemoteXpcKeepalive(
        Channel& channel,
        NativeNcmRemoteXpcRsdResult& state,
        const uint8_t* readBytes,
        size_t readSize,
        bool shortPacket,
        size_t& outputNtbCounter,
        DWORD& outError)
    {
        if (!state.Stream) return true;
        std::vector<uint8_t> ackNtb;
        if (!state.Stream->ReadCompleted(readBytes, readSize, shortPacket, ackNtb))
            return true; // Non-fatal for surrounding RDLink discovery loop.
        if (!ackNtb.empty())
        {
            if (!channel.WriteNtb(ackNtb.data(), ackNtb.size(), outError))
                return false;
            state.Stream->OutputWriteCompleted();
            ++outputNtbCounter;
        }
        std::vector<uint8_t> appBytes;
        state.Stream->DrainReceived(appBytes);
        if (!appBytes.empty())
        {
            std::vector<uint8_t> replyBytes;
            if (state.Session.OnTcpReceived(appBytes.data(), appBytes.size(), replyBytes) &&
                !replyBytes.empty())
            {
                for (size_t off = 0; off < replyBytes.size(); off += 1024)
                {
                    const size_t chunk = (std::min)(size_t(1024), replyBytes.size() - off);
                    std::vector<uint8_t> replyNtb;
                    if (!state.Stream->Append(replyBytes.data() + off, chunk, replyNtb))
                        break;
                    if (!replyNtb.empty())
                    {
                        if (!channel.WriteNtb(replyNtb.data(), replyNtb.size(), outError))
                            return false;
                        state.Stream->OutputWriteCompleted();
                        ++outputNtbCounter;
                    }
                }
            }
            state.Rsd = state.Session.Status();
        }
        return true;
    }

    template<class Channel>
    inline bool SendRsdHeartbeat(
        Channel& channel,
        NativeNcmRemoteXpcRsdResult& state,
        uint64_t sequenceNumber,
        size_t& outputNtbCounter,
        DWORD& outError)
    {
        if (!state.Stream) return false;
        std::vector<uint8_t> frame;
        const XpcValue hb = XpcValue::MakeDict({
            { "MessageType", XpcValue::MakeString("Heartbeat") },
            { "SequenceNumber", XpcValue::MakeUint64(sequenceNumber) }
        });
        if (!BuildXpcDataFrame(hb, sequenceNumber + 1u, frame, 1, false))
        {
            outError = ERROR_INVALID_DATA;
            return false;
        }
        for (size_t off = 0; off < frame.size(); off += 1024)
        {
            const size_t chunk = (std::min)(size_t(1024), frame.size() - off);
            std::vector<uint8_t> ntb;
            if (!state.Stream->Append(frame.data() + off, chunk, ntb))
            {
                outError = ERROR_INVALID_DATA;
                return false;
            }
            if (!ntb.empty())
            {
                if (!channel.WriteNtb(ntb.data(), ntb.size(), outError))
                    return false;
                state.Stream->OutputWriteCompleted();
                ++outputNtbCounter;
            }
        }
        state.Session.NoteHeartbeatSent();
        state.Rsd = state.Session.Status();
        return true;
    }
}
