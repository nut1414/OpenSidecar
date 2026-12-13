#pragma once

#include <windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    using Suite5SessionKey = std::array<uint8_t, 32>;
    using Suite5SessionSalt = std::array<uint8_t, 14>;
    using SidecarSessionId = std::array<uint8_t, 16>;
    using SidecarMediaKey = std::array<uint8_t, 46>;
    using Suite5AuthKey = std::array<uint8_t, 20>; // HMAC-SHA1 session auth key

    // A UUID supplied by a caller for diagnostics or an experiment. Its type
    // deliberately carries no claim that it belongs to the authenticated
    // peer/session. A production correlation type must be introduced only
    // when native same-session evidence is available.
    class CallerSuppliedSidecarSessionId final
    {
    public:
        CallerSuppliedSidecarSessionId() = default;
        static HRESULT Parse(std::string_view UuidText, CallerSuppliedSidecarSessionId& Id);
        static HRESULT FromBytes(const SidecarSessionId& Bytes, CallerSuppliedSidecarSessionId& Id);
        const SidecarSessionId& Bytes() const noexcept { return m_Bytes; }
        void Clear() noexcept { SecureZeroMemory(m_Bytes.data(), m_Bytes.size()); }

    private:
        explicit CallerSuppliedSidecarSessionId(const SidecarSessionId& Bytes) : m_Bytes(Bytes) {}
        SidecarSessionId m_Bytes{};
    };

    // Parse the canonical UUID text delivered with the native display session
    // into NSUUID getUUIDBytes-compatible network-order bytes.
    HRESULT ParseSidecarSessionId(std::string_view UuidText, SidecarSessionId& SessionId);

    // Reconstruct the exact CMContinuityCapture suite-5 input:
    // 32-byte SidecarStream streamKey followed by the first 14 bytes of a
    // nonzero, peer-matched native session UUID. This helper validates only
    // UUID presence; authenticated session correlation belongs to its caller.
    HRESULT BuildSidecarMediaKey(
        const uint8_t* StreamKey,
        size_t StreamKeySize,
        const SidecarSessionId& SessionId,
        SidecarMediaKey& MediaKey);

    class Suite5RtpCipher
    {
    public:
        Suite5RtpCipher();
        ~Suite5RtpCipher();
        Suite5RtpCipher(Suite5RtpCipher&&) noexcept;
        Suite5RtpCipher& operator=(Suite5RtpCipher&&) noexcept;
        Suite5RtpCipher(const Suite5RtpCipher&) = delete;
        Suite5RtpCipher& operator=(const Suite5RtpCipher&) = delete;

        HRESULT Initialize(
            const Suite5SessionKey& SessionKey,
            const Suite5SessionSalt& SessionSalt);

        // Enable SRTP packet authentication (HMAC-SHA1, tag truncated to
        // TagLength bytes, 1..20). Call after Initialize. TransformRtpPacket
        // itself remains a pure AES-CM transform; the tag is applied/checked by
        // AppendAuthTag / VerifyAndStripAuthTag.
        HRESULT EnableAuthentication(const Suite5AuthKey& AuthKey, size_t TagLength);
        size_t AuthTagLength() const noexcept;

        // Append the SRTP auth tag computed over the current Packet bytes
        // concatenated with the 4-byte big-endian ROC (= PacketIndex >> 16).
        // Grows Packet by the configured tag length.
        HRESULT AppendAuthTag(uint32_t Ssrc, uint64_t PacketIndex,
            std::vector<uint8_t>& Packet) const;

        // Verify and strip the trailing SRTP auth tag in place. On success the
        // tag bytes are removed from Packet; returns E_FAIL on tag mismatch.
        HRESULT VerifyAndStripAuthTag(uint32_t Ssrc, uint64_t PacketIndex,
            std::vector<uint8_t>& Packet) const;

        // SRTCP authentication (RFC 3711 section 3.4): the HMAC covers the
        // complete SRTCP packet, including the E-bit/SRTCP index word. No ROC
        // suffix is appended because the SRTCP index travels in the packet.
        HRESULT AppendSrtcpAuthTag(std::vector<uint8_t>& Packet) const;
        HRESULT VerifyAndStripSrtcpAuthTag(std::vector<uint8_t>& Packet) const;

        HRESULT TransformRtpPacket(
            uint32_t Ssrc,
            uint64_t PacketIndex,
            const uint8_t* Packet,
            size_t PacketSize,
            size_t ClearPrefixLength,
            std::vector<uint8_t>& TransformedPacket) const;
        HRESULT EncryptSrtcpPacket(
            uint32_t PacketIndex,
            const uint8_t* Packet,
            size_t PacketSize,
            std::vector<uint8_t>& EncryptedPacket) const;
        HRESULT DecryptSrtcpPacket(
            const uint8_t* Packet,
            size_t PacketSize,
            std::vector<uint8_t>& ClearPacket,
            uint32_t& PacketIndex,
            bool& WasEncrypted) const;

    private:
        struct Impl;
        std::unique_ptr<Impl> m_Impl;
    };

    // Derive the suite-5 media material. CipherKeyLabel selects the KDF label
    // for the AES-CM session key and SaltKeyLabel the label for its salt.
    // RTP uses 0/2 on the live device; SRTCP uses 3/5 (recovered from a live
    // iPad receiver report: the RTCP transform reuses the label-3 key that
    // the original static analysis found). Defaults stay 3/2 to preserve
    // frozen regression vectors; callers targeting the device pass 0/2.
    HRESULT DeriveSuite5SessionMaterial(
        const uint8_t* MediaKeyContext,
        size_t MediaKeyContextSize,
        Suite5SessionKey& SessionKey,
        Suite5SessionSalt& SessionSalt,
        uint8_t CipherKeyLabel = 3,
        uint8_t SaltKeyLabel = 2);

    // Derive the suite-5 SRTP authentication key (HMAC-SHA1, 20 bytes) from the
    // 46-byte media key context using the AES-CM PRF with the given KDF label.
    // The recovered suite-5 cipher-key/salt labels are 3/2; standard SRTP uses
    // label 0x01 for the auth key. The label is caller-supplied so it can be
    // confirmed against the live device.
    HRESULT DeriveSuite5AuthKey(
        const uint8_t* MediaKeyContext,
        size_t MediaKeyContextSize,
        uint8_t Label,
        Suite5AuthKey& AuthKey);

    HRESULT TransformSuite5RtpPacket(
        const Suite5SessionKey& SessionKey,
        const Suite5SessionSalt& SessionSalt,
        uint32_t Ssrc,
        uint64_t PacketIndex,
        const uint8_t* Packet,
        size_t PacketSize,
        size_t ClearPrefixLength,
        std::vector<uint8_t>& TransformedPacket);
}
