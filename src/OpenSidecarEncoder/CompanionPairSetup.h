#pragma once

#include <cstdint>
#include <functional>
#include <string_view>
#include <vector>
#include <windows.h>
#include "CompanionSrp3072.h"
#include "CompanionPairVerify.h"
#include "RapportOpack.h"

namespace OpenSidecar
{
    // Password profiles observed in native Companion Pair-Setup captures.
    // Type 0 is the firmware-defined public profile; it is not auth-8/identity 13.
    // Type 10 is the iPadOS client profile selected for preferred identity 13.
    constexpr bool IsSupportedCompanionPairSetupPasswordType(uint8_t passwordType) noexcept
    {
        return passwordType == 0 || passwordType == 1 || passwordType == 3 ||
            passwordType == 9 || passwordType == 10;
    }

    struct CompanionPairSetupChallenge
    {
        bool EnvelopeError = false;
        bool PairingError = false;
        uint8_t PairingErrorCode = 0;
        bool PairingErrorCodeValid = false;
        bool RetryDelayPresent = false;
        size_t RetryDelayLength = 0;
        bool RetryDelaySecondsValid = false;
        uint32_t RetryDelaySeconds = 0;
        bool HasState = false;
        uint8_t State = 0;
        std::vector<uint8_t> Salt;
        std::vector<uint8_t> ServerPublic;
        std::vector<uint8_t> ServerProof;
    };

    // Build only the user-mediated Companion Pair-Setup M1 request. This does
    // not submit a PIN, derive SRP proofs, enroll a signer, or authenticate.
    HRESULT BuildCompanionPairSetupM1(uint8_t passwordType, uint32_t xid,
        std::vector<uint8_t>& frame);

    // Decode the bounded M1 response without interpreting it as user approval.
    HRESULT DecodeCompanionPairSetupM1Response(const uint8_t* frame, size_t frameSize,
        CompanionPairSetupChallenge& response);
    bool IsCompanionPairSetupChallenge(const CompanionPairSetupChallenge& response) noexcept;

    // Serialize the measured auth-8 SRP M3 as a type-4 Rapport frame. This
    // does not decide the transaction ID or send the request.
    HRESULT BuildCompanionPairSetupM3Frame(uint8_t passwordType, uint32_t xid,
        const Companion::Srp3072M3& m3, std::vector<uint8_t>& frame);
    HRESULT DecodeCompanionPairSetupM4Response(const uint8_t* frame, size_t frameSize,
        CompanionPairSetupChallenge& response);
    bool IsCompanionPairSetupM4(const CompanionPairSetupChallenge& response) noexcept;

    HRESULT BuildCompanionPairSetupM5Frame(uint8_t passwordType, uint32_t xid,
        const std::array<uint8_t, Companion::Srp3072DigestBytes>& srpSessionKey,
        const uint8_t* clientIdentifier, size_t clientIdentifierSize,
        const CompanionSigningPublicKey& clientPublicKey,
        const RapportOpackValue& encryptedClientInfo,
        const RapportOpackValue& outerPeerInfo,
        const CompanionIdentitySigner& signer,
        std::vector<uint8_t>& frame);

    class CompanionPairSetupIdentity final
    {
    public:
        std::vector<uint8_t> Identifier;
        CompanionSigningPublicKey PublicKey{};
        // Decrypted, signature-verified M6 TLV, retained so the result can be
        // persisted and independently inspected by the existing credential loader.
        std::vector<uint8_t> VerifiedPeerProofTlv;
        bool IsVerified() const noexcept { return m_verified; }

    private:
        bool m_verified = false;
        friend HRESULT DecodeAndVerifyCompanionPairSetupM6(
            const std::array<uint8_t, Companion::Srp3072DigestBytes>&,
            const uint8_t*, size_t, const CompanionPeerSignatureVerifier&,
            CompanionPairSetupIdentity&);
    };

    HRESULT DecodeAndVerifyCompanionPairSetupM6(
        const std::array<uint8_t, Companion::Srp3072DigestBytes>& srpSessionKey,
        const uint8_t* frame, size_t frameSize,
        const CompanionPeerSignatureVerifier& verifier,
        CompanionPairSetupIdentity& peerIdentity);

    enum class CompanionPairSetupSrpState
    {
        Fresh,
        WaitingM2,
        WaitingM4,
        Verified,
        Consumed,
        Failed
    };

    // Single-use Windows-origin Pair-Setup SRP transcript. The caller supplies
    // a password only when an M2 challenge is present. Pairing type 10 uses a
    // UUIDString secret supplied by legitimate session provisioning, not a PIN.
    // This class does not persist the password or create/enroll an identity.
    class CompanionPairSetupSrpClient final
    {
    public:
        CompanionPairSetupSrpClient() = default;
        CompanionPairSetupSrpClient(const CompanionPairSetupSrpClient&) = delete;
        CompanionPairSetupSrpClient& operator=(const CompanionPairSetupSrpClient&) = delete;
        HRESULT Start(uint8_t passwordType, uint32_t xid, std::vector<uint8_t>& m1Frame);
        HRESULT ReceiveM2(std::string_view operatorPassword, uint8_t passwordType,
            uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
            std::vector<uint8_t>& m3Frame);
        HRESULT ReceiveM4(const uint8_t* m4Frame, size_t m4FrameSize);
        bool TakeSessionKey(std::array<uint8_t, Companion::Srp3072DigestBytes>& sessionKey) noexcept;
        void Cancel() noexcept;
        CompanionPairSetupSrpState State() const noexcept { return m_state; }

#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
        HRESULT ReceiveM2ForTesting(std::string_view syntheticPassword, uint8_t passwordType,
            uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
            const std::array<uint8_t, Companion::Srp3072PrivateBytes>& privateValue,
            std::vector<uint8_t>& m3Frame);
#endif

    private:
        HRESULT ReceiveM2Core(std::string_view operatorPassword, uint8_t passwordType,
            uint32_t xid, const uint8_t* m2Frame, size_t m2FrameSize,
            const std::array<uint8_t, Companion::Srp3072PrivateBytes>* testPrivateValue,
            std::vector<uint8_t>& m3Frame);
        Companion::CompanionSrp3072Client m_srp;
        CompanionPairSetupSrpState m_state = CompanionPairSetupSrpState::Fresh;
    };
}
