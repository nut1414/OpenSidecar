#pragma once

#include "RapportAead.h"
#include "RapportKeyAgreement.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace OpenSidecar
{
    using CompanionSigningPublicKey = std::array<uint8_t, 32>;

    struct CompanionTlvItem
    {
        uint8_t Tag = 0;
        std::vector<uint8_t> Value;
    };

    HRESULT EncodeCompanionTlv8(const std::vector<CompanionTlvItem>& fields,
        std::vector<uint8_t>& encoded);
    HRESULT DecodeCompanionTlv8(const uint8_t* encoded, size_t encodedSize,
        std::vector<CompanionTlvItem>& fields);
enum class CompanionAuthFieldMode : uint8_t { Explicit, Omitted };

HRESULT EncodeCompanionPairVerifyFrame(uint8_t frameType, uint8_t authType,
    const uint8_t* pairingData, size_t pairingDataSize,
    std::vector<uint8_t>& frame,
    CompanionAuthFieldMode authField = CompanionAuthFieldMode::Explicit,
    uint64_t transactionId = 0,
    bool includeTransactionId = true);

struct CompanionPairVerifyResponse
{
    uint8_t FrameType = 0;
    uint32_t TransactionId = 0;
    bool EnvelopeError = false;
    std::vector<uint8_t> PairingData;
};

struct CompanionPairVerifyRequest
{
    uint8_t FrameType = 0;
    uint8_t AuthType = 0;
    bool HasAuthType = false;
    bool HasTransactionId = false;
    uint64_t TransactionId = 0;
    std::vector<uint8_t> PairingData;
};

HRESULT DecodeCompanionPairVerifyResponseFrame(const uint8_t* frame, size_t frameSize,
    CompanionPairVerifyResponse& response, uint32_t* frameStage = nullptr,
    uint32_t* frameFlags = nullptr, size_t* pairingDataSizeOut = nullptr);
HRESULT DecodeCompanionPairVerifyRequestFrame(const uint8_t* frame, size_t frameSize,
    CompanionPairVerifyRequest& request, uint32_t* stageOut = nullptr, uint32_t* infoOut = nullptr);

    using CompanionIdentitySigner = std::function<HRESULT(
        const uint8_t* message, size_t messageSize, uint8_t signature[64])>;
    using CompanionPeerSignatureVerifier = std::function<HRESULT(
        const CompanionSigningPublicKey& trustedPeerKey,
        const uint8_t* message, size_t messageSize,
        const uint8_t* signature, size_t signatureSize)>;

    enum class CompanionPairVerifyState
    {
        Empty,
        Ready,
        WaitingM2,
        WaitingM4,
        CompanionVerified,
        Failed
    };

    // Explicit outbound-M3 choice; does not change incoming M2 trust policy or
    // select a wire auth type. SignatureOnly is experimental until live validation.
    enum class CompanionM3ProofProfile : uint8_t
    {
        IdentifierAndSignature,
        SignatureOnly
    };

    struct CompanionPairVerifyM1
    {
        uint8_t AuthType = 0;
        std::vector<uint8_t> PairingData;
        std::vector<uint8_t> WireFrame;
    };

    // Pair-Verify transcript and Companion-authentication boundary. Ed25519
    // operations are explicit callbacks; no callback means fail closed.
    class CompanionPairVerifyClient final
    {
    public:
        CompanionPairVerifyClient() = default;
        ~CompanionPairVerifyClient();
        CompanionPairVerifyClient(const CompanionPairVerifyClient&) = delete;
        CompanionPairVerifyClient& operator=(const CompanionPairVerifyClient&) = delete;

        HRESULT Initialize(const uint8_t* clientId, size_t clientIdSize,
            const uint8_t* expectedPeerId, size_t expectedPeerIdSize,
            const CompanionSigningPublicKey& trustedPeerSigningKey, uint8_t authType,
            CompanionIdentitySigner signer, CompanionPeerSignatureVerifier verifier,
            CompanionM3ProofProfile m3Profile = CompanionM3ProofProfile::IdentifierAndSignature);
        // Opt-in: select the outbound-M3 proof profile after Initialize but
        // before Start. Valid only in the Ready state. Does not change incoming
        // M2 trust policy or the wire auth type. Lets the imported-verify path
        // choose the experimental SignatureOnly (two-ephemeral) profile without
        // threading the choice through the shared credential-loader template.
        HRESULT SelectM3Profile(CompanionM3ProofProfile m3Profile) noexcept;
        HRESULT SelectAuthFieldMode(CompanionAuthFieldMode mode) noexcept;
        HRESULT SelectCallbackFlags1Profile() noexcept;
        bool AuthTypePresent() const noexcept { return m_AuthField == CompanionAuthFieldMode::Explicit; }
        HRESULT Start(CompanionPairVerifyM1& message);
        HRESULT ReceiveM2(const uint8_t* pairingData, size_t pairingDataSize,
            bool envelopeError, std::vector<uint8_t>& m3PairingData);
        HRESULT ReceiveM2Frame(const uint8_t* frame, size_t frameSize,
            std::vector<uint8_t>& m3Frame);
        HRESULT FinishM4(const uint8_t* pairingData, size_t pairingDataSize,
            bool envelopeError, bool createClientIdentityProof,
            RapportX25519Key& clientSendKey, RapportX25519Key& clientReceiveKey,
            std::array<uint8_t, 64>& identityProofSignature);
        HRESULT FinishM4Frame(const uint8_t* frame, size_t frameSize,
            bool createClientIdentityProof,
            RapportX25519Key& clientSendKey, RapportX25519Key& clientReceiveKey,
            std::array<uint8_t, 64>& identityProofSignature);
        void Cancel() noexcept { Abort(); ClearVerifiedPeerEvidence(); }

        CompanionPairVerifyState State() const noexcept { return m_state; }
        CompanionM3ProofProfile M3Profile() const noexcept { return m_M3Profile; }
        uint8_t AuthType() const noexcept
        {
            return AuthTypePresent() ? (m_HasVerifiedPeerEvidence ? m_VerifiedAuthType : m_AuthType) : 0;
        }
        const std::vector<uint8_t>* VerifiedPeerIdentifier() const noexcept
        {
            return m_state == CompanionPairVerifyState::CompanionVerified && m_HasVerifiedPeerEvidence
                ? &m_VerifiedPeerIdentifier : nullptr;
        }
        const CompanionSigningPublicKey* VerifiedPeerSigningKey() const noexcept
        {
            return m_state == CompanionPairVerifyState::CompanionVerified && m_HasVerifiedPeerEvidence
                ? &m_VerifiedPeerSigningKey : nullptr;
        }
        const RapportX25519Key& LocalEphemeralPublicKey() const noexcept
        {
            return m_Ephemeral.PublicKey();
        }
        // Diagnostic: records which M2-processing gate last ran, so a live
        // Pair-Verify rejection (ERROR_INVALID_DATA) can be attributed to a
        // transport/crypto stage versus a peer-identity (provenance) mismatch.
        enum class M2Stage : uint32_t {
            None = 0, Precondition, DecodeOuter, FieldsShape, DeriveSecret,
            DeriveKey, Decrypt, DecodeProof, PeerIdentifier, PeerSignature,
            LocalSign, EncodeM3, Other
        };
        M2Stage LastM2Stage() const noexcept { return m_LastM2Stage; }
        const wchar_t* LastM2StageLabel() const noexcept
        {
            switch (m_LastM2Stage)
            {
            case M2Stage::None: return L"none";
            case M2Stage::Precondition: return L"precondition";
            case M2Stage::DecodeOuter: return L"decode_outer_tlv";
            case M2Stage::FieldsShape: return L"fields_shape";
            case M2Stage::DeriveSecret: return L"derive_shared_secret";
            case M2Stage::DeriveKey: return L"derive_session_key";
            case M2Stage::Decrypt: return L"decrypt_m2";
            case M2Stage::DecodeProof: return L"decode_proof_tlv";
            case M2Stage::PeerIdentifier: return L"peer_identifier_mismatch";
            case M2Stage::PeerSignature: return L"peer_signature_verify";
            case M2Stage::LocalSign: return L"local_sign_or_input";
            case M2Stage::EncodeM3: return L"encode_m3";
            case M2Stage::Other: return L"other";
            }
            return L"unknown";
        }
        // Diagnostic: which structural check in the M2 response-envelope
        // decoder (DecodeCompanionPairVerifyResponseFrame) rejected the frame,
        // plus the frame's non-identifying format bytes.
        const wchar_t* LastFrameStageLabel() const noexcept
        {
            switch (m_LastFrameStage)
            {
            case 0: return L"ok_or_unreached";
            case 1: return L"bad_header";
            case 2: return L"payload_size_mismatch";
            case 3: return L"bad_dictionary_marker";
            case 4: return L"bad_entry_kv";
            case 5: return L"bad_pairing_data";
            case 6: return L"bad_error_code";
            case 7: return L"bad_error_message";
            case 8: return L"bad_xid";
            case 9: return L"unknown_key";
            case 10: return L"missing_terminator";
            case 11: return L"final_shape";
            default: return L"unknown";
            }
        }
        unsigned long long LastFrameSize() const noexcept { return m_LastFrameSize; }
        int LastFrameFirstByte() const noexcept { return m_LastFrameFirstByte; }
        int LastFrameDictionary() const noexcept { return m_LastFrameDictionary; }
        bool LastFrameHasPairingData() const noexcept { return (m_LastFrameFlags & 1u) != 0; }
        bool LastFrameHasErrorCode() const noexcept { return (m_LastFrameFlags & 2u) != 0; }
        bool LastFrameHasErrorMessage() const noexcept { return (m_LastFrameFlags & 4u) != 0; }
        bool LastFrameHasXid() const noexcept { return (m_LastFrameFlags & 8u) != 0; }
        int LastFrameEntries() const noexcept { return static_cast<int>((m_LastFrameFlags >> 8) & 0xFFu); }
        unsigned long long LastPairingDataSize() const noexcept { return m_LastPairingDataSize; }
        unsigned long long LastExpectedPeerIdLen() const noexcept { return m_LastExpectedPeerIdLen; }
        unsigned long long LastWirePeerIdLen() const noexcept { return m_LastWirePeerIdLen; }
        int LastM2TwoEphemeralSignature() const noexcept { return m_LastM2TwoEphemeralSignature; }
        int LastM2ReversedSignature() const noexcept { return m_LastM2ReversedSignature; }
        bool LastSignatureValidWithWireId() const noexcept { return m_LastSigValidWithWireId; }
        // Diagnostic (non-reversible use only): the iPad's live Rapport wire
        // identifier and our presented host identifier, so a caller can hash and
        // compare them against captured record fields without printing raw ids.
        const std::vector<uint8_t>& WirePeerIdentifier() const noexcept { return m_WirePeerIdentifier; }
        const std::vector<uint8_t>& HostIdentifierCopy() const noexcept { return m_HostIdentifierCopy; }
        // M4 (final step) diagnostics: distinguishes the iPad rejecting our M3
        // identity (envelope error / unexpected state) from our own post-checks.
        const wchar_t* LastM4SubStageLabel() const noexcept
        {
            switch (m_LastM4SubStage)
            {
            case 0: return L"ok";
            case 1: return L"precondition_or_envelope";
            case 2: return L"tlv_decode";
            case 3: return L"field_or_state";
            case 4: return L"authtype_accessdenied";
            case 5: return L"key_or_proof";
            default: return L"unreached";
            }
        }
        unsigned long long LastM4FrameStage() const noexcept { return m_LastM4FrameStage; }
        unsigned long long LastM4FrameSize() const noexcept { return m_LastM4FrameSize; }
        unsigned long long LastM4PdSize() const noexcept { return m_LastM4PdSize; }
        bool LastM4EnvelopeError() const noexcept { return m_LastM4EnvelopeError; }
        int LastM4FieldCount() const noexcept { return m_LastM4FieldCount; }
        int LastM4StateByte() const noexcept { return m_LastM4StateByte; }
        int LastAuthType() const noexcept { return m_LastAuthType; }
        bool LastCreateProof() const noexcept { return m_LastCreateProof; }
        bool LastM4HasInnerError() const noexcept { return m_LastM4HasInnerError; }
        int LastM4ExtraTag() const noexcept { return m_LastM4ExtraTag; }
        int LastM4ExtraValByte() const noexcept { return m_LastM4ExtraValByte; }
        // Diagnostic: every TLV tag:len in the decrypted iPad M2 proof, to reveal
        // whether the live profile carries fields beyond tag1(id)/tag10(sig)
        // (e.g. tag0x1d OPACK appInfoSelf, tag0x1e group-info) that our M3 omits.
        const std::string& LastM2ProofTags() const noexcept { return m_LastM2ProofTags; }

    private:
        bool m_LastM4HasInnerError = false;
        int m_LastM4ExtraTag = -1;
        int m_LastM4ExtraValByte = -1;
        std::string m_LastM2ProofTags;
        uint32_t m_LastM4FrameStage = 0;
        uint32_t m_LastM4Flags = 0;
        size_t m_LastM4FrameSize = 0;
        size_t m_LastM4PdSize = 0;
        int m_LastM4SubStage = -1;
        int m_LastM4FieldCount = -1;
        int m_LastM4StateByte = -1;
        int m_LastAuthType = -1;
        bool m_LastM4EnvelopeError = false;
        bool m_LastCreateProof = false;
        M2Stage m_LastM2Stage = M2Stage::None;
        uint32_t m_LastFrameStage = 0;
        uint32_t m_LastFrameFlags = 0;
        size_t m_LastFrameSize = 0;
        size_t m_LastPairingDataSize = 0;
        size_t m_LastExpectedPeerIdLen = 0;
        size_t m_LastWirePeerIdLen = 0;
        int m_LastM2TwoEphemeralSignature = -1;
        int m_LastM2ReversedSignature = -1;
        bool m_LastSigValidWithWireId = false;
        int m_LastFrameFirstByte = -1;
        int m_LastFrameDictionary = -1;
        void Abort() noexcept;
        void ClearVerifiedPeerEvidence() noexcept;
        bool m_Initialized = false;
        uint8_t m_AuthType = 0;
        uint64_t m_LastTransactionId = 0;
        bool m_CallbackFlags1 = false;
        CompanionAuthFieldMode m_AuthField = CompanionAuthFieldMode::Explicit;
        CompanionM3ProofProfile m_M3Profile = CompanionM3ProofProfile::IdentifierAndSignature;
        CompanionPairVerifyState m_state = CompanionPairVerifyState::Empty;
        std::vector<uint8_t> m_ClientId;
        std::vector<uint8_t> m_ExpectedPeerId;
        std::vector<uint8_t> m_WirePeerIdentifier;
        std::vector<uint8_t> m_HostIdentifierCopy;
        CompanionSigningPublicKey m_TrustedPeerSigningKey{};
        std::vector<uint8_t> m_VerifiedPeerIdentifier;
        CompanionSigningPublicKey m_VerifiedPeerSigningKey{};
        uint8_t m_VerifiedAuthType = 0;
        bool m_HasVerifiedPeerEvidence = false;
        RapportX25519Key m_SharedSecret{};
        RapportX25519KeyPair m_Ephemeral;
        ChaCha20Poly1305Key m_PairVerifyCipher;
        CompanionIdentitySigner m_Signer;
        CompanionPeerSignatureVerifier m_Verifier;
    };

    enum class CompanionPairVerifyServerState
    {
        Empty,
        Ready,
        WaitingM3,
        PendingM4Write,
        CompanionVerified,
        Failed
    };

    // Pair-Verify responder for an already enrolled peer. It never learns the
    // peer key from M3; callers explicitly provide the trusted identifier/key
    // and must report the successful M4 write before stream keys are released.
    class CompanionPairVerifyServer final
    {
    public:
        CompanionPairVerifyServer() = default;
        ~CompanionPairVerifyServer();
        CompanionPairVerifyServer(const CompanionPairVerifyServer&) = delete;
        CompanionPairVerifyServer& operator=(const CompanionPairVerifyServer&) = delete;

        HRESULT Initialize(const uint8_t* serverId, size_t serverIdSize,
            const uint8_t* expectedPeerId, size_t expectedPeerIdSize,
            const CompanionSigningPublicKey& trustedPeerSigningKey, uint8_t authType,
            CompanionIdentitySigner signer, CompanionPeerSignatureVerifier verifier);
        HRESULT ReceiveM1Frame(const uint8_t* frame, size_t frameSize,
            std::vector<uint8_t>& m2Frame, uint32_t* m1StageOut = nullptr, uint32_t* m1InfoOut = nullptr);
        HRESULT ReceiveM3Frame(const uint8_t* frame, size_t frameSize,
            std::vector<uint8_t>& m4Frame);
        HRESULT FinishM4Write(bool includeServerIdentityProof,
            RapportX25519Key& serverSendKey, RapportX25519Key& serverReceiveKey,
            std::array<uint8_t, 64>& identityProofSignature);
        void Cancel() noexcept { Abort(); ClearVerifiedPeerEvidence(); }
        CompanionPairVerifyServerState State() const noexcept { return m_State; }
        uint8_t AuthType() const noexcept
        {
            return m_HasVerifiedPeerEvidence ? m_VerifiedAuthType : m_AuthType;
        }
        const std::vector<uint8_t>* VerifiedPeerIdentifier() const noexcept
        {
            return m_State == CompanionPairVerifyServerState::CompanionVerified && m_HasVerifiedPeerEvidence
                ? &m_VerifiedPeerIdentifier : nullptr;
        }
        const CompanionSigningPublicKey* VerifiedPeerSigningKey() const noexcept
        {
            return m_State == CompanionPairVerifyServerState::CompanionVerified && m_HasVerifiedPeerEvidence
                ? &m_VerifiedPeerSigningKey : nullptr;
        }

    private:
        void Abort() noexcept;
        void ClearVerifiedPeerEvidence() noexcept;
        CompanionPairVerifyServerState m_State = CompanionPairVerifyServerState::Empty;
        uint8_t m_AuthType = 0;
        uint64_t m_LastTransactionId = 0;
        std::vector<uint8_t> m_ServerId;
        std::vector<uint8_t> m_ExpectedPeerId;
        CompanionSigningPublicKey m_TrustedPeerSigningKey{};
        std::vector<uint8_t> m_VerifiedPeerIdentifier;
        CompanionSigningPublicKey m_VerifiedPeerSigningKey{};
        uint8_t m_VerifiedAuthType = 0;
        bool m_HasVerifiedPeerEvidence = false;
        RapportX25519Key m_ClientPublicKey{};
        RapportX25519Key m_SharedSecret{};
        RapportX25519KeyPair m_Ephemeral;
        ChaCha20Poly1305Key m_PairVerifyCipher;
        CompanionIdentitySigner m_Signer;
        CompanionPeerSignatureVerifier m_Verifier;
    };
}
