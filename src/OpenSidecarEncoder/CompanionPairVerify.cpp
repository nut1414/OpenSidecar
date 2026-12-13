#include "CompanionPairVerify.h"

#include <algorithm>
#include <cstring>
#include <new>
#include <string>
#include <string_view>

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t MaxPairingTlv = 4096;
        constexpr size_t MaxIdentity = 256;
        constexpr uint8_t StateTag = 6;
        constexpr uint8_t PublicKeyTag = 3;
        constexpr uint8_t EncryptedDataTag = 5;
        constexpr uint8_t IdentifierTag = 1;
        constexpr uint8_t SignatureTag = 10;

        const CompanionTlvItem* FindField(
            const std::vector<CompanionTlvItem>& fields, uint8_t tag)
        {
            const CompanionTlvItem* found = nullptr;
            for (const auto& field : fields)
            {
                if (field.Tag == tag)
                {
                    if (found) { return nullptr; }
                    found = &field;
                }
            }
            return found;
        }

        bool HasField(const std::vector<CompanionTlvItem>& fields, uint8_t tag)
        {
            return std::any_of(fields.begin(), fields.end(),
                [tag](const CompanionTlvItem& field) { return field.Tag == tag; });
        }

        HRESULT BuildSignatureInput(const uint8_t* first, size_t firstSize,
            const uint8_t* second, size_t secondSize,
            const uint8_t* third, size_t thirdSize,
            std::vector<uint8_t>& output)
        {
            output.clear();
            if ((!first && firstSize) || (!second && secondSize) || (!third && thirdSize) ||
                firstSize > MaxIdentity || secondSize > MaxIdentity || thirdSize > MaxIdentity)
            {
                return E_INVALIDARG;
            }
            try
            {
                output.reserve(firstSize + secondSize + thirdSize);
                if (firstSize) { output.insert(output.end(), first, first + firstSize); }
                if (secondSize) { output.insert(output.end(), second, second + secondSize); }
                if (thirdSize) { output.insert(output.end(), third, third + thirdSize); }
                return S_OK;
            }
            catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        }

        bool AppendOpackByte(std::vector<uint8_t>& output, uint8_t value)
        {
            output.push_back(value);
            return true;
        }

        bool AppendOpackString(std::vector<uint8_t>& output, const char* value, size_t size)
        {
            if (size > 32) { return false; }
            output.push_back(static_cast<uint8_t>(0x40 + size));
            output.insert(output.end(), value, value + size);
            return true;
        }

        bool AppendOpackData(std::vector<uint8_t>& output, const uint8_t* value, size_t size)
        {
            if ((!value && size) || size > 0xFFFF) { return false; }
            if (size <= 32) { output.push_back(static_cast<uint8_t>(0x70 + size)); }
            else
            {
                const bool twoBytes = size > 0xFF;
                output.push_back(twoBytes ? 0x92 : 0x91);
                output.push_back(static_cast<uint8_t>(size));
                if (twoBytes) { output.push_back(static_cast<uint8_t>(size >> 8)); }
            }
            if (size) { output.insert(output.end(), value, value + size); }
            return true;
        }

        bool AppendOpackInteger(std::vector<uint8_t>& output, uint64_t value)
        {
            if (value < 40) { output.push_back(static_cast<uint8_t>(value + 8)); return true; }
            if (value <= 0xFFu) { output.push_back(0x30); output.push_back(static_cast<uint8_t>(value)); return true; }
            if (value <= 0xFFFFu)
            {
                output.push_back(0x31);
                output.push_back(static_cast<uint8_t>(value));
                output.push_back(static_cast<uint8_t>(value >> 8));
                return true;
            }
            if (value <= 0xFFFFFFFFu)
            {
                output.push_back(0x32);
                for (int i = 0; i < 4; ++i) output.push_back(static_cast<uint8_t>(value >> (i * 8)));
                return true;
            }
            output.push_back(0x33);
            for (int i = 0; i < 8; ++i) output.push_back(static_cast<uint8_t>(value >> (i * 8)));
            return true;
        }

        enum class PairVerifyOpackKind { String, Data, Integer, Null, Other };
        struct PairVerifyOpackValue
        {
            PairVerifyOpackKind Kind = PairVerifyOpackKind::Other;
            std::string Text;
            std::vector<uint8_t> Bytes;
            uint64_t Integer = 0;
        };

        bool ReadLittleEndian(const uint8_t* data, size_t size, size_t width, uint64_t& value)
        {
            if (width == 0 || width > 8 || width > size) { return false; }
            value = 0;
            for (size_t i = 0; i < width; ++i) { value |= static_cast<uint64_t>(data[i]) << (i * 8); }
            return true;
        }

        bool ReadOpackValue(const uint8_t* data, size_t size, size_t& offset,
            PairVerifyOpackValue& value)
        {
            value = {};
            if (offset >= size) { return false; }
            const uint8_t tag = data[offset++];
            uint64_t length = 0;
            if (tag >= 0x40 && tag <= 0x60)
            {
                length = tag - 0x40;
                value.Kind = PairVerifyOpackKind::String;
            }
            else if (tag >= 0x61 && tag <= 0x64)
            {
                const size_t width = tag - 0x60;
                if (!ReadLittleEndian(data + offset, size - offset, width, length)) { return false; }
                offset += width;
                value.Kind = PairVerifyOpackKind::String;
            }
            else if (tag >= 0x70 && tag <= 0x90)
            {
                length = tag - 0x70;
                value.Kind = PairVerifyOpackKind::Data;
            }
            else if (tag >= 0x91 && tag <= 0x94)
            {
                const size_t width = tag - 0x90;
                if (!ReadLittleEndian(data + offset, size - offset, width, length)) { return false; }
                offset += width;
                value.Kind = PairVerifyOpackKind::Data;
            }
            else if (tag >= 0x08 && tag <= 0x2F)
            {
                value.Kind = PairVerifyOpackKind::Integer;
                value.Integer = tag - 0x08;
                return true;
            }
            else if (tag >= 0x30 && tag <= 0x33)
            {
                const size_t width = tag == 0x30 ? 1 : (tag == 0x31 ? 2 : (tag == 0x32 ? 4 : 8));
                if (!ReadLittleEndian(data + offset, size - offset, width, value.Integer)) { return false; }
                offset += width;
                value.Kind = PairVerifyOpackKind::Integer;
                return true;
            }
            else if (tag == 0x04)
            {
                value.Kind = PairVerifyOpackKind::Null;
                return true;
            }
            else if (tag == 0x01 || tag == 0x02)
            {
                value.Kind = PairVerifyOpackKind::Other;
                return true;
            }
            else if (tag == 0x36)
            {
                if (size - offset < 8) { return false; }
                offset += 8;
                value.Kind = PairVerifyOpackKind::Other;
                return true;
            }
            else if (tag == 0x05)
            {
                if (size - offset < 16) { return false; }
                offset += 16;
                value.Kind = PairVerifyOpackKind::Other;
                return true;
            }
            else if (tag == 0x06)
            {
                if (size - offset < 8) { return false; }
                offset += 8;
                value.Kind = PairVerifyOpackKind::Other;
                return true;
            }
            else
            {
                return false;
            }

            if (length > MaxPairingTlv || length > size - offset) { return false; }
            if (value.Kind == PairVerifyOpackKind::String)
            {
                value.Text.assign(reinterpret_cast<const char*>(data + offset), static_cast<size_t>(length));
            }
            else
            {
                value.Bytes.assign(data + offset, data + offset + static_cast<size_t>(length));
            }
            offset += static_cast<size_t>(length);
            return true;
        }
    }

    HRESULT EncodeCompanionTlv8(const std::vector<CompanionTlvItem>& fields,
        std::vector<uint8_t>& encoded)
    {
        encoded.clear();
        try
        {
            for (const auto& field : fields)
            {
                if (field.Value.empty())
                {
                    if (encoded.size() + 2 > MaxPairingTlv) { return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW); }
                    encoded.push_back(field.Tag);
                    encoded.push_back(0);
                }
                for (size_t offset = 0; offset < field.Value.size(); offset += 255)
                {
                    const size_t count = (std::min)(size_t{255}, field.Value.size() - offset);
                    if (encoded.size() + count + 2 > MaxPairingTlv)
                    {
                        encoded.clear();
                        return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
                    }
                    encoded.push_back(field.Tag);
                    encoded.push_back(static_cast<uint8_t>(count));
                    encoded.insert(encoded.end(), field.Value.begin() + static_cast<ptrdiff_t>(offset),
                        field.Value.begin() + static_cast<ptrdiff_t>(offset + count));
                }
            }
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            encoded.clear();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT DecodeCompanionTlv8(const uint8_t* encoded, size_t encodedSize,
        std::vector<CompanionTlvItem>& fields)
    {
        fields.clear();
        if ((!encoded && encodedSize) || encodedSize > MaxPairingTlv)
        {
            return E_INVALIDARG;
        }
        size_t offset = 0;
        uint8_t previousTag = 0, previousLength = 0;
        bool havePrevious = false;
        try
        {
            while (offset < encodedSize)
            {
                if (encodedSize - offset < 2) { fields.clear(); return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
                const uint8_t tag = encoded[offset++];
                const uint8_t length = encoded[offset++];
                if (encodedSize - offset < length) { fields.clear(); return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
                auto existing = std::find_if(fields.begin(), fields.end(),
                    [tag](const CompanionTlvItem& item) { return item.Tag == tag; });
                if (existing != fields.end())
                {
                    if (!havePrevious || previousTag != tag || previousLength != 255)
                    {
                        fields.clear();
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    }
                    existing->Value.insert(existing->Value.end(), encoded + offset, encoded + offset + length);
                }
                else
                {
                    CompanionTlvItem item;
                    item.Tag = tag;
                    item.Value.assign(encoded + offset, encoded + offset + length);
                    fields.push_back(std::move(item));
                }
                offset += length;
                previousTag = tag;
                previousLength = length;
                havePrevious = true;
            }
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            fields.clear();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT EncodeCompanionPairVerifyFrame(uint8_t frameType, uint8_t authType,
        const uint8_t* pairingData, size_t pairingDataSize, std::vector<uint8_t>& frame,
        CompanionAuthFieldMode authField, uint64_t transactionId, bool includeTransactionId)
    {
        frame.clear();
        if ((authField != CompanionAuthFieldMode::Explicit && authField != CompanionAuthFieldMode::Omitted) ||
            (frameType == 6 && authField != CompanionAuthFieldMode::Explicit) ||
            (frameType != 5 && frameType != 6) ||
            (frameType == 5 && authType != 4 && authType != 8) ||
            (frameType == 6 && authType != 0) || !pairingData ||
            pairingDataSize == 0 || pairingDataSize > MaxPairingTlv)
        {
            return E_INVALIDARG;
        }
        try
        {
            std::vector<uint8_t> opack;
            opack.reserve(pairingDataSize + 64);
            const bool includeAuth = frameType == 5 && authField == CompanionAuthFieldMode::Explicit;
            const uint8_t dictCount = static_cast<uint8_t>(1u + (includeTransactionId ? 1u : 0u) + (includeAuth ? 1u : 0u));
            opack.push_back(static_cast<uint8_t>(0xE0u + dictCount));
            AppendOpackString(opack, "_pd", 3);
            AppendOpackData(opack, pairingData, pairingDataSize);
            if (includeTransactionId)
            {
                AppendOpackString(opack, "_x", 2);
                AppendOpackInteger(opack, transactionId);
            }
            if (includeAuth)
            {
                AppendOpackString(opack, "_auTy", 5);
                AppendOpackInteger(opack, authType);
            }
            if (opack.size() > 0xFFFFFF) { return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW); }
            frame.reserve(opack.size() + 4);
            frame.push_back(frameType);
            const uint32_t length = static_cast<uint32_t>(opack.size());
            frame.push_back(static_cast<uint8_t>(length >> 16));
            frame.push_back(static_cast<uint8_t>(length >> 8));
            frame.push_back(static_cast<uint8_t>(length));
            frame.insert(frame.end(), opack.begin(), opack.end());
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            frame.clear();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT DecodeCompanionPairVerifyResponseFrame(const uint8_t* frame, size_t frameSize,
        CompanionPairVerifyResponse& response, uint32_t* frameStage,
        uint32_t* frameFlags, size_t* pairingDataSizeOut)
    {
        response = {};
        if (frameStage) *frameStage = 0;
        if (frameFlags) *frameFlags = 0;
        if (pairingDataSizeOut) *pairingDataSizeOut = 0;
        if (!frame || frameSize < 5 || frame[0] != 6) { if (frameStage) *frameStage = 1; return E_INVALIDARG; }
        const size_t payloadSize = (static_cast<size_t>(frame[1]) << 16) |
            (static_cast<size_t>(frame[2]) << 8) | frame[3];
        if (payloadSize == 0 || payloadSize > MaxPairingTlv + 512 || frameSize != payloadSize + 4)
        {
            if (frameStage) *frameStage = 2;
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        const uint8_t* data = frame + 4;
        size_t size = payloadSize, offset = 0;
        const uint8_t dictionary = data[offset++];
        if (dictionary < 0xE0 || dictionary > 0xEF) { if (frameStage) *frameStage = 3; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
        const uint8_t declaredCount = dictionary & 0x0F;
        size_t entries = 0;
        bool hasPairingData = false, hasErrorCode = false, hasErrorMessage = false, hasXid = false;
        uint64_t xid = UINT64_MAX;
        try
        {
            while (declaredCount == 15 ? (offset < size && data[offset] != 0x03) : entries < declaredCount)
            {
                PairVerifyOpackValue key{}, value{};
                if (!ReadOpackValue(data, size, offset, key) || key.Kind != PairVerifyOpackKind::String ||
                    !ReadOpackValue(data, size, offset, value))
                {
                    response = {};
                    if (frameStage) *frameStage = 4;
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                ++entries;
                if (key.Text == "_pd")
                {
                    if (hasPairingData || value.Kind != PairVerifyOpackKind::Data)
                    {
                        response = {};
                        if (frameStage) *frameStage = 5;
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    }
                    response.PairingData = std::move(value.Bytes);
                    hasPairingData = true;
                }
                else if (key.Text == "_ec")
                {
                    if (hasErrorCode || (value.Kind != PairVerifyOpackKind::Integer &&
                        value.Kind != PairVerifyOpackKind::Null))
                    {
                        response = {};
                        if (frameStage) *frameStage = 6;
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    }
                    response.EnvelopeError = value.Kind == PairVerifyOpackKind::Integer && value.Integer != 0;
                    hasErrorCode = true;
                }
                else if (key.Text == "_em")
                {
                    if (hasErrorMessage || (value.Kind != PairVerifyOpackKind::String &&
                        value.Kind != PairVerifyOpackKind::Data))
                    {
                        response = {};
                        if (frameStage) *frameStage = 7;
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    }
                    response.EnvelopeError = true;
                    hasErrorMessage = true;
                }
                else if (key.Text == "_x")
                {
                    if (hasXid || value.Kind != PairVerifyOpackKind::Integer)
                    {
                        response = {};
                        if (frameStage) *frameStage = 8;
                        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                    }
                    xid = value.Integer;
                    hasXid = true;
                }
                else
                {
                    response = {};
                    if (frameStage) *frameStage = 9;
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
            }
            if (frameFlags)
            {
                *frameFlags = (hasPairingData ? 1u : 0u) | (hasErrorCode ? 2u : 0u) |
                    (hasErrorMessage ? 4u : 0u) | (hasXid ? 8u : 0u) |
                    ((static_cast<uint32_t>(entries) & 0xFFu) << 8) |
                    ((static_cast<uint32_t>(declaredCount) & 0xFu) << 16);
            }
            if (pairingDataSizeOut) *pairingDataSizeOut = response.PairingData.size();
            if (declaredCount == 15)
            {
                if (offset >= size || data[offset++] != 0x03) { response = {}; if (frameStage) *frameStage = 10; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
            }
            // The real iPad Companion Pair-Verify response omits the _x
            // transaction id entirely (observed on-wire: single-key {_pd}
            // dictionary). Treat _x as optional; when it is present it must
            // still be zero. The Pair-Verify identity proof lives wholly inside
            // _pd and is validated downstream, so this does not weaken auth.
            if (offset != size || !hasPairingData || response.PairingData.empty() ||
                (hasXid && xid != 0))
            {
                response = {};
                if (frameStage) *frameStage = 11;
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            response.FrameType = frame[0];
            response.TransactionId = hasXid ? static_cast<uint32_t>(xid) : 0u;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            response = {};
            return E_OUTOFMEMORY;
        }
    }

    HRESULT DecodeCompanionPairVerifyRequestFrame(const uint8_t* frame, size_t frameSize,
        CompanionPairVerifyRequest& request, uint32_t* stageOut, uint32_t* infoOut)
    {
        if (stageOut) *stageOut = 0;
        if (infoOut) *infoOut = 0;
        request = {};
        if (!frame || frameSize < 5 || frame[0] != 5)
        {
            if (stageOut) *stageOut = 1;
            return E_INVALIDARG;
        }
        const size_t payloadSize = (static_cast<size_t>(frame[1]) << 16) |
            (static_cast<size_t>(frame[2]) << 8) | frame[3];
        if (payloadSize == 0 || payloadSize > MaxPairingTlv + 512 || frameSize != payloadSize + 4)
        {
            if (stageOut) *stageOut = 2;
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        const uint8_t* data = frame + 4;
        size_t offset = 0;
        if (data[offset] < 0xE0 || data[offset] > 0xEF)
        {
            if (stageOut) *stageOut = 3;
            if (infoOut) *infoOut = data[offset];
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        const uint8_t declaredCount = data[offset++] & 0x0F;
        size_t entries = 0;
        bool hasPairingData = false, hasXid = false, hasAuthType = false;
        uint64_t xid = UINT64_MAX, authType = 0;
        std::vector<uint8_t> pairingData;
        try
        {
            while (declaredCount == 15 ? (offset < payloadSize && data[offset] != 0x03)
                                       : entries < declaredCount)
            {
                PairVerifyOpackValue key{}, value{};
                if (!ReadOpackValue(data, payloadSize, offset, key) ||
                    key.Kind != PairVerifyOpackKind::String ||
                    !ReadOpackValue(data, payloadSize, offset, value))
                {
                    if (stageOut) *stageOut = 4;
                    if (infoOut) *infoOut = static_cast<uint32_t>(entries);
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                ++entries;
                if (key.Text == "_pd")
                {
                    if (hasPairingData || value.Kind != PairVerifyOpackKind::Data ||
                        value.Bytes.empty()) { if (stageOut) *stageOut = 5; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
                    pairingData = std::move(value.Bytes);
                    hasPairingData = true;
                }
                else if (key.Text == "_x")
                {
                    if (hasXid || value.Kind != PairVerifyOpackKind::Integer)
                    { if (stageOut) *stageOut = 6; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
                    xid = value.Integer;
                    hasXid = true;
                }
                else if (key.Text == "_auTy")
                {
                    if (hasAuthType || value.Kind != PairVerifyOpackKind::Integer)
                    { if (stageOut) *stageOut = 7; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
                    authType = value.Integer;
                    hasAuthType = true;
                }
                else
                {
                    if (stageOut) *stageOut = 8;
                    if (infoOut)
                    {
                        uint32_t packed = static_cast<uint32_t>(key.Text.size() & 0xFFu);
                        for (size_t ki = 0; ki < key.Text.size() && ki < 3; ++ki)
                            packed |= static_cast<uint32_t>(static_cast<uint8_t>(key.Text[ki])) << ((ki + 1) * 8);
                        *infoOut = packed;
                    }
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
            }
            if (declaredCount == 15 &&
                (offset >= payloadSize || data[offset++] != 0x03))
            { if (stageOut) *stageOut = 9; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
            if (offset != payloadSize || !hasPairingData ||
                (hasAuthType && authType != 0 && authType != 4 && authType != 8))
            {
                if (stageOut) *stageOut = 10;
                if (infoOut) *infoOut = static_cast<uint32_t>(authType);
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            request.FrameType = frame[0];
            request.AuthType = hasAuthType ? static_cast<uint8_t>(authType) : 0;
            request.HasAuthType = hasAuthType;
            request.HasTransactionId = hasXid;
            request.TransactionId = hasXid ? xid : 0;
            request.PairingData = std::move(pairingData);
            return S_OK;
        }
        catch (const std::bad_alloc&) { request = {}; return E_OUTOFMEMORY; }
    }

    CompanionPairVerifyClient::~CompanionPairVerifyClient()
    {
        Abort();
        ClearVerifiedPeerEvidence();
    }

    HRESULT CompanionPairVerifyClient::Initialize(const uint8_t* clientId,
        size_t clientIdSize, const uint8_t* expectedPeerId, size_t expectedPeerIdSize,
        const CompanionSigningPublicKey& trustedPeerSigningKey, uint8_t authType,
        CompanionIdentitySigner signer, CompanionPeerSignatureVerifier verifier,
        CompanionM3ProofProfile m3Profile)
    {
        if (m_Initialized || m_state != CompanionPairVerifyState::Empty ||
            !clientId || clientIdSize == 0 || clientIdSize > MaxIdentity ||
            !expectedPeerId || expectedPeerIdSize == 0 || expectedPeerIdSize > MaxIdentity ||
            (authType != 4 && authType != 8) || !signer || !verifier ||
            (m3Profile != CompanionM3ProofProfile::IdentifierAndSignature &&
             m3Profile != CompanionM3ProofProfile::SignatureOnly))
        {
            return E_INVALIDARG;
        }
        try
        {
            m_ClientId.assign(clientId, clientId + clientIdSize);
            m_ExpectedPeerId.assign(expectedPeerId, expectedPeerId + expectedPeerIdSize);
            m_TrustedPeerSigningKey = trustedPeerSigningKey;
            m_AuthType = authType;
            m_M3Profile = m3Profile;
            m_AuthField = CompanionAuthFieldMode::Explicit;
            m_CallbackFlags1 = false;
            m_LastM2TwoEphemeralSignature = -1;
            m_LastM2ReversedSignature = -1;
            m_Signer = std::move(signer);
            m_Verifier = std::move(verifier);
            m_Initialized = true;
            m_state = CompanionPairVerifyState::Ready;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            Abort();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT CompanionPairVerifyClient::SelectM3Profile(CompanionM3ProofProfile m3Profile) noexcept
    {
        // Only between Initialize (Ready) and Start: m_M3Profile is consumed in
        // ReceiveM2 when building M3, never in Start, so setting it here is safe.
        if (!m_Initialized || m_state != CompanionPairVerifyState::Ready ||
            (m3Profile != CompanionM3ProofProfile::IdentifierAndSignature &&
             m3Profile != CompanionM3ProofProfile::SignatureOnly))
        {
            return E_UNEXPECTED;
        }
        m_M3Profile = m3Profile;
        return S_OK;
    }

    HRESULT CompanionPairVerifyClient::SelectAuthFieldMode(CompanionAuthFieldMode mode) noexcept
    {
        if (!m_Initialized || m_state != CompanionPairVerifyState::Ready ||
            (mode != CompanionAuthFieldMode::Explicit && mode != CompanionAuthFieldMode::Omitted))
            return E_UNEXPECTED;
        m_AuthField = mode;
        return S_OK;
    }

    HRESULT CompanionPairVerifyClient::SelectCallbackFlags1Profile() noexcept
    {
        if (!m_Initialized || m_state != CompanionPairVerifyState::Ready) return E_UNEXPECTED;
        m_AuthField = CompanionAuthFieldMode::Omitted;
        m_M3Profile = CompanionM3ProofProfile::SignatureOnly;
        m_CallbackFlags1 = true;
        return S_OK;
    }

    HRESULT CompanionPairVerifyClient::Start(CompanionPairVerifyM1& message)
    {
        message = {};
        if (!m_Initialized || m_state != CompanionPairVerifyState::Ready)
        {
            Abort();
            return E_UNEXPECTED;
        }
        HRESULT hr = m_Ephemeral.Initialize();
        if (FAILED(hr)) { Abort(); return hr; }
        try
        {
            std::vector<CompanionTlvItem> fields{
                { StateTag, { 0x01 } },
                { PublicKeyTag, std::vector<uint8_t>(m_Ephemeral.PublicKey().begin(), m_Ephemeral.PublicKey().end()) }
            };
            if (m_CallbackFlags1) fields.push_back({25, {1}});
            hr = EncodeCompanionTlv8(fields, message.PairingData);
            if (FAILED(hr)) { Abort(); return hr; }
            hr = EncodeCompanionPairVerifyFrame(5, m_AuthType,
                message.PairingData.data(), message.PairingData.size(), message.WireFrame, m_AuthField);
            if (FAILED(hr)) { Abort(); message = {}; return hr; }
            message.AuthType = AuthType();
            m_state = CompanionPairVerifyState::WaitingM2;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            message = {};
            Abort();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT CompanionPairVerifyClient::ReceiveM2(const uint8_t* pairingData,
        size_t pairingDataSize, bool envelopeError, std::vector<uint8_t>& m3PairingData)
    {
        m3PairingData.clear();
        m_LastM2Stage = M2Stage::Precondition;
        if (m_state != CompanionPairVerifyState::WaitingM2 || envelopeError ||
            !pairingData || pairingDataSize == 0 || pairingDataSize > MaxPairingTlv)
        {
            Abort();
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        try
        {
        std::vector<CompanionTlvItem> fields, proofFields;
        m_LastM2Stage = M2Stage::DecodeOuter;
        HRESULT hr = DecodeCompanionTlv8(pairingData, pairingDataSize, fields);
        if (FAILED(hr)) { Abort(); return hr; }
        const auto* state = FindField(fields, StateTag);
        const auto* publicField = FindField(fields, PublicKeyTag);
        const auto* encrypted = FindField(fields, EncryptedDataTag);
        m_LastM2Stage = M2Stage::FieldsShape;
        if (!state || state->Value != std::vector<uint8_t>{ 0x02 } || HasField(fields, 7) ||
            !publicField || publicField->Value.size() != 32 || !encrypted || encrypted->Value.size() < RapportAeadTagSize)
        {
            Abort();
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }

        RapportX25519Key peerPublic{};
        std::copy(publicField->Value.begin(), publicField->Value.end(), peerPublic.begin());
        m_LastM2Stage = M2Stage::DeriveSecret;
        hr = m_Ephemeral.DeriveSharedSecret(peerPublic, m_SharedSecret);
        if (FAILED(hr)) { Abort(); return hr; }

        static constexpr uint8_t salt[] = "Pair-Verify-Encrypt-Salt";
        static constexpr uint8_t info[] = "Pair-Verify-Encrypt-Info";
        RapportX25519Key pairVerifyKey{};
        m_LastM2Stage = M2Stage::DeriveKey;
        hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
            salt, sizeof(salt) - 1, info, sizeof(info) - 1, pairVerifyKey.data());
        if (SUCCEEDED(hr)) { hr = m_PairVerifyCipher.Initialize(pairVerifyKey.data(), pairVerifyKey.size()); }
        SecureZeroMemory(pairVerifyKey.data(), pairVerifyKey.size());
        if (FAILED(hr)) { Abort(); return hr; }

        static constexpr uint8_t nonceM2[] = { 0,0,0,0,'P','V','-','M','s','g','0','2' };
        std::vector<uint8_t> proof;
        m_LastM2Stage = M2Stage::Decrypt;
        hr = m_PairVerifyCipher.Decrypt(nonceM2, sizeof(nonceM2), nullptr, 0,
            encrypted->Value.data(), encrypted->Value.size(), proof);
        if (FAILED(hr)) { Abort(); return hr; }
        m_LastM2Stage = M2Stage::DecodeProof;
        hr = DecodeCompanionTlv8(proof.data(), proof.size(), proofFields);
        if (FAILED(hr)) { SecureZeroMemory(proof.data(), proof.size()); Abort(); return hr; }
        try
        {
            m_LastM2ProofTags.clear();
            for (const auto& fld : proofFields)
            {
                m_LastM2ProofTags += std::to_string(static_cast<unsigned>(fld.Tag)) + ":" +
                    std::to_string(fld.Value.size()) + " ";
            }
        }
        catch (...) {}
        const auto* identifier = FindField(proofFields, IdentifierTag);
        const auto* signature = FindField(proofFields, SignatureTag);
        m_LastM2Stage = M2Stage::PeerIdentifier;
        m_LastExpectedPeerIdLen = m_ExpectedPeerId.size();
        m_LastWirePeerIdLen = identifier ? identifier->Value.size() : 0;
        const auto* protocolFlags = FindField(proofFields, 25);
        const bool validProofShape = m_CallbackFlags1
            ? (!identifier && proofFields.size() == 2 && protocolFlags && protocolFlags->Value == std::vector<uint8_t>{1})
            : (identifier && !identifier->Value.empty() && identifier->Value.size() <= 256);
        if (!validProofShape || !signature || signature->Value.size() != 64)
        {
            SecureZeroMemory(proof.data(), proof.size());
            Abort();
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }

        // Protocol-correct peer authentication: the root of trust is the peer's
        // long-term signing key (m_TrustedPeerSigningKey), not the identifier
        // string. The accessory self-asserts its identifier in M2; we verify the
        // Ed25519 signature over (peer_ephemeral || wire_identifier ||
        // our_ephemeral) under the trusted key. Any holder of the trusted private
        // key is the authenticated peer whatever identifier it presents, so bind
        // to the wire identifier instead of requiring a pre-recorded match: an
        // identity clone's captured peer id can legitimately differ from the
        // device's Companion wire identifier, while the signing key is invariant.
        std::vector<uint8_t> signedBytes;
        m_LastM2Stage = M2Stage::PeerSignature;
        hr = BuildSignatureInput(publicField->Value.data(), publicField->Value.size(),
            m_CallbackFlags1 ? nullptr : identifier->Value.data(), m_CallbackFlags1 ? 0 : identifier->Value.size(),
            m_Ephemeral.PublicKey().data(), m_Ephemeral.PublicKey().size(), signedBytes);
        if (SUCCEEDED(hr))
        {
            try
            {
                hr = m_Verifier(m_TrustedPeerSigningKey, signedBytes.data(), signedBytes.size(),
                    signature->Value.data(), signature->Value.size());
            }
            catch (...) { hr = E_FAIL; }
        }
        SecureZeroMemory(signedBytes.data(), signedBytes.size());
        if (FAILED(hr))
        {
            // Diagnostic only: a match MUST NOT change the original rejection.
            // Reuse only the pinned peer key; never import a key from the wire.
            if (!AuthTypePresent())
            {
                std::array<uint8_t, 64> transcript{};
                std::copy(peerPublic.begin(), peerPublic.end(), transcript.begin());
                std::copy(m_Ephemeral.PublicKey().begin(), m_Ephemeral.PublicKey().end(), transcript.begin() + 32);
                try {
                    m_LastM2TwoEphemeralSignature = SUCCEEDED(m_Verifier(m_TrustedPeerSigningKey,
                        transcript.data(), transcript.size(), signature->Value.data(), signature->Value.size())) ? 1 : 0;
                } catch (...) { m_LastM2TwoEphemeralSignature = -2; }
                std::copy(m_Ephemeral.PublicKey().begin(), m_Ephemeral.PublicKey().end(), transcript.begin());
                std::copy(peerPublic.begin(), peerPublic.end(), transcript.begin() + 32);
                try {
                    m_LastM2ReversedSignature = SUCCEEDED(m_Verifier(m_TrustedPeerSigningKey,
                        transcript.data(), transcript.size(), signature->Value.data(), signature->Value.size())) ? 1 : 0;
                } catch (...) { m_LastM2ReversedSignature = -2; }
                SecureZeroMemory(transcript.data(), transcript.size());
            }
            SecureZeroMemory(proof.data(), proof.size()); Abort(); return hr;
        }
        m_LastSigValidWithWireId = !m_CallbackFlags1;
        if (m_CallbackFlags1) m_LastM2TwoEphemeralSignature = 1;
        try { m_WirePeerIdentifier = m_CallbackFlags1 ? m_ExpectedPeerId : identifier->Value; m_HostIdentifierCopy = m_ClientId; }
        catch (const std::bad_alloc&) { SecureZeroMemory(proof.data(), proof.size()); Abort(); return E_OUTOFMEMORY; }

        m_LastM2Stage = M2Stage::LocalSign;
        // Ordinary M3: ctrlEph || hostId || accEph. The separately selected
        // callback profile signs ctrlEph || accEph and emits only the signature.
        // Mac live branch counters support the alternate producer, but its
        // complete proof metadata and Windows receiver acceptance remain unproven.
        const bool signatureOnly = m_M3Profile == CompanionM3ProofProfile::SignatureOnly;
        hr = BuildSignatureInput(m_Ephemeral.PublicKey().data(), m_Ephemeral.PublicKey().size(),
            signatureOnly ? nullptr : m_ClientId.data(), signatureOnly ? 0 : m_ClientId.size(),
            publicField->Value.data(), publicField->Value.size(), signedBytes);
        std::array<uint8_t, 64> localSignature{};
        if (SUCCEEDED(hr))
        {
            try { hr = m_Signer(signedBytes.data(), signedBytes.size(), localSignature.data()); }
            catch (...) { hr = E_FAIL; }
        }
        SecureZeroMemory(signedBytes.data(), signedBytes.size());
        SecureZeroMemory(proof.data(), proof.size());
        if (FAILED(hr)) { SecureZeroMemory(localSignature.data(), localSignature.size()); Abort(); return hr; }

        std::vector<uint8_t> localProof, encryptedM3;
        m_LastM2Stage = M2Stage::EncodeM3;
        std::vector<CompanionTlvItem> localFields;
        if (!signatureOnly) localFields.push_back({ IdentifierTag, m_ClientId });
        localFields.push_back({ SignatureTag, std::vector<uint8_t>(localSignature.begin(), localSignature.end()) });
        SecureZeroMemory(localSignature.data(), localSignature.size());
        hr = EncodeCompanionTlv8(localFields, localProof);
        if (SUCCEEDED(hr))
        {
            static constexpr uint8_t nonceM3[] = { 0,0,0,0,'P','V','-','M','s','g','0','3' };
            hr = m_PairVerifyCipher.Encrypt(nonceM3, sizeof(nonceM3), nullptr, 0,
                localProof.data(), localProof.size(), encryptedM3);
        }
        if (SUCCEEDED(hr))
        {
            const std::vector<CompanionTlvItem> replyFields{
                { StateTag, { 0x03 } },
                { EncryptedDataTag, std::move(encryptedM3) }
            };
            hr = EncodeCompanionTlv8(replyFields, m3PairingData);
        }
        if (!localProof.empty()) { SecureZeroMemory(localProof.data(), localProof.size()); }
        SecureZeroMemory(peerPublic.data(), peerPublic.size());
        m_PairVerifyCipher = ChaCha20Poly1305Key{};
        if (FAILED(hr)) { Abort(); return hr; }
        m_LastM2Stage = M2Stage::None;
        m_state = CompanionPairVerifyState::WaitingM4;
        return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            m3PairingData.clear();
            Abort();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            m3PairingData.clear();
            Abort();
            return E_FAIL;
        }
    }

    HRESULT CompanionPairVerifyClient::ReceiveM2Frame(const uint8_t* frame,
        size_t frameSize, std::vector<uint8_t>& m3Frame)
    {
        m3Frame.clear();
        m_LastFrameSize = frameSize;
        m_LastFrameFirstByte = frameSize >= 1 ? static_cast<int>(frame[0]) : -1;
        m_LastFrameDictionary = frameSize >= 5 ? static_cast<int>(frame[4]) : -1;
        CompanionPairVerifyResponse response;
        uint32_t frameStage = 0, frameFlags = 0;
        size_t pairingDataSize = 0;
        HRESULT hr = DecodeCompanionPairVerifyResponseFrame(frame, frameSize, response,
            &frameStage, &frameFlags, &pairingDataSize);
        m_LastFrameStage = frameStage;
        m_LastFrameFlags = frameFlags;
        m_LastPairingDataSize = pairingDataSize;
        if (FAILED(hr))
        {
            Abort();
            return hr;
        }
        std::vector<uint8_t> pairingData;
        hr = ReceiveM2(response.PairingData.data(), response.PairingData.size(),
            response.EnvelopeError, pairingData);
        if (FAILED(hr)) { return hr; }
        hr = EncodeCompanionPairVerifyFrame(6, 0,
            pairingData.data(), pairingData.size(), m3Frame);
        if (FAILED(hr))
        {
            m3Frame.clear();
            Abort();
        }
        return hr;
    }

    HRESULT CompanionPairVerifyClient::FinishM4(const uint8_t* pairingData,
        size_t pairingDataSize, bool envelopeError, bool createClientIdentityProof,
        RapportX25519Key& clientSendKey, RapportX25519Key& clientReceiveKey,
        std::array<uint8_t, 64>& identityProofSignature)
    {
        clientSendKey.fill(0);
        clientReceiveKey.fill(0);
        identityProofSignature.fill(0);
        m_LastM4SubStage = 1;
        if (m_state != CompanionPairVerifyState::WaitingM4 || envelopeError ||
            !pairingData || pairingDataSize == 0 || pairingDataSize > MaxPairingTlv)
        {
            Abort();
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        try
        {
        std::vector<CompanionTlvItem> fields;
        m_LastM4SubStage = 2;
        HRESULT hr = DecodeCompanionTlv8(pairingData, pairingDataSize, fields);
        const auto* state = SUCCEEDED(hr) ? FindField(fields, StateTag) : nullptr;
        m_LastM4FieldCount = SUCCEEDED(hr) ? static_cast<int>(fields.size()) : -1;
        m_LastM4StateByte = (state && !state->Value.empty()) ? static_cast<int>(state->Value[0]) : -1;
        m_LastM4HasInnerError = SUCCEEDED(hr) && HasField(fields, 7);
        m_LastM4ExtraTag = -1;
        m_LastM4ExtraValByte = -1;
        if (SUCCEEDED(hr))
        {
            for (const auto& f : fields)
            {
                if (f.Tag != StateTag)
                {
                    m_LastM4ExtraTag = static_cast<int>(f.Tag);
                    m_LastM4ExtraValByte = f.Value.empty() ? -1 : static_cast<int>(f.Value[0]);
                    break;
                }
            }
        }
        m_LastM4SubStage = 3;
        // M4 success is State==0x04 with no inner Error TLV (tag 7); the outer
        // envelope error was already rejected above. Additional non-error fields
        // do not require an exact field count. The recorded live M4 extra field
        // was Error (tag 7), not evidence of a successful hardware exchange.
        if (FAILED(hr) || !state || state->Value != std::vector<uint8_t>{ 0x04 } || HasField(fields, 7))
        {
            Abort();
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        m_LastM4SubStage = 4;
        if (createClientIdentityProof && (!AuthTypePresent() || m_AuthType != 8))
        {
            Abort();
            return E_ACCESSDENIED;
        }
        m_LastM4SubStage = 5;

        static constexpr uint8_t clientInfo[] = "ClientEncrypt-main";
        static constexpr uint8_t serverInfo[] = "ServerEncrypt-main";
        hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
            nullptr, 0, clientInfo, sizeof(clientInfo) - 1, clientSendKey.data());
        if (SUCCEEDED(hr))
        {
            hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
                nullptr, 0, serverInfo, sizeof(serverInfo) - 1, clientReceiveKey.data());
        }
        if (SUCCEEDED(hr) && createClientIdentityProof)
        {
            static constexpr uint8_t proofSalt[] = "IdentityProofClient-Salt";
            static constexpr uint8_t proofInfo[] = "IdentityProofClient-Info";
            RapportX25519Key proofData{};
            hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
                proofSalt, sizeof(proofSalt) - 1, proofInfo, sizeof(proofInfo) - 1,
                proofData.data());
            if (SUCCEEDED(hr))
            {
                try { hr = m_Signer(proofData.data(), proofData.size(), identityProofSignature.data()); }
                catch (...) { hr = E_FAIL; }
            }
            SecureZeroMemory(proofData.data(), proofData.size());
        }
        SecureZeroMemory(m_SharedSecret.data(), m_SharedSecret.size());
        m_Ephemeral.Clear();
        if (FAILED(hr))
        {
            clientSendKey.fill(0);
            clientReceiveKey.fill(0);
            identityProofSignature.fill(0);
            Abort();
            return hr;
        }
        m_VerifiedPeerIdentifier = m_WirePeerIdentifier.empty() ? m_ExpectedPeerId : m_WirePeerIdentifier;
        m_VerifiedPeerSigningKey = m_TrustedPeerSigningKey;
        m_VerifiedAuthType = AuthType();
        m_HasVerifiedPeerEvidence = true;
        m_LastM4SubStage = 0;
        m_state = CompanionPairVerifyState::CompanionVerified;
        SecureZeroMemory(m_TrustedPeerSigningKey.data(), m_TrustedPeerSigningKey.size());
        if (!m_ClientId.empty()) { SecureZeroMemory(m_ClientId.data(), m_ClientId.size()); }
        if (!m_ExpectedPeerId.empty()) { SecureZeroMemory(m_ExpectedPeerId.data(), m_ExpectedPeerId.size()); }
        m_ClientId.clear();
        m_ExpectedPeerId.clear();
        m_Signer = {};
        m_Verifier = {};
        m_Initialized = false;
        return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            clientSendKey.fill(0);
            clientReceiveKey.fill(0);
            identityProofSignature.fill(0);
            Abort();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            clientSendKey.fill(0);
            clientReceiveKey.fill(0);
            identityProofSignature.fill(0);
            Abort();
            return E_FAIL;
        }
    }

    HRESULT CompanionPairVerifyClient::FinishM4Frame(const uint8_t* frame,
        size_t frameSize, bool createClientIdentityProof,
        RapportX25519Key& clientSendKey, RapportX25519Key& clientReceiveKey,
        std::array<uint8_t, 64>& identityProofSignature)
    {
        CompanionPairVerifyResponse response;
        m_LastM4FrameSize = frameSize;
        m_LastCreateProof = createClientIdentityProof;
        m_LastAuthType = AuthTypePresent() ? static_cast<int>(m_AuthType) : -1;
        uint32_t m4Stage = 0, m4Flags = 0;
        size_t m4Pd = 0;
        const HRESULT hr = DecodeCompanionPairVerifyResponseFrame(frame, frameSize, response,
            &m4Stage, &m4Flags, &m4Pd);
        m_LastM4FrameStage = m4Stage;
        m_LastM4Flags = m4Flags;
        m_LastM4PdSize = m4Pd;
        m_LastM4EnvelopeError = response.EnvelopeError;
        if (FAILED(hr))
        {
            clientSendKey.fill(0);
            clientReceiveKey.fill(0);
            identityProofSignature.fill(0);
            Abort();
            return hr;
        }
        return FinishM4(response.PairingData.data(), response.PairingData.size(),
            response.EnvelopeError, createClientIdentityProof,
            clientSendKey, clientReceiveKey, identityProofSignature);
    }

    void CompanionPairVerifyClient::Abort() noexcept
    {
        SecureZeroMemory(m_SharedSecret.data(), m_SharedSecret.size());
        SecureZeroMemory(m_TrustedPeerSigningKey.data(), m_TrustedPeerSigningKey.size());
        if (!m_ClientId.empty()) { SecureZeroMemory(m_ClientId.data(), m_ClientId.size()); }
        if (!m_ExpectedPeerId.empty()) { SecureZeroMemory(m_ExpectedPeerId.data(), m_ExpectedPeerId.size()); }
        m_ClientId.clear();
        m_ExpectedPeerId.clear();
        m_Ephemeral.Clear();
        m_PairVerifyCipher = ChaCha20Poly1305Key{};
        m_Signer = {};
        m_Verifier = {};
        m_Initialized = false;
        if (m_state != CompanionPairVerifyState::CompanionVerified)
        {
            ClearVerifiedPeerEvidence();
            m_state = CompanionPairVerifyState::Failed;
        }
    }

    void CompanionPairVerifyClient::ClearVerifiedPeerEvidence() noexcept
    {
        if (!m_VerifiedPeerIdentifier.empty())
            SecureZeroMemory(m_VerifiedPeerIdentifier.data(), m_VerifiedPeerIdentifier.size());
        m_VerifiedPeerIdentifier.clear();
        SecureZeroMemory(m_VerifiedPeerSigningKey.data(), m_VerifiedPeerSigningKey.size());
        m_VerifiedAuthType = 0;
        m_HasVerifiedPeerEvidence = false;
    }

    CompanionPairVerifyServer::~CompanionPairVerifyServer()
    {
        Abort();
        ClearVerifiedPeerEvidence();
    }

    HRESULT CompanionPairVerifyServer::Initialize(const uint8_t* serverId,
        size_t serverIdSize, const uint8_t* expectedPeerId, size_t expectedPeerIdSize,
        const CompanionSigningPublicKey& trustedPeerSigningKey, uint8_t authType,
        CompanionIdentitySigner signer, CompanionPeerSignatureVerifier verifier)
    {
        if (m_State != CompanionPairVerifyServerState::Empty || !serverId ||
            serverIdSize == 0 || serverIdSize > MaxIdentity || !expectedPeerId ||
            expectedPeerIdSize == 0 || expectedPeerIdSize > MaxIdentity ||
            (authType != 4 && authType != 8) || !signer || !verifier)
            return E_INVALIDARG;
        try
        {
            m_ServerId.assign(serverId, serverId + serverIdSize);
            m_ExpectedPeerId.assign(expectedPeerId, expectedPeerId + expectedPeerIdSize);
            m_TrustedPeerSigningKey = trustedPeerSigningKey;
            m_AuthType = authType;
            m_Signer = std::move(signer);
            m_Verifier = std::move(verifier);
            m_State = CompanionPairVerifyServerState::Ready;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            Abort();
            return E_OUTOFMEMORY;
        }
    }

    HRESULT CompanionPairVerifyServer::ReceiveM1Frame(const uint8_t* frame,
        size_t frameSize, std::vector<uint8_t>& m2Frame, uint32_t* m1StageOut, uint32_t* m1InfoOut)
    {
        if (m1StageOut) *m1StageOut = 0;
        if (m1InfoOut) *m1InfoOut = 0;
        m2Frame.clear();
        if (m_State != CompanionPairVerifyServerState::Ready)
        {
            Abort();
            return E_UNEXPECTED;
        }
        try
        {
            CompanionPairVerifyRequest request{};
            HRESULT hr = DecodeCompanionPairVerifyRequestFrame(frame, frameSize, request, m1StageOut, m1InfoOut);
            std::vector<CompanionTlvItem> fields;
            if (FAILED(hr) || (request.HasAuthType && request.AuthType != 0 && request.AuthType != m_AuthType))
            {
                if (SUCCEEDED(hr) && m1StageOut) { *m1StageOut = 11; if (m1InfoOut) *m1InfoOut = request.AuthType; }
                Abort();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            hr = DecodeCompanionTlv8(request.PairingData.data(), request.PairingData.size(), fields);
            const auto* state = SUCCEEDED(hr) ? FindField(fields, StateTag) : nullptr;
            const auto* publicField = SUCCEEDED(hr) ? FindField(fields, PublicKeyTag) : nullptr;
            bool unexpectedM1Tag = false;
            for (const auto& f : fields)
            {
                if (f.Tag != StateTag && f.Tag != PublicKeyTag && f.Tag != 0x19)
                    unexpectedM1Tag = true;
            }
            if (FAILED(hr) || unexpectedM1Tag || fields.size() < 2 || fields.size() > 3 || !state ||
                state->Value != std::vector<uint8_t>{ 0x01 } || !publicField ||
                publicField->Value.size() != 32)
            {
                if (m1StageOut) *m1StageOut = FAILED(hr) ? 12u : 13u;
                if (m1InfoOut)
                {
                    uint32_t packed = static_cast<uint32_t>(fields.size() & 0xFFu);
                    for (size_t fi = 0; fi < fields.size() && fi < 3; ++fi)
                        packed |= static_cast<uint32_t>(fields[fi].Tag) << ((fi + 1) * 8);
                    *m1InfoOut = packed;
                }
                Abort();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }

            std::copy(publicField->Value.begin(), publicField->Value.end(), m_ClientPublicKey.begin());
            hr = m_Ephemeral.Initialize();
            if (SUCCEEDED(hr)) hr = m_Ephemeral.DeriveSharedSecret(m_ClientPublicKey, m_SharedSecret);
            static constexpr uint8_t salt[] = "Pair-Verify-Encrypt-Salt";
            static constexpr uint8_t info[] = "Pair-Verify-Encrypt-Info";
            RapportX25519Key pairVerifyKey{};
            if (SUCCEEDED(hr))
                hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
                    salt, sizeof(salt) - 1, info, sizeof(info) - 1, pairVerifyKey.data());
            if (SUCCEEDED(hr)) hr = m_PairVerifyCipher.Initialize(pairVerifyKey.data(), pairVerifyKey.size());
            SecureZeroMemory(pairVerifyKey.data(), pairVerifyKey.size());
            if (FAILED(hr)) { Abort(); return hr; }

            const bool signatureOnly = !request.HasAuthType;
            std::vector<uint8_t> signedBytes;
            hr = BuildSignatureInput(m_Ephemeral.PublicKey().data(), m_Ephemeral.PublicKey().size(),
                signatureOnly ? nullptr : m_ServerId.data(), signatureOnly ? 0 : m_ServerId.size(),
                m_ClientPublicKey.data(), m_ClientPublicKey.size(),
                signedBytes);
            std::array<uint8_t, 64> signature{};
            if (SUCCEEDED(hr))
            {
                try { hr = m_Signer(signedBytes.data(), signedBytes.size(), signature.data()); }
                catch (...) { hr = E_FAIL; }
            }
            if (!signedBytes.empty()) SecureZeroMemory(signedBytes.data(), signedBytes.size());
            if (FAILED(hr)) { SecureZeroMemory(signature.data(), signature.size()); Abort(); return hr; }

            std::vector<uint8_t> proof, encrypted;
            std::vector<CompanionTlvItem> proofFields;
            if (!signatureOnly)
                proofFields.push_back({ IdentifierTag, m_ServerId });
            proofFields.push_back({ SignatureTag, std::vector<uint8_t>(signature.begin(), signature.end()) });
            const auto* flagsField = FindField(fields, 0x19);
            if (flagsField && !flagsField->Value.empty())
                proofFields.push_back({ 0x19, flagsField->Value });
            SecureZeroMemory(signature.data(), signature.size());
            hr = EncodeCompanionTlv8(proofFields, proof);
            static constexpr uint8_t nonceM2[] = { 0,0,0,0,'P','V','-','M','s','g','0','2' };
            if (SUCCEEDED(hr)) hr = m_PairVerifyCipher.Encrypt(nonceM2, sizeof(nonceM2),
                nullptr, 0, proof.data(), proof.size(), encrypted);
            if (!proof.empty()) SecureZeroMemory(proof.data(), proof.size());
            std::vector<uint8_t> pairingData;
            if (SUCCEEDED(hr))
            {
                const std::vector<CompanionTlvItem> responseFields{
                    { StateTag, { 0x02 } },
                    { PublicKeyTag, std::vector<uint8_t>(m_Ephemeral.PublicKey().begin(),
                        m_Ephemeral.PublicKey().end()) },
                    { EncryptedDataTag, std::move(encrypted) }
                };
                hr = EncodeCompanionTlv8(responseFields, pairingData);
            }
            if (SUCCEEDED(hr)) hr = EncodeCompanionPairVerifyFrame(6, 0,
                pairingData.data(), pairingData.size(), m2Frame,
                CompanionAuthFieldMode::Explicit,
                request.HasTransactionId ? request.TransactionId : 0,
                request.HasTransactionId && request.TransactionId != 0);
            if (FAILED(hr)) { m2Frame.clear(); Abort(); return hr; }
            m_LastTransactionId = request.HasTransactionId ? request.TransactionId : 0;
            if (m1InfoOut)
            {
                const uint32_t fByte = (flagsField && !flagsField->Value.empty()) ? flagsField->Value[0] : 0xFFu;
                *m1InfoOut = (request.HasTransactionId ? 0x80000000u : 0u) |
                    ((fByte & 0xFFu) << 16) | static_cast<uint32_t>(m_LastTransactionId & 0xFFFFu);
            }
            m_State = CompanionPairVerifyServerState::WaitingM3;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            m2Frame.clear(); Abort(); return E_OUTOFMEMORY;
        }
        catch (...)
        {
            m2Frame.clear(); Abort(); return E_FAIL;
        }
    }

    HRESULT CompanionPairVerifyServer::ReceiveM3Frame(const uint8_t* frame,
        size_t frameSize, std::vector<uint8_t>& m4Frame)
    {
        m4Frame.clear();
        if (m_State != CompanionPairVerifyServerState::WaitingM3)
        {
            Abort();
            return E_UNEXPECTED;
        }
        try
        {
            CompanionPairVerifyResponse response{};
            HRESULT hr = DecodeCompanionPairVerifyResponseFrame(frame, frameSize, response);
            std::vector<CompanionTlvItem> fields, proofFields;
            if (FAILED(hr) || response.FrameType != 6 || response.EnvelopeError)
            {
                Abort();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            hr = DecodeCompanionTlv8(response.PairingData.data(), response.PairingData.size(), fields);
            const auto* state = SUCCEEDED(hr) ? FindField(fields, StateTag) : nullptr;
            const auto* encrypted = SUCCEEDED(hr) ? FindField(fields, EncryptedDataTag) : nullptr;
            bool unexpectedM3OuterTag = false;
            for (const auto& f : fields)
            {
                if (f.Tag != StateTag && f.Tag != EncryptedDataTag && f.Tag != 0x19)
                    unexpectedM3OuterTag = true;
            }
            if (FAILED(hr) || unexpectedM3OuterTag || fields.size() < 2 || fields.size() > 3 || !state ||
                state->Value != std::vector<uint8_t>{ 0x03 } || !encrypted ||
                encrypted->Value.size() < RapportAeadTagSize)
            {
                Abort();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            static constexpr uint8_t nonceM3[] = { 0,0,0,0,'P','V','-','M','s','g','0','3' };
            std::vector<uint8_t> proof;
            hr = m_PairVerifyCipher.Decrypt(nonceM3, sizeof(nonceM3), nullptr, 0,
                encrypted->Value.data(), encrypted->Value.size(), proof);
            if (SUCCEEDED(hr)) hr = DecodeCompanionTlv8(proof.data(), proof.size(), proofFields);
            const auto* identifier = SUCCEEDED(hr) ? FindField(proofFields, IdentifierTag) : nullptr;
            const auto* signature = SUCCEEDED(hr) ? FindField(proofFields, SignatureTag) : nullptr;
            bool unexpectedProofTag = false;
            for (const auto& f : proofFields)
            {
                if (f.Tag != IdentifierTag && f.Tag != SignatureTag && f.Tag != 0x19)
                    unexpectedProofTag = true;
            }
            if (FAILED(hr) || unexpectedProofTag || !signature || signature->Value.size() != 64 ||
                (identifier && identifier->Value != m_ExpectedPeerId))
            {
                if (!proof.empty()) SecureZeroMemory(proof.data(), proof.size());
                Abort();
                return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            std::vector<uint8_t> signedBytes;
            if (identifier)
            {
                hr = BuildSignatureInput(m_ClientPublicKey.data(), m_ClientPublicKey.size(),
                    m_ExpectedPeerId.data(), m_ExpectedPeerId.size(),
                    m_Ephemeral.PublicKey().data(), m_Ephemeral.PublicKey().size(), signedBytes);
            }
            else
            {
                hr = BuildSignatureInput(m_ClientPublicKey.data(), m_ClientPublicKey.size(),
                    nullptr, 0,
                    m_Ephemeral.PublicKey().data(), m_Ephemeral.PublicKey().size(), signedBytes);
            }
            if (SUCCEEDED(hr))
            {
                try { hr = m_Verifier(m_TrustedPeerSigningKey, signedBytes.data(), signedBytes.size(),
                    signature->Value.data(), signature->Value.size()); }
                catch (...) { hr = E_FAIL; }
            }
            if (!signedBytes.empty()) SecureZeroMemory(signedBytes.data(), signedBytes.size());
            if (!proof.empty()) SecureZeroMemory(proof.data(), proof.size());
            if (FAILED(hr)) { Abort(); return hr; }

            const std::vector<CompanionTlvItem> m4Fields{ { StateTag, { 0x04 } } };
            std::vector<uint8_t> m4PairingData;
            hr = EncodeCompanionTlv8(m4Fields, m4PairingData);
            if (SUCCEEDED(hr)) hr = EncodeCompanionPairVerifyFrame(6, 0,
                m4PairingData.data(), m4PairingData.size(), m4Frame,
                CompanionAuthFieldMode::Explicit, m_LastTransactionId);
            if (FAILED(hr)) { m4Frame.clear(); Abort(); return hr; }
            m_PairVerifyCipher = ChaCha20Poly1305Key{};
            m_Ephemeral.Clear();
            SecureZeroMemory(m_ClientPublicKey.data(), m_ClientPublicKey.size());
            m_State = CompanionPairVerifyServerState::PendingM4Write;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            m4Frame.clear(); Abort(); return E_OUTOFMEMORY;
        }
        catch (...)
        {
            m4Frame.clear(); Abort(); return E_FAIL;
        }
    }

    HRESULT CompanionPairVerifyServer::FinishM4Write(bool includeServerIdentityProof,
        RapportX25519Key& serverSendKey, RapportX25519Key& serverReceiveKey,
        std::array<uint8_t, 64>& identityProofSignature)
    {
        serverSendKey.fill(0);
        serverReceiveKey.fill(0);
        identityProofSignature.fill(0);
        if (m_State != CompanionPairVerifyServerState::PendingM4Write ||
            (includeServerIdentityProof && m_AuthType != 8))
        {
            Abort();
            return E_ACCESSDENIED;
        }
        static constexpr uint8_t serverInfo[] = "ServerEncrypt-main";
        static constexpr uint8_t clientInfo[] = "ClientEncrypt-main";
        HRESULT hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
            nullptr, 0, serverInfo, sizeof(serverInfo) - 1, serverSendKey.data());
        if (SUCCEEDED(hr))
            hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
                nullptr, 0, clientInfo, sizeof(clientInfo) - 1, serverReceiveKey.data());
        if (SUCCEEDED(hr) && includeServerIdentityProof)
        {
            static constexpr uint8_t proofSalt[] = "IdentityProofServer-Salt";
            static constexpr uint8_t proofInfo[] = "IdentityProofServer-Info";
            RapportX25519Key proofData{};
            hr = DeriveRapportHkdfSha512(m_SharedSecret.data(), m_SharedSecret.size(),
                proofSalt, sizeof(proofSalt) - 1, proofInfo, sizeof(proofInfo) - 1,
                proofData.data());
            if (SUCCEEDED(hr))
            {
                try { hr = m_Signer(proofData.data(), proofData.size(), identityProofSignature.data()); }
                catch (...) { hr = E_FAIL; }
            }
            SecureZeroMemory(proofData.data(), proofData.size());
        }
        SecureZeroMemory(m_SharedSecret.data(), m_SharedSecret.size());
        if (FAILED(hr))
        {
            serverSendKey.fill(0); serverReceiveKey.fill(0); identityProofSignature.fill(0);
            Abort(); return hr;
        }
        try
        {
            m_VerifiedPeerIdentifier = m_ExpectedPeerId;
        }
        catch (const std::bad_alloc&)
        {
            serverSendKey.fill(0); serverReceiveKey.fill(0); identityProofSignature.fill(0);
            Abort(); return E_OUTOFMEMORY;
        }
        catch (...)
        {
            serverSendKey.fill(0); serverReceiveKey.fill(0); identityProofSignature.fill(0);
            Abort(); return E_FAIL;
        }
        m_VerifiedPeerSigningKey = m_TrustedPeerSigningKey;
        m_VerifiedAuthType = m_AuthType;
        m_HasVerifiedPeerEvidence = true;
        m_State = CompanionPairVerifyServerState::CompanionVerified;
        Abort();
        m_State = CompanionPairVerifyServerState::CompanionVerified;
        return S_OK;
    }

    void CompanionPairVerifyServer::Abort() noexcept
    {
        SecureZeroMemory(m_TrustedPeerSigningKey.data(), m_TrustedPeerSigningKey.size());
        SecureZeroMemory(m_ClientPublicKey.data(), m_ClientPublicKey.size());
        SecureZeroMemory(m_SharedSecret.data(), m_SharedSecret.size());
        if (!m_ServerId.empty()) SecureZeroMemory(m_ServerId.data(), m_ServerId.size());
        if (!m_ExpectedPeerId.empty()) SecureZeroMemory(m_ExpectedPeerId.data(), m_ExpectedPeerId.size());
        m_ServerId.clear(); m_ExpectedPeerId.clear();
        m_Ephemeral.Clear();
        m_PairVerifyCipher = ChaCha20Poly1305Key{};
        m_Signer = {}; m_Verifier = {};
        m_AuthType = 0;
        if (m_State != CompanionPairVerifyServerState::CompanionVerified)
        {
            ClearVerifiedPeerEvidence();
            m_State = CompanionPairVerifyServerState::Failed;
        }
    }

    void CompanionPairVerifyServer::ClearVerifiedPeerEvidence() noexcept
    {
        if (!m_VerifiedPeerIdentifier.empty())
            SecureZeroMemory(m_VerifiedPeerIdentifier.data(), m_VerifiedPeerIdentifier.size());
        m_VerifiedPeerIdentifier.clear();
        SecureZeroMemory(m_VerifiedPeerSigningKey.data(), m_VerifiedPeerSigningKey.size());
        m_VerifiedAuthType = 0;
        m_HasVerifiedPeerEvidence = false;
    }
}
