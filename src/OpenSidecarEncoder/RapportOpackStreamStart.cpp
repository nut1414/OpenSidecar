#include "RapportOpackStreamStart.h"

#include <algorithm>
#include <bcrypt.h>
#include <iterator>
#include <limits>
#include <new>

namespace OpenSidecar
{
    namespace
    {
        bool HasObservedSidecarInitDefaultsSchema(
            const RapportOpackValue& defaults) noexcept
        {
            using Type = RapportOpackValue::Type;
            if (defaults.Kind != Type::Dictionary)
                return false;

            struct Field { std::string_view name; Type type; };
            static constexpr Field fields[] = {
                { "cipher", Type::UnsignedInteger }, { "codec", Type::UnsignedInteger },
                { "llw", Type::Boolean }, { "tiles", Type::UnsignedInteger },
                { "doubleTapEnabled", Type::Boolean }, { "sidebarRight", Type::Boolean },
                { "sidebarShown", Type::Boolean }, { "recents", Type::Array },
                { "showTouchbar", Type::Boolean }, { "touchBarTop", Type::Boolean },
                // iPadOS 26 ContinuityDisplay reads these from its prefs; the
                // host must advertise them for single-finger touch and the
                // on-screen keyboard to be forwarded over HIDRelay.
                { "allowFingerTouches", Type::Boolean },
                { "enableKeyboard", Type::Boolean },
            };
            bool seen[std::size(fields)]{};
            for (const auto& field : defaults.Dictionary)
            {
                auto match = std::find_if(std::begin(fields), std::end(fields),
                    [&](const Field& item) { return item.name == field.first; });
                if (match == std::end(fields) || match->type != field.second.Kind)
                    return false;
                auto& alreadySeen = seen[match - fields];
                if (alreadySeen)
                    return false;
                alreadySeen = true;
                if (match->type == Type::Array && !std::all_of(
                    field.second.Array.begin(), field.second.Array.end(),
                    [](const auto& item) { return item.Kind == Type::String; }))
                    return false;
            }
            // The Mac caller conditionally emits getter results. A valid
            // defaults dictionary may therefore contain any subset, including
            // no fields, while every present field must retain its observed
            // key/type and may appear only once.
            return true;
        }
    }

    HRESULT BuildSidecarDisplayInitBody(
        const SidecarDisplayInit& init,
        RapportOpackValue& body)
    {
        body = {};
        if (init.AvcOffer.empty() || init.AvcOffer.size() > RapportMaximumOpackPayload ||
            !HasObservedSidecarInitDefaultsSchema(init.Defaults) ||
            init.Version.empty() || init.Version.size() > 32 ||
            init.Version.find('\0') != std::string_view::npos)
            return E_INVALIDARG;
        try
        {
            body = RapportOpackValue::Map({
                { "avc", RapportOpackValue::Data(init.AvcOffer) },
                { "defaults", init.Defaults },
                { "uuid", RapportOpackValue::Data(std::vector<uint8_t>(
                    init.SessionUuid.begin(), init.SessionUuid.end())) },
                { "vers", RapportOpackValue::String(std::string(init.Version)) },
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT EncodeSidecarDisplayInitItemPayload(
        const SidecarDisplayInit& init,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        RapportOpackValue body;
        const HRESULT buildResult = BuildSidecarDisplayInitBody(init, body);
        if (FAILED(buildResult)) return buildResult;
        return EncodeRapportOpack(body, payload);
    }

    HRESULT BuildSidecarRelayPacketEnvelope(
        const RapportOpackValue& header,
        const std::optional<std::vector<uint8_t>>& sidecarCoreOpackData,
        RapportOpackValue& envelope)
    {
        envelope = {};
        if (header.Kind != RapportOpackValue::Type::IntegerDictionary ||
            (sidecarCoreOpackData &&
                sidecarCoreOpackData->size() > RapportMaximumOpackPayload))
            return E_INVALIDARG;
        try
        {
            std::vector<uint8_t> encodedHeader;
            const HRESULT encodeResult = EncodeRapportOpack(header, encodedHeader);
            if (FAILED(encodeResult)) return encodeResult;

            std::vector<std::pair<uint64_t, RapportOpackValue>> fields;
            fields.emplace_back(0, RapportOpackValue::Data(std::move(encodedHeader)));
            if (sidecarCoreOpackData)
                fields.emplace_back(1, RapportOpackValue::Data(*sidecarCoreOpackData));
            envelope = RapportOpackValue::IntegerMap(std::move(fields));
            return S_OK;
        }
        catch (const std::bad_alloc&) { envelope = {}; return E_OUTOFMEMORY; }
        catch (...) { envelope = {}; return E_FAIL; }
    }

    HRESULT DecodeSidecarRelayPacketEnvelope(
        const RapportOpackValue& envelope,
        RapportOpackValue& header,
        std::optional<std::vector<uint8_t>>& sidecarCoreOpackData)
    {
        SecureClearRapportOpackValue(header);
        sidecarCoreOpackData.reset();
        if (envelope.Kind != RapportOpackValue::Type::IntegerDictionary ||
            envelope.IntegerDictionary.empty() || envelope.IntegerDictionary.size() > 2)
            return E_INVALIDARG;

        const RapportOpackValue* encodedHeader = nullptr;
        const RapportOpackValue* body = nullptr;
        for (const auto& field : envelope.IntegerDictionary)
        {
            if (field.first == 0 && !encodedHeader) encodedHeader = &field.second;
            else if (field.first == 1 && !body) body = &field.second;
            else return E_INVALIDARG;
        }
        if (!encodedHeader || encodedHeader->Kind != RapportOpackValue::Type::Data ||
            encodedHeader->Bytes.empty() ||
            encodedHeader->Bytes.size() > RapportOpackMaximumSize ||
            (body && (body->Kind != RapportOpackValue::Type::Data ||
                body->Bytes.size() > RapportMaximumOpackPayload)))
            return E_INVALIDARG;

        RapportOpackValue decodedHeader{};
        RapportOpackValueClearGuard decodedHeaderClear(decodedHeader);
        const HRESULT decodeResult = DecodeRapportOpack(
            encodedHeader->Bytes.data(), encodedHeader->Bytes.size(), decodedHeader);
        if (FAILED(decodeResult)) return decodeResult;
        if (decodedHeader.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;

        try
        {
            header = decodedHeader;
            if (body) sidecarCoreOpackData = body->Bytes;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            SecureClearRapportOpackValue(header);
            sidecarCoreOpackData.reset();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            SecureClearRapportOpackValue(header);
            sidecarCoreOpackData.reset();
            return E_FAIL;
        }
    }

    HRESULT DecodeSidecarRelayRapportEvent(
        const RapportEventEnvelope& event,
        uint8_t frameTag,
        SidecarRelayRapportPacket& packet)
    {
        SecureClearRapportOpackValue(packet.Header);
        if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
            SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                packet.SidecarCoreOpackData->size());
        packet.SidecarCoreOpackData.reset();
        packet.Channel.reset();
        packet.Timestamp.reset();
        packet.FrameTag = 0;
        if (event.EventId != "com.apple.sidecar" ||
            (frameTag != 0x08 && frameTag != 0x0C))
            return E_INVALIDARG;

        const HRESULT hr = DecodeSidecarRelayPacketEnvelope(
            event.Body, packet.Header, packet.SidecarCoreOpackData);
        if (FAILED(hr))
        {
            SecureClearRapportOpackValue(packet.Header);
            if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
                SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                    packet.SidecarCoreOpackData->size());
            packet.SidecarCoreOpackData.reset();
            return hr;
        }
        uint32_t channel = 0;
        const HRESULT channelResult = ReadSidecarRelayChannel(packet.Header, channel);
        uint64_t timestamp = 0;
        const HRESULT timestampResult = ReadSidecarRelayTimestamp(packet.Header, timestamp);
        if (FAILED(channelResult) || channelResult == S_FALSE ||
            FAILED(timestampResult) || timestampResult == S_FALSE)
        {
            SecureClearRapportOpackValue(packet.Header);
            if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
                SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                    packet.SidecarCoreOpackData->size());
            packet.SidecarCoreOpackData.reset();
            if (FAILED(channelResult)) return channelResult;
            if (FAILED(timestampResult)) return timestampResult;
            return E_INVALIDARG;
        }
        packet.Channel = channel;
        packet.Timestamp = timestamp;
        packet.FrameTag = frameTag;
        return S_OK;
    }

    HRESULT ReadSidecarRelayPacketType(
        const RapportOpackValue& header,
        uint8_t& type) noexcept
    {
        type = 0;
        if (header.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;
        const RapportOpackValue* typeValue = nullptr;
        for (const auto& field : header.IntegerDictionary)
        {
            if (field.first != 2) continue;
            if (typeValue) return E_INVALIDARG;
            typeValue = &field.second;
        }
        if (!typeValue || typeValue->Kind != RapportOpackValue::Type::UnsignedInteger ||
            typeValue->Integer < 1 || typeValue->Integer > 7)
            return E_INVALIDARG;
        type = static_cast<uint8_t>(typeValue->Integer);
        return S_OK;
    }

    HRESULT ReadSidecarRelayChannel(
        const RapportOpackValue& header,
        uint32_t& channel) noexcept
    {
        channel = 0;
        if (header.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;
        const RapportOpackValue* channelValue = nullptr;
        for (const auto& field : header.IntegerDictionary)
        {
            if (field.first != 4) continue;
            if (channelValue) return E_INVALIDARG;
            channelValue = &field.second;
        }
        if (!channelValue) return S_FALSE;
        if (channelValue->Kind != RapportOpackValue::Type::UnsignedInteger ||
            channelValue->Integer > 0x7FFFFFFF)
            return E_INVALIDARG;
        channel = static_cast<uint32_t>(channelValue->Integer);
        return S_OK;
    }

    HRESULT ReadSidecarRelayTimestamp(
        const RapportOpackValue& header,
        uint64_t& timestamp) noexcept
    {
        timestamp = 0;
        if (header.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;
        const RapportOpackValue* timestampValue = nullptr;
        for (const auto& field : header.IntegerDictionary)
        {
            if (field.first != 6) continue;
            if (timestampValue) return E_INVALIDARG;
            timestampValue = &field.second;
        }
        if (!timestampValue) return S_FALSE;
        if (timestampValue->Kind != RapportOpackValue::Type::UnsignedInteger)
            return E_INVALIDARG;
        timestamp = timestampValue->Integer;
        return S_OK;
    }

    HRESULT ReadSidecarRelayPeerErrorCode(
        const RapportOpackValue& header,
        uint64_t& errorCode) noexcept
    {
        errorCode = 0;
        if (header.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;
        const RapportOpackValue* codeValue = nullptr;
        for (const auto& field : header.IntegerDictionary)
        {
            if (field.first != 7) continue;
            if (codeValue) return E_INVALIDARG;
            codeValue = &field.second;
        }
        if (!codeValue) return S_FALSE;
        if (codeValue->Kind != RapportOpackValue::Type::UnsignedInteger)
            return E_INVALIDARG;
        // OPACK's current value model preserves integer payload bits as
        // uint64_t. The peer's source value is Swift Error.code (Int), so do
        // not reinterpret these bits as an error domain or signed enum here.
        errorCode = codeValue->Integer;
        return S_OK;
    }

    HRESULT TakeSidecarRelayPacketForChannel(
        std::vector<SidecarRelayPendingEvent>& pendingEvents,
        SidecarRelayRapportPacket& packet,
        std::optional<uint32_t> expectedChannel)
    {
        SecureClearRapportOpackValue(packet.Header);
        if (packet.SidecarCoreOpackData && !packet.SidecarCoreOpackData->empty())
            SecureZeroMemory(packet.SidecarCoreOpackData->data(),
                packet.SidecarCoreOpackData->size());
        packet.SidecarCoreOpackData.reset();
        packet.Channel.reset();
        packet.Timestamp.reset();
        packet.FrameTag = 0;

        for (auto found = pendingEvents.begin(); found != pendingEvents.end(); ++found)
        {
            if (found->Envelope.EventId != "com.apple.sidecar") continue;
            SidecarRelayRapportPacket candidate{};
            const HRESULT hr = DecodeSidecarRelayRapportEvent(
                found->Envelope, found->FrameTag, candidate);
            // A malformed packet, or a valid packet on another channel, is
            // not a response to this waiter. Preserve it for a later waiter
            // and keep looking; otherwise unrelated Relay traffic can abort
            // the active channel's receive. Events without a readable
            // channel are left queued too because they cannot be correlated.
            if (expectedChannel &&
                (FAILED(hr) || !candidate.Channel ||
                    *candidate.Channel != *expectedChannel))
            {
                SecureClearRapportOpackValue(candidate.Header);
                if (candidate.SidecarCoreOpackData &&
                    !candidate.SidecarCoreOpackData->empty())
                    SecureZeroMemory(candidate.SidecarCoreOpackData->data(),
                        candidate.SidecarCoreOpackData->size());
                continue;
            }

            if (!found->Envelope.EventId.empty())
                SecureZeroMemory(found->Envelope.EventId.data(), found->Envelope.EventId.size());
            SecureClearRapportOpackValue(found->Envelope.Body);
            pendingEvents.erase(found);
            if (FAILED(hr))
            {
                SecureClearRapportOpackValue(candidate.Header);
                if (candidate.SidecarCoreOpackData &&
                    !candidate.SidecarCoreOpackData->empty())
                    SecureZeroMemory(candidate.SidecarCoreOpackData->data(),
                        candidate.SidecarCoreOpackData->size());
                return hr;
            }
            packet = std::move(candidate);
            return S_OK;
        }
        return S_FALSE;
    }

    HRESULT EncodeSidecarRelayPacketEnvelope(
        const RapportOpackValue& header,
        const std::optional<std::vector<uint8_t>>& sidecarCoreOpackData,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        RapportOpackValue envelope;
        const HRESULT buildResult = BuildSidecarRelayPacketEnvelope(
            header, sidecarCoreOpackData, envelope);
        if (FAILED(buildResult)) return buildResult;
        return EncodeRapportOpack(envelope, payload);
    }

    HRESULT GenerateSidecarRelayChannel(uint32_t& channel)
    {
        channel = 0;
        uint32_t random = 0;
        if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&random),
                static_cast<ULONG>(sizeof(random)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            return E_FAIL;
        channel = random & 0x7FFFFFFF;
        SecureZeroMemory(&random, sizeof(random));
        return S_OK;
    }

    HRESULT GenerateSidecarRelayTimestamp(uint64_t& timestamp) noexcept
    {
        timestamp = 0;
        LARGE_INTEGER counter{}, frequency{};
        if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0 &&
            QueryPerformanceCounter(&counter) && counter.QuadPart >= 0)
        {
            const uint64_t ticks = static_cast<uint64_t>(counter.QuadPart);
            const uint64_t hz = static_cast<uint64_t>(frequency.QuadPart);
            // QPC frequencies on supported Windows systems are far below
            // UINT64_MAX / 1e9, so the remainder multiplication is bounded.
            timestamp = (ticks / hz) * 1000000000ULL +
                ((ticks % hz) * 1000000000ULL) / hz;
            return S_OK;
        }
        ULONGLONG interruptTime = 0;
        if (!QueryUnbiasedInterruptTime(&interruptTime)) return HRESULT_FROM_WIN32(GetLastError());
        timestamp = static_cast<uint64_t>(interruptTime) * 100ULL;
        return S_OK;
    }

    HRESULT BuildSidecarRelayOpenHeader(
        uint32_t channel,
        uint64_t timestamp,
        RapportOpackValue& header)
    {
        header = {};
        if (channel > 0x7FFFFFFF)
            return E_INVALIDARG;
        try
        {
            header = RapportOpackValue::IntegerMap({
                { 2, RapportOpackValue::UInt(3) },
                { 3, RapportOpackValue::UInt(1) },
                { 4, RapportOpackValue::UInt(channel) },
                { 5, RapportOpackValue::String(
                    std::string(SidecarRelayDisplayServiceIdentifier)) },
                { 6, RapportOpackValue::UInt(timestamp) },
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { header = {}; return E_OUTOFMEMORY; }
        catch (...) { header = {}; return E_FAIL; }
    }

    HRESULT BuildSidecarRelayDataHeader(
        uint32_t channel,
        uint64_t timestamp,
        RapportOpackValue& header)
    {
        header = {};
        if (channel > 0x7FFFFFFF)
            return E_INVALIDARG;
        try
        {
            header = RapportOpackValue::IntegerMap({
                { 2, RapportOpackValue::UInt(7) },
                { 4, RapportOpackValue::UInt(channel) },
                { 6, RapportOpackValue::UInt(timestamp) },
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { header = {}; return E_OUTOFMEMORY; }
        catch (...) { header = {}; return E_FAIL; }
    }

    uint32_t SidecarRequestIdFromSessionUuid(
        const std::array<uint8_t, 16>& sessionUuid) noexcept
    {
        return (static_cast<uint32_t>(sessionUuid[0]) << 24) |
            (static_cast<uint32_t>(sessionUuid[1]) << 16) |
            (static_cast<uint32_t>(sessionUuid[2]) << 8) |
            static_cast<uint32_t>(sessionUuid[3]);
    }

    HRESULT BuildSidecarCoreServiceRequestMessage(
        uint32_t requestId,
        std::string_view serviceName,
        RapportOpackValue& message)
    {
        message = {};
        if (requestId == 0 || serviceName.empty() || serviceName.size() > 256 ||
            serviceName.find('\0') != std::string_view::npos)
            return E_INVALIDARG;
        try
        {
            // SidecarCore's base SidecarService mutableRequestMessage sets
            // type=1 and service name (key 6); SidecarRequest._willConnect
            // supplies requestID (key 5) immediately before sending.
            message = RapportOpackValue::IntegerMap({
                { 0, RapportOpackValue::UInt(1) },
                { 5, RapportOpackValue::UInt(requestId) },
                { 6, RapportOpackValue::String(std::string(serviceName)) },
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { message = {}; return E_OUTOFMEMORY; }
        catch (...) { message = {}; return E_FAIL; }
    }

    HRESULT BuildSidecarCoreDisplayServiceRequestMessage(
        uint32_t requestId,
        RapportOpackValue& message)
    {
        return BuildSidecarCoreServiceRequestMessage(
            requestId, SidecarDisplayCoreServiceName, message);
    }

    HRESULT ParseCorrelatedSidecarCoreAcceptMessage(
        const RapportOpackValue& message,
        uint32_t expectedRequestId) noexcept
    {
        using Type = RapportOpackValue::Type;
        if (expectedRequestId == 0 || message.Kind != Type::IntegerDictionary)
            return E_INVALIDARG;

        const RapportOpackValue* type = nullptr;
        const RapportOpackValue* requestId = nullptr;
        for (const auto& field : message.IntegerDictionary)
        {
            const RapportOpackValue** selected = nullptr;
            if (field.first == 0) selected = &type;
            else if (field.first == 5) selected = &requestId;
            if (selected)
            {
                if (*selected) return E_INVALIDARG;
                *selected = &field.second;
            }
        }
        if (!type || type->Kind != Type::UnsignedInteger || type->Integer != 2 ||
            !requestId || requestId->Kind != Type::UnsignedInteger ||
            requestId->Integer > UINT32_MAX)
            return E_INVALIDARG;
        return requestId->Integer == expectedRequestId ? S_OK : S_FALSE;
    }

    HRESULT BuildSidecarCoreTransferMessage(
        bool complete,
        uint32_t requestId,
        uint32_t transferId,
        const std::vector<SidecarCoreTransferItemMetadata>& items,
        uint32_t itemId,
        const std::vector<uint8_t>& dataSlice,
        RapportOpackValue& message)
    {
        message = {};
        if (transferId == 0 || transferId > 0x7FFFFFFF ||
            dataSlice.empty() ||
            dataSlice.size() > SidecarCoreTransferMaximumSliceSize)
            return E_INVALIDARG;
        const SidecarCoreTransferItemMetadata* selectedItem = nullptr;
        for (size_t itemIndex = 0; itemIndex < items.size(); ++itemIndex)
        {
            const auto& item = items[itemIndex];
            if (item.Type.Kind != RapportOpackValue::Type::String)
                return E_INVALIDARG;
            // SidecarCore's receiver resolves key-4 IDs with
            // objectAtIndexedSubscript: into this ordered key-1 array.
            if (item.ItemId != itemIndex)
                return E_INVALIDARG;
            if (item.ItemId == itemId)
            {
                if (selectedItem) return E_INVALIDARG;
                selectedItem = &item;
            }
        }
        if (!items.empty() && (!selectedItem || dataSlice.size() > selectedItem->Length))
            return E_INVALIDARG;

        try
        {
            std::vector<std::pair<uint64_t, RapportOpackValue>> fields;
            fields.emplace_back(0, RapportOpackValue::UInt(complete ? 4 : 3));
            if (!items.empty())
            {
                std::vector<RapportOpackValue> metadata;
                metadata.reserve(items.size());
                for (const auto& item : items)
                {
                    metadata.push_back(RapportOpackValue::IntegerMap({
                        { 2, RapportOpackValue::UInt(item.Length) },
                        { 3, item.Type },
                    }));
                }
                fields.emplace_back(1, RapportOpackValue::List(std::move(metadata)));
            }
            auto itemData = RapportOpackValue::IntegerMap({
                { itemId, RapportOpackValue::Data(dataSlice) },
            });
            fields.emplace_back(4, std::move(itemData));
            fields.emplace_back(5, RapportOpackValue::UInt(requestId));
            fields.emplace_back(7, RapportOpackValue::UInt(transferId));
            message = RapportOpackValue::IntegerMap(std::move(fields));
            return S_OK;
        }
        catch (const std::bad_alloc&) { message = {}; return E_OUTOFMEMORY; }
        catch (...) { message = {}; return E_FAIL; }
    }

    HRESULT ValidateSidecarCoreTransferMessage(
        const RapportOpackValue& message) noexcept
    {
        if (message.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;
        const auto findUniqueField = [&message](uint64_t key,
            const RapportOpackValue*& value) noexcept
        {
            value = nullptr;
            for (const auto& field : message.IntegerDictionary)
            {
                if (field.first != key) continue;
                if (value) return false;
                value = &field.second;
            }
            return true;
        };
        const RapportOpackValue* type = nullptr;
        const RapportOpackValue* itemData = nullptr;
        const RapportOpackValue* requestId = nullptr;
        const RapportOpackValue* transferId = nullptr;
        const RapportOpackValue* metadata = nullptr;
        if (!findUniqueField(0, type) || !findUniqueField(1, metadata) ||
            !findUniqueField(4, itemData) || !findUniqueField(5, requestId) ||
            !findUniqueField(7, transferId) ||
            !type || type->Kind != RapportOpackValue::Type::UnsignedInteger ||
            (type->Integer != 3 && type->Integer != 4) ||
            !itemData || itemData->Kind != RapportOpackValue::Type::IntegerDictionary ||
            itemData->IntegerDictionary.size() != 1 ||
            itemData->IntegerDictionary[0].first >
                static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) ||
            itemData->IntegerDictionary[0].second.Kind != RapportOpackValue::Type::Data ||
            itemData->IntegerDictionary[0].second.Bytes.size() > SidecarCoreTransferMaximumSliceSize ||
            !requestId || requestId->Kind != RapportOpackValue::Type::UnsignedInteger ||
            requestId->Integer > UINT32_MAX ||
            !transferId || transferId->Kind != RapportOpackValue::Type::UnsignedInteger ||
            transferId->Integer == 0 || transferId->Integer > 0x7FFFFFFF)
            return E_INVALIDARG;

        // Existing groups may receive later slices without repeating key 1.
        // If metadata is present, validate its exact receiver-consumed schema
        // and ensure the key-4 index selects a declared item.
        if (!metadata) return S_OK;
        if (metadata->Kind != RapportOpackValue::Type::Array ||
            metadata->Array.empty())
            return E_INVALIDARG;

        const uint64_t itemId = itemData->IntegerDictionary[0].first;
        if (itemId >= metadata->Array.size()) return E_INVALIDARG;
        uint64_t selectedLength = 0;
        for (size_t index = 0; index < metadata->Array.size(); ++index)
        {
            const auto& entry = metadata->Array[index];
            if (entry.Kind != RapportOpackValue::Type::IntegerDictionary ||
                entry.IntegerDictionary.size() != 2)
                return E_INVALIDARG;
            const RapportOpackValue* length = nullptr;
            const RapportOpackValue* itemType = nullptr;
            for (const auto& field : entry.IntegerDictionary)
            {
                const RapportOpackValue** slot = field.first == 2 ? &length :
                    field.first == 3 ? &itemType : nullptr;
                if (!slot || *slot) return E_INVALIDARG;
                *slot = &field.second;
            }
            if (!length || length->Kind != RapportOpackValue::Type::UnsignedInteger ||
                !itemType ||
                itemType->Kind != RapportOpackValue::Type::String)
                return E_INVALIDARG;
            if (index == itemId) selectedLength = length->Integer;
        }
        if (itemData->IntegerDictionary[0].second.Bytes.size() > selectedLength)
            return E_INVALIDARG;
        return S_OK;
    }

    void SidecarCoreTransferReassembledGroup::Clear() noexcept
    {
        for (auto& item : Items)
        {
            if (!item.Type.empty()) SecureZeroMemory(item.Type.data(), item.Type.size());
            if (!item.Data.empty()) SecureZeroMemory(item.Data.data(), item.Data.size());
        }
        Items.clear();
        RequestId = TransferId = InitialMessageType = 0;
    }

    SidecarCoreTransferReassembler::SidecarCoreTransferReassembler(
        SidecarCoreTransferReassemblerLimits limits)
        : m_Limits(limits)
    {
    }

    SidecarCoreTransferReassembler::~SidecarCoreTransferReassembler()
    {
        Reset();
    }

    void SidecarCoreTransferReassembler::Reset() noexcept
    {
        for (auto& entry : m_Groups)
        {
            for (auto& item : entry.second.Items)
            {
                if (!item.Type.empty()) SecureZeroMemory(item.Type.data(), item.Type.size());
                if (!item.Data.empty()) SecureZeroMemory(item.Data.data(), item.Data.size());
            }
        }
        m_Groups.clear();
        m_ReservedBytes = 0;
    }

    bool SidecarCoreTransferReassembler::Discard(
        uint32_t requestId, uint32_t transferId) noexcept
    {
        const uint64_t key = (static_cast<uint64_t>(requestId) << 32) | transferId;
        const auto found = m_Groups.find(key);
        if (found == m_Groups.end()) return false;
        for (auto& item : found->second.Items)
        {
            if (!item.Type.empty()) SecureZeroMemory(item.Type.data(), item.Type.size());
            if (!item.Data.empty()) SecureZeroMemory(item.Data.data(), item.Data.size());
        }
        m_ReservedBytes -= found->second.DeclaredBytes;
        m_Groups.erase(found);
        return true;
    }

    HRESULT SidecarCoreTransferReassembler::Accept(
        const RapportOpackValue& message,
        SidecarCoreTransferReassembledGroup& completed) noexcept
    {
        completed.Clear();
        if (!m_Limits.MaximumGroups || !m_Limits.MaximumItemsPerGroup ||
            !m_Limits.MaximumBytesPerGroup || !m_Limits.MaximumAggregateBytes ||
            message.Kind != RapportOpackValue::Type::IntegerDictionary)
            return E_INVALIDARG;

        try
        {
            const RapportOpackValue* typeValue = nullptr;
            const RapportOpackValue* dataValue = nullptr;
            const RapportOpackValue* requestValue = nullptr;
            const RapportOpackValue* transferValue = nullptr;
            const RapportOpackValue* metadataValue = nullptr;
            for (const auto& field : message.IntegerDictionary)
            {
                const RapportOpackValue** slot = field.first == 0 ? &typeValue :
                    field.first == 1 ? &metadataValue : field.first == 4 ? &dataValue :
                    field.first == 5 ? &requestValue : field.first == 7 ? &transferValue : nullptr;
                if (slot)
                {
                    if (*slot) return E_INVALIDARG;
                    *slot = &field.second;
                }
            }
            if (!typeValue || !dataValue || !requestValue || !transferValue ||
                typeValue->Kind != RapportOpackValue::Type::UnsignedInteger ||
                (typeValue->Integer != 3 && typeValue->Integer != 4) ||
                dataValue->Kind != RapportOpackValue::Type::IntegerDictionary ||
                dataValue->IntegerDictionary.empty() ||
                dataValue->IntegerDictionary.size() > m_Limits.MaximumItemsPerGroup ||
                requestValue->Kind != RapportOpackValue::Type::UnsignedInteger ||
                requestValue->Integer > UINT32_MAX ||
                transferValue->Kind != RapportOpackValue::Type::UnsignedInteger ||
                transferValue->Integer == 0 || transferValue->Integer > 0x7FFFFFFF)
                return E_INVALIDARG;

            std::vector<std::pair<uint32_t, const std::vector<uint8_t>*>> slices;
            slices.reserve(dataValue->IntegerDictionary.size());
            for (size_t index = 0; index < dataValue->IntegerDictionary.size(); ++index)
            {
                const auto& entry = dataValue->IntegerDictionary[index];
                if (entry.first > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()) ||
                    entry.first > UINT32_MAX ||
                    entry.second.Kind != RapportOpackValue::Type::Data ||
                    entry.second.Bytes.empty() ||
                    entry.second.Bytes.size() > SidecarCoreTransferMaximumSliceSize)
                    return E_INVALIDARG;
                for (size_t prior = 0; prior < index; ++prior)
                    if (dataValue->IntegerDictionary[prior].first == entry.first)
                        return E_INVALIDARG;
                slices.emplace_back(static_cast<uint32_t>(entry.first), &entry.second.Bytes);
            }

            if (metadataValue)
            {
                if (metadataValue->Kind != RapportOpackValue::Type::Array ||
                    metadataValue->Array.empty() ||
                    metadataValue->Array.size() > m_Limits.MaximumItemsPerGroup)
                    return E_INVALIDARG;
                for (const auto& entry : metadataValue->Array)
                {
                    if (entry.Kind != RapportOpackValue::Type::IntegerDictionary ||
                        entry.IntegerDictionary.size() != 2)
                        return E_INVALIDARG;
                    const RapportOpackValue* length = nullptr;
                    const RapportOpackValue* itemType = nullptr;
                    for (const auto& field : entry.IntegerDictionary)
                    {
                        if (field.first == 2)
                        {
                            if (length) return E_INVALIDARG;
                            length = &field.second;
                        }
                        else if (field.first == 3)
                        {
                            if (itemType) return E_INVALIDARG;
                            itemType = &field.second;
                        }
                        else return E_INVALIDARG;
                    }
                    if (!length || length->Kind != RapportOpackValue::Type::UnsignedInteger ||
                        !itemType || itemType->Kind != RapportOpackValue::Type::String ||
                        itemType->Text.size() > 256)
                        return E_INVALIDARG;
                }
            }

            const uint32_t messageType = static_cast<uint32_t>(typeValue->Integer);
            const uint32_t requestId = static_cast<uint32_t>(requestValue->Integer);
            const uint32_t transferId = static_cast<uint32_t>(transferValue->Integer);
            const uint64_t key = (static_cast<uint64_t>(requestId) << 32) | transferId;

            std::vector<ItemState> parsedMetadata;
            size_t declaredBytes = 0;
            if (metadataValue)
            {
                if (metadataValue->Array.empty() ||
                    metadataValue->Array.size() > m_Limits.MaximumItemsPerGroup)
                    return E_INVALIDARG;
                parsedMetadata.reserve(metadataValue->Array.size());
                for (const auto& entry : metadataValue->Array)
                {
                    const RapportOpackValue* capacityValue = nullptr;
                    const RapportOpackValue* itemTypeValue = nullptr;
                    for (const auto& field : entry.IntegerDictionary)
                    {
                        if (field.first == 2)
                        {
                            if (capacityValue) return E_INVALIDARG;
                            capacityValue = &field.second;
                        }
                        else if (field.first == 3)
                        {
                            if (itemTypeValue) return E_INVALIDARG;
                            itemTypeValue = &field.second;
                        }
                        else return E_INVALIDARG;
                    }
                    if (!capacityValue || !itemTypeValue || capacityValue->Integer == 0 ||
                        itemTypeValue->Text.size() > 256 ||
                        capacityValue->Integer > (std::numeric_limits<size_t>::max)() ||
                        capacityValue->Integer > m_Limits.MaximumBytesPerGroup - declaredBytes)
                        return E_INVALIDARG;
                    const size_t capacity = static_cast<size_t>(capacityValue->Integer);
                    declaredBytes += capacity;
                    ItemState item;
                    item.Type = itemTypeValue->Text;
                    item.Capacity = capacity;
                    parsedMetadata.push_back(std::move(item));
                }
                if (declaredBytes > m_Limits.MaximumBytesPerGroup)
                    return E_INVALIDARG;
            }

            auto found = m_Groups.find(key);
            if (found == m_Groups.end())
            {
                // A metadata-free slice cannot safely create a group.
                if (!metadataValue || m_Groups.size() >= m_Limits.MaximumGroups ||
                    m_ReservedBytes > m_Limits.MaximumAggregateBytes ||
                    declaredBytes > m_Limits.MaximumAggregateBytes - m_ReservedBytes)
                    return E_INVALIDARG;
                for (const auto& slice : slices)
                    if (slice.first >= parsedMetadata.size() ||
                        slice.second->size() > parsedMetadata[slice.first].Capacity)
                        return E_INVALIDARG;
                GroupState state;
                state.RequestId = requestId;
                state.TransferId = transferId;
                state.InitialMessageType = messageType;
                state.DeclaredBytes = declaredBytes;
                state.Items = std::move(parsedMetadata);
                for (auto& item : state.Items) item.Data.reserve(item.Capacity);
                auto inserted = m_Groups.emplace(key, std::move(state));
                found = inserted.first;
                m_ReservedBytes += declaredBytes;
            }
            else if (found->second.InitialMessageType != messageType)
            {
                // SidecarCore's sender stores the message type once per
                // transfer and reuses it for every slice. Do not let slices
                // with mixed request/response types complete as one group.
                (void)Discard(requestId, transferId);
                return E_INVALIDARG;
            }
            else if (metadataValue)
            {
                const auto& state = found->second;
                if (parsedMetadata.size() != state.Items.size())
                {
                    (void)Discard(requestId, transferId);
                    return E_INVALIDARG;
                }
                for (size_t index = 0; index < parsedMetadata.size(); ++index)
                    if (parsedMetadata[index].Capacity != state.Items[index].Capacity ||
                        parsedMetadata[index].Type != state.Items[index].Type)
                    {
                        (void)Discard(requestId, transferId);
                        return E_INVALIDARG;
                    }
            }

            GroupState& state = found->second;
            bool completesAfterMessage = true;
            for (size_t itemIndex = 0; itemIndex < state.Items.size(); ++itemIndex)
            {
                size_t resultingSize = state.Items[itemIndex].Data.size();
                for (const auto& slice : slices)
                {
                    if (slice.first != itemIndex) continue;
                    resultingSize += slice.second->size();
                }
                if (resultingSize != state.Items[itemIndex].Capacity)
                {
                    completesAfterMessage = false;
                    break;
                }
            }
            // Allocate output capacity before mutating the group so OOM on the
            // final slice leaves the same incomplete state available for retry.
            if (completesAfterMessage) completed.Items.reserve(state.Items.size());

            for (const auto& slice : slices)
            {
                if (slice.first >= state.Items.size() ||
                    slice.second->size() > state.Items[slice.first].Capacity -
                        state.Items[slice.first].Data.size())
                {
                    for (auto& doomed : state.Items)
                    {
                        if (!doomed.Type.empty()) SecureZeroMemory(doomed.Type.data(), doomed.Type.size());
                        if (!doomed.Data.empty()) SecureZeroMemory(doomed.Data.data(), doomed.Data.size());
                    }
                    m_ReservedBytes -= state.DeclaredBytes;
                    m_Groups.erase(found);
                    return E_INVALIDARG;
                }
            }
            for (const auto& slice : slices)
            {
                auto& item = state.Items[slice.first];
                item.Data.insert(item.Data.end(), slice.second->begin(), slice.second->end());
                state.ReceivedBytes += slice.second->size();
            }
            bool isComplete = true;
            for (const auto& part : state.Items)
                if (part.Data.size() != part.Capacity) { isComplete = false; break; }
            if (!isComplete) return S_FALSE;

            completed.RequestId = requestId;
            completed.TransferId = transferId;
            completed.InitialMessageType = state.InitialMessageType;
            for (size_t index = 0; index < state.Items.size(); ++index)
            {
                SidecarCoreTransferReassembledItem output;
                output.ItemId = static_cast<uint32_t>(index);
                output.Type = std::move(state.Items[index].Type);
                output.Data = std::move(state.Items[index].Data);
                completed.Items.push_back(std::move(output));
            }
            m_ReservedBytes -= state.DeclaredBytes;
            m_Groups.erase(found);
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            completed.Clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            completed.Clear();
            return E_FAIL;
        }
    }

    HRESULT AcceptSidecarCoreTransferRelayPacket(
        const SidecarRelayRapportPacket& packet,
        uint32_t expectedChannel,
        SidecarCoreTransferReassembler& reassembler,
        SidecarCoreTransferReassembledGroup& completedGroup) noexcept
    {
        completedGroup.Clear();
        uint8_t packetType = 0;
        HRESULT hr = ReadSidecarRelayPacketType(packet.Header, packetType);
        if (FAILED(hr)) return hr;
        if (packetType != 7 || (packet.FrameTag != 0x08 && packet.FrameTag != 0x0C) ||
            !packet.Channel || *packet.Channel != expectedChannel ||
            !packet.Timestamp ||
            !packet.SidecarCoreOpackData || packet.SidecarCoreOpackData->empty() ||
            packet.SidecarCoreOpackData->size() > RapportMaximumOpackPayload)
            return E_INVALIDARG;

        uint32_t headerChannel = 0;
        hr = ReadSidecarRelayChannel(packet.Header, headerChannel);
        if (FAILED(hr)) return hr;
        if (hr == S_FALSE || headerChannel != expectedChannel ||
            headerChannel != *packet.Channel)
            return E_INVALIDARG;
        uint64_t headerTimestamp = 0;
        hr = ReadSidecarRelayTimestamp(packet.Header, headerTimestamp);
        if (FAILED(hr)) return hr;
        if (hr == S_FALSE || headerTimestamp != *packet.Timestamp)
            return E_INVALIDARG;

        RapportOpackValue decoded{};
        RapportOpackValueClearGuard decodedClear(decoded);
        hr = DecodeRapportOpack(packet.SidecarCoreOpackData->data(),
            packet.SidecarCoreOpackData->size(), decoded);
        if (FAILED(hr)) return hr;
        return reassembler.Accept(decoded, completedGroup);
    }

    HRESULT BuildSidecarCoreTransferMessages(
        bool complete,
        uint32_t requestId,
        uint32_t transferId,
        const std::vector<SidecarCoreTransferItem>& items,
        std::vector<RapportOpackValue>& messages)
    {
        for (auto& message : messages)
            SecureClearRapportOpackValue(message);
        messages.clear();
        if (transferId == 0 || transferId > 0x7FFFFFFF || items.empty())
            return E_INVALIDARG;

        std::vector<SidecarCoreTransferItemMetadata> metadata;
        size_t messageCount = 0;
        try
        {
            metadata.reserve(items.size());
            for (size_t itemIndex = 0; itemIndex < items.size(); ++itemIndex)
            {
                const auto& item = items[itemIndex];
                if (item.Data.empty() || item.Type.Kind != RapportOpackValue::Type::String)
                    return E_INVALIDARG;
                for (size_t priorIndex = 0; priorIndex < itemIndex; ++priorIndex)
                {
                    if (items[priorIndex].ItemId == item.ItemId)
                        return E_INVALIDARG;
                }
                const size_t slices = 1 + ((item.Data.size() - 1) /
                    SidecarCoreTransferMaximumSliceSize);
                if (slices > (std::numeric_limits<size_t>::max)() - messageCount)
                    return E_OUTOFMEMORY;
                messageCount += slices;
                metadata.push_back({ item.ItemId,
                    static_cast<uint64_t>(item.Data.size()), item.Type });
            }
            messages.reserve(messageCount);

            for (size_t itemIndex = 0; itemIndex < items.size(); ++itemIndex)
            {
                const auto& item = items[itemIndex];
                for (size_t offset = 0; offset < item.Data.size();)
                {
                    const size_t count = (std::min)(
                        SidecarCoreTransferMaximumSliceSize, item.Data.size() - offset);
                    std::vector<uint8_t> slice(item.Data.begin() + offset,
                        item.Data.begin() + offset + count);
                    RapportOpackValue message;
                    const HRESULT buildResult = BuildSidecarCoreTransferMessage(
                        complete, requestId, transferId,
                        metadata,
                        item.ItemId, slice, message);
                    if (FAILED(buildResult))
                    {
                        SecureZeroMemory(slice.data(), slice.size());
                        SecureClearRapportOpackValue(message);
                        throw buildResult;
                    }
                    SecureZeroMemory(slice.data(), slice.size());
                    messages.push_back(std::move(message));
                    offset += count;
                }
            }
            return S_OK;
        }
        catch (HRESULT failure)
        {
            for (auto& message : messages)
                SecureClearRapportOpackValue(message);
            messages.clear();
            return failure;
        }
        catch (const std::bad_alloc&)
        {
            for (auto& message : messages)
                SecureClearRapportOpackValue(message);
            messages.clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            for (auto& message : messages)
                SecureClearRapportOpackValue(message);
            messages.clear();
            return E_FAIL;
        }
    }

    HRESULT BuildSidecarDisplayInitTransferMessages(
        const SidecarDisplayInit& init,
        uint32_t transferId,
        std::vector<RapportOpackValue>& messages)
    {
        for (auto& message : messages)
            SecureClearRapportOpackValue(message);
        messages.clear();
        if (transferId == 0 || transferId > 0x7FFFFFFF)
            return E_INVALIDARG;

        std::vector<uint8_t> payload;
        const HRESULT encodeResult = EncodeSidecarDisplayInitItemPayload(init, payload);
        if (FAILED(encodeResult)) return encodeResult;
        if (payload.empty()) return E_INVALIDARG;

        try
        {
            std::vector<SidecarCoreTransferItem> items;
            items.emplace_back(0, std::move(payload), RapportOpackValue::String("init"));
            const uint32_t requestId = SidecarRequestIdFromSessionUuid(init.SessionUuid);
            return BuildSidecarCoreTransferMessages(false, requestId,
                transferId, items, messages);
        }
        catch (const std::bad_alloc&)
        {
            if (!payload.empty()) SecureZeroMemory(payload.data(), payload.size());
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            if (!payload.empty()) SecureZeroMemory(payload.data(), payload.size());
            return E_FAIL;
        }
    }

    HRESULT ParseHidRelayStreamStartRequest(
        const RapportRequestEnvelope& request,
        HidRelayStreamStartRequest& parsed)
    {
        parsed = {};
        if (request.Xid == 0 || request.RequestId != "_streamStart" ||
            request.Body.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;

        const RapportOpackValue* streamId = nullptr;
        const RapportOpackValue* streamKey = nullptr;
        const RapportOpackValue* streamType = nullptr;
        const RapportOpackValue* trafficFlags = nullptr;
        const RapportOpackValue* serviceType = nullptr;
        for (const auto& entry : request.Body.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (entry.first == "_streamID") slot = &streamId;
            else if (entry.first == "_streamKey") slot = &streamKey;
            else if (entry.first == "_streamType") slot = &streamType;
            else if (entry.first == "_tf") slot = &trafficFlags;
            else if (entry.first == "_streamSrv") slot = &serviceType;
            if (slot)
            {
                if (*slot) return E_INVALIDARG;
                *slot = &entry.second;
            }
        }

        const auto validText = [](const RapportOpackValue* value) {
            return value && value->Kind == RapportOpackValue::Type::String &&
                !value->Text.empty() && value->Text.size() <= 1024 &&
                value->Text.find('\0') == std::string::npos;
        };
        if (!validText(streamId) || !streamKey ||
            streamKey->Kind != RapportOpackValue::Type::Data ||
            streamKey->Bytes.size() != 32 || !streamType ||
            streamType->Kind != RapportOpackValue::Type::UnsignedInteger ||
            streamType->Integer != 2 || !trafficFlags ||
            trafficFlags->Kind != RapportOpackValue::Type::UnsignedInteger ||
            (serviceType && !validText(serviceType)))
            return E_INVALIDARG;

        try
        {
            HidRelayStreamStartRequest result{};
            result.StreamId = streamId->Text;
            std::copy(streamKey->Bytes.begin(), streamKey->Bytes.end(),
                result.PeerEphemeralPublicKey.begin());
            result.TrafficFlags = trafficFlags->Integer;
            if (serviceType) result.ServiceType = serviceType->Text;
            parsed = std::move(result);
            return S_OK;
        }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
    }

    HRESULT ParseUdpNwPathStreamStartRequest(
        const RapportRequestEnvelope& request,
        UdpNwPathStreamStartRequest& parsed)
    {
        parsed = {};
        if (request.Xid == 0 || request.RequestId != "_streamStart" ||
            request.Body.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;

        const RapportOpackValue* streamId = nullptr;
        const RapportOpackValue* streamPort = nullptr;
        const RapportOpackValue* streamType = nullptr;
        const RapportOpackValue* streamFlags = nullptr;
        const RapportOpackValue* trafficFlags = nullptr;
        const RapportOpackValue* streamAddress = nullptr;
        const RapportOpackValue* streamMac = nullptr;
        const RapportOpackValue* serviceType = nullptr;
        for (const auto& entry : request.Body.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (entry.first == "_streamID") slot = &streamId;
            else if (entry.first == "_streamPort") slot = &streamPort;
            else if (entry.first == "_streamType") slot = &streamType;
            else if (entry.first == "_streamFlags") slot = &streamFlags;
            else if (entry.first == "_tf") slot = &trafficFlags;
            else if (entry.first == "_streamAddr") slot = &streamAddress;
            else if (entry.first == "_streamMACAddr") slot = &streamMac;
            else if (entry.first == "_streamSrv") slot = &serviceType;
            if (slot)
            {
                if (*slot) return E_INVALIDARG;
                *slot = &entry.second;
            }
        }

        constexpr size_t maxTextLength = 1024;
        const auto validText = [](const RapportOpackValue* value) {
            return value && value->Kind == RapportOpackValue::Type::String &&
                !value->Text.empty() && value->Text.size() <= maxTextLength &&
                value->Text.find('\0') == std::string::npos;
        };
        if (!validText(streamId) || !streamPort ||
            streamPort->Kind != RapportOpackValue::Type::UnsignedInteger ||
            streamPort->Integer == 0 || streamPort->Integer > 0xFFFF ||
            !streamType || streamType->Kind != RapportOpackValue::Type::UnsignedInteger ||
            streamType->Integer != 3 || !streamFlags ||
            streamFlags->Kind != RapportOpackValue::Type::UnsignedInteger ||
            streamFlags->Integer > UINT32_MAX || !trafficFlags ||
            trafficFlags->Kind != RapportOpackValue::Type::UnsignedInteger ||
            trafficFlags->Integer > UINT32_MAX ||
            (streamAddress && !validText(streamAddress)) ||
            (serviceType && !validText(serviceType)) ||
            (streamMac && (streamMac->Kind != RapportOpackValue::Type::Data ||
                streamMac->Bytes.size() != 6)))
            return E_INVALIDARG;

        try
        {
            UdpNwPathStreamStartRequest result{};
            result.StreamId = streamId->Text;
            result.PeerPort = static_cast<uint16_t>(streamPort->Integer);
            result.StreamFlags = static_cast<uint32_t>(streamFlags->Integer);
            result.TrafficFlags = static_cast<uint32_t>(trafficFlags->Integer);
            if (streamAddress) result.PeerAddress = streamAddress->Text;
            if (streamMac)
            {
                std::array<uint8_t, 6> mac{};
                std::copy(streamMac->Bytes.begin(), streamMac->Bytes.end(), mac.begin());
                result.PeerMacAddress = mac;
            }
            if (serviceType) result.ServiceType = serviceType->Text;
            parsed = std::move(result);
            return S_OK;
        }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
    }

    HRESULT ParseCorrelatedUdpNwPathStreamStartResponse(
        const RapportOpackValue& responseEnvelope,
        uint32_t expectedXid,
        UdpNwPathStreamStartResponse& response)
    {
        response = {};
        uint32_t responseXid = 0;
        uint8_t messageType = 0;
        bool rejected = false;
        if (expectedXid == 0 || responseEnvelope.Kind != RapportOpackValue::Type::Dictionary ||
            FAILED(ReadRapportEnvelopeType(responseEnvelope, messageType)) ||
            messageType != RapportEnvelopeResponseType ||
            FAILED(ReadRapportEnvelopeXid(responseEnvelope, responseXid)) || responseXid != expectedXid)
            return E_INVALIDARG;
        if (FAILED(ReadRapportResponseError(responseEnvelope, rejected)) || rejected)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const RapportOpackValue* options = nullptr;
        for (const auto& entry : responseEnvelope.Dictionary)
        {
            if (entry.first != "_c") continue;
            if (options) return E_INVALIDARG;
            options = &entry.second;
        }
        if (!options || options->Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;
        return ParseUdpNwPathStreamStartResponse(*options, response);
    }

    HRESULT ParseUdpNwPathStreamStartResponse(
        const RapportOpackValue& responseOptions,
        UdpNwPathStreamStartResponse& response)
    {
        response.Clear();
        if (responseOptions.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;

        const RapportOpackValue* address = nullptr;
        const RapportOpackValue* port = nullptr;
        const RapportOpackValue* key = nullptr;
        const RapportOpackValue* mac = nullptr;
        for (const auto& entry : responseOptions.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (entry.first == "_streamAddr") slot = &address;
            else if (entry.first == "_streamPort") slot = &port;
            else if (entry.first == "_streamKey") slot = &key;
            else if (entry.first == "_streamMACAddr") slot = &mac;
            if (slot)
            {
                if (*slot) return E_INVALIDARG;
                *slot = &entry.second;
            }
        }

        std::array<uint8_t, 16> addressBytes{};
        if (!address || address->Kind != RapportOpackValue::Type::String ||
            address->Text.empty() || address->Text.size() > 1024 ||
            address->Text.find('\0') != std::string::npos ||
            !ParseIpv6UnicastAddressLiteral(address->Text, addressBytes) ||
            !port || port->Kind != RapportOpackValue::Type::UnsignedInteger ||
            port->Integer == 0 || port->Integer > 0xFFFF ||
            !key || key->Kind != RapportOpackValue::Type::Data || key->Bytes.size() != response.StreamKey.size())
            return E_INVALIDARG;
        if (mac && (mac->Kind != RapportOpackValue::Type::Data || mac->Bytes.size() != 6))
            return E_INVALIDARG;

        try
        {
            response.Address = address->Text;
            response.AddressBytes = addressBytes;
            response.Port = static_cast<uint16_t>(port->Integer);
            std::copy(key->Bytes.begin(), key->Bytes.end(), response.StreamKey.begin());
            if (mac)
            {
                std::array<uint8_t, 6> value{};
                std::copy(mac->Bytes.begin(), mac->Bytes.end(), value.begin());
                response.MacAddress = value;
            }
            return S_OK;
        }
        catch (...)
        {
            response = {};
            return E_OUTOFMEMORY;
        }
    }

    HRESULT BuildUdpNwPathStreamStartBody(
        const UdpNwPathStreamStart& request,
        RapportOpackValue& body)
    {
        body = {};
        if (request.StreamId.empty() || request.LocalPort == 0 ||
            (request.LocalMacAddress && request.LocalMacAddressSize != 6) ||
            (!request.LocalMacAddress && request.LocalMacAddressSize != 0) ||
            (request.LocalAddress && request.LocalAddress->empty()) ||
            (request.ServiceType && request.ServiceType->empty())) return E_INVALIDARG;
        try
        {
            std::vector<std::pair<std::string, RapportOpackValue>> fields;
            fields.reserve(8);
            fields.emplace_back("_streamID", RapportOpackValue::String(std::string(request.StreamId)));
            fields.emplace_back("_streamPort", RapportOpackValue::UInt(request.LocalPort));
            fields.emplace_back("_streamType", RapportOpackValue::UInt(3));
            fields.emplace_back("_streamFlags", RapportOpackValue::UInt(request.StreamFlags));
            fields.emplace_back("_tf", RapportOpackValue::UInt(request.TrafficFlags));
            if (request.LocalAddress)
                fields.emplace_back("_streamAddr", RapportOpackValue::String(std::string(*request.LocalAddress)));
            if (request.LocalMacAddress)
                fields.emplace_back("_streamMACAddr", RapportOpackValue::Data(
                    std::vector<uint8_t>(request.LocalMacAddress,
                        request.LocalMacAddress + request.LocalMacAddressSize)));
            if (request.ServiceType)
                fields.emplace_back("_streamSrv", RapportOpackValue::String(std::string(*request.ServiceType)));
            body = RapportOpackValue::Map(std::move(fields));
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT BuildUdpNwPathStreamStartResponseBody(
        std::string_view localAddress,
        uint16_t localPort,
        const std::array<uint8_t, 32>& streamKey,
        const std::optional<std::array<uint8_t, 6>>& localMacAddress,
        RapportOpackValue& body)
    {
        body = {};
        std::array<uint8_t, 16> addressBytes{};
        if (localAddress.empty() || localAddress.size() > 1024 ||
            localAddress.find('\0') != std::string_view::npos ||
            localAddress.find('%') != std::string_view::npos || localPort == 0 ||
            !ParseIpv6UnicastAddressLiteral(localAddress, addressBytes)) return E_INVALIDARG;
        try
        {
            std::vector<std::pair<std::string, RapportOpackValue>> fields;
            fields.reserve(localMacAddress ? 4 : 3);
            fields.emplace_back("_streamAddr", RapportOpackValue::String(std::string(localAddress)));
            fields.emplace_back("_streamPort", RapportOpackValue::UInt(localPort));
            fields.emplace_back("_streamKey", RapportOpackValue::Data(
                std::vector<uint8_t>(streamKey.begin(), streamKey.end())));
            if (localMacAddress)
                fields.emplace_back("_streamMACAddr", RapportOpackValue::Data(
                    std::vector<uint8_t>(localMacAddress->begin(), localMacAddress->end())));
            body = RapportOpackValue::Map(std::move(fields));
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT EncodeUdpNwPathStreamStartOpack(
        const UdpNwPathStreamStart& request,
        uint32_t xid,
        bool bluetoothHighPriority,
        std::vector<uint8_t>& payload)
    {
        RapportOpackValue body;
        const HRESULT hr = BuildUdpNwPathStreamStartBody(request, body);
        if (FAILED(hr)) { payload.clear(); return hr; }
        return EncodeRapportRequestEnvelope(xid, "_streamStart", body,
            bluetoothHighPriority, payload);
    }

    HRESULT BuildHidRelayStreamStartBody(
        const HidRelayStreamStart& request,
        RapportOpackValue& body)
    {
        body = {};
        if (request.StreamId.empty() || request.StreamId.size() > 1024 ||
            request.StreamId.find('\0') != std::string_view::npos)
            return E_INVALIDARG;
        try
        {
            std::vector<uint8_t> key(request.EphemeralPublicKey.begin(),
                request.EphemeralPublicKey.end());
            std::vector<std::pair<std::string, RapportOpackValue>> fields;
            fields.reserve(4);
            fields.emplace_back("_streamID", RapportOpackValue::String(std::string(request.StreamId)));
            fields.emplace_back("_streamKey", RapportOpackValue::Data(std::move(key)));
            fields.emplace_back("_streamType", RapportOpackValue::UInt(2));
            fields.emplace_back("_tf", RapportOpackValue::UInt(request.TrafficFlags));
            body = RapportOpackValue::Map(std::move(fields));
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT BuildHidRelayStreamStartResponseBody(
        const std::array<uint8_t, 32>& localEphemeralPublicKey,
        uint16_t localTcpPort,
        RapportOpackValue& body)
    {
        body = {};
        if (localTcpPort == 0) return E_INVALIDARG;
        try
        {
            std::vector<uint8_t> key(localEphemeralPublicKey.begin(),
                localEphemeralPublicKey.end());
            body = RapportOpackValue::Map({
                { "_streamKey", RapportOpackValue::Data(std::move(key)) },
                { "_streamPort", RapportOpackValue::UInt(localTcpPort) },
            });
            return S_OK;
        }
        catch (const std::bad_alloc&) { body = {}; return E_OUTOFMEMORY; }
        catch (...) { body = {}; return E_FAIL; }
    }

    HRESULT EncodeHidRelayStreamStartOpack(
        const HidRelayStreamStart& request,
        uint32_t xid,
        bool bluetoothHighPriority,
        std::vector<uint8_t>& payload)
    {
        payload.clear();
        if (xid == 0) return E_INVALIDARG;
        RapportOpackValue body;
        const HRESULT hr = BuildHidRelayStreamStartBody(request, body);
        if (FAILED(hr)) return hr;
        const HRESULT encodeResult = EncodeRapportRequestEnvelope(xid, "_streamStart",
            body, bluetoothHighPriority, payload);
        for (auto& field : body.Dictionary)
            if (field.first == "_streamKey" &&
                field.second.Kind == RapportOpackValue::Type::Data &&
                !field.second.Bytes.empty())
                SecureZeroMemory(field.second.Bytes.data(), field.second.Bytes.size());
        if (FAILED(encodeResult) && !payload.empty())
        {
            SecureZeroMemory(payload.data(), payload.size());
            payload.clear();
        }
        return encodeResult;
    }

    HRESULT ParseHidRelayStreamStartResponse(
        const RapportOpackValue& responseOptions,
        HidRelayStreamStartResponse& response)
    {
        response = {};
        if (responseOptions.Kind != RapportOpackValue::Type::Dictionary)
            return E_INVALIDARG;

        const RapportOpackValue* key = nullptr;
        const RapportOpackValue* port = nullptr;
        for (const auto& entry : responseOptions.Dictionary)
        {
            const RapportOpackValue** slot = nullptr;
            if (entry.first == "_streamKey") slot = &key;
            else if (entry.first == "_streamPort") slot = &port;
            if (slot)
            {
                if (*slot) return E_INVALIDARG;
                *slot = &entry.second;
            }
        }
        if (!key || key->Kind != RapportOpackValue::Type::Data ||
            key->Bytes.size() != response.EphemeralPublicKey.size() ||
            !port || port->Kind != RapportOpackValue::Type::UnsignedInteger ||
            port->Integer == 0 || port->Integer > 0xFFFF)
            return E_INVALIDARG;

        response.Port = static_cast<uint16_t>(port->Integer);
        std::copy(key->Bytes.begin(), key->Bytes.end(), response.EphemeralPublicKey.begin());
        return S_OK;
    }

    HRESULT ParseCorrelatedHidRelayStreamStartResponse(
        const RapportOpackValue& responseEnvelope,
        uint32_t expectedXid,
        HidRelayStreamStartResponse& response)
    {
        response = {};
        uint32_t responseXid = 0;
        uint8_t messageType = 0;
        bool rejected = false;
        if (expectedXid == 0 || responseEnvelope.Kind != RapportOpackValue::Type::Dictionary ||
            FAILED(ReadRapportEnvelopeType(responseEnvelope, messageType)) ||
            messageType != RapportEnvelopeResponseType ||
            FAILED(ReadRapportEnvelopeXid(responseEnvelope, responseXid)) || responseXid != expectedXid)
            return E_INVALIDARG;
        if (FAILED(ReadRapportResponseError(responseEnvelope, rejected)) || rejected)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const RapportOpackValue* options = nullptr;
        for (const auto& entry : responseEnvelope.Dictionary)
        {
            if (entry.first != "_c") continue;
            if (options) return E_INVALIDARG;
            options = &entry.second;
        }
        if (!options) return E_INVALIDARG;
        return ParseHidRelayStreamStartResponse(*options, response);
    }
}
