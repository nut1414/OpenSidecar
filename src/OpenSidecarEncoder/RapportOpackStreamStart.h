#pragma once

#include <array>
#include <windows.h>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include "Ipv6UdpEthernet.h"
#include "RapportOpack.h"

namespace OpenSidecar
{
    constexpr size_t RapportMaximumOpackPayload = 2 * 1024 * 1024;

    struct UdpNwPathStreamStart
    {
        std::string_view StreamId;
        uint16_t LocalPort = 0;
        uint32_t StreamFlags = 0;
        uint32_t TrafficFlags = 0;
        std::optional<std::string_view> LocalAddress;
        const uint8_t* LocalMacAddress = nullptr;
        size_t LocalMacAddressSize = 0;
        std::optional<std::string_view> ServiceType;
    };

    // Peer values returned by the native type-3 `_streamStart` response.
    // Address is preserved verbatim; its interface scope is platform-specific
    // and must be resolved against the caller's measured NCM link.
    struct UdpNwPathStreamStartResponse
    {
        std::string Address;
        std::array<uint8_t, 16> AddressBytes{};
        uint16_t Port = 0;
        std::array<uint8_t, 32> StreamKey{};
        std::optional<std::array<uint8_t, 6>> MacAddress;

        UdpNwPathStreamStartResponse() = default;
        ~UdpNwPathStreamStartResponse() { Clear(); }

        UdpNwPathStreamStartResponse(const UdpNwPathStreamStartResponse& other)
            : Address(other.Address), AddressBytes(other.AddressBytes), Port(other.Port),
              StreamKey(other.StreamKey), MacAddress(other.MacAddress) {}

        UdpNwPathStreamStartResponse& operator=(
            const UdpNwPathStreamStartResponse& other)
        {
            if (this != &other)
            {
                Clear();
                Address = other.Address;
                AddressBytes = other.AddressBytes;
                Port = other.Port;
                StreamKey = other.StreamKey;
                MacAddress = other.MacAddress;
            }
            return *this;
        }

        UdpNwPathStreamStartResponse(UdpNwPathStreamStartResponse&& other) noexcept
            : Address(std::move(other.Address)), AddressBytes(other.AddressBytes),
              Port(other.Port), StreamKey(other.StreamKey), MacAddress(other.MacAddress)
        {
            other.Clear();
        }

        UdpNwPathStreamStartResponse& operator=(
            UdpNwPathStreamStartResponse&& other) noexcept
        {
            if (this != &other)
            {
                Clear();
                Address = std::move(other.Address);
                AddressBytes = other.AddressBytes;
                Port = other.Port;
                StreamKey = other.StreamKey;
                MacAddress = other.MacAddress;
                other.Clear();
            }
            return *this;
        }

        void Clear() noexcept
        {
            SecureZeroMemory(StreamKey.data(), StreamKey.size());
            Address.clear();
            AddressBytes.fill(0);
            Port = 0;
            MacAddress.reset();
        }
    };

    // Static Mac trace of the type-2 HIDRelay preparation request exposes
    // these four fields. The optional fifth field was not identified, so the
    // builder deliberately does not invent it.
    struct HidRelayStreamStart
    {
        std::string_view StreamId;
        // Ephemeral Curve25519 public key placed in `_streamKey`; keep the
        // corresponding private key in RapportX25519KeyPair for the reply.
        std::array<uint8_t, 32> EphemeralPublicKey{};
        uint64_t TrafficFlags = 0;
    };

    // iPad-originated type-2 `_streamStart` request received by the host.
    struct HidRelayStreamStartRequest
    {
        std::string StreamId;
        std::array<uint8_t, 32> PeerEphemeralPublicKey{};
        uint64_t TrafficFlags = 0;
        std::optional<std::string> ServiceType;
    };

    // Peer half of the type-2 HIDRelay key exchange. The peer address is
    // carried separately in Rapport peer metadata on the native path.
    struct HidRelayStreamStartResponse
    {
        uint16_t Port = 0;
        std::array<uint8_t, 32> EphemeralPublicKey{};
    };

    // Host-side Sidecar AVC init item observed in macOS 14.8.9. The Mac
    // serializes the session UUID as 16-byte OPACK Data (not OPACK Uuid), and
    // conditionally emits cipher/codec/tiles integer fields plus an llw boolean.
    // This value builder has no identity generation, transport, or session
    // wiring; callers must supply evidence-backed values.
    struct SidecarDisplayInit
    {
        std::vector<uint8_t> AvcOffer;
        RapportOpackValue Defaults;
        std::array<uint8_t, 16> SessionUuid{};
        std::string_view Version;
    };

    HRESULT BuildSidecarDisplayInitBody(
        const SidecarDisplayInit& Init,
        RapportOpackValue& Body);
    // Encode only the observed OPACK item body. The SidecarItem wrapper and
    // its transport are outside this API because their Rapport envelope
    // mapping has not been established.
    HRESULT EncodeSidecarDisplayInitItemPayload(
        const SidecarDisplayInit& Init,
        std::vector<uint8_t>& Payload);

    // Build the observed SidecarRelay packet envelope. The Mac trace proves
    // integer key 0 contains Data holding an OPACK-encoded integer header
    // dictionary, and optional integer key 1 contains the SidecarCore message
    // bytes as Data. This does not create a Rapport event or bind a session.
    HRESULT BuildSidecarRelayPacketEnvelope(
        const RapportOpackValue& Header,
        const std::optional<std::vector<uint8_t>>& SidecarCoreOpackData,
        RapportOpackValue& Envelope);
    // Parse the observed outer SidecarRelay envelope. This is a structural
    // decoder only; it does not assign meaning to packet types or imply that
    // an open request was admitted by the peer.
    HRESULT DecodeSidecarRelayPacketEnvelope(
        const RapportOpackValue& Envelope,
        RapportOpackValue& Header,
        std::optional<std::vector<uint8_t>>& SidecarCoreOpackData);
    HRESULT ReadSidecarRelayPacketType(
        const RapportOpackValue& Header,
        uint8_t& Type) noexcept;
    HRESULT ReadSidecarRelayChannel(
        const RapportOpackValue& Header,
        uint32_t& Channel) noexcept;
    HRESULT ReadSidecarRelayTimestamp(
        const RapportOpackValue& Header,
        uint64_t& Timestamp) noexcept;
    // Type-4 close packets carry the peer's error code under key 7. This
    // returns the raw unsigned OPACK value only; code-to-meaning mappings are
    // intentionally left to evidence from the peer implementation.
    HRESULT ReadSidecarRelayPeerErrorCode(
        const RapportOpackValue& Header,
        uint64_t& ErrorCode) noexcept;
    struct SidecarRelayRapportPacket
    {
        RapportOpackValue Header;
        std::optional<std::vector<uint8_t>> SidecarCoreOpackData;
        std::optional<uint32_t> Channel;
        std::optional<uint64_t> Timestamp;
        uint8_t FrameTag = 0;
    };
    struct SidecarRelayPendingEvent
    {
        RapportEventEnvelope Envelope;
        uint8_t FrameTag = 0;
    };
    HRESULT DecodeSidecarRelayRapportEvent(
        const RapportEventEnvelope& Event,
        uint8_t FrameTag,
        SidecarRelayRapportPacket& Packet);
    HRESULT TakeSidecarRelayPacketForChannel(
        std::vector<SidecarRelayPendingEvent>& PendingEvents,
        SidecarRelayRapportPacket& Packet,
        std::optional<uint32_t> ExpectedChannel = std::nullopt);
    HRESULT EncodeSidecarRelayPacketEnvelope(
        const RapportOpackValue& Header,
        const std::optional<std::vector<uint8_t>>& SidecarCoreOpackData,
        std::vector<uint8_t>& Payload);

    // Mac SidecarRelay's observed display service identifier. Static tracing
    // ties the same service String logged by Client to Session.service and
    // proves the open builder reads that field for key 5. Existing Mac logs
    // show this value for local Sidecar opens; the XPC thunk that names the
    // argument serviceIdentifier has not been recovered.
    inline constexpr std::string_view SidecarRelayDisplayServiceIdentifier =
        "com.apple.sidecar.display";
    HRESULT GenerateSidecarRelayChannel(uint32_t& Channel);
    // Windows monotonic-clock value converted to nanoseconds, matching the
    // units used by mach_continuous_approximate_time on the Mac.
    HRESULT GenerateSidecarRelayTimestamp(uint64_t& Timestamp) noexcept;
    HRESULT BuildSidecarRelayOpenHeader(
        uint32_t Channel,
        uint64_t Timestamp,
        RapportOpackValue& Header);
    HRESULT BuildSidecarRelayDataHeader(
        uint32_t Channel,
        uint64_t Timestamp,
        RapportOpackValue& Header);

    // Local implementation safety ceiling; it is not a limit recovered from
    // SidecarCore's receiver.
    inline constexpr size_t SidecarCoreTransferMaximumSliceSize = 1024 * 1024;
    struct SidecarCoreTransferItemMetadata
    {
        // Host-side association with key-4's caller-assigned item ID. This
        // identifier is not emitted in the key-1 metadata entry.
        uint32_t ItemId = 0;
        uint64_t Length = 0;
        // SidecarItem.type is passed through unchanged; known init items use
        // the string value "init".
        RapportOpackValue Type;
    };
    struct SidecarCoreTransferItem
    {
        // For the traced iPadOS 18.7.8 implementation, key-4 item IDs are
        // zero-based indices into the ordered key-1 metadata array. The
        // builder enforces ItemId == this item's vector index.
        uint32_t ItemId;
        std::vector<uint8_t> Data;
        RapportOpackValue Type;

        SidecarCoreTransferItem(
            uint32_t itemId,
            std::vector<uint8_t> data,
            RapportOpackValue type)
            : ItemId(itemId), Data(std::move(data)), Type(std::move(type)) {}
    };
    uint32_t SidecarRequestIdFromSessionUuid(
        const std::array<uint8_t, 16>& SessionUuid) noexcept;
    HRESULT BuildSidecarCoreTransferMessage(
        bool Complete,
        uint32_t RequestId,
        uint32_t TransferId,
        // When present, this is the complete ordered item metadata vector.
        // The transfer composer repeats it on every emitted slice; an empty
        // vector remains valid for a follow-up message on an existing group.
        const std::vector<SidecarCoreTransferItemMetadata>& Items,
        uint32_t ItemId,
        const std::vector<uint8_t>& DataSlice,
        RapportOpackValue& Message);
    // Validate the receiver-observed transfer field shape before a message
    // is put on the authenticated SidecarRelay data channel. Metadata-free
    // continuation slices are accepted; when key 1 is present, key 4's item
    // ID must index its ordered metadata array.
    HRESULT ValidateSidecarCoreTransferMessage(
        const RapportOpackValue& Message) noexcept;

    // Bounded reassembly for already-decoded, authenticated SidecarCore type-3/
    // type-4 messages. It only reconstructs transfer bytes; it does not decide
    // admission, interpret item payloads, or imply media/session readiness.
    struct SidecarCoreTransferReassembledItem
    {
        uint32_t ItemId = 0;
        std::string Type;
        std::vector<uint8_t> Data;
    };
    struct SidecarCoreTransferReassembledGroup
    {
        uint32_t RequestId = 0;
        uint32_t TransferId = 0;
        uint32_t InitialMessageType = 0;
        std::vector<SidecarCoreTransferReassembledItem> Items;
        void Clear() noexcept;
    };
    struct SidecarCoreTransferReassemblerLimits
    {
        // These are configurable local resource policies, not iPad limits.
        size_t MaximumGroups = 8;
        size_t MaximumItemsPerGroup = 64;
        size_t MaximumBytesPerGroup = 16 * 1024 * 1024;
        size_t MaximumAggregateBytes = 32 * 1024 * 1024;
    };
    // Owner-scoped bounded state. The owner must call Discard for abandoned
    // transfer IDs (or Reset when the enclosing stream ends); no wire timeout
    // is inferred by this helper.
    class SidecarCoreTransferReassembler final
    {
    public:
        explicit SidecarCoreTransferReassembler(
            SidecarCoreTransferReassemblerLimits Limits = {});
        ~SidecarCoreTransferReassembler();
        SidecarCoreTransferReassembler(const SidecarCoreTransferReassembler&) = delete;
        SidecarCoreTransferReassembler& operator=(const SidecarCoreTransferReassembler&) = delete;

        // S_FALSE means accepted but incomplete, S_OK means Group was completed.
        // Invalid, over-limit, or inconsistent messages return failure.
        HRESULT Accept(const RapportOpackValue& Message,
            SidecarCoreTransferReassembledGroup& Group) noexcept;
        bool Discard(uint32_t RequestId, uint32_t TransferId) noexcept;
        void Reset() noexcept;

    private:
        struct ItemState
        {
            std::string Type;
            size_t Capacity = 0;
            std::vector<uint8_t> Data;
        };
        struct GroupState
        {
            uint32_t RequestId = 0;
            uint32_t TransferId = 0;
            uint32_t InitialMessageType = 0;
            size_t DeclaredBytes = 0;
            size_t ReceivedBytes = 0;
            std::vector<ItemState> Items;
        };
        SidecarCoreTransferReassemblerLimits m_Limits;
        size_t m_ReservedBytes = 0;
        std::map<uint64_t, GroupState> m_Groups;
    };
    // Structural adapter for one already-decoded Rapport Relay event. It
    // checks type-7/data and the expected channel, decodes the nested OPACK,
    // then returns S_FALSE for an incomplete transfer or S_OK for completion.
    // Packet must come from the authenticated channel-aware event extractor.
    // Structural checks do not independently establish sender identity,
    // admission, or media readiness.
    HRESULT AcceptSidecarCoreTransferRelayPacket(
        const SidecarRelayRapportPacket& Packet,
        uint32_t ExpectedChannel,
        SidecarCoreTransferReassembler& Reassembler,
        SidecarCoreTransferReassembledGroup& CompletedGroup) noexcept;
    HRESULT BuildSidecarCoreTransferMessages(
        bool Complete,
        uint32_t RequestId,
        uint32_t TransferId,
        const std::vector<SidecarCoreTransferItem>& Items,
        std::vector<RapportOpackValue>& Messages);
    // SidecarCore's base SidecarService request contains type=1, the request
    // ID derived from the first four UUID bytes, and the service name. This
    // builds that message only; it does not open Relay or imply admission.
    HRESULT BuildSidecarCoreServiceRequestMessage(
        uint32_t RequestId,
        std::string_view ServiceName,
        RapportOpackValue& Message);
    // Exact iPadOS 18.7.8 SidecarService_Display `name` used in type-1 key 6.
    // This is deliberately distinct from its Relay serviceIdentifier
    // (`com.apple.sidecar.display`).
    inline constexpr std::string_view SidecarDisplayCoreServiceName =
        "SidecarServiceNameDisplay";
    HRESULT BuildSidecarCoreDisplayServiceRequestMessage(
        uint32_t RequestId,
        RapportOpackValue& Message);
    // Type-2 SidecarResponse.accept carries the same request ID. A match proves
    // only SidecarCore request acceptance, not display admission or media-ready.
    HRESULT ParseCorrelatedSidecarCoreAcceptMessage(
        const RapportOpackValue& Message,
        uint32_t ExpectedRequestId) noexcept;
    // Compose the observed one-item display-init payload into a SidecarCore
    // type-3 transfer (the reference macOS sender passes complete=false). The caller
    // supplies a fresh, nonzero 31-bit transfer ID; the request ID comes from
    // UUID bytes 0..3 in big-endian order, and the single init item's index is 0.
    HRESULT BuildSidecarDisplayInitTransferMessages(
        const SidecarDisplayInit& Init,
        uint32_t TransferId,
        std::vector<RapportOpackValue>& Messages);

    // Parsed values supplied by the peer in its type-3 `_streamStart`
    // request. This is request metadata only; it does not prove that a local
    // media listener exists or that the peer accepted the response.
    struct UdpNwPathStreamStartRequest
    {
        std::string StreamId;
        uint16_t PeerPort = 0;
        uint32_t StreamFlags = 0;
        uint32_t TrafficFlags = 0;
        std::optional<std::string> PeerAddress;
        std::optional<std::array<uint8_t, 6>> PeerMacAddress;
        std::optional<std::string> ServiceType;
    };

    // Validate the native request envelope and parse its type-3 body. Unknown
    // body keys are preserved by the envelope but ignored here for forward
    // compatibility; duplicate known keys and out-of-range values fail.
    HRESULT ParseUdpNwPathStreamStartRequest(
        const RapportRequestEnvelope& Request,
        UdpNwPathStreamStartRequest& Parsed);

    HRESULT ParseHidRelayStreamStartRequest(
        const RapportRequestEnvelope& Request,
        HidRelayStreamStartRequest& Parsed);

    HRESULT BuildUdpNwPathStreamStartBody(
        const UdpNwPathStreamStart& Request,
        RapportOpackValue& Body);

    // Serialize the base endpoint/key fields accepted by the native type-3
    // response parser. The caller supplies an unscoped link-local address,
    // bound port and fresh 32-byte session key; this does no socket/key I/O.
    HRESULT BuildUdpNwPathStreamStartResponseBody(
        std::string_view LocalAddress,
        uint16_t LocalPort,
        const std::array<uint8_t, 32>& StreamKey,
        const std::optional<std::array<uint8_t, 6>>& LocalMacAddress,
        RapportOpackValue& Body);

    // Parse the response options dictionary returned for type-3
    // `_streamStart`. The exact-build media consumer requires a 32-byte key;
    // no transport is opened and no platform-specific scope is inferred.
    HRESULT ParseUdpNwPathStreamStartResponse(
        const RapportOpackValue& ResponseOptions,
        UdpNwPathStreamStartResponse& Response);

    // Validate the authenticated Rapport response envelope's expected XID,
    // then parse its `_c` options dictionary as a type-3 stream response.
    HRESULT ParseCorrelatedUdpNwPathStreamStartResponse(
        const RapportOpackValue& ResponseEnvelope,
        uint32_t ExpectedXid,
        UdpNwPathStreamStartResponse& Response);

    // Serialize the statically recovered type-3 `_streamStart` base request
    // envelope as OPACK. Values (including endpoints and identity) must come
    // from an authenticated current session; this function performs no I/O.
    HRESULT EncodeUdpNwPathStreamStartOpack(
        const UdpNwPathStreamStart& Request,
        uint32_t Xid,
        bool BluetoothHighPriority,
        std::vector<uint8_t>& Payload);

    HRESULT BuildHidRelayStreamStartBody(
        const HidRelayStreamStart& Request,
        RapportOpackValue& Body);
    HRESULT BuildHidRelayStreamStartResponseBody(
        const std::array<uint8_t, 32>& LocalEphemeralPublicKey,
        uint16_t LocalTcpPort,
        RapportOpackValue& Body);
    HRESULT EncodeHidRelayStreamStartOpack(
        const HidRelayStreamStart& Request,
        uint32_t Xid,
        bool BluetoothHighPriority,
        std::vector<uint8_t>& Payload);

    HRESULT ParseHidRelayStreamStartResponse(
        const RapportOpackValue& ResponseOptions,
        HidRelayStreamStartResponse& Response);
    HRESULT ParseCorrelatedHidRelayStreamStartResponse(
        const RapportOpackValue& ResponseEnvelope,
        uint32_t ExpectedXid,
        HidRelayStreamStartResponse& Response);
}
