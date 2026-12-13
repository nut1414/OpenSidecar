#pragma once

#include <cstdint>
#include <string_view>
#include <vector>
#include "RapportOpack.h"

namespace OpenSidecar
{
    // Exact iPadOS 18.7.8 SidecarRelay CompanionLinkClient configuration.
    // This is distinct from SidecarCore's `com.apple.sidecar.display`
    // serviceIdentifier and the `_rdlink._tcp` Bonjour service.
    inline constexpr std::string_view SidecarCompanionLinkServiceType =
        "com.apple.sidecar";

    // Separate local Relay session identifier observed in the
    // relaySessionOpen factory. It is not the generic Companion `_srvT` value
    // and has not been established as a wire field.
    inline constexpr std::string_view SidecarRemoteDisplayServiceIdentifier =
        "com.apple.sidecar.display";

    // Fields recovered from RPCompanionLinkDaemon's generic session-start
    // request. ServiceType must come from the active, authenticated service;
    // this helper performs serialization only.
    struct NativeRapportSessionStart
    {
        std::string_view ServiceType;
        uint32_t SessionId = 0;
        bool SessionBluetoothHighPriority = false;
    };

    struct NativeRapportSessionStartResponse
    {
        uint32_t PeerSessionId = 0;
        // Native CLink handle: responder counter in high 32 bits, requester's
        // counter in low 32 bits. This is NOT the display-session UUID.
        uint64_t CombinedSessionId = 0;
    };

    HRESULT ParseNativeRapportSessionStartResponse(const RapportOpackValue& envelope,
        uint32_t expectedXid, uint32_t localSessionId,
        NativeRapportSessionStartResponse& response);

    HRESULT BuildNativeRapportSessionStartBody(
        const NativeRapportSessionStart& request,
        RapportOpackValue& body);

    NativeRapportSessionStart MakeNativeSidecarRapportSessionStart(
        uint32_t sessionId, bool sessionBluetoothHighPriority) noexcept;

    // The native inner _btHP field and the outer RPConnection _btHP envelope
    // flag are separate inputs and must be sourced from their respective
    // connection/session state.
    HRESULT EncodeNativeRapportSessionStart(
        const NativeRapportSessionStart& request,
        uint32_t xid,
        bool envelopeBluetoothHighPriority,
        std::vector<uint8_t>& payload);

    // RPCompanionLinkDaemon advances a 32-bit session counter and skips zero.
    uint32_t NextNativeRapportSessionId(uint32_t previous) noexcept;

    // Responder (source/host) side of the generic session-start exchange. When
    // Windows acts as the Sidecar source it must register `com.apple.sidecar`
    // and RECEIVE the iPad's `_sessionStart`, then reply with `_sid` set to its
    // own responder counter. This mirrors the requester helpers above and the
    // Mac `-[RPCompanionLinkDaemon _sessionHandleStartRequest:options:cnx:
    // responseHandler:]` response path, whose reply carries `_sid`.
    struct NativeRapportSessionStartRequest
    {
        uint32_t Xid = 0;
        std::string ServiceType;  // caller matches this against the registered service.
        uint32_t SessionId = 0;   // requester's counter; becomes the low 32 of the handle.
        bool SessionBluetoothHighPriority = false;
    };

    // Parse an inbound `_sessionStart` request envelope. Unknown body fields are
    // ignored; `_srvT`/`_sid` are required and `_btHP` is optional.
    HRESULT ParseNativeRapportSessionStartRequest(const RapportOpackValue& envelope,
        NativeRapportSessionStartRequest& request);

    // Build the response body carrying `_sid` = the local responder counter.
    HRESULT BuildNativeRapportSessionStartResponseBody(uint32_t responderSessionId,
        RapportOpackValue& body);

    // Encode the full response envelope for the request's correlation xid. No
    // error field is set; this is the success reply.
    HRESULT EncodeNativeRapportSessionStartResponse(uint32_t xid,
        uint32_t responderSessionId, std::vector<uint8_t>& payload);

    // Native CLink handle: responder counter high 32 bits, requester low 32.
    uint64_t CombineNativeRapportSessionId(uint32_t responderSessionId,
        uint32_t requesterSessionId) noexcept;
}
