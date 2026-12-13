#pragma once
#include "NativeCompanionPairSetupSocket.h"

namespace OpenSidecar
{
    inline bool TestNativePairSetupSocketEnvelope()
    {
        auto frame = [](uint8_t tag, const RapportOpackValue& envelope)
        {
            std::vector<uint8_t> body, result;
            if (FAILED(EncodeRapportOpack(envelope, body))) return result;
            result = { tag, static_cast<uint8_t>(body.size() >> 16),
                static_cast<uint8_t>(body.size() >> 8), static_cast<uint8_t>(body.size()) };
            result.insert(result.end(), body.begin(), body.end());
            return result;
        };
        uint32_t xid = 0;
        const char* stage = nullptr;
        const std::vector<uint8_t> malformedOpack{ 4, 0, 0, 1, 0xff };
        if (SUCCEEDED(ReadNativePairSetupSocketXid(malformedOpack, 4, xid, &stage)) ||
            std::string_view(stage) != "pair_setup_response_opack") return false;
        for (const uint8_t tag : { uint8_t(3), uint8_t(4) })
        {
            auto valid = frame(tag, RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(7) } }));
            if (FAILED(ReadNativePairSetupSocketXid(valid, tag, xid)) || xid != 7) return false;
            if (SUCCEEDED(ReadNativePairSetupSocketXid(valid, 8, xid, &stage)) ||
                std::string_view(stage) != "pair_setup_response_frame") return false;
            valid.pop_back();
            if (SUCCEEDED(ReadNativePairSetupSocketXid(valid, tag, xid))) return false;
        }
        const auto rejectsXid = [&](const RapportOpackValue& envelope, std::string_view expected)
        {
            return FAILED(ReadNativePairSetupSocketXid(frame(4, envelope), 4, xid, &stage)) &&
                stage == expected;
        };
        if (!rejectsXid(RapportOpackValue::Map({}), "pair_setup_response_xid_missing") ||
            !rejectsXid(RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(0) } }),
                "pair_setup_response_xid_zero") ||
            !rejectsXid(RapportOpackValue::Map({ { "_x", RapportOpackValue::String("7") } }),
                "pair_setup_response_xid_type") ||
            !rejectsXid(RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(0x100000000ULL) } }),
                "pair_setup_response_xid_range")) return false;
        const auto duplicateXid = frame(4, RapportOpackValue::Map({
            { "_x", RapportOpackValue::UInt(7) }, { "_x", RapportOpackValue::UInt(8) } }));
        if (SUCCEEDED(ReadNativePairSetupSocketXid(duplicateXid, 4, xid))) return false;
        WSADATA winsock{};
        if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) return false;
        struct Loopback final
        {
            SOCKET Listener = INVALID_SOCKET;
            SOCKET Client = INVALID_SOCKET;
            SOCKET Peer = INVALID_SOCKET;
            ~Loopback()
            {
                for (SOCKET socket : { Peer, Client, Listener })
                    if (socket != INVALID_SOCKET) closesocket(socket);
                WSACleanup();
            }
        } sockets;
        sockets.Listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        sockets.Client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (sockets.Listener == INVALID_SOCKET || sockets.Client == INVALID_SOCKET) return false;
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int endpointSize = sizeof(endpoint);
        if (bind(sockets.Listener, reinterpret_cast<sockaddr*>(&endpoint), endpointSize) ||
            listen(sockets.Listener, 1) ||
            getsockname(sockets.Listener, reinterpret_cast<sockaddr*>(&endpoint), &endpointSize) ||
            connect(sockets.Client, reinterpret_cast<sockaddr*>(&endpoint), endpointSize)) return false;
        sockets.Peer = accept(sockets.Listener, nullptr, nullptr);
        if (sockets.Peer == INVALID_SOCKET) return false;

        const auto request = frame(3, RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(7) } }));
        for (uint32_t replyId : { 0u, 7u, 8u })
        {
            const auto reply = frame(4, replyId == 0 ? RapportOpackValue::Map({}) :
                RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(replyId) } }));
            if (reply.empty() || send(sockets.Peer, reinterpret_cast<const char*>(reply.data()),
                static_cast<int>(reply.size()), 0) != static_cast<int>(reply.size())) return false;
            std::vector<uint8_t> received;
            DWORD socketError = 0;
            const HRESULT result = ExchangeNativeCompanionPairSetupSocketFrame(
                sockets.Client, request, 1000, received, socketError);
            if (replyId != 8 && (result != S_OK || received != reply)) return false;
            if (replyId == 8 && (result != HRESULT_FROM_WIN32(ERROR_INVALID_DATA) || !received.empty())) return false;
        }
        return true;
    }
}
