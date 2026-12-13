#pragma once

#include "HidRelayEncryptedTcpStream.h"
#include "NcmIpv6TcpPassiveOpen.h"

#include <optional>

namespace OpenSidecar
{
    // Complete the NCM-side three-way handshake after the authenticated
    // Rapport response has advertised this listener's port. The caller owns
    // bulk I/O and must call tcp.OutputWriteCompleted only after each NTB write.
    template<class Acceptance>
    inline HRESULT ActivateNativeHidRelayTcpStream(
        NcmIpv6TcpPassiveOpen& listener,
        const Acceptance& acceptance,
        std::string_view streamName,
        NcmIpv6TcpDuplexStream& tcp,
        HidRelayEncryptedTcpStream& encrypted)
    {
        if (FAILED(acceptance.Status) || acceptance.LocalTcpPort == 0 ||
            listener.LocalPort() != acceptance.LocalTcpPort ||
            listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established)
            return E_INVALIDARG;

        HRESULT hr = encrypted.Initialize(acceptance.Psk, streamName, false);
        if (FAILED(hr)) return hr;
        if (!listener.TakeAcceptedStream(tcp))
        {
            encrypted.Clear();
            return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        }
        return S_OK;
    }

    template<class Acceptance>
    inline HRESULT ActivateNativeHidRelayTcpStream(
        NcmIpv6TcpPassiveOpen& listener,
        const Acceptance& acceptance,
        std::string_view streamName,
        std::optional<NcmIpv6TcpDuplexStream>& tcp,
        HidRelayEncryptedTcpStream& encrypted)
    {
        if (FAILED(acceptance.Status) || acceptance.LocalTcpPort == 0 || tcp ||
            listener.LocalPort() != acceptance.LocalTcpPort ||
            listener.CurrentState() != Ipv6TcpPassiveOpen::State::Established)
            return E_INVALIDARG;

        HRESULT hr = encrypted.Initialize(acceptance.Psk, streamName, false);
        if (FAILED(hr)) return hr;
        if (!listener.TakeAcceptedStream(tcp))
        {
            encrypted.Clear();
            return HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        }
        return S_OK;
    }

    // Consume one NCM bulk-IN transfer on an accepted type-2 flow. outputNtb
    // may contain the TCP ACK that must be written even when encrypted object
    // authentication fails; callers should close the flow after false.
    inline bool ReadNativeHidRelayTcpStream(
        NcmIpv6TcpDuplexStream& tcp,
        HidRelayEncryptedTcpStream& encrypted,
        const uint8_t* inputNtb,
        size_t inputSize,
        bool shortPacket,
        std::vector<uint8_t>& outputNtb,
        std::vector<HidRelayTcpMessage>& messages)
    {
        messages.clear();
        outputNtb.clear();
        if (!tcp.ReadCompleted(inputNtb, inputSize, shortPacket, outputNtb))
            return false;
        std::vector<uint8_t> tcpBytes;
        tcp.DrainReceived(tcpBytes);
        if (tcpBytes.empty()) return true;
        if (!encrypted.FeedTcpBytes(tcpBytes.data(), tcpBytes.size(), messages))
            return false;
        return true;
    }

    // Invoke the consumer only after AEAD authentication has produced a
    // HidRelayTcpMessage. Keep exceptions inside the transport boundary and
    // erase decrypted bytes as soon as the synchronous consumer returns.
    template<class Handler>
    inline HRESULT DispatchNativeHidRelayTcpMessage(
        HidRelayTcpMessage& message,
        Handler&& handler) noexcept
    {
        HRESULT hr = E_FAIL;
        try { hr = handler(message); }
        catch (...) { hr = E_FAIL; }
        message.Clear();
        return hr;
    }

    // Encrypt one caller-decoded HIDRelay payload and queue its TCP bytes in
    // the accepted NCM flow. The returned NTB must be written before calling
    // tcp.OutputWriteCompleted.
    inline HRESULT QueueNativeHidRelayTcpMessage(
        NcmIpv6TcpDuplexStream& tcp,
        HidRelayEncryptedTcpStream& encrypted,
        uint8_t tag,
        const uint8_t* payload,
        size_t payloadSize,
        std::vector<uint8_t>& outputNtb)
    {
        outputNtb.clear();
        std::vector<uint8_t> tcpBytes;
        HRESULT hr = encrypted.Encrypt(tag, payload, payloadSize, tcpBytes);
        if (SUCCEEDED(hr) && !tcp.Append(tcpBytes.data(), tcpBytes.size(), outputNtb))
        {
            encrypted.Clear(); // The send nonce was spent; this stream cannot safely continue.
            hr = HRESULT_FROM_WIN32(ERROR_INVALID_STATE);
        }
        if (FAILED(hr))
        {
            if (!tcpBytes.empty()) SecureZeroMemory(tcpBytes.data(), tcpBytes.size());
            outputNtb.clear();
        }
        return hr;
    }
}
