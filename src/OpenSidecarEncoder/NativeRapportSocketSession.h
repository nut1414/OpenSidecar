#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>

#include "RapportAead.h"
#include "RapportFraming.h"
#include "RapportOpack.h"

#include <algorithm>
#include <array>
#include <string_view>
#include <vector>

namespace OpenSidecar
{
    struct NativeRapportSocketRequestReport
    {
        enum class Result { ResponseReceived, TimedOut, IoFailure, ProtocolFailure }
            Status = Result::ProtocolFailure;
        HRESULT Error = E_UNEXPECTED;
        DWORD SocketError = ERROR_SUCCESS;
        uint32_t Xid = 0;
        RapportOpackValue Response;
    };

    struct NativeRapportSocketPendingRequest
    {
        RapportRequestEnvelope Envelope;
        uint8_t FrameTag = 0;
    };

    struct NativeRapportSocketPendingEvent
    {
        RapportEventEnvelope Envelope;
        uint8_t FrameTag = 0;
    };

    // Serial authenticated Rapport request layer over the TCP socket retained
    // by Pair-Verify. The caller owns the socket. Any I/O or protocol failure
    // retires this session because an AEAD nonce or XID may already be spent.
    class NativeRapportSocketSession final
    {
    public:
        NativeRapportSocketSession() = default;
        ~NativeRapportSocketSession() { Clear(); }
        NativeRapportSocketSession(const NativeRapportSocketSession&) = delete;
        NativeRapportSocketSession& operator=(const NativeRapportSocketSession&) = delete;

        HRESULT Initialize(SOCKET socket, const uint8_t* sendKey, const uint8_t* receiveKey,
            const std::array<uint8_t, 64>* systemInfoIdentityProof = nullptr,
            uint32_t lastXid = 0)
        {
            if (m_Initialized || socket == INVALID_SOCKET || !sendKey || !receiveKey)
                return E_INVALIDARG;
            const HRESULT hr = m_Stream.Initialize(sendKey, receiveKey, RapportAeadKeySize);
            if (FAILED(hr)) return hr;
            m_Socket = socket;
            m_LastXid = lastXid;
            if (systemInfoIdentityProof)
            {
                m_SystemInfoIdentityProof = *systemInfoIdentityProof;
                m_HasSystemInfoIdentityProof = true;
            }
            m_Initialized = true;
            return S_OK;
        }

        NativeRapportSocketRequestReport Request(std::string_view requestId,
            const RapportOpackValue& body, bool bluetoothHighPriority,
            DWORD budgetMs)
        {
            NativeRapportSocketRequestReport report{};
            if (!m_Initialized || m_Failed || requestId.empty() ||
                requestId.find('\0') != std::string_view::npos ||
                body.Kind != RapportOpackValue::Type::Dictionary ||
                (budgetMs < 5000 || budgetMs > 300000))
            {
                report.Error = E_INVALIDARG;
                return report;
            }

            RapportOpackValue requestBody;
            try { requestBody = body; }
            catch (...) { report.Error = E_OUTOFMEMORY; return report; }
            if (requestId == "_systemInfo")
            {
                if (!m_HasSystemInfoIdentityProof ||
                    std::any_of(requestBody.Dictionary.begin(), requestBody.Dictionary.end(),
                        [](const auto& item) { return item.first == "_sigRP"; }))
                {
                    report.Error = E_ACCESSDENIED;
                    return report;
                }
                try
                {
                    requestBody.Dictionary.emplace_back("_sigRP",
                        RapportOpackValue::Data(std::vector<uint8_t>(
                            m_SystemInfoIdentityProof.begin(), m_SystemInfoIdentityProof.end())));
                }
                catch (...) { report.Error = E_OUTOFMEMORY; return report; }
            }

            report.Xid = NextRapportXid(m_LastXid);
            std::vector<uint8_t> plaintext;
            std::vector<uint8_t> frame;
            HRESULT hr = EncodeRapportRequestEnvelope(report.Xid, requestId,
                requestBody, bluetoothHighPriority, plaintext);
            if (SUCCEEDED(hr)) hr = m_Stream.EncryptFrame(
                bluetoothHighPriority ? 0x0C : 0x08,
                plaintext.data(), plaintext.size(), frame);
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            if (FAILED(hr)) return Fail(report, hr);

            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            const bool sent = SendAll(frame, deadline, report.SocketError);
            if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
            if (!sent) return FailIo(report, deadline);

            for (unsigned messageIndex = 0; messageIndex < 16; ++messageIndex)
            {
                RapportOpackValue envelope;
                uint8_t messageType = 0, responseTag = 0;
                uint32_t responseXid = 0;
                hr = ReceiveEnvelope(deadline, report.SocketError, responseTag, envelope);
                if (FAILED(hr))
                {
                    if (report.SocketError == ERROR_INVALID_DATA ||
                        report.SocketError == ERROR_NOT_ENOUGH_MEMORY ||
                        report.SocketError == ERROR_INVALID_PARAMETER)
                        return Fail(report, hr);
                    return FailIo(report, deadline);
                }
                hr = ReadRapportEnvelopeType(envelope, messageType);
                if (SUCCEEDED(hr) && messageType == RapportEnvelopeEventType)
                {
                    RapportEventEnvelope event;
                    if (m_PendingEvents.size() >= 16 ||
                        FAILED(ReadRapportEventEnvelope(envelope, event)))
                        return Fail(report, HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
                    try { m_PendingEvents.push_back({ std::move(event), responseTag }); }
                    catch (...) { return Fail(report, E_OUTOFMEMORY); }
                    continue;
                }
                if (SUCCEEDED(hr)) hr = ReadRapportEnvelopeXid(envelope, responseXid);
                if (FAILED(hr) || responseXid == 0)
                    return Fail(report, FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
                if (messageType == RapportEnvelopeRequestType)
                {
                    RapportRequestEnvelope request;
                    if (m_PendingRequests.size() >= 16 || m_UnansweredRequests.size() >= 16 ||
                        FAILED(ReadRapportRequestEnvelope(envelope, request)) ||
                        std::any_of(m_UnansweredRequests.begin(), m_UnansweredRequests.end(),
                            [&](const auto& pending) { return pending.Envelope.Xid == request.Xid; }))
                        return Fail(report, HRESULT_FROM_WIN32(ERROR_INVALID_DATA));
                    try { m_PendingRequests.push_back({ std::move(request), responseTag }); }
                    catch (...) { return Fail(report, E_OUTOFMEMORY); }
                    try { m_UnansweredRequests.push_back(m_PendingRequests.back()); }
                    catch (...) { return Fail(report, E_OUTOFMEMORY); }
                    continue;
                }
                bool rejected = false;
                if (messageType != RapportEnvelopeResponseType || responseXid != report.Xid ||
                    FAILED(ReadRapportResponseError(envelope, rejected)) || rejected)
                    return Fail(report, rejected ? E_ACCESSDENIED : HRESULT_FROM_WIN32(ERROR_INVALID_DATA));

                m_LastXid = report.Xid;
                report.Response = std::move(envelope);
                report.Status = NativeRapportSocketRequestReport::Result::ResponseReceived;
                report.Error = S_OK;
                return report;
            }
            return Fail(report, HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW));
        }

        HRESULT TakePendingRequest(NativeRapportSocketPendingRequest& request)
        {
            request = {};
            if (!m_Initialized || m_Failed || m_PendingRequests.empty()) return S_FALSE;
            request = std::move(m_PendingRequests.front());
            m_PendingRequests.erase(m_PendingRequests.begin());
            return S_OK;
        }

        size_t PendingEventCount() const noexcept { return m_PendingEvents.size(); }
        const std::vector<NativeRapportSocketPendingEvent>& PendingRapportEvents() const noexcept
        { return m_PendingEvents; }

        HRESULT TakePendingEvent(NativeRapportSocketPendingEvent& event)
        {
            event = {};
            if (!m_Initialized || m_Failed || m_PendingEvents.empty()) return S_FALSE;
            event = std::move(m_PendingEvents.front());
            m_PendingEvents.erase(m_PendingEvents.begin());
            return S_OK;
        }

        HRESULT WaitForRequest(DWORD budgetMs, NativeRapportSocketPendingRequest& request)
        {
            request = {};
            if (!m_Initialized || m_Failed || budgetMs < 500 || budgetMs > 300000)
                return E_INVALIDARG;
            if (!m_PendingRequests.empty()) return TakePendingRequest(request);
            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            for (unsigned messageIndex = 0; messageIndex < 16; ++messageIndex)
            {
                RapportOpackValue envelope;
                uint8_t tag = 0, messageType = 0;
                DWORD socketError = ERROR_SUCCESS;
                HRESULT hr = ReceiveEnvelope(deadline, socketError, tag, envelope);
                if (FAILED(hr))
                {
                    m_Failed = true;
                    m_Stream.Clear();
                    return socketError == ERROR_INVALID_DATA || socketError == ERROR_NOT_ENOUGH_MEMORY ||
                        socketError == ERROR_INVALID_PARAMETER ? hr :
                        socketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                        : HRESULT_FROM_WIN32(socketError);
                }
                if (FAILED(ReadRapportEnvelopeType(envelope, messageType)))
                {
                    m_Failed = true;
                    m_Stream.Clear();
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                if (messageType == RapportEnvelopeEventType)
                {
                    RapportEventEnvelope event;
                    if (m_PendingEvents.size() >= 16 ||
                        FAILED(ReadRapportEventEnvelope(envelope, event)))
                    {
                        m_Failed = true;
                        m_Stream.Clear();
                        return HRESULT_FROM_WIN32(m_PendingEvents.size() >= 16
                            ? ERROR_BUFFER_OVERFLOW : ERROR_INVALID_DATA);
                    }
                    try { m_PendingEvents.push_back({ std::move(event), tag }); }
                    catch (...) { m_Failed = true; m_Stream.Clear(); return E_OUTOFMEMORY; }
                    continue;
                }
                uint32_t xid = 0;
                if (messageType != RapportEnvelopeRequestType ||
                    FAILED(ReadRapportEnvelopeXid(envelope, xid)) || xid == 0)
                {
                    m_Failed = true;
                    m_Stream.Clear();
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                if (m_PendingRequests.size() >= 16 || m_UnansweredRequests.size() >= 16)
                {
                    m_Failed = true;
                    m_Stream.Clear();
                    return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
                }
                RapportRequestEnvelope parsed;
                if (FAILED(ReadRapportRequestEnvelope(envelope, parsed)) ||
                    std::any_of(m_UnansweredRequests.begin(), m_UnansweredRequests.end(),
                        [&](const auto& pending) { return pending.Envelope.Xid == parsed.Xid; }))
                {
                    m_Failed = true;
                    m_Stream.Clear();
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                try { m_PendingRequests.push_back({ parsed, tag }); }
                catch (...) { m_Failed = true; m_Stream.Clear(); return E_OUTOFMEMORY; }
                try { m_UnansweredRequests.push_back(m_PendingRequests.back()); }
                catch (...) { m_Failed = true; m_Stream.Clear(); return E_OUTOFMEMORY; }
                return TakePendingRequest(request);
            }
            m_Failed = true;
            m_Stream.Clear();
            return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
        }

        HRESULT SendResponse(const NativeRapportSocketPendingRequest& request,
            const RapportOpackValue& body, DWORD budgetMs)
        {
            if (!m_Initialized || m_Failed || request.Envelope.Xid == 0 ||
                request.Envelope.RequestId.empty() || body.Kind != RapportOpackValue::Type::Dictionary ||
                (request.FrameTag != 0x08 && request.FrameTag != 0x0C) ||
                budgetMs < 500 || budgetMs > 300000) return E_INVALIDARG;
            const auto pending = std::find_if(m_UnansweredRequests.begin(), m_UnansweredRequests.end(),
                [&](const auto& item) { return item.Envelope.Xid == request.Envelope.Xid &&
                    item.Envelope.RequestId == request.Envelope.RequestId &&
                    item.FrameTag == request.FrameTag; });
            if (pending == m_UnansweredRequests.end()) return E_ACCESSDENIED;
            std::vector<uint8_t> plaintext, frame;
            HRESULT hr = EncodeRapportResponseEnvelope(request.Envelope.Xid, body, plaintext);
            if (SUCCEEDED(hr)) hr = m_Stream.EncryptFrame(request.FrameTag,
                plaintext.data(), plaintext.size(), frame);
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            if (FAILED(hr))
            {
                m_Failed = true;
                m_Stream.Clear();
                return hr;
            }
            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            DWORD socketError = ERROR_SUCCESS;
            const bool sent = SendAll(frame, deadline, socketError);
            if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
            if (!sent)
            {
                m_Failed = true;
                m_Stream.Clear();
                return socketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                    : HRESULT_FROM_WIN32(socketError);
            }
            const auto queued = std::find_if(m_PendingRequests.begin(), m_PendingRequests.end(),
                [&](const auto& item) { return item.Envelope.Xid == request.Envelope.Xid &&
                    item.Envelope.RequestId == request.Envelope.RequestId &&
                    item.FrameTag == request.FrameTag; });
            if (queued != m_PendingRequests.end()) m_PendingRequests.erase(queued);
            m_UnansweredRequests.erase(pending);
            return S_OK;
        }

        // Send one authenticated one-way event on this serial Rapport socket.
        // Each event carries a per-connection monotonic XID (the macOS Rapport
        // event envelope always includes _x) and no response, and consumes the
        // same AEAD send nonce sequence as requests and responses. Callers must
        // serialize this with Request, SendResponse and WaitForRequest.
        HRESULT SendEvent(std::string_view eventId, const RapportOpackValue& body,
            uint8_t frameTag, DWORD budgetMs)
        {
            if (!m_Initialized || m_Failed || eventId.empty() ||
                (frameTag != 0x08 && frameTag != 0x0C) ||
                (body.Kind != RapportOpackValue::Type::Dictionary &&
                    body.Kind != RapportOpackValue::Type::IntegerDictionary) ||
                !m_UnansweredRequests.empty() || !m_PendingRequests.empty() ||
                budgetMs < 500 || budgetMs > 300000)
                return E_INVALIDARG;

            const uint32_t eventXid = NextRapportXid(m_LastXid);
            std::vector<uint8_t> plaintext, frame;
            HRESULT hr = EncodeRapportEventEnvelope(eventXid, eventId, body, plaintext);
            if (FAILED(hr)) return hr;
            m_LastXid = eventXid;
            m_OutgoingEventXid = eventXid;

            // EncryptFrame advances the nonce on every attempted call. Once
            // attempted, any failure retires the session to prevent reuse or
            // desynchronization of the authenticated stream.
            hr = m_Stream.EncryptFrame(frameTag, plaintext.data(), plaintext.size(), frame);
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            if (FAILED(hr) || frame.empty())
            {
                if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
                Retire();
                return FAILED(hr) ? hr : E_UNEXPECTED;
            }

            const ULONGLONG deadline = GetTickCount64() + budgetMs;
            DWORD socketError = ERROR_SUCCESS;
            const bool sent = SendAll(frame, deadline, socketError);
            SecureZeroMemory(frame.data(), frame.size());
            if (!sent)
            {
                Retire();
                return HRESULT_FROM_WIN32(socketError == ERROR_SUCCESS
                    ? ERROR_TIMEOUT : socketError);
            }
            return S_OK;
        }

        bool IsUsable() const noexcept { return m_Initialized && !m_Failed; }
        uint32_t LastXid() const noexcept { return m_LastXid; }

    private:
        void Retire() noexcept
        {
            m_Failed = true;
            m_Stream.Clear();
            SecureZeroMemory(m_SystemInfoIdentityProof.data(), m_SystemInfoIdentityProof.size());
            m_HasSystemInfoIdentityProof = false;
            m_PendingEvents.clear();
        }

        void Clear() noexcept
        {
            m_Stream.Clear();
            SecureZeroMemory(m_SystemInfoIdentityProof.data(), m_SystemInfoIdentityProof.size());
            m_SystemInfoIdentityProof = {};
            m_HasSystemInfoIdentityProof = false;
            m_PendingRequests.clear();
            m_PendingEvents.clear();
            m_UnansweredRequests.clear();
            m_Socket = INVALID_SOCKET;
            m_LastXid = 0;
            m_Initialized = false;
            m_Failed = false;
        }

        static bool WaitForSocket(SOCKET socket, bool writable, ULONGLONG deadline,
            DWORD& socketError)
        {
            while (GetTickCount64() < deadline)
            {
                const ULONGLONG now = GetTickCount64();
                if (now >= deadline) return false;
                const DWORD remaining = static_cast<DWORD>(
                    std::min<ULONGLONG>(deadline - now, 250));
                fd_set ready{};
                FD_ZERO(&ready);
                FD_SET(socket, &ready);
                timeval timeout{ static_cast<long>(remaining / 1000),
                    static_cast<long>((remaining % 1000) * 1000) };
                const int selected = writable
                    ? select(0, nullptr, &ready, nullptr, &timeout)
                    : select(0, &ready, nullptr, nullptr, &timeout);
                if (selected > 0) return true;
                if (selected == SOCKET_ERROR)
                {
                    socketError = WSAGetLastError();
                    return false;
                }
            }
            return false;
        }

        bool SendAll(const std::vector<uint8_t>& bytes, ULONGLONG deadline,
            DWORD& socketError) const
        {
            size_t offset = 0;
            while (offset < bytes.size())
            {
                if (!WaitForSocket(m_Socket, true, deadline, socketError)) return false;
                const int sent = send(m_Socket,
                    reinterpret_cast<const char*>(bytes.data() + offset),
                    static_cast<int>(bytes.size() - offset), 0);
                if (sent == SOCKET_ERROR)
                {
                    socketError = WSAGetLastError();
                    if (socketError == WSAEINTR || socketError == WSAEWOULDBLOCK) continue;
                    return false;
                }
                if (sent == 0) { socketError = WSAECONNRESET; return false; }
                offset += static_cast<size_t>(sent);
            }
            return true;
        }

        bool ReceiveExact(uint8_t* output, size_t size, ULONGLONG deadline,
            DWORD& socketError) const
        {
            size_t offset = 0;
            while (offset < size)
            {
                if (!WaitForSocket(m_Socket, false, deadline, socketError)) return false;
                const int received = recv(m_Socket,
                    reinterpret_cast<char*>(output + offset),
                    static_cast<int>(size - offset), 0);
                if (received == SOCKET_ERROR)
                {
                    socketError = WSAGetLastError();
                    if (socketError == WSAEINTR || socketError == WSAEWOULDBLOCK) continue;
                    return false;
                }
                if (received == 0) { socketError = WSAECONNRESET; return false; }
                offset += static_cast<size_t>(received);
            }
            return true;
        }

        bool ReceiveOneFrame(std::vector<uint8_t>& frame, ULONGLONG deadline,
            DWORD& socketError) const
        {
            frame.clear();
            std::array<uint8_t, RapportFrameHeaderSize> header{};
            if (!ReceiveExact(header.data(), header.size(), deadline, socketError)) return false;
            uint8_t tag = 0;
            uint32_t bodySize = 0;
            if (!DecodeRapportFrameHeader(header.data(), header.size(), tag, bodySize) ||
                (tag != 0x08 && tag != 0x0C) || bodySize < RapportAeadTagSize ||
                bodySize > RapportOpackMaximumSize + RapportAeadTagSize)
            {
                socketError = ERROR_INVALID_DATA;
                return false;
            }
            try
            {
                frame.assign(header.begin(), header.end());
                frame.resize(header.size() + bodySize);
            }
            catch (...)
            {
                frame.clear();
                socketError = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            return ReceiveExact(frame.data() + header.size(), bodySize, deadline, socketError);
        }

        HRESULT ReceiveEnvelope(ULONGLONG deadline, DWORD& socketError,
            uint8_t& tag, RapportOpackValue& envelope)
        {
            tag = 0;
            envelope = {};
            std::vector<uint8_t> frame, plaintext;
            if (!ReceiveOneFrame(frame, deadline, socketError))
                return socketError == ERROR_INVALID_DATA || socketError == ERROR_NOT_ENOUGH_MEMORY
                    ? HRESULT_FROM_WIN32(socketError)
                    : socketError == ERROR_SUCCESS ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                    : HRESULT_FROM_WIN32(socketError);
            HRESULT hr = m_Stream.DecryptFrame(frame.data(), frame.size(), tag, plaintext);
            if (!frame.empty()) SecureZeroMemory(frame.data(), frame.size());
            if (SUCCEEDED(hr)) hr = DecodeRapportOpack(plaintext.data(), plaintext.size(), envelope);
            if (!plaintext.empty()) SecureZeroMemory(plaintext.data(), plaintext.size());
            if (FAILED(hr)) socketError = ERROR_INVALID_DATA;
            return hr;
        }

        NativeRapportSocketRequestReport Fail(NativeRapportSocketRequestReport& report,
            HRESULT error)
        {
            m_Failed = true;
            m_Stream.Clear();
            SecureZeroMemory(m_SystemInfoIdentityProof.data(), m_SystemInfoIdentityProof.size());
            m_HasSystemInfoIdentityProof = false;
            m_PendingEvents.clear();
            report.Status = NativeRapportSocketRequestReport::Result::ProtocolFailure;
            report.Error = error;
            report.Response = {};
            return report;
        }

        NativeRapportSocketRequestReport FailIo(NativeRapportSocketRequestReport& report,
            ULONGLONG deadline)
        {
            if (report.SocketError == ERROR_SUCCESS && GetTickCount64() >= deadline)
            {
                report.Status = NativeRapportSocketRequestReport::Result::TimedOut;
                report.Error = HRESULT_FROM_WIN32(ERROR_TIMEOUT);
            }
            else
            {
                report.Status = NativeRapportSocketRequestReport::Result::IoFailure;
                report.Error = report.SocketError == ERROR_SUCCESS
                    ? HRESULT_FROM_WIN32(ERROR_TIMEOUT)
                    : HRESULT_FROM_WIN32(report.SocketError);
            }
            m_Failed = true;
            m_Stream.Clear();
            SecureZeroMemory(m_SystemInfoIdentityProof.data(), m_SystemInfoIdentityProof.size());
            m_HasSystemInfoIdentityProof = false;
            m_PendingEvents.clear();
            return report;
        }

        RapportAeadStream m_Stream;
        std::array<uint8_t, 64> m_SystemInfoIdentityProof{};
        std::vector<NativeRapportSocketPendingRequest> m_PendingRequests;
        std::vector<NativeRapportSocketPendingEvent> m_PendingEvents;
        std::vector<NativeRapportSocketPendingRequest> m_UnansweredRequests;
        SOCKET m_Socket = INVALID_SOCKET;
        uint32_t m_LastXid = 0;
        uint32_t m_OutgoingEventXid = 0;
        bool m_HasSystemInfoIdentityProof = false;
        bool m_Initialized = false;
        bool m_Failed = false;
    };
}
