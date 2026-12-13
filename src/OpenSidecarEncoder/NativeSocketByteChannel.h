#pragma once

// winsock2.h before any windows.h (which NcmBulkChannel.h may pull in) so this
// header is safe to include on its own, not only after main.cpp's winsock2 include.
#include <winsock2.h>

#include "NcmBulkChannel.h" // NcmBulkReadResult

#include <cstdint>

namespace OpenSidecar
{
    // A Channel (IsOpen / WriteNtb / ReadTransfer) for RunNativeCompanionPairVerify
    // backed by a connected OS TCP socket, replacing the NCM bulk channel. The
    // "Ntb" bytes here are just the raw application payload the SocketRdlinkRequestLink
    // produced -- there is no NCM wrapping. The socket is owned by the caller and
    // must outlive this channel; this type never creates or closes it.
    class NativeSocketByteChannel
    {
    public:
        explicit NativeSocketByteChannel(SOCKET socket) noexcept : m_Socket(socket) {}

        bool IsOpen() const noexcept { return m_Socket != INVALID_SOCKET; }

        // Send all bytes (the driver produced one application message per call).
        bool WriteNtb(const uint8_t* data, size_t size, DWORD& win32Error)
        {
            win32Error = 0;
            if (m_Socket == INVALID_SOCKET) { win32Error = WSAENOTSOCK; return false; }
            size_t sent = 0;
            while (sent < size)
            {
                const int chunk = static_cast<int>(
                    (size - sent) > 0x10000 ? 0x10000 : (size - sent));
                const int n = ::send(m_Socket,
                    reinterpret_cast<const char*>(data + sent), chunk, 0);
                if (n == SOCKET_ERROR) { win32Error = static_cast<DWORD>(WSAGetLastError()); return false; }
                if (n == 0) { win32Error = WSAECONNRESET; return false; }
                sent += static_cast<size_t>(n);
            }
            return true;
        }

        // One bounded recv. Timeout -> TimedOut (the pump just loops). Peer FIN
        // (recv == 0) -> Completed, empty, ShortPacket=true so the link marks the
        // peer closed. Data -> Completed with the received bytes.
        bool ReadTransfer(DWORD timeoutMs, NcmBulkReadResult& read, DWORD& win32Error)
        {
            win32Error = 0;
            read = NcmBulkReadResult{};
            if (m_Socket == INVALID_SOCKET) { win32Error = WSAENOTSOCK; return false; }

            DWORD rcvTimeout = timeoutMs;
            ::setsockopt(m_Socket, SOL_SOCKET, SO_RCVTIMEO,
                reinterpret_cast<const char*>(&rcvTimeout), sizeof(rcvTimeout));

            char buffer[8192];
            const int n = ::recv(m_Socket, buffer, static_cast<int>(sizeof(buffer)), 0);
            if (n > 0)
            {
                read.Status = NcmBulkReadResult::Outcome::Completed;
                read.Bytes.assign(buffer, buffer + n);
                read.ShortPacket = false;
                return true;
            }
            if (n == 0)
            {
                // Orderly peer close (FIN).
                read.Status = NcmBulkReadResult::Outcome::Completed;
                read.ShortPacket = true;
                return true;
            }
            const int err = WSAGetLastError();
            if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK)
            {
                read.Status = NcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            win32Error = static_cast<DWORD>(err);
            return false;
        }

    private:
        SOCKET m_Socket;
    };
}
