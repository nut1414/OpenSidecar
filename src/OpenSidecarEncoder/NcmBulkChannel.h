#pragma once

#include "NcmNtb16.h"

#include <Windows.h>

#include <cstdint>
#include <vector>

namespace OpenSidecar
{
    // One completed bulk-IN operation over an already configured NCM function.
    // The short-packet bit is part of the NCM framing contract; timeout is a
    // poll result and must not be treated as an empty NTB.
    struct NcmBulkReadResult
    {
        enum class Outcome { Completed, TimedOut } Status = Outcome::Completed;
        std::vector<uint8_t> Bytes;
        bool ShortPacket = false;
        ULONG OperationStatus = 0;
        ULONG UsbStatus = 0;
        ULONG Actual = 0;
    };

    // Transport boundary shared by the diagnostic adapter and a future
    // supported user-mode backend. Implementations own their device handles;
    // protocol pumps borrow this interface for the duration of each call.
    class NcmBulkChannel
    {
    public:
        virtual ~NcmBulkChannel() = default;
        virtual bool IsOpen() const noexcept = 0;
        virtual const NcmNtb16Limits& InputLimits() const noexcept = 0;
        virtual const NcmNtb16Limits& OutputLimits() const noexcept = 0;
        virtual uint16_t NextOutputSequence() const noexcept = 0;
        virtual bool ReadTransfer(DWORD timeoutMs, NcmBulkReadResult& result,
            DWORD& error) = 0;
        virtual bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) = 0;

        static bool CALLBACK WriteNtbCallback(
            const uint8_t* bytes, size_t size, DWORD& error, void* context)
        {
            auto* channel = static_cast<NcmBulkChannel*>(context);
            if (!channel)
            {
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            return channel->WriteNtb(bytes, size, error);
        }
    };
}
