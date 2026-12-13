#pragma once

#include "ModeOwnerJournal.h"

#include <atomic>

namespace OpenSidecar::ModeOwner
{
    class ModeTopologyObserver;

    // The only operation exposed here is the read-only GET_MODE query. The
    // caller must already own a trusted attachment generation and topology
    // observation. This client never selects a USB configuration or sends
    // SET_MODE3.
    class ModeFilterClient final
    {
    public:
        static bool CaptureGetModeReply(
            const BracketedPreTransitionTopology& topology,
            HANDLE cancellationEvent,
            CapturedGetModeFilterReply& output,
            DWORD& error,
            GetModeBaselineDiagnostics* diagnostics = nullptr) noexcept;

    private:
        friend class ModeTopologyObserver;
        static bool OpenSetMode3Device(HANDLE& output, DWORD& error) noexcept;
        static bool SendSetMode3(HANDLE device,
            SetMode3SendPermit& permit,
            const std::atomic<uint64_t>& attachmentGeneration,
            SetMode3Reply& output, DWORD& error) noexcept;
    };
}
