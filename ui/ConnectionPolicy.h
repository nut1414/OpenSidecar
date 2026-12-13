#pragma once

#include <cstdint>

namespace sidecar::ui {

// Automatic launch is edge-triggered. Once a runner owns a session it handles
// all retries itself, including USB re-enumeration during mode selection.
class ConnectionPolicy {
public:
    enum class Presence { Unknown, Absent, Present, Ready };

    void Arm() { consumed_ = false; readySince_ = 0; }
    void Suppress() { consumed_ = true; absentSince_ = 0; }
    bool Suppressed() const { return consumed_; }

    bool ShouldStart(uint64_t now, Presence presence, bool enabled, bool busy) {
        if (presence == Presence::Absent) {
            if (!absentSince_) absentSince_ = now;
            if (now - absentSince_ >= 1500) Arm();
        } else {
            absentSince_ = 0;
        }
        if (busy || !enabled || presence != Presence::Ready) {
            readySince_ = 0;
            return false;
        }
        if (consumed_) return false;
        if (!readySince_) readySince_ = now;
        if (now - readySince_ < 1000) return false;
        Suppress();
        return true;
    }

private:
    uint64_t readySince_ = 0, absentSince_ = 0;
    bool consumed_ = false;
};

} // namespace sidecar::ui
