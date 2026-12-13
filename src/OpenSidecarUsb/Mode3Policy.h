#pragma once

namespace opensidecar::usb {

// Keep the phase values stable: they are part of DiagnosticReply's user/kernel ABI.
enum class Phase : unsigned long {
    Unavailable,
    Ready,
    AwaitingEnumeration,
    Configured,
    RecoveryRequired
};

constexpr bool CanRequestMode3(Phase phase) noexcept {
    return phase == Phase::Ready;
}

constexpr bool CanConfigure5(Phase phase) noexcept {
    return phase == Phase::Ready;
}

} // namespace opensidecar::usb
