#pragma once
#include "ConfigPlan.h"
namespace opensidecar::usb {
// Same envelope validation in the kernel and portable offline test executable.
inline bool ValidateBulk(bool read, unsigned int version, unsigned int slot,
                         unsigned int length, unsigned int timeoutMs,
                         size_t inputSize, size_t outputSize) {
    if (version != 1 || slot >= 6 || (slot % 2 == 0) != read ||
        length > 1024 * 1024 || timeoutMs < 10 || timeoutMs > 30000 || (read && !length)) return false;
    return inputSize == 16 + (read ? 0 : length) && outputSize == 24 + (read ? length : 0);
}
}
