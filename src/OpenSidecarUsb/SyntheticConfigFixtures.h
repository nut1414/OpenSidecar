#pragma once

#include "ConfigPlan.h"

namespace opensidecar::usb::test {

// Hand-authored USB descriptor bytes for offline parser coverage. These are
// synthetic examples, not copied from an iPad capture and not evidence of a
// particular device's descriptors.
inline constexpr uint8_t kSyntheticConfig5[] = {
    // Configuration header: 209 bytes, six interfaces, value 5, 500 mA.
    9, 2, 0xd1, 0x00, 6, 5, 0, 0x80, 0xfa,

    // Interface 0: PTP still-image function, alternate zero and three endpoints.
    9, 4, 0, 0, 3, 6, 1, 1, 0,
    7, 5, 0x85, 2, 0x00, 0x02, 0,
    7, 5, 0x05, 2, 0x00, 0x02, 0,
    7, 5, 0x86, 3, 0x10, 0x00, 11,

    // Interface 1: vendor-specific usbmux-style bulk function.
    9, 4, 1, 0, 2, 0xff, 0xfe, 2, 0,
    7, 5, 0x81, 2, 0x00, 0x02, 0,
    7, 5, 0x01, 2, 0x00, 0x02, 0,

    // Interface 2: CDC-NCM control function 2, Union slave 3, notification IN.
    9, 4, 2, 0, 1, 2, 0x0d, 0, 0,
    5, 0x24, 0x00, 0x10, 0x01,
    5, 0x24, 6, 2, 3,
    6, 0x24, 0x1a, 0x00, 0x01, 0x3b,
    13, 0x24, 0x0f, 0, 0, 0, 0, 0, 0x8e, 0x3e, 0, 0, 0,
    7, 5, 0x83, 3, 0x10, 0x00, 11,

    // Interface 3: NCM data function 2, inactive alt 0 and bulk alt 1.
    9, 4, 3, 0, 0, 0x0a, 0, 1, 0,
    9, 4, 3, 1, 2, 0x0a, 0, 1, 0,
    7, 5, 0x82, 2, 0x00, 0x02, 0,
    7, 5, 0x02, 2, 0x00, 0x02, 0,

    // Interface 4: CDC-NCM control function 4, Union slave 5.
    9, 4, 4, 0, 0, 2, 0x0d, 0, 0,
    5, 0x24, 0x00, 0x10, 0x01,
    5, 0x24, 6, 4, 5,
    6, 0x24, 0x1a, 0x00, 0x01, 0x3b,
    13, 0x24, 0x0f, 0, 0, 0, 0, 0, 0x8e, 0x3e, 0, 0, 0,

    // Interface 5: NCM data function 4, inactive alt 0 and bulk alt 1.
    9, 4, 5, 0, 0, 0x0a, 0, 1, 0,
    9, 4, 5, 1, 2, 0x0a, 0, 1, 0,
    7, 5, 0x84, 2, 0x00, 0x02, 0,
    7, 5, 0x04, 2, 0x00, 0x02, 0,
};

// A separate, generic one-interface configuration at value 1. It represents
// only the initial-mode test condition: a valid non-5 configuration must not
// be accepted by the config-5 plan parser.
inline constexpr uint8_t kSyntheticInitialConfig1[] = {
    9, 2, 32, 0, 1, 1, 0, 0x80, 0x32,
    9, 4, 0, 0, 2, 0xff, 0, 0, 0,
    7, 5, 0x81, 2, 0x00, 0x02, 0,
    7, 5, 0x01, 2, 0x00, 0x02, 0,
};

} // namespace opensidecar::usb::test
