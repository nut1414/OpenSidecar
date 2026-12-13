#pragma once
#include "ConfigPlan.h"
namespace opensidecar::usb {
using uint32_t = unsigned int;
inline uint32_t Le32(const uint8_t* p) {
    return static_cast<uint32_t>(Le16(p)) | (static_cast<uint32_t>(Le16(p + 2)) << 16);
}
// Apple 05ac:12ab accepts SET_NTB_FORMAT but stalls GET_NTB_FORMAT.
// A successful read must still be exact and match; tolerate only a USB STALL
// after the caller has already checked that SET completed successfully.
inline bool AcceptNcmFormatReadback(bool success, uint32_t usbStatus,
                                  uint32_t actual, uint16_t returned, uint16_t expected) {
    return success ? actual == 2 && returned == expected : usbStatus == 0xc0000004u;
}
struct NcmPlan {
    uint16_t format; // 0=NTB16, 1=NTB32
    uint16_t maxFrame; // Ethernet bytes excluding optional FCS
    uint32_t inputSize;
    uint32_t outputSize;
    uint16_t inputDatagrams; // 0 if the 4-byte setup cannot constrain count
    uint16_t outputDatagrams;
    uint16_t outputDivisor;
    uint16_t outputRemainder;
    uint16_t outputAlignment;
    bool formatRequest;
    bool extendedInput;
};
inline bool NcmAlignment(uint16_t divisor, uint16_t remainder, uint16_t alignment) {
    return divisor && remainder < divisor && alignment >= 4 && !(alignment & (alignment - 1));
}
inline bool MakeNcmPlan(const uint8_t* bytes, size_t size, uint8_t capabilities,
                        uint16_t maxSegment, NcmPlan& output) {
    output = {};
    if (!bytes || size != 28 || Le16(bytes) != 28 || !(Le16(bytes + 2) & 1) ||
        Le32(bytes + 4) < 2048 || Le32(bytes + 16) < 2048 || maxSegment < 1514 ||
        !NcmAlignment(Le16(bytes + 8), Le16(bytes + 10), Le16(bytes + 12)) ||
        !NcmAlignment(Le16(bytes + 20), Le16(bytes + 22), Le16(bytes + 24))) return false;
    NcmPlan plan{};
    // The native Sidecar transport currently implements NTB16. It is the
    // mandatory NCM reset format (validated above); do not switch to optional
    // NTB32 merely because the device advertises it.
    plan.formatRequest = false;
    plan.format = 0;
    plan.maxFrame = (capabilities & 8) ? 1514 : maxSegment;
    plan.inputSize = Le32(bytes + 4) < 16384 ? Le32(bytes + 4) : 16384;
    // Reads use whole USB bulk packets; 1024 is the largest bulk packet size.
    plan.inputSize -= plan.inputSize % 1024;
    const uint32_t outputCap = plan.format ? 1024 * 1024 : 65535;
    plan.outputSize = Le32(bytes + 16) < outputCap ? Le32(bytes + 16) : outputCap;
    plan.extendedInput = (capabilities & 32) != 0;
    plan.inputDatagrams = plan.extendedInput ? 16 : 0;
    const auto count = Le16(bytes + 26);
    plan.outputDatagrams = count && count < 256 ? count : 256;
    plan.outputDivisor = Le16(bytes + 20);
    plan.outputRemainder = Le16(bytes + 22);
    plan.outputAlignment = Le16(bytes + 24);
    // The chosen input size must admit one complete Ethernet datagram plus metadata.
    // Incoming alignment can consume almost a full modulus before each region.
    const uint32_t overhead = (plan.format ? 48u : 28u) +
        static_cast<uint32_t>(Le16(bytes + 12) - 1) + Le16(bytes + 8) - 1;
    if (overhead + plan.maxFrame > plan.inputSize) return false;
    const uint32_t outOverhead = (plan.format ? 48u : 28u) +
        static_cast<uint32_t>(plan.outputAlignment - 1) + plan.outputDivisor - 1;
    if (outOverhead + plan.maxFrame > plan.outputSize) return false;
    output = plan;
    return true;
}
}
