#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string_view>
#include <vector>
#include "ConfigPlan.h"
#include "NcmPlan.h"
#include "BulkPlan.h"
#include "Mode3Policy.h"
#include "SyntheticConfigFixtures.h"
using namespace opensidecar::usb;
using Bytes = std::vector<uint8_t>;
static size_t tests = 0;
static void Check(bool ok, const char* message) {
    ++tests;
    if (!ok) throw std::runtime_error(message);
}
static Bytes Load(const char* path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) throw std::runtime_error("Cannot open fixture");
    return Bytes(std::istreambuf_iterator<char>(file), {});
}
int main(int argc, char** argv) {
    try {
        Check(CanRequestMode3(Phase::Ready), "Mode3 is allowed only from Ready");
        Check(!CanRequestMode3(Phase::Unavailable), "Mode3 rejects unavailable device");
        Check(!CanRequestMode3(Phase::AwaitingEnumeration), "Mode3 rejects repeated request");
        Check(!CanRequestMode3(Phase::Configured), "Mode3 rejects configured device");
        Check(!CanRequestMode3(Phase::RecoveryRequired), "Mode3 rejects recovery-required device");
        Check(CanConfigure5(Phase::Ready), "Config5 starts only from Ready");
        Check(!CanConfigure5(Phase::Unavailable), "Config5 rejects unavailable device");
        Check(!CanConfigure5(Phase::AwaitingEnumeration), "Config5 rejects pending enumeration");
        Check(!CanConfigure5(Phase::Configured), "Config5 rejects duplicate selection");
        Check(!CanConfigure5(Phase::RecoveryRequired), "Config5 rejects recovery-required device");
        const bool synthetic = argc == 2 && std::string_view(argv[1]) == "--synthetic";
        if (!synthetic && argc != 3)
            throw std::runtime_error("Expected --synthetic or mode-3 and initial-mode capture paths");
        ConfigPlan plan{};
        Check(!ParseConfig5(nullptr, 0, plan), "Null must fail");
        Bytes capture, config;
        if (synthetic) {
            config.assign(std::begin(test::kSyntheticConfig5), std::end(test::kSyntheticConfig5));
        } else {
            capture = Load(argv[1]);
            for (size_t pos = 0; pos + 2 <= capture.size();) {
                const size_t len = capture[pos];
                Check(len >= 2 && len <= capture.size() - pos, "Fixture descriptor boundary");
                if (capture[pos + 1] == 2) {
                    Check(len >= 9, "Fixture config header");
                    const size_t total = Le16(capture.data() + pos + 2);
                    Check(total >= 9 && total <= capture.size() - pos, "Fixture config total");
                    if (capture[pos + 5] == 5)
                        config.assign(capture.begin() + pos, capture.begin() + pos + total);
                    pos += total;
                } else pos += len;
            }
        }
        Check(!config.empty(), "Mode-3 fixture needs config 5");
        Check(ParseConfig5(config.data(), config.size(), plan), "Config 5 fixture must pass");
        Check(plan.alternate[3] == 1 && plan.alternate[5] == 1, "Both NCM data alternate settings");
        Check(plan.alternate[1] == 0, "usbmux alternate zero");
        for (size_t pair = 0; pair < 3; ++pair) {
            Check((plan.bulkAddresses[2 * pair] & 0x80) != 0 &&
                  (plan.bulkAddresses[2 * pair + 1] & 0x80) == 0,
                  "Descriptor plan retains IN/OUT direction");
        }
        for (size_t f = 0; f < 2; ++f) {
            const auto offset = plan.inactiveDataOffsets[f];
            Check(config[offset + 2] == (f == 0 ? 3 : 5) && config[offset + 3] == 0 &&
                config[offset + 4] == 0, "Both inactive NCM data settings have no endpoints");
            Check(plan.ncmCapabilities[f] == 0x3b && plan.maxSegment[f] == 16014,
                "NCM fixture capabilities and segment size");
        }
        for (size_t size = 0; size < config.size(); ++size)
            Check(!ParseConfig5(config.data(), size, plan), "Every truncation must fail");
        auto bad = config; bad[5] = 1;
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Wrong configuration value");
        bad = config; bad[4] = 5;
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Missing interface count");
        bad = config; bad.push_back(0);
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Trailing byte must fail");
        bad = config;
        const Bytes unexpectedPtpAlternate = {9, 4, 0, 1, 0, 6, 1, 1, 0};
        bad.insert(bad.end(), unexpectedPtpAlternate.begin(), unexpectedPtpAlternate.end());
        const auto badLength = static_cast<uint16_t>(bad.size());
        bad[2] = static_cast<uint8_t>(badLength & 0xff);
        bad[3] = static_cast<uint8_t>(badLength >> 8);
        Check(!ParseConfig5(bad.data(), bad.size(), plan),
            "Unreviewed PTP alternate setting must be rejected");
        ConfigPlan good{};
        Check(ParseConfig5(config.data(), config.size(), good), "Reparse for offsets");
        bad = config; bad[good.inactiveDataOffsets[0] + 4] = 1;
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Inactive NCM cannot contain endpoints");
        bad = config; bad[good.interfaceOffsets[5] + 2] = 3;
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Duplicate selected interface");
        bad = config; bad[good.interfaceOffsets[5] + 3] = 0;
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "NCM alternate 1 required");
        bool checkedUnion = false, checkedEndpoint = false;
        unsigned int currentInterface = 255;
        for (size_t pos = 9; pos < config.size(); pos += config[pos]) {
            if (config[pos + 1] == 4) currentInterface = config[pos + 2];
            bad = config; bad[pos] = 0;
            Check(!ParseConfig5(bad.data(), bad.size(), plan), "Zero descriptor length");
            if (config[pos + 1] == 0x24 && config[pos + 2] == 6) {
                bad = config; bad[pos + 4] = 0;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Wrong CDC Union subordinate");
                checkedUnion = true;
            }
            if (config[pos + 1] == 0x24 && config[pos + 2] == 0x1a) {
                bad = config; bad[pos + 3] = 1;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Unsupported NCM version");
                bad = config; bad[pos + 2] = 0x7f;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Missing NCM capabilities");
            }
            if (config[pos + 1] == 0x24 && config[pos + 2] == 0x0f) {
                bad = config; bad[pos + 8] = 0; bad[pos + 9] = 0;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Invalid Ethernet segment maximum");
            }
            if (config[pos + 1] == 5 && currentInterface == 5 && (config[pos + 2] & 0x80)) {
                Check(good.bulkAddresses[4] == config[pos + 2], "NCM IN plan matches capture");
                bad = config; bad[pos + 2] = good.bulkAddresses[2];
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Duplicate NCM endpoint address");
                bad = config; bad[pos + 2] = 0x0f;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "Two OUT endpoints cannot replace IN/OUT pair");
                bad = config; bad[pos + 3] = 3;
                Check(!ParseConfig5(bad.data(), bad.size(), plan), "NCM needs bulk endpoint");
                checkedEndpoint = true;
            }
        }
        Check(checkedUnion && checkedEndpoint, "Mutation tests used actual NCM descriptors");
        // An unselected alternate must also reject more than 255 endpoints.
        Bytes overflow = {9, 4, 2, 2, 255, 2, 0x0d, 0, 0};
        for (size_t i = 0; i < 511; ++i) {
            const Bytes ep = {7, 5, 0x81, 2, 64, 0, 0};
            overflow.insert(overflow.end(), ep.begin(), ep.end());
        }
        bad = config;
        bad.insert(bad.begin() + good.interfaceOffsets[3], overflow.begin(), overflow.end());
        bad[2] = static_cast<uint8_t>(bad.size() & 255);
        bad[3] = static_cast<uint8_t>(bad.size() >> 8);
        Check(!ParseConfig5(bad.data(), bad.size(), plan), "Endpoint count must not wrap");
        if (synthetic) {
            capture.assign(std::begin(test::kSyntheticInitialConfig1),
                std::end(test::kSyntheticInitialConfig1));
        } else {
            capture = Load(argv[2]);
        }
        for (size_t pos = 0; pos + 2 <= capture.size();) {
            const size_t len = capture[pos];
            Check(len >= 2 && len <= capture.size() - pos, "Initial fixture descriptor boundary");
            if (capture[pos + 1] == 2) {
                const size_t total = Le16(capture.data() + pos + 2);
                Check(total >= 9 && total <= capture.size() - pos, "Initial config total");
                Check(!ParseConfig5(capture.data() + pos, total, plan), "Initial config must be rejected");
                pos += total;
            } else pos += len;
        }
        const Bytes parameters = {28,0,3,0, 0,0,2,0, 4,0,0,0,4,0,0,0,
                                  0,0,2,0, 8,0,2,0,8,0,0,0};
        Check(AcceptNcmFormatReadback(true, 0, 2, 1, 1), "Matching format readback accepted");
        Check(!AcceptNcmFormatReadback(true, 0, 2, 0, 1), "Wrong format readback rejected");
        Check(!AcceptNcmFormatReadback(true, 0, 1, 1, 1), "Short format readback rejected");
        Check(AcceptNcmFormatReadback(false, 0xc0000004u, 0, 0, 1), "Measured GET-format STALL accepted after successful SET");
        Check(!AcceptNcmFormatReadback(false, 0xc0000005u, 0, 0, 1), "Non-STALL USB error remains terminal");
        Check(!AcceptNcmFormatReadback(false, 0, 0, 0, 1), "Host failure without USB STALL remains terminal");
        NcmPlan setup{};
        Check(MakeNcmPlan(parameters.data(), parameters.size(), 0x3b, 16014, setup), "Measured capability plan");
        Check(!setup.formatRequest && setup.format == 0 && setup.extendedInput &&
            setup.inputSize == 16384 && setup.inputDatagrams == 16 &&
            setup.outputSize == 65535 && setup.outputDatagrams == 256 && setup.maxFrame == 1514 &&
            setup.outputDivisor == 8 && setup.outputRemainder == 2 && setup.outputAlignment == 8,
            "NTB16 remains selected when NTB32 is also advertised");
        auto raw = parameters; raw[2] = 1;
        Check(MakeNcmPlan(raw.data(), raw.size(), 0, 1514, setup), "NTB16-only legacy setup");
        Check(!setup.formatRequest && setup.format == 0 && !setup.extendedInput &&
            setup.inputDatagrams == 0 && setup.outputSize == 65535, "No forbidden format request for NTB16-only function");
        raw = parameters; raw[2] = 0xff; raw[3] = 0xff; raw[14] = 0xff; raw[15] = 0xff;
        Check(MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup), "Reserved parameter flags ignored");
        for (size_t size = 0; size < parameters.size(); ++size)
            Check(!MakeNcmPlan(parameters.data(), size, 0x3b, 16014, setup), "Parameter truncation rejected");
        for (const size_t offset : {size_t(0), size_t(2), size_t(8), size_t(12), size_t(20), size_t(24)}) {
            raw = parameters; raw[offset] = 0; raw[offset + 1] = 0;
            Check(!MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup), "Invalid parameter fields rejected");
        }
        raw = parameters; raw[10] = 4;
        Check(!MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup), "Invalid input remainder rejected");
        raw = parameters; raw[24] = 12;
        Check(!MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup), "Nonpower NDP alignment rejected");
        raw = parameters; raw[26] = 5;
        Check(MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup) && setup.outputDatagrams == 5,
            "Device datagram cap retained");
        Check(!MakeNcmPlan(parameters.data(), parameters.size(), 0x3b, 1000, setup), "Undersized segment rejected");
        raw = parameters; raw[4] = 1; raw[5] = 8; raw[6] = 0; raw[7] = 0;
        Check(MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup) && setup.inputSize == 2048,
            "Nonpacket-multiple device maximum rounded down for bounded reads");
        raw[4] = 0xff; raw[5] = 7;
        Check(!MakeNcmPlan(raw.data(), raw.size(), 0x3b, 16014, setup), "Device below NCM input minimum rejected");
        for (unsigned int slot = 0; slot < 6; ++slot) {
            const bool read = slot % 2 == 0;
            Check(ValidateBulk(read, 1, slot, 4096, 3000, read ? 16 : 4112, read ? 4120 : 24),
                "Each fixed bulk pipe slot has a valid envelope");
            Check(!ValidateBulk(!read, 1, slot, 4096, 3000, read ? 16 : 4112, read ? 4120 : 24),
                "Bulk direction mismatch rejected");
        }
        Check(ValidateBulk(false, 1, 1, 0, 10, 16, 24), "Explicit OUT ZLP allowed");
        Check(!ValidateBulk(true, 1, 0, 0, 10, 16, 24), "Zero-capacity read rejected");
        Check(!ValidateBulk(true, 0, 0, 512, 3000, 16, 536), "Bulk ABI version checked");
        Check(!ValidateBulk(true, 1, 6, 512, 3000, 16, 536), "Out-of-range pipe rejected");
        Check(!ValidateBulk(true, 1, 0, 1048577, 3000, 16, 1048601), "Oversized bulk rejected");
        Check(!ValidateBulk(false, 1, 1, 512, 9, 528, 24), "Tiny timeout rejected");
        Check(!ValidateBulk(false, 1, 1, 512, 30001, 528, 24), "Unbounded timeout rejected");
        Check(!ValidateBulk(false, 1, 1, 512, 3000, 527, 24), "Truncated OUT payload rejected");
        Check(!ValidateBulk(false, 1, 1, 512, 3000, 529, 24), "Trailing OUT payload rejected");
        Check(!ValidateBulk(true, 1, 0, 512, 3000, 16, 535), "Short IN output buffer rejected");
        Check(!ValidateBulk(true, 1, 0, 512, 3000, 17, 536), "Trailing IN input rejected");
        Check(!ValidateBulk(false, 1, 1, 512, 3000, 528, 25), "OUT output size checked");
        std::cout << "PASS " << tests << " checks against "
                  << (synthetic ? "synthetic config-5 and initial config-1 descriptor vectors"
                                : "captured descriptors")
                  << ", NCM/bulk setup and malformed variants\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
