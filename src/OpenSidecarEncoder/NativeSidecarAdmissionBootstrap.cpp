#include "NativeSidecarAdmissionBootstrap.h"

#include <algorithm>

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t kMaximumComputerNameBytes = 240;
        constexpr uint16_t kDynamicPortFirst = 49152;
        constexpr uint32_t kDynamicPortCount = 16384;

        bool IsValidComputerName(std::string_view name) noexcept
        {
            // A Windows computer name is one DNS label. Keep the historical
            // 240-byte UTF-8 input bound, while enforcing valid UTF-8 and the
            // label constraints required by the appended `.local.` suffix.
            if (name.empty() || name.size() > kMaximumComputerNameBytes ||
                name.size() > 63 || name.front() == '-' || name.back() == '-')
                return false;

            size_t i = 0;
            while (i < name.size())
            {
                const uint8_t lead = static_cast<uint8_t>(name[i]);
                if (lead < 0x80)
                {
                    const bool alphaNumeric = (lead >= 'a' && lead <= 'z') ||
                        (lead >= 'A' && lead <= 'Z') || (lead >= '0' && lead <= '9');
                    if (!alphaNumeric && lead != '-') return false;
                    ++i;
                    continue;
                }

                size_t length = 0;
                uint32_t codePoint = 0;
                if (lead >= 0xC2 && lead <= 0xDF) { length = 2; codePoint = lead & 0x1Fu; }
                else if (lead >= 0xE0 && lead <= 0xEF) { length = 3; codePoint = lead & 0x0Fu; }
                else if (lead >= 0xF0 && lead <= 0xF4) { length = 4; codePoint = lead & 0x07u; }
                else return false;
                if (i + length > name.size()) return false;
                for (size_t j = 1; j < length; ++j)
                {
                    const uint8_t continuation = static_cast<uint8_t>(name[i + j]);
                    if ((continuation & 0xC0u) != 0x80u) return false;
                    codePoint = (codePoint << 6) | (continuation & 0x3Fu);
                }
                if ((length == 2 && codePoint < 0x80) ||
                    (length == 3 && codePoint < 0x800) ||
                    (length == 4 && codePoint < 0x10000) ||
                    codePoint > 0x10FFFF ||
                    (codePoint >= 0xD800 && codePoint <= 0xDFFF) ||
                    (codePoint >= 0x80 && codePoint <= 0x9F))
                    return false;
                i += length;
            }
            return true;
        }

        bool IsUnicastMac(const std::array<uint8_t, 6>& mac) noexcept
        {
            const bool allZero = std::all_of(mac.begin(), mac.end(),
                [](uint8_t value) { return value == 0; });
            return !allZero && (mac[0] & 0x01u) == 0;
        }

        bool IsLinkLocalUnicast(const std::array<uint8_t, 16>& address) noexcept
        {
            // IPv6 link-local unicast is fe80::/10. Reject the all-zero
            // interface identifier, which is not a usable assigned address.
            if (address[0] != 0xFE || (address[1] & 0xC0u) != 0x80u) return false;
            return std::any_of(address.begin() + 2, address.end(),
                [](uint8_t value) { return value != 0; });
        }
    }

    bool BuildNativeSidecarAdmissionBootstrap(
        const NativeSidecarAdmissionBootstrapInput& input,
        NativeSidecarAdmissionBootstrap& output) noexcept
    {
        if (!IsValidComputerName(input.ComputerName) || !IsUnicastMac(input.LocalMac) ||
            !IsLinkLocalUnicast(input.LocalAddress))
            return false;

        try
        {
            NativeSidecarAdmissionBootstrap candidate{};
            candidate.Network.SourceMac = input.LocalMac;
            candidate.Network.SourceAddress = input.LocalAddress;
            candidate.HostName.assign(input.ComputerName);
            candidate.HostName += ".local.";
            candidate.InstanceLabel = "CLink";
            const uint16_t randomPort = static_cast<uint16_t>(
                (static_cast<uint16_t>(input.SecureRandom[0]) << 8) |
                input.SecureRandom[1]);
            candidate.TcpPort = static_cast<uint16_t>(kDynamicPortFirst +
                (static_cast<uint32_t>(randomPort) % kDynamicPortCount));
            candidate.InitialTcpSequence =
                (static_cast<uint32_t>(input.SecureRandom[2]) << 24) |
                (static_cast<uint32_t>(input.SecureRandom[3]) << 16) |
                (static_cast<uint32_t>(input.SecureRandom[4]) << 8) |
                static_cast<uint32_t>(input.SecureRandom[5]);
            candidate.FirstOutputNtbSequence =
                static_cast<uint16_t>(input.CurrentOutputNtbCount);
            output = std::move(candidate);
            return true;
        }
        catch (...)
        {
            return false;
        }
    }
}
