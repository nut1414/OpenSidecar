#pragma once

#include <array>
#include <cstdint>
#include <string_view>

namespace OpenSidecar
{
    // Lexical hints only, never a classification of the peer's error domain.
    // Output is a bitset over this fixed vocabulary, not peer-controlled text.
    inline constexpr std::array<std::string_view, 32> RapportErrorTerms = {
        "service", "handler", "registered", "request", "unsupported", "not",
        "found", "missing", "invalid", "identity", "authorization", "permission",
        "denied", "authenticated", "account", "session", "connection", "active",
        "available", "locked", "disabled", "sid", "srvt", "systeminfo",
        "no", "unregistered", "unknown", "unauthorized", "required", "peer",
        "destination", "device"
    };

    inline uint32_t SummarizeRapportErrorTerms(std::string_view message) noexcept
    {
        // Bound diagnostic work and retain no raw message or substrings.
        if (message.size() > 4096) return 0;
        const auto lower = [](unsigned char c) -> unsigned char {
            return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
        };
        const auto letter = [&](unsigned char c) {
            c = lower(c);
            return c >= 'a' && c <= 'z';
        };
        uint32_t mask = 0;
        for (size_t begin = 0; begin < message.size();)
        {
            if (!letter(static_cast<unsigned char>(message[begin]))) { ++begin; continue; }
            size_t end = begin + 1;
            while (end < message.size() && letter(static_cast<unsigned char>(message[end]))) ++end;
            for (size_t i = 0; i < RapportErrorTerms.size(); ++i)
            {
                const auto term = RapportErrorTerms[i];
                if (term.size() != end - begin) continue;
                size_t j = 0;
                while (j < term.size() && lower(static_cast<unsigned char>(message[begin + j])) == term[j]) ++j;
                if (j == term.size()) mask |= uint32_t{1} << i;
            }
            begin = end;
        }
        return mask;
    }
}
