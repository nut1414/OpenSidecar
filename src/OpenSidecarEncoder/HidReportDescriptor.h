#pragma once

#include <windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace OpenSidecar
{
    struct HidInputField
    {
        uint8_t ReportId = 0;
        uint32_t BitOffset = 0;
        uint32_t ReportSize = 0;
        uint32_t ReportCount = 0;
        uint16_t UsagePage = 0;
        uint16_t ApplicationUsagePage = 0;
        uint16_t ApplicationUsage = 0;
        int32_t LogicalMinimum = 0;
        int64_t LogicalMaximum = 0;
        uint32_t MainFlags = 0;
        std::vector<uint32_t> Usages;
        std::optional<uint32_t> UsageMinimum;
        std::optional<uint32_t> UsageMaximum;
    };

    struct HidInputValue
    {
        uint8_t ReportId = 0;
        uint32_t FieldIndex = 0;
        uint32_t ElementIndex = 0;
        uint16_t UsagePage = 0;
        uint16_t Usage = 0;
        int64_t Value = 0;
        bool Array = false;
        bool Relative = false;
    };

    // Bounded HID 1.11 report-descriptor parser for Input fields. It is
    // descriptor-driven and makes no assumptions about Sidecar's report layout.
    class HidReportDescriptor final
    {
    public:
        HRESULT Parse(const uint8_t* Descriptor, size_t Size);
        HRESULT DecodeInputReport(
            const uint8_t* Report,
            size_t Size,
            std::vector<HidInputValue>& Values) const;

        const std::vector<HidInputField>& Fields() const noexcept { return m_Fields; }
        size_t ReportBytes(uint8_t ReportId) const noexcept;
        bool UsesReportIds() const noexcept { return m_UsesReportIds; }

    private:
        std::vector<HidInputField> m_Fields;
        std::array<uint32_t, 256> m_ReportBits{};
        bool m_UsesReportIds = false;
    };
}
