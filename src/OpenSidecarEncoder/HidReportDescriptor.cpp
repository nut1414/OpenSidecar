#include "HidReportDescriptor.h"

#include <algorithm>
#include <array>
#include <limits>
#include <new>

namespace OpenSidecar
{
    namespace
    {
        constexpr size_t MaximumDescriptorBytes = 64 * 1024;
        constexpr uint32_t MaximumReportBits = 64 * 1024 * 8;
        constexpr uint32_t MaximumReportCount = 4096;
        constexpr size_t MaximumFields = 2048;
        constexpr size_t MaximumDecodedValues = 65536;

        struct GlobalState
        {
            uint16_t UsagePage = 0;
            int32_t LogicalMinimum = 0;
            int64_t LogicalMaximum = 0;
            uint32_t ReportSize = 0;
            uint32_t ReportCount = 0;
            uint8_t ReportId = 0;
        };

        struct LocalState
        {
            std::vector<uint32_t> Usages;
            std::optional<uint32_t> UsageMinimum;
            std::optional<uint32_t> UsageMaximum;
            void Clear()
            {
                Usages.clear();
                UsageMinimum.reset();
                UsageMaximum.reset();
            }
        };

        struct CollectionState
        {
            uint16_t ApplicationUsagePage = 0;
            uint16_t ApplicationUsage = 0;
        };

        uint32_t ReadUnsigned(const uint8_t* bytes, size_t size)
        {
            uint32_t value = 0;
            for (size_t index = 0; index < size; ++index)
                value |= static_cast<uint32_t>(bytes[index]) << (index * 8);
            return value;
        }

        int32_t ReadSigned(const uint8_t* bytes, size_t size)
        {
            const uint32_t value = ReadUnsigned(bytes, size);
            if (size == 0) return 0;
            if (size == 4) return static_cast<int32_t>(value);
            const uint32_t signBit = uint32_t{ 1 } << (size * 8 - 1);
            if ((value & signBit) == 0) return static_cast<int32_t>(value);
            const uint32_t extendMask = ~((uint32_t{ 1 } << (size * 8)) - 1);
            return static_cast<int32_t>(value | extendMask);
        }

        uint32_t ReadUsage(uint32_t value, size_t itemSize, uint16_t page)
        {
            return itemSize == 4
                ? value
                : (static_cast<uint32_t>(page) << 16) | (value & 0xFFFF);
        }

        uint32_t ExtractBits(const uint8_t* report, uint32_t offset, uint32_t size)
        {
            uint32_t value = 0;
            for (uint32_t bit = 0; bit < size; ++bit)
            {
                const uint32_t sourceBit = offset + bit;
                if ((report[sourceBit / 8] & (uint8_t{ 1 } << (sourceBit % 8))) != 0)
                    value |= uint32_t{ 1 } << bit;
            }
            return value;
        }

        int64_t InterpretValue(uint32_t raw, uint32_t size, int32_t logicalMinimum)
        {
            if (logicalMinimum >= 0) return raw;
            if (size == 32) return static_cast<int32_t>(raw);
            const uint32_t signBit = uint32_t{ 1 } << (size - 1);
            if ((raw & signBit) == 0) return raw;
            return static_cast<int64_t>(raw) - (int64_t{ 1 } << size);
        }

        void ResolveUsage(const HidInputField& field, uint32_t element,
            uint32_t raw, uint16_t& page, uint16_t& usage)
        {
            uint32_t resolved = 0;
            if ((field.MainFlags & 0x02) == 0)
            {
                resolved = raw == 0 ? 0 :
                    (static_cast<uint32_t>(field.UsagePage) << 16) | (raw & 0xFFFF);
            }
            else if (element < field.Usages.size())
            {
                resolved = field.Usages[element];
            }
            else if (field.UsageMinimum && field.UsageMaximum)
            {
                const uint64_t candidate = static_cast<uint64_t>(*field.UsageMinimum) + element;
                if (candidate <= *field.UsageMaximum) resolved = static_cast<uint32_t>(candidate);
            }
            if (resolved)
            {
                page = static_cast<uint16_t>(resolved >> 16);
                usage = static_cast<uint16_t>(resolved & 0xFFFF);
            }
            else
            {
                page = field.UsagePage;
                usage = 0;
            }
        }
    }

    HRESULT HidReportDescriptor::Parse(const uint8_t* descriptor, size_t size)
    {
        m_Fields.clear();
        m_ReportBits.fill(0);
        m_UsesReportIds = false;
        if (!descriptor || size == 0 || size > MaximumDescriptorBytes)
            return E_INVALIDARG;

        GlobalState global{};
        std::vector<GlobalState> globalStack;
        LocalState local{};
        std::array<uint32_t, 256> reportBits{};
        bool sawUnnumberedInput = false;
        bool sawAnyInput = false;
        uint32_t collectionDepth = 0;
        CollectionState currentCollection{};
        std::array<CollectionState, 32> collectionStack{};

        const auto fail = [this](HRESULT hr) {
            m_Fields.clear();
            m_ReportBits.fill(0);
            m_UsesReportIds = false;
            return hr;
        };

        try
        {
            size_t cursor = 0;
            while (cursor < size)
            {
                const uint8_t prefix = descriptor[cursor++];
                if (prefix == 0xFE)
                {
                    if (size - cursor < 2) return fail(E_INVALIDARG);
                    const uint8_t longSize = descriptor[cursor];
                    cursor += 2; // data size and long-item tag
                    if (longSize > size - cursor) return fail(E_INVALIDARG);
                    cursor += longSize;
                    continue;
                }

                const uint8_t encodedSize = prefix & 0x03;
                const size_t itemSize = encodedSize == 3 ? 4 : encodedSize;
                const uint8_t itemType = (prefix >> 2) & 0x03;
                const uint8_t itemTag = prefix >> 4;
                if (itemSize > size - cursor) return fail(E_INVALIDARG);
                const uint8_t* data = descriptor + cursor;
                const uint32_t unsignedValue = ReadUnsigned(data, itemSize);
                const int32_t signedValue = ReadSigned(data, itemSize);
                cursor += itemSize;

                if (itemType == 1) // Global
                {
                    switch (itemTag)
                    {
                    case 0: // Usage Page
                        if (unsignedValue > 0xFFFF) return fail(E_INVALIDARG);
                        global.UsagePage = static_cast<uint16_t>(unsignedValue);
                        break;
                    case 1: // Logical Minimum
                        global.LogicalMinimum = signedValue;
                        break;
                    case 2: // Logical Maximum
                        global.LogicalMaximum = global.LogicalMinimum < 0
                            ? signedValue : static_cast<int64_t>(unsignedValue);
                        break;
                    case 7: // Report Size
                        if (unsignedValue > 32) return fail(E_INVALIDARG);
                        global.ReportSize = unsignedValue;
                        break;
                    case 8: // Report ID
                        if (itemSize != 1 || unsignedValue == 0 || unsignedValue > 255 ||
                            sawUnnumberedInput)
                            return fail(E_INVALIDARG);
                        m_UsesReportIds = true;
                        global.ReportId = static_cast<uint8_t>(unsignedValue);
                        if (reportBits[global.ReportId] == 0) reportBits[global.ReportId] = 8;
                        break;
                    case 9: // Report Count
                        if (unsignedValue > MaximumReportCount) return fail(E_INVALIDARG);
                        global.ReportCount = unsignedValue;
                        break;
                    case 10: // Push
                        if (itemSize != 0 || globalStack.size() >= 16)
                            return fail(E_INVALIDARG);
                        globalStack.push_back(global);
                        break;
                    case 11: // Pop
                        if (itemSize != 0 || globalStack.empty()) return fail(E_INVALIDARG);
                        global = globalStack.back();
                        globalStack.pop_back();
                        break;
                    default:
                        break;
                    }
                }
                else if (itemType == 2) // Local
                {
                    switch (itemTag)
                    {
                    case 0: // Usage
                        local.Usages.push_back(ReadUsage(unsignedValue,
                            itemSize, global.UsagePage));
                        if (local.Usages.size() > MaximumReportCount)
                            return fail(E_INVALIDARG);
                        break;
                    case 1: // Usage Minimum
                        local.UsageMinimum = ReadUsage(unsignedValue,
                            itemSize, global.UsagePage);
                        break;
                    case 2: // Usage Maximum
                        local.UsageMaximum = ReadUsage(unsignedValue,
                            itemSize, global.UsagePage);
                        break;
                    default:
                        break;
                    }
                }
                else if (itemType == 0) // Main
                {
                    if (itemTag == 8) // Input
                    {
                        if (global.ReportSize == 0 || global.ReportCount == 0 ||
                            (m_UsesReportIds && global.ReportId == 0) ||
                            global.ReportCount > MaximumReportCount ||
                            (local.UsageMinimum.has_value() != local.UsageMaximum.has_value()) ||
                            (local.UsageMinimum && *local.UsageMinimum > *local.UsageMaximum))
                            return fail(E_INVALIDARG);
                        if (global.ReportId == 0) sawUnnumberedInput = true;
                        sawAnyInput = true;

                        const uint64_t fieldBits = static_cast<uint64_t>(global.ReportSize) *
                            global.ReportCount;
                        const uint64_t nextBits = static_cast<uint64_t>(
                            reportBits[global.ReportId]) + fieldBits;
                        if (nextBits > MaximumReportBits || m_Fields.size() >= MaximumFields)
                            return fail(HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW));

                        HidInputField field{};
                        field.ReportId = global.ReportId;
                        field.BitOffset = reportBits[global.ReportId];
                        field.ReportSize = global.ReportSize;
                        field.ReportCount = global.ReportCount;
                        field.UsagePage = global.UsagePage;
                        field.ApplicationUsagePage = currentCollection.ApplicationUsagePage;
                        field.ApplicationUsage = currentCollection.ApplicationUsage;
                        field.LogicalMinimum = global.LogicalMinimum;
                        field.LogicalMaximum = global.LogicalMaximum;
                        field.MainFlags = unsignedValue;
                        field.Usages = local.Usages;
                        field.UsageMinimum = local.UsageMinimum;
                        field.UsageMaximum = local.UsageMaximum;
                        m_Fields.push_back(std::move(field));
                        reportBits[global.ReportId] = static_cast<uint32_t>(nextBits);
                    }
                    else if (itemTag == 10) // Collection
                    {
                        if (itemSize != 1 || collectionDepth >= collectionStack.size())
                            return fail(E_INVALIDARG);
                        collectionStack[collectionDepth++] = currentCollection;
                        if ((unsignedValue & 0xFF) == 1 && !local.Usages.empty())
                        {
                            currentCollection.ApplicationUsagePage =
                                static_cast<uint16_t>(local.Usages.front() >> 16);
                            currentCollection.ApplicationUsage =
                                static_cast<uint16_t>(local.Usages.front() & 0xFFFF);
                        }
                    }
                    else if (itemTag == 12) // End Collection
                    {
                        if (itemSize != 0 || collectionDepth == 0)
                            return fail(E_INVALIDARG);
                        currentCollection = collectionStack[--collectionDepth];
                    }
                    // Output, Feature, and other Main items still terminate
                    // the local-item scope, but do not advance Input offsets.
                    local.Clear();
                }
            }

            if (collectionDepth != 0 || !globalStack.empty() || !sawAnyInput)
                return fail(E_INVALIDARG);
            m_ReportBits = reportBits;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            return fail(E_OUTOFMEMORY);
        }
        catch (...)
        {
            return fail(E_FAIL);
        }
    }

    size_t HidReportDescriptor::ReportBytes(uint8_t reportId) const noexcept
    {
        if (reportId >= m_ReportBits.size()) return 0;
        return (m_ReportBits[reportId] + 7) / 8;
    }

    HRESULT HidReportDescriptor::DecodeInputReport(
        const uint8_t* report,
        size_t size,
        std::vector<HidInputValue>& values) const
    {
        values.clear();
        if (!report || size == 0) return E_INVALIDARG;

        const uint8_t reportId = m_UsesReportIds ? report[0] : 0;
        const size_t requiredBytes = ReportBytes(reportId);
        if (requiredBytes == 0 || size < requiredBytes) return E_INVALIDARG;
        if (std::none_of(m_Fields.begin(), m_Fields.end(),
                [reportId](const HidInputField& field) {
                    return field.ReportId == reportId;
                }))
            return E_INVALIDARG;

        try
        {
            size_t outputCount = 0;
            for (const auto& field : m_Fields)
            {
                if (field.ReportId == reportId && (field.MainFlags & 0x01) == 0)
                    outputCount += field.ReportCount;
            }
            if (outputCount > MaximumDecodedValues)
                return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
            values.reserve(outputCount);

            for (size_t fieldIndex = 0; fieldIndex < m_Fields.size(); ++fieldIndex)
            {
                const auto& field = m_Fields[fieldIndex];
                if (field.ReportId != reportId || (field.MainFlags & 0x01) != 0)
                    continue;
                for (uint32_t element = 0; element < field.ReportCount; ++element)
                {
                    const uint32_t bitOffset = field.BitOffset +
                        element * field.ReportSize;
                    const uint32_t raw = ExtractBits(report, bitOffset, field.ReportSize);
                    HidInputValue value{};
                    value.ReportId = reportId;
                    value.FieldIndex = static_cast<uint32_t>(fieldIndex);
                    value.ElementIndex = element;
                    ResolveUsage(field, element, raw, value.UsagePage, value.Usage);
                    value.Value = InterpretValue(raw, field.ReportSize,
                        field.LogicalMinimum);
                    value.Array = (field.MainFlags & 0x02) == 0;
                    value.Relative = (field.MainFlags & 0x04) != 0;
                    values.push_back(value);
                }
            }
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            values.clear();
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            values.clear();
            return E_FAIL;
        }
    }
}
