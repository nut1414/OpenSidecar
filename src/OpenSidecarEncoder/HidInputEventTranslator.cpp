#include "HidInputEventTranslator.h"
#include "SidecarHidRelayReportData.h"

#include <algorithm>
#include <initializer_list>
#include <limits>
#include <type_traits>

namespace OpenSidecar
{
    static_assert(std::is_nothrow_copy_constructible<HidTranslatedEvent>::value,
        "HID event batches must be publishable after reserve without throwing");

    namespace
    {
        bool IsPressed(const HidInputValue& value) { return value.Value != 0; }
    }

    bool HidInputEventTranslator::MapKeyboardUsage(uint16_t usage, WORD& key, bool& extended)
    {
        extended = false;
        if (usage >= 0x04 && usage <= 0x1D) { key = static_cast<WORD>('A' + usage - 0x04); return true; }
        if (usage >= 0x1E && usage <= 0x26) { key = static_cast<WORD>('1' + usage - 0x1E); return true; }
        if (usage == 0x27) { key = '0'; return true; }
        if (usage >= 0x3A && usage <= 0x45) { key = static_cast<WORD>(VK_F1 + usage - 0x3A); return true; }
        if (usage >= 0x68 && usage <= 0x73) { key = static_cast<WORD>(VK_F13 + usage - 0x68); return true; }
        if (usage >= 0x59 && usage <= 0x61) { key = static_cast<WORD>(VK_NUMPAD1 + usage - 0x59); return true; }
        switch (usage)
        {
        case 0x28: key = VK_RETURN; return true;
        case 0x29: key = VK_ESCAPE; return true;
        case 0x2A: key = VK_BACK; return true;
        case 0x2B: key = VK_TAB; return true;
        case 0x2C: key = VK_SPACE; return true;
        case 0x2D: key = VK_OEM_MINUS; return true;
        case 0x2E: key = VK_OEM_PLUS; return true;
        case 0x2F: key = VK_OEM_4; return true;
        case 0x30: key = VK_OEM_6; return true;
        case 0x31: key = VK_OEM_5; return true;
        case 0x32: key = VK_OEM_102; return true;
        case 0x33: key = VK_OEM_1; return true;
        case 0x34: key = VK_OEM_7; return true;
        case 0x35: key = VK_OEM_3; return true;
        case 0x36: key = VK_OEM_COMMA; return true;
        case 0x37: key = VK_OEM_PERIOD; return true;
        case 0x38: key = VK_OEM_2; return true;
        case 0x39: key = VK_CAPITAL; return true;
        case 0x46: key = VK_SNAPSHOT; return true;
        case 0x47: key = VK_SCROLL; return true;
        case 0x48: key = VK_PAUSE; return true;
        case 0x49: key = VK_INSERT; extended = true; return true;
        case 0x4A: key = VK_HOME; extended = true; return true;
        case 0x4B: key = VK_PRIOR; extended = true; return true;
        case 0x4C: key = VK_DELETE; extended = true; return true;
        case 0x4D: key = VK_END; extended = true; return true;
        case 0x4E: key = VK_NEXT; extended = true; return true;
        case 0x4F: key = VK_RIGHT; extended = true; return true;
        case 0x50: key = VK_LEFT; extended = true; return true;
        case 0x51: key = VK_DOWN; extended = true; return true;
        case 0x52: key = VK_UP; extended = true; return true;
        case 0x53: key = VK_NUMLOCK; extended = true; return true;
        case 0x54: key = VK_DIVIDE; extended = true; return true;
        case 0x55: key = VK_MULTIPLY; return true;
        case 0x56: key = VK_SUBTRACT; return true;
        case 0x57: key = VK_ADD; return true;
        case 0x58: key = VK_RETURN; extended = true; return true;
        case 0x62: key = VK_NUMPAD0; return true;
        case 0x63: key = VK_DECIMAL; return true;
        case 0x64: key = VK_OEM_102; return true;
        case 0x65: key = VK_APPS; extended = true; return true;
        case 0x66: key = VK_SLEEP; return true;
        case 0x67: key = VK_OEM_NEC_EQUAL; return true;
        case 0xE0: key = VK_LCONTROL; return true;
        case 0xE1: key = VK_LSHIFT; return true;
        case 0xE2: key = VK_LMENU; return true;
        case 0xE3: key = VK_LWIN; extended = true; return true;
        case 0xE4: key = VK_RCONTROL; extended = true; return true;
        case 0xE5: key = VK_RSHIFT; return true;
        case 0xE6: key = VK_RMENU; extended = true; return true;
        case 0xE7: key = VK_RWIN; extended = true; return true;
        default: return false;
        }
    }

    SidecarKeyboardEvent HidInputEventTranslator::KeyboardTransition(uint16_t usage, bool up)
    {
        SidecarKeyboardEvent event{};
        event.KeyUp = up;
        if (!MapKeyboardUsage(usage, event.VirtualKey, event.Extended)) return {};
        // HID keyboard page -> physical PC Set 1. Windows resolves the foreground
        // layout. 31/32 share the key by Enter, 64 is the extra ISO key by Shift.
        static constexpr uint8_t scans[] = {
            0,0,0,0, 0x1e,0x30,0x2e,0x20,0x12,0x21,0x22,0x23,0x17,0x24,0x25,0x26,
            0x32,0x31,0x18,0x19,0x10,0x13,0x1f,0x14,0x16,0x2f,0x11,0x2d,0x15,0x2c,0x02,0x03,
            0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0x1c,0x01,0x0e,0x0f,0x39,0x0c,0x0d,0x1a,
            0x1b,0x2b,0x2b,0x27,0x28,0x29,0x33,0x34,0x35,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,
            0x41,0x42,0x43,0x44,0x57,0x58,0,0x46,0,0x52,0x47,0x49,0x53,0x4f,0x51,0x4d,
            0x4b,0x50,0x48,0x45,0x35,0x37,0x4a,0x4e,0x1c,0x4f,0x50,0x51,0x4b,0x4c,0x4d,0x47,
            0x48,0x49,0x52,0x53,0x56,0x5d,
        };
        static constexpr uint8_t modifiers[] = { 0x1d,0x2a,0x38,0x5b,0x1d,0x36,0x38,0x5c };
        if (usage < std::size(scans)) event.ScanCode = scans[usage];
        if (usage >= 0xe0 && usage <= 0xe7) event.ScanCode = modifiers[usage - 0xe0];
        return event; // Pause, PrintScreen and uncommon keys retain VK semantics.
    }

    uint16_t HidInputEventTranslator::NormalizeAxis(int64_t value, const HidInputField& field)
    {
        if (field.LogicalMaximum <= field.LogicalMinimum) return 32768;
        const int64_t minimum = field.LogicalMinimum;
        const int64_t maximum = field.LogicalMaximum;
        const int64_t clamped = value < minimum ? minimum : (value > maximum ? maximum : value);
        const uint64_t range = static_cast<uint64_t>(field.LogicalMaximum - field.LogicalMinimum);
        const uint64_t offset = static_cast<uint64_t>(clamped - field.LogicalMinimum);
        return static_cast<uint16_t>((offset * 65535 + range / 2) / range);
    }

    HRESULT HidInputEventTranslator::DecodeAppleSidecarTouchReport(
        const HidReportDescriptor& descriptor, const uint8_t* report,
        size_t reportSize, std::vector<SidecarTouchContact>& contacts)
    {
        contacts.clear();
        // Keep this narrowly tied to the captured 166-byte Apple descriptor:
        // unnumbered 76-byte report, two contacts, 15-bit X/Y, count and scan
        // time fields, followed by 63 bytes of Contact ID extension data.
        const auto& fields = descriptor.Fields();
        if (!report || reportSize != 76 || descriptor.UsesReportIds() ||
            descriptor.ReportBytes(0) != 76 || fields.size() != 11)
            return E_INVALIDARG;
        auto isField = [&fields](size_t i, uint16_t page, uint32_t offset,
            uint32_t width, uint32_t count, uint32_t flags)
        {
            return i < fields.size() && fields[i].UsagePage == page &&
                fields[i].BitOffset == offset && fields[i].ReportSize == width &&
                fields[i].ReportCount == count && fields[i].MainFlags == flags;
        };
        auto hasUsages = [&fields](size_t i, std::initializer_list<uint32_t> expected)
        {
            return i < fields.size() && fields[i].Usages.size() == expected.size() &&
                std::equal(fields[i].Usages.begin(), fields[i].Usages.end(),
                    expected.begin());
        };
        if (!isField(0, 0x0D, 0, 5, 1, 2) ||
            !isField(1, 0x0D, 5, 1, 1, 1) ||
            !isField(2, 0x0D, 6, 1, 2, 2) ||
            !isField(3, 0x01, 8, 16, 2, 2) ||
            !isField(4, 0x0D, 40, 4, 1, 2) ||
            !isField(5, 0x0D, 44, 1, 2, 2) ||
            !isField(6, 0x0D, 46, 2, 1, 1) ||
            !isField(7, 0x01, 48, 16, 2, 2) ||
            !isField(8, 0x0D, 80, 8, 1, 2) ||
            !isField(9, 0x0D, 88, 16, 1, 2) ||
            !isField(10, 0x0D, 104, 8, 63, 0) ||
            !hasUsages(0, { 0x000D0038 }) ||
            !hasUsages(2, { 0x000D0033, 0x000D0032 }) ||
            !hasUsages(3, { 0x00010030, 0x00010031 }) ||
            !hasUsages(4, { 0x000D0038 }) ||
            !hasUsages(5, { 0x000D0033, 0x000D0032 }) ||
            !hasUsages(7, { 0x00010030, 0x00010031 }) ||
            !hasUsages(8, { 0x000D0054 }) ||
            !hasUsages(9, { 0x000D0056 }) ||
            !hasUsages(10, { 0x000D0011 }) ||
            fields[0].LogicalMinimum != 0 || fields[0].LogicalMaximum != 31 ||
            fields[1].LogicalMinimum != 0 || fields[1].LogicalMaximum != 31 ||
            fields[2].LogicalMinimum != 0 || fields[2].LogicalMaximum != 1 ||
            fields[3].LogicalMinimum != 0 || fields[3].LogicalMaximum != 32767 ||
            fields[4].LogicalMinimum != 0 || fields[4].LogicalMaximum != 15 ||
            fields[5].LogicalMinimum != 0 || fields[5].LogicalMaximum != 1 ||
            fields[6].LogicalMinimum != 0 || fields[6].LogicalMaximum != 1 ||
            fields[7].LogicalMinimum != 0 || fields[7].LogicalMaximum != 32767)
            return E_INVALIDARG;
        if (fields[8].LogicalMinimum != 0 || fields[8].LogicalMaximum != 8 ||
            fields[9].LogicalMinimum != 0 || fields[9].LogicalMaximum != 65535 ||
            fields[10].LogicalMinimum != 0 || fields[10].LogicalMaximum != 255)
            return E_INVALIDARG;
        for (const auto& field : fields)
            if (field.ReportId != 0 || field.ApplicationUsagePage != 0 ||
                field.ApplicationUsage != 0)
                return E_INVALIDARG;

        std::vector<HidInputValue> values;
        HRESULT hr = descriptor.DecodeInputReport(report, reportSize, values);
        if (FAILED(hr)) return hr;
        auto valueAt = [&values](uint32_t field, uint32_t element, int64_t& out)
        {
            for (const auto& value : values)
                if (value.FieldIndex == field && value.ElementIndex == element)
                { out = value.Value; return true; }
            return false;
        };
        SidecarTouchContact decoded[2]{};
        const uint32_t slotFields[2][3] = {{0, 2, 3}, {4, 5, 7}};
        for (uint32_t slot = 0; slot < 2; ++slot)
        {
            int64_t index = 0, touching = 0, inRange = 0, x = 0, y = 0;
            const auto& f = slotFields[slot];
            if (!valueAt(f[0], 0, index) || !valueAt(f[1], 0, touching) ||
                !valueAt(f[1], 1, inRange) || !valueAt(f[2], 0, x) ||
                !valueAt(f[2], 1, y) || index < 0 || index > 31 ||
                x < 0 || x > 32767 || y < 0 || y > 32767)
                return E_INVALIDARG;
            decoded[slot].Index = static_cast<uint8_t>(index);
            decoded[slot].Touching = touching != 0;
            decoded[slot].InRange = inRange != 0;
            decoded[slot].NormalizedX = static_cast<uint16_t>((x * 65535 + 16383) / 32767);
            decoded[slot].NormalizedY = static_cast<uint16_t>((y * 65535 + 16383) / 32767);
        }
        try
        {
            contacts.assign(decoded, decoded + 2);
            return S_OK;
        }
        catch (const std::bad_alloc&) { contacts.clear(); return E_OUTOFMEMORY; }
    }

    HRESULT HidInputEventTranslator::DispatchAppleSidecarTouchReport(
        const HidReportDescriptor& descriptor, const uint8_t* report,
        size_t reportSize, NativeSidecarInputSink& sink)
    {
        std::vector<SidecarTouchContact> contacts;
        HRESULT hr = DecodeAppleSidecarTouchReport(descriptor, report,
            reportSize, contacts);
        return FAILED(hr) ? hr : sink.ApplyTouchContacts(contacts.data(), contacts.size());
    }

    HRESULT HidInputEventTranslator::DecodeSidecarHidRelayCase4PointerMotion(
        const SidecarHidRelayReportData& report, SidecarPointerEvent& event)
    {
        event = {};
        SidecarHidRelayCase4FilterValues filterValues{};
        HRESULT hr = DecodeSidecarHidRelayCase4FilterValues(report, filterValues);
        if (FAILED(hr)) return hr;
        SidecarHidRelayCase4PositionAxes axes{};
        hr = MapSidecarHidRelayCase4PositionAxes(filterValues, axes);
        if (hr != S_OK) return hr;
        event.NormalizedX = axes.Axis1;
        event.NormalizedY = axes.Axis2;
        // Case-4 click state is context-derived on macOS. Never infer buttons
        // from the report flags or synthesize a press from pointer motion.
        event.Buttons = 0;
        return S_OK;
    }

    HRESULT HidInputEventTranslator::DecodeSidecarHidRelayCase4InputCandidate(
        const SidecarHidRelayReportData& report,
        bool hasCachedGenerator,
        SidecarHidRelayCase4GeneratorKind cachedGenerator,
        uint8_t factorySelector,
        SidecarHidRelayCase4InputCandidate& candidate)
    {
        candidate = {};
        HRESULT hr = DecodeSidecarHidRelayCase4FilterValues(
            report, candidate.FilterValues);
        if (FAILED(hr)) return hr;

        hr = MapSidecarHidRelayCase4PositionAxes(
            candidate.FilterValues, candidate.PositionAxes);
        if (hr != S_OK)
        {
            candidate = {};
            return hr;
        }

        hr = ResolveSidecarHidRelayCase4GeneratorDispatch(
            candidate.FilterValues, hasCachedGenerator, cachedGenerator,
            factorySelector, candidate.GeneratorDispatch);
        if (hr != S_OK)
        {
            candidate = {};
            return hr;
        }

        if (candidate.GeneratorDispatch.Generator ==
                SidecarHidRelayCase4GeneratorKind::Unresolved ||
            candidate.GeneratorDispatch.Method ==
                SidecarHidRelayCase4GeneratorMethod::None)
        {
            candidate = {};
            return S_FALSE;
        }
        return S_OK;
    }

    HRESULT HidInputEventTranslator::Translate(const HidReportDescriptor& descriptor,
        const uint8_t* report, size_t reportSize, std::vector<HidTranslatedEvent>& events)
    {
        events.clear();
        std::vector<HidInputValue> values;
        HRESULT hr = descriptor.DecodeInputReport(report, reportSize, values);
        if (FAILED(hr)) return hr;
        std::vector<HidTranslatedEvent> pendingEvents;
        try
        {
            // At most one transition for each keyboard usage plus one pointer
            // event can be produced by a single HID report.
            pendingEvents.reserve(256);
        }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
        const uint8_t id = descriptor.UsesReportIds() ? report[0] : 0;
        auto variables = m_VariableKeys[id];
        auto arrays = m_ArrayKeys[id];
        auto buttons = m_PointerButtons[id];
        bool hasKeyboard = false, hasArray = false, hasMouse = false, rollover = false;
        for (const auto& value : values)
            if (value.UsagePage == 7 && value.Array)
            {
                hasArray = true;
                if (value.Usage >= 1 && value.Usage <= 3) rollover = true;
            }
        if (hasArray && !rollover) arrays.fill(false);
        uint16_t nextX = m_PointerX, nextY = m_PointerY;
        bool absolute = false, relative = false;
        int64_t dx = 0, dy = 0;
        const auto& fields = descriptor.Fields();
        for (const auto& value : values)
        {
            if (value.UsagePage == 7)
            {
                hasKeyboard = true;
                if (value.Usage >= variables.size() ||
                    !KeyboardTransition(value.Usage, false).VirtualKey) continue;
                if (value.Array && rollover) continue;
                (value.Array ? arrays : variables)[value.Usage] = IsPressed(value);
            }
            else if (value.UsagePage == 9 && value.Usage >= 1 && value.Usage <= 5)
            {
                const auto& field = fields[value.FieldIndex];
                if (field.ApplicationUsagePage != 1 || field.ApplicationUsage != 2) continue;
                hasMouse = true;
                const uint32_t mask = 1u << (value.Usage - 1);
                buttons = IsPressed(value) ? (buttons | mask) : (buttons & ~mask);
            }
            else if (value.UsagePage == 1 && (value.Usage == 0x30 || value.Usage == 0x31))
            {
                const auto& field = fields[value.FieldIndex];
                if (field.ApplicationUsagePage != 1 || field.ApplicationUsage != 2) continue;
                hasMouse = true;
                if (value.Relative) { relative = true; (value.Usage == 0x30 ? dx : dy) += value.Value; }
                else { absolute = true; (value.Usage == 0x30 ? nextX : nextY) = NormalizeAxis(value.Value, field); }
            }
        }
        // Reject malformed mixed-mode reports before committing any state.
        // Otherwise a report that is not dispatched can still leave a key or
        // button latched in the translator and surface later during Reset().
        if ((absolute && relative) ||
            dx < (std::numeric_limits<int32_t>::min)() ||
            dx > (std::numeric_limits<int32_t>::max)() ||
            dy < (std::numeric_limits<int32_t>::min)() ||
            dy > (std::numeric_limits<int32_t>::max)())
            return E_INVALIDARG;
        // Aggregate by physical usage, so keypad Enter and Return can coexist.
        // Release old chords before pressing new ones, with modifiers outermost.
        auto nextKeys = m_DownKeys;
        if (hasKeyboard)
        {
            for (uint16_t usage = 1; usage < 256; ++usage)
            {
                bool down = variables[usage] || arrays[usage];
                for (size_t other = 0; !down && other < 256; ++other)
                    if (other != id) down = m_VariableKeys[other][usage] || m_ArrayKeys[other][usage];
                nextKeys[usage] = down;
            }
            auto emit = [&](uint16_t first, uint16_t end, bool up)
            {
                for (uint16_t u = first; u < end; ++u)
                    if (nextKeys[u] != m_DownKeys[u] && m_DownKeys[u] == up)
                        pendingEvents.push_back({ HidTranslatedEventKind::Keyboard,
                            KeyboardTransition(u, up) });
            };
            emit(1, 0xe0, true);
            emit(0xe0, 256, true);
            emit(0xe0, 256, false);
            emit(1, 0xe0, false);
        }

        uint32_t allButtons = 0;
        for (size_t reportId = 0; reportId < m_PointerButtons.size(); ++reportId)
            allButtons |= hasMouse && reportId == id
                ? buttons : m_PointerButtons[reportId];
        if (hasMouse)
        {
            HidTranslatedEvent event{};
            if (relative) { event.Kind = HidTranslatedEventKind::PointerRelative; event.DeltaX = static_cast<int32_t>(dx); event.DeltaY = static_cast<int32_t>(dy); }
            else { event.Kind = HidTranslatedEventKind::PointerAbsolute; event.Pointer.NormalizedX = absolute ? nextX : m_PointerX; event.Pointer.NormalizedY = absolute ? nextY : m_PointerY; }
            event.Pointer.Buttons = allButtons; pendingEvents.push_back(event);
        }

        // All potentially throwing work is complete. Commit translator state
        // and publish the event batch together so HRESULT failure cannot leave
        // a key or button latched without its matching output event.
        if (hasKeyboard) { m_VariableKeys[id] = variables; m_ArrayKeys[id] = arrays; }
        if (hasMouse) m_PointerButtons[id] = buttons;
        m_DownKeys = nextKeys;
        if (hasMouse && absolute) { m_PointerX = nextX; m_PointerY = nextY; }
        events.swap(pendingEvents);
        return S_OK;
    }

    HRESULT HidInputEventTranslator::Reset(std::vector<HidTranslatedEvent>& events)
    {
        events.clear();
        std::vector<HidTranslatedEvent> pendingEvents;
        try
        {
            pendingEvents.reserve(256);
        }
        catch (const std::bad_alloc&) { return E_OUTOFMEMORY; }
        catch (...) { return E_FAIL; }
        for (size_t key = 1; key < 256; ++key)
            if (m_DownKeys[key]) pendingEvents.push_back({ HidTranslatedEventKind::Keyboard,
                KeyboardTransition(static_cast<uint16_t>(key), true) });
        uint32_t buttons = 0; for (uint32_t state : m_PointerButtons) buttons |= state;
        if (buttons) { HidTranslatedEvent e{}; e.Kind = HidTranslatedEventKind::PointerAbsolute; e.Pointer = { m_PointerX, m_PointerY, 0 }; pendingEvents.push_back(e); }
        m_VariableKeys = {}; m_ArrayKeys = {};
        m_PointerButtons = {}; m_DownKeys = {};
        events.swap(pendingEvents);
        return S_OK;
    }

    HRESULT HidInputEventTranslator::Dispatch(
        const std::vector<HidTranslatedEvent>& events, NativeSidecarInputSink& sink) const
    {
        for (const auto& event : events)
        {
            HRESULT hr = E_INVALIDARG;
            switch (event.Kind)
            {
            case HidTranslatedEventKind::Keyboard:
                hr = sink.ApplyKeyboard(event.Keyboard);
                break;
            case HidTranslatedEventKind::PointerAbsolute:
                hr = sink.ApplyPointer(event.Pointer);
                break;
            case HidTranslatedEventKind::PointerRelative:
                hr = sink.ApplyRelativePointer(event.DeltaX, event.DeltaY,
                    event.Pointer.Buttons);
                break;
            default:
                break;
            }
            if (FAILED(hr)) return hr;
        }
        return S_OK;
    }
}
