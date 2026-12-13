#pragma once

#include "HidReportDescriptor.h"
#include "NativeSidecarInputSink.h"
#include "SidecarHidRelayReportData.h"

#include <array>
#include <vector>

namespace OpenSidecar
{
    enum class HidTranslatedEventKind : uint8_t
    {
        Keyboard,
        PointerAbsolute,
        PointerRelative,
    };

    struct HidTranslatedEvent
    {
        HidTranslatedEventKind Kind = HidTranslatedEventKind::Keyboard;
        SidecarKeyboardEvent Keyboard{};
        SidecarPointerEvent Pointer{};
        int32_t DeltaX = 0;
        int32_t DeltaY = 0;
    };

    // Maps standard HID keyboard and Generic Desktop Mouse usages into neutral
    // Windows events. Unknown pages/usages are ignored rather than guessed.
    class HidInputEventTranslator final
    {
    public:
        HRESULT Translate(
            const HidReportDescriptor& Descriptor,
            const uint8_t* Report,
            size_t ReportSize,
            std::vector<HidTranslatedEvent>& Events);
        HRESULT Reset(std::vector<HidTranslatedEvent>& ReleaseEvents);
        HRESULT Dispatch(const std::vector<HidTranslatedEvent>& Events,
            NativeSidecarInputSink& Sink) const;

        // Decodes the two-contact SidecarHID MultitouchReport schema found in
        // iPadOS 18.7.8 (22H352). This is a report decoder, not HIDRelay framing.
        static HRESULT DecodeAppleSidecarTouchReport(
            const HidReportDescriptor& Descriptor,
            const uint8_t* Report,
            size_t ReportSize,
            std::vector<SidecarTouchContact>& Contacts);
        static HRESULT DispatchAppleSidecarTouchReport(
            const HidReportDescriptor& Descriptor,
            const uint8_t* Report,
            size_t ReportSize,
            NativeSidecarInputSink& Sink);

        // Decode only the source-confirmed case-4 position axes into a
        // button-free absolute pointer move. Callers must gate dispatch on an
        // active, peer-correlated Sidecar input session.
        static HRESULT DecodeSidecarHidRelayCase4PointerMotion(
            const SidecarHidRelayReportData& Report,
            SidecarPointerEvent& Event);

        // Preserve all source-confirmed case-4 fields and attach the selected
        // generator callback only from explicit PointerFilter state. This
        // returns a typed candidate, not a Windows injection event.
        static HRESULT DecodeSidecarHidRelayCase4InputCandidate(
            const SidecarHidRelayReportData& Report,
            bool HasCachedGenerator,
            SidecarHidRelayCase4GeneratorKind CachedGenerator,
            uint8_t FactorySelector,
            SidecarHidRelayCase4InputCandidate& Candidate);

    private:
        using KeySet = std::array<bool, 256>;

        static bool MapKeyboardUsage(uint16_t Usage, WORD& VirtualKey, bool& Extended);
        static SidecarKeyboardEvent KeyboardTransition(uint16_t usage, bool up);
        static uint16_t NormalizeAxis(int64_t Value, const HidInputField& Field);

        std::array<KeySet, 256> m_VariableKeys{};
        std::array<KeySet, 256> m_ArrayKeys{};
        std::array<uint32_t, 256> m_PointerButtons{};
        KeySet m_DownKeys{};
        uint16_t m_PointerX = 32768;
        uint16_t m_PointerY = 32768;
    };

    // Compatibility entry point for callers that do not yet have resolved
    // PointerFilter generator/method state. It must not report a case-4 input
    // as handled: positions alone do not distinguish PenGenerator from mouse
    // callbacks, so signal E_NOTIMPL and let the caller tear down the opted-in
    // input path instead of silently consuming the report.
    template <typename Reports, typename Sink>
    HRESULT DispatchSidecarHidRelayCase4PointerReports(
        const Reports& reports,
        Sink& sink,
        size_t& appliedCount)
    {
        (void)sink;
        appliedCount = 0;
        for (const auto& report : reports)
            if (report.CaseTag == 4) return E_NOTIMPL;
        return S_OK;
    }

    // Deliver a candidate to an observer/adapter only after both report
    // decoding and callback resolution succeed. The sink contract is
    // ApplySidecarHidRelayCase4InputCandidate(candidate); it must still map
    // native callback semantics before injecting OS input.
    template <typename Sink>
    HRESULT DispatchSidecarHidRelayCase4InputCandidate(
        const SidecarHidRelayReportData& report,
        bool hasCachedGenerator,
        SidecarHidRelayCase4GeneratorKind cachedGenerator,
        uint8_t factorySelector,
        Sink& sink)
    {
        SidecarHidRelayCase4InputCandidate candidate{};
        const HRESULT decodeHr =
            HidInputEventTranslator::DecodeSidecarHidRelayCase4InputCandidate(
                report, hasCachedGenerator, cachedGenerator, factorySelector,
                candidate);
        if (decodeHr != S_OK) return decodeHr;
        return sink.ApplySidecarHidRelayCase4InputCandidate(candidate);
    }
}
