#pragma once

#include "HidInputEventTranslator.h"
#include "HidReportDescriptor.h"
#include "HidRelayPointerMapping.h"
#include "SidecarInputProfile.h"
#include "NativeRapportRequestPump.h"
#include "NativeSidecarInputSink.h"
#include "SidecarHidRelayReportData.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    // A failed in-contact update may still be accepted without optional
    // orientation fields. Keep pressure and position. Never replay a transition.
    template<class Submit>
    HRESULT SubmitHidRelayPen(const SidecarPenEvent& event, bool wasDown,
        bool& created, bool& retried, Submit submit)
    {
        retried = false;
        const HRESULT hr = submit(event, created);
        if (hr != E_INVALIDARG || !created || !wasDown || !event.InRange || !event.Touching ||
            !event.HasPressure || !(event.HasTiltX || event.HasTiltY || event.HasRotation))
            return hr;
        SidecarPenEvent reduced = event;
        reduced.HasTiltX = reduced.HasTiltY = reduced.HasRotation = false;
        retried = true;
        return submit(reduced, created);
    }

    // Receive-side bridge for the iPad's native type-2 HIDRelay stream.
    //
    // Supports legacy report maps and iPadOS 26 numbered raw HID reports.
    // Injection is deliberately opt-in (see the probe's OPENSIDECAR_INPUT
    // switch). A failed injection is counted and does not tear down the
    // authenticated receive stream or the video session.
    class NativeSidecarHidRelayInputBridge final
    {
    public:
        // Descriptor metadata only. Never log report bytes or typed keys.
        static bool DebugEnabled() noexcept
        {
            static const bool enabled = []
            {
                wchar_t value[8]{};
                return GetEnvironmentVariableW(
                    L"OPENSIDECAR_HIDRELAY_DEBUG", value,
                    static_cast<DWORD>(std::size(value))) == 1 && value[0] == L'1';
            }();
            return enabled;
        }
        // One decoded report-5 frame. Slots follow the descriptor's field
        // order, which puts contact 0 before contact 1 in every captured
        // descriptor, so pairing X/Y with the matching touch flags needs no
        // hard-coded offsets.
        struct DigitizerContactFrame
        {
            struct Slot
            {
                bool Touch = false;
                bool InRange = false;
                uint16_t X = 0;
                uint16_t Y = 0;
            };
            std::array<Slot, 8> Slots{};
            size_t Count = 0;
            bool HasContactCount = false;
            uint8_t ContactCount = 0;
            bool HasScanTime = false;
            uint16_t ScanTime = 0;
        };

        struct Snapshot
        {
            unsigned long long Messages = 0;
            unsigned long long ReportMaps = 0;
            unsigned long long Undecodable = 0;
            unsigned long long Case4 = 0;
            unsigned long long Case5 = 0;
            unsigned long long Case6 = 0;
            unsigned long long Case7 = 0;
            unsigned long long PointerMoves = 0;
            unsigned long long PointerDowns = 0;
            unsigned long long PointerUps = 0;
            unsigned long long InjectFailures = 0;
            // Bit n is set when an integer report-map key n was observed. This
            // is how a future keyboard / gesture case is discovered without
            // guessing a schema from the payload.
            unsigned long long ReportMapKeyMask = 0;
            // iPadOS 26 raw-HID shape: descriptor (key 0) then reports (key 1).
            unsigned long long Case4Pen = 0;
            unsigned long long Case4Trackpad = 0;
            unsigned long long Range5 = 0;
            unsigned long long Contact5 = 0;
            unsigned long long Aligned5 = 0, Outside5 = 0;
            unsigned long long Held5 = 0, Deferred5 = 0, DragCrossings5 = 0;
            // Report 5 carries two contact slots plus a contact count and a
            // scan time. These counters separate "the slot exists" from "the
            // iPad actually put a second finger in it".
            unsigned long long Digitizer5 = 0;
            unsigned long long SecondSlot5 = 0;
            unsigned long long SecondTouch5 = 0;
            unsigned long long TouchFrames = 0;
            unsigned long long TouchContacts = 0;
            // Report 6: verified 23-byte rotation/scale/scroll gesture payload.
            unsigned long long Gesture6 = 0;
            unsigned long long Rotation6 = 0;
            unsigned long long ZoomTicks = 0;
            unsigned long long ScrollTicks = 0;
            // Two-finger gestures derived from two absolute report-5 contacts.
            unsigned long long TrackpadGestureFrames = 0;
            unsigned long long TrackpadGestureEvents = 0;
            int LastRotation6 = 0;
            int LastScale6 = 0;
            int LastLane0_6 = 0;
            int LastLane1_6 = 0;
            unsigned long long RelativeVendor = 0;
            unsigned long long WheelEvents = 0;
            unsigned long long PenInjected = 0, PenRetries = 0, PenRecovered = 0;
            unsigned long long PenFallback = 0;
            unsigned long long PenPressureSamples = 0;
            int PressurePeak = 0;
            int WindowsPressure = 0;
            int PenError = 0;
            bool PenDevice = false;
            int LastPressure = 0;
            int LastTiltX = 0;
            int LastTiltY = 0;
            int LastFlags = 0;
            unsigned long long RawDescriptors = 0;
            unsigned long long RawReports = 0;
            unsigned long long TranslatedEvents = 0;
            unsigned long long KeyboardEvents = 0;
            unsigned long long PointerEvents = 0;
            unsigned long long UnhandledReports = 0;
            bool InjectionEnabled = false;
            bool LastTouching = false;
            int LastX = 0;
            int LastY = 0;
        };

        NativeSidecarHidRelayInputBridge() = default;
        ~NativeSidecarHidRelayInputBridge() { End(); }
        NativeSidecarHidRelayInputBridge(const NativeSidecarHidRelayInputBridge&) = delete;
        NativeSidecarHidRelayInputBridge& operator=(const NativeSidecarHidRelayInputBridge&) = delete;

        HRESULT EnablePointerInjection(const RECT& targetDisplay,
            const SidecarInputProfile& profile)
        {
            if (!profile.Enabled()) return E_INVALIDARG;
            const HRESULT hr = m_Sink.Begin(targetDisplay);
            if (FAILED(hr)) return hr;
            m_Profile = profile;
            m_TrackpadMode = profile.Trackpad != SidecarInputProfile::Pad::Off;
            m_Target = targetDisplay;
            // Absolute trackpad replication can be tuned without changing the
            // verified alignment: the cursor still settles on the exact iPad
            // position. Percent values keep a stale environment harmless.
            wchar_t gain[16]{}, deadband[16]{}, gestures[8]{};
            GetEnvironmentVariableW(L"OPENSIDECAR_POINTER_GAIN", gain,
                static_cast<DWORD>(std::size(gain)));
            GetEnvironmentVariableW(L"OPENSIDECAR_POINTER_DEADBAND", deadband,
                static_cast<DWORD>(std::size(deadband)));
            GetEnvironmentVariableW(L"OPENSIDECAR_HIDRELAY_GESTURES", gestures,
                static_cast<DWORD>(std::size(gestures)));
            m_GestureEnabled = !(gestures[0] == L'0' && gestures[1] == 0);
            const int gainPermille =
                ParseInteger(gain, 80, 10, 100) * 10;
            const int deadbandMilli = ParseInteger(deadband, 1500, 0, 4000);
            m_Convergence.Configure(gainPermille, deadbandMilli);
            if (gainPermille != 800 || deadbandMilli != 1500)
                std::printf("{\"pointer_convergence\":true,\"gain_permille\":%d,"
                    "\"deadband_milli\":%d}\n", gainPermille, deadbandMilli);
            if (m_TrackpadMode || profile.Mouse)
            {
                RECT virtualDesktop{
                    GetSystemMetrics(SM_XVIRTUALSCREEN),
                    GetSystemMetrics(SM_YVIRTUALSCREEN),
                    GetSystemMetrics(SM_XVIRTUALSCREEN) + GetSystemMetrics(SM_CXVIRTUALSCREEN),
                    GetSystemMetrics(SM_YVIRTUALSCREEN) + GetSystemMetrics(SM_CYVIRTUALSCREEN),
                };
                m_Desktop = virtualDesktop;
                m_DesktopWidth = virtualDesktop.right - virtualDesktop.left;
                m_DesktopHeight = virtualDesktop.bottom - virtualDesktop.top;
                const HRESULT desktopHr = m_DesktopSink.Begin(virtualDesktop);
                if (FAILED(desktopHr))
                {
                    (void)m_Sink.ReleaseAll();
                    return desktopHr;
                }
            }
            m_InjectionEnabled.store(true, std::memory_order_release);
            return S_OK;
        }

        void SetStreamGeometry(int width, int height) noexcept
        {
            wchar_t fit[32]{}, pipe[8]{};
            GetEnvironmentVariableW(L"OPENSIDECAR_AVC_FIT", fit, static_cast<DWORD>(std::size(fit)));
            GetEnvironmentVariableW(L"OPENSIDECAR_AVC_PIPE_SOURCE", pipe, static_cast<DWORD>(std::size(pipe)));
            m_Fit = _wcsicmp(fit, L"stretch") != 0;
            m_Crop = _wcsicmp(fit, L"crop") == 0;
            m_PipeSource = wcscmp(pipe, L"1") == 0;
            m_StreamWidth = width;
            m_StreamHeight = height;
        }

        void End() noexcept
        {
            m_InjectionEnabled.store(false, std::memory_order_release);
            if (FAILED(m_Sink.ReleaseAll())) ++InjectFailures;
            if (FAILED(m_DesktopSink.ReleaseAll())) ++InjectFailures;
            std::vector<HidTranslatedEvent> releases;
            (void)m_Translator->Reset(releases);
            m_Source = {};
            m_Trackpad5 = {};
            m_TrackpadMode = m_PenActive = m_PenFallbackStroke = m_PenInRange = false;
            m_PenDown = m_MouseDown = m_DesktopDown = false;
            m_Trackpad4 = {};
            m_TrackpadButton = {};
            m_Outside = m_Case4Down = false;
            m_DisplayPointer.Reset();
            m_VendorButtons = 0;
            m_Convergence.Reset();
            m_Gesture.Reset();
            m_LastGestureMs = 0;
            m_LastGestureLaneMs = 0;
            m_TrackpadGestureValid = false;
            m_TouchFrame = false;
            m_TouchUnavailable = false;
            m_TouchFailures = 0;
            m_TouchLastValid = {};
        }

        bool InjectionEnabled() const noexcept
        {
            return m_InjectionEnabled.load(std::memory_order_acquire);
        }

        // Run on the same USB reader as Consume, including transfer timeouts.
        // Never block the video/control pump while waiting for the next sample.
        void TickTrackpad(ULONGLONG now) noexcept
        {
            if (m_TrackpadMode && m_TrackpadButton.ReleaseDue(now, m_Profile.HoverMs()))
                ReleaseTrackpad();
        }

        // Decode one AEAD-authenticated HIDRelay payload. Never throws; a
        // decode or injection failure is counted and leaves the caller free to
        // keep servicing the stream.
        HRESULT Consume(const uint8_t* payload, size_t size) noexcept
        {
            Messages.fetch_add(1, std::memory_order_relaxed);
            try
            {
                // iPadOS 26 (and later) carries a standard HID report
                // descriptor and raw input reports inside `_c`. Try that
                // shape first; fall back to the iPadOS 18 case-4..7 map.
                if (TryConsumeRawHid(payload, size) == S_OK)
                    return S_OK;
                std::vector<SidecarHidRelayReportData> reports;
                const HRESULT decode = DecodeReports(payload, size, reports);
                if (decode != S_OK)
                {
                    Undecodable.fetch_add(1, std::memory_order_relaxed);
                    ReportMapKeyMask.fetch_or(
                        InspectReportMapKeys(payload, size), std::memory_order_relaxed);
                    return decode;
                }

                ReportMaps.fetch_add(1, std::memory_order_relaxed);
                unsigned long long decodedKeys = 0;
                for (const auto& report : reports)
                    if (report.CaseTag < 64)
                        decodedKeys |= (1ull << report.CaseTag);
                ReportMapKeyMask.fetch_or(decodedKeys, std::memory_order_relaxed);
                for (const auto& report : reports)
                {
                    switch (report.CaseTag)
                    {
                    case 4:
                        Case4.fetch_add(1, std::memory_order_relaxed);
                        ApplyCase4(report);
                        break;
                    case 5:
                        Case5.fetch_add(1, std::memory_order_relaxed);
                        break;
                    case 6:
                        Case6.fetch_add(1, std::memory_order_relaxed);
                        break;
                    case 7:
                        Case7.fetch_add(1, std::memory_order_relaxed);
                        break;
                    default:
                        break;
                    }
                }
                return S_OK;
            }
            catch (...)
            {
                Undecodable.fetch_add(1, std::memory_order_relaxed);
                return E_FAIL;
            }
        }

        Snapshot GetSnapshot() const noexcept
        {
            Snapshot snapshot{};
            snapshot.Messages = Messages.load(std::memory_order_relaxed);
            snapshot.ReportMaps = ReportMaps.load(std::memory_order_relaxed);
            snapshot.Undecodable = Undecodable.load(std::memory_order_relaxed);
            snapshot.Case4 = Case4.load(std::memory_order_relaxed);
            snapshot.Case5 = Case5.load(std::memory_order_relaxed);
            snapshot.Case6 = Case6.load(std::memory_order_relaxed);
            snapshot.Case7 = Case7.load(std::memory_order_relaxed);
            snapshot.PointerMoves = PointerMoves.load(std::memory_order_relaxed);
            snapshot.PointerDowns = PointerDowns.load(std::memory_order_relaxed);
            snapshot.PointerUps = PointerUps.load(std::memory_order_relaxed);
            snapshot.InjectFailures = InjectFailures.load(std::memory_order_relaxed);
            snapshot.ReportMapKeyMask =
                ReportMapKeyMask.load(std::memory_order_relaxed);
            snapshot.Case4Pen = Case4Pen.load(std::memory_order_relaxed);
            snapshot.Case4Trackpad = Case4Trackpad.load(std::memory_order_relaxed);
            snapshot.Range5 = Range5.load(std::memory_order_relaxed);
            snapshot.Contact5 = Contact5.load(std::memory_order_relaxed);
            snapshot.Aligned5 = Aligned5.load(std::memory_order_relaxed);
            snapshot.Outside5 = Outside5.load(std::memory_order_relaxed);
            snapshot.Held5 = Held5.load(std::memory_order_relaxed);
            snapshot.Deferred5 = Deferred5.load(std::memory_order_relaxed);
            snapshot.DragCrossings5 = DragCrossings5.load(std::memory_order_relaxed);
            snapshot.RelativeVendor = RelativeVendor.load(std::memory_order_relaxed);
            snapshot.WheelEvents = WheelEvents.load(std::memory_order_relaxed);
            snapshot.Digitizer5 = Digitizer5.load(std::memory_order_relaxed);
            snapshot.SecondSlot5 = SecondSlot5.load(std::memory_order_relaxed);
            snapshot.SecondTouch5 = SecondTouch5.load(std::memory_order_relaxed);
            snapshot.TouchFrames = TouchFrames.load(std::memory_order_relaxed);
            snapshot.TouchContacts = TouchContacts.load(std::memory_order_relaxed);
            snapshot.Gesture6 = Gesture6.load(std::memory_order_relaxed);
            snapshot.Rotation6 = Rotation6.load(std::memory_order_relaxed);
            snapshot.ZoomTicks = ZoomTicks.load(std::memory_order_relaxed);
            snapshot.ScrollTicks = ScrollTicks.load(std::memory_order_relaxed);
            snapshot.TrackpadGestureFrames =
                TrackpadGestureFrames.load(std::memory_order_relaxed);
            snapshot.TrackpadGestureEvents =
                TrackpadGestureEvents.load(std::memory_order_relaxed);
            snapshot.LastRotation6 = LastRotation6.load(std::memory_order_relaxed);
            snapshot.LastScale6 = LastScale6.load(std::memory_order_relaxed);
            snapshot.LastLane0_6 = LastLane0_6.load(std::memory_order_relaxed);
            snapshot.LastLane1_6 = LastLane1_6.load(std::memory_order_relaxed);
            snapshot.PenInjected = PenInjected.load(std::memory_order_relaxed);
            snapshot.PenRetries = PenRetries.load(std::memory_order_relaxed);
            snapshot.PenRecovered = PenRecovered.load(std::memory_order_relaxed);
            snapshot.PenFallback = PenFallback.load(std::memory_order_relaxed);
            snapshot.PenPressureSamples = PenPressureSamples.load(std::memory_order_relaxed);
            snapshot.PressurePeak = PressurePeak.load(std::memory_order_relaxed);
            snapshot.WindowsPressure = WindowsPressure.load(std::memory_order_relaxed);
            snapshot.PenError = PenError.load(std::memory_order_relaxed);
            snapshot.PenDevice = PenDevice.load(std::memory_order_relaxed);
            snapshot.LastPressure = LastPressure.load(std::memory_order_relaxed);
            snapshot.LastTiltX = LastTiltX.load(std::memory_order_relaxed);
            snapshot.LastTiltY = LastTiltY.load(std::memory_order_relaxed);
            snapshot.LastFlags = LastFlags.load(std::memory_order_relaxed);
            snapshot.RawDescriptors = RawDescriptors.load(std::memory_order_relaxed);
            snapshot.RawReports = RawReports.load(std::memory_order_relaxed);
            snapshot.TranslatedEvents = TranslatedEvents.load(std::memory_order_relaxed);
            snapshot.KeyboardEvents = KeyboardEvents.load(std::memory_order_relaxed);
            snapshot.PointerEvents = PointerEvents.load(std::memory_order_relaxed);
            snapshot.UnhandledReports = UnhandledReports.load(std::memory_order_relaxed);
            snapshot.InjectionEnabled = m_InjectionEnabled.load(std::memory_order_acquire);
            snapshot.LastTouching = LastTouching.load(std::memory_order_relaxed);
            snapshot.LastX = LastX.load(std::memory_order_relaxed);
            snapshot.LastY = LastY.load(std::memory_order_relaxed);
            return snapshot;
        }

    private:
        static int ParseInteger(const wchar_t* text, int fallback,
            int minimum, int maximum) noexcept
        {
            if (!text || !*text) return fallback;
            wchar_t* end = nullptr;
            const long value = wcstol(text, &end, 10);
            if (end == text || value < minimum || value > maximum) return fallback;
            return static_cast<int>(value);
        }

        // The live wire shape is not yet fully pinned down: the transport
        // already showed a Rapport event envelope and a raw SidecarStream
        // `{0: Data}` body in different captures. Accept every statically
        // verified shape instead of guessing one.
        static HRESULT DecodeReports(const uint8_t* payload, size_t size,
            std::vector<SidecarHidRelayReportData>& reports)
        {
            reports.clear();
            if (!payload || size == 0 || size > RapportOpackMaximumSize)
                return E_INVALIDARG;

            if (DecodeNativeSidecarHidRelayReportsFromRapportEvent(
                    payload, size, reports) == S_OK && !reports.empty())
                return S_OK;

            const uint8_t* innerOpack = nullptr;
            size_t innerOpackSize = 0;
            if (ExtractNativeSidecarStreamEventData(
                    payload, size, innerOpack, innerOpackSize) &&
                DecodeNativeSidecarHidRelayReportMap(
                    innerOpack, innerOpackSize, reports) == S_OK && !reports.empty())
                return S_OK;

            if (DecodeNativeSidecarHidRelayReportMap(
                    payload, size, reports) == S_OK && !reports.empty())
                return S_OK;

            reports.clear();
            return S_FALSE;
        }

        // Decode the inner `{ N: Data }` wrapper used by the raw-HID shape.
        // The payload bytes are copied out because the decoded OPACK value is
        // wiped when this function returns.
        static bool DecodeInnerPayload(const uint8_t* bytes, size_t size,
            uint8_t& key, std::vector<uint8_t>& data) noexcept
        {
            key = 0;
            data.clear();
            try
            {
                RapportOpackValue value{};
                RapportOpackValueClearGuard clear(value);
                if (FAILED(DecodeRapportOpack(bytes, size, value)))
                    return false;
                if (value.Kind != RapportOpackValue::Type::IntegerDictionary ||
                    value.IntegerDictionary.size() != 1)
                    return false;
                const auto& entry = value.IntegerDictionary.front();
                if (entry.first > 0xFF ||
                    entry.second.Kind != RapportOpackValue::Type::Data ||
                    entry.second.Bytes.empty())
                    return false;
                key = static_cast<uint8_t>(entry.first);
                data = entry.second.Bytes;
                return !data.empty();
            }
            catch (...)
            {
                return false;
            }
        }

        // iPadOS 26 HIDRelay body:
        //   { _i:"HIDRelay", _c:{ 0: OPACK({0:Data(descriptor)}) } }
        //   { _i:"HIDRelay", _c:{ 1: OPACK({1:Data(report)}) } }
        HRESULT TryConsumeRawHid(const uint8_t* payload, size_t size) noexcept
        {
            try
            {
                RapportOpackValue envelope{};
                RapportOpackValueClearGuard clearEnvelope(envelope);
                if (FAILED(DecodeRapportOpack(payload, size, envelope)) ||
                    envelope.Kind != RapportOpackValue::Type::Dictionary)
                    return S_FALSE;

                const RapportOpackValue* body = nullptr;
                std::string eventId;
                for (const auto& entry : envelope.Dictionary)
                {
                    if (entry.first == "_c" &&
                        entry.second.Kind == RapportOpackValue::Type::IntegerDictionary)
                        body = &entry.second;
                    else if (entry.first == "_i" &&
                        entry.second.Kind == RapportOpackValue::Type::String)
                        eventId = entry.second.Text;
                }
                if (!body) return S_FALSE;
                if (!eventId.empty() && eventId != "HIDRelay") return S_FALSE;

                bool handled = false;
                for (const auto& entry : body->IntegerDictionary)
                {
                    if (entry.second.Kind != RapportOpackValue::Type::Data)
                        continue;
                    uint8_t innerKey = 0;
                    std::vector<uint8_t> data;
                    if (!DecodeInnerPayload(entry.second.Bytes.data(),
                            entry.second.Bytes.size(), innerKey, data))
                        continue;
                    const uint8_t* const payloadBytes = data.data();
                    const size_t dataSize = data.size();

                    if (innerKey == 0)
                    {
                        const HRESULT parseHr = m_Descriptor.Parse(payloadBytes, dataSize);
                        if (SUCCEEDED(parseHr))
                        {
                            m_HasDescriptor = true;
                            m_Translator = std::make_unique<HidInputEventTranslator>();
                            RawDescriptors.fetch_add(1, std::memory_order_relaxed);
                            handled = true;
                            if (RawDescriptors.load(std::memory_order_relaxed) == 1)
                            {
                                std::printf("{\"hidrelay_desc_parse\":true,\"len\":%zu,"
                                    "\"fields\":%zu,\"uses_ids\":%s}\n",
                                    dataSize, m_Descriptor.Fields().size(),
                                    m_Descriptor.UsesReportIds() ? "true" : "false");
                                if (DebugEnabled())
                                {
                                    for (uint8_t reportId = 0; reportId < 16; ++reportId)
                                    {
                                        const size_t bytes = m_Descriptor.ReportBytes(reportId);
                                        if (bytes != 0)
                                            std::printf("{\"hidrelay_report_size\":true,"
                                                "\"id\":%u,\"bytes\":%zu}\n",
                                                static_cast<unsigned>(reportId), bytes);
                                    }
                                    const auto& fields = m_Descriptor.Fields();
                                    for (size_t fieldIndex = 0;
                                        fieldIndex < fields.size() && fieldIndex < 48;
                                        ++fieldIndex)
                                    {
                                        const auto& field = fields[fieldIndex];
                                        std::printf("{\"hidrelay_field\":true,\"id\":%u,"
                                            "\"page\":\"0x%04X\",\"app_page\":\"0x%04X\","
                                            "\"app_usage\":\"0x%04X\",\"size\":%u,"
                                            "\"count\":%u,\"flags\":\"0x%X\",\"usages\":[",
                                            static_cast<unsigned>(field.ReportId),
                                            static_cast<unsigned>(field.UsagePage),
                                            static_cast<unsigned>(field.ApplicationUsagePage),
                                            static_cast<unsigned>(field.ApplicationUsage),
                                            field.ReportSize, field.ReportCount,
                                            field.MainFlags);
                                        for (size_t usageIndex = 0;
                                            usageIndex < field.Usages.size() && usageIndex < 4;
                                            ++usageIndex)
                                        {
                                            std::printf("%s\"0x%04X\"",
                                                usageIndex ? "," : "",
                                                static_cast<unsigned>(field.Usages[usageIndex]));
                                        }
                                        std::printf("]}\n");
                                    }
                                }
                            }
                        }
                        else if (RawDescriptors.load(std::memory_order_relaxed) == 0)
                        {
                            std::printf("{\"hidrelay_desc_parse\":false,"
                                "\"hr\":\"0x%08lX\",\"len\":%zu}\n",
                                static_cast<unsigned long>(parseHr), dataSize);
                        }
                    }
                    else if (innerKey == 1 && m_HasDescriptor)
                    {
                        RawReports.fetch_add(1, std::memory_order_relaxed);
                        const unsigned reportId = payloadBytes[0];
                        if (DebugEnabled() && reportId < m_ReportIdCounts.size() &&
                            m_ReportIdCounts[reportId]++ == 0)
                        {
                            std::printf("{\"hidrelay_new_report_id\":true,"
                                "\"id\":%u,\"len\":%zu}\n", reportId, dataSize);
                        }
                        if (!ConsumeReport(payloadBytes, dataSize))
                            UnhandledReports.fetch_add(1, std::memory_order_relaxed);
                        handled = true;
                    }
                }
                return handled ? S_OK : S_FALSE;
            }
            catch (...)
            {
                return E_FAIL;
            }
        }

        bool ConsumeReport(const uint8_t* bytes, size_t size)
        {
            // Count before translation, including the full 72-byte ID 6 report.
            const uint8_t id = bytes[0];
            if (id == 4 && size >= 19 && size <= 21)
            {
                SidecarHidRelayReportData report{};
                if (FAILED(ParseSidecarHidRelayReportData(id, bytes, size, report))) return false;
                ++Case4;
                ApplyCase4(report);
                return true;
            }
            if (id == 5)
            {
                ++Case5;
                return ApplyDigitizerReport(bytes, size);
            }
            if (id == 6 || id == 7)
            {
                if (id == 6) ++Case6;
                else ++Case7;
                // A full declared-length report is the synthetic/legacy
                // relative-mouse shape. The live iPad sends 23 bytes against a
                // declared 72, and those bytes are the verified gesture
                // payload, not a relative mouse report.
                if (m_Descriptor.ReportBytes(id) == size)
                {
                    std::vector<HidInputValue> values;
                    HidRelayRelativeSample sample{};
                    if (FAILED(m_Descriptor.DecodeInputReport(bytes, size, values)) ||
                        !DecodeHidRelayRelative(values, sample)) return false;
                    ApplyRelativeVendorSample(sample);
                    return true;
                }
                if (id == 6)
                {
                    HidRelayGestureSample gesture{};
                    if (!DecodeHidRelayGesturePayload(bytes, size, gesture))
                        return false;
                    ++Gesture6;
                    if (gesture.HasRotation) ++Rotation6;
                    LastRotation6 = gesture.RotationRaw;
                    LastScale6 = gesture.ScaleRaw;
                    LastLane0_6 = gesture.ScrollLane0Raw;
                    LastLane1_6 = gesture.ScrollLane1Raw;
                    ApplyGesture(gesture);
                    return true;
                }
                return false;
            }
            std::vector<HidTranslatedEvent> events;
            if (FAILED(m_Translator->Translate(m_Descriptor, bytes, size, events))) return false;
            TranslatedEvents.fetch_add(events.size(), std::memory_order_relaxed);
            for (const auto& event : events)
            {
                if (event.Kind == HidTranslatedEventKind::Keyboard) ++KeyboardEvents;
                else ++PointerEvents;
            }
            events.erase(std::remove_if(events.begin(), events.end(), [&](const auto& event)
            {
                return event.Kind == HidTranslatedEventKind::Keyboard ?
                    !m_Profile.Keyboard : !m_Profile.Mouse;
            }), events.end());
            if (InjectionEnabled() && FAILED(m_Translator->Dispatch(events, m_Sink)))
                ++InjectFailures;
            return true;
        }

        // Report the integer keys of the innermost [Int: Data] map without
        // requiring a supported case. This is telemetry only; a key outside
        // 4..7 is logged so a future keyboard/gesture case can be identified
        // from live traffic instead of guessed.
        static unsigned long long InspectReportMapKeys(
            const uint8_t* payload, size_t size) noexcept
        {
            auto inspectOpack = [](const uint8_t* bytes, size_t length) noexcept
            {
                unsigned long long mask = 0;
                RapportOpackValue value{};
                RapportOpackValueClearGuard clear(value);
                if (FAILED(DecodeRapportOpack(bytes, length, value)))
                    return mask;
                if (value.Kind != RapportOpackValue::Type::IntegerDictionary)
                    return mask;
                for (const auto& entry : value.IntegerDictionary)
                    if (entry.first < 64) mask |= (1ull << entry.first);
                return mask;
            };

            const uint8_t* innerOpack = nullptr;
            size_t innerOpackSize = 0;
            if (ExtractNativeSidecarStreamEventData(
                    payload, size, innerOpack, innerOpackSize))
            {
                const unsigned long long mask =
                    inspectOpack(innerOpack, innerOpackSize);
                if (mask) return mask;
            }

            RapportOpackValue envelope{};
            RapportOpackValueClearGuard clearEnvelope(envelope);
            RapportEventEnvelope event{};
            RapportOpackValueClearGuard clearEventBody(event.Body);
            if (SUCCEEDED(DecodeRapportOpack(payload, size, envelope)) &&
                SUCCEEDED(ReadRapportEventEnvelope(envelope, event)) &&
                ExtractNativeSidecarStreamEventData(
                    event.Body, innerOpack, innerOpackSize))
            {
                const unsigned long long mask =
                    inspectOpack(innerOpack, innerOpackSize);
                if (mask) return mask;
            }

            return inspectOpack(payload, size);
        }

        void RecordPointer(HRESULT hr, bool& previous, bool down) noexcept
        {
            if (FAILED(hr)) { ++InjectFailures; return; }
            ++PointerMoves;
            if (down && !previous) ++PointerDowns;
            if (!down && previous) ++PointerUps;
            previous = down;
        }

        void MapContent(uint16_t& x, uint16_t& y) const noexcept
        {
            const int w = m_Target.right - m_Target.left;
            const int h = m_Target.bottom - m_Target.top;
            if (!m_Fit || !m_StreamHeight || !h) return;
            if (m_PipeSource && std::abs(double(w) / h -
                    double(m_StreamWidth) / m_StreamHeight) <= 0.01) return;
            HidRelayContentRect::Fit(w, h, m_StreamWidth, m_StreamHeight, m_Crop).Map(x, y);
        }

        void ApplyRelative(HidRelayTrackpad& pad, uint16_t x, uint16_t y,
            bool inRange, bool touching) noexcept
        {
            const auto step = pad.Step(x, y, inRange, touching, m_DesktopWidth, m_DesktopHeight);
            RecordPointer(m_DesktopSink.ApplyRelativePointer(step.X, step.Y, step.Buttons),
                m_DesktopDown, touching);
        }

        void ReleaseTrackpad() noexcept
        {
            if (m_DesktopDown)
                RecordPointer(m_DesktopSink.ApplyRelativePointer(0, 0, 0), m_DesktopDown, false);
            if (!m_DesktopDown)
            {
                m_TrackpadButton = {};
                m_Source.Release();
            }
        }

        void ApplyTrackpadPosition(uint16_t x, uint16_t y, bool active, bool touching) noexcept
        {
            const ULONGLONG now = GetTickCount64();
            TickTrackpad(now);
            using Action = HidRelayTrackpadButton::Action;
            const auto action = m_TrackpadButton.Observe(active, touching, m_DesktopDown, now);
            if (action == Action::Lift)
            {
                // Out-of-range positions can be zero. Release at the last
                // accepted position and keep the selected display.
                m_DisplayPointer.Lift();
                m_Convergence.Reset();
                m_Trackpad5 = {};
                ReleaseTrackpad();
                return;
            }
            if (action == Action::Defer)
            {
                // A hover may have a different position. Never drag a window
                // to that position while waiting for the next pressed sample.
                ++Deferred5;
                return;
            }
            if (m_Profile.Trackpad == SidecarInputProfile::Pad::Relative)
            {
                ApplyRelative(m_Trackpad5, x, y, active, touching);
                return;
            }
            MapContent(x, y);
            if (touching && !m_DesktopDown) m_DisplayPointer.Lift();
            const auto destination = m_DisplayPointer.Step(m_Target, x, y, now,
                [this](POINT across, RECT& adjacent) noexcept
                {
                    if (m_Profile.Trackpad != SidecarInputProfile::Pad::Swipe) return false;
                    HMONITOR monitor = MonitorFromPoint(across, MONITOR_DEFAULTTONULL);
                    if (!monitor)
                    {
                        const RECT strip = HidRelayDisplayPointer::FacingStrip(m_Target, across);
                        monitor = MonitorFromRect(&strip, MONITOR_DEFAULTTONULL);
                    }
                    MONITORINFO info{};
                    info.cbSize = sizeof(info);
                    if (!monitor || !GetMonitorInfoW(monitor, &info)) return false;
                    adjacent = info.rcMonitor;
                    return true;
                }, m_DesktopDown && touching, m_Profile.SwipePermille());
            if (destination.Outside) ++Outside5;
            else ++Aligned5;
            // Keep a single button owner across both screens, even during a drag.
            const auto pixel = m_Convergence.Step(destination.Pixel);
            const RECT point{ pixel.x, pixel.y, pixel.x + 1, pixel.y + 1 };
            LONG dx = 0, dy = 0;
            if (FAILED(NativeSidecarInputSink::MapNormalizedPointer(0, 0,
                    point, m_Desktop, dx, dy)))
            {
                ++InjectFailures;
                return;
            }
            const bool held = m_DesktopDown && touching;
            const HRESULT hr = m_DesktopSink.ApplyPointer({ static_cast<uint16_t>(dx),
                static_cast<uint16_t>(dy), touching ? SidecarPointerPrimaryButton : 0 });
            RecordPointer(hr, m_DesktopDown, touching);
            if (SUCCEEDED(hr))
            {
                if (held) ++Held5;
                if (held && m_Outside != destination.Outside) ++DragCrossings5;
                m_Outside = destination.Outside;
            }
        }

        // Decode every contact slot the descriptor declares. Values arrive in
        // field order, and both captured descriptors place contact 0 before
        // contact 1, so the n-th X/Y pair belongs to the n-th touch flag pair.
        // Padding is only for the untransmitted extension, never evidence for
        // a tip release or a coordinate at zero.
    public:
        static bool DecodeDigitizerContacts(const HidReportDescriptor& descriptor,
            const uint8_t* report, size_t size, DigitizerContactFrame& frame) noexcept
        {
            frame = {};
            if (!report || size < 2) return false;
            const uint8_t reportId = report[0];
            const size_t required = descriptor.ReportBytes(reportId);
            if (required == 0 || required < size) return false;
            std::vector<uint8_t> padded(required, 0);
            std::copy_n(report, size, padded.begin());
            std::vector<HidInputValue> values;
            if (FAILED(descriptor.DecodeInputReport(
                    padded.data(), padded.size(), values)))
                return false;

            std::vector<uint16_t> xs, ys;
            std::vector<bool> touch, range;
            for (const auto& value : values)
            {
                if (value.FieldIndex >= descriptor.Fields().size()) continue;
                const auto& field = descriptor.Fields()[value.FieldIndex];
                if (field.BitOffset + (value.ElementIndex + 1) * field.ReportSize >
                        size * 8 || value.Array || value.Relative)
                    continue;
                const auto normalize = [&field](int64_t raw) noexcept -> uint16_t
                {
                    const int64_t span = field.LogicalMaximum - field.LogicalMinimum;
                    if (span <= 0) return 0;
                    const int64_t offset = raw - field.LogicalMinimum;
                    if (offset <= 0) return 0;
                    if (offset >= span) return 65535;
                    return static_cast<uint16_t>((offset * 65535 + span / 2) / span);
                };
                if (value.UsagePage == 0x0D && value.Usage == 0x33)
                    touch.push_back(value.Value != 0);
                else if (value.UsagePage == 0x0D && value.Usage == 0x32)
                    range.push_back(value.Value != 0);
                else if (value.UsagePage == 0x0D && value.Usage == 0x54)
                {
                    frame.HasContactCount = true;
                    frame.ContactCount = static_cast<uint8_t>(
                        std::clamp<int64_t>(value.Value, 0, 255));
                }
                else if (value.UsagePage == 0x0D && value.Usage == 0x56)
                {
                    frame.HasScanTime = true;
                    frame.ScanTime = static_cast<uint16_t>(
                        std::clamp<int64_t>(value.Value, 0, 65535));
                }
                else if (value.UsagePage == 0x01 && value.Usage == 0x30)
                    xs.push_back(normalize(value.Value));
                else if (value.UsagePage == 0x01 && value.Usage == 0x31)
                    ys.push_back(normalize(value.Value));
            }
            frame.Count = (std::min)({ xs.size(), ys.size(), frame.Slots.size() });
            for (size_t slot = 0; slot < frame.Count; ++slot)
            {
                frame.Slots[slot].X = xs[slot];
                frame.Slots[slot].Y = ys[slot];
                frame.Slots[slot].Touch = slot < touch.size() && touch[slot];
                frame.Slots[slot].InRange = slot < range.size() && range[slot];
            }
            return frame.Count != 0;
        }

    private:
        // Report 5 also carries the second finger of a real touchscreen
        // gesture. Windows needs a touch contact, not two mouse pointers, for
        // pinch and rotate to reach an application.
        bool TryApplyTouchFrame(const DigitizerContactFrame& frame) noexcept
        {
            // A trackpad hover is never a Windows touch contact.
            if (!m_Profile.Finger || m_TouchUnavailable) return false;
            std::array<size_t, 8> touching{};
            size_t touchingCount = 0;
            for (size_t slot = 0; slot < frame.Count; ++slot)
                if (frame.Slots[slot].Touch) touching[touchingCount++] = slot;
            const bool secondFinger = [&]
            {
                for (size_t index = 0; index < touchingCount; ++index)
                    if (touching[index] != 0) return true;
                return false;
            }();
            if (!secondFinger)
            {
                // Hand every pointer back when the gesture ends.
                if (m_TouchFrame)
                {
                    m_TouchFrame = false;
                    m_TouchLastValid = {};
                    if (FAILED(m_Sink.ApplyTouchContacts(nullptr, 0))) ++InjectFailures;
                }
                return false;
            }

            // Only two pointers are tracked. Keep each finger on the id it
            // already owns, even if iPadOS swaps the two slots.
            size_t slotForId[2] = { touchingCount > 0 ? touching[0] : 0,
                touchingCount > 1 ? touching[1] : 0 };
            if (touchingCount == 2 && m_TouchLastValid[0] && m_TouchLastValid[1])
            {
                const auto& a = frame.Slots[touching[0]];
                const auto& b = frame.Slots[touching[1]];
                const auto distance = [](const DigitizerContactFrame::Slot& slot,
                    uint16_t x, uint16_t y) noexcept
                {
                    const int64_t dx = static_cast<int64_t>(slot.X) - x;
                    const int64_t dy = static_cast<int64_t>(slot.Y) - y;
                    return dx * dx + dy * dy;
                };
                const auto straight = distance(a, m_TouchLastX[0], m_TouchLastY[0]) +
                    distance(b, m_TouchLastX[1], m_TouchLastY[1]);
                const auto swapped = distance(a, m_TouchLastX[1], m_TouchLastY[1]) +
                    distance(b, m_TouchLastX[0], m_TouchLastY[0]);
                if (swapped < straight)
                    std::swap(slotForId[0], slotForId[1]);
            }

            std::array<SidecarTouchContact, 2> contacts{};
            size_t contactCount = 0;
            for (size_t id = 0; id < 2; ++id)
            {
                if (id >= touchingCount) break;
                const auto& slot = frame.Slots[slotForId[id]];
                auto& contact = contacts[contactCount++];
                contact.Index = static_cast<uint8_t>(id);
                contact.Touching = true;
                contact.InRange = true;
                contact.NormalizedX = slot.X;
                contact.NormalizedY = slot.Y;
                m_TouchLastX[id] = slot.X;
                m_TouchLastY[id] = slot.Y;
                m_TouchLastValid[id] = true;
            }
            const HRESULT hr = m_Sink.ApplyTouchContacts(
                contacts.data(), contactCount);
            if (FAILED(hr))
            {
                ++InjectFailures;
                m_TouchFrame = false;
                m_TouchLastValid = {};
                // A host without touch injection must keep the single-finger
                // mouse path instead of failing on every gesture frame.
                if (++m_TouchFailures >= 3) m_TouchUnavailable = true;
                return false;
            }
            m_TouchFailures = 0;
            if (!m_TouchFrame) std::printf("{\"hidrelay_multitouch\":true}\n");
            m_TouchFrame = true;
            ++TouchFrames;
            TouchContacts.fetch_add(contactCount, std::memory_order_relaxed);
            return true;
        }

        void ApplyGesture(const HidRelayGestureSample& sample) noexcept
        {
            if (!InjectionEnabled() || !m_Profile.Mouse || !m_GestureEnabled)
            {
                m_Gesture.Reset();
                return;
            }
            // Gesture lanes are only meaningful inside a continuous stream.
            // A single stray report must never move the wheel: reset the
            // tracker so it re-origins instead of emitting a delta.
            const ULONGLONG now = GetTickCount64();
            if (m_LastGestureMs && now - m_LastGestureMs > 400) m_Gesture.Reset();
            m_LastGestureMs = now;
            if (sample.HasRotation || sample.HasScale || sample.HasScroll)
                m_LastGestureLaneMs = now;
            HidRelayGestureTracker::Intent intent{};
            if (!m_Gesture.Observe(sample, intent)) return;
            if (intent.ZoomTicks != 0)
            {
                if (SUCCEEDED(m_DesktopSink.ApplyZoom(intent.ZoomTicks)))
                    ZoomTicks.fetch_add(static_cast<unsigned long long>(
                        std::abs(intent.ZoomTicks)), std::memory_order_relaxed);
                else ++InjectFailures;
            }
            if (intent.WheelTicks != 0 || intent.PanTicks != 0)
            {
                if (SUCCEEDED(m_DesktopSink.ApplyWheel(
                        intent.WheelTicks * WHEEL_DELTA,
                        intent.PanTicks * WHEEL_DELTA)))
                {
                    ++WheelEvents;
                    ScrollTicks.fetch_add(static_cast<unsigned long long>(
                        std::abs(intent.WheelTicks) + std::abs(intent.PanTicks)),
                        std::memory_order_relaxed);
                }
                else ++InjectFailures;
            }
        }

        void ApplyRelativeVendorSample(const HidRelayRelativeSample& sample) noexcept
        {
            ++RelativeVendor;
            if (sample.Wheel || sample.Pan) ++WheelEvents;
            if (!InjectionEnabled() || !m_Profile.Mouse) return;
            // Wheel-only samples must not interrupt a held report-5 drag.
            if (m_DesktopDown && !m_VendorButtons && (sample.HasMotion || sample.HasButtons))
                return;
            if (sample.HasButtons) m_VendorButtons = sample.Buttons;
            if (sample.HasMotion || sample.HasButtons)
                RecordPointer(m_DesktopSink.ApplyRelativePointer(
                    sample.X, sample.Y, m_VendorButtons), m_DesktopDown,
                    (m_VendorButtons & SidecarPointerPrimaryButton) != 0);
            if ((sample.Wheel || sample.Pan) &&
                FAILED(m_DesktopSink.ApplyWheel(sample.Wheel, sample.Pan))) ++InjectFailures;
        }

        // A two-finger gesture on the trackpad can also arrive as two absolute
        // report-5 contacts. Derive the same intents from the contact geometry
        // when report 6 is not carrying lanes. Returns true when the frame was
        // consumed as a gesture, so the single-pointer path stays untouched.
        bool ApplyTrackpadTwoFingerGesture(
            const DigitizerContactFrame& frame) noexcept
        {
            if (!m_GestureEnabled || !m_Profile.Mouse)
            {
                m_TrackpadGestureValid = false;
                return false;
            }
            std::array<size_t, 2> touching{};
            size_t count = 0;
            for (size_t slot = 0; slot < frame.Count && count < touching.size(); ++slot)
                if (frame.Slots[slot].Touch) touching[count++] = slot;
            if (count < 2)
            {
                m_TrackpadGestureValid = false;
                return false;
            }
            const auto& a = frame.Slots[touching[0]];
            const auto& b = frame.Slots[touching[1]];
            const double centerX = (static_cast<double>(a.X) + b.X) / 2.0;
            const double centerY = (static_cast<double>(a.Y) + b.Y) / 2.0;
            const double dx = static_cast<double>(a.X) - b.X;
            const double dy = static_cast<double>(a.Y) - b.Y;
            const double distance = std::sqrt(dx * dx + dy * dy);
            // Two contacts are a gesture, never a press.
            if (m_DesktopDown) ReleaseTrackpad();
            ++TrackpadGestureFrames;
            const bool had = m_TrackpadGestureValid;
            const double previousX = m_TrackpadCenterX;
            const double previousY = m_TrackpadCenterY;
            const double previousDistance = m_TrackpadDistance;
            m_TrackpadGestureValid = true;
            m_TrackpadCenterX = centerX;
            m_TrackpadCenterY = centerY;
            m_TrackpadDistance = distance;
            if (!had) return true;
            // Report 6 is the verified carrier. Never apply the same gesture
            // twice when it already delivered lanes.
            const ULONGLONG now = GetTickCount64();
            if (m_LastGestureLaneMs && now - m_LastGestureLaneMs < 400) return true;

            HidRelayContactGesture gesture{};
            if (!MapHidRelayTwoFingerGesture(centerX, centerY, distance,
                    previousX, previousY, previousDistance,
                    m_DesktopWidth, m_DesktopHeight, gesture))
                return true;
            ++TrackpadGestureEvents;
            if (gesture.ZoomTicks != 0)
            {
                if (SUCCEEDED(m_DesktopSink.ApplyZoom(gesture.ZoomTicks)))
                    ZoomTicks.fetch_add(static_cast<unsigned long long>(
                        std::abs(gesture.ZoomTicks)), std::memory_order_relaxed);
                else ++InjectFailures;
            }
            if (gesture.WheelTicks != 0 || gesture.PanTicks != 0)
            {
                if (SUCCEEDED(m_DesktopSink.ApplyWheel(
                        gesture.WheelTicks * WHEEL_DELTA,
                        gesture.PanTicks * WHEEL_DELTA)))
                {
                    ++WheelEvents;
                    ScrollTicks.fetch_add(static_cast<unsigned long long>(
                        std::abs(gesture.WheelTicks) + std::abs(gesture.PanTicks)),
                        std::memory_order_relaxed);
                }
                else ++InjectFailures;
            }
            return true;
        }

        // Contact 0 keeps the verified single-pointer behaviour. Any additional
        // touching slot becomes a Windows touch contact so a two-finger pinch
        // reaches the application.
        bool ApplyDigitizerReport(const uint8_t* report, size_t size) noexcept
        {
            try
            {
                DigitizerContactFrame frame{};
                if (!DecodeDigitizerContacts(m_Descriptor, report, size, frame))
                    return false;
                ++Digitizer5;
                if (frame.Count > 1) ++SecondSlot5;
                size_t extraTouching = 0;
                for (size_t slot = 1; slot < frame.Count; ++slot)
                    if (frame.Slots[slot].Touch) ++extraTouching;
                if (extraTouching) SecondTouch5.fetch_add(extraTouching,
                    std::memory_order_relaxed);

                const auto& first = frame.Slots[0];
                if (first.InRange) ++Range5;
                if (first.Touch) ++Contact5;
                LastTouching = first.Touch;
                LastX = first.X;
                LastY = first.Y;
                if (!InjectionEnabled()) return true;

                const bool active = first.InRange || first.Touch;
                const auto source = m_Source.Observe(active, first.Touch,
                    GetTickCount64(), first.X, first.Y);
                if (source == HidRelayContactSource::Kind::Trackpad)
                {
                    if (ApplyTrackpadTwoFingerGesture(frame)) return true;
                    if (m_TrackpadMode && !m_VendorButtons && !m_Case4Down &&
                        (!m_PenDown || m_DesktopDown))
                        ApplyTrackpadPosition(first.X, first.Y, active, first.Touch);
                    return true;
                }
                if (source != HidRelayContactSource::Kind::Finger || !m_Profile.Finger)
                    return true;

                if (TryApplyTouchFrame(frame)) return true;
                if (!first.Touch)
                {
                    // Never move to the zero coordinates of an empty lift.
                    if (m_MouseDown)
                        RecordPointer(m_Sink.ApplyRelativePointer(0, 0, 0),
                            m_MouseDown, false);
                }
                else
                {
                    uint16_t x = first.X, y = first.Y;
                    MapContent(x, y);
                    RecordPointer(m_Sink.ApplyPointer({ x, y,
                        SidecarPointerPrimaryButton }), m_MouseDown, true);
                }
                return true;
            }
            catch (...) { return false; }
        }

        void ApplyCase4(const SidecarHidRelayReportData& report) noexcept
        {
            SidecarHidRelayCase4FilterValues values{};
            if (FAILED(DecodeSidecarHidRelayCase4FilterValues(report, values)))
                return;

            LastTouching.store(values.IsTouching, std::memory_order_relaxed);

            SidecarHidRelayCase4PositionAxes axes{};
            const HRESULT mapResult =
                MapSidecarHidRelayCase4PositionAxes(values, axes);
            if (mapResult != S_OK)
                return;

            LastX.store(static_cast<int>(axes.Axis1), std::memory_order_relaxed);
            LastY.store(static_cast<int>(axes.Axis2), std::memory_order_relaxed);

            // Preserve a Pencil stroke through zero pressure/tilt samples,
            // including the final release. Never route its up to the mouse.
            const bool isPen = m_PenActive || values.Index6Raw != 0 ||
                values.Index7SignedRaw != 0 || values.Index8SignedRaw != 0;
            m_PenActive = isPen && values.ReportByte5Flags != 0;
            if (isPen)
                Case4Pen.fetch_add(1, std::memory_order_relaxed);
            else
                Case4Trackpad.fetch_add(1, std::memory_order_relaxed);
            LastPressure.store(static_cast<int>(values.Index6Raw),
                std::memory_order_relaxed);
            LastTiltX.store(static_cast<int>(values.Index7SignedRaw),
                std::memory_order_relaxed);
            LastTiltY.store(static_cast<int>(values.Index8SignedRaw),
                std::memory_order_relaxed);
            LastFlags.store(static_cast<int>(values.ReportByte5Flags),
                std::memory_order_relaxed);
            if (!isPen)
            {
                if (InjectionEnabled() && m_Profile.Mouse && (!m_DesktopDown || m_Case4Down))
                {
                    ApplyRelative(m_Trackpad4, axes.Axis1, axes.Axis2,
                        values.ReportByte5Flags != 0, values.IsTouching);
                    m_Case4Down = m_DesktopDown;
                }
                return;
            }
            if (m_Profile.Pen == SidecarInputProfile::Pencil::Off && InjectionEnabled()) return;
            MapContent(axes.Axis1, axes.Axis2);
            if (m_Profile.Pen != SidecarInputProfile::Pencil::Mouse)
            {
                m_DisplayPointer.Reset();
                SidecarPenEvent pen{};
                pen.NormalizedX = axes.Axis1;
                pen.NormalizedY = axes.Axis2;
                pen.InRange = values.ReportByte5Flags != 0;
                pen.Touching = values.IsTouching;
                uint16_t pressure = 0;
                if (SUCCEEDED(MapSidecarNormalizedPenPressure(
                        values.Pressure, pressure)))
                {
                    pen.HasPressure = true;
                    pen.Pressure = pen.Touching ? pressure : 0;
                    WindowsPressure = pen.Pressure;
                    if (pen.Pressure)
                    {
                        ++PenPressureSamples;
                        if (values.Index6Raw > PressurePeak.load()) PressurePeak = values.Index6Raw;
                    }
                }
                int16_t tilt = 0;
                if (SUCCEEDED(MapSidecarNormalizedPenTiltToWindowsDegrees(
                        values.TiltX, tilt)))
                {
                    pen.HasTiltX = true;
                    pen.TiltX = tilt;
                }
                if (SUCCEEDED(MapSidecarNormalizedPenTiltToWindowsDegrees(
                        values.TiltY, tilt)))
                {
                    pen.HasTiltY = true;
                    pen.TiltY = tilt;
                }
                if (values.HasRoll)
                {
                    long rotation = std::lround(values.Roll * 360.0) % 360;
                    if (rotation < 0) rotation += 360;
                    pen.HasRotation = true;
                    pen.Rotation = static_cast<uint16_t>(rotation);
                }
                if (!InjectionEnabled()) return;
                if (!m_PenFallbackStroke)
                {
                    if (!pen.InRange && !m_PenInRange) return;
                    bool created = false;
                    bool retried = false;
                    const HRESULT hr = SubmitHidRelayPen(pen, m_PenDown, created, retried,
                        [this](const SidecarPenEvent& sample, bool& device)
                        {
                            return m_Sink.ApplyPen(sample, &device);
                        });
                    if (retried)
                    {
                        ++PenRetries;
                        if (SUCCEEDED(hr)) ++PenRecovered;
                    }
                    if (created) PenDevice = true;
                    if (SUCCEEDED(hr))
                    {
                        ++PenInjected;
                        m_PenInRange = pen.InRange;
                        RecordPointer(hr, m_PenDown, pen.Touching);
                        return;
                    }
                    PenError = static_cast<int>(hr);
                    // Never begin a second, mouse stroke on a transient Ink
                    // update failure. The next sample retries the pen.
                    if (m_PenDown) { ++InjectFailures; return; }
                }
                ++PenFallback;
                m_PenFallbackStroke = pen.Touching;
            }
            if (InjectionEnabled())
                RecordPointer(m_Sink.ApplyPointer({ axes.Axis1, axes.Axis2,
                    values.IsTouching ? SidecarPointerPrimaryButton : 0 }),
                    m_MouseDown, values.IsTouching);
        }

        NativeSidecarInputSink m_Sink;
        NativeSidecarInputSink m_DesktopSink;
        bool m_TrackpadMode = false;
        bool m_PenActive = false, m_PenFallbackStroke = false, m_PenInRange = false;
        bool m_PenDown = false, m_MouseDown = false, m_DesktopDown = false;
        int m_DesktopWidth = 0, m_DesktopHeight = 0;
        uint32_t m_VendorButtons = 0;
        SidecarInputProfile m_Profile{};
        HidRelayContactSource m_Source;
        HidRelayTrackpad m_Trackpad4{}, m_Trackpad5{};
        HidRelayDisplayPointer m_DisplayPointer;
        HidRelayTrackpadButton m_TrackpadButton;
        HidRelayPointerConvergence m_Convergence;
        HidRelayGestureTracker m_Gesture;
        bool m_TouchFrame = false, m_TouchUnavailable = false;
        bool m_GestureEnabled = true;
        ULONGLONG m_LastGestureMs = 0;
        ULONGLONG m_LastGestureLaneMs = 0;
        bool m_TrackpadGestureValid = false;
        double m_TrackpadCenterX = 0.0, m_TrackpadCenterY = 0.0;
        double m_TrackpadDistance = 0.0;
        int m_TouchFailures = 0;
        std::array<bool, 2> m_TouchLastValid{};
        std::array<uint16_t, 2> m_TouchLastX{}, m_TouchLastY{};
        bool m_Outside = false, m_Case4Down = false;
        RECT m_Desktop{};
        RECT m_Target{};
        bool m_Fit = false, m_Crop = false, m_PipeSource = false;
        int m_StreamWidth = 0, m_StreamHeight = 0;
        HidReportDescriptor m_Descriptor;
        // The translator embeds per-report key-state arrays.
        // Keep it off the stack so the bridge remains cheap to instantiate.
        std::unique_ptr<HidInputEventTranslator> m_Translator =
            std::make_unique<HidInputEventTranslator>();
        bool m_HasDescriptor = false;
        std::array<unsigned long long, 256> m_ReportIdCounts{};
        std::atomic<unsigned long long> Case4Pen{ 0 };
        std::atomic<unsigned long long> Case4Trackpad{ 0 };
        std::atomic<unsigned long long> Range5{ 0 };
        std::atomic<unsigned long long> Contact5{ 0 };
        std::atomic<unsigned long long> Aligned5{ 0 }, Outside5{ 0 };
        std::atomic<unsigned long long> Held5{ 0 }, Deferred5{ 0 }, DragCrossings5{ 0 };
        std::atomic<unsigned long long> Digitizer5{ 0 };
        std::atomic<unsigned long long> SecondSlot5{ 0 };
        std::atomic<unsigned long long> SecondTouch5{ 0 };
        std::atomic<unsigned long long> TouchFrames{ 0 };
        std::atomic<unsigned long long> TouchContacts{ 0 };
        std::atomic<unsigned long long> Gesture6{ 0 };
        std::atomic<unsigned long long> Rotation6{ 0 };
        std::atomic<unsigned long long> ZoomTicks{ 0 };
        std::atomic<unsigned long long> ScrollTicks{ 0 };
        std::atomic<unsigned long long> TrackpadGestureFrames{ 0 };
        std::atomic<unsigned long long> TrackpadGestureEvents{ 0 };
        std::atomic<int> LastRotation6{ 0 };
        std::atomic<int> LastScale6{ 0 };
        std::atomic<int> LastLane0_6{ 0 };
        std::atomic<int> LastLane1_6{ 0 };
        std::atomic<unsigned long long> RelativeVendor{ 0 };
        std::atomic<unsigned long long> WheelEvents{ 0 };
        std::atomic<unsigned long long> PenInjected{ 0 };
        std::atomic<unsigned long long> PenRetries{ 0 }, PenRecovered{ 0 };
        std::atomic<unsigned long long> PenFallback{ 0 };
        std::atomic<unsigned long long> PenPressureSamples{ 0 };
        std::atomic<int> PressurePeak{ 0 };
        std::atomic<int> WindowsPressure{ 0 };
        std::atomic<int> PenError{ 0 };
        std::atomic<bool> PenDevice{ false };
        std::atomic<int> LastPressure{ 0 };
        std::atomic<int> LastTiltX{ 0 };
        std::atomic<int> LastTiltY{ 0 };
        std::atomic<int> LastFlags{ 0 };
        std::atomic<unsigned long long> RawDescriptors{ 0 };
        std::atomic<unsigned long long> RawReports{ 0 };
        std::atomic<unsigned long long> TranslatedEvents{ 0 };
        std::atomic<unsigned long long> KeyboardEvents{ 0 };
        std::atomic<unsigned long long> PointerEvents{ 0 };
        std::atomic<unsigned long long> UnhandledReports{ 0 };
        std::atomic<bool> m_InjectionEnabled{ false };
        std::atomic<unsigned long long> Messages{ 0 };
        std::atomic<unsigned long long> ReportMaps{ 0 };
        std::atomic<unsigned long long> Undecodable{ 0 };
        std::atomic<unsigned long long> Case4{ 0 };
        std::atomic<unsigned long long> Case5{ 0 };
        std::atomic<unsigned long long> Case6{ 0 };
        std::atomic<unsigned long long> Case7{ 0 };
        std::atomic<unsigned long long> PointerMoves{ 0 };
        std::atomic<unsigned long long> PointerDowns{ 0 };
        std::atomic<unsigned long long> PointerUps{ 0 };
        std::atomic<unsigned long long> InjectFailures{ 0 };
        std::atomic<unsigned long long> ReportMapKeyMask{ 0 };
        std::atomic<bool> LastTouching{ false };
        std::atomic<int> LastX{ 0 };
        std::atomic<int> LastY{ 0 };
    };
}
