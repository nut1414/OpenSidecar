#pragma once

#include "../OpenSidecarEncoder/NativeSidecarHidRelayInputBridge.h"

namespace OpenSidecar
{
    // Exercise INPUT construction and the installed layout without SendInput.
    inline bool TestHidKeyboard(const HidReportDescriptor& descriptor)
    {
        auto translator = std::make_unique<HidInputEventTranslator>();
        std::vector<HidTranslatedEvent> events;
        auto send = [&](uint8_t mods, uint8_t usage, uint8_t second = 0)
        {
            const uint8_t report[] = { 1, mods, usage, second, 0, 0, 0, 0 };
            return translator->Translate(descriptor, report, sizeof(report), events) == S_OK;
        };
        auto check = [&](size_t i, WORD scan, DWORD flags)
        {
            INPUT input{};
            return i < events.size() && events[i].Kind == HidTranslatedEventKind::Keyboard &&
                NativeSidecarInputSink::BuildKeyboardInput(events[i].Keyboard, input) == S_OK &&
                input.type == INPUT_KEYBOARD && !input.ki.wVk && input.ki.wScan == scan &&
                input.ki.dwFlags == (KEYEVENTF_SCANCODE | flags);
        };
        const HKL layout = GetKeyboardLayout(0);
        const WORD lang = LOWORD(reinterpret_cast<ULONG_PTR>(layout));
        struct Key { uint8_t Usage, Scan; wchar_t Italian, US; };
        const Key keys[] = {
            { 0x04, 0x1e, L'a', L'a' }, { 0x35, 0x29, L'\\', L'\x60' },
            { 0x2d, 0x0c, L'\'', L'-' }, { 0x2e, 0x0d, L'\xec', L'=' },
            { 0x2f, 0x1a, L'\xe8', L'[' }, { 0x30, 0x1b, L'+', L']' },
            { 0x33, 0x27, L'\xf2', L';' }, { 0x34, 0x28, L'\xe0', L'\'' },
            { 0x32, 0x2b, L'\xf9', L'\\' }, { 0x64, 0x56, L'<', 0 },
            { 0x38, 0x35, L'-', L'/' },
        };
        for (const auto& k : keys)
        {
            if (!send(0, k.Usage) || !check(0, k.Scan, 0)) return false;
            const wchar_t expected = lang == 0x410 ? k.Italian : lang == 0x409 ? k.US : 0;
            if (expected)
            {
                BYTE state[256]{};
                wchar_t text[8]{};
                const UINT vk = MapVirtualKeyExW(k.Scan, MAPVK_VSC_TO_VK_EX, layout);
                if (ToUnicodeEx(vk, k.Scan, state, text, 8, 4, layout) != 1 ||
                    text[0] != expected) return false;
            }
            if (!send(0, 0) || !check(0, k.Scan, KEYEVENTF_KEYUP)) return false;
        }
        if (!send(0x40, 0x33) || !check(0, 0x38, KEYEVENTF_EXTENDEDKEY) ||
            !check(1, 0x27, 0) || !send(0, 0) || !check(0, 0x27, KEYEVENTF_KEYUP) ||
            !check(1, 0x38, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP)) return false;
        if (!send(0, 0x28, 0x58) || !check(0, 0x1c, 0) ||
            !check(1, 0x1c, KEYEVENTF_EXTENDEDKEY) ||
            FAILED(translator->Reset(events)) || !check(0, 0x1c, KEYEVENTF_KEYUP) ||
            !check(1, 0x1c, KEYEVENTF_EXTENDEDKEY | KEYEVENTF_KEYUP)) return false;
        std::printf("HID keyboard scan codes passed, layout=%s\n",
            lang == 0x410 ? "Italian" : lang == 0x409 ? "US" : "scan-only");
        return true;
    }

    inline bool TestDisplayPointer()
    {
        const RECT ipad{ -2732, 377, 0, 2425 };
        auto primary = [](POINT across, RECT& monitor)
        {
            monitor = { 0, 0, 1920, 1080 };
            return PtInRect(&monitor, across) != FALSE;
        };
        HidRelayDisplayPointer pointer;
        // Point lookup alone misses the lower two thirds of this side.
        pointer.Step(ipad, 42000, 40000, 0, primary);
        if (pointer.Step(ipad, 64000, 40000, 20, primary).Outside) return false;
        const auto facing = [&](POINT across, RECT& monitor)
        {
            if (primary(across, monitor)) return true;
            const auto strip = HidRelayDisplayPointer::FacingStrip(ipad, across);
            RECT overlap{};
            return IntersectRect(&overlap, &strip, &monitor) != FALSE;
        };
        pointer.Reset();
        pointer.Step(ipad, 51000, 54000, 0, facing);
        const auto projected = pointer.Step(ipad, 53000, 54000, 40, facing, true);
        const auto jitter = pointer.Step(ipad, 52900, 54000, 45, facing, true);
        const auto returned = pointer.Step(ipad, 46000, 54000, 60, facing, true);
        if (!projected.Outside || !jitter.Outside || returned.Outside ||
            projected.Pixel.x > 8 || projected.Pixel.y < 800 || projected.Pixel.y >= 1080) return false;
        // A diagonal neighbour with no shared side must never receive a swipe.
        RECT diagonal{ 0, 2425, 1920, 3505 }, overlap{};
        const auto strip = HidRelayDisplayPointer::FacingStrip(ipad, {0, 2350});
        if (IntersectRect(&overlap, &strip, &diagonal)) return false;
        // Precise edge work at low speed should not transfer the cursor.
        for (int i = 0; i <= 20; ++i)
            if (pointer.Step(ipad, static_cast<uint16_t>(45535 + 1000 * i),
                    12000, 200 + 50 * i, primary).Outside) return false;
        pointer.Step(ipad, 44000, 12000, 2000, primary);
        const auto cross = pointer.Step(ipad, 55000, 12000, 2020, primary);
        const auto farEdge = pointer.Step(ipad, 65487, 12000, 2040, primary);
        pointer.Lift();
        const auto click = pointer.Step(ipad, 65487, 12000, 2200, primary);
        const auto back = pointer.Step(ipad, 32768, 32768, 2220, primary);
        if (!cross.Outside || !farEdge.Outside || !click.Outside || back.Outside ||
            cross.Pixel.x < 0 || farEdge.Pixel.x != 1919 || click.Pixel.x != farEdge.Pixel.x ||
            back.Pixel.x != -1366 || back.Pixel.y != 1401) return false;
        // Reverse the layout and verify a return from a display above.
        const RECT below{ 0, 1080, 1920, 2160 };
        pointer.Reset();
        pointer.Step(below, 32768, 18000, 0, primary);
        const auto above = pointer.Step(below, 32768, 5000, 15, primary);
        const auto home = pointer.Step(below, 32768, 32768, 30, primary);
        return above.Outside && above.Pixel.y < 1080 && !home.Outside &&
            home.Pixel.x == 960 && home.Pixel.y == 1620;
    }

    inline bool TestTrackpadDrag()
    {
        using Action = HidRelayTrackpadButton::Action;
        HidRelayTrackpadButton button;
        HidRelayDisplayPointer pointer;
        const RECT ipad{ -2732, 377, 0, 2425 };
        auto primary = [](POINT across, RECT& monitor)
        {
            monitor = { 0, 0, 1920, 1080 };
            return PtInRect(&monitor, across) != FALSE;
        };
        bool down = false, outside = false;
        int presses = 0, releases = 0, crossings = 0, deferred = 0;
        auto consume = [&](uint16_t x, bool active, bool contact, ULONGLONG time)
        {
            if (button.ReleaseDue(time)) return false;
            const auto action = button.Observe(active, contact, down, time);
            if (action == Action::Defer) { ++deferred; return down; }
            if (action == Action::Lift)
            {
                if (down) ++releases;
                down = false;
                return true;
            }
            const auto pos = pointer.Step(ipad, x, 12000, time, primary);
            if (action == Action::Pressed && !down) ++presses;
            if (down && pos.Outside != outside) ++crossings;
            outside = pos.Outside;
            down = action == Action::Pressed;
            return true;
        };
        // One second of interleaved contact/hover used to create 44 clicks.
        // Drag the title bar across the real offset seam in both directions.
        for (int i = 0; i < 44; ++i)
        {
            const auto x = static_cast<uint16_t>(31000 + 1400 * (i < 22 ? i : 43 - i));
            if (!consume(x, true, true, i * 22) ||
                !consume(x, true, false, i * 22 + 10)) return false;
        }
        if (!consume(0, false, false, 970) || down || outside || presses != 1 ||
            releases != 1 || deferred != 44 || crossings != 2) return false;

        // A lift between taps takes effect immediately, even inside 75 ms.
        for (ULONGLONG time : { 1000ull, 1050ull })
            if (!consume(32000, true, true, time) || !consume(0, false, false, time + 10))
                return false;
        if (presses != 3 || releases != 3) return false;

        // Pausing while pressed does not drop the drag. Sustained hover
        // arms a bounded release even when there are no more HID packets.
        if (button.Observe(true, true, false, 1100) != Action::Pressed ||
            button.ReleaseDue(3100) ||
            button.Observe(true, false, true, 3100) != Action::Defer ||
            button.Observe(true, false, true, 3150) != Action::Defer ||
            button.ReleaseDue(3239) || !button.ReleaseDue(3240) ||
            button.ReleaseDue(3240, 240) || !button.ReleaseDue(3340, 240)) return false;
        std::printf("Trackpad drag passed: 44 contacts, one press/release, two crossings.\n");
        return true;
    }

    inline bool TestPenRecovery()
    {
        SidecarPenEvent sample{};
        sample.InRange = sample.Touching = sample.HasPressure = true;
        sample.HasTiltX = sample.HasTiltY = sample.HasRotation = true;
        sample.NormalizedX = 21345;
        sample.NormalizedY = 41234;
        sample.Pressure = 309;
        auto check = [&](bool held, HRESULT first, HRESULT second, bool retry)
        {
            int calls = 0;
            bool device = false, retried = false;
            const auto result = SubmitHidRelayPen(sample, held, device, retried,
                [&](const SidecarPenEvent& e, bool& created) -> HRESULT
                {
                    created = true;
                    if (++calls == 1) return first;
                    if (e.HasTiltX || e.HasTiltY || e.HasRotation || !e.HasPressure ||
                        e.Pressure != 309 || e.NormalizedX != 21345 || e.NormalizedY != 41234 ||
                        !e.Touching || !e.InRange) return E_UNEXPECTED;
                    return second;
                });
            return retried == retry && calls == (retry ? 2 : 1) && result == (retry ? second : first);
        };
        if (!check(true, E_INVALIDARG, S_OK, true) ||
            !check(true, E_INVALIDARG, E_INVALIDARG, true) ||
            !check(false, E_INVALIDARG, S_OK, false) ||
            !check(true, S_OK, S_OK, false) || !check(true, E_FAIL, S_OK, false)) return false;
        sample.Touching = false;
        if (!check(true, E_INVALIDARG, S_OK, false)) return false;
        std::printf("Pen recovery passed: pressure retained, no duplicate down/up.\n");
        return true;
    }

    inline bool TestLiveSettings()
    {
        using Profile = SidecarInputProfile;
        if (Profile::Decode("V1-1114222").Enabled() || Profile::Decode("v1-111").Enabled() ||
            Profile::Decode("off").Enabled() || !Profile::Decode(" BOTH\r\n").Mouse ||
            Profile::Decode("trackpad").Trackpad != Profile::Pad::Swipe) return false;
        for (int mask = 0; mask < 8; ++mask)
            for (int pad = 0; pad <= 3; ++pad)
                for (int pen = 0; pen <= 2; ++pen)
                    for (int drag = 0; drag <= 2; ++drag)
                        for (int swipe = 0; swipe <= 2; ++swipe)
                        {
                            Profile a{ bool(mask & 1), bool(mask & 2), bool(mask & 4),
                                Profile::Pad(pad), Profile::Pencil(pen), Profile::Level(drag), Profile::Level(swipe) };
                            if (Profile::Decode(a.Encode()).Encode() != a.Encode()) return false;
                        }
        using Kind = HidRelayContactSource::Kind;
        HidRelayContactSource source;
        if (source.Observe(true, false, 1, 2000, 0) != Kind::Trackpad ||
            source.Observe(true, true, 2500, 2100, 0) != Kind::Trackpad ||
            source.Observe(true, false, 2510, 3000, 0) != Kind::Trackpad ||
            source.Observe(true, true, 2610, 7000, 0) != Kind::Trackpad ||
            source.Observe(false, false, 2620, 0, 0) != Kind::Trackpad ||
            source.Observe(true, true, 2800, 7000, 0) != Kind::Trackpad ||
            source.Observe(false, false, 2820, 0, 0) != Kind::Trackpad ||
            source.Observe(true, true, 3000, 42000, 0) != Kind::Finger ||
            source.Observe(false, false, 3020, 0, 0) != Kind::Finger) return false;
        using Action = CaptureTransition::Action;
        const LiveDisplayLayout clone{ {0,0,1920,1080}, {0,0,1920,1080}, 1, false };
        LiveDisplayLayout extended{ {-1920,0,0,1080}, {-1920,0,1920,1080}, 2, true };
        CaptureTransition transition{ clone };
        if (transition.Observe(clone, 0, false) != Action::Keep ||
            transition.Observe({}, 1, false) != Action::Pause ||
            transition.Observe(extended, 10, false) != Action::Wait) return false;
        extended.Target.top = 200;
        if (transition.Observe(extended, 330, false) != Action::Wait ||
            transition.Observe(extended, 675, false) != Action::Wait ||
            transition.Observe(extended, 680, false) != Action::Restart ||
            transition.Observe(clone, 700, false) != Action::Pause ||
            transition.Observe(clone, 1100, false) != Action::Restart ||
            transition.Observe(clone, 1110, true) != Action::Pause ||
            transition.Observe(clone, 1500, true) != Action::Restart ||
            NextCaptureTime(0, 500000) <= 500000) return false;
        uint16_t x = 0, y = 65535;
        HidRelayContentRect::Fit(1920, 1080, 1440, 1080, true).Map(x, y);
        if (x != 8196 || y != 65535) return false;
        std::printf("Live settings passed: 864 profiles, contact routing, crop and display changes.\n");
        return true;
    }

    inline bool TestGestureAndConvergence()
    {
        // The 23-byte report 6 payload verified against the macOS case-6
        // Rotation/Scale/Scroll constructors.
        std::vector<uint8_t> payload(23, 0);
        payload[0] = 6;
        const auto put = [&payload](size_t index, uint16_t value)
        {
            payload[index] = static_cast<uint8_t>(value & 0xFF);
            payload[index + 1] = static_cast<uint8_t>(value >> 8);
        };
        put(5, 6000);   // rotation
        put(7, 2000);   // scale
        put(9, 1000);   // scroll lane 1
        put(11, 3000);  // scroll lane 0
        HidRelayGestureSample sample{};
        if (!DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample) ||
            !sample.HasRotation || sample.RotationRaw != 6000 ||
            !sample.HasScale || sample.ScaleRaw != 2000 ||
            !sample.HasScroll || sample.ScrollLane0Raw != 3000 ||
            sample.ScrollLane1Raw != 1000) return false;
        // A lane above 32767 is the native "absent" marker, and a missing
        // payload must not decode.
        put(7, 0xFFFF);
        if (!DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample) ||
            sample.HasScale || !sample.HasRotation) return false;
        if (DecodeHidRelayGesturePayload(payload.data(), 12, sample)) return false;

        // A pinch reports a growing scale magnitude; only the difference to
        // the gesture target becomes a zoom tick, so a gesture never repeats.
        HidRelayGestureTracker tracker;
        HidRelayGestureTracker::Intent intent{};
        int zoomTicks = 0, wheelTicks = 0, panTicks = 0;
        const uint16_t scales[] = { 1000, 1200, 1600, 2200, 3000 };
        for (uint16_t scale : scales)
        {
            put(7, scale);
            put(9, 0);
            put(11, 0);
            if (!DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample) ||
                !sample.HasScale) return false;
            if (tracker.Observe(sample, intent)) zoomTicks += intent.ZoomTicks;
        }
        if (zoomTicks <= 0) return false;
        // The scale lane disappears when the pinch ends.
        put(7, 0);
        if (!DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample) ||
            sample.HasScale || tracker.Observe(sample, intent)) return false;
        // Two-finger scroll uses the paired lanes and is sign inverted.
        put(9, 2000); put(11, 2000);
        (void)DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample);
        if (tracker.Observe(sample, intent)) return false; // first sample is relative
        put(9, 12000); put(11, 10000);
        (void)DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample);
        if (!tracker.Observe(sample, intent) || intent.WheelTicks >= 0 ||
            intent.PanTicks >= 0) return false;
        wheelTicks += intent.WheelTicks;
        panTicks += intent.PanTicks;
        if (wheelTicks >= 0 || panTicks >= 0) return false;
        // A purely vertical scroll leaves the other lane at zero and must
        // still be a valid pair.
        put(9, 0); put(11, 8000);
        if (!DecodeHidRelayGesturePayload(payload.data(), payload.size(), sample) ||
            !sample.HasScroll || sample.ScrollLane1Raw != 0) return false;

        // Gain below 100% must still land on the exact anchor.
        HidRelayPointerConvergence convergence;
        convergence.Configure(500, 0);
        convergence.Step({ 0, 0 });
        POINT reached{};
        for (int step = 0; step < 24; ++step)
            reached = convergence.Step({ 400, -200 });
        if (reached.x != 400 || reached.y != -200) return false;
        convergence.Reset();
        convergence.Step({ 400, -200 });
        const auto jitter = convergence.Step({ 401, -200 });
        if (jitter.x != 401) return false;
        // The default deadband swallows a one-pixel wobble entirely.
        HidRelayPointerConvergence quiet;
        quiet.Configure(1000, 1500);
        quiet.Step({ 100, 100 });
        if (quiet.Step({ 101, 100 }).x != 100) return false;
        // A two-finger gesture can also arrive as two absolute report-5
        // contacts. Centroid travel is a scroll; a distance change is a pinch.
        HidRelayContactGesture fingers{};
        if (MapHidRelayTwoFingerGesture(30000, 40000, 8000, 30000, 40000, 8000,
                1920, 1080, fingers) || fingers.ZoomTicks || fingers.WheelTicks)
            return false;
        // Fingers moving up the trackpad scroll up: negative y delta, positive
        // wheel, native lane sign inversion preserved.
        if (!MapHidRelayTwoFingerGesture(30000, 32000, 8000, 30000, 40000, 8000,
                1920, 1080, fingers) || fingers.WheelTicks <= 0 ||
            fingers.PanTicks != 0 || fingers.ZoomTicks != 0) return false;
        // Fingers moving right scroll left.
        if (!MapHidRelayTwoFingerGesture(38000, 40000, 8000, 30000, 40000, 8000,
                1920, 1080, fingers) || fingers.PanTicks >= 0) return false;
        // Fingers apart zoom in, together zoom out.
        if (!MapHidRelayTwoFingerGesture(30000, 40000, 8800, 30000, 40000, 8000,
                1920, 1080, fingers) || fingers.ZoomTicks <= 0) return false;
        if (!MapHidRelayTwoFingerGesture(30000, 40000, 7200, 30000, 40000, 8000,
                1920, 1080, fingers) || fingers.ZoomTicks >= 0) return false;
        std::printf("Two-finger contact scroll and pinch mapping passed.\n");
        return true;
    }

    inline bool TestTwoContactDigitizer()
    {
        // Same slot order as the captured iPadOS 26 report 5: contact 0 with a
        // 5-bit index/flags byte, contact 1 with a 4-bit one, then the contact
        // count, the scan time and a 63-byte extension.
        static const uint8_t descriptor[] = {
            0x05,0x0D,0x09,0x04,0xA1,0x01,0x85,0x05,
            0x09,0x38,0x15,0x00,0x25,0x1F,0x75,0x05,0x95,0x01,0x81,0x02,
            0x75,0x01,0x95,0x01,0x81,0x01,
            0x05,0x0D,0x09,0x33,0x09,0x32,0x15,0x00,0x25,0x01,0x75,0x01,
            0x95,0x02,0x81,0x02,
            0x05,0x01,0x09,0x30,0x09,0x31,0x15,0x00,0x26,0xFF,0x7F,0x75,
            0x10,0x95,0x02,0x81,0x02,
            0x05,0x0D,0x09,0x38,0x15,0x00,0x25,0x0F,0x75,0x04,0x95,0x01,
            0x81,0x02,
            0x05,0x0D,0x09,0x33,0x09,0x32,0x15,0x00,0x25,0x01,0x75,0x01,
            0x95,0x02,0x81,0x02,
            0x75,0x02,0x95,0x01,0x81,0x01,
            0x05,0x01,0x09,0x30,0x09,0x31,0x15,0x00,0x26,0xFF,0x7F,0x75,
            0x10,0x95,0x02,0x81,0x02,
            0x05,0x0D,0x09,0x54,0x15,0x00,0x25,0x0F,0x75,0x08,0x95,0x01,
            0x81,0x02,
            0x09,0x56,0x15,0x00,0x27,0xFF,0xFF,0x00,0x00,0x75,0x10,0x95,
            0x01,0x81,0x02,
            0x06,0x1A,0xFF,0x09,0x11,0x15,0x00,0x26,0xFF,0x00,0x75,0x08,
            0x95,0x3F,0x81,0x02,
            0xC0,
        };
        HidReportDescriptor parsed;
        if (FAILED(parsed.Parse(descriptor, sizeof(descriptor))) ||
            parsed.ReportBytes(5) != 77) return false;

        std::vector<uint8_t> report(23, 0);
        report[0] = 5;
        report[1] = 0xC0;             // contact 0: touch and in range
        report[2] = 0x00; report[3] = 0x40;   // X0
        report[4] = 0x00; report[5] = 0x20;   // Y0
        report[6] = 0x30;             // contact 1: touch and in range
        report[7] = 0x80; report[8] = 0x60;   // X1
        report[9] = 0x00; report[10] = 0x50;  // Y1
        report[11] = 2;               // contact count
        report[12] = 0x34; report[13] = 0x12; // scan time
        OpenSidecar::NativeSidecarHidRelayInputBridge::DigitizerContactFrame frame{};
        if (!OpenSidecar::NativeSidecarHidRelayInputBridge::DecodeDigitizerContacts(
                parsed, report.data(), report.size(), frame)) return false;
        if (frame.Count != 2 || !frame.Slots[0].Touch || !frame.Slots[0].InRange ||
            !frame.Slots[1].Touch || !frame.Slots[1].InRange ||
            frame.Slots[0].X < 32000 || frame.Slots[0].X > 33000 ||
            frame.Slots[1].X < 49000 || frame.Slots[1].X > 50000 ||
            frame.Slots[1].Y <= frame.Slots[0].Y) return false;
        if (!frame.HasContactCount || frame.ContactCount != 2 ||
            !frame.HasScanTime || frame.ScanTime != 0x1234) return false;

        // Slot 1 flags clear themselves on lift; the slot still decodes.
        report[6] = 0x00;
        report[11] = 1;
        if (!OpenSidecar::NativeSidecarHidRelayInputBridge::DecodeDigitizerContacts(
                parsed, report.data(), report.size(), frame) ||
            frame.Slots[1].Touch || frame.Slots[1].InRange ||
            !frame.Slots[0].Touch) return false;

        // A truncated report cannot read the second contact at all.
        if (!OpenSidecar::NativeSidecarHidRelayInputBridge::DecodeDigitizerContacts(
                parsed, report.data(), 6, frame) ||
            frame.Count != 1 || !frame.Slots[0].Touch ||
            !frame.Slots[0].InRange || frame.Slots[1].Touch) return false;
        std::printf("Two-contact digitizer decode passed: slots, count, scan time, lift.\n");
        return true;
    }

    inline bool TestHidRelayInputBridge()
    {
        if (!TestDisplayPointer() || !TestTrackpadDrag() || !TestLiveSettings() ||
            !TestPenRecovery() || !TestGestureAndConvergence() ||
            !TestTwoContactDigitizer())
        {
            std::fwprintf(stderr, L"HIDRelay display crossing or return alignment failed.\n");
            return false;
        }
        // iPadOS 18 legacy case-4 report map.
        std::array<uint8_t, 21> case4Report{};
        case4Report[0] = 4;
        case4Report[1] = 0x00; case4Report[2] = 0x40;
        case4Report[3] = 0x00; case4Report[4] = 0x20;
        case4Report[5] = 0x02;
        case4Report[6] = 0x80;
        auto legacyMap = OpenSidecar::RapportOpackValue::IntegerMap({
            { 4, OpenSidecar::RapportOpackValue::Data(
                std::vector<uint8_t>(case4Report.begin(), case4Report.end())) },
        });
        std::vector<uint8_t> legacyBytes;
        if (FAILED(OpenSidecar::EncodeRapportOpack(legacyMap, legacyBytes)))
            return false;
        OpenSidecar::NativeSidecarHidRelayInputBridge legacyBridge;
        if (FAILED(legacyBridge.Consume(legacyBytes.data(), legacyBytes.size())))
            return false;
        auto legacyStats = legacyBridge.GetSnapshot();
        if (legacyStats.Case4 != 1 || !legacyStats.LastTouching)
        {
            std::fwprintf(stderr, L"HIDRelay legacy case-4 decode failed.\n");
            return false;
        }

        // iPadOS 26 raw HID descriptor + keyboard report.
        static const uint8_t keyboardDescriptor[] = {
            0x05,0x01,0x09,0x06,0xA1,0x01,0x85,0x01,0x05,0x07,
            0x19,0xE0,0x29,0xE7,0x15,0x00,0x25,0x01,0x75,0x01,
            0x95,0x08,0x81,0x02,
            0x95,0x06,0x75,0x08,0x15,0x00,0x25,0x65,0x05,0x07,
            0x19,0x00,0x29,0x65,0x81,0x00,0xC0,
        };
        auto wrap = [](uint8_t key, std::vector<uint8_t> payload,
            std::vector<uint8_t>& envelopeBytes) -> bool
        {
            std::vector<uint8_t> innerBytes;
            if (FAILED(OpenSidecar::EncodeRapportOpack(
                    OpenSidecar::RapportOpackValue::IntegerMap({
                        { key, OpenSidecar::RapportOpackValue::Data(std::move(payload)) },
                    }), innerBytes)))
                return false;
            auto body = OpenSidecar::RapportOpackValue::IntegerMap({
                { key, OpenSidecar::RapportOpackValue::Data(std::move(innerBytes)) },
            });
            return SUCCEEDED(OpenSidecar::EncodeRapportEventEnvelope(
                1, "HIDRelay", body, envelopeBytes));
        };
        OpenSidecar::NativeSidecarHidRelayInputBridge rawBridge;
        std::vector<uint8_t> descriptorEnvelope;
        if (!wrap(0, std::vector<uint8_t>(
                std::begin(keyboardDescriptor), std::end(keyboardDescriptor)),
                descriptorEnvelope) ||
            FAILED(rawBridge.Consume(descriptorEnvelope.data(), descriptorEnvelope.size())))
            return false;
        if (rawBridge.GetSnapshot().RawDescriptors != 1)
        {
            std::fwprintf(stderr, L"HIDRelay raw descriptor parse failed.\n");
            return false;
        }
        std::array<uint8_t, 8> keyReport{ 1, 0, 0x04, 0, 0, 0, 0, 0 };
        std::vector<uint8_t> reportEnvelope;
        if (!wrap(1, std::vector<uint8_t>(keyReport.begin(), keyReport.end()),
                reportEnvelope) ||
            FAILED(rawBridge.Consume(reportEnvelope.data(), reportEnvelope.size())))
            return false;
        const auto rawStats = rawBridge.GetSnapshot();
        if (rawStats.RawReports != 1 || rawStats.KeyboardEvents == 0)
        {
            std::fwprintf(stderr, L"HIDRelay raw keyboard report decode failed.\n");
            return false;
        }
        HidReportDescriptor descriptor;
        if (FAILED(descriptor.Parse(keyboardDescriptor, sizeof(keyboardDescriptor))) ||
            !TestHidKeyboard(descriptor)) return false;

        if (legacyStats.WindowsPressure != 514 || legacyStats.PenPressureSamples != 1 ||
            legacyStats.PressurePeak != 128) return false;
        for (unsigned raw : { 0u, 1u, 109u, 255u })
        {
            uint16_t pressure = 0;
            if (FAILED(MapSidecarNormalizedPenPressure(double(raw) / 255, pressure)) ||
                pressure != (raw * 1024 + 127) / 255) return false;
            SidecarPenEvent pen{};
            pen.InRange = pen.Touching = pen.HasPressure = true;
            pen.Pressure = pressure;
            const RECT rect{ 0, 0, 1920, 1080 };
            POINTER_PEN_INFO info{};
            if (FAILED(NativeSidecarInputSink::BuildPenPointerInfo(
                    pen, false, false, rect, rect, info)) ||
                !(info.penMask & PEN_MASK_PRESSURE) || info.pressure != pressure) return false;
        }
        HidRelayTrackpad pad;
        auto first = pad.Step(32768, 32768, true, true, 4000, 2000);
        auto drag = pad.Step(49152, 16384, true, true, 4000, 2000);
        auto lift = pad.Step(0, 0, false, false, 4000, 2000);
        auto tap = pad.Step(60000, 200, true, true, 4000, 2000);
        auto up = pad.Step(60000, 200, true, false, 4000, 2000);
        if (first.X || first.Y || first.Buttons != 1 || drag.X != 1000 || drag.Y != -500 ||
            drag.Buttons != 1 || lift.X || lift.Y || lift.Buttons || tap.X || tap.Y ||
            tap.Buttons != 1 || up.Buttons) return false;

        const auto fit = HidRelayContentRect::Fit(1920, 1080, 2732, 2048);
        uint16_t x = 32768, y = 8192;
        fit.Map(x, y);
        if (x != 32768 || y > 64) return false;
        x = 0; y = 65535;
        fit.Map(x, y);
        if (x || y != 65535) return false;

        // Numbered digitizer with an omitted extension, plus a full length
        // vendor report exposing signed relative axes, wheel and a button.
        const std::vector<uint8_t> composite{
            0x05,0x0d,0x09,0x04,0xa1,1,0x85,5,0x15,0,0x25,1,
            0x09,0x33,0x09,0x32,0x75,1,0x95,2,0x81,2,0x75,6,0x95,1,0x81,1,
            0x05,1,0x09,0x30,0x09,0x31,0x26,0xff,0x7f,0x75,16,0x95,2,0x81,2,
            0x75,8,0x95,71,0x81,1,0xc0,
            0x06,0,0xff,0x09,1,0xa1,1,0x85,6,0x05,1,0x09,0x30,0x09,0x31,
            0x09,0x38,0x15,0x81,0x25,0x7f,0x75,8,0x95,3,0x81,6,
            0x05,9,0x09,1,0x15,0,0x25,1,0x95,1,0x81,2,0x95,67,0x81,1,0xc0,
        };
        auto consume = [&](uint8_t index, const std::vector<uint8_t>& data)
        {
            return wrap(index, data, reportEnvelope) &&
                rawBridge.Consume(reportEnvelope.data(), reportEnvelope.size()) == S_OK;
        };
        if (!consume(0, composite) || !consume(1, {5,2,0,64,0,32}) ||
            rawBridge.GetSnapshot().LastTouching || !consume(1,{5,3,0,64,0,32}) ||
            !rawBridge.GetSnapshot().LastTouching || !consume(1,{5,2,0,64,0,32})) return false;
        std::vector<uint8_t> vendor{6,0xfd,4,0xff,1};
        vendor.resize(72);
        if (!consume(1, vendor)) return false;
        const auto stats = rawBridge.GetSnapshot();
        if (stats.Case5 != 3 || stats.Range5 != 3 || stats.Contact5 != 1 ||
            stats.LastTouching || stats.Case6 != 1 || stats.RelativeVendor != 1 ||
            stats.WheelEvents != 1 || stats.UnhandledReports) return false;
        std::vector<HidInputValue> values;
        HidRelayRelativeSample sample{};
        return SUCCEEDED(descriptor.Parse(composite.data(), composite.size())) &&
            SUCCEEDED(descriptor.DecodeInputReport(vendor.data(), vendor.size(), values)) &&
            DecodeHidRelayRelative(values, sample) && sample.X == -3 && sample.Y == 4 &&
            sample.Wheel == -WHEEL_DELTA && sample.Buttons == 1;
    }
}
