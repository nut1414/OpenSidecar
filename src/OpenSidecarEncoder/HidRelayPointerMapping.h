#pragma once

#include "HidReportDescriptor.h"
#include "NativeSidecarInputSink.h"

#include <algorithm>
#include <cmath>

namespace OpenSidecar
{
    // Invert the centered, pixel-rounded destination rectangle used by the
    // GDI encoder. Clamp the bars so a release there cannot strand a stroke.
    struct HidRelayContentRect
    {
        int Width = 0, Height = 0, Left = 0, Top = 0, ContentWidth = 0, ContentHeight = 0;

        static HidRelayContentRect Fit(int sourceW, int sourceH, int width, int height, bool crop = false)
        {
            if (sourceW <= 0 || sourceH <= 0 || width <= 0 || height <= 0) return {};
            const double sx = double(width) / sourceW, sy = double(height) / sourceH;
            const double scale = crop ? (std::max)(sx, sy) : (std::min)(sx, sy);
            const int w = static_cast<int>(sourceW * scale + 0.5);
            const int h = static_cast<int>(sourceH * scale + 0.5);
            return { width, height, (width - w) / 2, (height - h) / 2, w, h };
        }

        void Map(uint16_t& x, uint16_t& y) const noexcept
        {
            auto axis = [](uint16_t v, int total, int start, int span) -> uint16_t
            {
                if (span < 2 || total == span) return v;
                const auto n = int64_t(v) * (total - 1) - int64_t(start) * 65535;
                return static_cast<uint16_t>(std::clamp<int64_t>(
                    (n + (span - 1) / 2) / (span - 1), 0, 65535));
            };
            x = axis(x, Width, Left, ContentWidth);
            y = axis(y, Height, Top, ContentHeight);
        }
    };

    struct HidRelayRelativeSample
    {
        int32_t X = 0, Y = 0;
        uint32_t Buttons = 0;
        int32_t Wheel = 0, Pan = 0;
        bool HasButtons = false, HasMotion = false;
    };

    struct HidRelayTrackpad
    {
        int32_t PreviousX = 0, PreviousY = 0;
        bool Anchored = false;

        HidRelayRelativeSample Step(uint16_t x, uint16_t y, bool inRange, bool down,
            int width, int height) noexcept
        {
            // Difference rounded positions, not independently rounded deltas.
            // Re-anchor on lift. Never drop a button edge, even with no motion.
            const auto px = static_cast<int32_t>((int64_t(x) * width + 32767) / 65535);
            const auto py = static_cast<int32_t>((int64_t(y) * height + 32767) / 65535);
            HidRelayRelativeSample sample{};
            if (Anchored && inRange)
            {
                sample.X = px - PreviousX;
                sample.Y = py - PreviousY;
            }
            sample.Buttons = down ? SidecarPointerPrimaryButton : 0;
            PreviousX = px;
            PreviousY = py;
            Anchored = inRange;
            return sample;
        }
    };

    // Report 5 multiplexes pointer hover and pressed motion. A drag can
    // alternate touch/hover at the same sample rate. Only a true lift, or
    // hover that outlasts the next contact, ends a press.
    class HidRelayTrackpadButton
    {
    public:
        enum class Action { Hover, Pressed, Defer, Lift };

        Action Observe(bool active, bool contact, bool down, ULONGLONG now) noexcept
        {
            if (contact || !active || !down)
            {
                m_Pending = false;
                if (contact) return Action::Pressed;
                return active ? Action::Hover : Action::Lift;
            }
            if (!m_Pending)
            {
                m_Pending = true;
                m_FirstHover = now;
            }
            return Action::Defer;
        }

        bool ReleaseDue(ULONGLONG now, unsigned hoverMs = 140) const noexcept
        {
            // A stationary press with no hover is allowed to last indefinitely.
            return m_Pending && now - m_FirstHover >= hoverMs;
        }

    private:
        bool m_Pending = false;
        ULONGLONG m_FirstHover = 0;
    };

    // A trackpad can hover before contact. A direct touch starts without
    // hover. Latch the source through interleaved hover and contact reports.
    class HidRelayContactSource
    {
    public:
        enum class Kind { None, Finger, Trackpad };
        Kind Observe(bool active, bool contact, ULONGLONG now, uint16_t x, uint16_t y) noexcept
        {
            if (!active)
            {
                const auto previous = m_Kind;
                if (previous == Kind::Trackpad) m_LastHover = now;
                m_Kind = Kind::None;
                m_Pressed = false;
                return previous;
            }
            if (!contact && m_Kind == Kind::Finger)
            {
                m_Kind = Kind::None;
                m_Pressed = false;
                return Kind::Finger;
            }
            if (!contact)
            {
                m_Kind = Kind::Trackpad;
                m_LastHover = now;
                m_HasHover = true;
            }
            else if (!m_Pressed)
            {
                // A second click can follow lift without any intervening motion.
                // A touch far from the last cursor is a new direct contact.
                const bool nearby = std::abs(int(x) - m_X) < 2400 && std::abs(int(y) - m_Y) < 2400;
                m_Kind = m_HasHover && nearby &&
                    (m_Kind == Kind::Trackpad || now - m_LastHover <= 600)
                    ? Kind::Trackpad : Kind::Finger;
                if (m_Kind == Kind::Finger) m_HasHover = false;
            }
            m_X = x;
            m_Y = y;
            m_Pressed = m_Pressed || contact;
            return m_Kind;
        }
        void Release() noexcept { m_Pressed = false; }

    private:
        ULONGLONG m_LastHover = 0;
        Kind m_Kind = Kind::None;
        bool m_Pressed = false, m_HasHover = false;
        int m_X = 0, m_Y = 0;
    };

    // Report 5 is already an accelerated position in the iPad display.
    // Keep that position authoritative. A fast outward swipe can borrow the
    // last part of the axis to reach an adjacent display. Returning through
    // the same boundary restores exact mapping without integrating deltas.
    class HidRelayDisplayPointer
    {
    public:
        struct Destination
        {
            POINT Pixel{};
            bool Outside = false;
        };

        // A single pixel strip just beyond the facing side. If the two
        // displays overlap only partially, find the actual shared neighbour
        // without ever jumping across an empty gap or a diagonal corner.
        static RECT FacingStrip(const RECT& target, POINT across) noexcept
        {
            if (across.x < target.left || across.x >= target.right)
                return { across.x, target.top, across.x + 1, target.bottom };
            return { target.left, across.y, target.right, across.y + 1 };
        }

        template<class FindMonitor>
        Destination Step(const RECT& target, uint16_t x, uint16_t y,
            ULONGLONG now, FindMonitor findMonitor, bool dragging = false,
            int swipePermille = 40) noexcept
        {
            const LONG width = target.right - target.left, height = target.bottom - target.top;
            const POINT local{
                target.left + static_cast<LONG>((int64_t(x) * (width - 1) + 32767) / 65535),
                target.top + static_cast<LONG>((int64_t(y) * (height - 1) + 32767) / 65535)
            };
            // Use a short history, since USB can batch several samples in one tick.
            if (m_Count && now - m_History[m_Count - 1].Time > 90) m_Count = 0;
            while (m_Count && (m_Count == std::size(m_History) || now - m_History[0].Time > 70))
            {
                for (size_t i = 1; i < m_Count; ++i) m_History[i - 1] = m_History[i];
                --m_Count;
            }
            const POINT origin = m_Count ? m_History[0].Pixel : local;
            m_History[m_Count++] = { local, now };
            const LONG dx = local.x - origin.x, dy = local.y - origin.y;
            if (m_Edge == Edge::None)
            {
                // A held title bar needs less speed to clear the seam.
                const int threshold = dragging ? swipePermille / 2 : swipePermille;
                POINT across = local;
                Edge candidate = Edge::None;
                // Default to travel of 4% of the axis in 70 ms. A
                // stationary click or a careful move to the last pixel stays local.
                if (std::abs(dx) >= std::abs(dy) && std::abs(dx) * 1000 >= width * threshold)
                {
                    if (dx > 0 && target.right - local.x <= width / 5)
                    {
                        candidate = Edge::Right;
                        across.x = target.right;
                    }
                    else if (dx < 0 && local.x - target.left < width / 5)
                    {
                        candidate = Edge::Left;
                        across.x = target.left - 1;
                    }
                }
                else if (std::abs(dy) > std::abs(dx) && std::abs(dy) * 1000 >= height * threshold)
                {
                    if (dy > 0 && target.bottom - local.y <= height / 5)
                    {
                        candidate = Edge::Bottom;
                        across.y = target.bottom;
                    }
                    else if (dy < 0 && local.y - target.top < height / 5)
                    {
                        candidate = Edge::Top;
                        across.y = target.top - 1;
                    }
                }
                if (candidate == Edge::None || !findMonitor(across, m_Adjacent))
                    return { local, false };
                m_Edge = candidate;
                m_Entry = local;
                m_Projected = !PtInRect(&m_Adjacent, across);
                // Start at the seam even if a batched swipe skipped far into
                // the band. Reserve some travel for reaching the far edge.
                const bool side = candidate == Edge::Left || candidate == Edge::Right;
                const LONG remaining = candidate == Edge::Left ? local.x - target.left :
                    candidate == Edge::Right ? target.right - 1 - local.x :
                    candidate == Edge::Top ? local.y - target.top : target.bottom - 1 - local.y;
                m_Band = (std::max)(remaining + 1, (side ? width : height) / 10);
            }

            const bool horizontal = m_Edge == Edge::Left || m_Edge == Edge::Right;
            const bool positive = m_Edge == Edge::Right || m_Edge == Edge::Bottom;
            const LONG extent = horizontal ? width : height;
            const LONG position = horizontal ? local.x - target.left : local.y - target.top;
            const LONG distance = positive ? extent - 1 - position : position;
            const LONG band = m_Band;
            // A small reversal after landing should not bounce straight back.
            const LONG margin = (std::max)(3L, extent / 150);
            if (distance >= band + margin || band <= 3)
            {
                Reset();
                return { local, false };
            }

            // iPadOS stops a couple of pixels short of the end of the axis.
            // Keep the orthogonal coordinate continuous at the shared edge.
            const LONG span = horizontal ? m_Adjacent.right - m_Adjacent.left
                : m_Adjacent.bottom - m_Adjacent.top;
            const LONG offset = static_cast<LONG>(int64_t(band - std::clamp(distance, 3L, band)) *
                (span - 1) / (band - 3));
            auto lateral = [this](LONG value, LONG entry, LONG start, LONG end, LONG lo, LONG hi)
            {
                if (m_Projected && end - start > 1)
                    return lo + static_cast<LONG>(int64_t(value - start) *
                        (hi - lo - 1) / (end - start - 1));
                const LONG limit = value < entry ? start : end - 1;
                const LONG goal = value < entry ? lo : hi - 1;
                if (entry == limit) return entry;
                return entry + static_cast<LONG>(int64_t(value - entry) *
                    (goal - entry) / (limit - entry));
            };
            if (horizontal)
                return { { positive ? m_Adjacent.left + offset : m_Adjacent.right - 1 - offset,
                    lateral(local.y, m_Entry.y, target.top, target.bottom,
                        m_Adjacent.top, m_Adjacent.bottom) }, true };
            return { { lateral(local.x, m_Entry.x, target.left, target.right,
                        m_Adjacent.left, m_Adjacent.right),
                positive ? m_Adjacent.top + offset : m_Adjacent.bottom - 1 - offset }, true };
        }

        void Reset() noexcept { m_Edge = Edge::None; m_Count = 0; }
        void Lift() noexcept { m_Count = 0; }

    private:
        enum class Edge { None, Left, Right, Top, Bottom };
        struct Sample { POINT Pixel; ULONGLONG Time; };
        Sample m_History[10]{};
        size_t m_Count = 0;
        Edge m_Edge = Edge::None;
        RECT m_Adjacent{};
        POINT m_Entry{};
        LONG m_Band = 0;
        bool m_Projected = false;
    };

    // iPadOS 26 sends report 6 as 23 bytes although its descriptor declares 72.
    // Those 23 bytes are the same payload the macOS SidecarDisplayAgent feeds
    // to its Multitouch Rotation/Scale/Scroll constructors: a case tag/report
    // ID followed by little-endian UInt16 lanes at indices 5, 7, 9 and 11.
    // A lane above 32767 is the native "absent" marker.
    struct HidRelayGestureSample
    {
        bool HasRotation = false;
        bool HasScale = false;
        bool HasScroll = false;
        uint16_t RotationRaw = 0;
        uint16_t ScaleRaw = 0;
        // Lane 1 (index 9) and lane 0 (index 11) are the paired scroll lanes.
        uint16_t ScrollLane0Raw = 0;
        uint16_t ScrollLane1Raw = 0;
    };

    inline bool DecodeHidRelayGesturePayload(
        const uint8_t* bytes, size_t size, HidRelayGestureSample& out) noexcept
    {
        out = {};
        // The verified case-6 payload carries lanes up to index 12.
        if (!bytes || size < 13 || bytes[0] != 6) return false;
        const auto read = [bytes](size_t index) noexcept
        {
            return static_cast<uint16_t>(
                static_cast<uint16_t>(bytes[index]) |
                static_cast<uint16_t>(static_cast<uint16_t>(bytes[index + 1]) << 8));
        };
        constexpr uint16_t MaximumAcceptedValue = 32767;
        const uint16_t rotation = read(5);
        const uint16_t scale = read(7);
        const uint16_t lane1 = read(9);
        const uint16_t lane0 = read(11);
        out.HasRotation = rotation != 0 && rotation <= MaximumAcceptedValue;
        out.HasScale = scale != 0 && scale <= MaximumAcceptedValue;
        // The paired scroll lanes are valid while each one is at most 32767;
        // a purely vertical scroll legitimately leaves the other lane at zero.
        out.HasScroll = lane0 <= MaximumAcceptedValue && lane1 <= MaximumAcceptedValue &&
            (lane0 != 0 || lane1 != 0);
        out.RotationRaw = out.HasRotation ? rotation : 0;
        out.ScaleRaw = out.HasScale ? scale : 0;
        out.ScrollLane0Raw = out.HasScroll ? lane0 : 0;
        out.ScrollLane1Raw = out.HasScroll ? lane1 : 0;
        return out.HasRotation || out.HasScale || out.HasScroll;
    }

    // Turn consecutive verified gesture samples into Windows intents. Scale is
    // reported as a magnitude for the whole gesture, so the zoom target is the
    // logarithm of the current/initial ratio; each sample only contributes the
    // difference to that target. The paired scroll lanes are absolute within a
    // gesture, so only their difference is a wheel step. Rotation has no
    // Windows pointer equivalent and stays decoded-but-unused.
    class HidRelayGestureTracker
    {
    public:
        struct Intent
        {
            int32_t ZoomTicks = 0;
            int32_t WheelTicks = 0;
            int32_t PanTicks = 0;
        };

        bool Observe(const HidRelayGestureSample& sample, Intent& intent) noexcept
        {
            intent = {};
            bool emitted = false;
            if (sample.HasScale)
            {
                const double value =
                    static_cast<double>(sample.ScaleRaw) / 32767.0;
                if (!m_ScaleActive)
                {
                    m_ScaleActive = true;
                    m_ScaleOrigin = (std::max)(value, 0.02);
                    m_ZoomEmitted = 0;
                }
                const int32_t target = static_cast<int32_t>(
                    std::lround(std::log(value / m_ScaleOrigin) * ZoomTicksPerLog));
                const int32_t delta = target - m_ZoomEmitted;
                if (delta != 0)
                {
                    intent.ZoomTicks =
                        std::clamp(delta, -MaximumTicksPerSample, MaximumTicksPerSample);
                    m_ZoomEmitted += intent.ZoomTicks;
                    emitted = true;
                }
            }
            else
            {
                m_ScaleActive = false;
                m_ZoomEmitted = 0;
            }

            if (sample.HasScroll)
            {
                if (m_HasScrollLane0)
                {
                    const int32_t vertical = LaneTicks(
                        sample.ScrollLane0Raw - m_ScrollLane0);
                    const int32_t horizontal = LaneTicks(
                        sample.ScrollLane1Raw - m_ScrollLane1);
                    if (vertical != 0 || horizontal != 0)
                    {
                        // The native context sign-inverts both scroll lanes.
                        intent.WheelTicks = -vertical;
                        intent.PanTicks = -horizontal;
                        emitted = true;
                    }
                }
                m_ScrollLane0 = sample.ScrollLane0Raw;
                m_ScrollLane1 = sample.ScrollLane1Raw;
                m_HasScrollLane0 = true;
            }
            else
            {
                m_HasScrollLane0 = false;
            }
            return emitted;
        }

        void Reset() noexcept
        {
            m_ScaleActive = false;
            m_ZoomEmitted = 0;
            m_HasScrollLane0 = false;
        }

    private:
        static int32_t LaneTicks(int delta) noexcept
        {
            if (delta == 0) return 0;
            const double ticks =
                static_cast<double>(delta) / 32767.0 * ScrollTicksPerRatio;
            const int32_t rounded = static_cast<int32_t>(std::lround(ticks));
            if (rounded == 0) return 0;
            return std::clamp(rounded, -MaximumTicksPerSample,
                MaximumTicksPerSample);
        }

        static constexpr double ZoomTicksPerLog = 60.0;
        static constexpr double ScrollTicksPerRatio = 80.0;
        static constexpr int32_t MaximumTicksPerSample = 4;
        bool m_ScaleActive = false;
        double m_ScaleOrigin = 0.0;
        int32_t m_ZoomEmitted = 0;
        bool m_HasScrollLane0 = false;
        uint16_t m_ScrollLane0 = 0;
        uint16_t m_ScrollLane1 = 0;
    };

    // Report 5 is already an accelerated absolute position. Replicating it 1:1
    // onto a display of a different pixel pitch feels fast and transfers every
    // HID quantisation step as cursor jitter. Move only a fraction of the
    // remaining distance per sample: the cursor settles on the exact anchor a
    // few samples later, so alignment survives, while small reversals inside
    // the deadband are no longer visible.
    class HidRelayPointerConvergence
    {
    public:
        void Configure(int gainPermille, int deadbandMilliPixels) noexcept
        {
            m_Gain = std::clamp(gainPermille, 100, 1000);
            m_Deadband = std::clamp(deadbandMilliPixels, 0, 4000);
        }

        void Reset() noexcept { m_Anchored = false; }

        POINT Step(POINT target) noexcept
        {
            if (!m_Anchored)
            {
                m_Anchored = true;
                m_X = target.x;
                m_Y = target.y;
                return target;
            }
            return { Axis(m_X, target.x), Axis(m_Y, target.y) };
        }

    private:
        LONG Axis(double& value, LONG goal) noexcept
        {
            const double delta = static_cast<double>(goal) - value;
            // A quantised hover wobbles by about one pixel. Keep the anchor
            // and stay put until a real movement exceeds the deadband.
            if (std::abs(delta) * 1000.0 < m_Deadband) return std::lround(value);
            value += delta * (m_Gain / 1000.0);
            const double remaining = static_cast<double>(goal) - value;
            if (std::abs(remaining) < 1.0) value = static_cast<double>(goal);
            return std::lround(value);
        }

        bool m_Anchored = false;
        double m_X = 0.0, m_Y = 0.0;
        int m_Gain = 1000;
        int m_Deadband = 0;
    };

    // Two-finger gestures can also reach us as two absolute contacts in report
    // 5 instead of report 6 lanes. Derive the same Windows intents from the
    // contact geometry: centroid travel is a two-finger scroll, and a distance
    // change is a pinch. This is the fallback when report 6 carries no lane.
    struct HidRelayContactGesture
    {
        int32_t ZoomTicks = 0;
        int32_t WheelTicks = 0;
        int32_t PanTicks = 0;
    };

    inline bool MapHidRelayTwoFingerGesture(
        double centerX, double centerY, double distance,
        double previousCenterX, double previousCenterY, double previousDistance,
        int desktopWidth, int desktopHeight, HidRelayContactGesture& out) noexcept
    {
        constexpr double ScrollPixelsPerTick = 48.0;
        // A two-fold distance change is about eight zoom steps in total.
        constexpr double ZoomTicksPerLog = 12.0;
        out = {};
        if (desktopWidth <= 0 || desktopHeight <= 0 ||
            previousDistance <= 0.0 || distance <= 0.0) return false;
        const auto axisTicks = [](double delta, double unitsPerPixel) noexcept
        {
            const double ticks = -delta / unitsPerPixel;
            if (!std::isfinite(ticks) || std::abs(ticks) < 0.5) return 0;
            return static_cast<int32_t>(std::clamp(std::lround(ticks), -4L, 4L));
        };
        out.WheelTicks = axisTicks(
            (centerY - previousCenterY) * (desktopHeight / 65535.0),
            ScrollPixelsPerTick);
        out.PanTicks = axisTicks(
            (centerX - previousCenterX) * (desktopWidth / 65535.0),
            ScrollPixelsPerTick);
        const double ratio = distance / previousDistance;
        if (ratio > 0.0 && std::isfinite(ratio))
        {
            const double ticks = std::log(ratio) * ZoomTicksPerLog;
            if (std::abs(ticks) >= 0.5)
                out.ZoomTicks = static_cast<int32_t>(
                    std::clamp(std::lround(ticks), -2L, 2L));
        }
        return out.ZoomTicks != 0 || out.WheelTicks != 0 || out.PanTicks != 0;
    }

    // Only standard, explicitly relative axes and declared button fields are
    // actionable. Opaque vendor lanes are not signed mouse deltas.
    inline bool DecodeHidRelayRelative(const std::vector<HidInputValue>& values,
        HidRelayRelativeSample& out) noexcept
    {
        out = {};
        bool hasWheel = false;
        for (const auto& v : values)
        {
            if (v.Array) continue;
            if (v.UsagePage == 9 && v.Usage >= 1 && v.Usage <= 5)
            {
                out.HasButtons = true;
                if (v.Value) out.Buttons |= 1u << (v.Usage - 1);
            }
            if (!v.Relative || v.Value < -32768 || v.Value > 32767) continue;
            const auto delta = static_cast<int32_t>(v.Value);
            if (v.UsagePage == 1 && (v.Usage == 0x30 || v.Usage == 0x31))
            {
                (v.Usage == 0x30 ? out.X : out.Y) = delta;
                out.HasMotion = true;
            }
            else if ((v.UsagePage == 1 && v.Usage == 0x38) ||
                (v.UsagePage == 0x0c && v.Usage == 0x238))
            {
                (v.UsagePage == 1 ? out.Wheel : out.Pan) = delta * WHEEL_DELTA;
                hasWheel = true;
            }
        }
        return out.HasMotion || out.HasButtons || hasWheel;
    }
}
