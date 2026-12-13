#pragma once

#include <windows.h>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace OpenSidecar
{
    // The common HidRelay report handler's auxiliary UInt64 is retained
    // verbatim. For case 4, static Mac tracing shows its eight bytes become
    // the payload of a nested vendor-defined IOHID child (page 0xff11,
    // usage 1); the cached PenGenerator +0xa0 branch preserves the callback
    // timestamp into each parent record and nested child. Its semantic
    // meaning and Windows input mapping remain open.
    struct SidecarHidRelayReportData
    {
        uint8_t CaseTag = 0;
        std::array<uint8_t, 32> Bytes{};
        // Actual number of source bytes copied into the native fixed view.
        size_t Length = 0;
        uint64_t AssociatedValue = 0;
    };

    // Raw fields from the verified 124-byte PointerFilter vendor record emitted
    // by the PenGenerator +0x90 path. The two display-point integers, timestamp
    // and PointerFilter.flags source are established; the flags' meaning and
    // remaining record bytes stay opaque until the selected child is known.
    struct SidecarHidRelayPenVendorRecord
    {
        int32_t DisplayPointX = 0;
        int32_t DisplayPointY = 0;
        uint64_t Timestamp = 0;
        uint32_t PointerFilterFlags = 0;
    };

    inline HRESULT ParseSidecarHidRelayPenVendorRecord(
        const uint8_t* bytes,
        size_t size,
        SidecarHidRelayPenVendorRecord& record) noexcept
    {
        record = {};
        constexpr size_t RecordSize = 124;
        constexpr uint8_t PenRecordTag = 0x0e;
        if (!bytes || size != RecordSize || bytes[0] != PenRecordTag)
            return E_INVALIDARG;

        const auto readLittleEndianUInt32 = [bytes](size_t offset) noexcept
        {
            return static_cast<uint32_t>(bytes[offset]) |
                (static_cast<uint32_t>(bytes[offset + 1]) << 8) |
                (static_cast<uint32_t>(bytes[offset + 2]) << 16) |
                (static_cast<uint32_t>(bytes[offset + 3]) << 24);
        };
        const auto toSignedInt32 = [](uint32_t value) noexcept
        {
            if (value <= static_cast<uint32_t>(INT32_MAX))
                return static_cast<int32_t>(value);
            return static_cast<int32_t>(static_cast<int64_t>(value) -
                0x100000000LL);
        };

        record.DisplayPointX = toSignedInt32(readLittleEndianUInt32(4));
        record.DisplayPointY = toSignedInt32(readLittleEndianUInt32(8));
        for (size_t index = 0; index < sizeof(record.Timestamp); ++index)
            record.Timestamp |= static_cast<uint64_t>(bytes[12 + index]) << (index * 8);
        record.PointerFilterFlags = readLittleEndianUInt32(20);
        return S_OK;
    }

    // Numeric inputs recovered for the case-6 Multitouch context. Scroll
    // lane values include the native sign flip but not the context-lane
    // multipliers; native event phase state is tracked separately below.
    struct SidecarHidRelayGestureValues
    {
        uint16_t RotationRaw = 0;
        uint16_t ScaleRaw = 0;
        uint16_t ScrollIndex11Raw = 0;
        uint16_t ScrollIndex9Raw = 0;
        bool RotationInRange = false;
        bool ScaleInRange = false;
        bool ScrollPairInRange = false;
        double RotationValue = 0.0;
        double ScaleValue = 0.0;
        double ScrollIndex11Ratio = 0.0;
        double ScrollIndex9Ratio = 0.0;
        double ScrollLane0BeforeContextScale = 0.0;
        double ScrollLane1BeforeContextScale = 0.0;
    };

    // Numeric fields consumed by the case-4 PointerFilter path. The iPadOS
    // 18.7.8 TouchController sender independently stores two clamped 0..1
    // axes at report indices 1 and 3 with a 32767 logical maximum; the Mac
    // filter reads those same UInt16 slots and divides by 32767. Their final
    // mapping through Mac display geometry and event-type selection is separate.
    struct SidecarHidRelayCase4FilterValues
    {
        bool PointerFilterBranchTaken = false;
        uint8_t ReportByte5Flags = 0;
        // The 49-byte PointerFilter callback record has the same field order
        // and optional tail layout as PointerGenerator.PencilData: touching,
        // context-owned click count, pressure, tilt X/Y, optional roll.
        bool IsTouching = false;
        double Pressure = 0.0;
        double TiltX = 0.0;
        double TiltY = 0.0;
        bool HasRoll = false;
        double Roll = 0.0;
        // With no cached generator, either low flag bit enters the mode-reset
        // path, which stores Mode::stylus (tag 4) and calls the getter. The
        // cached-generator path depends on additional context and selects a
        // different callback; report bytes alone cannot identify that state.
        bool FlagsRequestPointerModeInitialization = false;
        bool HasPointerFilterModeTagOnInitialization = false;
        uint8_t PointerFilterModeTagOnInitialization = 0;
        uint16_t Index1Raw = 0;
        uint16_t Index3Raw = 0;
        bool Index1InRange = false;
        bool Index3InRange = false;
        double Index1Ratio = 0.0;
        double Index3Ratio = 0.0;
        uint8_t Index6Raw = 0;
        uint8_t Index19Raw = 0;
        int16_t Index7SignedRaw = 0;
        int16_t Index8SignedRaw = 0;
        bool HasIndex19 = false;
        double Index6Ratio = 0.0;
        double Index7Scaled = 0.0;
        double Index8Scaled = 0.0;
        double Index19Scaled = 0.0;
    };

    struct SidecarHidRelayCase4PositionAxes
    {
        // Windows absolute-axis range, preserving the two sender axis slots.
        uint16_t Axis1 = 0;
        uint16_t Axis2 = 0;
    };

    struct SidecarHidRelayCase4DisplayPoint
    {
        int32_t X = 0;
        int32_t Y = 0;
    };

    // Windows POINTER_PEN_INFO uses normalized pressure 0..1024, while the
    // verified Mac PencilData pressure field is normalized 0..1. Keep this
    // unit conversion separate from report/event selection.
    inline HRESULT MapSidecarNormalizedPenPressure(
        double normalizedPressure,
        uint16_t& windowsPressure) noexcept
    {
        windowsPressure = 0;
        if (!std::isfinite(normalizedPressure) ||
            normalizedPressure < 0.0 || normalizedPressure > 1.0)
            return E_INVALIDARG;

        constexpr double WindowsPressureMaximum = 1024.0;
        windowsPressure = static_cast<uint16_t>(
            normalizedPressure * WindowsPressureMaximum + 0.5);
        return S_OK;
    }

    // Convert the case-4 normalized signed tilt scalar (signed byte / 90)
    // into the Windows POINTER_PEN_INFO degree range. Axis choice and any
    // platform-specific orientation transform remain the caller's concern.
    inline HRESULT MapSidecarNormalizedPenTiltToWindowsDegrees(
        double normalizedTilt,
        int16_t& windowsTiltDegrees) noexcept
    {
        windowsTiltDegrees = 0;
        if (!std::isfinite(normalizedTilt) ||
            normalizedTilt < -1.0 || normalizedTilt > 1.0)
            return E_INVALIDARG;

        constexpr double WindowsTiltMaximumDegrees = 90.0;
        const double degrees = normalizedTilt * WindowsTiltMaximumDegrees;
        windowsTiltDegrees = static_cast<int16_t>(
            degrees < 0.0 ? degrees - 0.5 : degrees + 0.5);
        return S_OK;
    }

    // Reproduce the case-4 PointerFilter coordinate path for the supplied
    // CGRect: origin + size * normalized UInt16 axis, followed by the native
    // event constructor's truncation toward zero to signed 32-bit pixels.
    // In both mode-4 generator implementations' +0x90 paths, these X/Y
    // integers become offsets +4/+8 in the 124-byte 0xff00:0x18 vendor Data
    // record. This helper maps only coordinates; generator selection and
    // other event fields remain separate.
    inline HRESULT MapSidecarHidRelayCase4DisplayPoint(
        const SidecarHidRelayCase4FilterValues& values,
        double rectX,
        double rectY,
        double rectWidth,
        double rectHeight,
        SidecarHidRelayCase4DisplayPoint& point) noexcept
    {
        point = {};
        if (!values.PointerFilterBranchTaken) return E_INVALIDARG;
        if (!values.Index1InRange || !values.Index3InRange) return S_FALSE;
        if (!std::isfinite(rectX) || !std::isfinite(rectY) ||
            !std::isfinite(rectWidth) || !std::isfinite(rectHeight))
            return S_FALSE;

        constexpr double MaximumAcceptedValue = 32767.0;
        const double x = rectX + rectWidth *
            (static_cast<double>(values.Index1Raw) / MaximumAcceptedValue);
        const double y = rectY + rectHeight *
            (static_cast<double>(values.Index3Raw) / MaximumAcceptedValue);
        constexpr double MinimumInt32 = -2147483648.0;
        constexpr double MaximumInt32 = 2147483647.0;
        if (!std::isfinite(x) || !std::isfinite(y) ||
            x < MinimumInt32 || x > MaximumInt32 ||
            y < MinimumInt32 || y > MaximumInt32)
            return S_FALSE;

        point.X = static_cast<int32_t>(x); // Native cvttpd2dq truncates toward zero.
        point.Y = static_cast<int32_t>(y);
        return S_OK;
    }

    // Convert the sender's 15-bit normalized position axes into the 16-bit
    // absolute range consumed by Windows pointer/touch/pen APIs. This does
    // not choose an event type or apply display-orientation transforms.
    inline HRESULT MapSidecarHidRelayCase4PositionAxes(
        const SidecarHidRelayCase4FilterValues& values,
        SidecarHidRelayCase4PositionAxes& axes) noexcept
    {
        axes = {};
        if (!values.PointerFilterBranchTaken) return E_INVALIDARG;
        if (!values.Index1InRange || !values.Index3InRange) return S_FALSE;

        constexpr uint64_t SourceMaximum = 32767;
        constexpr uint64_t WindowsMaximum = 65535;
        const auto scale = [=](uint16_t value) noexcept
        {
            return static_cast<uint16_t>(
                (static_cast<uint64_t>(value) * WindowsMaximum + SourceMaximum / 2) /
                SourceMaximum);
        };
        axes.Axis1 = scale(values.Index1Raw);
        axes.Axis2 = scale(values.Index3Raw);
        return S_OK;
    }

    enum class SidecarHidRelayCase4GeneratorMethod : uint8_t
    {
        None = 0,
        Method5 = 0x90,
        Method6 = 0x98,
        Method7 = 0xa0,
    };

    enum class SidecarHidRelayCase4GeneratorKind : uint8_t
    {
        Unresolved = 0,
        MoveGenerator,
        RightMouseButtonGenerator,
        OtherMouseButtonGenerator,
        EraserGenerator,
        PenGenerator,
        LeftMouseButtonGenerator,
    };

    struct SidecarHidRelayCase4GeneratorDispatch
    {
        SidecarHidRelayCase4GeneratorMethod Method =
            SidecarHidRelayCase4GeneratorMethod::None;
        SidecarHidRelayCase4GeneratorKind Generator =
            SidecarHidRelayCase4GeneratorKind::Unresolved;
        bool InitializeStylusMode = false;
        uint8_t ModeTag = 0;
    };

    // Source-confirmed case-4 report fields plus the PointerFilter callback
    // selected from explicitly supplied runtime state. This is a candidate,
    // not yet a Windows pointer event: callback event construction and range
    // transitions still require same-session evidence.
    struct SidecarHidRelayCase4InputCandidate
    {
        SidecarHidRelayCase4FilterValues FilterValues{};
        SidecarHidRelayCase4PositionAxes PositionAxes{};
        SidecarHidRelayCase4GeneratorDispatch GeneratorDispatch{};
    };

    // PointerFilter.Mode getter factory classes recovered from the six-entry
    // switch in SidecarDisplayAgent. Move (tag 0) uses the left-button
    // generator; MoveGenerator is not selected by this getter. Modes 1 and 4
    // share the owner+0x30 equality test.
    inline HRESULT ResolveSidecarPointerFilterGeneratorKind(
        uint8_t modeTag,
        uint8_t rawOwnerSelector,
        SidecarHidRelayCase4GeneratorKind& generator) noexcept
    {
        using Kind = SidecarHidRelayCase4GeneratorKind;
        generator = Kind::Unresolved;
        switch (modeTag)
        {
        case 0: generator = Kind::LeftMouseButtonGenerator; break;
        case 1:
        case 4:
            generator = rawOwnerSelector == 1
                ? Kind::PenGenerator : Kind::LeftMouseButtonGenerator;
            break;
        case 2: generator = Kind::OtherMouseButtonGenerator; break;
        case 3: generator = Kind::RightMouseButtonGenerator; break;
        case 5: generator = Kind::EraserGenerator; break;
        default: return E_INVALIDARG;
        }
        return S_OK;
    }

    // Raw case-7 values consumed by its Multitouch context processor. Offsets
    // are exact; field meaning and generic-gesture-to-Windows translation are
    // not established, so this structure intentionally preserves raw values.
    struct SidecarHidRelayCase7ContextInputs
    {
        uint8_t PhaseByte = 0;
        uint16_t NativePhase = 0;
        uint8_t Byte10 = 0;
        uint8_t Byte11 = 0;
        uint32_t UInt32At12 = 0;
        uint32_t UInt32At16 = 0;
        uint32_t UInt32At20 = 0;
        uint32_t UInt32At24 = 0;
        uint32_t UInt32At28 = 0;
    };

    // Case 7's native context checks the low phase flag bits in this order,
    // then checks bit 7. The resulting lookup table maps those cases to the
    // IOHID phase masks 1, 2, 4, 8, and 128; no matching flag maps to zero.
    inline uint16_t MapSidecarHidRelayCase7NativePhase(uint8_t phaseByte) noexcept
    {
        if (phaseByte & 0x01) return 1;
        if (phaseByte & 0x02) return 2;
        if (phaseByte & 0x04) return 4;
        if (phaseByte & 0x08) return 8;
        if (phaseByte & 0x80) return 128;
        return 0;
    }

    struct SidecarHidRelayGesturePhase
    {
        bool Emit = false;
        uint8_t NativePhase = 0;
    };

    struct SidecarHidRelayGesturePhaseState
    {
        bool RotationActive = false;
        bool ScaleActive = false;
        bool ScrollActive = false;
    };

    struct SidecarHidRelayGesturePhases
    {
        SidecarHidRelayGesturePhase Rotation{};
        SidecarHidRelayGesturePhase Scale{};
        SidecarHidRelayGesturePhase Scroll{};
    };

    // IOHIDEventPhase values recovered from the native wrappers: 1 begins,
    // 2 continues, and 4 ends. Each event family has independent active state.
    inline void AdvanceSidecarHidRelayGesturePhase(
        bool valid,
        bool& active,
        SidecarHidRelayGesturePhase& phase) noexcept
    {
        phase = {};
        if (valid)
        {
            phase.Emit = true;
            phase.NativePhase = active ? 2 : 1;
            active = true;
        }
        else if (active)
        {
            phase.Emit = true;
            phase.NativePhase = 4;
            active = false;
        }
    }

    inline void AdvanceSidecarHidRelayGesturePhases(
        const SidecarHidRelayGestureValues& values,
        SidecarHidRelayGesturePhaseState& state,
        SidecarHidRelayGesturePhases& phases) noexcept
    {
        AdvanceSidecarHidRelayGesturePhase(
            values.RotationInRange, state.RotationActive, phases.Rotation);
        AdvanceSidecarHidRelayGesturePhase(
            values.ScaleInRange, state.ScaleActive, phases.Scale);
        AdvanceSidecarHidRelayGesturePhase(
            values.ScrollPairInRange, state.ScrollActive, phases.Scroll);
    }

    // Decodes only the exact inner Data cases observed in the macOS
    // SidecarDisplayAgent HIDRelay handler. `caseTag` is the outer enum case;
    // `bytes[0]` is independently checked against the same value, as in the
    // native implementation. This does not parse OPACK or encrypted framing.
    inline HRESULT ParseSidecarHidRelayReportData(
        uint8_t caseTag,
        const uint8_t* bytes,
        size_t size,
        SidecarHidRelayReportData& report) noexcept
    {
        report = {};
        if (!bytes) return E_INVALIDARG;

        size_t minimumInputLength = 0;
        size_t reportLength = 0;
        uint64_t associatedValue = 0;
        switch (caseTag)
        {
        case 4:
            minimumInputLength = 19;
            reportLength = 21;
            break;
        case 5:
        case 6:
            minimumInputLength = 23;
            reportLength = 23;
            associatedValue = 15;
            break;
        case 7:
            minimumInputLength = 32;
            reportLength = 32;
            associatedValue = 2;
            break;
        default:
            return E_INVALIDARG;
        }

        if (size < minimumInputLength || bytes[0] != caseTag)
            return E_INVALIDARG;

        report.CaseTag = caseTag;
        // The native case accessor copies min(source length, fixed view
        // length). Preserve that copied length: case 4 accepts a 19-byte
        // payload for its auxiliary UInt64, while PointerFilter reads its
        // later fields only when the report is at least 21 bytes.
        report.Length = (std::min)(size, reportLength);
        report.AssociatedValue = associatedValue;
        std::memcpy(report.Bytes.data(), bytes,
            (std::min)(size, reportLength));

        if (caseTag == 4)
        {
            // The native handler reads eight little-endian bytes at offset 11.
            for (size_t index = 0; index < sizeof(uint64_t); ++index)
            {
                report.AssociatedValue |=
                    static_cast<uint64_t>(report.Bytes[11 + index]) << (index * 8);
            }
        }

        return S_OK;
    }

    // Identify only a direct authenticated-payload shape that matches a
    // report accepted by the native HIDRelay case accessors. This is
    // content-free telemetry: a match does not prove the decrypted payload
    // is the handler's report object or authorize input injection.
    inline uint8_t ClassifySidecarHidRelayDirectReportShape(
        const uint8_t* bytes, size_t size) noexcept
    {
        if (!bytes || size == 0 || size > 32) return 0;
        const uint8_t caseTag = bytes[0];
        if (caseTag < 4 || caseTag > 7) return 0;
        if (caseTag == 4)
        {
            if (size < 19 || size > 21) return 0;
        }
        else if ((caseTag == 5 || caseTag == 6) ? size != 23 : size != 32)
        {
            return 0;
        }

        SidecarHidRelayReportData parsed{};
        return SUCCEEDED(ParseSidecarHidRelayReportData(
            caseTag, bytes, size, parsed)) ? caseTag : 0;
    }

    // Decode the byte fields consumed by the native case-6 Rotation, Scale,
    // and Scroll constructors. The first two values are zeroed when invalid;
    // the native Scroll path accepts the pair only when both values are valid.
    // This returns constructor parameters, not Windows input units.
    inline HRESULT DecodeSidecarHidRelayGestureValues(
        const SidecarHidRelayReportData& report,
        SidecarHidRelayGestureValues& values) noexcept
    {
        values = {};
        if (report.CaseTag != 6 || report.Length != 23 || report.Bytes[0] != 6)
            return E_INVALIDARG;

        const auto readLittleEndianUInt16 = [&report](size_t index) noexcept
        {
            return static_cast<uint16_t>(
                static_cast<uint16_t>(report.Bytes[index]) |
                static_cast<uint16_t>(static_cast<uint16_t>(report.Bytes[index + 1]) << 8));
        };

        constexpr uint16_t MaximumAcceptedValue = 32767;
        constexpr double RotationScale =
            (32767.0 - (-32767.0)) /
            ((62831.0 - (-62831.0)) * 1.0e-4);

        values.RotationRaw = readLittleEndianUInt16(5);
        values.ScaleRaw = readLittleEndianUInt16(7);
        values.ScrollIndex11Raw = readLittleEndianUInt16(11);
        values.ScrollIndex9Raw = readLittleEndianUInt16(9);

        values.RotationInRange = values.RotationRaw <= MaximumAcceptedValue;
        values.ScaleInRange = values.ScaleRaw <= MaximumAcceptedValue;
        values.ScrollPairInRange =
            values.ScrollIndex11Raw <= MaximumAcceptedValue &&
            values.ScrollIndex9Raw <= MaximumAcceptedValue;

        if (values.RotationInRange)
            values.RotationValue = static_cast<double>(values.RotationRaw) / RotationScale;
        if (values.ScaleInRange)
            values.ScaleValue = static_cast<double>(values.ScaleRaw) / MaximumAcceptedValue;
        if (values.ScrollPairInRange)
        {
            values.ScrollIndex11Ratio =
                static_cast<double>(values.ScrollIndex11Raw) / MaximumAcceptedValue;
            values.ScrollIndex9Ratio =
                static_cast<double>(values.ScrollIndex9Raw) / MaximumAcceptedValue;
            values.ScrollLane0BeforeContextScale = -values.ScrollIndex11Ratio;
            values.ScrollLane1BeforeContextScale = -values.ScrollIndex9Ratio;
        }
        return S_OK;
    }

    // Decode only the values directly read and transformed by the native
    // case-4 PointerFilter. Valid 19- and 20-byte reports still take this
    // filter path; only the optional index-19 read is skipped. In-range
    // UInt16 values at offsets 1 and 3 are normalized by 32767; byte 6 is
    // pressure /255; signed bytes 7/8 are tilt /90; optional byte 19 is
    // roll /360. Their field order matches the
    // extracted PointerGenerator.PencilData metadata; clickCount is sourced
    // from context state and is intentionally not synthesized here. Indices
    // 1/3 are cross-confirmed as normalized position axes by the iPad sender,
    // but pointer-versus-pen selection and display transforms remain separate.
    // With no cached generator, either low bit of byte 5 enters the observed
    // mode-initialization path, stores tag 4 (stylus), and calls the getter.
    // With a cached generator the same flags select other callbacks; the
    // getter's pressure-dependent pen-versus-mouse result is unresolved.
    inline HRESULT DecodeSidecarHidRelayCase4FilterValues(
        const SidecarHidRelayReportData& report,
        SidecarHidRelayCase4FilterValues& values) noexcept
    {
        values = {};
        if (report.CaseTag != 4 || report.Length < 19 || report.Length > 21 ||
            report.Bytes[0] != 4)
            return E_INVALIDARG;
        values.PointerFilterBranchTaken = true;

        const auto readLittleEndianUInt16 = [&report](size_t index) noexcept
        {
            return static_cast<uint16_t>(
                static_cast<uint16_t>(report.Bytes[index]) |
                static_cast<uint16_t>(static_cast<uint16_t>(report.Bytes[index + 1]) << 8));
        };
        const auto readSignedByte = [&report](size_t index) noexcept
        {
            const int value = report.Bytes[index];
            return static_cast<int16_t>(value < 0x80 ? value : value - 0x100);
        };

        constexpr uint16_t MaximumAcceptedValue = 32767;
        values.ReportByte5Flags = report.Bytes[5] & 0x03;
        values.IsTouching = (values.ReportByte5Flags & 0x02) != 0;
        values.FlagsRequestPointerModeInitialization = values.ReportByte5Flags != 0;
        values.HasPointerFilterModeTagOnInitialization =
            values.FlagsRequestPointerModeInitialization;
        if (values.HasPointerFilterModeTagOnInitialization)
            values.PointerFilterModeTagOnInitialization = 4;
        values.Index1Raw = readLittleEndianUInt16(1);
        values.Index3Raw = readLittleEndianUInt16(3);
        values.Index1InRange = values.Index1Raw <= MaximumAcceptedValue;
        values.Index3InRange = values.Index3Raw <= MaximumAcceptedValue;
        if (values.Index1InRange)
            values.Index1Ratio = static_cast<double>(values.Index1Raw) / MaximumAcceptedValue;
        if (values.Index3InRange)
            values.Index3Ratio = static_cast<double>(values.Index3Raw) / MaximumAcceptedValue;

        values.Index6Raw = report.Bytes[6];
        values.Index7SignedRaw = readSignedByte(7);
        values.Index8SignedRaw = readSignedByte(8);
        values.HasIndex19 = report.Length >= 21;
        if (values.HasIndex19)
            values.Index19Raw = report.Bytes[19];
        values.Index6Ratio = static_cast<double>(values.Index6Raw) / 255.0;
        const auto scaleTilt = [](int16_t raw) noexcept
        {
            return static_cast<double>(raw) / 90.0;
        };
        values.Index7Scaled = scaleTilt(values.Index7SignedRaw);
        values.Index8Scaled = scaleTilt(values.Index8SignedRaw);
        values.Pressure = values.Index6Ratio;
        values.TiltX = values.Index7Scaled;
        values.TiltY = values.Index8Scaled;
        if (values.HasIndex19)
        {
            values.Index19Scaled = static_cast<double>(values.Index19Raw) / 360.0;
            values.HasRoll = true;
            values.Roll = values.Index19Scaled;
        }
        return S_OK;
    }

    // Resolve the observed PointerFilter factory and vtable path. The raw
    // owner+0x30 factory selector is interpreted only by the observed
    // equality-to-one branch; no semantic name is assigned to that field.
    // Method5/6/7 are exact descriptors at byte offsets 0x90/0x98/0xa0.
    inline HRESULT ResolveSidecarHidRelayCase4GeneratorDispatch(
        const SidecarHidRelayCase4FilterValues& values,
        bool hasCachedGenerator,
        SidecarHidRelayCase4GeneratorKind cachedGenerator,
        uint8_t factorySelector,
        SidecarHidRelayCase4GeneratorDispatch& dispatch) noexcept
    {
        dispatch = {};
        if (!values.PointerFilterBranchTaken) return E_INVALIDARG;

        if (hasCachedGenerator)
        {
            if (cachedGenerator == SidecarHidRelayCase4GeneratorKind::Unresolved)
                return E_INVALIDARG;
            dispatch.Generator = cachedGenerator;
            dispatch.Method = (values.ReportByte5Flags & 0x01) != 0
                ? SidecarHidRelayCase4GeneratorMethod::Method6
                : SidecarHidRelayCase4GeneratorMethod::Method7;
            return S_OK;
        }

        if (cachedGenerator != SidecarHidRelayCase4GeneratorKind::Unresolved)
            return E_INVALIDARG;

        if (values.ReportByte5Flags == 0) return S_FALSE;
        dispatch.Method = SidecarHidRelayCase4GeneratorMethod::Method5;
        const HRESULT factoryHr = ResolveSidecarPointerFilterGeneratorKind(
            4, factorySelector, dispatch.Generator);
        if (FAILED(factoryHr)) return factoryHr;
        dispatch.InitializeStylusMode = true;
        dispatch.ModeTag = 4;
        return S_OK;
    }

    // Expose only the reads directly observed in the case-7 context processor:
    // bytes 10/11 and UInt32 values at 12/16/20/24/28. The native
    // code applies additional transforms before constructing a generic gesture
    // event; this decoder does not assign event or input semantics.
    inline HRESULT DecodeSidecarHidRelayCase7ContextInputs(
        const SidecarHidRelayReportData& report,
        SidecarHidRelayCase7ContextInputs& values) noexcept
    {
        values = {};
        if (report.CaseTag != 7 || report.Length != 32 || report.Bytes[0] != 7)
            return E_INVALIDARG;

        const auto readLittleEndianUInt32 = [&report](size_t index) noexcept
        {
            return static_cast<uint32_t>(report.Bytes[index]) |
                (static_cast<uint32_t>(report.Bytes[index + 1]) << 8) |
                (static_cast<uint32_t>(report.Bytes[index + 2]) << 16) |
                (static_cast<uint32_t>(report.Bytes[index + 3]) << 24);
        };

        values.Byte10 = report.Bytes[10];
        values.Byte11 = report.Bytes[11];
        values.PhaseByte = report.Bytes[1];
        values.NativePhase = MapSidecarHidRelayCase7NativePhase(values.PhaseByte);
        values.UInt32At12 = readLittleEndianUInt32(12);
        values.UInt32At16 = readLittleEndianUInt32(16);
        values.UInt32At20 = readLittleEndianUInt32(20);
        values.UInt32At24 = readLittleEndianUInt32(24);
        values.UInt32At28 = readLittleEndianUInt32(28);
        return S_OK;
    }
}
