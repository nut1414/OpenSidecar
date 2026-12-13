#pragma once

#include <windows.h>
#include <array>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace OpenSidecar
{
    inline constexpr uint32_t SidecarPointerPrimaryButton = 1u << 0;
    inline constexpr uint32_t SidecarPointerSecondaryButton = 1u << 1;
    inline constexpr uint32_t SidecarPointerMiddleButton = 1u << 2;
    inline constexpr uint32_t SidecarPointerX1Button = 1u << 3;
    inline constexpr uint32_t SidecarPointerX2Button = 1u << 4;
    inline constexpr uint32_t SidecarPointerButtonMask = (1u << 5) - 1;

    struct SidecarKeyboardEvent
    {
        uint16_t VirtualKey = 0;
        bool KeyUp = false;
        bool Extended = false;
        uint16_t ScanCode = 0; // Set 1 make code, E0 is carried by Extended.
    };

    struct SidecarPointerEvent
    {
        uint16_t NormalizedX = 0;
        uint16_t NormalizedY = 0;
        uint32_t Buttons = 0;
    };

    struct SidecarTouchContact
    {
        uint8_t Index = 0;
        bool Touching = false;
        bool InRange = false;
        uint16_t NormalizedX = 0;
        uint16_t NormalizedY = 0;
    };

    // A single synthetic Windows pen sample. Pressure uses Windows' 0..1024
    // range, rotation uses degrees 0..359, and tilt uses degrees -90..90.
    // Protocol-specific values must be converted before reaching this sink.
    struct SidecarPenEvent
    {
        uint16_t NormalizedX = 0;
        uint16_t NormalizedY = 0;
        bool InRange = false;
        bool Touching = false;
        bool BarrelButton = false;
        bool Inverted = false;
        bool EraserButton = false;
        bool HasPressure = false;
        uint16_t Pressure = 0;
        bool HasRotation = false;
        uint16_t Rotation = 0;
        bool HasTiltX = false;
        int16_t TiltX = 0;
        bool HasTiltY = false;
        int16_t TiltY = 0;
    };

    // Windows injection endpoint for events decoded from an authenticated
    // Sidecar HIDRelay stream. Wire report parsing remains a separate layer.
    class NativeSidecarInputSink final
    {
    public:
        NativeSidecarInputSink() = default;
        ~NativeSidecarInputSink();
        NativeSidecarInputSink(const NativeSidecarInputSink&) = delete;
        NativeSidecarInputSink& operator=(const NativeSidecarInputSink&) = delete;

        HRESULT Begin(const RECT& TargetDisplay);
        HRESULT ApplyKeyboard(const SidecarKeyboardEvent& Event);
        HRESULT ApplyPointer(const SidecarPointerEvent& Event);
        HRESULT ApplyRelativePointer(int32_t DeltaX, int32_t DeltaY, uint32_t Buttons);
        // Deltas use the Windows wheel units consumed by MOUSEINPUT. The
        // HIDRelay/IOHID scroll-value conversion belongs in the protocol layer.
        HRESULT ApplyWheel(int32_t VerticalDelta, int32_t HorizontalDelta);
        // Pinch gestures reach Windows as Ctrl+wheel, which is also how
        // precision touchpads deliver a pinch to non-gesture-aware apps. A
        // physically held Ctrl is left untouched.
        HRESULT ApplyZoom(int32_t WheelTicks);
        HRESULT ApplyTouchContacts(const SidecarTouchContact* Contacts, size_t Count);
        HRESULT ApplyPen(const SidecarPenEvent& Event, bool* DeviceCreated = nullptr);
        HRESULT ReleaseAll();

        static HRESULT BuildKeyboardInput(const SidecarKeyboardEvent& Event, INPUT& Input);
        static HRESULT BuildWheelInput(int32_t Delta, bool Horizontal, INPUT& Input);
        static HRESULT MapNormalizedPointer(
            uint16_t NormalizedX,
            uint16_t NormalizedY,
            const RECT& TargetDisplay,
            const RECT& VirtualDesktop,
            LONG& AbsoluteX,
            LONG& AbsoluteY);
        static HRESULT BuildTouchPointerInfo(
            const SidecarTouchContact& Contact,
            bool WasActive,
            bool IsActive,
            const POINT& PreviousPixel,
            const RECT& TargetDisplay,
            const RECT& VirtualDesktop,
            POINTER_TOUCH_INFO& Info);
        static HRESULT BuildPenPointerInfo(
            const SidecarPenEvent& Event,
            bool WasInRange,
            bool WasTouching,
            const RECT& TargetDisplay,
            const RECT& VirtualDesktop,
            POINTER_PEN_INFO& Info);

    private:
        bool m_Initialized = false;
        RECT m_TargetDisplay{};
        RECT m_VirtualDesktop{};
        // VK fallback, ordinary scan codes and E0 scan codes have separate slots.
        std::array<SidecarKeyboardEvent, 3 * 256> m_DownKeys{};
        uint32_t m_DownButtons = 0;
        struct TouchState
        {
            bool Active = false;
            POINTER_TOUCH_INFO Last{};
        };
        std::array<TouchState, 32> m_Touches{};
        bool m_TouchInitialized = false;
        HANDLE m_PenDevice = nullptr;
        bool m_PenInRange = false;
        bool m_PenTouching = false;
        POINTER_PEN_INFO m_LastPenInfo{};
        std::mutex m_Mutex;
    };
}
