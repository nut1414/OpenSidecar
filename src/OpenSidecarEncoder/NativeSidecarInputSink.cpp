#include "NativeSidecarInputSink.h"

#include <algorithm>
#include <array>

namespace OpenSidecar
{
    namespace
    {
        std::mutex TouchInitializationMutex;
        bool TouchInjectionInitialized = false;

        struct SyntheticPointerApi
        {
            using CreateFn = HANDLE (WINAPI*)(POINTER_INPUT_TYPE, ULONG,
                POINTER_FEEDBACK_MODE);
            using InjectFn = BOOL (WINAPI*)(HANDLE, const POINTER_TYPE_INFO*, UINT32);
            using DestroyFn = VOID (WINAPI*)(HANDLE);
            CreateFn Create = nullptr;
            InjectFn Inject = nullptr;
            DestroyFn Destroy = nullptr;
        };

        const SyntheticPointerApi& GetSyntheticPointerApi()
        {
            static const SyntheticPointerApi api = []
            {
                SyntheticPointerApi result{};
                const HMODULE user32 = GetModuleHandleW(L"user32.dll");
                if (!user32) return result;
                result.Create = reinterpret_cast<SyntheticPointerApi::CreateFn>(
                    GetProcAddress(user32, "CreateSyntheticPointerDevice"));
                result.Inject = reinterpret_cast<SyntheticPointerApi::InjectFn>(
                    GetProcAddress(user32, "InjectSyntheticPointerInput"));
                result.Destroy = reinterpret_cast<SyntheticPointerApi::DestroyFn>(
                    GetProcAddress(user32, "DestroySyntheticPointerDevice"));
                return result;
            }();
            return api;
        }

        struct MouseButtonMapping
        {
            uint32_t Bit;
            DWORD DownFlag;
            DWORD UpFlag;
            DWORD Data;
        };

        constexpr std::array<MouseButtonMapping, 5> MouseButtons{{
            { SidecarPointerPrimaryButton, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, 0 },
            { SidecarPointerSecondaryButton, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, 0 },
            { SidecarPointerMiddleButton, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, 0 },
            { SidecarPointerX1Button, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON1 },
            { SidecarPointerX2Button, MOUSEEVENTF_XDOWN, MOUSEEVENTF_XUP, XBUTTON2 },
        }};

        HRESULT InputFailure()
        {
            const DWORD error = GetLastError();
            return error ? HRESULT_FROM_WIN32(error) : E_ACCESSDENIED;
        }

        HRESULT EnsureTouchInjectionInitialized()
        {
            std::lock_guard<std::mutex> lock(TouchInitializationMutex);
            if (TouchInjectionInitialized) return S_OK;
            if (!InitializeTouchInjection(32, TOUCH_FEEDBACK_NONE))
                return InputFailure();
            TouchInjectionInitialized = true;
            return S_OK;
        }

        void SetMouseButton(INPUT& input, DWORD flags, DWORD data)
        {
            input = {};
            input.type = INPUT_MOUSE;
            input.mi.dwFlags = flags;
            input.mi.mouseData = data;
        }
    }

    NativeSidecarInputSink::~NativeSidecarInputSink()
    {
        (void)ReleaseAll();
    }

    HRESULT NativeSidecarInputSink::Begin(const RECT& targetDisplay)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (m_Initialized) return HRESULT_FROM_WIN32(ERROR_ALREADY_INITIALIZED);

        RECT virtualDesktop{
            GetSystemMetrics(SM_XVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN),
            GetSystemMetrics(SM_XVIRTUALSCREEN) + GetSystemMetrics(SM_CXVIRTUALSCREEN),
            GetSystemMetrics(SM_YVIRTUALSCREEN) + GetSystemMetrics(SM_CYVIRTUALSCREEN),
        };
        if (targetDisplay.right <= targetDisplay.left ||
            targetDisplay.bottom <= targetDisplay.top ||
            virtualDesktop.right - virtualDesktop.left < 2 ||
            virtualDesktop.bottom - virtualDesktop.top < 2 ||
            targetDisplay.left < virtualDesktop.left ||
            targetDisplay.top < virtualDesktop.top ||
            targetDisplay.right > virtualDesktop.right ||
            targetDisplay.bottom > virtualDesktop.bottom)
            return E_INVALIDARG;

        m_TargetDisplay = targetDisplay;
        m_VirtualDesktop = virtualDesktop;
        m_DownKeys.fill({});
        m_DownButtons = 0;
        m_Touches = {};
        m_PenDevice = nullptr;
        m_PenInRange = false;
        m_PenTouching = false;
        m_LastPenInfo = {};
        m_Initialized = true;
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::BuildKeyboardInput(
        const SidecarKeyboardEvent& event,
        INPUT& input)
    {
        input = {};
        if (event.VirtualKey == 0 || event.VirtualKey > 0xFF || event.ScanCode > 0xFF) return E_INVALIDARG;
        input.type = INPUT_KEYBOARD;
        if (event.ScanCode)
        {
            input.ki.wScan = event.ScanCode;
            input.ki.dwFlags = KEYEVENTF_SCANCODE;
        }
        else input.ki.wVk = event.VirtualKey;
        if (event.KeyUp) input.ki.dwFlags |= KEYEVENTF_KEYUP;
        if (event.Extended) input.ki.dwFlags |= KEYEVENTF_EXTENDEDKEY;
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ApplyKeyboard(const SidecarKeyboardEvent& event)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;

        INPUT input{};
        HRESULT hr = BuildKeyboardInput(event, input);
        if (FAILED(hr)) return hr;
        if (SendInput(1, &input, sizeof(input)) != 1) return InputFailure();
        const size_t slot = event.ScanCode
            ? event.ScanCode + (event.Extended ? 512u : 256u) : event.VirtualKey;
        m_DownKeys[slot] = event.KeyUp ? SidecarKeyboardEvent{} : event;
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::MapNormalizedPointer(
        uint16_t normalizedX,
        uint16_t normalizedY,
        const RECT& targetDisplay,
        const RECT& virtualDesktop,
        LONG& absoluteX,
        LONG& absoluteY)
    {
        absoluteX = absoluteY = 0;
        const int64_t targetWidth = static_cast<int64_t>(targetDisplay.right) -
            targetDisplay.left;
        const int64_t targetHeight = static_cast<int64_t>(targetDisplay.bottom) -
            targetDisplay.top;
        const int64_t virtualWidth = static_cast<int64_t>(virtualDesktop.right) -
            virtualDesktop.left;
        const int64_t virtualHeight = static_cast<int64_t>(virtualDesktop.bottom) -
            virtualDesktop.top;
        if (targetWidth <= 0 || targetHeight <= 0 || virtualWidth < 2 || virtualHeight < 2 ||
            targetDisplay.left < virtualDesktop.left || targetDisplay.top < virtualDesktop.top ||
            targetDisplay.right > virtualDesktop.right ||
            targetDisplay.bottom > virtualDesktop.bottom)
            return E_INVALIDARG;

        const int64_t targetX = targetDisplay.left +
            (static_cast<int64_t>(normalizedX) * (targetWidth - 1) + 32767) / 65535;
        const int64_t targetY = targetDisplay.top +
            (static_cast<int64_t>(normalizedY) * (targetHeight - 1) + 32767) / 65535;
        const int64_t desktopX = targetX - virtualDesktop.left;
        const int64_t desktopY = targetY - virtualDesktop.top;
        absoluteX = static_cast<LONG>((desktopX * 65535 + (virtualWidth - 1) / 2) /
            (virtualWidth - 1));
        absoluteY = static_cast<LONG>((desktopY * 65535 + (virtualHeight - 1) / 2) /
            (virtualHeight - 1));
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ApplyPointer(const SidecarPointerEvent& event)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;
        if (event.Buttons & ~SidecarPointerButtonMask) return E_INVALIDARG;

        LONG absoluteX = 0, absoluteY = 0;
        HRESULT hr = MapNormalizedPointer(event.NormalizedX, event.NormalizedY,
            m_TargetDisplay, m_VirtualDesktop, absoluteX, absoluteY);
        if (FAILED(hr)) return hr;

        std::array<INPUT, 1 + MouseButtons.size()> inputs{};
        std::array<uint32_t, MouseButtons.size()> transitionBits{};
        std::array<bool, MouseButtons.size()> transitionDown{};
        size_t count = 1;
        inputs[0].type = INPUT_MOUSE;
        inputs[0].mi.dx = absoluteX;
        inputs[0].mi.dy = absoluteY;
        inputs[0].mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE |
            MOUSEEVENTF_VIRTUALDESK;

        for (const auto& button : MouseButtons)
        {
            const bool wasDown = (m_DownButtons & button.Bit) != 0;
            const bool isDown = (event.Buttons & button.Bit) != 0;
            if (wasDown == isDown) continue;
            SetMouseButton(inputs[count], isDown ? button.DownFlag : button.UpFlag,
                button.Data);
            transitionBits[count - 1] = button.Bit;
            transitionDown[count - 1] = isDown;
            ++count;
        }

        const UINT sent = SendInput(static_cast<UINT>(count), inputs.data(), sizeof(INPUT));
        const size_t completedTransitions = sent == 0 ? 0 :
            (std::min)(static_cast<size_t>(sent - 1), count - 1);
        for (size_t index = 0; index < completedTransitions; ++index)
        {
            const uint32_t bit = transitionBits[index];
            m_DownButtons = transitionDown[index]
                ? (m_DownButtons | bit) : (m_DownButtons & ~bit);
        }
        return sent == count ? S_OK : InputFailure();
    }

    HRESULT NativeSidecarInputSink::ApplyRelativePointer(
        int32_t deltaX, int32_t deltaY, uint32_t buttons)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;
        if (buttons & ~SidecarPointerButtonMask) return E_INVALIDARG;

        std::array<INPUT, 1 + MouseButtons.size()> inputs{};
        std::array<uint32_t, MouseButtons.size()> transitionBits{};
        std::array<bool, MouseButtons.size()> transitionDown{};
        size_t count = 1;
        inputs[0].type = INPUT_MOUSE;
        inputs[0].mi.dx = deltaX;
        inputs[0].mi.dy = deltaY;
        inputs[0].mi.dwFlags = MOUSEEVENTF_MOVE;
        for (const auto& button : MouseButtons)
        {
            const bool wasDown = (m_DownButtons & button.Bit) != 0;
            const bool isDown = (buttons & button.Bit) != 0;
            if (wasDown == isDown) continue;
            SetMouseButton(inputs[count], isDown ? button.DownFlag : button.UpFlag,
                button.Data);
            transitionBits[count - 1] = button.Bit;
            transitionDown[count - 1] = isDown;
            ++count;
        }

        const UINT sent = SendInput(static_cast<UINT>(count), inputs.data(), sizeof(INPUT));
        const size_t completedTransitions = sent == 0 ? 0 :
            (std::min)(static_cast<size_t>(sent - 1), count - 1);
        for (size_t index = 0; index < completedTransitions; ++index)
        {
            const uint32_t bit = transitionBits[index];
            m_DownButtons = transitionDown[index]
                ? (m_DownButtons | bit) : (m_DownButtons & ~bit);
        }
        return sent == count ? S_OK : InputFailure();
    }

    HRESULT NativeSidecarInputSink::BuildWheelInput(
        int32_t delta, bool horizontal, INPUT& input)
    {
        input = {};
        if (delta == 0) return E_INVALIDARG;
        input.type = INPUT_MOUSE;
        input.mi.dwFlags = horizontal ? MOUSEEVENTF_HWHEEL : MOUSEEVENTF_WHEEL;
        input.mi.mouseData = static_cast<DWORD>(delta);
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ApplyWheel(
        int32_t verticalDelta, int32_t horizontalDelta)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;

        std::array<INPUT, 2> inputs{};
        size_t count = 0;
        if (verticalDelta != 0)
        {
            HRESULT hr = BuildWheelInput(verticalDelta, false, inputs[count]);
            if (FAILED(hr)) return hr;
            ++count;
        }
        if (horizontalDelta != 0)
        {
            HRESULT hr = BuildWheelInput(horizontalDelta, true, inputs[count]);
            if (FAILED(hr)) return hr;
            ++count;
        }
        if (count == 0) return S_OK;
        return static_cast<size_t>(SendInput(
            static_cast<UINT>(count), inputs.data(), sizeof(INPUT))) == count
            ? S_OK : InputFailure();
    }

    HRESULT NativeSidecarInputSink::ApplyZoom(int32_t wheelTicks)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;
        if (wheelTicks < -8 || wheelTicks > 8) return E_INVALIDARG;
        if (wheelTicks == 0) return S_OK;

        // A zoom step is a wheel delta with Ctrl held. Never inject the key
        // when the operator is already holding it, so a physical chord is not
        // released under their fingers.
        const bool ctrlHeld = (GetAsyncKeyState(VK_CONTROL) & 0x8000) != 0;
        std::array<INPUT, 3> inputs{};
        size_t count = 0;
        if (!ctrlHeld)
        {
            inputs[count] = {};
            inputs[count].type = INPUT_KEYBOARD;
            inputs[count].ki.wVk = VK_CONTROL;
            ++count;
        }
        inputs[count] = {};
        inputs[count].type = INPUT_MOUSE;
        inputs[count].mi.dwFlags = MOUSEEVENTF_WHEEL;
        inputs[count].mi.mouseData = static_cast<DWORD>(wheelTicks * WHEEL_DELTA);
        ++count;
        if (!ctrlHeld)
        {
            inputs[count] = {};
            inputs[count].type = INPUT_KEYBOARD;
            inputs[count].ki.wVk = VK_CONTROL;
            inputs[count].ki.dwFlags = KEYEVENTF_KEYUP;
            ++count;
        }
        return static_cast<size_t>(SendInput(
            static_cast<UINT>(count), inputs.data(), sizeof(INPUT))) == count
            ? S_OK : InputFailure();
    }

    HRESULT NativeSidecarInputSink::BuildTouchPointerInfo(
        const SidecarTouchContact& contact, bool wasActive, bool isActive,
        const POINT& previousPixel, const RECT& targetDisplay,
        const RECT& virtualDesktop, POINTER_TOUCH_INFO& info)
    {
        info = {};
        if (contact.Index >= 32 || (!wasActive && !isActive)) return E_INVALIDARG;
        const int64_t targetWidth = static_cast<int64_t>(targetDisplay.right) -
            targetDisplay.left;
        const int64_t targetHeight = static_cast<int64_t>(targetDisplay.bottom) -
            targetDisplay.top;
        if (targetWidth <= 0 || targetHeight <= 0 ||
            virtualDesktop.right <= virtualDesktop.left ||
            virtualDesktop.bottom <= virtualDesktop.top ||
            targetDisplay.left < virtualDesktop.left || targetDisplay.top < virtualDesktop.top ||
            targetDisplay.right > virtualDesktop.right || targetDisplay.bottom > virtualDesktop.bottom)
            return E_INVALIDARG;

        POINT pixel = previousPixel;
        if (isActive)
        {
            pixel.x = static_cast<LONG>(targetDisplay.left +
                (static_cast<int64_t>(contact.NormalizedX) * (targetWidth - 1) + 32767) / 65535);
            pixel.y = static_cast<LONG>(targetDisplay.top +
                (static_cast<int64_t>(contact.NormalizedY) * (targetHeight - 1) + 32767) / 65535);
        }
        if (pixel.x < virtualDesktop.left || pixel.x >= virtualDesktop.right ||
            pixel.y < virtualDesktop.top || pixel.y >= virtualDesktop.bottom)
            return E_INVALIDARG;

        info.pointerInfo.pointerType = PT_TOUCH;
        info.pointerInfo.pointerId = static_cast<UINT32>(contact.Index) + 1;
        info.pointerInfo.ptPixelLocation = pixel;
        info.pointerInfo.pointerFlags = isActive
            ? (POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT |
                (wasActive ? POINTER_FLAG_UPDATE : POINTER_FLAG_DOWN))
            : POINTER_FLAG_UP;
        if (isActive && !wasActive) info.pointerInfo.pointerFlags |= POINTER_FLAG_NEW;
        info.touchMask = TOUCH_MASK_CONTACTAREA;
        info.rcContact = {
            (std::max)(pixel.x - 2, virtualDesktop.left),
            (std::max)(pixel.y - 2, virtualDesktop.top),
            (std::min)(pixel.x + 2, virtualDesktop.right),
            (std::min)(pixel.y + 2, virtualDesktop.bottom) };
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ApplyTouchContacts(
        const SidecarTouchContact* contacts, size_t count)
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;
        if ((count != 0 && !contacts) || count > 32) return E_INVALIDARG;
        if (!m_TouchInitialized)
        {
            const HRESULT initHr = EnsureTouchInjectionInitialized();
            if (FAILED(initHr)) return initHr;
            m_TouchInitialized = true;
        }

        std::array<const SidecarTouchContact*, 32> current{};
        for (size_t i = 0; i < count; ++i)
        {
            if (contacts[i].Index >= current.size()) return E_INVALIDARG;
            if (!contacts[i].Touching || !contacts[i].InRange) continue;
            if (current[contacts[i].Index]) return E_INVALIDARG;
            current[contacts[i].Index] = &contacts[i];
        }

        std::array<POINTER_TOUCH_INFO, 64> frame{};
        std::array<bool, 32> nextActive{};
        std::array<POINTER_TOUCH_INFO, 32> nextLast{};
        size_t frameCount = 0;
        for (size_t index = 0; index < current.size(); ++index)
        {
            const bool wasActive = m_Touches[index].Active;
            const auto* contact = current[index];
            if (contact)
            {
                POINT previous{};
                if (wasActive) previous = m_Touches[index].Last.pointerInfo.ptPixelLocation;
                POINTER_TOUCH_INFO info{};
                HRESULT hr = BuildTouchPointerInfo(*contact, wasActive, true,
                    previous, m_TargetDisplay, m_VirtualDesktop, info);
                if (FAILED(hr)) return hr;
                frame[frameCount++] = info;
                nextActive[index] = true;
                nextLast[index] = info;
            }
            else if (wasActive)
            {
                auto info = m_Touches[index].Last;
                info.pointerInfo.pointerFlags = POINTER_FLAG_UP;
                frame[frameCount++] = info;
            }
        }
        if (frameCount == 0) return S_OK;
        if (!InjectTouchInput(static_cast<UINT32>(frameCount), frame.data()))
            return InputFailure();
        for (size_t index = 0; index < m_Touches.size(); ++index)
        {
            m_Touches[index].Active = nextActive[index];
            if (nextActive[index]) m_Touches[index].Last = nextLast[index];
        }
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::BuildPenPointerInfo(
        const SidecarPenEvent& event, bool wasInRange, bool wasTouching,
        const RECT& targetDisplay, const RECT& virtualDesktop,
        POINTER_PEN_INFO& info)
    {
        info = {};
        const int64_t targetWidth = static_cast<int64_t>(targetDisplay.right) -
            targetDisplay.left;
        const int64_t targetHeight = static_cast<int64_t>(targetDisplay.bottom) -
            targetDisplay.top;
        if (targetWidth <= 0 || targetHeight <= 0 ||
            virtualDesktop.right <= virtualDesktop.left ||
            virtualDesktop.bottom <= virtualDesktop.top ||
            targetDisplay.left < virtualDesktop.left ||
            targetDisplay.top < virtualDesktop.top ||
            targetDisplay.right > virtualDesktop.right ||
            targetDisplay.bottom > virtualDesktop.bottom ||
            (!event.InRange && !wasInRange) ||
            (event.Touching && !event.InRange) ||
            event.Pressure > 1024 || event.Rotation > 359 ||
            event.TiltX < -90 || event.TiltX > 90 ||
            event.TiltY < -90 || event.TiltY > 90)
            return E_INVALIDARG;

        const int64_t screenX = targetDisplay.left +
            (static_cast<int64_t>(event.NormalizedX) * (targetWidth - 1) + 32767) / 65535;
        const int64_t screenY = targetDisplay.top +
            (static_cast<int64_t>(event.NormalizedY) * (targetHeight - 1) + 32767) / 65535;
        const int64_t virtualX = screenX - virtualDesktop.left;
        const int64_t virtualY = screenY - virtualDesktop.top;
        if (screenX < virtualDesktop.left || screenX >= virtualDesktop.right ||
            screenY < virtualDesktop.top || screenY >= virtualDesktop.bottom ||
            virtualX < 0 || virtualX >= virtualDesktop.right - virtualDesktop.left ||
            virtualY < 0 || virtualY >= virtualDesktop.bottom - virtualDesktop.top)
            return E_INVALIDARG;

        info.pointerInfo.pointerType = PT_PEN;
        info.pointerInfo.pointerId = 1;
        info.pointerInfo.ptPixelLocation = {
            static_cast<LONG>(virtualX), static_cast<LONG>(virtualY) };
        if (event.InRange)
        {
            info.pointerInfo.pointerFlags = POINTER_FLAG_INRANGE;
            if (!wasInRange) info.pointerInfo.pointerFlags |= POINTER_FLAG_NEW;
            if (event.Touching)
            {
                info.pointerInfo.pointerFlags |= POINTER_FLAG_INCONTACT;
                info.pointerInfo.pointerFlags |= wasTouching
                    ? POINTER_FLAG_UPDATE : POINTER_FLAG_DOWN;
            }
            else
            {
                info.pointerInfo.pointerFlags |= wasTouching
                    ? POINTER_FLAG_UP : POINTER_FLAG_UPDATE;
            }
        }
        else
        {
            // Hover leaving detection range is UPDATE; contact ending while
            // leaving range is UP. This matches the pointer flag contract.
            info.pointerInfo.pointerFlags = wasTouching
                ? POINTER_FLAG_UP : POINTER_FLAG_UPDATE;
        }

        if (event.BarrelButton) info.penFlags |= PEN_FLAG_BARREL;
        if (event.Inverted) info.penFlags |= PEN_FLAG_INVERTED;
        if (event.EraserButton) info.penFlags |= PEN_FLAG_ERASER;
        if (event.HasPressure)
        {
            info.penMask |= PEN_MASK_PRESSURE;
            info.pressure = event.Pressure;
        }
        if (event.HasRotation)
        {
            info.penMask |= PEN_MASK_ROTATION;
            info.rotation = event.Rotation;
        }
        if (event.HasTiltX)
        {
            info.penMask |= PEN_MASK_TILT_X;
            info.tiltX = event.TiltX;
        }
        if (event.HasTiltY)
        {
            info.penMask |= PEN_MASK_TILT_Y;
            info.tiltY = event.TiltY;
        }
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ApplyPen(const SidecarPenEvent& event, bool* deviceCreated)
    {
        if (deviceCreated) *deviceCreated = false;
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return E_UNEXPECTED;

        POINTER_PEN_INFO pen{};
        HRESULT hr = BuildPenPointerInfo(event, m_PenInRange, m_PenTouching,
            m_TargetDisplay, m_VirtualDesktop, pen);
        if (FAILED(hr)) return hr;

        const auto& api = GetSyntheticPointerApi();
        if (!api.Create || !api.Inject || !api.Destroy)
        {
            SetLastError(ERROR_PROC_NOT_FOUND);
            return InputFailure();
        }
        if (!m_PenDevice)
        {
            m_PenDevice = api.Create(PT_PEN, 1, POINTER_FEEDBACK_NONE);
            if (!m_PenDevice) return InputFailure();
        }

        if (deviceCreated) *deviceCreated = true;
        POINTER_TYPE_INFO pointer{};
        pointer.type = PT_PEN;
        // Lift can arrive with cleared coordinates. End the stroke at the
        // last accepted contact before allowing subsequent hover movement.
        if (m_PenTouching && !event.Touching)
            pen.pointerInfo.ptPixelLocation = m_LastPenInfo.pointerInfo.ptPixelLocation;
        pointer.penInfo = pen;
        if (!api.Inject(m_PenDevice, &pointer, 1)) return InputFailure();
        m_PenInRange = event.InRange;
        m_PenTouching = event.InRange && event.Touching;
        m_LastPenInfo = pen;
        return S_OK;
    }

    HRESULT NativeSidecarInputSink::ReleaseAll()
    {
        std::lock_guard<std::mutex> lock(m_Mutex);
        if (!m_Initialized) return S_OK;

        HRESULT touchRelease = S_OK;
        std::array<POINTER_TOUCH_INFO, 32> touchUps{};
        size_t touchCount = 0;
        for (const auto& touch : m_Touches)
        {
            if (!touch.Active) continue;
            touchUps[touchCount] = touch.Last;
            touchUps[touchCount].pointerInfo.pointerFlags = POINTER_FLAG_UP;
            ++touchCount;
        }
        if (touchCount != 0)
        {
            if (InjectTouchInput(static_cast<UINT32>(touchCount), touchUps.data()))
                m_Touches = {};
            else touchRelease = InputFailure();
        }

        HRESULT penRelease = S_OK;
        if (m_PenDevice)
        {
            const auto& api = GetSyntheticPointerApi();
            if (m_PenInRange && api.Inject)
            {
                POINTER_TYPE_INFO pointer{};
                pointer.type = PT_PEN;
                pointer.penInfo = m_LastPenInfo;
                pointer.penInfo.pointerInfo.pointerFlags = m_PenTouching
                    ? POINTER_FLAG_UP : POINTER_FLAG_UPDATE;
                if (api.Inject(m_PenDevice, &pointer, 1))
                {
                    m_PenInRange = false;
                    m_PenTouching = false;
                }
                else penRelease = InputFailure();
            }
            // Windows can invalidate the old coordinates during a mode
            // change. Always dispose the device before binding new bounds.
            if (api.Destroy)
            {
                api.Destroy(m_PenDevice);
                m_PenDevice = nullptr;
                m_PenInRange = false;
                m_PenTouching = false;
                m_LastPenInfo = {};
            }
        }

        constexpr size_t MaximumReleases = std::tuple_size_v<decltype(m_DownKeys)> + MouseButtons.size();
        std::array<INPUT, MaximumReleases> inputs{};
        std::array<WORD, MaximumReleases> releasedKeys{};
        std::array<uint32_t, MaximumReleases> releasedButtons{};
        size_t count = 0;
        for (size_t key = 1; key < m_DownKeys.size(); ++key)
        {
            auto event = m_DownKeys[key];
            if (!event.VirtualKey) continue;
            event.KeyUp = true;
            if (FAILED(BuildKeyboardInput(event, inputs[count]))) return E_FAIL;
            releasedKeys[count] = static_cast<WORD>(key);
            ++count;
        }
        for (const auto& button : MouseButtons)
        {
            if ((m_DownButtons & button.Bit) == 0) continue;
            SetMouseButton(inputs[count], button.UpFlag, button.Data);
            releasedButtons[count] = button.Bit;
            ++count;
        }

        if (count == 0)
        {
            if (FAILED(touchRelease)) return touchRelease;
            m_Initialized = false;
            return penRelease;
        }
        const UINT sent = SendInput(static_cast<UINT>(count), inputs.data(), sizeof(INPUT));
        const size_t completed = (std::min)(static_cast<size_t>(sent), count);
        for (size_t index = 0; index < completed; ++index)
        {
            if (releasedKeys[index]) m_DownKeys[releasedKeys[index]] = {};
            if (releasedButtons[index]) m_DownButtons &= ~releasedButtons[index];
        }
        if (sent != count) return InputFailure();

        m_DownKeys.fill({});
        m_DownButtons = 0;
        if (FAILED(touchRelease)) return touchRelease;
        m_Initialized = false;
        return penRelease;
    }
}
