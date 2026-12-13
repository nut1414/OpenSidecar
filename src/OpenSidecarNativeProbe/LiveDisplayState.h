#pragma once

#include "../OpenSidecarEncoder/FfmpegAvcEncoder.h"
#include "../OpenSidecarEncoder/SidecarInputProfile.h"

namespace OpenSidecar
{
    // Resolve the same physical rectangle as FFmpeg. A clone has no separate
    // desktop coordinates and uses primary capture, including in GPU mode.
    struct LiveDisplayLayout
    {
        RECT Target{}, Desktop{};
        int Monitors = 0;
        bool Selected = false;

        bool operator==(const LiveDisplayLayout& other) const noexcept
        {
            return Selected == other.Selected && Monitors == other.Monitors &&
                EqualRect(&Target, &other.Target) && EqualRect(&Desktop, &other.Desktop);
        }

        bool Valid() const noexcept
        {
            RECT inside{};
            return Monitors > 0 && IntersectRect(&inside, &Desktop, &Target) &&
                EqualRect(&inside, &Target);
        }

        static LiveDisplayLayout Read()
        {
            LiveDisplayLayout layout;
            int x = 0, y = 0;
            UINT w = 0, h = 0;
            layout.Selected = ResolveSelectedMonitorRect(x, y, w, h);
            layout.Target = { x, y, x + static_cast<LONG>(w), y + static_cast<LONG>(h) };
            const LONG left = GetSystemMetrics(SM_XVIRTUALSCREEN);
            const LONG top = GetSystemMetrics(SM_YVIRTUALSCREEN);
            layout.Desktop = { left, top, left + GetSystemMetrics(SM_CXVIRTUALSCREEN),
                top + GetSystemMetrics(SM_CYVIRTUALSCREEN) };
            layout.Monitors = GetSystemMetrics(SM_CMONITORS);
            return layout;
        }
    };

    // Stop sending immediately on a change. Reopen only after Windows has
    // stopped publishing intermediate mode sets during a topology switch.
    struct CaptureTransition
    {
        LiveDisplayLayout Layout;
        ULONGLONG LastChange = 0;
        bool Pending = false;
        enum class Action { Keep, Pause, Wait, Restart };

        Action Observe(const LiveDisplayLayout& current, ULONGLONG now, bool failed)
        {
            if (!(current == Layout) || !current.Valid() || (failed && !Pending))
            {
                Layout = current;
                LastChange = now;
                if (!Pending)
                {
                    Pending = true;
                    return Action::Pause;
                }
            }
            if (!Pending) return Action::Keep;
            if (now - LastChange < 350) return Action::Wait;
            Pending = false;
            return Action::Restart;
        }
    };

    inline LONGLONG NextCaptureTime(LONGLONG time, LONGLONG last) noexcept
    {
        // Preserve at least one tick of the 90 kHz clock across encoder restarts.
        return (std::max)(time, last + 112);
    }

    class LiveInputSettings
    {
    public:
        LiveInputSettings()
        {
            char token[32]{};
            const DWORD size = GetEnvironmentVariableA("OPENSIDECAR_INPUT", token, sizeof(token));
            if (size && size < sizeof(token)) Profile = SidecarInputProfile::Decode(token);
            const DWORD length = GetEnvironmentVariableW(L"OPENSIDECAR_INPUT_FILE", m_Path, MAX_PATH);
            if (length >= MAX_PATH) m_Path[0] = 0;
        }

        bool Changed(ULONGLONG now)
        {
            if (!m_Path[0] || now < m_NextCheck) return false;
            m_NextCheck = now + 300;
            HANDLE file = CreateFileW(m_Path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
                nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            char token[32]{};
            DWORD size = 0;
            if (file != INVALID_HANDLE_VALUE)
            {
                const BOOL success = ReadFile(file, token, sizeof(token), &size, nullptr);
                CloseHandle(file);
                if (!success) return false;
            }
            else if (GetLastError() != ERROR_FILE_NOT_FOUND) return false;
            const auto next = SidecarInputProfile::Decode(std::string_view(token, size));
            if (next.Encode() == Profile.Encode()) return false;
            Profile = next;
            return true;
        }

        SidecarInputProfile Profile;
    private:
        wchar_t m_Path[MAX_PATH]{};
        ULONGLONG m_NextCheck = 0;
    };
}
