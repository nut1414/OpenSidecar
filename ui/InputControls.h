#pragma once

#include <iterator>
#include "../src/OpenSidecarEncoder/SidecarInputProfile.h"

namespace sidecar::ui {

using InputProfile = OpenSidecar::SidecarInputProfile;

struct InputControl {
    const wchar_t* name;
    int count;
    const wchar_t* choices[4];
};

inline constexpr InputControl kInputControls[] = {
    {L"Preset", 4, {L"Off", L"Desk", L"Draw", L"All"}},
    {L"Keyboard", 2, {L"Off", L"On"}},
    {L"Trackpad", 4, {L"Off", L"iPad", L"Swipe", L"Relative"}},
    {L"Mouse and wheel", 2, {L"Off", L"On"}},
    {L"Apple Pencil", 3, {L"Off", L"Ink", L"Mouse"}},
    {L"Finger touch", 2, {L"Off", L"On"}},
    {L"Drag hold", 3, {L"Short", L"Normal", L"Long"}},
    {L"Swipe sensitivity", 3, {L"Low", L"Normal", L"High"}},
};

inline int SelectedInput(const InputProfile& profile, size_t row) {
    switch (row) {
    case 0:
        if (!profile.Enabled()) return 0;
        for (int i = 1; i <= 3; ++i)
            if (InputProfile::Preset(i).Encode() == profile.Encode()) return i;
        return -1;
    case 1: return profile.Keyboard;
    case 2: return static_cast<int>(profile.Trackpad);
    case 3: return profile.Mouse;
    case 4: return static_cast<int>(profile.Pen);
    case 5: return profile.Finger;
    case 6: return static_cast<int>(profile.Drag);
    case 7: return static_cast<int>(profile.Swipe);
    default: return -1;
    }
}

inline void ChooseInput(InputProfile& profile, size_t row, int choice) {
    if (row >= std::size(kInputControls) || choice < 0 || choice >= kInputControls[row].count) return;
    switch (row) {
    case 0: profile = InputProfile::Preset(choice); break;
    case 1: profile.Keyboard = choice != 0; break;
    case 2: profile.Trackpad = InputProfile::Pad(choice); break;
    case 3: profile.Mouse = choice != 0; break;
    case 4: profile.Pen = InputProfile::Pencil(choice); break;
    case 5: profile.Finger = choice != 0; break;
    case 6: profile.Drag = InputProfile::Level(choice); break;
    case 7: profile.Swipe = InputProfile::Level(choice); break;
    }
}

} // namespace sidecar::ui
