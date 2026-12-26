#pragma once

#include <windows.h>
#include <string>

namespace OpenSidecar {

// The launcher runs the probe from the kit root. Resolve relative paths there
// even when the control panel was started from a shortcut in another folder.
inline constexpr wchar_t DefaultDisplayInitProfile[] = L"profiles\\display-init-profile.json";

inline std::wstring DisplayInitProfilePath() {
    wchar_t path[MAX_PATH]{};
    const DWORD length = GetEnvironmentVariableW(L"OPENSIDECAR_DISPLAY_INIT_PROFILE", path, MAX_PATH);
    return length && length < MAX_PATH ? std::wstring(path, length) : DefaultDisplayInitProfile;
}

} // namespace OpenSidecar
