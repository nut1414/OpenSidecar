#pragma once

#include <windows.h>

namespace sidecar::ui::assets {

// Resource identifiers declared in assets\OpenSidecarUi.rc.
constexpr UINT kAppIcon = 101;
constexpr UINT kBrandIconColor = 102;
constexpr UINT kBrandIconDark = 103;
constexpr UINT kSidecarStatusRed = 104;
constexpr UINT kSidecarStatusGreen = 105;
constexpr UINT kSidecarStatusYellow = 106;

// The production symbol is 512 x 367 transparent artwork (opensidecar-icon-*.png).
constexpr float kBrandIconAspect = 512.0f / 367.0f;

} // namespace sidecar::ui::assets
