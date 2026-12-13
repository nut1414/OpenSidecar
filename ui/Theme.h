#pragma once

#include <d2d1.h>
#include <windows.h>

#include <cstdint>
#include <string>

namespace sidecar::ui {

enum class ThemeMode {
    Light,
    Dark,
};

enum class GlassLevel {
    Solid,
    Tinted,
    Glass,
};

struct Palette {
    D2D1_COLOR_F textPrimary;
    D2D1_COLOR_F textSecondary;
    D2D1_COLOR_F textTertiary;
    D2D1_COLOR_F accent;
    D2D1_COLOR_F success;
    D2D1_COLOR_F warning;
    D2D1_COLOR_F danger;
    D2D1_COLOR_F cardTop;
    D2D1_COLOR_F cardBottom;
    D2D1_COLOR_F cardBorder;
    D2D1_COLOR_F cardHighlight;
    D2D1_COLOR_F cardShadow;
    D2D1_COLOR_F secondaryButton;
    D2D1_COLOR_F secondaryButtonHover;
    D2D1_COLOR_F secondaryBorder;
    D2D1_COLOR_F logText;
    D2D1_COLOR_F divider;
    D2D1_COLOR_F scrim;
    D2D1_COLOR_F windowBase;
    D2D1_COLOR_F segmentTrack;
    D2D1_COLOR_F segmentSelected;
    D2D1_COLOR_F segmentSelectedText;
    D2D1_COLOR_F onAccent;
    // Deep-teal hero panel and the paired-device illustration.
    D2D1_COLOR_F heroTop;
    D2D1_COLOR_F heroBottom;
    D2D1_COLOR_F heroText;
    D2D1_COLOR_F heroMuted;
    D2D1_COLOR_F heroAccent;
    D2D1_COLOR_F heroLine;
    D2D1_COLOR_F heroPanelTop;
    D2D1_COLOR_F heroPanelBottom;
    D2D1_COLOR_F heroPanelOutline;
};

inline D2D1_COLOR_F MakeColor(std::uint32_t rgb, float alpha = 1.0f) {
    const float red = static_cast<float>((rgb >> 16U) & 0xFFU) / 255.0f;
    const float green = static_cast<float>((rgb >> 8U) & 0xFFU) / 255.0f;
    const float blue = static_cast<float>(rgb & 0xFFU) / 255.0f;
    return D2D1::ColorF(red, green, blue, alpha);
}

inline D2D1_COLOR_F WithAlpha(const D2D1_COLOR_F& color, float alpha) {
    return D2D1::ColorF(color.r, color.g, color.b, alpha);
}

inline D2D1_COLOR_F MixColor(const D2D1_COLOR_F& from, const D2D1_COLOR_F& to, float amount) {
    if (amount < 0.0f) {
        amount = 0.0f;
    }
    if (amount > 1.0f) {
        amount = 1.0f;
    }
    return D2D1::ColorF(
        from.r + (to.r - from.r) * amount,
        from.g + (to.g - from.g) * amount,
        from.b + (to.b - from.b) * amount,
        from.a + (to.a - from.a) * amount);
}

Palette MakePalette(ThemeMode mode, GlassLevel glass = GlassLevel::Tinted);
ThemeMode DetectSystemTheme();
const wchar_t* ThemeModeName(ThemeMode mode);

constexpr std::uint32_t kBrandTealHex = 0x084653;
constexpr std::uint32_t kBrandCoralHex = 0xFF6C4B;
constexpr std::uint32_t kBrandOrangeHex = 0xFF9752;
constexpr std::uint32_t kBrandCreamHex = 0xFAF5EE;

constexpr std::uint32_t kAccentHex = kBrandCoralHex;
constexpr std::uint32_t kSuccessHex = 0x30D158;
constexpr std::uint32_t kWarningHex = 0xFF9F0A;
constexpr std::uint32_t kDangerHex = 0xFF453A;

} // namespace sidecar::ui
