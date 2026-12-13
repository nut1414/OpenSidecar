#include "Theme.h"

namespace sidecar::ui {
namespace {

DWORD ReadDword(HKEY root, const wchar_t* subKey, const wchar_t* valueName, DWORD fallback) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(root, subKey, 0, KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) {
        return fallback;
    }
    DWORD value = fallback;
    DWORD size = static_cast<DWORD>(sizeof(value));
    DWORD type = 0;
    const LONG status = RegQueryValueExW(
        key, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(&value), &size);
    RegCloseKey(key);
    if (status != ERROR_SUCCESS || type != REG_DWORD || size != sizeof(value)) {
        return fallback;
    }
    return value;
}

} // namespace

Palette MakePalette(ThemeMode mode, GlassLevel glass) {
    Palette palette{};

    // The deep-teal hero panel is the brand anchor in both themes.
    palette.heroTop = MakeColor(kBrandTealHex);
    palette.heroBottom = MakeColor(0x052F39);
    palette.heroText = MakeColor(kBrandCreamHex);
    palette.heroMuted = MakeColor(0xA9CBCF);
    palette.heroAccent = MakeColor(0xFFC4B2);
    palette.heroLine = D2D1::ColorF(0.98f, 0.96f, 0.93f, 0.22f);
    palette.heroPanelTop = MakeColor(0x2B7079);
    palette.heroPanelBottom = MakeColor(0x0F4B55);
    palette.heroPanelOutline = MakeColor(0x9FD3D2);

    palette.accent = MakeColor(kBrandCoralHex);
    palette.onAccent = MakeColor(kBrandTealHex);

    if (mode == ThemeMode::Dark) {
        palette.success = MakeColor(0x4FD1A0);
        palette.warning = MakeColor(0xFFB067);
        palette.danger = MakeColor(0xFF7F76);
        palette.textPrimary = MakeColor(kBrandCreamHex, 0.96f);
        palette.textSecondary = MakeColor(0xB9CFD0);
        palette.textTertiary = MakeColor(0x8FAEB1);
        palette.cardTop = MakeColor(0x0E3540, 0.99f);
        palette.cardBottom = MakeColor(0x0B2E38, 0.99f);
        palette.cardBorder = D2D1::ColorF(D2D1::ColorF::White, 0.10f);
        palette.cardHighlight = D2D1::ColorF(D2D1::ColorF::White, 0.12f);
        palette.cardShadow = D2D1::ColorF(D2D1::ColorF::Black, 0.35f);
        palette.secondaryButton = D2D1::ColorF(D2D1::ColorF::White, 0.06f);
        palette.secondaryButtonHover = D2D1::ColorF(D2D1::ColorF::White, 0.12f);
        palette.secondaryBorder = D2D1::ColorF(D2D1::ColorF::White, 0.14f);
        palette.logText = MakeColor(0xB9CFD0);
        palette.divider = D2D1::ColorF(D2D1::ColorF::White, 0.09f);
        palette.scrim = D2D1::ColorF(D2D1::ColorF::Black, 0.45f);
        palette.windowBase = MakeColor(0x08262E);
        palette.segmentTrack = D2D1::ColorF(D2D1::ColorF::White, 0.06f);
    } else {
        palette.success = MakeColor(0x167451);
        palette.warning = MakeColor(0xA85E12);
        palette.danger = MakeColor(0xB3261E);
        palette.textPrimary = MakeColor(kBrandTealHex);
        palette.textSecondary = MakeColor(0x3E5C62);
        palette.textTertiary = MakeColor(0x6A7F82);
        palette.cardTop = MakeColor(0xFFFFFF);
        palette.cardBottom = MakeColor(0xFFFCF7);
        palette.cardBorder = MakeColor(0x084653, 0.10f);
        palette.cardHighlight = D2D1::ColorF(D2D1::ColorF::White, 0.90f);
        palette.cardShadow = MakeColor(0x084653, 0.10f);
        palette.secondaryButton = MakeColor(0xFBF5EC);
        palette.secondaryButtonHover = MakeColor(0xF3E9DC);
        palette.secondaryBorder = MakeColor(0x084653, 0.12f);
        palette.logText = MakeColor(0x3E5C62);
        palette.divider = MakeColor(0x084653, 0.10f);
        palette.scrim = MakeColor(0x084653, 0.30f);
        palette.windowBase = MakeColor(kBrandCreamHex);
        palette.segmentTrack = MakeColor(0xF2EBE1);
    }

    palette.segmentSelected = palette.accent;
    palette.segmentSelectedText = palette.onAccent;

    // Surface translucency: the DWM Mica/acrylic backdrop shows through the
    // window and cards. Text and the hero card stay opaque for readability.
    if (glass != GlassLevel::Solid) {
        const bool strong = glass == GlassLevel::Glass;
        const float windowAlpha = strong ? 0.28f : 0.46f;
        const float cardScale = strong ? 0.55f : 0.72f;
        const float controlScale = strong ? 0.55f : 0.78f;
        const auto scaleAlpha = [](D2D1_COLOR_F color, float scale) {
            float alpha = color.a * scale;
            if (alpha > 1.0f) {
                alpha = 1.0f;
            }
            return WithAlpha(color, alpha);
        };
        palette.windowBase = WithAlpha(palette.windowBase, windowAlpha);
        palette.cardTop = scaleAlpha(palette.cardTop, cardScale);
        palette.cardBottom = scaleAlpha(palette.cardBottom, cardScale);
        palette.secondaryButton = scaleAlpha(palette.secondaryButton, controlScale);
        palette.secondaryButtonHover =
            scaleAlpha(palette.secondaryButtonHover, controlScale + 0.10f);
        palette.segmentTrack = scaleAlpha(palette.segmentTrack, controlScale * 0.85f);
        palette.cardBorder = scaleAlpha(palette.cardBorder, 1.35f);
        palette.secondaryBorder = scaleAlpha(palette.secondaryBorder, 1.20f);
    }
    return palette;
}

ThemeMode DetectSystemTheme() {
    constexpr const wchar_t* kPersonalizeKey =
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
    const DWORD appsUseLightTheme = ReadDword(HKEY_CURRENT_USER, kPersonalizeKey, L"AppsUseLightTheme", 1);
    return appsUseLightTheme != 0 ? ThemeMode::Light : ThemeMode::Dark;
}

const wchar_t* ThemeModeName(ThemeMode mode) {
    return mode == ThemeMode::Dark ? L"Dark" : L"Light";
}

} // namespace sidecar::ui
