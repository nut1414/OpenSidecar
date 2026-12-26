#include "Layout.h"
#include "BrandAssets.h"

#include <algorithm>
#include <cmath>

namespace sidecar::ui {
namespace {

constexpr float kEpsilon = 0.01f;

float Clamp(float value, float minimum, float maximum) {
    return value < minimum ? minimum : (value > maximum ? maximum : value);
}

float Max(float a, float b) {
    return a > b ? a : b;
}

bool IsFiniteRect(const RectF& rect) {
    return std::isfinite(rect.x) && std::isfinite(rect.y) && std::isfinite(rect.w) &&
           std::isfinite(rect.h);
}

bool IsInside(const RectF& inner, const RectF& outer) {
    if (inner.IsEmpty()) {
        return true;
    }
    return inner.x >= outer.x - kEpsilon && inner.y >= outer.y - kEpsilon &&
           inner.Right() <= outer.Right() + kEpsilon &&
           inner.Bottom() <= outer.Bottom() + kEpsilon;
}

bool Fail(std::string* error, const std::string& message) {
    if (error != nullptr) {
        *error = message;
    }
    return false;
}

void AddHit(Layout& layout, const RectF& rect, Action action) {
    if (layout.hitCount >= static_cast<int>(layout.hits.size()) || rect.IsEmpty()) {
        return;
    }
    layout.hits[static_cast<std::size_t>(layout.hitCount)] = HitRegion{rect, action};
    ++layout.hitCount;
}

void FillMetricGeometry(Layout& layout, int index) {
    const RectF& card = layout.metricCards[static_cast<std::size_t>(index)];
    const auto i = static_cast<std::size_t>(index);
    const float inset = layout.compact ? 10.0f : 14.0f;
    const float left = card.x + inset;
    const float width = card.w - inset * 2;
    const float middle = card.CenterY();
    const float shift = card.h < 82 ? 18.0f : 24.0f;
    layout.metricLabels[i] = {left, middle - shift - 6, width - 10, 12};
    layout.metricValues[i] = {left, middle - shift + 6, width, shift * 2 - 13};
    layout.metricDetails[i] = {left, middle + shift - 7, width, 14};
    layout.metricDots[i] = {card.Right() - inset - 6, middle - shift - 3, 6, 6};
}

template <std::size_t N>
void FillSegmentOptions(
    std::array<RectF, N>& options, const RectF& track, int count) {
    const std::size_t segmentCount =
        std::min<std::size_t>(static_cast<std::size_t>(count), N);
    constexpr float kInset = 4.0f;
    constexpr float kGap = 4.0f;
    const float innerWidth = track.w - kInset * 2.0f;
    const float segmentWidth =
        (innerWidth - kGap * static_cast<float>(segmentCount - 1)) /
        static_cast<float>(segmentCount);
    for (std::size_t i = 0; i < segmentCount; ++i) {
        options[i] = RectF{
            track.x + kInset + static_cast<float>(i) * (segmentWidth + kGap),
            track.y + kInset,
            segmentWidth,
            track.h - kInset * 2.0f};
    }
}

} // namespace

Layout ComputeLayout(
    float widthDip, float heightDip, float dpiScale, bool settingsOpen, bool logsOpen, bool inputsOpen,
    bool mini, bool connectionOpen, bool appearanceOpen) {
    Layout layout{};
    layout.width = widthDip;
    layout.height = heightDip;
    layout.dpiScale = dpiScale > 0.0f ? dpiScale : 1.0f;
    layout.settingsOpen = settingsOpen;
    layout.inputsOpen = inputsOpen;
    layout.logsOpen = logsOpen;
    layout.mini = mini;

    if (mini) {
        constexpr float kMiniPad = 12.0f;
        constexpr float kMiniGap = 6.0f;
        constexpr float kMiniButtonHeight = 32.0f;
        constexpr float kMiniCloseWidth = 28.0f;
        constexpr float kMiniSettingsWidth = 32.0f;
        constexpr float kMiniAutoWidth = 32.0f;
        constexpr float kMiniConnectWidth = 34.0f;
        layout.cardRadius = Max(0.0f, heightDip) * 0.5f;
        layout.miniBar = RectF{0.0f, 0.0f, Max(0.0f, widthDip),
                               Max(0.0f, heightDip)};
        const float logoHeight = 26.0f;
        layout.miniLogo = RectF{
            kMiniPad, (heightDip - logoHeight) * 0.5f,
            logoHeight * assets::kBrandIconAspect, logoHeight};

        const float buttonTop = (heightDip - kMiniButtonHeight) * 0.5f;
        layout.miniClose = RectF{
            widthDip - kMiniPad - kMiniCloseWidth, buttonTop, kMiniCloseWidth,
            kMiniButtonHeight};
        layout.miniSettings = RectF{
            layout.miniClose.x - kMiniGap - kMiniSettingsWidth, buttonTop,
            kMiniSettingsWidth, kMiniButtonHeight};
        layout.miniAuto = RectF{
            layout.miniSettings.x - kMiniGap - kMiniAutoWidth, buttonTop,
            kMiniAutoWidth, kMiniButtonHeight};
        layout.miniConnect = RectF{
            layout.miniAuto.x - kMiniGap - kMiniConnectWidth, buttonTop,
            kMiniConnectWidth, kMiniButtonHeight};

        const float stateX = layout.miniLogo.Right() + 8.0f;
        const float stateWidth = Max(0.0f, layout.miniConnect.x - kMiniGap - stateX);
        layout.miniState = RectF{stateX, 11.0f, stateWidth, 18.0f};
        layout.miniDetail = RectF{stateX, 29.0f, stateWidth, 14.0f};

        AddHit(layout, layout.miniConnect, Action::Connect);
        AddHit(layout, layout.miniAuto, Action::AutoConnect);
        AddHit(layout, layout.miniSettings, Action::MiniSettings);
        AddHit(layout, layout.miniClose, Action::CloseWindow);
        layout.mainHitCount = layout.hitCount;
        return layout;
    }

    layout.compact = widthDip < 760.0f || heightDip < 620.0f;

    layout.outerPadding = layout.compact ? 16.0f : 20.0f;
    layout.sectionGap = layout.compact ? 8.0f : 16.0f;
    layout.headerHeight = heightDip < 620.0f ? 48.0f : 56.0f;
    layout.cardRadius = 22.0f;

    const float footerPadding = heightDip < 620.0f ? 12.0f : 16.0f;
    const float statusLineHeight = heightDip < 620.0f ? 14.0f : 16.0f;
    const float footerButtonHeight = heightDip < 620.0f ? 36.0f : 40.0f;
    layout.footerHeight =
        footerPadding * 2.0f + statusLineHeight + 8.0f + footerButtonHeight;

    const float pad = layout.outerPadding;
    const float gap = layout.sectionGap;

    layout.header = RectF{pad, pad, Max(0.0f, widthDip - pad * 2.0f), layout.headerHeight};
    layout.footer = RectF{
        pad,
        heightDip - pad - layout.footerHeight,
        Max(0.0f, widthDip - pad * 2.0f),
        layout.footerHeight};

    const float contentTop = layout.header.Bottom() + gap;
    const float contentBottom = layout.footer.y - gap;
    const float contentHeight = Max(0.0f, contentBottom - contentTop);
    // Reserve the same regions before, during and after streaming.
    const float heroHeight = Clamp(contentHeight * 0.30f, 90.0f, 188.0f);
    layout.hero = {pad, contentTop, layout.header.w, heroHeight};
    const float rowTop = layout.hero.Bottom() + gap;
    const float rowHeight = Clamp(contentHeight * 0.20f, 64.0f, 112.0f);
    const float metricWidth = (layout.header.w - gap * 3) / 4;
    for (int i = 0; i < 4; ++i) {
        layout.metricCards[static_cast<std::size_t>(i)] = {
            pad + i * (metricWidth + gap), rowTop, metricWidth, rowHeight};
        FillMetricGeometry(layout, i);
    }
    const float metricsTop = rowTop + rowHeight + gap;
    const float metricsHeight = Max(0.0f, contentBottom - metricsTop);
    {
        const float cardPad = layout.compact ? 10.0f : 14.0f;
        const float labelHeight = layout.compact ? 14.0f : 15.0f;
        const float gridGap = gap;
        const float cardWidth = (widthDip - pad * 2.0f - gridGap) * 0.5f;
        const float cardHeight = (metricsHeight - gridGap) * 0.5f;
        for (int row = 0; row < 2; ++row) {
            for (int column = 0; column < 2; ++column) {
                const int i = row * 2 + column;
                const std::size_t index = static_cast<std::size_t>(i);
                layout.controlCards[index] = RectF{
                    pad + static_cast<float>(column) * (cardWidth + gridGap),
                    metricsTop + static_cast<float>(row) * (cardHeight + gridGap),
                    cardWidth,
                    cardHeight};
                const RectF& card = layout.controlCards[index];
                const float trackHeight = Clamp(
                    card.h - cardPad * 2.0f - labelHeight - 6.0f - 6.0f, 24.0f, 36.0f);
                const float groupHeight = labelHeight + 6.0f + trackHeight;
                const float groupTop = card.y + (card.h - groupHeight) * 0.5f;
                layout.controlLabels[index] = RectF{
                    card.x + cardPad,
                    groupTop,
                    Max(0.0f, card.w - cardPad * 2.0f),
                    labelHeight};
                layout.controlTracks[index] = RectF{
                    card.x + cardPad,
                    groupTop + labelHeight + 6.0f,
                    Max(0.0f, card.w - cardPad * 2.0f),
                    trackHeight};
            }
        }
        FillSegmentOptions(layout.mainResolutionOptions, layout.controlTracks[0], 4);
        FillSegmentOptions(layout.mainFpsOptions, layout.controlTracks[1], 3);
        FillSegmentOptions(layout.mainBitrateOptions, layout.controlTracks[2], 7);
        FillSegmentOptions(
            layout.mainEncoderOptions, layout.controlTracks[3], kVisibleEncoderOptionCount);
    }

    // Header geometry.
    // The production OpenSidecar symbol is 512 x 367 transparent artwork.
    const float logoHeight = layout.headerHeight < 52.0f ? 32.0f : 36.0f;
    layout.logo = RectF{
        layout.header.x,
        layout.header.y + (layout.headerHeight - logoHeight) * 0.5f,
        logoHeight * assets::kBrandIconAspect,
        logoHeight};
    const float connectWidth = widthDip < 760.0f ? 112.0f : 120.0f;
    const float connectHeight = layout.headerHeight < 52.0f ? 32.0f : 36.0f;
    layout.connectButton = RectF{
        layout.header.Right() - connectWidth,
        layout.header.y + (layout.headerHeight - connectHeight) * 0.5f,
        connectWidth,
        connectHeight};
    const float pillWidth = widthDip < 760.0f ? 96.0f : 106.0f;
    const float pillHeight = 28.0f;
    layout.statePill = RectF{
        layout.connectButton.x - 12.0f - pillWidth,
        layout.header.y + (layout.headerHeight - pillHeight) * 0.5f,
        pillWidth,
        pillHeight};
    const float miniButtonWidth = widthDip < 760.0f ? 44.0f : 48.0f;
    layout.miniButton = RectF{
        layout.statePill.x - 8.0f - miniButtonWidth,
        layout.header.y + (layout.headerHeight - pillHeight) * 0.5f,
        miniButtonWidth,
        pillHeight};

    const float titleX = layout.logo.Right() + 12.0f;
    const float titleWidth = Max(20.0f, layout.miniButton.x - 12.0f - titleX);
    const float titleTop = layout.header.y + (layout.headerHeight >= 52.0f ? 6.0f : 4.0f);
    const float titleHeight = layout.headerHeight >= 52.0f ? 27.0f : 24.0f;
    layout.title = RectF{titleX, titleTop, titleWidth, titleHeight};
    layout.subtitle = RectF{
        titleX,
        layout.title.Bottom() + 1.0f,
        titleWidth,
        layout.headerHeight >= 52.0f ? 14.0f : 12.0f};

    // Hero geometry.
    const float heroPadding = layout.hero.h < 120.0f ? 16.0f : 24.0f;
    const float statsWidth = Clamp(layout.hero.w * 0.42f, 200.0f, 300.0f);
    const float leftWidth = Max(
        80.0f, layout.hero.w - heroPadding * 2.0f - statsWidth - 16.0f);
    const float heroContentTop = layout.hero.y + heroPadding;
    const float heroContentHeight = Max(0.0f, layout.hero.h - heroPadding * 2.0f);
    const float statsX = layout.hero.Right() - heroPadding - statsWidth;
    const float leftDividerX = statsX - 16.0f;

    // Paired-device illustration. It scales with the hero card and keeps a
    // reserved column so the text never collides with it.
    constexpr float kArtAspectWidth = 123.0f;
    constexpr float kArtAspectHeight = 71.0f;
    constexpr float kArtTextGap = 12.0f;
    constexpr float kArtMinWidth = 56.0f;
    constexpr float kArtMinTextWidth = 120.0f;
    float artWidth = Clamp(leftWidth * 0.26f, 64.0f, 140.0f);
    artWidth = std::min(artWidth, leftWidth - kArtMinTextWidth - kArtTextGap);
    artWidth = std::min(
        artWidth, heroContentHeight * (kArtAspectWidth / kArtAspectHeight));
    if (artWidth >= kArtMinWidth) {
        const float artHeight = artWidth * kArtAspectHeight / kArtAspectWidth;
        layout.heroArt = RectF{
            leftDividerX - 16.0f - artWidth,
            heroContentTop + (heroContentHeight - artHeight) * 0.5f,
            artWidth,
            artHeight};
    }
    const float textWidth = layout.heroArt.IsEmpty()
        ? leftWidth
        : Max(80.0f, layout.heroArt.x - kArtTextGap -
                         (layout.hero.x + heroPadding));

    const float deviceHeight = layout.hero.h < 120.0f ? 28.0f : 34.0f;
    float leftBlockHeight = 12.0f + 4.0f + deviceHeight + 4.0f + 20.0f;
    const bool canShowTag =
        heroContentTop + leftBlockHeight + 4.0f + 14.0f <=
        layout.hero.Bottom() - heroPadding + kEpsilon;
    if (canShowTag) {
        leftBlockHeight += 4.0f + 14.0f;
    }
    const float leftTop =
        heroContentTop + Max(0.0f, (heroContentHeight - leftBlockHeight) * 0.5f);
    layout.heroDeviceLabel = RectF{layout.hero.x + heroPadding, leftTop, textWidth, 12.0f};
    layout.heroDevice = RectF{
        layout.hero.x + heroPadding,
        layout.heroDeviceLabel.Bottom() + 4.0f,
        textWidth,
        deviceHeight};
    layout.heroState = RectF{
        layout.hero.x + heroPadding,
        layout.heroDevice.Bottom() + 4.0f,
        textWidth,
        20.0f};
    if (canShowTag) {
        layout.heroTag = RectF{
            layout.hero.x + heroPadding, layout.heroState.Bottom() + 4.0f, textWidth,
            14.0f};
    }
    layout.heroLeftDivider = RectF{
        leftDividerX,
        heroContentTop,
        1.0f,
        heroContentHeight};
    const float statsGap = 16.0f;
    const float statWidth = Max(40.0f, (statsWidth - statsGap) * 0.5f);
    const float statsLabelHeight = 12.0f;
    const float statsValueHeight = layout.hero.h < 120.0f ? 34.0f : 46.0f;
    const float statsBlockHeight = statsLabelHeight + 4.0f + statsValueHeight;
    const float statsTop =
        heroContentTop + Max(0.0f, (heroContentHeight - statsBlockHeight) * 0.5f);
    layout.heroFpsLabel = RectF{statsX, statsTop, statWidth, statsLabelHeight};
    layout.heroFpsValue = RectF{
        statsX,
        statsTop + statsLabelHeight + 4.0f,
        statWidth,
        statsValueHeight};
    const float resolutionX = statsX + statWidth + statsGap;
    layout.heroResolutionLabel =
        RectF{resolutionX, statsTop, statWidth, statsLabelHeight};
    layout.heroResolutionValue = RectF{
        resolutionX,
        statsTop + statsLabelHeight + 4.0f,
        statWidth,
        statsValueHeight};
    layout.heroStatsDivider = RectF{
        statsX + statWidth + statsGap * 0.5f,
        heroContentTop,
        1.0f,
        heroContentHeight};

    // Footer geometry: one compact status line plus the action row.
    const RectF footerInner{
        layout.footer.x + footerPadding,
        layout.footer.y + footerPadding,
        Max(0.0f, layout.footer.w - footerPadding * 2.0f),
        Max(0.0f, layout.footer.h - footerPadding * 2.0f)};
    layout.statusLine = RectF{
        footerInner.x, footerInner.y, footerInner.w, statusLineHeight};
    layout.logArea = layout.statusLine;
    layout.buttonRow = RectF{
        footerInner.x,
        footerInner.Bottom() - footerButtonHeight,
        footerInner.w,
        footerButtonHeight};
    constexpr float kButtonGap = 8.0f;
    const float buttonWidth =
        (footerInner.w - kButtonGap * 2.0f) / 3.0f;
    for (int i = 0; i < 3; ++i) {
        layout.buttons[static_cast<std::size_t>(i)] = RectF{
            footerInner.x + static_cast<float>(i) * (buttonWidth + kButtonGap),
            layout.buttonRow.y,
            buttonWidth,
            footerButtonHeight};
    }

    // Settings overlay geometry. Two columns so resolution, frame rate and
    // bitrate fit without a taller card than the minimum window allows.
    if (settingsOpen) {
        const float cardWidth = std::min(620.0f, Max(360.0f, widthDip - 48.0f));
        const float cardHeight = std::min(470.0f, Max(340.0f, heightDip - 48.0f));
        layout.settingsScrim = RectF{0.0f, 0.0f, widthDip, heightDip};
        layout.settingsCard = RectF{
            (widthDip - cardWidth) * 0.5f,
            (heightDip - cardHeight) * 0.5f,
            cardWidth,
            cardHeight};
        const float cardPadding = 24.0f;
        layout.settingsTitle = RectF{
            layout.settingsCard.x + cardPadding,
            layout.settingsCard.y + cardPadding,
            cardWidth - cardPadding * 2.0f,
            28.0f};
        FillSegmentOptions(layout.settingsTabs, RectF{layout.settingsTitle.Right() - 392.0f,
            layout.settingsTitle.y - 4.0f, 392.0f, 36.0f}, 4);
        layout.settingsSubtitle = RectF{
            layout.settingsTitle.x,
            layout.settingsTitle.Bottom() + 4.0f,
            layout.settingsTitle.w,
            18.0f};
        const float rowsTop = layout.settingsSubtitle.Bottom() + 14.0f;
        constexpr float kRowStep = 74.0f;
        constexpr float kLabelGap = 6.0f;
        constexpr float kColumnGap = 16.0f;
        const float labelHeight = 16.0f;
        const float controlHeight = 36.0f;
        const float columnWidth =
            (cardWidth - cardPadding * 2.0f - kColumnGap) * 0.5f;
        // cell = label/control index, column = 0/1, row = 0..3.
        for (int i = 0; i < 8; ++i) {
            const float cellX = layout.settingsCard.x + cardPadding +
                static_cast<float>(i % 2) * (columnWidth + kColumnGap);
            const float cellY = rowsTop + static_cast<float>(i / 2) * kRowStep;
            layout.settingsLabels[static_cast<std::size_t>(i)] =
                RectF{cellX, cellY, columnWidth, labelHeight};
            layout.settingsControls[static_cast<std::size_t>(i)] =
                RectF{cellX, cellY + labelHeight + kLabelGap, columnWidth, controlHeight};
        }
        for (size_t row = 0; row < layout.inputOptions.size(); ++row)
            FillSegmentOptions(layout.inputOptions[row], layout.settingsControls[row], kInputControls[row].count);
        FillSegmentOptions(
            layout.encoderOptions, layout.settingsControls[0], kVisibleEncoderOptionCount);
        FillSegmentOptions(layout.sourceOptions, layout.settingsControls[1], 2);
        FillSegmentOptions(layout.resolutionOptions, layout.settingsControls[2], 4);
        FillSegmentOptions(layout.fpsOptions, layout.settingsControls[3], 3);
        FillSegmentOptions(layout.bitrateOptions, layout.settingsControls[4], 7);
        FillSegmentOptions(layout.fitOptions, layout.settingsControls[5], 3);
        FillSegmentOptions(layout.barOptions, layout.settingsControls[6], 2);
        FillSegmentOptions(layout.autoOptions, layout.settingsControls[0], 2);
        FillSegmentOptions(layout.startupOptions, layout.settingsControls[1], 2);
        FillSegmentOptions(layout.glassOptions, layout.settingsControls[0], 3);

        layout.settingsDone = RectF{
            layout.settingsCard.Right() - cardPadding - 104.0f,
            layout.settingsCard.Bottom() - cardPadding - 36.0f,
            104.0f,
            36.0f};
        layout.settingsNote = RectF{
            layout.settingsCard.x + cardPadding,
            layout.settingsDone.y + 11.0f,
            Max(0.0f, layout.settingsDone.x - cardPadding - (layout.settingsCard.x + cardPadding)),
            14.0f};
    }

    // Log viewer overlay geometry.
    if (logsOpen) {
        const float cardWidth = std::min(980.0f, Max(420.0f, widthDip - 48.0f));
        const float cardHeight = std::min(720.0f, Max(360.0f, heightDip - 48.0f));
        layout.logsScrim = RectF{0.0f, 0.0f, widthDip, heightDip};
        layout.logsCard = RectF{
            (widthDip - cardWidth) * 0.5f,
            (heightDip - cardHeight) * 0.5f,
            cardWidth,
            cardHeight};
        const float padding = 20.0f;
        layout.logsTitle = RectF{
            layout.logsCard.x + padding,
            layout.logsCard.y + padding,
            cardWidth - padding * 2.0f,
            30.0f};
        layout.logsSubtitle = RectF{
            layout.logsTitle.x,
            layout.logsTitle.Bottom() + 2.0f,
            layout.logsTitle.w,
            16.0f};
        const float buttonHeight = 36.0f;
        const float buttonY = layout.logsCard.Bottom() - padding - buttonHeight;
        layout.logsClose = RectF{
            layout.logsCard.Right() - padding - 96.0f, buttonY, 96.0f, buttonHeight};
        layout.logsFolder = RectF{
            layout.logsClose.x - 10.0f - 168.0f, buttonY, 168.0f, buttonHeight};
        layout.logsCopy = RectF{
            layout.logsFolder.x - 10.0f - 96.0f, buttonY, 96.0f, buttonHeight};
        layout.logsStatus = RectF{
            layout.logsCard.x + padding,
            buttonY + 10.0f,
            Max(0.0f, layout.logsCopy.x - 8.0f - (layout.logsCard.x + padding)),
            16.0f};
        const float areaTop = layout.logsSubtitle.Bottom() + 10.0f;
        layout.logsArea = RectF{
            layout.logsCard.x + padding,
            areaTop,
            cardWidth - padding * 2.0f,
            Max(0.0f, buttonY - 12.0f - areaTop)};
    }

    // Hit targets.
    AddHit(layout, layout.connectButton, Action::Connect);
    AddHit(layout, layout.miniButton, Action::MiniMode);
    layout.mainHitCount = layout.hitCount;
    AddHit(layout, layout.buttons[0], Action::OpenLogs);
    AddHit(layout, layout.buttons[1], Action::Settings);
    AddHit(layout, layout.buttons[2], Action::MotionTest);
    AddHit(layout, layout.mainResolutionOptions[0], Action::ResolutionNative);
    AddHit(layout, layout.mainResolutionOptions[1], Action::Resolution1920);
    AddHit(layout, layout.mainResolutionOptions[2], Action::Resolution1440);
    AddHit(layout, layout.mainResolutionOptions[3], Action::ResolutionAnswer);
    AddHit(layout, layout.mainFpsOptions[0], Action::Fps30);
    AddHit(layout, layout.mainFpsOptions[1], Action::Fps50);
    AddHit(layout, layout.mainFpsOptions[2], Action::Fps60);
    AddHit(layout, layout.mainBitrateOptions[0], Action::Bitrate8);
    AddHit(layout, layout.mainBitrateOptions[1], Action::Bitrate12);
    AddHit(layout, layout.mainBitrateOptions[2], Action::Bitrate16);
    AddHit(layout, layout.mainBitrateOptions[3], Action::Bitrate20);
    AddHit(layout, layout.mainBitrateOptions[4], Action::Bitrate30);
    AddHit(layout, layout.mainBitrateOptions[5], Action::Bitrate36);
    AddHit(layout, layout.mainBitrateOptions[6], Action::Bitrate40);
    AddHit(layout, layout.mainEncoderOptions[0], Action::EncoderFfmpeg);
    AddHit(layout, layout.mainEncoderOptions[1], Action::EncoderBuiltin);
#if !defined(_M_ARM64)
    AddHit(layout, layout.mainEncoderOptions[2], Action::EncoderGpu);
#endif
    layout.mainHitCount = layout.hitCount;
    if (settingsOpen) {
        layout.overlayHitStart = layout.hitCount;
        AddHit(layout, layout.settingsTabs[0], Action::VideoTab);
        AddHit(layout, layout.settingsTabs[1], Action::InputTab);
        AddHit(layout, layout.settingsTabs[2], Action::ConnectionTab);
        AddHit(layout, layout.settingsTabs[3], Action::AppearanceTab);
        if (connectionOpen) {
            AddHit(layout, layout.autoOptions[0], Action::AutoOff);
            AddHit(layout, layout.autoOptions[1], Action::AutoOn);
            AddHit(layout, layout.startupOptions[0], Action::StartupOff);
            AddHit(layout, layout.startupOptions[1], Action::StartupOn);
        } else if (appearanceOpen) {
            AddHit(layout, layout.glassOptions[0], Action::SurfaceSolid);
            AddHit(layout, layout.glassOptions[1], Action::SurfaceTinted);
            AddHit(layout, layout.glassOptions[2], Action::SurfaceGlass);
        } else if (inputsOpen) {
            for (size_t row = 0; row < layout.inputOptions.size(); ++row)
                for (int i = 0; i < kInputControls[row].count; ++i)
                    AddHit(layout, layout.inputOptions[row][static_cast<size_t>(i)], InputAction(row, i));
        } else {
            AddHit(layout, layout.encoderOptions[0], Action::EncoderFfmpeg);
            AddHit(layout, layout.encoderOptions[1], Action::EncoderBuiltin);
#if !defined(_M_ARM64)
            AddHit(layout, layout.encoderOptions[2], Action::EncoderGpu);
#endif
            AddHit(layout, layout.sourceOptions[0], Action::SourceDesktop);
            AddHit(layout, layout.sourceOptions[1], Action::SourceTestsrc);
            AddHit(layout, layout.resolutionOptions[0], Action::ResolutionNative);
            AddHit(layout, layout.resolutionOptions[1], Action::Resolution1920);
            AddHit(layout, layout.resolutionOptions[2], Action::Resolution1440);
            AddHit(layout, layout.resolutionOptions[3], Action::ResolutionAnswer);
            AddHit(layout, layout.fpsOptions[0], Action::Fps30);
            AddHit(layout, layout.fpsOptions[1], Action::Fps50);
            AddHit(layout, layout.fpsOptions[2], Action::Fps60);
            AddHit(layout, layout.bitrateOptions[0], Action::Bitrate8);
            AddHit(layout, layout.bitrateOptions[1], Action::Bitrate12);
            AddHit(layout, layout.bitrateOptions[2], Action::Bitrate16);
            AddHit(layout, layout.bitrateOptions[3], Action::Bitrate20);
            AddHit(layout, layout.bitrateOptions[4], Action::Bitrate30);
            AddHit(layout, layout.bitrateOptions[5], Action::Bitrate36);
            AddHit(layout, layout.bitrateOptions[6], Action::Bitrate40);
            AddHit(layout, layout.fitOptions[0], Action::FitStretch);
            AddHit(layout, layout.fitOptions[1], Action::FitFit);
            AddHit(layout, layout.fitOptions[2], Action::FitCrop);
            AddHit(layout, layout.barOptions[0], Action::BarHide);
            AddHit(layout, layout.barOptions[1], Action::BarShow);
        }
        AddHit(layout, layout.settingsDone, Action::SettingsDone);
    }
    if (logsOpen) {
        layout.overlayHitStart = layout.hitCount;
        AddHit(layout, layout.logsCopy, Action::LogsCopy);
        AddHit(layout, layout.logsFolder, Action::LogsFolder);
        AddHit(layout, layout.logsClose, Action::LogsClose);
    }

    return layout;
}

Action Layout::HitTest(float x, float y) const {
    const bool overlayOpen = settingsOpen || logsOpen;
    const int start =
        overlayOpen && overlayHitStart >= 0 ? overlayHitStart : 0;
    for (int i = hitCount - 1; i >= start; --i) {
        const HitRegion& hit = hits[static_cast<std::size_t>(i)];
        if (hit.rect.Contains(x, y)) {
            return hit.action;
        }
    }
    if (overlayOpen) {
        const RectF& card = settingsOpen ? settingsCard : logsCard;
        if (!card.Contains(x, y)) {
            return settingsOpen ? Action::SettingsClose : Action::LogsClose;
        }
        return Action::None;
    }
    return Action::None;
}

bool ValidateLayout(const Layout& layout, std::string* error) {
    const RectF client{0.0f, 0.0f, layout.width, layout.height};
    const auto inside = [&](const RectF& rect, const char* name) {
        if (!IsFiniteRect(rect)) {
            return Fail(error, std::string(name) + " has non-finite geometry");
        }
        if (!IsInside(rect, client)) {
            return Fail(error, std::string(name) + " is outside the client");
        }
        return true;
    };

    if (layout.mini) {
        if (layout.width < 320.0f || layout.height < 48.0f) {
            return Fail(error, "mini client is below the supported size");
        }
        if (!inside(layout.miniBar, "mini bar") || !IsInside(layout.miniLogo, layout.miniBar) ||
            !IsInside(layout.miniState, layout.miniBar) ||
            !IsInside(layout.miniDetail, layout.miniBar) ||
            !IsInside(layout.miniConnect, layout.miniBar) ||
            !IsInside(layout.miniAuto, layout.miniBar) ||
            !IsInside(layout.miniSettings, layout.miniBar) ||
            !IsInside(layout.miniClose, layout.miniBar)) {
            return Fail(error, "mini content escapes the floating bar");
        }
        if (layout.miniConnect.IsEmpty() || layout.miniAuto.IsEmpty() ||
            layout.miniSettings.IsEmpty() || layout.miniClose.IsEmpty()) {
            return Fail(error, "mini buttons are not visible");
        }
        if (layout.hitCount > static_cast<int>(layout.hits.size())) {
            return Fail(error, "mini hit test table overflow");
        }
        for (int i = 0; i < layout.hitCount; ++i) {
            if (!inside(layout.hits[static_cast<std::size_t>(i)].rect, "mini hit target")) {
                return false;
            }
        }
        return true;
    }

    if (layout.width < 520.0f || layout.height < 480.0f) {
        return Fail(error, "client is below the minimum supported layout size");
    }
    if (!inside(layout.header, "header") || !inside(layout.hero, "hero") ||
        !inside(layout.footer, "footer")) {
        return false;
    }
    if (layout.footer.Bottom() > layout.height + kEpsilon) {
        return Fail(error, "footer is not visible");
    }
    if (layout.header.Intersects(layout.hero) || layout.header.Intersects(layout.footer) ||
        layout.hero.Intersects(layout.footer)) {
        return Fail(error, "major sections overlap");
    }
    if (layout.hero.Bottom() > layout.metricCards[0].y + kEpsilon) {
        return Fail(error, "metrics overlap the hero");
    }

    for (int i = 0; i < 4; ++i) {
        const std::string suffix = std::to_string(i);
        if (!inside(layout.metricCards[static_cast<std::size_t>(i)], ("metric card " + suffix).c_str())) {
            return false;
        }
        if (layout.metricCards[static_cast<std::size_t>(i)].h <= 0.0f ||
            layout.metricCards[static_cast<std::size_t>(i)].w <= 0.0f) {
            return Fail(error, "metric card " + suffix + " is empty");
        }
        if (!IsInside(
                layout.metricLabels[static_cast<std::size_t>(i)],
                layout.metricCards[static_cast<std::size_t>(i)]) ||
            !IsInside(
                layout.metricValues[static_cast<std::size_t>(i)],
                layout.metricCards[static_cast<std::size_t>(i)])) {
            return Fail(error, "metric content " + suffix + " escapes its card");
        }
        if (!layout.metricDetails[static_cast<std::size_t>(i)].IsEmpty() &&
            !IsInside(
                layout.metricDetails[static_cast<std::size_t>(i)],
                layout.metricCards[static_cast<std::size_t>(i)])) {
            return Fail(error, "metric detail " + suffix + " escapes its card");
        }
    }
    for (int i = 0; i < 4; ++i) {
        for (int j = i + 1; j < 4; ++j) {
            if (layout.metricCards[static_cast<std::size_t>(i)].Intersects(
                    layout.metricCards[static_cast<std::size_t>(j)])) {
                return Fail(error, "metric cards overlap");
            }
        }
    }

    if (!IsInside(layout.logo, layout.header) || !IsInside(layout.title, layout.header) ||
        !IsInside(layout.subtitle, layout.header) ||
        !IsInside(layout.statePill, layout.header) ||
        !IsInside(layout.miniButton, layout.header) ||
        !IsInside(layout.connectButton, layout.header)) {
        return Fail(error, "header content escapes the header");
    }
    if (!IsInside(layout.heroDeviceLabel, layout.hero) ||
        !IsInside(layout.heroDevice, layout.hero) ||
        !IsInside(layout.heroState, layout.hero) ||
        (!layout.heroArt.IsEmpty() && !IsInside(layout.heroArt, layout.hero)) ||
        (!layout.heroTag.IsEmpty() && !IsInside(layout.heroTag, layout.hero)) ||
        !IsInside(layout.heroFpsValue, layout.hero) ||
        !IsInside(layout.heroResolutionValue, layout.hero)) {
        return Fail(error, "hero content escapes the hero card");
    }
    for (int i = 0; i < 4; ++i) {
        if (!inside(layout.controlCards[static_cast<std::size_t>(i)],
                ("profile card " + std::to_string(i)).c_str())) {
            return false;
        }
        if (layout.controlCards[static_cast<std::size_t>(i)].w <= 0.0f ||
            layout.controlCards[static_cast<std::size_t>(i)].h <= 0.0f) {
            return Fail(error, "profile card " + std::to_string(i) + " is empty");
        }
    }
    for (int i = 0; i < 4; ++i) {
        for (int j = i + 1; j < 4; ++j) {
            if (layout.controlCards[static_cast<std::size_t>(i)].Intersects(
                    layout.controlCards[static_cast<std::size_t>(j)])) {
                return Fail(error, "profile cards overlap");
            }
        }
    }

    for (int i = 0; i < 4; ++i) {
        if (!IsInside(layout.controlLabels[static_cast<std::size_t>(i)],
                layout.controlCards[static_cast<std::size_t>(i)]) ||
            !IsInside(layout.controlTracks[static_cast<std::size_t>(i)],
                layout.controlCards[static_cast<std::size_t>(i)])) {
            return Fail(error, "profile control " + std::to_string(i) + " escapes its card");
        }
    }
    for (int i = 0; i < 4; ++i) {
        if (!IsInside(layout.mainResolutionOptions[static_cast<std::size_t>(i)],
                layout.controlTracks[0]) ||
            !IsInside(layout.mainBitrateOptions[static_cast<std::size_t>(i)],
                layout.controlTracks[2])) {
            return Fail(error, "profile segment escapes its track");
        }
    }
    for (int i = 0; i < 3; ++i) {
        if (!IsInside(layout.mainFpsOptions[static_cast<std::size_t>(i)],
                layout.controlTracks[1]) ||
            (i < kVisibleEncoderOptionCount &&
             (!IsInside(layout.mainEncoderOptions[static_cast<std::size_t>(i)],
                    layout.controlTracks[3]) ||
              layout.mainEncoderOptions[static_cast<std::size_t>(i)].IsEmpty())) ||
            (i >= kVisibleEncoderOptionCount &&
             !layout.mainEncoderOptions[static_cast<std::size_t>(i)].IsEmpty())) {
            return Fail(error, "profile segment escapes its track");
        }
    }
    if (!IsInside(layout.logArea, layout.footer) ||
        !IsInside(layout.buttonRow, layout.footer)) {
        return Fail(error, "footer content escapes the footer");
    }
    if (!IsInside(layout.statusLine, layout.footer) || layout.statusLine.h <= 0.0f) {
        return Fail(error, "status line is not visible");
    }
    for (int i = 0; i < 3; ++i) {
        if (!IsInside(layout.buttons[static_cast<std::size_t>(i)], layout.footer) ||
            layout.buttons[static_cast<std::size_t>(i)].w <= 0.0f) {
            return Fail(error, "footer button " + std::to_string(i) + " is not visible");
        }
    }

    if (layout.hitCount > static_cast<int>(layout.hits.size())) {
        return Fail(error, "hit test table overflow");
    }
    for (int i = 0; i < layout.hitCount; ++i) {
        if (!inside(layout.hits[static_cast<std::size_t>(i)].rect, "hit target")) {
            return false;
        }
    }

    if (layout.settingsOpen) {
        if (!inside(layout.settingsCard, "settings card")) {
            return false;
        }
        if (!IsInside(layout.settingsDone, layout.settingsCard) ||
            !IsInside(layout.settingsTitle, layout.settingsCard) ||
            !IsInside(layout.settingsSubtitle, layout.settingsCard)) {
            return Fail(error, "settings content escapes the card");
        }
        for (int i = 0; i < 8; ++i) {
            if (!IsInside(
                    layout.settingsLabels[static_cast<std::size_t>(i)],
                    layout.settingsCard) ||
                !IsInside(
                    layout.settingsControls[static_cast<std::size_t>(i)],
                    layout.settingsCard)) {
                return Fail(error, "settings row " + std::to_string(i) + " escapes the card");
            }
        }
        const auto optionsInside = [&](const RectF& option, const RectF& track) {
            return IsInside(option, track) && !option.IsEmpty();
        };
        for (int i = 0; i < 2; ++i) {
            if (!optionsInside(layout.encoderOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[0]) ||
                !optionsInside(layout.sourceOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[1]) ||
                !optionsInside(layout.fpsOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[3]) ||
                !optionsInside(layout.barOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[6])) {
                return Fail(error, "settings segment escapes its control");
            }
        }
        for (int i = 0; i < 3; ++i) {
            const RectF& encoderOption = layout.encoderOptions[static_cast<std::size_t>(i)];
            if ((i < kVisibleEncoderOptionCount &&
                    (!optionsInside(encoderOption, layout.settingsControls[0]))) ||
                (i >= kVisibleEncoderOptionCount && !encoderOption.IsEmpty())) {
                return Fail(error, "encoder segment visibility does not match this build");
            }
        }
        for (int i = 0; i < 4; ++i) {
            if (!optionsInside(layout.resolutionOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[2]) ||
                !optionsInside(layout.bitrateOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[4])) {
                return Fail(error, "resolution/bitrate segment escapes its control");
            }
        }
        for (int i = 0; i < 3; ++i) {
            if (!optionsInside(layout.fitOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[5]) ||
                !optionsInside(layout.glassOptions[static_cast<std::size_t>(i)],
                               layout.settingsControls[0])) {
                return Fail(error, "fit/glass segment escapes its control");
            }
        }
        if (layout.overlayHitStart < 0 || layout.overlayHitStart > layout.hitCount) {
            return Fail(error, "settings hit targets are unavailable");
        }
    }

    if (layout.logsOpen) {
        if (!inside(layout.logsCard, "logs card")) {
            return false;
        }
        if (!IsInside(layout.logsTitle, layout.logsCard) ||
            !IsInside(layout.logsSubtitle, layout.logsCard) ||
            !IsInside(layout.logsArea, layout.logsCard) ||
            layout.logsArea.h <= 0.0f ||
            !IsInside(layout.logsCopy, layout.logsCard) ||
            !IsInside(layout.logsFolder, layout.logsCard) ||
            !IsInside(layout.logsClose, layout.logsCard) ||
            !IsInside(layout.logsStatus, layout.logsCard)) {
            return Fail(error, "logs content escapes the card");
        }
        if (layout.overlayHitStart < 0 || layout.overlayHitStart > layout.hitCount) {
            return Fail(error, "logs hit targets are unavailable");
        }
    }

    return true;
}

const char* ActionDebugName(Action action) {
    switch (action) {
    case Action::None: return "None";
    case Action::Connect: return "Connect";
    case Action::MotionTest: return "MotionTest";
    case Action::OpenLogs: return "OpenLogs";
    case Action::Settings: return "Settings";
    case Action::SettingsDone: return "SettingsDone";
    case Action::EncoderFfmpeg: return "EncoderFfmpeg";
    case Action::EncoderGpu: return "EncoderGpu";
    case Action::EncoderBuiltin: return "EncoderBuiltin";
    case Action::SourceDesktop: return "SourceDesktop";
    case Action::SourceTestsrc: return "SourceTestsrc";
    case Action::FitStretch: return "FitStretch";
    case Action::FitFit: return "FitFit";
    case Action::FitCrop: return "FitCrop";
    case Action::BarHide: return "BarHide";
    case Action::BarShow: return "BarShow";
    case Action::ResolutionNative: return "ResolutionNative";
    case Action::Resolution1920: return "Resolution1920";
    case Action::Resolution1440: return "Resolution1440";
    case Action::ResolutionAnswer: return "ResolutionAnswer";
    case Action::Fps30: return "Fps30";
    case Action::Fps50: return "Fps50";
    case Action::Fps60: return "Fps60";
    case Action::Bitrate8: return "Bitrate8";
    case Action::Bitrate12: return "Bitrate12";
    case Action::Bitrate16: return "Bitrate16";
    case Action::Bitrate30: return "Bitrate30";
    case Action::Bitrate36: return "Bitrate36";
    case Action::Bitrate40: return "Bitrate40";
    case Action::Bitrate20: return "Bitrate20";
    case Action::LogsCopy: return "LogsCopy";
    case Action::LogsFolder: return "LogsFolder";
    case Action::LogsClose: return "LogsClose";
    case Action::MiniMode: return "MiniMode";
    case Action::MiniRestore: return "MiniRestore";
    case Action::MiniSettings: return "MiniSettings";
    case Action::AutoConnect: return "AutoConnect";
    case Action::CloseWindow: return "CloseWindow";
    case Action::VideoTab: return "VideoTab";
    case Action::InputTab: return "InputTab";
    case Action::ConnectionTab: return "ConnectionTab";
    case Action::AppearanceTab: return "AppearanceTab";
    case Action::SurfaceSolid: return "SurfaceSolid";
    case Action::SurfaceTinted: return "SurfaceTinted";
    case Action::SurfaceGlass: return "SurfaceGlass";
    case Action::AutoOff: return "AutoOff";
    case Action::AutoOn: return "AutoOn";
    case Action::StartupOff: return "StartupOff";
    case Action::StartupOn: return "StartupOn";
    case Action::InputFirst: return "InputOption";
    case Action::SettingsClose: return "SettingsClose";
    case Action::Count: return "Count";
    }
    return action > Action::InputFirst && action < Action::Count ? "InputOption" : "Unknown";
}

} // namespace sidecar::ui
