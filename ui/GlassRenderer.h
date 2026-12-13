#pragma once

#include "Layout.h"
#include "Theme.h"

#include <d3d11.h>
#include <d2d1_1.h>
#include <dcomp.h>
#include <dwrite.h>
#include <dxgi1_2.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>

namespace sidecar::ui {

enum class RendererMode {
    None,
    Composition,
    Hwnd,
};

enum class TextHAlign {
    Leading,
    Center,
    Trailing,
};

enum class TextVAlign {
    Top,
    Center,
    Bottom,
};

class GlassRenderer {
public:
    GlassRenderer();
    ~GlassRenderer();

    GlassRenderer(const GlassRenderer&) = delete;
    GlassRenderer& operator=(const GlassRenderer&) = delete;

    bool Initialize(HWND hwnd);
    bool Recreate();
    void Shutdown();

    bool Resize(UINT widthPx, UINT heightPx, float dpiScale);
    RendererMode mode() const;
    bool IsComposition() const;
    bool IsReady() const;
    bool deviceLost() const;
    void ClearDeviceLost();

    bool BeginFrame(float dpiScale);
    bool EndFrame();

    void Clear(D2D1_COLOR_F color);
    void FillRect(const RectF& rect, D2D1_COLOR_F color);
    void FillRoundedRect(const RectF& rect, float radius, D2D1_COLOR_F color);
    void FillRoundedGradient(
        const RectF& rect, float radius, D2D1_COLOR_F top, D2D1_COLOR_F bottom);
    void StrokeRoundedRect(
        const RectF& rect, float radius, D2D1_COLOR_F color, float strokeWidth = 1.0f);
    void FillEllipse(float centerX, float centerY, float radiusX, float radiusY,
                     D2D1_COLOR_F color);
    void FillPolygon(
        const D2D1_POINT_2F* points, std::size_t count, D2D1_COLOR_F color);
    void StrokeEllipse(
        float centerX, float centerY, float radiusX, float radiusY,
        D2D1_COLOR_F color, float strokeWidth = 1.0f);
    void DrawLine(
        float x1, float y1, float x2, float y2, D2D1_COLOR_F color,
        float strokeWidth = 1.0f);
    void Text(
        std::wstring_view text, float fontSize, DWRITE_FONT_WEIGHT weight,
        const RectF& rect, D2D1_COLOR_F color, TextHAlign horizontal = TextHAlign::Leading,
        TextVAlign vertical = TextVAlign::Center, bool ellipsis = true);
    float MeasureText(
        std::wstring_view text, float fontSize, DWRITE_FONT_WEIGHT weight);
    bool DrawImage(UINT resourceId, const RectF& rect, float opacity = 1.0f);
    void PushClip(const RectF& rect);
    void PopClip();

    HWND hwnd() const;

private:
    bool InitializeFactories();
    bool InitializeDirectWrite();
    bool InitializeComposition();
    bool InitializeHwndTarget();
    void ReleaseAll();
    void ReleaseDeviceResources();
    void SetNoRedirectionBitmap(bool enabled);

    ID2D1RenderTarget* CurrentTarget() const;
    ID2D1SolidColorBrush* Brush(D2D1_COLOR_F color);
    IDWriteTextFormat* TextFormat(float fontSize, DWRITE_FONT_WEIGHT weight);
    ID2D1Bitmap* Bitmap(UINT resourceId);
    bool InitializeWic();
    bool AcquireBackBufferBitmap();
    void MarkDeviceLost();

    HWND hwnd_ = nullptr;
    RendererMode mode_ = RendererMode::None;
    bool ready_ = false;
    bool lost_ = false;
    bool drawing_ = false;
    float dpiScale_ = 1.0f;
    UINT widthPx_ = 1;
    UINT heightPx_ = 1;
    int clipDepth_ = 0;

    Microsoft::WRL::ComPtr<ID2D1Factory1> d2dFactory_;
    Microsoft::WRL::ComPtr<IDWriteFactory> dwriteFactory_;
    Microsoft::WRL::ComPtr<ID3D11Device> d3dDevice_;
    Microsoft::WRL::ComPtr<IDXGIDevice> dxgiDevice_;
    Microsoft::WRL::ComPtr<IDXGIFactory2> dxgiFactory_;
    Microsoft::WRL::ComPtr<ID2D1Device> d2dDevice_;
    Microsoft::WRL::ComPtr<ID2D1DeviceContext> d2dContext_;
    Microsoft::WRL::ComPtr<IDXGISwapChain1> swapChain_;
    Microsoft::WRL::ComPtr<IDCompositionDevice> compositionDevice_;
    Microsoft::WRL::ComPtr<IDCompositionTarget> compositionTarget_;
    Microsoft::WRL::ComPtr<IDCompositionVisual> compositionVisual_;
    Microsoft::WRL::ComPtr<ID2D1HwndRenderTarget> hwndTarget_;
    Microsoft::WRL::ComPtr<IWICImagingFactory> wicFactory_;
    std::unordered_map<void*, Microsoft::WRL::ComPtr<ID2D1Bitmap1>> backBufferBitmaps_;
    std::unordered_map<UINT, Microsoft::WRL::ComPtr<ID2D1Bitmap>> images_;
    std::unordered_map<std::uint32_t, Microsoft::WRL::ComPtr<ID2D1SolidColorBrush>> brushes_;
    std::unordered_map<std::uint64_t, Microsoft::WRL::ComPtr<IDWriteTextFormat>> formats_;
    Microsoft::WRL::ComPtr<IDWriteInlineObject> ellipsisSign_;
    std::wstring textFamily_ = L"Segoe UI";
    std::wstring displayFamily_ = L"Segoe UI";
};

} // namespace sidecar::ui
