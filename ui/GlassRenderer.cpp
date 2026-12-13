#include "GlassRenderer.h"

#include <d2d1_1helper.h>
#include <d2d1helper.h>
#include <shlwapi.h>

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <iterator>

namespace sidecar::ui {
namespace {

void RenderLog(const char* format, ...) {
    static const bool enabled = []() {
        wchar_t value[8] = {};
        return GetEnvironmentVariableW(L"OPENSIDECAR_UI_DEBUG", value, 8) > 0;
    }();
    if (!enabled) {
        return;
    }
    wchar_t tempPath[MAX_PATH] = {};
    const DWORD length = GetTempPathW(MAX_PATH, tempPath);
    if (length == 0 || length >= MAX_PATH) {
        return;
    }
    std::wstring path(tempPath, length);
    path += L"opensidecar-ui-debug.log";
    FILE* file = nullptr;
    if (_wfopen_s(&file, path.c_str(), L"a") != 0 || file == nullptr) {
        return;
    }
    va_list arguments;
    va_start(arguments, format);
    std::vfprintf(file, format, arguments);
    va_end(arguments);
    std::fputc('\n', file);
    std::fclose(file);
}

D2D1_RECT_F ToD2DRect(const RectF& rect) {
    return D2D1::RectF(rect.x, rect.y, rect.Right(), rect.Bottom());
}

float ClampRadius(const RectF& rect, float radius) {
    const float limit = std::min(rect.w, rect.h) * 0.5f;
    if (radius < 0.0f) {
        return 0.0f;
    }
    return std::min(radius, limit);
}

std::uint8_t ChannelToByte(float value) {
    const float clamped = std::min(1.0f, std::max(0.0f, value));
    return static_cast<std::uint8_t>(std::lround(clamped * 255.0f));
}

std::uint32_t PackColor(const D2D1_COLOR_F& color) {
    const std::uint32_t alpha = ChannelToByte(color.a);
    const std::uint32_t red = ChannelToByte(color.r);
    const std::uint32_t green = ChannelToByte(color.g);
    const std::uint32_t blue = ChannelToByte(color.b);
    return (alpha << 24U) | (red << 16U) | (green << 8U) | blue;
}

bool HasFontFamily(IDWriteFontCollection* collection, const wchar_t* family) {
    if (collection == nullptr || family == nullptr) {
        return false;
    }
    UINT32 index = 0;
    BOOL exists = FALSE;
    const HRESULT hr = collection->FindFamilyName(family, &index, &exists);
    return SUCCEEDED(hr) && exists != FALSE;
}

DWRITE_TEXT_ALIGNMENT ToTextAlignment(TextHAlign alignment) {
    switch (alignment) {
    case TextHAlign::Center: return DWRITE_TEXT_ALIGNMENT_CENTER;
    case TextHAlign::Trailing: return DWRITE_TEXT_ALIGNMENT_TRAILING;
    case TextHAlign::Leading: break;
    }
    return DWRITE_TEXT_ALIGNMENT_LEADING;
}

DWRITE_PARAGRAPH_ALIGNMENT ToParagraphAlignment(TextVAlign alignment) {
    switch (alignment) {
    case TextVAlign::Top: return DWRITE_PARAGRAPH_ALIGNMENT_NEAR;
    case TextVAlign::Bottom: return DWRITE_PARAGRAPH_ALIGNMENT_FAR;
    case TextVAlign::Center: break;
    }
    return DWRITE_PARAGRAPH_ALIGNMENT_CENTER;
}

} // namespace

GlassRenderer::GlassRenderer() = default;

GlassRenderer::~GlassRenderer() {
    Shutdown();
}

HWND GlassRenderer::hwnd() const {
    return hwnd_;
}

RendererMode GlassRenderer::mode() const {
    return mode_;
}

bool GlassRenderer::IsComposition() const {
    return mode_ == RendererMode::Composition;
}

bool GlassRenderer::IsReady() const {
    return ready_;
}

bool GlassRenderer::deviceLost() const {
    return lost_;
}

void GlassRenderer::ClearDeviceLost() {
    lost_ = false;
}

bool GlassRenderer::Initialize(HWND hwnd) {
    RenderLog("Initialize hwnd=%p", static_cast<void*>(hwnd));
    ReleaseAll();
    hwnd_ = hwnd;
    lost_ = false;
    ready_ = false;
    if (hwnd_ == nullptr) {
        return false;
    }
    if (!InitializeFactories()) {
        RenderLog("Initialize: factory setup failed");
        return false;
    }
    if (!InitializeDirectWrite()) {
        RenderLog("Initialize: DirectWrite setup failed");
        return false;
    }
    if (InitializeComposition()) {
        mode_ = RendererMode::Composition;
        ready_ = true;
        RenderLog("Initialize: composition mode ready");
        return true;
    }
    RenderLog("Initialize: composition unavailable, trying hwnd target");
    ReleaseDeviceResources();
    SetNoRedirectionBitmap(false);
    if (InitializeHwndTarget()) {
        mode_ = RendererMode::Hwnd;
        ready_ = true;
        RenderLog("Initialize: hwnd fallback mode ready");
        return true;
    }
    mode_ = RendererMode::None;
    RenderLog("Initialize: failed");
    return false;
}

bool GlassRenderer::Recreate() {
    const HWND hwnd = hwnd_;
    if (hwnd == nullptr) {
        return false;
    }
    const bool result = Initialize(hwnd);
    return result;
}

void GlassRenderer::Shutdown() {
    ReleaseAll();
    hwnd_ = nullptr;
    mode_ = RendererMode::None;
    ready_ = false;
    lost_ = false;
}

void GlassRenderer::ReleaseAll() {
    ReleaseDeviceResources();
    formats_.clear();
    ellipsisSign_.Reset();
    wicFactory_.Reset();
    dwriteFactory_.Reset();
    d2dFactory_.Reset();
    textFamily_ = L"Segoe UI";
    displayFamily_ = L"Segoe UI";
    clipDepth_ = 0;
    drawing_ = false;
}

void GlassRenderer::ReleaseDeviceResources() {
    brushes_.clear();
    images_.clear();
    backBufferBitmaps_.clear();
    hwndTarget_.Reset();
    compositionVisual_.Reset();
    compositionTarget_.Reset();
    compositionDevice_.Reset();
    swapChain_.Reset();
    d2dContext_.Reset();
    d2dDevice_.Reset();
    dxgiFactory_.Reset();
    dxgiDevice_.Reset();
    d3dDevice_.Reset();
}

void GlassRenderer::SetNoRedirectionBitmap(bool enabled) {
    if (hwnd_ == nullptr) {
        return;
    }
    LONG_PTR style = GetWindowLongPtrW(hwnd_, GWL_EXSTYLE);
    const LONG_PTR updated =
        enabled ? (style | WS_EX_NOREDIRECTIONBITMAP)
                : (style & ~static_cast<LONG_PTR>(WS_EX_NOREDIRECTIONBITMAP));
    if (updated == style) {
        return;
    }
    SetWindowLongPtrW(hwnd_, GWL_EXSTYLE, updated);
    SetWindowPos(
        hwnd_, nullptr, 0, 0, 0, 0,
        SWP_FRAMECHANGED | SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

bool GlassRenderer::InitializeFactories() {
    D2D1_FACTORY_OPTIONS options{};
    HRESULT hr = D2D1CreateFactory(
        D2D1_FACTORY_TYPE_SINGLE_THREADED, __uuidof(ID2D1Factory1), &options,
        reinterpret_cast<void**>(d2dFactory_.ReleaseAndGetAddressOf()));
    if (FAILED(hr)) {
        return false;
    }

    UINT creationFlags = D3D11_CREATE_DEVICE_BGRA_SUPPORT;
    const D3D_FEATURE_LEVEL featureLevels[] = {
        D3D_FEATURE_LEVEL_11_0,
        D3D_FEATURE_LEVEL_10_1,
        D3D_FEATURE_LEVEL_10_0,
    };
    const auto createDevice = [&](D3D_DRIVER_TYPE driverType) {
        return D3D11CreateDevice(
            nullptr, driverType, nullptr, creationFlags, featureLevels,
            static_cast<UINT>(std::size(featureLevels)), D3D11_SDK_VERSION,
            d3dDevice_.ReleaseAndGetAddressOf(), nullptr, nullptr);
    };
    hr = createDevice(D3D_DRIVER_TYPE_HARDWARE);
    if (FAILED(hr)) {
        hr = createDevice(D3D_DRIVER_TYPE_WARP);
    }
    if (FAILED(hr) || d3dDevice_ == nullptr) {
        return false;
    }
    hr = d3dDevice_.As(&dxgiDevice_);
    if (FAILED(hr)) {
        return false;
    }
    hr = D2D1CreateDevice(dxgiDevice_.Get(), nullptr, d2dDevice_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        return false;
    }
    hr = d2dDevice_->CreateDeviceContext(
        D2D1_DEVICE_CONTEXT_OPTIONS_NONE, d2dContext_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        return false;
    }
    d2dContext_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    d2dContext_->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    d2dContext_->SetUnitMode(D2D1_UNIT_MODE_DIPS);

    Microsoft::WRL::ComPtr<IDXGIAdapter> adapter;
    hr = dxgiDevice_->GetAdapter(adapter.GetAddressOf());
    if (FAILED(hr)) {
        return false;
    }
    hr = adapter->GetParent(
        __uuidof(IDXGIFactory2), reinterpret_cast<void**>(dxgiFactory_.ReleaseAndGetAddressOf()));
    return SUCCEEDED(hr);
}

bool GlassRenderer::InitializeDirectWrite() {
    const HRESULT hr = DWriteCreateFactory(
        DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
        reinterpret_cast<IUnknown**>(dwriteFactory_.ReleaseAndGetAddressOf()));
    if (FAILED(hr)) {
        return false;
    }
    Microsoft::WRL::ComPtr<IDWriteFontCollection> collection;
    if (FAILED(dwriteFactory_->GetSystemFontCollection(collection.GetAddressOf(), FALSE))) {
        return false;
    }
    if (HasFontFamily(collection.Get(), L"Lato")) {
        textFamily_ = L"Lato";
    } else if (HasFontFamily(collection.Get(), L"Segoe UI Variable Text")) {
        textFamily_ = L"Segoe UI Variable Text";
    } else {
        textFamily_ = L"Segoe UI";
    }
    if (HasFontFamily(collection.Get(), L"Lato")) {
        displayFamily_ = L"Lato";
    } else if (HasFontFamily(collection.Get(), L"Segoe UI Variable Display")) {
        displayFamily_ = L"Segoe UI Variable Display";
    } else {
        displayFamily_ = textFamily_;
    }

    Microsoft::WRL::ComPtr<IDWriteTextFormat> format;
    if (SUCCEEDED(dwriteFactory_->CreateTextFormat(
            displayFamily_.c_str(), nullptr, DWRITE_FONT_WEIGHT_NORMAL,
            DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 12.0f, L"en-us",
            format.ReleaseAndGetAddressOf()))) {
        dwriteFactory_->CreateEllipsisTrimmingSign(format.Get(), ellipsisSign_.ReleaseAndGetAddressOf());
    }
    return true;
}

bool GlassRenderer::InitializeComposition() {
    SetNoRedirectionBitmap(true);
    RECT client{};
    GetClientRect(hwnd_, &client);
    widthPx_ = static_cast<UINT>(std::max<LONG>(1, client.right - client.left));
    heightPx_ = static_cast<UINT>(std::max<LONG>(1, client.bottom - client.top));

    DXGI_SWAP_CHAIN_DESC1 description{};
    description.Width = widthPx_;
    description.Height = heightPx_;
    description.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    description.SampleDesc.Count = 1;
    description.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    description.BufferCount = 2;
    description.Scaling = DXGI_SCALING_STRETCH;
    description.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
    description.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    HRESULT hr = dxgiFactory_->CreateSwapChainForComposition(
        d3dDevice_.Get(), &description, nullptr, swapChain_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        RenderLog("Composition: CreateSwapChainForComposition hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    RenderLog("Composition: swapchain %ux%u created", widthPx_, heightPx_);
    hr = DCompositionCreateDevice(
        dxgiDevice_.Get(), __uuidof(IDCompositionDevice),
        reinterpret_cast<void**>(compositionDevice_.ReleaseAndGetAddressOf()));
    if (FAILED(hr)) {
        RenderLog("Composition: DCompositionCreateDevice hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    hr = compositionDevice_->CreateTargetForHwnd(
        hwnd_, TRUE, compositionTarget_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        RenderLog("Composition: CreateTargetForHwnd hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    hr = compositionDevice_->CreateVisual(compositionVisual_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        RenderLog("Composition: CreateVisual hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    hr = compositionVisual_->SetContent(swapChain_.Get());
    if (FAILED(hr)) {
        RenderLog("Composition: SetContent hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    hr = compositionTarget_->SetRoot(compositionVisual_.Get());
    if (FAILED(hr)) {
        RenderLog("Composition: SetRoot hr=0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    hr = compositionDevice_->Commit();
    RenderLog("Composition: Commit hr=0x%08lX", static_cast<unsigned long>(hr));
    return SUCCEEDED(hr);
}

bool GlassRenderer::InitializeHwndTarget() {
    SetNoRedirectionBitmap(false);
    RECT client{};
    GetClientRect(hwnd_, &client);
    const UINT width = static_cast<UINT>(std::max<LONG>(1, client.right - client.left));
    const UINT height = static_cast<UINT>(std::max<LONG>(1, client.bottom - client.top));
    const D2D1_RENDER_TARGET_PROPERTIES properties = D2D1::RenderTargetProperties(
        D2D1_RENDER_TARGET_TYPE_DEFAULT,
        D2D1::PixelFormat(DXGI_FORMAT_UNKNOWN, D2D1_ALPHA_MODE_IGNORE));
    const D2D1_HWND_RENDER_TARGET_PROPERTIES hwndProperties =
        D2D1::HwndRenderTargetProperties(hwnd_, D2D1::SizeU(width, height));
    const HRESULT hr = d2dFactory_->CreateHwndRenderTarget(
        properties, hwndProperties, hwndTarget_.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        return false;
    }
    widthPx_ = width;
    heightPx_ = height;
    hwndTarget_->SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_GRAYSCALE);
    hwndTarget_->SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    return true;
}

bool GlassRenderer::Resize(UINT widthPx, UINT heightPx, float dpiScale) {
    if (!ready_) {
        return false;
    }
    widthPx_ = std::max<UINT>(1, widthPx);
    heightPx_ = std::max<UINT>(1, heightPx);
    dpiScale_ = dpiScale > 0.0f ? dpiScale : 1.0f;
    if (mode_ == RendererMode::Composition) {
        if (!d2dContext_ || !swapChain_ || !compositionDevice_) {
            return false;
        }
        d2dContext_->SetTarget(nullptr);
        backBufferBitmaps_.clear();
        const HRESULT hr = swapChain_->ResizeBuffers(
            0, widthPx_, heightPx_, DXGI_FORMAT_UNKNOWN, 0);
        if (FAILED(hr)) {
            MarkDeviceLost();
            return false;
        }
        compositionDevice_->Commit();
        return true;
    }
    if (mode_ == RendererMode::Hwnd) {
        if (!hwndTarget_) {
            return false;
        }
        const HRESULT hr =
            hwndTarget_->Resize(D2D1::SizeU(widthPx_, heightPx_));
        if (FAILED(hr)) {
            MarkDeviceLost();
            return false;
        }
        hwndTarget_->SetDpi(96.0f * dpiScale_, 96.0f * dpiScale_);
        return true;
    }
    return false;
}

ID2D1RenderTarget* GlassRenderer::CurrentTarget() const {
    if (mode_ == RendererMode::Composition) {
        return d2dContext_.Get();
    }
    if (mode_ == RendererMode::Hwnd) {
        return hwndTarget_.Get();
    }
    return nullptr;
}

bool GlassRenderer::AcquireBackBufferBitmap() {
    if (!swapChain_ || !d2dContext_) {
        return false;
    }
    Microsoft::WRL::ComPtr<IDXGISurface> surface;
    HRESULT hr = swapChain_->GetBuffer(0, __uuidof(IDXGISurface), reinterpret_cast<void**>(surface.ReleaseAndGetAddressOf()));
    if (FAILED(hr)) {
        RenderLog("AcquireBackBuffer: GetBuffer hr=0x%08lX", static_cast<unsigned long>(hr));
        MarkDeviceLost();
        return false;
    }
    Microsoft::WRL::ComPtr<ID2D1Bitmap1> bitmap;
    const auto existing = backBufferBitmaps_.find(surface.Get());
    if (existing != backBufferBitmaps_.end()) {
        bitmap = existing->second;
    } else {
        if (backBufferBitmaps_.size() > 4) {
            backBufferBitmaps_.clear();
        }
        D2D1_BITMAP_PROPERTIES1 properties = D2D1::BitmapProperties1(
            D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
            96.0f, 96.0f);
        hr = d2dContext_->CreateBitmapFromDxgiSurface(
            surface.Get(), &properties, bitmap.ReleaseAndGetAddressOf());
        if (FAILED(hr)) {
            RenderLog("AcquireBackBuffer: CreateBitmapFromDxgiSurface hr=0x%08lX", static_cast<unsigned long>(hr));
            MarkDeviceLost();
            return false;
        }
        backBufferBitmaps_[surface.Get()] = bitmap;
    }
    d2dContext_->SetTarget(bitmap.Get());
    return true;
}

bool GlassRenderer::BeginFrame(float dpiScale) {
    if (!ready_ || lost_) {
        RenderLog("BeginFrame skipped ready=%d lost=%d", ready_ ? 1 : 0, lost_ ? 1 : 0);
        return false;
    }
    dpiScale_ = dpiScale > 0.0f ? dpiScale : 1.0f;
    clipDepth_ = 0;
    if (mode_ == RendererMode::Composition) {
        if (!AcquireBackBufferBitmap()) {
            RenderLog("BeginFrame: AcquireBackBufferBitmap failed");
            return false;
        }
        d2dContext_->SetDpi(96.0f * dpiScale_, 96.0f * dpiScale_);
        d2dContext_->SetTransform(D2D1::Matrix3x2F::Identity());
        d2dContext_->BeginDraw();
        drawing_ = true;
        return true;
    }
    if (mode_ == RendererMode::Hwnd) {
        if (!hwndTarget_) {
            RenderLog("BeginFrame: hwnd target missing");
            return false;
        }
        hwndTarget_->SetDpi(96.0f * dpiScale_, 96.0f * dpiScale_);
        hwndTarget_->SetTransform(D2D1::Matrix3x2F::Identity());
        hwndTarget_->BeginDraw();
        drawing_ = true;
        return true;
    }
    RenderLog("BeginFrame: no renderer mode");
    return false;
}

bool GlassRenderer::EndFrame() {
    if (!drawing_) {
        return false;
    }
    drawing_ = false;
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr) {
        return false;
    }
    const HRESULT drawResult = target->EndDraw();
    if (drawResult == D2DERR_RECREATE_TARGET || drawResult == DXGI_ERROR_DEVICE_REMOVED ||
        drawResult == DXGI_ERROR_DEVICE_RESET) {
        RenderLog("EndFrame: EndDraw lost hr=0x%08lX", static_cast<unsigned long>(drawResult));
        MarkDeviceLost();
        return false;
    }
    if (FAILED(drawResult)) {
        RenderLog("EndFrame: EndDraw failed hr=0x%08lX", static_cast<unsigned long>(drawResult));
        return false;
    }
    if (mode_ == RendererMode::Composition) {
        if (!swapChain_) {
            return false;
        }
        const HRESULT presentResult = swapChain_->Present(0, 0);
        static int presentLogCount = 0;
        if (presentLogCount < 3) {
            RenderLog(
                "EndFrame: Present hr=0x%08lX", static_cast<unsigned long>(presentResult));
            ++presentLogCount;
        }
        if (presentResult == DXGI_ERROR_DEVICE_REMOVED ||
            presentResult == DXGI_ERROR_DEVICE_RESET) {
            MarkDeviceLost();
            return false;
        }
        if (FAILED(presentResult)) {
            return false;
        }
    }
    return true;
}

void GlassRenderer::Clear(D2D1_COLOR_F color) {
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->Clear(color);
    }
}

void GlassRenderer::FillRect(const RectF& rect, D2D1_COLOR_F color) {
    if (rect.IsEmpty()) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->FillRectangle(ToD2DRect(rect), Brush(color));
    }
}

void GlassRenderer::FillRoundedRect(const RectF& rect, float radius, D2D1_COLOR_F color) {
    if (rect.IsEmpty()) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        const float clamped = ClampRadius(rect, radius);
        target->FillRoundedRectangle(
            D2D1::RoundedRect(ToD2DRect(rect), clamped, clamped), Brush(color));
    }
}

void GlassRenderer::FillRoundedGradient(
    const RectF& rect, float radius, D2D1_COLOR_F top, D2D1_COLOR_F bottom) {
    if (rect.IsEmpty()) {
        return;
    }
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr) {
        return;
    }
    const D2D1_GRADIENT_STOP stops[2] = {
        D2D1::GradientStop(0.0f, top),
        D2D1::GradientStop(1.0f, bottom),
    };
    Microsoft::WRL::ComPtr<ID2D1GradientStopCollection> collection;
    HRESULT hr = target->CreateGradientStopCollection(
        stops, 2, D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, collection.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        FillRoundedRect(rect, radius, bottom);
        return;
    }
    const D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES properties =
        D2D1::LinearGradientBrushProperties(
            D2D1::Point2F(rect.x, rect.y), D2D1::Point2F(rect.x, rect.Bottom()));
    Microsoft::WRL::ComPtr<ID2D1LinearGradientBrush> brush;
    hr = target->CreateLinearGradientBrush(properties, collection.Get(), brush.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        FillRoundedRect(rect, radius, bottom);
        return;
    }
    const float clamped = ClampRadius(rect, radius);
    target->FillRoundedRectangle(
        D2D1::RoundedRect(ToD2DRect(rect), clamped, clamped), brush.Get());
}

void GlassRenderer::StrokeRoundedRect(
    const RectF& rect, float radius, D2D1_COLOR_F color, float strokeWidth) {
    if (rect.IsEmpty()) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        const float clamped = ClampRadius(rect, radius);
        target->DrawRoundedRectangle(
            D2D1::RoundedRect(ToD2DRect(rect), clamped, clamped), Brush(color),
            strokeWidth);
    }
}

void GlassRenderer::FillEllipse(
    float centerX, float centerY, float radiusX, float radiusY, D2D1_COLOR_F color) {
    if (radiusX <= 0.0f || radiusY <= 0.0f) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->FillEllipse(
            D2D1::Ellipse(D2D1::Point2F(centerX, centerY), radiusX, radiusY),
            Brush(color));
    }
}

void GlassRenderer::FillPolygon(
    const D2D1_POINT_2F* points, std::size_t count, D2D1_COLOR_F color) {
    if (points == nullptr || count < 3) {
        return;
    }
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr) {
        return;
    }
    Microsoft::WRL::ComPtr<ID2D1Factory> factory;
    target->GetFactory(factory.GetAddressOf());
    if (!factory) {
        return;
    }
    Microsoft::WRL::ComPtr<ID2D1PathGeometry> geometry;
    if (FAILED(factory->CreatePathGeometry(geometry.ReleaseAndGetAddressOf()))) {
        return;
    }
    Microsoft::WRL::ComPtr<ID2D1GeometrySink> sink;
    if (FAILED(geometry->Open(sink.ReleaseAndGetAddressOf()))) {
        return;
    }
    sink->SetFillMode(D2D1_FILL_MODE_WINDING);
    sink->BeginFigure(points[0], D2D1_FIGURE_BEGIN_FILLED);
    for (std::size_t i = 1; i < count; ++i) {
        sink->AddLine(points[i]);
    }
    sink->EndFigure(D2D1_FIGURE_END_CLOSED);
    if (FAILED(sink->Close())) {
        return;
    }
    target->FillGeometry(geometry.Get(), Brush(color));
}

void GlassRenderer::StrokeEllipse(
    float centerX, float centerY, float radiusX, float radiusY, D2D1_COLOR_F color,
    float strokeWidth) {
    if (radiusX <= 0.0f || radiusY <= 0.0f) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->DrawEllipse(
            D2D1::Ellipse(D2D1::Point2F(centerX, centerY), radiusX, radiusY),
            Brush(color), strokeWidth);
    }
}

void GlassRenderer::DrawLine(
    float x1, float y1, float x2, float y2, D2D1_COLOR_F color, float strokeWidth) {
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->DrawLine(
            D2D1::Point2F(x1, y1), D2D1::Point2F(x2, y2), Brush(color), strokeWidth);
    }
}

ID2D1SolidColorBrush* GlassRenderer::Brush(D2D1_COLOR_F color) {
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr) {
        return nullptr;
    }
    const std::uint32_t key = PackColor(color);
    const auto existing = brushes_.find(key);
    if (existing != brushes_.end()) {
        return existing->second.Get();
    }
    if (brushes_.size() > 512) {
        brushes_.clear();
    }
    Microsoft::WRL::ComPtr<ID2D1SolidColorBrush> brush;
    if (FAILED(target->CreateSolidColorBrush(color, brush.ReleaseAndGetAddressOf()))) {
        return nullptr;
    }
    ID2D1SolidColorBrush* raw = brush.Get();
    brushes_[key] = std::move(brush);
    return raw;
}

IDWriteTextFormat* GlassRenderer::TextFormat(float fontSize, DWRITE_FONT_WEIGHT weight) {
    if (!dwriteFactory_) {
        return nullptr;
    }
    const std::uint32_t sizeTenths =
        static_cast<std::uint32_t>(std::max(1L, std::lround(fontSize * 10.0f)));
    const std::uint32_t familyIndex = fontSize >= 17.0f ? 1U : 0U;
    const std::uint64_t key =
        (static_cast<std::uint64_t>(weight) << 48U) |
        (static_cast<std::uint64_t>(familyIndex) << 32U) | sizeTenths;
    const auto existing = formats_.find(key);
    if (existing != formats_.end()) {
        return existing->second.Get();
    }
    if (formats_.size() > 128) {
        formats_.clear();
    }
    const wchar_t* family =
        familyIndex != 0U ? displayFamily_.c_str() : textFamily_.c_str();
    Microsoft::WRL::ComPtr<IDWriteTextFormat> format;
    const HRESULT hr = dwriteFactory_->CreateTextFormat(
        family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
        fontSize, L"en-us", format.ReleaseAndGetAddressOf());
    if (FAILED(hr)) {
        return nullptr;
    }
    format->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP);
    format->SetTextAlignment(DWRITE_TEXT_ALIGNMENT_LEADING);
    format->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER);
    IDWriteTextFormat* raw = format.Get();
    formats_[key] = std::move(format);
    return raw;
}

void GlassRenderer::Text(
    std::wstring_view text, float fontSize, DWRITE_FONT_WEIGHT weight, const RectF& rect,
    D2D1_COLOR_F color, TextHAlign horizontal, TextVAlign vertical, bool ellipsis) {
    if (text.empty() || rect.IsEmpty() || !dwriteFactory_) {
        return;
    }
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr) {
        return;
    }
    IDWriteTextFormat* format = TextFormat(fontSize, weight);
    if (format == nullptr) {
        return;
    }
    format->SetTextAlignment(ToTextAlignment(horizontal));
    format->SetParagraphAlignment(ToParagraphAlignment(vertical));
    const UINT32 length = static_cast<UINT32>(
        std::min<std::size_t>(text.size(), static_cast<std::size_t>(0xFFFFFFFFu)));
    Microsoft::WRL::ComPtr<IDWriteTextLayout> layout;
    if (FAILED(dwriteFactory_->CreateTextLayout(
            text.data(), length, format, rect.w, rect.h, layout.ReleaseAndGetAddressOf()))) {
        return;
    }
    if (ellipsis && ellipsisSign_) {
        DWRITE_TRIMMING trimming{};
        trimming.granularity = DWRITE_TRIMMING_GRANULARITY_CHARACTER;
        layout->SetTrimming(&trimming, ellipsisSign_.Get());
    }
    ID2D1SolidColorBrush* brush = Brush(color);
    if (brush != nullptr) {
        target->DrawTextLayout(
            D2D1::Point2F(rect.x, rect.y), layout.Get(), brush,
            D2D1_DRAW_TEXT_OPTIONS_CLIP);
    }
}

float GlassRenderer::MeasureText(
    std::wstring_view text, float fontSize, DWRITE_FONT_WEIGHT weight) {
    if (text.empty() || !dwriteFactory_) {
        return 0.0f;
    }
    IDWriteTextFormat* format = TextFormat(fontSize, weight);
    if (format == nullptr) {
        return 0.0f;
    }
    const UINT32 length = static_cast<UINT32>(
        std::min<std::size_t>(text.size(), static_cast<std::size_t>(0xFFFFFFFFu)));
    Microsoft::WRL::ComPtr<IDWriteTextLayout> layout;
    if (FAILED(dwriteFactory_->CreateTextLayout(
            text.data(), length, format, 4096.0f, 4096.0f,
            layout.ReleaseAndGetAddressOf()))) {
        return 0.0f;
    }
    DWRITE_TEXT_METRICS metrics{};
    if (FAILED(layout->GetMetrics(&metrics))) {
        return 0.0f;
    }
    return metrics.widthIncludingTrailingWhitespace;
}

bool GlassRenderer::InitializeWic() {
    if (wicFactory_) {
        return true;
    }
    return SUCCEEDED(CoCreateInstance(
        CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(wicFactory_.ReleaseAndGetAddressOf())));
}

ID2D1Bitmap* GlassRenderer::Bitmap(UINT resourceId) {
    const auto existing = images_.find(resourceId);
    if (existing != images_.end()) {
        return existing->second.Get();
    }
    ID2D1RenderTarget* target = CurrentTarget();
    if (target == nullptr || !InitializeWic()) {
        return nullptr;
    }

    const HRSRC resource = FindResourceW(
        GetModuleHandleW(nullptr), MAKEINTRESOURCEW(resourceId), RT_RCDATA);
    if (resource == nullptr) {
        RenderLog("Bitmap: resource %u missing", resourceId);
        return nullptr;
    }
    const HGLOBAL handle = LoadResource(nullptr, resource);
    if (handle == nullptr) {
        return nullptr;
    }
    const void* data = LockResource(handle);
    const DWORD size = SizeofResource(nullptr, resource);
    if (data == nullptr || size == 0) {
        return nullptr;
    }

    Microsoft::WRL::ComPtr<IStream> stream;
    stream.Attach(SHCreateMemStream(
        static_cast<const BYTE*>(data), static_cast<UINT>(size)));
    if (!stream) {
        return nullptr;
    }
    Microsoft::WRL::ComPtr<IWICBitmapDecoder> decoder;
    if (FAILED(wicFactory_->CreateDecoderFromStream(
            stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad,
            decoder.ReleaseAndGetAddressOf()))) {
        RenderLog("Bitmap: decode failed for resource %u", resourceId);
        return nullptr;
    }
    Microsoft::WRL::ComPtr<IWICBitmapFrameDecode> frame;
    if (FAILED(decoder->GetFrame(0, frame.ReleaseAndGetAddressOf()))) {
        return nullptr;
    }
    Microsoft::WRL::ComPtr<IWICFormatConverter> converter;
    if (FAILED(wicFactory_->CreateFormatConverter(
            converter.ReleaseAndGetAddressOf())) ||
        FAILED(converter->Initialize(
            frame.Get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone,
            nullptr, 0.0, WICBitmapPaletteTypeCustom))) {
        return nullptr;
    }

    const D2D1_BITMAP_PROPERTIES properties = D2D1::BitmapProperties(
        D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED),
        96.0f, 96.0f);
    Microsoft::WRL::ComPtr<ID2D1Bitmap> bitmap;
    if (FAILED(target->CreateBitmapFromWicBitmap(
            converter.Get(), &properties, bitmap.ReleaseAndGetAddressOf()))) {
        RenderLog("Bitmap: CreateBitmapFromWicBitmap failed for resource %u", resourceId);
        return nullptr;
    }
    if (images_.size() > 8) {
        images_.clear();
    }
    const D2D1_SIZE_U pixelSize = bitmap->GetPixelSize();
    ID2D1Bitmap* raw = bitmap.Get();
    images_[resourceId] = std::move(bitmap);
    RenderLog("Bitmap: resource %u ready %ux%u", resourceId, pixelSize.width,
              pixelSize.height);
    return raw;
}

bool GlassRenderer::DrawImage(UINT resourceId, const RectF& rect, float opacity) {
    if (rect.IsEmpty() || opacity <= 0.0f) {
        return false;
    }
    ID2D1RenderTarget* target = CurrentTarget();
    ID2D1Bitmap* bitmap = Bitmap(resourceId);
    if (target == nullptr || bitmap == nullptr) {
        return false;
    }
    target->DrawBitmap(
        bitmap, ToD2DRect(rect), opacity,
        D2D1_BITMAP_INTERPOLATION_MODE_LINEAR);
    return true;
}

void GlassRenderer::PushClip(const RectF& rect) {
    if (rect.IsEmpty()) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->PushAxisAlignedClip(ToD2DRect(rect), D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ++clipDepth_;
    }
}

void GlassRenderer::PopClip() {
    if (clipDepth_ <= 0) {
        return;
    }
    if (ID2D1RenderTarget* target = CurrentTarget()) {
        target->PopAxisAlignedClip();
        --clipDepth_;
    }
}

void GlassRenderer::MarkDeviceLost() {
    lost_ = true;
    ready_ = false;
}

} // namespace sidecar::ui


