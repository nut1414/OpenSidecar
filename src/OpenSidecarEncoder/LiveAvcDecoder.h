#pragma once

#include <windows.h>
#include <mfidl.h>
#include <mftransform.h>
#include <wrl/client.h>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace OpenSidecar
{
    struct LiveAvcDecoderConfig
    {
        UINT Width = 1280;
        UINT Height = 720;
        UINT FrameRateNum = 30;
        UINT FrameRateDen = 1;
        size_t MaxAccessUnitBytes = 16 * 1024 * 1024;
    };

    using Nv12FrameCallback = std::function<HRESULT(
        const uint8_t* Nv12, size_t Size, UINT Width, UINT Height,
        UINT Stride, LONGLONG TimeHns)>;

    // Synchronous H.264 Annex-B -> NV12 decoder. Callback data is borrowed
    // until return. This class decodes; the caller owns window/monitor output.
    class LiveAvcDecoder
    {
    public:
        LiveAvcDecoder() = default;
        ~LiveAvcDecoder();
        LiveAvcDecoder(const LiveAvcDecoder&) = delete;
        LiveAvcDecoder& operator=(const LiveAvcDecoder&) = delete;

        HRESULT Begin(const LiveAvcDecoderConfig& Config, Nv12FrameCallback OnFrame);
        HRESULT DecodeAccessUnit(
            const uint8_t* AnnexB,
            size_t Size,
            LONGLONG TimeHns);
        HRESULT Drain();
        HRESULT End();

        UINT FramesDecoded() const noexcept { return m_FramesDecoded; }
        const wchar_t* DecoderName() const noexcept { return m_DecoderName.c_str(); }
        const char* LastFailureStage() const noexcept { return m_LastFailureStage; }

    private:
        HRESULT DrainOutput();
        HRESULT ConfigureOutputType();
        HRESULT EmitSample(IMFSample* Sample);
        HRESULT FailBegin(const char* Stage, HRESULT Error);
        void Reset();

        bool m_MfStarted = false;
        bool m_Initialized = false;
        bool m_OutputProvidesSamples = false;
        Microsoft::WRL::ComPtr<IMFTransform> m_Decoder;
        LiveAvcDecoderConfig m_Config{};
        Nv12FrameCallback m_OnFrame;
        DWORD m_InputStreamId = 0;
        DWORD m_OutputStreamId = 0;
        DWORD m_OutputBufferSize = 0;
        UINT m_OutputWidth = 0;
        UINT m_OutputHeight = 0;
        UINT m_OutputStride = 0;
        UINT m_FramesDecoded = 0;
        std::vector<uint8_t> m_FrameScratch;
        const char* m_LastFailureStage = nullptr;
        std::wstring m_DecoderName;
    };
}
