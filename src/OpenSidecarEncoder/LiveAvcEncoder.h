#pragma once

// Low-latency H.264 elementary-stream encoder. Accepts tightly packed NV12 frames and
// synchronously returns Annex-B access units to a callback. Callback data is borrowed
// and valid only until the callback returns; a transport must copy or enqueue it.

#include <windows.h>
#include <d3d11.h>
#include <d3d11_1.h>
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
    struct LiveAvcConfig
    {
        UINT Width = 1280;
        UINT Height = 720;
        UINT FrameRateNum = 30;
        UINT FrameRateDen = 1;
        UINT Bitrate = 6000000;
        UINT KeyFrameSpacing = 30;
        // Request CPU BGRA-to-NV12 conversion. When false, the encoder first
        // tries D3D video processing and falls back to this path on failure.
        bool ForceCpuBgraConversion = false;
        // When nonzero, cap each H.264 slice at ~this many bytes (via
        // CODECAPI_AVEncSliceControlMode bit-based + CODECAPI_AVEncSliceControlSize)
        // so every slice NAL fits one RTP packet and single-NAL packetization is
        // used. AVConference's receiver reconstructs a frame as one complete
        // slice per packet; FU-A fragmentation of a large NAL is rejected with
        // "iSlices >= MAX_SLICES". 0 leaves the encoder default (one slice/frame).
        UINT MaxSliceBytes = 0;
        // CODECAPI_AVEncSliceGenerationMode. 0 leaves the encoder default, which
        // for the Microsoft H.264 MFT is a fixed 10 slices per frame regardless
        // of frame size or MaxSliceBytes. AVConference's VideoPacketBuffer
        // accepts at most 8 slices per frame ("Too many slices"), so the
        // generation mode has to cap the count instead of the byte budget.
        UINT SliceGenerationMode = 0;
        // Raw CODECAPI_AVEncSliceControlMode/Size pair (1 = bits, 2 = macroblocks
        // per slice). MaxSliceBytes covers the bit-based case; this exposes the
        // macroblock budget, which is the only way to force a hard slice count
        // (all MBs in one slice = 1 slice per frame).
        UINT SliceControlMode = 0;
        UINT SliceControlSize = 0;
        // CODECAPI_AVEncH264VProfile (eAVEncH264VProfile_*). 0 keeps the MFT
        // default (Main). 100 requests High, which is what the live Mac
        // reference stream uses (avcC profile_idc 0x64).
        UINT H264Profile = 0;
        // CODECAPI_AVEncMPVDefaultBPictureCount. 0 keeps the MFT default, which
        // is pic_order_cnt_type 2 + CAVLC. Requesting B-frames switches the
        // stream to pic_order_cnt_type 0 + CABAC like the Mac reference.
        UINT BFrameCount = 0;
        // CODECAPI_AVEncH264CABACEnable. The MFT defaults to CAVLC; the live Mac
        // reference stream is CABAC.
        bool CabacEnabled = false;
    };

    using AvcAccessUnitCallback = std::function<HRESULT(
        const uint8_t* AnnexB, size_t Size, bool IsIdr, LONGLONG TimeHns)>;

    class LiveAvcEncoder
    {
    public:
        LiveAvcEncoder() = default;
        ~LiveAvcEncoder();

        LiveAvcEncoder(const LiveAvcEncoder&) = delete;
        LiveAvcEncoder& operator=(const LiveAvcEncoder&) = delete;

        HRESULT Begin(const LiveAvcConfig& Config, AvcAccessUnitCallback OnAccessUnit);
        // D3D11 overload adds BGRA texture conversion/readback for IddCx-style frames.
        HRESULT Begin(const LiveAvcConfig& Config, ID3D11Device* Device, AvcAccessUnitCallback OnAccessUnit);
        // Input is Y plane (Width*Height) followed by interleaved UV (Width*Height/2).
        HRESULT EncodeNv12(const uint8_t* Nv12, size_t Nv12Size, LONGLONG TimeHns);
        HRESULT EncodeBgraTexture(ID3D11Texture2D* BgraTexture, LONGLONG TimeHns);
        HRESULT ForceKeyFrame();
        HRESULT SetBitrate(UINT BitsPerSecond);
        HRESULT End();

        UINT64 FramesSubmitted() const { return m_FramesSubmitted; }
        UINT64 AccessUnitsEmitted() const { return m_AccessUnitsEmitted; }
        UINT64 IdRFramesEmitted() const { return m_IdrFramesEmitted; }
        UINT64 SpsUnitsEmitted() const { return m_SpsUnitsEmitted; }
        UINT64 PpsUnitsEmitted() const { return m_PpsUnitsEmitted; }
        const char* LastFailureStage() const { return m_LastFailureStage; }
        const std::wstring& EncoderName() const { return m_EncoderName; }
        bool HardwareUrlPresent() const { return m_HardwareUrlPresent; }
        bool UsesCpuBgraConversion() const { return m_UseCpuBgraConversion; }
        bool SliceControlApplied() const { return m_SliceControlApplied; }
        bool SliceGenerationApplied() const { return m_SliceGenerationApplied; }
        bool ProfileApplied() const { return m_ProfileApplied; }
        bool BFrameApplied() const { return m_BFrameApplied; }
        bool CabacApplied() const { return m_CabacApplied; }

    private:
        HRESULT DrainOutput();
        HRESULT EmitSample(IMFSample* Sample);
        void Reset();

        bool m_MfStarted = false;
        Microsoft::WRL::ComPtr<IMFTransform> m_Encoder;
        Microsoft::WRL::ComPtr<ID3D11Device> m_D3DDevice;
        Microsoft::WRL::ComPtr<ID3D11VideoDevice> m_VideoDevice;
        Microsoft::WRL::ComPtr<ID3D11VideoContext> m_VideoContext;
        Microsoft::WRL::ComPtr<ID3D11VideoProcessorEnumerator> m_VideoProcessorEnumerator;
        Microsoft::WRL::ComPtr<ID3D11VideoProcessor> m_VideoProcessor;
        Microsoft::WRL::ComPtr<ID3D11VideoProcessorOutputView> m_Nv12OutputView;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> m_Nv12Texture;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> m_Nv12Staging;
        Microsoft::WRL::ComPtr<ID3D11Texture2D> m_BgraStaging;
        std::vector<uint8_t> m_Nv12Scratch;
        DWORD m_InputStreamId = 0;
        DWORD m_OutputStreamId = 0;
        bool m_OutputProvidesSamples = false;
        LiveAvcConfig m_Config{};
        AvcAccessUnitCallback m_OnAccessUnit;
        std::vector<uint8_t> m_AnnexB;
        // Captured SPS/PPS (Annex-B) from the encoder's output sequence header,
        // used to guarantee in-band parameter sets precede every IDR access unit
        // so a network H.264 decoder (iPad SidecarDisplay) can initialize.
        std::vector<uint8_t> m_SequenceHeader;
        std::vector<uint8_t> m_AnnexBWithHeader;
        size_t m_InputSize = 0;
        size_t m_MaxAccessUnitSize = 0;
        UINT64 m_FramesSubmitted = 0;
        UINT64 m_AccessUnitsEmitted = 0;
        UINT64 m_IdrFramesEmitted = 0;
        UINT64 m_SpsUnitsEmitted = 0;
        UINT64 m_PpsUnitsEmitted = 0;
        const char* m_LastFailureStage = nullptr;
        std::wstring m_EncoderName;
        bool m_HardwareUrlPresent = false;
        bool m_UseCpuBgraConversion = false;
        bool m_SliceControlApplied = false;
        bool m_SliceGenerationApplied = false;
        bool m_ProfileApplied = false;
        bool m_BFrameApplied = false;
        bool m_CabacApplied = false;
        HRESULT FailBegin(const char* Stage, HRESULT Error);
    };
}
