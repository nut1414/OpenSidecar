#include "LiveAvcEncoder.h"
#include "BgraNv12Conversion.h"
#include "AvcAnnexBNormalizer.h"

#include <mfapi.h>
#include <mferror.h>
#include <strmif.h>
#include <codecapi.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <utility>

#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")

using Microsoft::WRL::ComPtr;

namespace OpenSidecar
{
    namespace
    {
        constexpr uint8_t kStartCode[] = { 0, 0, 0, 1 };
        constexpr size_t kMaximumAccessUnitBytes = 64u * 1024u * 1024u;
        constexpr UINT kMaximumDrainOutputs = 256;

        HRESULT AppendNal(std::vector<uint8_t>& output, const uint8_t* nal, size_t size, size_t limit)
        {
            if (size == 0 || size > limit || output.size() > limit - size ||
                output.size() + size > limit - sizeof(kStartCode))
            {
                return MF_E_BUFFERTOOSMALL;
            }
            output.insert(output.end(), std::begin(kStartCode), std::end(kStartCode));
            output.insert(output.end(), nal, nal + size);
            return S_OK;
        }

        HRESULT NormalizeAccessUnit(const uint8_t* data, size_t size, size_t limit,
                                    std::vector<uint8_t>& annexB)
        {
            annexB.clear();
            if (!data || size == 0 || size > limit) { return E_INVALIDARG; }
            if (AvcBitstream::HasAnnexBStartCode(data, size))
                return AvcBitstream::NormalizeAnnexBAccessUnit(data, size, limit, annexB);

            size_t offset = 0;
            while (offset < size)
            {
                if (size - offset < 4) { annexB.clear(); return E_INVALIDARG; }
                const uint32_t nalSize = (static_cast<uint32_t>(data[offset]) << 24) |
                    (static_cast<uint32_t>(data[offset + 1]) << 16) |
                    (static_cast<uint32_t>(data[offset + 2]) << 8) |
                    static_cast<uint32_t>(data[offset + 3]);
                offset += 4;
                if (nalSize == 0 || nalSize > size - offset)
                {
                    annexB.clear();
                    return E_INVALIDARG;
                }
                HRESULT hr = AppendNal(annexB, data + offset, nalSize, limit);
                if (FAILED(hr)) { annexB.clear(); return hr; }
                offset += nalSize;
            }
            return annexB.empty() ? E_INVALIDARG : S_OK;
        }

        void CountNalTypes(const uint8_t* data, size_t size, bool& idr, UINT64& sps, UINT64& pps)
        {
            idr = false;
            sps = 0;
            pps = 0;
            size_t offset = 0;
            while (offset + 3 < size)
            {
                size_t nalStart = size;
                size_t payloadStart = size;
                for (size_t i = offset; i + 3 < size; ++i)
                {
                    if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1)
                    {
                        nalStart = i;
                        payloadStart = i + 3;
                        break;
                    }
                    if (i + 4 <= size && data[i] == 0 && data[i + 1] == 0 &&
                        data[i + 2] == 0 && data[i + 3] == 1)
                    {
                        nalStart = i;
                        payloadStart = i + 4;
                        break;
                    }
                }
                if (payloadStart >= size) { break; }
                const uint8_t type = data[payloadStart] & 0x1f;
                idr = idr || type == 5;
                sps += type == 7;
                pps += type == 8;
                offset = payloadStart + 1;
                (void)nalStart;
            }
        }

        HRESULT SetMediaTypeSizeAndRate(IMFMediaType* type, const LiveAvcConfig& config)
        {
            HRESULT hr = MFSetAttributeSize(type, MF_MT_FRAME_SIZE, config.Width, config.Height);
            if (FAILED(hr)) { return hr; }
            hr = MFSetAttributeRatio(type, MF_MT_FRAME_RATE, config.FrameRateNum, config.FrameRateDen);
            if (FAILED(hr)) { return hr; }
            return MFSetAttributeRatio(type, MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
        }
    }

    LiveAvcEncoder::~LiveAvcEncoder()
    {
        End();
    }

    HRESULT LiveAvcEncoder::Begin(const LiveAvcConfig& config, AvcAccessUnitCallback onAccessUnit)
    {
        m_LastFailureStage = nullptr;
        m_EncoderName.clear();
        m_HardwareUrlPresent = false;
        m_SliceControlApplied = false;
        if (m_Encoder || m_MfStarted) { return MF_E_INVALIDREQUEST; }
        if (!onAccessUnit || config.Width < 16 || config.Height < 16 ||
            (config.Width & 1) || (config.Height & 1) || config.FrameRateNum == 0 ||
            config.FrameRateDen == 0 || config.Bitrate == 0 || config.KeyFrameSpacing == 0)
        {
            return E_INVALIDARG;
        }

        const uint64_t pixels = static_cast<uint64_t>(config.Width) * config.Height;
        const uint64_t inputBytes = pixels + pixels / 2;
        if (inputBytes > (std::numeric_limits<DWORD>::max)()) { return E_INVALIDARG; }

        m_Config = config;
        m_OnAccessUnit = std::move(onAccessUnit);
        m_InputSize = static_cast<size_t>(inputBytes);
        m_MaxAccessUnitSize = static_cast<size_t>((std::min)(
            (std::max)(pixels * 4, 1024ull * 1024ull),
            static_cast<uint64_t>(kMaximumAccessUnitBytes)));
        m_FramesSubmitted = m_AccessUnitsEmitted = m_IdrFramesEmitted = 0;
        m_SpsUnitsEmitted = m_PpsUnitsEmitted = 0;

        HRESULT hr = MFStartup(MF_VERSION);
        if (FAILED(hr)) { return FailBegin("MFStartup", hr); }
        m_MfStarted = true;

        MFT_REGISTER_TYPE_INFO outputInfo{ MFMediaType_Video, MFVideoFormat_H264 };
        IMFActivate** activations = nullptr;
        UINT32 activationCount = 0;
        hr = MFTEnumEx(MFT_CATEGORY_VIDEO_ENCODER,
            MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
            nullptr, &outputInfo, &activations, &activationCount);
        if (FAILED(hr)) { return FailBegin("MFTEnumEx", hr); }
        if (activationCount == 0)
        {
            CoTaskMemFree(activations);
            Reset();
            return MF_E_TOPO_CODEC_NOT_FOUND;
        }

        wchar_t* activationName = nullptr;
        UINT32 activationNameLength = 0;
        if (SUCCEEDED(activations[0]->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute,
            &activationName, &activationNameLength)))
        {
            m_EncoderName.assign(activationName, activationNameLength);
            CoTaskMemFree(activationName);
        }
        UINT32 activationHardwareUrlLength = 0;
        m_HardwareUrlPresent = SUCCEEDED(activations[0]->GetStringLength(
            MFT_ENUM_HARDWARE_URL_Attribute, &activationHardwareUrlLength)) && activationHardwareUrlLength > 0;

        hr = activations[0]->ActivateObject(IID_PPV_ARGS(&m_Encoder));
        for (UINT32 i = 0; i < activationCount; ++i) { activations[i]->Release(); }
        CoTaskMemFree(activations);
        if (FAILED(hr)) { return FailBegin("ActivateObject", hr); }

        ComPtr<IMFAttributes> attributes;
        if (SUCCEEDED(m_Encoder->GetAttributes(&attributes)))
        {
            attributes->SetUINT32(MF_LOW_LATENCY, TRUE);
            wchar_t* encoderName = nullptr;
            UINT32 encoderNameLength = 0;
            if (SUCCEEDED(attributes->GetAllocatedString(MFT_FRIENDLY_NAME_Attribute,
                &encoderName, &encoderNameLength)))
            {
                m_EncoderName.assign(encoderName, encoderNameLength);
                CoTaskMemFree(encoderName);
            }
            UINT32 hardwareUrlLength = 0;
            m_HardwareUrlPresent = SUCCEEDED(attributes->GetStringLength(
                MFT_ENUM_HARDWARE_URL_Attribute, &hardwareUrlLength)) && hardwareUrlLength > 0;
        }

        DWORD inputId = 0, outputId = 0;
        hr = m_Encoder->GetStreamIDs(1, &inputId, 1, &outputId);
        if (hr == E_NOTIMPL)
        {
            inputId = outputId = 0;
            hr = S_OK;
        }
        if (FAILED(hr)) { return FailBegin("GetStreamIDs", hr); }
        m_InputStreamId = inputId;
        m_OutputStreamId = outputId;

        // When nonzero, request a slice generation mode (slices per frame / MB
        // rows). Applied before SetOutputType, because the MFT locks its slicing
        // strategy once the types are negotiated.
        if (config.SliceGenerationMode != 0)
        {
            ComPtr<ICodecAPI> generationCodecApi;
            if (SUCCEEDED(m_Encoder.As(&generationCodecApi)))
            {
                VARIANT generationValue{};
                generationValue.vt = VT_UI4;
                generationValue.ulVal = config.SliceGenerationMode;
                const HRESULT generationHr = generationCodecApi->SetValue(
                    &CODECAPI_AVEncSliceGenerationMode, &generationValue);
                m_SliceGenerationApplied = SUCCEEDED(generationHr);
            }
        }

        // Explicit slice-control mode/size in the encoder's own units.
        if (config.SliceControlMode != 0 && config.SliceControlSize != 0)
        {
            ComPtr<ICodecAPI> explicitSliceApi;
            if (SUCCEEDED(m_Encoder.As(&explicitSliceApi)))
            {
                VARIANT explicitMode{};
                explicitMode.vt = VT_UI4;
                explicitMode.ulVal = config.SliceControlMode;
                VARIANT explicitSize{};
                explicitSize.vt = VT_UI4;
                explicitSize.ulVal = config.SliceControlSize;
                const HRESULT explicitModeHr =
                    explicitSliceApi->SetValue(&CODECAPI_AVEncSliceControlMode, &explicitMode);
                const HRESULT explicitSizeHr =
                    explicitSliceApi->SetValue(&CODECAPI_AVEncSliceControlSize, &explicitSize);
                m_SliceControlApplied =
                    SUCCEEDED(explicitModeHr) && SUCCEEDED(explicitSizeHr);
            }
        }

        // Request a slice budget before the types are negotiated: the Microsoft
        // H.264 MFT ignores CODECAPI_AVEncSliceControl* once SetOutputType has
        // been called, and then silently emits a fixed 10 slices per frame. The
        // iPad's VideoPacketBuffer accepts at most 8 slices per frame
        // (`cmpl $0x8` -> "Too many slices"), so the request has to land early.
        if (config.MaxSliceBytes != 0)
        {
            ComPtr<ICodecAPI> sliceCodecApi;
            if (SUCCEEDED(m_Encoder.As(&sliceCodecApi)))
            {
                VARIANT modeValue{};
                modeValue.vt = VT_UI4;
                modeValue.ulVal = 1; // CODECAPI_AVEncSliceControlMode: bits per slice
                VARIANT sizeValue{};
                sizeValue.vt = VT_UI4;
                sizeValue.ulVal = static_cast<ULONG>(config.MaxSliceBytes) * 8u;
                const HRESULT modeHr =
                    sliceCodecApi->SetValue(&CODECAPI_AVEncSliceControlMode, &modeValue);
                const HRESULT sizeHr =
                    sliceCodecApi->SetValue(&CODECAPI_AVEncSliceControlSize, &sizeValue);
                m_SliceControlApplied = SUCCEEDED(modeHr) && SUCCEEDED(sizeHr);
            }
        }

        // B-frame count. The MFT's default (0) makes it emit
        // pic_order_cnt_type 2 + CAVLC + one reference frame; the live Mac
        // reference stream is pic_order_cnt_type 0 + CABAC + multiple
        // references. Requesting B-frames switches the MFT to that mode, which
        // Apple's hardware decoder is known to accept.
        if (config.BFrameCount != 0)
        {
            ComPtr<ICodecAPI> bframeApi;
            if (SUCCEEDED(m_Encoder.As(&bframeApi)))
            {
                VARIANT bframeValue{};
                bframeValue.vt = VT_UI4;
                bframeValue.ulVal = config.BFrameCount;
                m_BFrameApplied = SUCCEEDED(bframeApi->SetValue(
                    &CODECAPI_AVEncMPVDefaultBPictureCount, &bframeValue));
            }
        }

        // CABAC. The MFT defaults to CAVLC even in High profile, while the live
        // Mac reference stream is CABAC; the AVC answer advertises CABAC and the
        // iPad's hardware decoder is created from it, so match the reference.
        if (config.CabacEnabled)
        {
            ComPtr<ICodecAPI> cabacApi;
            if (SUCCEEDED(m_Encoder.As(&cabacApi)))
            {
                VARIANT cabacValue{};
                cabacValue.vt = VT_BOOL;
                cabacValue.boolVal = VARIANT_TRUE;
                m_CabacApplied = SUCCEEDED(cabacApi->SetValue(
                    &CODECAPI_AVEncH264CABACEnable, &cabacValue));
            }
        }

        ComPtr<IMFMediaType> outputType;
        hr = MFCreateMediaType(&outputType);
        if (FAILED(hr)) { return FailBegin("CreateOutputType", hr); }
        hr = outputType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (FAILED(hr)) { return FailBegin("OutputMajorType", hr); }
        hr = outputType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
        if (FAILED(hr)) { return FailBegin("OutputSubtype", hr); }
        hr = outputType->SetUINT32(MF_MT_AVG_BITRATE, config.Bitrate);
        if (FAILED(hr)) { return FailBegin("OutputBitrate", hr); }
        hr = outputType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (FAILED(hr)) { return FailBegin("OutputInterlace", hr); }
        hr = outputType->SetUINT32(MF_MT_MAX_KEYFRAME_SPACING, config.KeyFrameSpacing);
        if (FAILED(hr)) { return FailBegin("OutputKeyframeSpacing", hr); }
        if (config.H264Profile != 0)
        {
            // Match the live Mac reference encoder (avcC profile_idc 0x64,
            // High). MF_MT_MPEG2_PROFILE carries eAVEncH264VProfile for the
            // H.264 MFTs.
            hr = outputType->SetUINT32(MF_MT_MPEG2_PROFILE, config.H264Profile);
            if (FAILED(hr)) { return FailBegin("OutputProfile", hr); }
            m_ProfileApplied = true;
        }
        hr = SetMediaTypeSizeAndRate(outputType.Get(), config);
        if (FAILED(hr)) { return FailBegin("OutputFrameAttributes", hr); }
        hr = m_Encoder->SetOutputType(m_OutputStreamId, outputType.Get(), 0);
        if (FAILED(hr)) { return FailBegin("SetOutputType", hr); }

        ComPtr<IMFMediaType> inputType;
        hr = MFCreateMediaType(&inputType);
        if (FAILED(hr)) { return FailBegin("CreateInputType", hr); }
        hr = inputType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (FAILED(hr)) { return FailBegin("InputMajorType", hr); }
        hr = inputType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12);
        if (FAILED(hr)) { return FailBegin("InputSubtype", hr); }
        hr = inputType->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (FAILED(hr)) { return FailBegin("InputInterlace", hr); }
        hr = inputType->SetUINT32(MF_MT_DEFAULT_STRIDE, config.Width);
        if (FAILED(hr)) { return FailBegin("InputStride", hr); }
        hr = inputType->SetUINT32(MF_MT_SAMPLE_SIZE, static_cast<UINT32>(inputBytes));
        if (FAILED(hr)) { return FailBegin("InputSampleSize", hr); }
        hr = SetMediaTypeSizeAndRate(inputType.Get(), config);
        if (FAILED(hr)) { return FailBegin("InputFrameAttributes", hr); }
        hr = m_Encoder->SetInputType(m_InputStreamId, inputType.Get(), 0);
        if (FAILED(hr)) { return FailBegin("SetInputType", hr); }

        MFT_OUTPUT_STREAM_INFO streamInfo{};
        hr = m_Encoder->GetOutputStreamInfo(m_OutputStreamId, &streamInfo);
        if (FAILED(hr)) { return FailBegin("GetOutputStreamInfo", hr); }
        m_OutputProvidesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;

        hr = m_Encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        if (FAILED(hr)) { return FailBegin("BeginStreaming", hr); }
        hr = m_Encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        if (FAILED(hr)) { return FailBegin("StartOfStream", hr); }

        // Capture the negotiated SPS/PPS sequence header so EmitSample can
        // guarantee in-band parameter sets in front of every IDR. Some H.264
        // MFT configurations deliver parameter sets only out-of-band (here),
        // which leaves a network decoder unable to start (black frame).
        m_SequenceHeader.clear();
        ComPtr<IMFMediaType> currentOutput;
        if (SUCCEEDED(m_Encoder->GetOutputCurrentType(m_OutputStreamId, &currentOutput)) &&
            currentOutput)
        {
            UINT32 seqLen = 0;
            if (SUCCEEDED(currentOutput->GetBlobSize(MF_MT_MPEG_SEQUENCE_HEADER, &seqLen)) &&
                seqLen > 0 && seqLen <= m_MaxAccessUnitSize)
            {
                std::vector<uint8_t> rawSeq(seqLen);
                UINT32 copied = 0;
                if (SUCCEEDED(currentOutput->GetBlob(MF_MT_MPEG_SEQUENCE_HEADER,
                        rawSeq.data(), seqLen, &copied)) && copied == seqLen &&
                    FAILED(NormalizeAccessUnit(rawSeq.data(), rawSeq.size(),
                        m_MaxAccessUnitSize, m_SequenceHeader)))
                {
                    m_SequenceHeader.clear();
                }
            }
        }
        return S_OK;
    }

    HRESULT LiveAvcEncoder::Begin(const LiveAvcConfig& config, ID3D11Device* device,
                                  AvcAccessUnitCallback onAccessUnit)
    {
        if (!device) { return E_INVALIDARG; }
        HRESULT hr = Begin(config, std::move(onAccessUnit));
        if (FAILED(hr)) { return hr; }
        m_LastFailureStage = nullptr;
        m_D3DDevice = device;

        auto initializeCpuBgraReadback = [&]() -> HRESULT
        {
            m_VideoContext.Reset();
            m_VideoProcessor.Reset();
            m_VideoProcessorEnumerator.Reset();
            m_VideoDevice.Reset();
            m_Nv12OutputView.Reset();
            m_Nv12Texture.Reset();
            m_Nv12Staging.Reset();

            D3D11_TEXTURE2D_DESC bgraDesc{};
            bgraDesc.Width = config.Width;
            bgraDesc.Height = config.Height;
            bgraDesc.MipLevels = 1;
            bgraDesc.ArraySize = 1;
            bgraDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bgraDesc.SampleDesc.Count = 1;
            bgraDesc.Usage = D3D11_USAGE_STAGING;
            bgraDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            const HRESULT cpuHr = device->CreateTexture2D(&bgraDesc, nullptr, &m_BgraStaging);
            if (FAILED(cpuHr)) return FailBegin("CreateBgraCpuReadback", cpuHr);
            try { m_Nv12Scratch.resize(m_InputSize); }
            catch (...) { return FailBegin("AllocateCpuNv12Frame", E_OUTOFMEMORY); }
            m_UseCpuBgraConversion = true;
            m_LastFailureStage = nullptr;
            return S_OK;
        };

        if (config.ForceCpuBgraConversion)
            return initializeCpuBgraReadback();

        hr = device->QueryInterface(IID_PPV_ARGS(&m_VideoDevice));
        if (FAILED(hr)) return initializeCpuBgraReadback();
        ComPtr<ID3D11DeviceContext> immediate;
        device->GetImmediateContext(&immediate);
        if (!immediate) { return FailBegin("GetImmediateContext", E_NOINTERFACE); }
        hr = immediate.As(&m_VideoContext);
        if (FAILED(hr)) return initializeCpuBgraReadback();

        D3D11_VIDEO_PROCESSOR_CONTENT_DESC content{};
        content.InputFrameFormat = D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE;
        content.InputFrameRate = { config.FrameRateNum, config.FrameRateDen };
        content.InputWidth = config.Width;
        content.InputHeight = config.Height;
        content.OutputFrameRate = { config.FrameRateNum, config.FrameRateDen };
        content.OutputWidth = config.Width;
        content.OutputHeight = config.Height;
        content.Usage = D3D11_VIDEO_USAGE_PLAYBACK_NORMAL;
        hr = m_VideoDevice->CreateVideoProcessorEnumerator(&content, &m_VideoProcessorEnumerator);
        if (FAILED(hr)) return initializeCpuBgraReadback();
        UINT inputSupport = 0, outputSupport = 0;
        hr = m_VideoProcessorEnumerator->CheckVideoProcessorFormat(DXGI_FORMAT_B8G8R8A8_UNORM, &inputSupport);
        if (FAILED(hr) || !(inputSupport & D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_INPUT))
            return initializeCpuBgraReadback();
        hr = m_VideoProcessorEnumerator->CheckVideoProcessorFormat(DXGI_FORMAT_NV12, &outputSupport);
        if (FAILED(hr) || !(outputSupport & D3D11_VIDEO_PROCESSOR_FORMAT_SUPPORT_OUTPUT))
            return initializeCpuBgraReadback();
        hr = m_VideoDevice->CreateVideoProcessor(m_VideoProcessorEnumerator.Get(), 0, &m_VideoProcessor);
        if (FAILED(hr)) return initializeCpuBgraReadback();

        D3D11_TEXTURE2D_DESC textureDesc{};
        textureDesc.Width = config.Width;
        textureDesc.Height = config.Height;
        textureDesc.MipLevels = 1;
        textureDesc.ArraySize = 1;
        textureDesc.Format = DXGI_FORMAT_NV12;
        textureDesc.SampleDesc.Count = 1;
        textureDesc.Usage = D3D11_USAGE_DEFAULT;
        textureDesc.BindFlags = D3D11_BIND_RENDER_TARGET;
        hr = device->CreateTexture2D(&textureDesc, nullptr, &m_Nv12Texture);
        if (FAILED(hr)) return initializeCpuBgraReadback();

        D3D11_VIDEO_PROCESSOR_OUTPUT_VIEW_DESC outputViewDesc{};
        outputViewDesc.ViewDimension = D3D11_VPOV_DIMENSION_TEXTURE2D;
        outputViewDesc.Texture2D.MipSlice = 0;
        hr = m_VideoDevice->CreateVideoProcessorOutputView(m_Nv12Texture.Get(),
            m_VideoProcessorEnumerator.Get(), &outputViewDesc, &m_Nv12OutputView);
        if (FAILED(hr)) return initializeCpuBgraReadback();

        textureDesc.Usage = D3D11_USAGE_STAGING;
        textureDesc.BindFlags = 0;
        textureDesc.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        hr = device->CreateTexture2D(&textureDesc, nullptr, &m_Nv12Staging);
        if (FAILED(hr)) return initializeCpuBgraReadback();
        try { m_Nv12Scratch.resize(m_InputSize); }
        catch (...) { return FailBegin("AllocateNv12Scratch", E_OUTOFMEMORY); }
        return S_OK;
    }

    HRESULT LiveAvcEncoder::FailBegin(const char* stage, HRESULT error)
    {
        m_LastFailureStage = stage;
        Reset();
        return error;
    }

    HRESULT LiveAvcEncoder::EncodeNv12(const uint8_t* nv12, size_t nv12Size, LONGLONG timeHns)
    {
        if (!m_Encoder) { return MF_E_NOT_INITIALIZED; }
        if (!nv12 || nv12Size != m_InputSize || timeHns < 0) { return E_INVALIDARG; }

        ComPtr<IMFMediaBuffer> buffer;
        HRESULT hr = MFCreateMemoryBuffer(static_cast<DWORD>(nv12Size), &buffer);
        if (FAILED(hr)) { return hr; }
        BYTE* destination = nullptr;
        hr = buffer->Lock(&destination, nullptr, nullptr);
        if (FAILED(hr)) { return hr; }
        std::memcpy(destination, nv12, nv12Size);
        const HRESULT unlockHr = buffer->Unlock();
        if (FAILED(unlockHr)) { return unlockHr; }
        hr = buffer->SetCurrentLength(static_cast<DWORD>(nv12Size));
        if (FAILED(hr)) { return hr; }

        ComPtr<IMFSample> sample;
        hr = MFCreateSample(&sample);
        if (FAILED(hr)) { return hr; }
        hr = sample->AddBuffer(buffer.Get());
        if (FAILED(hr)) { return hr; }
        hr = sample->SetSampleTime(timeHns);
        if (FAILED(hr)) { return hr; }
        const LONGLONG duration = 10000000ll * m_Config.FrameRateDen / m_Config.FrameRateNum;
        hr = sample->SetSampleDuration(duration);
        if (FAILED(hr)) { return hr; }

        const bool scheduledKeyFrame = (m_FramesSubmitted % m_Config.KeyFrameSpacing) == 0;
        if (scheduledKeyFrame)
        {
            // The MFT may still have a pending output sample. Drain it before
            // arming the one-shot CODECAPI request so a rejected ProcessInput
            // cannot consume the request for a frame it did not accept.
            hr = DrainOutput();
            if (FAILED(hr)) { return hr; }
            hr = ForceKeyFrame();
            if (FAILED(hr)) { return hr; }
        }

        hr = m_Encoder->ProcessInput(m_InputStreamId, sample.Get(), 0);
        if (hr == MF_E_NOTACCEPTING)
        {
            hr = DrainOutput();
            if (FAILED(hr)) { return hr; }
            if (scheduledKeyFrame)
            {
                // Re-arm after the rejected call; CODECAPI applies to the next
                // ProcessInput frame and some MFTs consume that request early.
                hr = ForceKeyFrame();
                if (FAILED(hr)) { return hr; }
            }
            hr = m_Encoder->ProcessInput(m_InputStreamId, sample.Get(), 0);
        }
        if (FAILED(hr)) { return hr; }
        ++m_FramesSubmitted;
        return DrainOutput();
    }

    HRESULT LiveAvcEncoder::EncodeBgraTexture(ID3D11Texture2D* bgraTexture, LONGLONG timeHns)
    {
        if (!m_D3DDevice || (!m_UseCpuBgraConversion &&
            (!m_VideoDevice || !m_VideoContext || !m_VideoProcessor || !m_Nv12Texture || !m_Nv12Staging)) ||
            (m_UseCpuBgraConversion && !m_BgraStaging))
        { return MF_E_NOT_INITIALIZED; }
        if (!bgraTexture || timeHns < 0) { return E_INVALIDARG; }
        D3D11_TEXTURE2D_DESC sourceDesc{};
        bgraTexture->GetDesc(&sourceDesc);
        if (sourceDesc.Width != m_Config.Width || sourceDesc.Height != m_Config.Height ||
            sourceDesc.Format != DXGI_FORMAT_B8G8R8A8_UNORM || sourceDesc.SampleDesc.Count != 1)
        { return MF_E_INVALIDMEDIATYPE; }

        ComPtr<ID3D11Device> sourceDevice;
        bgraTexture->GetDevice(&sourceDevice);
        if (sourceDevice.Get() != m_D3DDevice.Get()) return E_INVALIDARG;

        if (m_UseCpuBgraConversion)
        {
            ComPtr<ID3D11DeviceContext> immediate;
            m_D3DDevice->GetImmediateContext(&immediate);
            if (!immediate) return E_NOINTERFACE;
            immediate->CopySubresourceRegion(m_BgraStaging.Get(), 0, 0, 0, 0,
                bgraTexture, 0, nullptr);
            D3D11_MAPPED_SUBRESOURCE mapped{};
            HRESULT cpuHr = immediate->Map(m_BgraStaging.Get(), 0, D3D11_MAP_READ, 0, &mapped);
            if (FAILED(cpuHr)) return cpuHr;
            cpuHr = ConvertBgraToNv12(static_cast<const uint8_t*>(mapped.pData),
                mapped.RowPitch, m_Config.Width, m_Config.Height,
                m_Nv12Scratch.data(), m_Nv12Scratch.size());
            immediate->Unmap(m_BgraStaging.Get(), 0);
            if (FAILED(cpuHr)) return cpuHr;
            return EncodeNv12(m_Nv12Scratch.data(), m_Nv12Scratch.size(), timeHns);
        }

        D3D11_VIDEO_PROCESSOR_INPUT_VIEW_DESC inputViewDesc{};
        inputViewDesc.ViewDimension = D3D11_VPIV_DIMENSION_TEXTURE2D;
        inputViewDesc.Texture2D.MipSlice = 0;
        inputViewDesc.Texture2D.ArraySlice = 0;
        ComPtr<ID3D11VideoProcessorInputView> inputView;
        HRESULT hr = m_VideoDevice->CreateVideoProcessorInputView(bgraTexture,
            m_VideoProcessorEnumerator.Get(), &inputViewDesc, &inputView);
        if (FAILED(hr)) { return hr; }

        const RECT frameRect{ 0, 0, static_cast<LONG>(m_Config.Width), static_cast<LONG>(m_Config.Height) };
        m_VideoContext->VideoProcessorSetStreamFrameFormat(m_VideoProcessor.Get(), 0,
            D3D11_VIDEO_FRAME_FORMAT_PROGRESSIVE);
        m_VideoContext->VideoProcessorSetStreamSourceRect(m_VideoProcessor.Get(), 0, TRUE, &frameRect);
        m_VideoContext->VideoProcessorSetStreamDestRect(m_VideoProcessor.Get(), 0, TRUE, &frameRect);
        m_VideoContext->VideoProcessorSetOutputTargetRect(m_VideoProcessor.Get(), TRUE, &frameRect);

        D3D11_VIDEO_PROCESSOR_STREAM stream{};
        stream.Enable = TRUE;
        stream.pInputSurface = inputView.Get();
        hr = m_VideoContext->VideoProcessorBlt(m_VideoProcessor.Get(), m_Nv12OutputView.Get(), 0, 1, &stream);
        if (FAILED(hr)) { return hr; }

        ComPtr<ID3D11DeviceContext> immediate;
        m_D3DDevice->GetImmediateContext(&immediate);
        immediate->CopyResource(m_Nv12Staging.Get(), m_Nv12Texture.Get());
        D3D11_MAPPED_SUBRESOURCE mapped{};
        hr = immediate->Map(m_Nv12Staging.Get(), 0, D3D11_MAP_READ, 0, &mapped);
        if (FAILED(hr)) { return hr; }
        const size_t yBytes = static_cast<size_t>(m_Config.Width) * m_Config.Height;
        auto* output = m_Nv12Scratch.data();
        auto* source = static_cast<const uint8_t*>(mapped.pData);
        for (UINT row = 0; row < m_Config.Height; ++row)
        {
            std::memcpy(output + static_cast<size_t>(row) * m_Config.Width,
                source + static_cast<size_t>(row) * mapped.RowPitch, m_Config.Width);
        }
        const size_t chromaBase = static_cast<size_t>(mapped.RowPitch) * m_Config.Height;
        for (UINT row = 0; row < m_Config.Height / 2; ++row)
        {
            std::memcpy(output + yBytes + static_cast<size_t>(row) * m_Config.Width,
                source + chromaBase + static_cast<size_t>(row) * mapped.RowPitch, m_Config.Width);
        }
        immediate->Unmap(m_Nv12Staging.Get(), 0);
        return EncodeNv12(m_Nv12Scratch.data(), m_Nv12Scratch.size(), timeHns);
    }

    HRESULT LiveAvcEncoder::DrainOutput()
    {
        if (!m_Encoder) { return MF_E_NOT_INITIALIZED; }
        for (UINT count = 0; count < kMaximumDrainOutputs; ++count)
        {
            MFT_OUTPUT_STREAM_INFO streamInfo{};
            HRESULT hr = m_Encoder->GetOutputStreamInfo(m_OutputStreamId, &streamInfo);
            if (FAILED(hr)) { return hr; }

            ComPtr<IMFSample> suppliedSample;
            if (!m_OutputProvidesSamples)
            {
                const size_t fallbackCapacity = (std::max)(m_MaxAccessUnitSize, static_cast<size_t>(1024 * 1024));
                const size_t requested = streamInfo.cbSize ? streamInfo.cbSize : fallbackCapacity;
                if (requested == 0 || requested > (std::numeric_limits<DWORD>::max)()) { return E_INVALIDARG; }
                ComPtr<IMFMediaBuffer> outputBuffer;
                hr = MFCreateMemoryBuffer(static_cast<DWORD>(requested), &outputBuffer);
                if (FAILED(hr)) { return hr; }
                hr = MFCreateSample(&suppliedSample);
                if (FAILED(hr)) { return hr; }
                hr = suppliedSample->AddBuffer(outputBuffer.Get());
                if (FAILED(hr)) { return hr; }
            }

            MFT_OUTPUT_DATA_BUFFER output{};
            output.dwStreamID = m_OutputStreamId;
            output.pSample = suppliedSample.Get();
            DWORD status = 0;
            hr = m_Encoder->ProcessOutput(0, 1, &output, &status);
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT)
            {
                if (output.pEvents) { output.pEvents->Release(); }
                if (output.pSample && output.pSample != suppliedSample.Get()) { output.pSample->Release(); }
                return S_OK;
            }
            if (hr == MF_E_TRANSFORM_STREAM_CHANGE)
            {
                if (output.pEvents) { output.pEvents->Release(); }
                if (output.pSample && output.pSample != suppliedSample.Get()) { output.pSample->Release(); }
                bool accepted = false;
                for (DWORD typeIndex = 0; typeIndex < 32; ++typeIndex)
                {
                    ComPtr<IMFMediaType> candidate;
                    HRESULT typeHr = m_Encoder->GetOutputAvailableType(m_OutputStreamId, typeIndex, &candidate);
                    if (typeHr == MF_E_NO_MORE_TYPES) { break; }
                    if (FAILED(typeHr)) { return typeHr; }
                    GUID subtype{};
                    if (FAILED(candidate->GetGUID(MF_MT_SUBTYPE, &subtype)) || subtype != MFVideoFormat_H264) { continue; }
                    typeHr = m_Encoder->SetOutputType(m_OutputStreamId, candidate.Get(), 0);
                    if (SUCCEEDED(typeHr)) { accepted = true; break; }
                }
                if (!accepted) { return MF_E_INVALIDMEDIATYPE; }
                continue;
            }
            if (FAILED(hr))
            {
                if (output.pEvents) { output.pEvents->Release(); }
                if (output.pSample && output.pSample != suppliedSample.Get()) { output.pSample->Release(); }
                return hr;
            }

            ComPtr<IMFSample> produced;
            if (output.pSample == suppliedSample.Get())
            {
                produced = suppliedSample;
            }
            else if (output.pSample)
            {
                produced.Attach(output.pSample);
            }
            if (output.pEvents) { output.pEvents->Release(); }
            if (!produced) { return MF_E_TRANSFORM_NEED_MORE_INPUT; }
            hr = EmitSample(produced.Get());
            if (FAILED(hr)) { return hr; }
        }
        return MF_E_TRANSFORM_STREAM_CHANGE;
    }

    HRESULT LiveAvcEncoder::EmitSample(IMFSample* sample)
    {
        if (!sample || !m_OnAccessUnit) { return E_INVALIDARG; }
        LONGLONG timeHns = 0;
        HRESULT hr = sample->GetSampleTime(&timeHns);
        if (FAILED(hr) || timeHns < 0) { return FAILED(hr) ? hr : E_INVALIDARG; }

        ComPtr<IMFMediaBuffer> buffer;
        hr = sample->ConvertToContiguousBuffer(&buffer);
        if (FAILED(hr)) { return hr; }
        BYTE* data = nullptr;
        DWORD length = 0;
        hr = buffer->Lock(&data, nullptr, &length);
        if (FAILED(hr)) { return hr; }
        hr = NormalizeAccessUnit(data, length, m_MaxAccessUnitSize, m_AnnexB);
        const HRESULT unlockHr = buffer->Unlock();
        if (FAILED(hr)) { return hr; }
        if (FAILED(unlockHr)) { return unlockHr; }

        bool isIdr = false;
        UINT64 spsCount = 0, ppsCount = 0;
        CountNalTypes(m_AnnexB.data(), m_AnnexB.size(), isIdr, spsCount, ppsCount);

        // Guarantee SPS/PPS precede every IDR. When the MFT delivers an IDR with
        // no in-band parameter sets, prepend the captured sequence header so the
        // remote decoder can initialize from this access unit alone.
        const uint8_t* auData = m_AnnexB.data();
        size_t auSize = m_AnnexB.size();
        if (isIdr && spsCount == 0 && !m_SequenceHeader.empty())
        {
            m_AnnexBWithHeader.clear();
            m_AnnexBWithHeader.reserve(m_SequenceHeader.size() + m_AnnexB.size());
            m_AnnexBWithHeader.insert(m_AnnexBWithHeader.end(),
                m_SequenceHeader.begin(), m_SequenceHeader.end());
            m_AnnexBWithHeader.insert(m_AnnexBWithHeader.end(),
                m_AnnexB.begin(), m_AnnexB.end());
            auData = m_AnnexBWithHeader.data();
            auSize = m_AnnexBWithHeader.size();
            bool headerIdr = false;
            UINT64 headerSps = 0, headerPps = 0;
            CountNalTypes(m_SequenceHeader.data(), m_SequenceHeader.size(),
                headerIdr, headerSps, headerPps);
            spsCount += headerSps;
            ppsCount += headerPps;
        }

        hr = m_OnAccessUnit(auData, auSize, isIdr, timeHns);
        if (FAILED(hr)) { return hr; }
        ++m_AccessUnitsEmitted;
        m_IdrFramesEmitted += isIdr;
        m_SpsUnitsEmitted += spsCount;
        m_PpsUnitsEmitted += ppsCount;
        return S_OK;
    }

    HRESULT LiveAvcEncoder::ForceKeyFrame()
    {
        if (!m_Encoder) { return MF_E_NOT_INITIALIZED; }
        ComPtr<ICodecAPI> codecApi;
        HRESULT hr = m_Encoder.As(&codecApi);
        if (FAILED(hr)) { return hr; }
        VARIANT value{};
        value.vt = VT_UI4;
        value.ulVal = 1;
        return codecApi->SetValue(&CODECAPI_AVEncVideoForceKeyFrame, &value);
    }

    HRESULT LiveAvcEncoder::SetBitrate(UINT bitsPerSecond)
    {
        if (!m_Encoder) { return MF_E_NOT_INITIALIZED; }
        if (bitsPerSecond == 0) { return E_INVALIDARG; }
        ComPtr<ICodecAPI> codecApi;
        HRESULT hr = m_Encoder.As(&codecApi);
        if (FAILED(hr)) { return hr; }
        VARIANT value{};
        value.vt = VT_UI4;
        value.ulVal = bitsPerSecond;
        return codecApi->SetValue(&CODECAPI_AVEncCommonMeanBitRate, &value);
    }

    void LiveAvcEncoder::Reset()
    {
        m_Encoder.Reset();
        m_BgraStaging.Reset();
        m_Nv12Staging.Reset();
        m_Nv12OutputView.Reset();
        m_Nv12Texture.Reset();
        m_VideoProcessor.Reset();
        m_VideoProcessorEnumerator.Reset();
        m_VideoContext.Reset();
        m_VideoDevice.Reset();
        m_D3DDevice.Reset();
        m_Nv12Scratch.clear();
        m_SequenceHeader.clear();
        m_AnnexBWithHeader.clear();
        m_UseCpuBgraConversion = false;
        if (m_MfStarted)
        {
            MFShutdown();
            m_MfStarted = false;
        }
        m_OnAccessUnit = {};
        m_InputSize = 0;
        m_MaxAccessUnitSize = 0;
    }

    HRESULT LiveAvcEncoder::End()
    {
        if (!m_Encoder)
        {
            if (m_MfStarted) { MFShutdown(); m_MfStarted = false; }
            m_OnAccessUnit = {};
            return S_OK;
        }
        HRESULT result = m_Encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
        HRESULT hr = m_Encoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
        if (SUCCEEDED(result) && FAILED(hr)) { result = hr; }
        hr = DrainOutput();
        if (SUCCEEDED(result) && FAILED(hr)) { result = hr; }
        hr = m_Encoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        if (SUCCEEDED(result) && FAILED(hr)) { result = hr; }
        Reset();
        return result;
    }
}
