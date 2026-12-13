#include "LiveAvcDecoder.h"

#include <mfapi.h>
#include <mferror.h>
#include <algorithm>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

#pragma comment(lib, "mfplat.lib")
#pragma comment(lib, "mfuuid.lib")
#pragma comment(lib, "ole32.lib")

using Microsoft::WRL::ComPtr;

namespace OpenSidecar
{
    namespace
    {
        constexpr DWORD MaximumDrainOutputs = 256;

        HRESULT SetVideoTypeSizeAndRate(
            IMFMediaType* type,
            UINT width,
            UINT height,
            UINT frameRateNum,
            UINT frameRateDen)
        {
            HRESULT hr = MFSetAttributeSize(type, MF_MT_FRAME_SIZE, width, height);
            if (SUCCEEDED(hr)) hr = MFSetAttributeRatio(
                type, MF_MT_FRAME_RATE, frameRateNum, frameRateDen);
            if (SUCCEEDED(hr)) hr = MFSetAttributeRatio(
                type, MF_MT_PIXEL_ASPECT_RATIO, 1, 1);
            return hr;
        }
    }

    LiveAvcDecoder::~LiveAvcDecoder()
    {
        (void)End();
    }

    HRESULT LiveAvcDecoder::FailBegin(const char* stage, HRESULT error)
    {
        m_LastFailureStage = stage;
        Reset();
        return error;
    }

    HRESULT LiveAvcDecoder::Begin(
        const LiveAvcDecoderConfig& config,
        Nv12FrameCallback onFrame)
    {
        m_LastFailureStage = nullptr;
        m_DecoderName.clear();
        if (m_Initialized || m_MfStarted) return MF_E_INVALIDREQUEST;
        if (!onFrame || config.Width < 16 || config.Height < 16 ||
            config.Width > 16384 || config.Height > 16384 ||
            (config.Width & 1) || (config.Height & 1) ||
            !config.FrameRateNum || !config.FrameRateDen ||
            config.MaxAccessUnitBytes < 5 ||
            config.MaxAccessUnitBytes > 64u * 1024u * 1024u)
            return E_INVALIDARG;

        m_Config = config;
        m_OnFrame = std::move(onFrame);
        HRESULT hr = MFStartup(MF_VERSION);
        if (FAILED(hr)) return FailBegin("MFStartup", hr);
        m_MfStarted = true;

        MFT_REGISTER_TYPE_INFO inputInfo{ MFMediaType_Video, MFVideoFormat_H264 };
        IMFActivate** activations = nullptr;
        UINT32 activationCount = 0;
        hr = MFTEnumEx(MFT_CATEGORY_VIDEO_DECODER,
            MFT_ENUM_FLAG_SYNCMFT | MFT_ENUM_FLAG_LOCALMFT | MFT_ENUM_FLAG_SORTANDFILTER,
            &inputInfo, nullptr, &activations, &activationCount);
        if (FAILED(hr)) return FailBegin("MFTEnumEx", hr);
        if (!activationCount)
        {
            CoTaskMemFree(activations);
            return FailBegin("NoH264Decoder", MF_E_TOPO_CODEC_NOT_FOUND);
        }

        wchar_t* allocatedName = nullptr;
        UINT32 allocatedNameLength = 0;
        if (SUCCEEDED(activations[0]->GetAllocatedString(
                MFT_FRIENDLY_NAME_Attribute, &allocatedName, &allocatedNameLength)))
        {
            m_DecoderName.assign(allocatedName, allocatedNameLength);
            CoTaskMemFree(allocatedName);
        }
        hr = activations[0]->ActivateObject(IID_PPV_ARGS(&m_Decoder));
        for (UINT32 index = 0; index < activationCount; ++index)
            activations[index]->Release();
        CoTaskMemFree(activations);
        if (FAILED(hr)) return FailBegin("ActivateDecoder", hr);

        ComPtr<IMFAttributes> attributes;
        if (SUCCEEDED(m_Decoder->GetAttributes(&attributes)))
            (void)attributes->SetUINT32(MF_LOW_LATENCY, TRUE);

        DWORD inputIds[1]{}, outputIds[1]{};
        hr = m_Decoder->GetStreamIDs(1, inputIds, 1, outputIds);
        if (hr == E_NOTIMPL)
        {
            m_InputStreamId = m_OutputStreamId = 0;
            hr = S_OK;
        }
        else if (SUCCEEDED(hr))
        {
            m_InputStreamId = inputIds[0];
            m_OutputStreamId = outputIds[0];
        }
        if (FAILED(hr)) return FailBegin("GetStreamIDs", hr);

        ComPtr<IMFMediaType> inputType;
        hr = MFCreateMediaType(&inputType);
        if (SUCCEEDED(hr)) hr = inputType->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video);
        if (SUCCEEDED(hr)) hr = inputType->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264);
        if (SUCCEEDED(hr)) hr = inputType->SetUINT32(
            MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
        if (SUCCEEDED(hr)) hr = SetVideoTypeSizeAndRate(inputType.Get(),
            config.Width, config.Height, config.FrameRateNum, config.FrameRateDen);
        if (FAILED(hr)) return FailBegin("CreateInputType", hr);
        hr = m_Decoder->SetInputType(m_InputStreamId, inputType.Get(), 0);
        if (FAILED(hr)) return FailBegin("SetInputType", hr);

        hr = ConfigureOutputType();
        if (FAILED(hr)) return FailBegin("SetOutputType", hr);

        MFT_OUTPUT_STREAM_INFO streamInfo{};
        hr = m_Decoder->GetOutputStreamInfo(m_OutputStreamId, &streamInfo);
        if (FAILED(hr)) return FailBegin("GetOutputStreamInfo", hr);
        m_OutputProvidesSamples = (streamInfo.dwFlags & MFT_OUTPUT_STREAM_PROVIDES_SAMPLES) != 0;
        const uint64_t frameBytes = static_cast<uint64_t>(m_OutputStride) *
            m_OutputHeight * 3 / 2;
        if (!m_OutputWidth || !m_OutputHeight || !m_OutputStride ||
            frameBytes > (std::numeric_limits<DWORD>::max)())
            return FailBegin("OutputDimensions", MF_E_INVALIDMEDIATYPE);
        m_OutputBufferSize = (std::max)(streamInfo.cbSize, static_cast<DWORD>(frameBytes));
        try { m_FrameScratch.reserve(static_cast<size_t>(frameBytes)); }
        catch (...) { return FailBegin("AllocateFrameBuffer", E_OUTOFMEMORY); }

        hr = m_Decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
        if (SUCCEEDED(hr)) hr = m_Decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);
        if (FAILED(hr)) return FailBegin("StartStreaming", hr);
        m_FramesDecoded = 0;
        m_Initialized = true;
        return S_OK;
    }

    HRESULT LiveAvcDecoder::ConfigureOutputType()
    {
        for (DWORD index = 0; index < 64; ++index)
        {
            ComPtr<IMFMediaType> outputType;
            const HRESULT available = m_Decoder->GetOutputAvailableType(
                m_OutputStreamId, index, &outputType);
            if (available == MF_E_NO_MORE_TYPES) break;
            if (FAILED(available)) return available;
            GUID subtype{};
            if (FAILED(outputType->GetGUID(MF_MT_SUBTYPE, &subtype)) ||
                subtype != MFVideoFormat_NV12)
                continue;

            HRESULT hr = outputType->SetUINT32(
                MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive);
            if (SUCCEEDED(hr)) hr = m_Decoder->SetOutputType(
                m_OutputStreamId, outputType.Get(), 0);
            if (FAILED(hr)) continue;

            UINT32 width = 0, height = 0, strideValue = 0;
            hr = MFGetAttributeSize(outputType.Get(), MF_MT_FRAME_SIZE, &width, &height);
            if (FAILED(hr)) return hr;
            hr = outputType->GetUINT32(MF_MT_DEFAULT_STRIDE, &strideValue);
            LONG stride = SUCCEEDED(hr) ? static_cast<LONG>(strideValue)
                : static_cast<LONG>(width);
            if (stride <= 0) return MF_E_INVALIDMEDIATYPE;
            if (stride < static_cast<LONG>(width) || (height & 1) || (width & 1))
                return MF_E_INVALIDMEDIATYPE;
            m_OutputWidth = width;
            m_OutputHeight = height;
            m_OutputStride = static_cast<UINT>(stride);
            return S_OK;
        }
        return MF_E_INVALIDMEDIATYPE;
    }

    HRESULT LiveAvcDecoder::DecodeAccessUnit(
        const uint8_t* annexB,
        size_t size,
        LONGLONG timeHns)
    {
        if (!m_Initialized || !m_Decoder) return MF_E_NOT_INITIALIZED;
        if (!annexB || !size || size > m_Config.MaxAccessUnitBytes ||
            size > (std::numeric_limits<DWORD>::max)() || timeHns < 0)
            return E_INVALIDARG;

        ComPtr<IMFMediaBuffer> buffer;
        HRESULT hr = MFCreateMemoryBuffer(static_cast<DWORD>(size), &buffer);
        if (FAILED(hr)) return hr;
        BYTE* destination = nullptr;
        hr = buffer->Lock(&destination, nullptr, nullptr);
        if (FAILED(hr)) return hr;
        std::memcpy(destination, annexB, size);
        const HRESULT unlockHr = buffer->Unlock();
        if (FAILED(unlockHr)) return unlockHr;
        hr = buffer->SetCurrentLength(static_cast<DWORD>(size));
        if (FAILED(hr)) return hr;

        ComPtr<IMFSample> sample;
        hr = MFCreateSample(&sample);
        if (SUCCEEDED(hr)) hr = sample->AddBuffer(buffer.Get());
        if (SUCCEEDED(hr)) hr = sample->SetSampleTime(timeHns);
        const LONGLONG duration = 10000000ll * m_Config.FrameRateDen /
            m_Config.FrameRateNum;
        if (SUCCEEDED(hr)) hr = sample->SetSampleDuration(duration);
        if (FAILED(hr)) return hr;

        hr = m_Decoder->ProcessInput(m_InputStreamId, sample.Get(), 0);
        if (hr == MF_E_NOTACCEPTING)
        {
            hr = DrainOutput();
            if (FAILED(hr)) return hr;
            hr = m_Decoder->ProcessInput(m_InputStreamId, sample.Get(), 0);
        }
        if (FAILED(hr)) return hr;
        return DrainOutput();
    }

    HRESULT LiveAvcDecoder::DrainOutput()
    {
        for (DWORD count = 0; count < MaximumDrainOutputs; ++count)
        {
            ComPtr<IMFSample> suppliedSample;
            if (!m_OutputProvidesSamples)
            {
                ComPtr<IMFMediaBuffer> buffer;
                HRESULT hr = MFCreateMemoryBuffer(m_OutputBufferSize, &buffer);
                if (SUCCEEDED(hr)) hr = MFCreateSample(&suppliedSample);
                if (SUCCEEDED(hr)) hr = suppliedSample->AddBuffer(buffer.Get());
                if (FAILED(hr)) return hr;
            }

            MFT_OUTPUT_DATA_BUFFER output{};
            output.dwStreamID = m_OutputStreamId;
            output.pSample = suppliedSample.Get();
            DWORD status = 0;
            HRESULT hr = m_Decoder->ProcessOutput(0, 1, &output, &status);
            if (output.pEvents) output.pEvents->Release();
            if (hr == MF_E_TRANSFORM_NEED_MORE_INPUT) return S_OK;
            if (hr == MF_E_TRANSFORM_STREAM_CHANGE)
            {
                hr = ConfigureOutputType();
                if (FAILED(hr)) return hr;
                MFT_OUTPUT_STREAM_INFO streamInfo{};
                hr = m_Decoder->GetOutputStreamInfo(m_OutputStreamId, &streamInfo);
                if (FAILED(hr)) return hr;
                const uint64_t bytes = static_cast<uint64_t>(m_OutputStride) *
                    m_OutputHeight * 3 / 2;
                m_OutputBufferSize = (std::max)(streamInfo.cbSize,
                    static_cast<DWORD>(bytes));
                continue;
            }
            if (FAILED(hr)) return hr;

            ComPtr<IMFSample> outputSample;
            if (output.pSample == suppliedSample.Get()) outputSample = suppliedSample;
            else if (output.pSample) outputSample.Attach(output.pSample);
            if (!outputSample) return E_UNEXPECTED;
            hr = EmitSample(outputSample.Get());
            if (FAILED(hr)) return hr;
        }
        return MF_E_TRANSFORM_NEED_MORE_INPUT;
    }

    HRESULT LiveAvcDecoder::EmitSample(IMFSample* sample)
    {
        if (!sample || !m_OnFrame) return E_INVALIDARG;
        ComPtr<IMFMediaBuffer> buffer;
        HRESULT hr = sample->ConvertToContiguousBuffer(&buffer);
        if (FAILED(hr)) return hr;
        BYTE* source = nullptr;
        DWORD maximumLength = 0, currentLength = 0;
        hr = buffer->Lock(&source, &maximumLength, &currentLength);
        if (FAILED(hr)) return hr;

        const uint64_t yBytes = static_cast<uint64_t>(m_OutputStride) * m_OutputHeight;
        const uint64_t expectedBytes = yBytes + yBytes / 2;
        if (expectedBytes > currentLength)
        {
            (void)buffer->Unlock();
            return MF_E_BUFFERTOOSMALL;
        }
        try { m_FrameScratch.assign(source, source + static_cast<size_t>(expectedBytes)); }
        catch (const std::bad_alloc&)
        {
            (void)buffer->Unlock();
            return E_OUTOFMEMORY;
        }
        const HRESULT unlockHr = buffer->Unlock();
        if (FAILED(unlockHr)) return unlockHr;

        LONGLONG timeHns = 0;
        hr = sample->GetSampleTime(&timeHns);
        if (FAILED(hr)) return hr;
        try
        {
            hr = m_OnFrame(m_FrameScratch.data(), m_FrameScratch.size(),
                m_OutputWidth, m_OutputHeight, m_OutputStride, timeHns);
        }
        catch (const std::bad_alloc&)
        {
            hr = E_OUTOFMEMORY;
        }
        catch (...)
        {
            hr = E_FAIL;
        }
        if (SUCCEEDED(hr)) ++m_FramesDecoded;
        return hr;
    }

    HRESULT LiveAvcDecoder::Drain()
    {
        if (!m_Initialized || !m_Decoder) return MF_E_NOT_INITIALIZED;
        return DrainOutput();
    }

    HRESULT LiveAvcDecoder::End()
    {
        HRESULT hr = S_OK;
        if (m_Decoder && m_Initialized)
        {
            hr = m_Decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_OF_STREAM, 0);
            if (SUCCEEDED(hr)) hr = m_Decoder->ProcessMessage(MFT_MESSAGE_COMMAND_DRAIN, 0);
            if (SUCCEEDED(hr)) hr = DrainOutput();
            (void)m_Decoder->ProcessMessage(MFT_MESSAGE_NOTIFY_END_STREAMING, 0);
        }
        Reset();
        return hr;
    }

    void LiveAvcDecoder::Reset()
    {
        m_Decoder.Reset();
        m_OnFrame = {};
        m_FrameScratch.clear();
        m_InputStreamId = m_OutputStreamId = 0;
        m_OutputBufferSize = m_OutputWidth = m_OutputHeight = m_OutputStride = 0;
        m_FramesDecoded = 0;
        m_Initialized = false;
        if (m_MfStarted)
        {
            MFShutdown();
            m_MfStarted = false;
        }
    }
}
