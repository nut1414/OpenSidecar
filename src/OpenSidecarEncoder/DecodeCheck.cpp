// Offline validation of the real MP4 output, independent of capture timing.
#include <windows.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <wrl/client.h>
#include <cstdio>
#include <set>
using Microsoft::WRL::ComPtr;
int wmain(int argc, wchar_t** argv)
{
    if (argc != 2) { printf("Usage: OpenSidecarDecodeCheck file.mp4\n"); return 2; }
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) { return 1; }
    hr = MFStartup(MF_VERSION);
    if (FAILED(hr)) { CoUninitialize(); return 1; }
    unsigned frames = 0;
    std::set<UINT64> hashes;
    {
        ComPtr<IMFSourceReader> reader;
        ComPtr<IMFMediaType> type;
        hr = MFCreateSourceReaderFromURL(argv[1], nullptr, &reader);
        if (SUCCEEDED(hr)) { hr = reader->SetStreamSelection(static_cast<DWORD>(MF_SOURCE_READER_ALL_STREAMS), FALSE); }
        if (SUCCEEDED(hr)) { hr = reader->SetStreamSelection(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM), TRUE); }
        if (SUCCEEDED(hr)) { hr = MFCreateMediaType(&type); }
        if (SUCCEEDED(hr)) { hr = type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video); }
        if (SUCCEEDED(hr)) { hr = type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_NV12); }
        if (SUCCEEDED(hr)) { hr = reader->SetCurrentMediaType(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM), nullptr, type.Get()); }
        unsigned reads = 0;
        bool ended = false;
        while (SUCCEEDED(hr) && frames < 1801 && ++reads <= 4096)
        {
            DWORD flags = 0;
            ComPtr<IMFSample> sample;
            hr = reader->ReadSample(static_cast<DWORD>(MF_SOURCE_READER_FIRST_VIDEO_STREAM), 0, nullptr, &flags, nullptr, &sample);
            if (FAILED(hr) || (flags & MF_SOURCE_READERF_ERROR)) { if (SUCCEEDED(hr)) { hr = E_FAIL; } break; }
            if (flags & MF_SOURCE_READERF_ENDOFSTREAM) { ended = true; break; }
            if (!sample) { continue; }
            ComPtr<IMFMediaBuffer> buffer;
            hr = sample->ConvertToContiguousBuffer(&buffer);
            if (FAILED(hr)) { break; }
            BYTE* data = nullptr;
            DWORD length = 0;
            hr = buffer->Lock(&data, nullptr, &length);
            if (FAILED(hr)) { break; }
            UINT64 hash = 14695981039346656037ULL;
            // Sparse fingerprint detects changing pixels without retaining decoded images.
            for (DWORD offset = 0; offset < length; offset += 4093)
            { hash = (hash ^ data[offset]) * 1099511628211ULL; }
            buffer->Unlock();
            hashes.insert(hash);
            ++frames;
        }
        if (SUCCEEDED(hr) && !ended) { hr = E_FAIL; }
    }
    printf("decode_hr=0x%08lX decoded_frames=%u distinct_sparse_fingerprints=%zu\n",
        static_cast<unsigned long>(hr), frames, hashes.size());
    MFShutdown();
    CoUninitialize();
    return SUCCEEDED(hr) && frames > 0 && frames <= 1800 ? 0 : 1;
}
