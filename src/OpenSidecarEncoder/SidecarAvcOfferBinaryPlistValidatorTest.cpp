#include "SidecarAvcOfferBinaryPlist.h"
#include "SidecarAvcOfferBinaryPlistValidator.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <string_view>
#include <utility>
#include <vector>

namespace OpenSidecar
{
    namespace
    {
        using Bytes = std::vector<uint8_t>;

        bool ExpectRejected(Bytes bytes, const char* label)
        {
            SidecarAvcOfferBinaryPlistView view{};
            if (SUCCEEDED(ValidateSidecarAvcOfferBinaryPlist(bytes.data(), bytes.size(), view)))
            {
                std::cerr << "unexpected acceptance: " << label << '\n';
                return false;
            }
            if (view.MediaBlob || view.MediaBlobSize || !view.CallId.empty() ||
                view.EndpointInfo || view.EndpointInfoSize)
            {
                std::cerr << "failed parse left output populated: " << label << '\n';
                return false;
            }
            return true;
        }

        bool ReadFixtureOffsets(const Bytes& plist, std::array<size_t, 9>& offsets,
            size_t& offsetTable)
        {
            if (plist.size() < 40) return false;
            const size_t trailer = plist.size() - 32;
            const size_t width = plist[trailer + 6];
            if (width == 0 || width > 8) return false;
            uint64_t table = 0;
            for (size_t i = 0; i < 8; ++i) table = (table << 8) | plist[trailer + 24 + i];
            if (table > trailer || 9 * width > trailer - static_cast<size_t>(table)) return false;
            offsetTable = static_cast<size_t>(table);
            size_t cursor = offsetTable;
            for (auto& offset : offsets)
            {
                uint64_t value = 0;
                for (size_t i = 0; i < width; ++i) value = (value << 8) | plist[cursor++];
                if (value > SIZE_MAX) return false;
                offset = static_cast<size_t>(value);
            }
            return true;
        }

        bool RunSidecarAvcOfferBinaryPlistValidatorTestsImpl()
        {
            constexpr std::string_view callId = "00112233-4455-6677-8899-aabbccddeeff";
            const std::array<uint8_t, 5> blob = { 0x78, 0x9c, 0x03, 0x00, 0x00 };
            const std::array<uint8_t, 4> endpoint = { 0x01, 0x02, 0x03, 0x04 };
            Bytes valid;
            if (FAILED(BuildSidecarAvcOfferBinaryPlist(blob.data(), blob.size(), callId,
                endpoint.data(), endpoint.size(), valid)))
            {
                std::cerr << "fixture offer build failed\n";
                return false;
            }

            AvConferenceMode1::MediaNegotiationBlob mediaValues{};
            mediaValues.hasVideoSettings = true;
            mediaValues.videoSettings.rtpSsrc = 1;
            mediaValues.hasUserAgent = true;
            constexpr char userAgent[] = "Viceroy 1.7.0/GK";
            mediaValues.userAgentUtf8.assign(userAgent, userAgent + sizeof(userAgent) - 1);
            mediaValues.hasBlobVersion = true;
            mediaValues.blobVersion = 2;
            Bytes composed;
            if (FAILED(BuildSidecarAvcOfferBinaryPlistFromMode1Values(mediaValues,
                callId, endpoint.data(), endpoint.size(), composed)))
            {
                std::cerr << "protobuf/zlib/plist offer composition failed\n";
                return false;
            }
            SidecarAvcOfferBinaryPlistView composedView{};
            if (FAILED(ValidateSidecarAvcOfferBinaryPlist(composed.data(), composed.size(),
                composedView)) || composedView.MediaBlobSize < 6 ||
                composedView.MediaBlob[0] != 0x78 || composedView.MediaBlob[1] != 0x01)
            {
                std::cerr << "composed protobuf/zlib offer envelope did not validate\n";
                return false;
            }
            Bytes expectedProtobuf;
            Bytes expectedCompressed;
            if (!AvConferenceMode1::Serialize(mediaValues, expectedProtobuf) ||
                !CompressZlibStoredBlocks(expectedProtobuf.data(), expectedProtobuf.size(),
                    expectedCompressed) ||
                composedView.MediaBlobSize != expectedCompressed.size() ||
                !std::equal(expectedCompressed.begin(), expectedCompressed.end(),
                    composedView.MediaBlob))
            {
                std::cerr << "composed offer media blob differs from serialized zlib payload\n";
                return false;
            }

            SidecarAvcOfferBinaryPlistView view{};
            if (FAILED(ValidateSidecarAvcOfferBinaryPlist(valid.data(), valid.size(), view)) ||
                view.MediaBlobSize != blob.size() || view.EndpointInfoSize != endpoint.size() ||
                view.CallId != callId ||
                !std::equal(blob.begin(), blob.end(), view.MediaBlob) ||
                !std::equal(endpoint.begin(), endpoint.end(), view.EndpointInfo))
            {
                std::cerr << "valid offer did not round-trip\n";
                return false;
            }

            Bytes bad = valid;
            bad[0] = 'x';
            if (!ExpectRejected(std::move(bad), "header")) return false;

            bad = valid;
            bad.resize(bad.size() - 1);
            if (!ExpectRejected(std::move(bad), "truncated trailer")) return false;

            bad = valid;
            size_t trailer = bad.size() - 32;
            bad[trailer + 6] = 0; // offset integer width
            if (!ExpectRejected(std::move(bad), "zero offset width")) return false;

            bad = valid;
            trailer = bad.size() - 32;
            bad[trailer + 15] = 0; // numObjects becomes zero
            if (!ExpectRejected(std::move(bad), "object count")) return false;

            std::array<size_t, 9> offsets{};
            size_t offsetTable = 0;
            if (!ReadFixtureOffsets(valid, offsets, offsetTable))
            {
                std::cerr << "could not inspect generated fixture offsets\n";
                return false;
            }

            bad = valid;
            // Corrupt object 1's offset to alias object 0.
            bad[offsetTable + 1] = bad[offsetTable];
            if (!ExpectRejected(std::move(bad), "duplicate object offset")) return false;

            bad = valid;
            bad[9] = 0; // First dictionary key reference cannot point at the dictionary.
            if (!ExpectRejected(std::move(bad), "invalid dictionary reference")) return false;

            bad = valid;
            // Swap media and mode value references to break the required pairings.
            std::swap(bad[13], bad[14]);
            if (!ExpectRejected(std::move(bad), "mismatched key-value pairing")) return false;

            bad = valid;
            // Builder's object 4 is the mode integer: marker then byte value.
            if (bad[offsets[4]] != 0x10) return false;
            bad[offsets[4] + 1] = 2;
            if (!ExpectRejected(std::move(bad), "wrong mode")) return false;

            bad = valid;
            // Builder's object 6 is the UUID string, whose first character follows marker.
            bad[offsets[6] + 1] = 'z';
            if (!ExpectRejected(std::move(bad), "malformed call id")) return false;

            bad = valid;
            // Shrink the first data object to zero while leaving its encoded extent intact.
            bad[offsets[2]] = 0x40;
            if (!ExpectRejected(std::move(bad), "empty media blob")) return false;

            SidecarAvcOfferBinaryPlistView emptyView{};
            const uint8_t sentinel = 0;
            if (SUCCEEDED(ValidateSidecarAvcOfferBinaryPlist(&sentinel,
                SidecarAvcOfferBinaryPlistDetails::MaximumPlistBytes + 1, emptyView)))
            {
                std::cerr << "oversized input was accepted\n";
                return false;
            }
            return true;
        }
    }

    bool RunSidecarAvcOfferBinaryPlistValidatorTests()
    {
        return RunSidecarAvcOfferBinaryPlistValidatorTestsImpl();
    }
}

#if defined(SIDECAR_AVC_OFFER_PLIST_VALIDATOR_STANDALONE)
int main()
{
    return OpenSidecar::RunSidecarAvcOfferBinaryPlistValidatorTests() ? 0 : 1;
}
#endif
