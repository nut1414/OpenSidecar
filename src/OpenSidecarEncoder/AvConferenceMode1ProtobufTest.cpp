#include "AvConferenceMode1Protobuf.h"

#include <array>
#include <cstdint>
#include <algorithm>
#include <iostream>
#include <vector>

namespace OpenSidecar
{
    namespace
    {
        template <size_t N>
        bool Equals(const std::vector<uint8_t>& actual,
            const std::array<uint8_t, N>& expected)
        {
            return actual.size() == expected.size() &&
                std::equal(actual.begin(), actual.end(), expected.begin());
        }
    }

    bool RunAvConferenceMode1ProtobufTests()
    {
        using namespace AvConferenceMode1;
        std::vector<uint8_t> encoded;

        VideoRuleCollection rule{};
        rule.transport = 1;
        rule.operation = 2;
        rule.formats = 150;
        rule.hasPreferredFormat = true;
        rule.preferredFormat = 7;
        constexpr std::array<uint8_t, 9> expectedRule =
            { 0x08, 0x01, 0x10, 0x02, 0x18, 0x96, 0x01, 0x20, 0x07 };
        if (!Serialize(rule, encoded) || !Equals(encoded, expectedRule))
        {
            std::cerr << "mode-1 video rule protobuf mismatch\n";
            return false;
        }

        BandwidthSettings bandwidth{};
        bandwidth.configuration = -1;
        bandwidth.maxBandwidth = 40'000'000;
        constexpr std::array<uint8_t, 16> expectedBandwidth = {
            0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x01, 0x10, 0x80, 0xb4, 0x89, 0x13 };
        if (!Serialize(bandwidth, encoded) || !Equals(encoded, expectedBandwidth))
        {
            std::cerr << "mode-1 bandwidth protobuf mismatch\n";
            return false;
        }

        VideoPayloadSettings payload{};
        payload.payload = 123;
        payload.rules.push_back(rule);
        payload.hasFeature = true;
        payload.featureUtf8 = { 'H', '2', '6', '4' };
        payload.hasParameterSet = true;
        payload.parameterSet = 2;
        constexpr std::array<uint8_t, 21> expectedPayload = {
            0x08, 0x7b, 0x12, 0x09, 0x08, 0x01, 0x10, 0x02, 0x18,
            0x96, 0x01, 0x20, 0x07, 0x1a, 0x04, 'H', '2', '6', '4',
            0x20, 0x02 };
        if (!Serialize(payload, encoded) || !Equals(encoded, expectedPayload))
        {
            std::cerr << "mode-1 video payload protobuf mismatch\n";
            return false;
        }

        // Explicit presence is preserved: an absent optional must not appear,
        // while a present false value is still serialized.
        VideoSettings video{};
        video.hasFecEnabled = true;
        video.fecEnabled = false;
        constexpr std::array<uint8_t, 6> expectedVideo =
            { 0x08, 0x00, 0x10, 0x00, 0x50, 0x00 };
        if (!Serialize(video, encoded) || !Equals(encoded, expectedVideo))
        {
            std::cerr << "mode-1 video presence protobuf mismatch\n";
            return false;
        }

        // Root writer coverage pins the statically traced field numbers and
        // wire types, while every scalar default stays absent unless its
        // caller explicitly marks it present.
        MediaNegotiationBlob blob{};
        blob.hasAllowDynamicMaxBitrate = true;
        blob.hasAllowsContentsChangeWithAspectPreservation = true;
        blob.allowsContentsChangeWithAspectPreservation = true;
        blob.hasAudioSettings = true;
        blob.audioSettings = { 0xaa };
        blob.hasVideoSettings = true;
        blob.hasScreenSettings = true;
        blob.screenSettings = { 0xbb };
        blob.hasUserAgent = true;
        blob.userAgentUtf8 = { 'x' };
        blob.hasBasebandCodec = true;
        blob.basebandCodecUtf8 = { 'c' };
        blob.hasBasebandCodecSampleRate = true;
        BandwidthSettings rootBandwidth{};
        blob.bandwidthSettings.push_back(rootBandwidth);
        blob.hasCaptionsSettings = true;
        blob.captionsSettings = { 0xcc };
        blob.multiwayAudioStreams.push_back({ 0xdd });
        blob.hasMomentsSettings = true;
        blob.momentsSettings = { 0xee };
        blob.hasNtpTime = true;
        blob.hasBlobVersion = true;
        blob.blobVersion = 2;
        blob.multiwayVideoStreams.push_back({ 0xff });
        blob.hasMediaControlInfoVersion = true;
        blob.hasFaceTimeSettings = true;
        blob.faceTimeSettings = { 0xab };
        blob.hasAccessNetworkType = true;
        constexpr std::array<uint8_t, 56> expectedRoot = {
            0x08, 0x00, 0x10, 0x01, 0x1a, 0x01, 0xaa,
            0x22, 0x04, 0x08, 0x00, 0x10, 0x00,
            0x2a, 0x01, 0xbb, 0x32, 0x01, 'x', 0x3a, 0x01, 'c',
            0x40, 0x00, 0x4a, 0x04, 0x08, 0x00, 0x10, 0x00,
            0x52, 0x01, 0xcc, 0x5a, 0x01, 0xdd, 0x62, 0x01, 0xee,
            0x68, 0x00, 0x70, 0x02, 0x7a, 0x01, 0xff,
            0x80, 0x01, 0x00, 0x8a, 0x01, 0x01, 0xab, 0x90, 0x01, 0x00
        };
        if (!Serialize(blob, encoded) || !Equals(encoded, expectedRoot))
        {
            std::cerr << "mode-1 root protobuf mismatch\n";
            return false;
        }
        return true;
    }
}

#if defined(OPENSIDECAR_AVCONFERENCE_MODE1_PROTOBUF_STANDALONE)
int main()
{
    return OpenSidecar::RunAvConferenceMode1ProtobufTests() ? 0 : 1;
}
#endif
