#pragma once

#include <cstddef>
#include <cstdint>
#include <new>
#include <vector>

// Small, allocation-bounded-by-caller protobuf writer for the exact nested
// AVConference mode-1 messages whose field layouts are established in the
// public research note (docs/research.md) and the captured Mac offers.
// This deliberately does not supply runtime defaults or assemble the root
// media blob: callers must provide every value they intend to serialize.
namespace OpenSidecar::AvConferenceMode1
{
    struct VideoRuleCollection final
    {
        int32_t transport = 0;
        int32_t operation = 0;
        uint32_t formats = 0;
        bool hasPreferredFormat = false;
        uint32_t preferredFormat = 0;
        bool hasFormatsExt1 = false;
        uint32_t formatsExt1 = 0;
        bool hasPreferredFormatExt1 = false;
        uint32_t preferredFormatExt1 = 0;
    };

    struct VideoPayloadSettings final
    {
        uint32_t payload = 0;
        std::vector<VideoRuleCollection> rules;
        bool hasFeature = false;
        std::vector<uint8_t> featureUtf8;
        bool hasParameterSet = false;
        uint32_t parameterSet = 0;
    };

    struct VideoSettings final
    {
        uint32_t rtpSsrc = 0;
        bool allowRtcpFb = false;
        std::vector<VideoPayloadSettings> payloads;
        bool hasCustomWidth = false;
        uint32_t customWidth = 0;
        bool hasCustomHeight = false;
        uint32_t customHeight = 0;
        bool hasTilesPerFrame = false;
        uint32_t tilesPerFrame = 0;
        bool hasLtrpEnabled = false;
        bool ltrpEnabled = false;
        bool hasPixelFormats = false;
        uint32_t pixelFormats = 0;
        bool hasHdrModes = false;
        uint32_t hdrModes = 0;
        bool hasFecEnabled = false;
        bool fecEnabled = false;
        bool hasRtxEnabled = false;
        bool rtxEnabled = false;
    };

    struct BandwidthSettings final
    {
        int32_t configuration = 0;
        uint32_t maxBandwidth = 0;
        bool hasConfigurationExtension = false;
        int32_t configurationExtension = 0;
    };

    // Root VCMediaNegotiationBlob. Presence is explicit for singular fields so
    // an unknown runtime default is never mistaken for an observed value.
    // Nested messages whose field layout has not been established remain
    // caller-supplied serialized protobuf bytes; known video/bandwidth
    // messages use the typed serializers below.
    struct MediaNegotiationBlob final
    {
        bool hasAllowDynamicMaxBitrate = false;
        bool allowDynamicMaxBitrate = false;
        bool hasAllowsContentsChangeWithAspectPreservation = false;
        bool allowsContentsChangeWithAspectPreservation = false;
        bool hasAudioSettings = false;
        std::vector<uint8_t> audioSettings;
        bool hasVideoSettings = false;
        VideoSettings videoSettings;
        bool hasScreenSettings = false;
        std::vector<uint8_t> screenSettings;
        bool hasUserAgent = false;
        std::vector<uint8_t> userAgentUtf8;
        bool hasBasebandCodec = false;
        std::vector<uint8_t> basebandCodecUtf8;
        bool hasBasebandCodecSampleRate = false;
        uint32_t basebandCodecSampleRate = 0;
        std::vector<BandwidthSettings> bandwidthSettings;
        bool hasCaptionsSettings = false;
        std::vector<uint8_t> captionsSettings;
        std::vector<std::vector<uint8_t>> multiwayAudioStreams;
        bool hasMomentsSettings = false;
        std::vector<uint8_t> momentsSettings;
        bool hasNtpTime = false;
        uint64_t ntpTime = 0;
        bool hasBlobVersion = false;
        uint32_t blobVersion = 0;
        std::vector<std::vector<uint8_t>> multiwayVideoStreams;
        bool hasMediaControlInfoVersion = false;
        uint32_t mediaControlInfoVersion = 0;
        bool hasFaceTimeSettings = false;
        std::vector<uint8_t> faceTimeSettings;
        bool hasAccessNetworkType = false;
        uint32_t accessNetworkType = 0;
    };

    namespace Detail
    {
        inline void Varint(std::vector<uint8_t>& out, uint64_t value)
        {
            while (value >= 0x80)
            {
                out.push_back(static_cast<uint8_t>(value) | 0x80);
                value >>= 7;
            }
            out.push_back(static_cast<uint8_t>(value));
        }

        inline void Key(std::vector<uint8_t>& out, uint32_t field, uint8_t wire)
        {
            Varint(out, (static_cast<uint64_t>(field) << 3) | wire);
        }

        inline void UInt(std::vector<uint8_t>& out, uint32_t field, uint64_t value)
        {
            Key(out, field, 0);
            Varint(out, value);
        }

        inline void Int32(std::vector<uint8_t>& out, uint32_t field, int32_t value)
        {
            // Protobuf int32 sign-extends negative values to ten-byte varints.
            UInt(out, field, static_cast<uint64_t>(static_cast<int64_t>(value)));
        }

        inline void Bool(std::vector<uint8_t>& out, uint32_t field, bool value)
        {
            UInt(out, field, value ? 1u : 0u);
        }

        inline void Bytes(std::vector<uint8_t>& out, uint32_t field,
            const uint8_t* data, size_t size)
        {
            Key(out, field, 2);
            Varint(out, size);
            if (size != 0) out.insert(out.end(), data, data + size);
        }

        inline void Nested(std::vector<uint8_t>& out, uint32_t field,
            const std::vector<uint8_t>& value)
        {
            Bytes(out, field, value.data(), value.size());
        }
    }

    inline bool Serialize(const VideoRuleCollection& value,
        std::vector<uint8_t>& out) noexcept
    {
        out.clear();
        try
        {
            Detail::Int32(out, 1, value.transport);
            Detail::Int32(out, 2, value.operation);
            Detail::UInt(out, 3, value.formats);
            if (value.hasPreferredFormat) Detail::UInt(out, 4, value.preferredFormat);
            if (value.hasFormatsExt1) Detail::UInt(out, 5, value.formatsExt1);
            if (value.hasPreferredFormatExt1) Detail::UInt(out, 6, value.preferredFormatExt1);
            return true;
        }
        catch (...) { out.clear(); return false; }
    }

    inline bool Serialize(const VideoPayloadSettings& value,
        std::vector<uint8_t>& out) noexcept
    {
        out.clear();
        try
        {
            Detail::UInt(out, 1, value.payload);
            for (const auto& rule : value.rules)
            {
                std::vector<uint8_t> nested;
                if (!Serialize(rule, nested)) { out.clear(); return false; }
                Detail::Nested(out, 2, nested);
            }
            if (value.hasFeature)
                Detail::Bytes(out, 3, value.featureUtf8.data(), value.featureUtf8.size());
            if (value.hasParameterSet) Detail::UInt(out, 4, value.parameterSet);
            return true;
        }
        catch (...) { out.clear(); return false; }
    }

    inline bool Serialize(const VideoSettings& value,
        std::vector<uint8_t>& out) noexcept
    {
        out.clear();
        try
        {
            Detail::UInt(out, 1, value.rtpSsrc);
            Detail::Bool(out, 2, value.allowRtcpFb);
            for (const auto& payload : value.payloads)
            {
                std::vector<uint8_t> nested;
                if (!Serialize(payload, nested)) { out.clear(); return false; }
                Detail::Nested(out, 3, nested);
            }
            if (value.hasCustomWidth) Detail::UInt(out, 4, value.customWidth);
            if (value.hasCustomHeight) Detail::UInt(out, 5, value.customHeight);
            if (value.hasTilesPerFrame) Detail::UInt(out, 6, value.tilesPerFrame);
            if (value.hasLtrpEnabled) Detail::Bool(out, 7, value.ltrpEnabled);
            if (value.hasPixelFormats) Detail::UInt(out, 8, value.pixelFormats);
            if (value.hasHdrModes) Detail::UInt(out, 9, value.hdrModes);
            if (value.hasFecEnabled) Detail::Bool(out, 10, value.fecEnabled);
            if (value.hasRtxEnabled) Detail::Bool(out, 11, value.rtxEnabled);
            return true;
        }
        catch (...) { out.clear(); return false; }
    }

    inline bool Serialize(const BandwidthSettings& value,
        std::vector<uint8_t>& out) noexcept
    {
        out.clear();
        try
        {
            Detail::Int32(out, 1, value.configuration);
            Detail::UInt(out, 2, value.maxBandwidth);
            if (value.hasConfigurationExtension)
                Detail::Int32(out, 3, value.configurationExtension);
            return true;
        }
        catch (...) { out.clear(); return false; }
    }

    inline bool Serialize(const MediaNegotiationBlob& value,
        std::vector<uint8_t>& out) noexcept
    {
        out.clear();
        try
        {
            if (value.hasAllowDynamicMaxBitrate)
                Detail::Bool(out, 1, value.allowDynamicMaxBitrate);
            if (value.hasAllowsContentsChangeWithAspectPreservation)
                Detail::Bool(out, 2, value.allowsContentsChangeWithAspectPreservation);
            if (value.hasAudioSettings)
                Detail::Bytes(out, 3, value.audioSettings.data(), value.audioSettings.size());
            if (value.hasVideoSettings)
            {
                std::vector<uint8_t> nested;
                if (!Serialize(value.videoSettings, nested)) { out.clear(); return false; }
                Detail::Nested(out, 4, nested);
            }
            if (value.hasScreenSettings)
                Detail::Bytes(out, 5, value.screenSettings.data(), value.screenSettings.size());
            if (value.hasUserAgent)
                Detail::Bytes(out, 6, value.userAgentUtf8.data(), value.userAgentUtf8.size());
            if (value.hasBasebandCodec)
                Detail::Bytes(out, 7, value.basebandCodecUtf8.data(), value.basebandCodecUtf8.size());
            if (value.hasBasebandCodecSampleRate)
                Detail::UInt(out, 8, value.basebandCodecSampleRate);
            for (const auto& setting : value.bandwidthSettings)
            {
                std::vector<uint8_t> nested;
                if (!Serialize(setting, nested)) { out.clear(); return false; }
                Detail::Nested(out, 9, nested);
            }
            if (value.hasCaptionsSettings)
                Detail::Bytes(out, 10, value.captionsSettings.data(), value.captionsSettings.size());
            for (const auto& stream : value.multiwayAudioStreams)
                Detail::Bytes(out, 11, stream.data(), stream.size());
            if (value.hasMomentsSettings)
                Detail::Bytes(out, 12, value.momentsSettings.data(), value.momentsSettings.size());
            if (value.hasNtpTime) Detail::UInt(out, 13, value.ntpTime);
            if (value.hasBlobVersion) Detail::UInt(out, 14, value.blobVersion);
            for (const auto& stream : value.multiwayVideoStreams)
                Detail::Bytes(out, 15, stream.data(), stream.size());
            if (value.hasMediaControlInfoVersion)
                Detail::UInt(out, 16, value.mediaControlInfoVersion);
            if (value.hasFaceTimeSettings)
                Detail::Bytes(out, 17, value.faceTimeSettings.data(), value.faceTimeSettings.size());
            if (value.hasAccessNetworkType) Detail::UInt(out, 18, value.accessNetworkType);
            return true;
        }
        catch (...) { out.clear(); return false; }
    }
}
