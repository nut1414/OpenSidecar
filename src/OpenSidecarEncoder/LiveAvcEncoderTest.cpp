#include "NativeIpv6TcpSocketConnectTest.h"
#include "NativeCallbackSystemInfoProbeTest.h"
#include "NativeCallbackSystemInfoSocketProbeTest.h"
#include "NativeSidecarRelayDisplaySocketProbeTest.h"
#include "NativeNcmTcpActiveOpenTest.h"
#include "NativeSidecarConcurrentMediaTest.h"
#include "NativeRdLinkSocketSession.h"
#include "NativeCompanionSocketSession.h"
#include "NativeScopedMdnsSocket.h"
#include "NativeCompanionPairSetupSocket.h"
#include "NativeCompanionSocketEnrollment.h"
#include "NativeCompanionPairSetupSocketTest.h"
#include "NativeUsbNcmNetworkAttachment.h"
#include "NativeUsbNcmNetworkAttachmentTest.h"
#include "LiveAvcEncoder.h"
#include "AvConferenceMode1Protobuf.h"
#include "AvcAccessUnitQueue.h"
#include "AvcRtpPipeline.h"
#include "CompanionPairVerify.h"
#include "CompanionCredentialLoader.h"
#include "CompanionCredentialEnrollment.h"
#include "CompanionNcmPairVerify.h"
#include "CompanionNcmPairSetup.h"
#include "DiagnosticNcmBulkChannel.h"
#include "CompanionPairSetup.h"
#include "H264RtpPacketizer.h"
#include "HidInputEventTranslator.h"
#include "Ipv6UdpEthernet.h"
#include "NcmIpv6DadMdns.h"
#include "NcmIpv6NeighborResolver.h"
#include "NcmIpv6DiscoverySession.h"
#include "NativeNcmDiscoveryPump.h"
#include "MdnsDnsSd.h"
#include "Ipv6TcpEthernet.h"
#include "Ipv6TcpRequestStream.h"
#include "NcmNtb16.h"
#include "NcmIpv6UdpRtp.h"
#include "NcmIpv6UdpRtpNtbSink.h"
#include "NcmIpv6AvcRtpReceiver.h"
#include "NativeSidecarAvcPlayback.h"
#include "SidecarMediaTransport.h"
#include "NcmIpv6MdnsDiscovery.h"
#include "NcmIpv6TcpRequestStream.h"
#include "NativeCompanionPairSetupPump.h"
#include "NativeCompanionPairingPump.h"
#include "NativeRapportRequestPump.h"
#include "NativeSidecarAvcIpcBridge.h"
#include "NativeSidecarAvcNcmSession.h"
#include "NativeSidecarLiveAvcSender.h"
#include "NativeSidecarDeviceHost.h"
#include "NativeSidecarDeviceWorker.h"
#include "NativeSidecarRouteBootstrapTest.h"
#include "NativeSidecarApplicationSessionHostTest.h"
#include "NativeSidecarSessionCompositionTest.h"
#include "SidecarAvcNegotiationAnswer.h"
#include "RapportAead.h"
#include "RapportFraming.h"
#include "RapportKeyAgreement.h"
#include "RapportOpack.h"
#include "RapportSessionStart.h"
#include "RapportOpackStreamStart.h"
#include "Suite5RtpTransform.h"
#include "SodiumEd25519.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <atomic>
#include <iterator>
#include <cmath>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <fstream>
#include <filesystem>
#include <string>
#include <thread>
#include <vector>

namespace OpenSidecar
{
    bool RunAvConferenceMode1ProtobufTests();
    bool RunZlibStoredDeflateTests();
    bool RunSidecarAvcOfferBinaryPlistValidatorTests();
}
#include <wincrypt.h>
#include <winrt/base.h>

#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dxgi.lib")

using namespace OpenSidecar;
using Microsoft::WRL::ComPtr;

namespace
{
    bool TestSidecarHidRelayCase4InputCandidate()
    {
        struct CandidateSink
        {
            size_t Calls = 0;
            size_t PointerCalls = 0;
            SidecarHidRelayCase4InputCandidate Last{};
            HRESULT ApplySidecarHidRelayCase4InputCandidate(
                const SidecarHidRelayCase4InputCandidate& candidate)
            {
                ++Calls;
                Last = candidate;
                return S_OK;
            }
            HRESULT ApplyPointer(const SidecarPointerEvent&)
            {
                ++PointerCalls;
                return S_OK;
            }
        } sink;

        SidecarHidRelayReportData report{};
        report.CaseTag = 4;
        report.Length = 21;
        report.Bytes[0] = 4;
        report.Bytes[1] = 0x00;
        report.Bytes[2] = 0x40; // normalized X ~= 0.5
        report.Bytes[3] = 0xff;
        report.Bytes[4] = 0x7f; // maximum normalized Y
        report.Bytes[5] = 0x03; // mode initialization + touching
        report.Bytes[6] = 128;  // pressure / 255
        report.Bytes[7] = static_cast<uint8_t>(-45); // tilt X / 90
        report.Bytes[8] = 45;   // tilt Y / 90
        report.Bytes[19] = 180; // optional roll / 360

        HRESULT hr = DispatchSidecarHidRelayCase4InputCandidate(
            report, false, SidecarHidRelayCase4GeneratorKind::Unresolved,
            1, sink);
        if (hr != S_OK || sink.Calls != 1 ||
            sink.Last.GeneratorDispatch.Generator !=
                SidecarHidRelayCase4GeneratorKind::PenGenerator ||
            sink.Last.GeneratorDispatch.Method !=
                SidecarHidRelayCase4GeneratorMethod::Method5 ||
            !sink.Last.GeneratorDispatch.InitializeStylusMode ||
            !sink.Last.FilterValues.IsTouching ||
            sink.Last.FilterValues.Index6Raw != 128 ||
            std::abs(sink.Last.FilterValues.Pressure - 128.0 / 255.0) > 1e-12 ||
            sink.Last.FilterValues.Index7SignedRaw != -45 ||
            std::abs(sink.Last.FilterValues.TiltX - (-0.5)) > 1e-12 ||
            sink.Last.FilterValues.Index8SignedRaw != 45 ||
            std::abs(sink.Last.FilterValues.TiltY - 0.5) > 1e-12 ||
            !sink.Last.FilterValues.HasRoll ||
            std::abs(sink.Last.FilterValues.Roll - 0.5) > 1e-12 ||
            sink.Last.PositionAxes.Axis1 == 0 ||
            sink.Last.PositionAxes.Axis2 != 65535)
            return false;

        // No cached generator and no mode-init flags is unresolved state:
        // the candidate consumer must not be called.
        report.Bytes[5] = 0;
        hr = DispatchSidecarHidRelayCase4InputCandidate(
            report, false, SidecarHidRelayCase4GeneratorKind::Unresolved,
            1, sink);
        if (hr != S_FALSE || sink.Calls != 1) return false;

        // A cached-generator claim without an identified generator is invalid,
        // and likewise cannot reach the consumer.
        report.Bytes[5] = 1;
        hr = DispatchSidecarHidRelayCase4InputCandidate(
            report, true, SidecarHidRelayCase4GeneratorKind::Unresolved,
            1, sink);
        if (hr != E_INVALIDARG || sink.Calls != 1) return false;

        // An explicitly resolved cached generator/method is retained with the
        // same source fields; no OS input is synthesized by this candidate API.
        report.Bytes[5] = 3;
        hr = DispatchSidecarHidRelayCase4InputCandidate(
            report, true, SidecarHidRelayCase4GeneratorKind::PenGenerator,
            0, sink);
        if (hr != S_OK || sink.Calls != 2 ||
            sink.Last.GeneratorDispatch.Generator !=
                SidecarHidRelayCase4GeneratorKind::PenGenerator ||
            sink.Last.GeneratorDispatch.Method !=
                SidecarHidRelayCase4GeneratorMethod::Method6 ||
            !sink.Last.FilterValues.IsTouching ||
            sink.Last.FilterValues.Index6Raw != 128 ||
            !sink.Last.FilterValues.HasRoll)
            return false;

        std::array<SidecarHidRelayReportData, 1> legacyReports{ report };
        size_t appliedCount = 1;
        hr = DispatchSidecarHidRelayCase4PointerReports(
            legacyReports, sink, appliedCount);
        if (hr != E_NOTIMPL || appliedCount != 0 || sink.PointerCalls != 0)
            return false;

        // Reports outside this case-4 input path remain ignored without
        // disabling their independent handlers.
        legacyReports[0].CaseTag = 6;
        hr = DispatchSidecarHidRelayCase4PointerReports(
            legacyReports, sink, appliedCount);
        return hr == S_OK && appliedCount == 0 && sink.PointerCalls == 0;
    }

    struct TestWinrtApartment final
    {
        bool initialized = false;

        void Initialize()
        {
            winrt::init_apartment(winrt::apartment_type::multi_threaded);
            initialized = true;
        }

        ~TestWinrtApartment()
        {
            if (!initialized) return;
            // C++/WinRT caches activation factories across apartment shutdown.
            // Clear them before the thread releases this test apartment.
            winrt::clear_factory_cache();
            winrt::uninit_apartment();
        }
    };

    bool traceCredentialEnrollment = false;

    void TraceCredentialEnrollment(const char* stage)
    {
        if (!traceCredentialEnrollment) return;
        std::fprintf(stderr, "[credential-enrollment] %s\n", stage);
        std::fflush(stderr);
    }

    bool ParseHex32(const char* text, RapportX25519Key& value)
    {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') { return c - '0'; }
            if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
            if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
            return -1;
        };
        if (!text || std::strlen(text) != 64) { return false; }
        for (size_t i = 0; i < value.size(); ++i)
        {
            const int hi = nibble(text[i * 2]), lo = nibble(text[i * 2 + 1]);
            if (hi < 0 || lo < 0) { return false; }
            value[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return true;
    }

    bool ParseHex(const char* text, std::vector<uint8_t>& value)
    {
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') { return c - '0'; }
            if (c >= 'a' && c <= 'f') { return c - 'a' + 10; }
            if (c >= 'A' && c <= 'F') { return c - 'A' + 10; }
            return -1;
        };
        if (!text) { return false; }
        const size_t length = std::strlen(text);
        if (length % 2) { return false; }
        value.clear();
        for (size_t i = 0; i < length; i += 2)
        {
            const int hi = nibble(text[i]), lo = nibble(text[i + 1]);
            if (hi < 0 || lo < 0) { return false; }
            value.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
        return true;
    }

    bool TestRapportKeyAgreement()
    {
        RapportX25519Key expectedShared{}, sharedA{}, sharedB{}, send{}, receive{};
        RapportX25519Key expectedSend{}, expectedReceive{}, serverSend{}, serverReceive{};
        RapportStreamPsk expectedPsk{}, psk{};
        if (!ParseHex32("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", expectedShared) ||
            !ParseHex32("95d94c7d2e7808c29b092afd807903cd9b4f66fc9eaaa1bb8efcc125e5e7197d", expectedPsk) ||
            !ParseHex32("7e15b51468f99db723aeab05a0f2a102be663f85d7ca5fa359b8d34d4f6d712c", expectedSend) ||
            !ParseHex32("2af6ea379fbc49a38c817e6478e6f9663d77f193316743ce8b2869d089df5f88", expectedReceive) ||
            FAILED(DeriveRapportStreamPsk(expectedShared, psk)) || psk != expectedPsk ||
            FAILED(DeriveRapportDirectionalKeys(psk, "AVCVideoStream", true, send, receive)) ||
            send != expectedSend || receive != expectedReceive ||
            FAILED(DeriveRapportDirectionalKeys(psk, "AVCVideoStream", false, serverSend, serverReceive)) ||
            serverSend != receive || serverReceive != send)
        {
            wprintf(L"Rapport HKDF-SHA512 known-answer test failed.\n");
            return false;
        }

        RapportX25519KeyPair client, server;
        if (FAILED(client.Initialize()) || FAILED(server.Initialize()) ||
            FAILED(client.DeriveSharedSecret(server.PublicKey(), sharedA)) ||
            FAILED(server.DeriveSharedSecret(client.PublicKey(), sharedB)) ||
            sharedA != sharedB)
        {
            wprintf(L"Rapport CNG X25519 generated-key exchange failed.\n");
            return false;
        }
        RapportStreamPsk clientPsk{}, serverPsk{};
        RapportX25519Key clientSend{}, clientReceive{};
        RapportAeadStream clientStream, serverStream;
        constexpr uint8_t probePayload[] = { 'c', 'n', 'g', '-', 'r', 'a', 'p', 'p', 'o', 'r', 't' };
        std::vector<uint8_t> encryptedFrame, cleartext;
        uint8_t frameTag = 0;
        if (FAILED(DeriveRapportStreamPsk(sharedA, clientPsk)) ||
            FAILED(DeriveRapportStreamPsk(sharedB, serverPsk)) || clientPsk != serverPsk ||
            FAILED(DeriveRapportDirectionalKeys(clientPsk, "AVCVideoStream", true,
                clientSend, clientReceive)) ||
            FAILED(DeriveRapportDirectionalKeys(serverPsk, "AVCVideoStream", false,
                serverSend, serverReceive)) ||
            clientSend != serverReceive || clientReceive != serverSend ||
            FAILED(clientStream.Initialize(clientSend.data(), clientReceive.data(), clientSend.size())) ||
            FAILED(serverStream.Initialize(serverSend.data(), serverReceive.data(), serverSend.size())) ||
            FAILED(clientStream.EncryptFrame(0x0C, probePayload, sizeof(probePayload), encryptedFrame)) ||
            FAILED(serverStream.DecryptFrame(encryptedFrame.data(), encryptedFrame.size(), frameTag, cleartext)) ||
            frameTag != 0x0C || cleartext != std::vector<uint8_t>(std::begin(probePayload), std::end(probePayload)))
        {
            wprintf(L"Rapport X25519-to-encrypted-frame composition test failed.\n");
            return false;
        }
        SecureZeroMemory(sharedA.data(), sharedA.size());
        SecureZeroMemory(sharedB.data(), sharedB.size());
        SecureZeroMemory(clientPsk.data(), clientPsk.size());
        SecureZeroMemory(serverPsk.data(), serverPsk.size());
        SecureZeroMemory(clientSend.data(), clientSend.size());
        SecureZeroMemory(clientReceive.data(), clientReceive.size());
        SecureZeroMemory(serverSend.data(), serverSend.size());
        SecureZeroMemory(serverReceive.data(), serverReceive.size());
        SecureZeroMemory(psk.data(), psk.size());
        SecureZeroMemory(send.data(), send.size());
        SecureZeroMemory(receive.data(), receive.size());
        return true;
    }

    bool CreateFixedTestEd25519Identity(CompanionIdentitySigner& signer,
        CompanionSigningPublicKey& publicKey)
    {
        static constexpr char seedHex[] = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        static constexpr char publicHex[] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        std::vector<uint8_t> seedBytes, publicBytes;
        if (!ParseHex(seedHex, seedBytes) || !ParseHex(publicHex, publicBytes) ||
            seedBytes.size() != 32 || publicBytes.size() != publicKey.size()) return false;
        std::array<uint8_t, 32> seed{};
        std::copy(seedBytes.begin(), seedBytes.end(), seed.begin());
        std::copy(publicBytes.begin(), publicBytes.end(), publicKey.begin());
        const HRESULT hr = CreateSodiumEd25519IdentitySigner(seed.data(), seed.size(), publicKey, signer);
        SecureZeroMemory(seed.data(), seed.size());
        SecureZeroMemory(seedBytes.data(), seedBytes.size());
        return SUCCEEDED(hr);
    }

    bool TestSodiumEd25519ProviderGuards()
    {
        static constexpr char seedHex[] = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        static constexpr char publicHex[] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        std::vector<uint8_t> seedBytes, publicBytes;
        if (!ParseHex(seedHex, seedBytes) || !ParseHex(publicHex, publicBytes) ||
            seedBytes.size() != 32 || publicBytes.size() != 32) return false;
        std::array<uint8_t, 32> seed{};
        CompanionSigningPublicKey expected{};
        std::copy(seedBytes.begin(), seedBytes.end(), seed.begin());
        std::copy(publicBytes.begin(), publicBytes.end(), expected.begin());

        CompanionIdentitySigner signer;
        auto wrongPublic = expected;
        wrongPublic[0] ^= 1;
        const HRESULT wrongKeyResult = CreateSodiumEd25519IdentitySigner(
            seed.data(), seed.size(), wrongPublic, signer);
        const bool wrongKeyRejected = wrongKeyResult == E_ACCESSDENIED && !signer;
        const HRESULT shortSeedResult = CreateSodiumEd25519IdentitySigner(
            seed.data(), seed.size() - 1, expected, signer);
        const bool shortSeedRejected = shortSeedResult == E_INVALIDARG && !signer;

        SecureZeroMemory(seed.data(), seed.size());
        SecureZeroMemory(seedBytes.data(), seedBytes.size());
        SecureZeroMemory(publicBytes.data(), publicBytes.size());
        return wrongKeyRejected && shortSeedRejected;
    }

    bool EncodeBase64(const std::vector<uint8_t>& input, std::string& output)
    {
        static constexpr char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        if (input.empty()) return false;
        output.clear();
        output.reserve(((input.size() + 2) / 3) * 4);
        for (size_t offset = 0; offset < input.size(); offset += 3)
        {
            const size_t remaining = input.size() - offset;
            const uint32_t block = (static_cast<uint32_t>(input[offset]) << 16) |
                (remaining > 1 ? static_cast<uint32_t>(input[offset + 1]) << 8 : 0) |
                (remaining > 2 ? input[offset + 2] : 0);
            output.push_back(alphabet[(block >> 18) & 0x3f]);
            output.push_back(alphabet[(block >> 12) & 0x3f]);
            output.push_back(remaining > 1 ? alphabet[(block >> 6) & 0x3f] : '=');
            output.push_back(remaining > 2 ? alphabet[block & 0x3f] : '=');
        }
        return true;
    }

    bool WriteProtectedCredentialFixture(const std::string& binding, bool peerTrusted,
        std::wstring& path)
    {
        static constexpr char seedHex[] = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
        static constexpr char publicHex[] = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
        std::vector<uint8_t> seed, hostPublic, peerProof;
        if (!ParseHex(seedHex, seed) || !ParseHex(publicHex, hostPublic)) return false;
        std::vector<CompanionTlvItem> fields{
            { 1, { 'i','p','a','d','-','t','e','s','t' } },
            { 3, hostPublic },
            { 10, std::vector<uint8_t>(64, 0x5a) }
        };
        if (FAILED(EncodeCompanionTlv8(fields, peerProof))) return false;
        std::string seed64, public64, peerProof64;
        if (!EncodeBase64(seed, seed64) || !EncodeBase64(hostPublic, public64) ||
            !EncodeBase64(peerProof, peerProof64)) return false;
        std::string json = "{\"version\":1,\"phase\":\"result\",\"usb_binding\":\"" + binding +
            "\",\"protocol\":\"companion\",\"pairing_auth_type\":8,\"peer_identity_category\":13,"
            "\"m6_aead_verified\":true,\"peer_signature_verified\":true,\"peer_identity_trusted\":" +
            std::string(peerTrusted ? "true" : "false") + ",\"host_identifier\":\"windows-test\","
            "\"host_private_key\":\"" + seed64 + "\",\"host_public_key\":\"" + public64 +
            "\",\"peer_proof_tlv\":\"" + peerProof64 + "\"}";
        SecureZeroMemory(seed.data(), seed.size());
        SecureZeroMemory(seed64.data(), seed64.size());
        if (!json.size() || json.size() > 65536) return false;

        DATA_BLOB input{};
        input.cbData = static_cast<DWORD>(json.size());
        input.pbData = reinterpret_cast<BYTE*>(json.data());
        DATA_BLOB protectedData{};
        const BOOL protectedOk = CryptProtectData(&input, L"OpenSidecar test fixture",
            nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &protectedData);
        SecureZeroMemory(json.data(), json.size());
        if (!protectedOk || !protectedData.pbData || !protectedData.cbData)
        {
            if (protectedData.pbData) LocalFree(protectedData.pbData);
            return false;
        }

        wchar_t currentDirectory[MAX_PATH]{};
        wchar_t tempDirectory[MAX_PATH]{};
        wchar_t tempFile[MAX_PATH]{};
        DWORD dirLength = GetCurrentDirectoryW(MAX_PATH, currentDirectory);
        const bool currentReady = dirLength && dirLength < MAX_PATH;
        if (currentReady && wcscat_s(tempDirectory, currentDirectory) == 0 &&
            wcscat_s(tempDirectory, L"\\build") == 0) {}
        const bool tempReady = currentReady && GetFileAttributesW(tempDirectory) != INVALID_FILE_ATTRIBUTES &&
            GetTempFileNameW(tempDirectory, L"osc", 0, tempFile) != 0;
        if (!tempReady)
        {
            SecureZeroMemory(protectedData.pbData, protectedData.cbData);
            LocalFree(protectedData.pbData);
            return false;
        }
        HANDLE file = CreateFileW(tempFile, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
            FILE_ATTRIBUTE_TEMPORARY, nullptr);
        DWORD written = 0;
        const bool writeOk = file != INVALID_HANDLE_VALUE &&
            WriteFile(file, protectedData.pbData, protectedData.cbData, &written, nullptr) &&
            written == protectedData.cbData;
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        SecureZeroMemory(protectedData.pbData, protectedData.cbData);
        LocalFree(protectedData.pbData);
        if (!writeOk) { DeleteFileW(tempFile); return false; }
        // Reopen read-only so the loader can read it, then remove it after test.
        file = CreateFileW(tempFile, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (file == INVALID_HANDLE_VALUE) { DeleteFileW(tempFile); return false; }
        CloseHandle(file);
        path = tempFile;
        return true;
    }

    bool BuildCredentialM6Fixture(
        const std::array<uint8_t, Companion::Srp3072DigestBytes>& sessionKey,
        const CompanionLocalIdentity& peerIdentity,
        std::vector<uint8_t>& frame)
    {
        static constexpr char signSalt[] = "Pair-Setup-Accessory-Sign-Salt";
        static constexpr char signInfo[] = "Pair-Setup-Accessory-Sign-Info";
        static constexpr char encryptSalt[] = "Pair-Setup-Encrypt-Salt";
        static constexpr char encryptInfo[] = "Pair-Setup-Encrypt-Info";
        static constexpr uint8_t nonce[] = { 0,0,0,0,'P','S','-','M','s','g','0','6' };
        std::array<uint8_t, 32> signingKey{}, encryptionKey{};
        if (FAILED(DeriveRapportHkdfSha512(sessionKey.data(), sessionKey.size(),
                reinterpret_cast<const uint8_t*>(signSalt), sizeof(signSalt) - 1,
                reinterpret_cast<const uint8_t*>(signInfo), sizeof(signInfo) - 1,
                signingKey.data())) ||
            FAILED(DeriveRapportHkdfSha512(sessionKey.data(), sessionKey.size(),
                reinterpret_cast<const uint8_t*>(encryptSalt), sizeof(encryptSalt) - 1,
                reinterpret_cast<const uint8_t*>(encryptInfo), sizeof(encryptInfo) - 1,
                encryptionKey.data()))) return false;
        std::vector<uint8_t> transcript(signingKey.begin(), signingKey.end());
        transcript.insert(transcript.end(), peerIdentity.Identifier.begin(), peerIdentity.Identifier.end());
        transcript.insert(transcript.end(), peerIdentity.PublicKey.begin(), peerIdentity.PublicKey.end());
        std::array<uint8_t, 64> signature{};
        CompanionIdentitySigner signer;
        if (FAILED(CreateCompanionLocalIdentitySigner(peerIdentity, signer)) ||
            FAILED(signer(transcript.data(), transcript.size(), signature.data()))) return false;
        SecureZeroMemory(signingKey.data(), signingKey.size());
        SecureZeroMemory(transcript.data(), transcript.size());
        std::vector<uint8_t> clear, encrypted, pairingData, payload;
        HRESULT hr = EncodeCompanionTlv8({
            { 1, std::vector<uint8_t>(peerIdentity.Identifier.begin(), peerIdentity.Identifier.end()) },
            { 3, std::vector<uint8_t>(peerIdentity.PublicKey.begin(), peerIdentity.PublicKey.end()) },
            { 10, std::vector<uint8_t>(signature.begin(), signature.end()) },
        }, clear);
        SecureZeroMemory(signature.data(), signature.size());
        ChaCha20Poly1305Key cipher;
        if (SUCCEEDED(hr)) hr = cipher.Initialize(encryptionKey.data(), encryptionKey.size());
        SecureZeroMemory(encryptionKey.data(), encryptionKey.size());
        if (SUCCEEDED(hr)) hr = cipher.Encrypt(nonce, sizeof(nonce), nullptr, 0,
            clear.data(), clear.size(), encrypted);
        if (SUCCEEDED(hr)) hr = EncodeCompanionTlv8({ { 6, { 6 } }, { 5, std::move(encrypted) } }, pairingData);
        if (SUCCEEDED(hr)) hr = EncodeRapportOpack(RapportOpackValue::Map({
            { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
        }), payload);
        SecureZeroMemory(clear.data(), clear.size());
        if (FAILED(hr) || payload.empty()) return false;
        frame = { 0x04, static_cast<uint8_t>(payload.size() >> 16),
            static_cast<uint8_t>(payload.size() >> 8), static_cast<uint8_t>(payload.size()) };
        frame.insert(frame.end(), payload.begin(), payload.end());
        return true;
    }

    bool TestCompanionCredentialLoader()
    {
        const std::string binding(64, 'a');
        std::wstring trustedPath, untrustedPath;
        if (!WriteProtectedCredentialFixture(binding, true, trustedPath) ||
            !WriteProtectedCredentialFixture(binding, false, untrustedPath))
        {
            if (!trustedPath.empty()) DeleteFileW(trustedPath.c_str());
            if (!untrustedPath.empty()) DeleteFileW(untrustedPath.c_str());
            return false;
        }
        bool accepted = false;
        bool wrongBindingRejected = false;
        bool untrustedRejected = false;
        TestWinrtApartment apartment;
        try
        {
            apartment.Initialize();
            {
                CompanionPairVerifyClient client;
                const HRESULT loaded = InitializeCompanionPairVerifyClientFromDpapiFile(trustedPath, binding, client);
                CompanionPairVerifyM1 m1;
                accepted = SUCCEEDED(loaded) && SUCCEEDED(client.Start(m1)) &&
                    m1.AuthType == 8 && client.State() == CompanionPairVerifyState::WaitingM2;
                CompanionPairVerifyClient wrongBindingClient;
                wrongBindingRejected = InitializeCompanionPairVerifyClientFromDpapiFile(
                    trustedPath, std::string(64, 'b'), wrongBindingClient) == E_ACCESSDENIED &&
                    wrongBindingClient.State() == CompanionPairVerifyState::Empty;
            }
            {
                CompanionPairVerifyClient client;
                untrustedRejected = InitializeCompanionPairVerifyClientFromDpapiFile(
                    untrustedPath, binding, client) == E_ACCESSDENIED &&
                    client.State() == CompanionPairVerifyState::Empty;
            }
        }
        catch (...) { DeleteFileW(trustedPath.c_str()); DeleteFileW(untrustedPath.c_str()); return false; }
        DeleteFileW(trustedPath.c_str());
        DeleteFileW(untrustedPath.c_str());
        return accepted && wrongBindingRejected && untrustedRejected;
    }

    bool TestCompanionCredentialEnrollment()
    {
        wchar_t executable[32768]{};
        const DWORD executableSize = GetModuleFileNameW(nullptr, executable,
            static_cast<DWORD>(std::size(executable)));
        if (!executableSize || executableSize >= std::size(executable)) return false;
        std::wstring directory(executable, executableSize);
        const auto slash = directory.find_last_of(L"\\/");
        if (slash == std::wstring::npos) return false;
        directory.resize(slash);
        GUID unique{};
        if (FAILED(CoCreateGuid(&unique))) return false;
        wchar_t suffix[40]{};
        if (StringFromGUID2(unique, suffix, static_cast<int>(std::size(suffix))) != 39) return false;
        std::wstring folder = directory + L"\\credential-enrollment-test-" + std::wstring(suffix + 1, 36);
        SecureZeroMemory(&unique, sizeof(unique));
        SecureZeroMemory(suffix, sizeof(suffix));
        if (!CreateDirectoryW(folder.c_str(), nullptr)) return false;
        const std::wstring pendingPath = folder + L"\\generated.pending.dpapi";
        const std::wstring resultPath = folder + L"\\generated.result.dpapi";
        const std::wstring publicResultPath = folder + L"\\generated.public-result.dpapi";
        bool generated = false, signerReady = false, pendingSaved = false, pendingReloaded = false;
        bool pendingWrongBindingRejected = false;
        bool resultRequiresM6 = false, pendingRejectedByPairVerify = false, resultLoaded = false;
        bool m6VerifiedForStore = false, resultSaved = false;
        bool publicM5ProfileValid = false, publicResultSaved = false;
        bool publicResultPairVerifyLoaded = false, publicResultNotSidecarEligible = false;
        HRESULT resultLoadHr = E_PENDING;
        TestWinrtApartment apartment;
        try
        {
            apartment.Initialize();
            TraceCredentialEnrollment("apartment initialized");
            CompanionLocalIdentity identity;
            CompanionLocalIdentity peerSigningIdentity;
            generated = SUCCEEDED(GenerateCompanionLocalIdentity(identity)) &&
                identity.Identifier.size() == 36 &&
                SUCCEEDED(GenerateCompanionLocalIdentity(peerSigningIdentity));
            TraceCredentialEnrollment("identities generated");
            CompanionIdentitySigner signer;
            signerReady = generated && SUCCEEDED(CreateCompanionLocalIdentitySigner(identity, signer));
            TraceCredentialEnrollment("signer created");
            if (signerReady)
            {
                auto syntheticInfo = RapportOpackValue::Map({
                    { "syntheticFixture", RapportOpackValue::Bool(true) }
                });
                std::array<uint8_t, Companion::Srp3072DigestBytes> syntheticKey{};
                syntheticKey.fill(0x31);
                std::vector<uint8_t> publicM5;
                RapportOpackValue publicM5Envelope;
                publicM5ProfileValid = SUCCEEDED(BuildCompanionPairSetupM5Frame(0, 9,
                    syntheticKey, reinterpret_cast<const uint8_t*>(identity.Identifier.data()),
                    identity.Identifier.size(), identity.PublicKey, syntheticInfo, syntheticInfo,
                    signer, publicM5)) && publicM5.size() > 4 &&
                    SUCCEEDED(DecodeRapportOpack(publicM5.data() + 4,
                        publicM5.size() - 4, publicM5Envelope)) &&
                    publicM5Envelope.Kind == RapportOpackValue::Type::Dictionary &&
                    publicM5Envelope.Dictionary.size() == 2 &&
                    publicM5Envelope.Dictionary[0].first == "_pd" &&
                    publicM5Envelope.Dictionary[1].first == "_x" &&
                    publicM5Envelope.Dictionary[1].second.Integer == 9;
                SecureZeroMemory(syntheticKey.data(), syntheticKey.size());
                if (!publicM5.empty()) SecureZeroMemory(publicM5.data(), publicM5.size());
            }
            static constexpr uint8_t message[] = { 'p','e','n','d','i','n','g' };
            std::array<uint8_t, 64> signature{};
            auto verifier = CreateSodiumEd25519PeerVerifier();
            pendingSaved = signerReady && SUCCEEDED(signer(message, sizeof(message), signature.data())) &&
                verifier && SUCCEEDED(verifier(identity.PublicKey, message, sizeof(message),
                    signature.data(), signature.size())) &&
                SUCCEEDED(SaveCompanionPendingCredential(pendingPath, std::string(64, 'a'), identity));
            TraceCredentialEnrollment("pending credential saved");
            SecureZeroMemory(signature.data(), signature.size());
            CompanionLocalIdentity resumedIdentity;
            pendingReloaded = pendingSaved && SUCCEEDED(InitializeCompanionPendingIdentityFromDpapiFile(
                pendingPath, std::string(64, 'a'), resumedIdentity)) &&
                resumedIdentity.Identifier == identity.Identifier &&
                resumedIdentity.PrivateSeed == identity.PrivateSeed &&
                resumedIdentity.PublicKey == identity.PublicKey;
            TraceCredentialEnrollment("pending credential reloaded");
            CompanionLocalIdentity wrongBindingIdentity;
            pendingWrongBindingRejected = pendingSaved && FAILED(
                InitializeCompanionPendingIdentityFromDpapiFile(
                    pendingPath, std::string(64, 'b'), wrongBindingIdentity)) &&
                wrongBindingIdentity.Identifier.empty();
            CompanionPairSetupIdentity unverifiedPeer{};
            resultRequiresM6 = SaveCompanionResultCredential(resultPath,
                std::string(64, 'a'), identity, unverifiedPeer) == E_INVALIDARG &&
                GetFileAttributesW(resultPath.c_str()) == INVALID_FILE_ATTRIBUTES;
            std::array<uint8_t, Companion::Srp3072DigestBytes> syntheticSessionKey{};
            for (size_t i = 0; i < syntheticSessionKey.size(); ++i)
                syntheticSessionKey[i] = static_cast<uint8_t>(i * 3 + 1);
            std::vector<uint8_t> m6Frame;
            CompanionPairSetupIdentity verifiedPeer;
            auto peerVerifier = CreateSodiumEd25519PeerVerifier();
            m6VerifiedForStore = pendingSaved && peerVerifier &&
                BuildCredentialM6Fixture(syntheticSessionKey, peerSigningIdentity, m6Frame) &&
                SUCCEEDED(DecodeAndVerifyCompanionPairSetupM6(syntheticSessionKey,
                    m6Frame.data(), m6Frame.size(), peerVerifier, verifiedPeer));
            TraceCredentialEnrollment("M6 verified");
            resultSaved = m6VerifiedForStore && SUCCEEDED(SaveCompanionResultCredential(
                resultPath, std::string(64, 'a'), identity, verifiedPeer));
            publicResultSaved = m6VerifiedForStore && SUCCEEDED(SaveCompanionResultCredential(
                publicResultPath, std::string(64, 'a'), identity, verifiedPeer, 0));
            SecureZeroMemory(syntheticSessionKey.data(), syntheticSessionKey.size());
            SecureZeroMemory(verifiedPeer.PublicKey.data(), verifiedPeer.PublicKey.size());
            SecureZeroMemory(verifiedPeer.VerifiedPeerProofTlv.data(), verifiedPeer.VerifiedPeerProofTlv.size());
            if (pendingSaved)
            {
                CompanionPairVerifyClient pendingClient;
                pendingRejectedByPairVerify = FAILED(InitializeCompanionPairVerifyClientFromDpapiFile(
                    pendingPath, std::string(64, 'a'), pendingClient)) &&
                    pendingClient.State() == CompanionPairVerifyState::Empty;
            }
            if (resultSaved)
            {
                CompanionPairVerifyClient resultClient;
                resultLoadHr = InitializeCompanionPairVerifyClientFromDpapiFile(
                    resultPath, std::string(64, 'a'), resultClient);
                CompanionPairVerifyM1 m1;
                resultLoaded = SUCCEEDED(resultLoadHr) && SUCCEEDED(resultClient.Start(m1)) &&
                    m1.AuthType == 8 && resultClient.State() == CompanionPairVerifyState::WaitingM2;
            }
            if (publicResultSaved)
            {
                CompanionPairVerifyClient publicClient;
                const HRESULT publicLoad = InitializeCompanionPairVerifyClientFromDpapiFile(
                    publicResultPath, std::string(64, 'a'), publicClient);
                CompanionPairVerifyM1 m1;
                publicResultPairVerifyLoaded = SUCCEEDED(publicLoad) &&
                    SUCCEEDED(publicClient.Start(m1)) && m1.AuthType == 8 &&
                    publicClient.State() == CompanionPairVerifyState::WaitingM2;
                CompanionLocalIdentity notSidecarEligible;
                publicResultNotSidecarEligible = FAILED(InitializeCompanionTrustedIdentityFromDpapiFile(
                    publicResultPath, std::string(64, 'a'), notSidecarEligible)) &&
                    !notSidecarEligible.HasDeviceIrk();
            }
            TraceCredentialEnrollment("result credential checked");
        }
        catch (...) { }
        const bool passed = generated && signerReady && pendingSaved && pendingReloaded &&
            pendingWrongBindingRejected && resultRequiresM6 &&
            m6VerifiedForStore && resultSaved && pendingRejectedByPairVerify && resultLoaded &&
            publicM5ProfileValid && publicResultSaved && publicResultPairVerifyLoaded &&
            publicResultNotSidecarEligible;
        if (!passed)
            std::fwprintf(stderr, L"Credential enrollment stages: generated=%u signer=%u pending=%u pending-reloaded=%u pending-wrong-binding-rejected=%u m6=%u m6-gate=%u pending-rejected=%u result-saved=%u result-loaded=%u load-hr=0x%08lX\n",
                generated, signerReady, pendingSaved, pendingReloaded, pendingWrongBindingRejected, m6VerifiedForStore,
                resultRequiresM6, pendingRejectedByPairVerify, resultSaved, resultLoaded,
                static_cast<unsigned long>(resultLoadHr));
        const auto deleteFixtureIfPresent = [](const std::wstring& path) {
            if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
            {
                const DWORD error = GetLastError();
                return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
            }
            return DeleteFileW(path.c_str()) != FALSE;
        };
        const bool fixturesRemoved = deleteFixtureIfPresent(pendingPath) &&
            deleteFixtureIfPresent(resultPath) && deleteFixtureIfPresent(publicResultPath) &&
            RemoveDirectoryW(folder.c_str()) != FALSE;
        if (!fixturesRemoved)
            std::fwprintf(stderr, L"Could not remove temporary credential-enrollment fixture directory: %ls\n",
                folder.c_str());
        return passed && fixturesRemoved;
    }

    bool TestCompanionPairVerifyTranscript()
    {
        static constexpr uint8_t clientId[] = "windows-test";
        static constexpr uint8_t peerId[] = "ipad-test";
        static constexpr uint8_t m4[] = { 6, 1, 4 };
        CompanionSigningPublicKey trustedPeer{};
        CompanionIdentitySigner signer;
        if (!CreateFixedTestEd25519Identity(signer, trustedPeer)) return false;
        auto verifier = CreateSodiumEd25519PeerVerifier();
        if (!verifier) return false;
        CompanionPairVerifyClient client;
        if (FAILED(client.Initialize(clientId, sizeof(clientId) - 1,
            peerId, sizeof(peerId) - 1, trustedPeer, 8, signer, verifier))) { return false; }

        CompanionPairVerifyM1 m1;
        std::vector<CompanionTlvItem> m1Fields;
        if (FAILED(client.Start(m1)) || m1.AuthType != 8 || m1.WireFrame.empty() ||
            FAILED(DecodeCompanionTlv8(m1.PairingData.data(), m1.PairingData.size(), m1Fields))) { return false; }
        if (m1Fields.size() != 2) { return false; }
        const auto* localState = &m1Fields[0];
        const auto* localPublic = &m1Fields[1];
        if (localState->Tag != 6 || localState->Value != std::vector<uint8_t>{1} ||
            localPublic->Tag != 3 || localPublic->Value.size() != 32) { return false; }

        RapportX25519KeyPair server;
        RapportX25519Key shared{};
        if (FAILED(server.Initialize()) ||
            FAILED(server.DeriveSharedSecret(client.LocalEphemeralPublicKey(), shared))) { return false; }
        static constexpr uint8_t pvSalt[] = "Pair-Verify-Encrypt-Salt";
        static constexpr uint8_t pvInfo[] = "Pair-Verify-Encrypt-Info";
        RapportX25519Key pvKey{};
        if (FAILED(DeriveRapportHkdfSha512(shared.data(), shared.size(),
            pvSalt, sizeof(pvSalt) - 1, pvInfo, sizeof(pvInfo) - 1, pvKey.data()))) { return false; }

        std::vector<uint8_t> peerSigned(server.PublicKey().begin(), server.PublicKey().end());
        peerSigned.insert(peerSigned.end(), std::begin(peerId), std::end(peerId) - 1);
        peerSigned.insert(peerSigned.end(), client.LocalEphemeralPublicKey().begin(), client.LocalEphemeralPublicKey().end());
        std::array<uint8_t, 64> peerSignature{};
        if (FAILED(signer(peerSigned.data(), peerSigned.size(), peerSignature.data()))) return false;
        std::vector<CompanionTlvItem> peerProof{
            { 1, std::vector<uint8_t>(std::begin(peerId), std::end(peerId) - 1) },
            { 10, std::vector<uint8_t>(peerSignature.begin(), peerSignature.end()) }
        };
        std::vector<uint8_t> peerProofTlv, encryptedM2, m2;
        if (FAILED(EncodeCompanionTlv8(peerProof, peerProofTlv))) { return false; }
        ChaCha20Poly1305Key peerCipher;
        static constexpr uint8_t nonceM2[] = { 0,0,0,0,'P','V','-','M','s','g','0','2' };
        if (FAILED(peerCipher.Initialize(pvKey.data(), pvKey.size())) ||
            FAILED(peerCipher.Encrypt(nonceM2, sizeof(nonceM2), nullptr, 0,
                peerProofTlv.data(), peerProofTlv.size(), encryptedM2))) { return false; }
        std::vector<CompanionTlvItem> m2Fields{
            { 6, { 2 } },
            { 3, std::vector<uint8_t>(server.PublicKey().begin(), server.PublicKey().end()) },
            { 5, std::move(encryptedM2) }
        };
        if (FAILED(EncodeCompanionTlv8(m2Fields, m2))) { return false; }
        std::vector<uint8_t> m2Frame;
        if (FAILED(EncodeCompanionPairVerifyFrame(6, 0, m2.data(), m2.size(), m2Frame))) { return false; }
        std::vector<uint8_t> m3Frame;
        if (FAILED(client.ReceiveM2Frame(m2Frame.data(), m2Frame.size(), m3Frame)) ||
            client.State() != CompanionPairVerifyState::WaitingM4) { return false; }

        CompanionPairVerifyResponse m3Response;
        if (FAILED(DecodeCompanionPairVerifyResponseFrame(m3Frame.data(), m3Frame.size(), m3Response))) { return false; }
        std::vector<CompanionTlvItem> m3Fields;
        if (FAILED(DecodeCompanionTlv8(m3Response.PairingData.data(), m3Response.PairingData.size(), m3Fields))) { return false; }
        const CompanionTlvItem* encryptedM3 = nullptr;
        for (const auto& field : m3Fields) { if (field.Tag == 5) { encryptedM3 = &field; } }
        static constexpr uint8_t nonceM3[] = { 0,0,0,0,'P','V','-','M','s','g','0','3' };
        std::vector<uint8_t> clearM3;
        if (!encryptedM3 || FAILED(peerCipher.Decrypt(nonceM3, sizeof(nonceM3), nullptr, 0,
            encryptedM3->Value.data(), encryptedM3->Value.size(), clearM3))) { return false; }
        std::vector<CompanionTlvItem> localProof;
        if (FAILED(DecodeCompanionTlv8(clearM3.data(), clearM3.size(), localProof)) || localProof.size() != 2) { return false; }
        const auto* localId = &localProof[0];
        const auto* localSignature = &localProof[1];
        std::vector<uint8_t> localSigned(client.LocalEphemeralPublicKey().begin(), client.LocalEphemeralPublicKey().end());
        localSigned.insert(localSigned.end(), std::begin(clientId), std::end(clientId) - 1);
        localSigned.insert(localSigned.end(), server.PublicKey().begin(), server.PublicKey().end());
        std::array<uint8_t, 64> expectedLocalSignature{};
        if (FAILED(signer(localSigned.data(), localSigned.size(), expectedLocalSignature.data()))) return false;
        if (localId->Tag != 1 || localId->Value != std::vector<uint8_t>(std::begin(clientId), std::end(clientId) - 1) ||
            localSignature->Tag != 10 || localSignature->Value !=
                std::vector<uint8_t>(expectedLocalSignature.begin(), expectedLocalSignature.end())) { return false; }

        RapportX25519Key expectedSend{}, expectedReceive{}, proofData{}, clientSend{}, clientReceive{};
        std::array<uint8_t, 64> proofSignature{};
        static constexpr uint8_t clientInfo[] = "ClientEncrypt-main";
        static constexpr uint8_t serverInfo[] = "ServerEncrypt-main";
        static constexpr uint8_t proofSalt[] = "IdentityProofClient-Salt";
        static constexpr uint8_t proofInfo[] = "IdentityProofClient-Info";
        std::vector<uint8_t> m4Frame;
        if (FAILED(EncodeCompanionPairVerifyFrame(6, 0, m4, sizeof(m4), m4Frame))) { return false; }
        if (FAILED(DeriveRapportHkdfSha512(shared.data(), shared.size(), nullptr, 0,
                clientInfo, sizeof(clientInfo) - 1, expectedSend.data())) ||
            FAILED(DeriveRapportHkdfSha512(shared.data(), shared.size(), nullptr, 0,
                serverInfo, sizeof(serverInfo) - 1, expectedReceive.data())) ||
            FAILED(DeriveRapportHkdfSha512(shared.data(), shared.size(),
                proofSalt, sizeof(proofSalt) - 1, proofInfo, sizeof(proofInfo) - 1, proofData.data())) ||
            FAILED(client.FinishM4Frame(m4Frame.data(), m4Frame.size(), true,
                clientSend, clientReceive, proofSignature)) ||
            client.State() != CompanionPairVerifyState::CompanionVerified ||
            clientSend != expectedSend || clientReceive != expectedReceive) { return false; }
        std::array<uint8_t, 64> expectedProof{};
        if (FAILED(signer(proofData.data(), proofData.size(), expectedProof.data()))) return false;
        const bool proofMatches = proofSignature == expectedProof;
        SecureZeroMemory(shared.data(), shared.size());
        SecureZeroMemory(pvKey.data(), pvKey.size());
        SecureZeroMemory(proofData.data(), proofData.size());
        SecureZeroMemory(clientSend.data(), clientSend.size());
        SecureZeroMemory(clientReceive.data(), clientReceive.size());
        SecureZeroMemory(proofSignature.data(), proofSignature.size());
        return proofMatches;
    }

    class SyntheticPairSetupChannel final
    {
    public:
        SyntheticPairSetupChannel(const Ipv6TcpEthernetConfig& peer,
            const NcmNtb16Limits& limits)
            : m_Peer(peer), m_Limits(limits) {}

        bool IsOpen() const noexcept { return true; }

        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error)
        {
            error = ERROR_SUCCESS;
            NcmNtb16DecodedBlock block{};
            if (!DecodeNcmNtb16(bytes, size, m_Limits, false, block))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            for (const auto& frame : block.Frames)
            {
                Ipv6TcpSegment sent{};
                if (!ParseIpv6TcpEthernetFrame(m_Peer, frame.data(), frame.size(), sent))
                {
                    ++UnparsedFrames;
                    continue;
                }
                if (sent.Flags == Ipv6TcpSyn)
                {
                    std::vector<uint8_t> synAck;
                    if (!BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence,
                            sent.Sequence + 1, Ipv6TcpSyn | Ipv6TcpAck, 4096,
                            nullptr, 0, nullptr, 0, synAck) || !QueueFrame(synAck))
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                    continue;
                }
                if (!sent.Payload.empty())
                {
                    ++ApplicationWrites;
                    if (sent.Payload[0] != 3 || !QueueM2(sent.Sequence +
                            static_cast<uint32_t>(sent.Payload.size())))
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                }
            }
            ++WriteCount;
            return true;
        }

        bool ReadTransfer(DWORD, DiagnosticNcmBulkReadResult& result, DWORD& error)
        {
            error = ERROR_SUCCESS;
            result = {};
            if (m_Inputs.empty())
            {
                result.Status = DiagnosticNcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            result.Bytes = std::move(m_Inputs.front());
            m_Inputs.erase(m_Inputs.begin());
            result.Status = DiagnosticNcmBulkReadResult::Outcome::Completed;
            return true;
        }

        size_t ApplicationWrites = 0;
        size_t WriteCount = 0;
        size_t UnparsedFrames = 0;

    private:
        bool QueueFrame(const std::vector<uint8_t>& frame)
        {
            std::vector<uint8_t> ntb;
            if (!EncodeNcmNtb16({ frame }, m_Limits, m_InputSequence++, ntb)) return false;
            m_Inputs.push_back(std::move(ntb));
            return true;
        }

        bool QueueM2(uint32_t clientAcknowledgment)
        {
            std::array<uint8_t, 16> salt{};
            std::array<uint8_t, 384> serverPublic{};
            std::vector<uint8_t> pairingData, body, rapport;
            if (FAILED(EncodeCompanionTlv8({ { 2, { salt.begin(), salt.end() } },
                    { 3, { serverPublic.begin(), serverPublic.end() } }, { 6, { 2 } } }, pairingData)) ||
                FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                    { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                    { "_x", RapportOpackValue::UInt(1) }
                }), body)) || body.size() > 0xFFFFFF) return false;
            rapport = { 4, static_cast<uint8_t>(body.size() >> 16),
                static_cast<uint8_t>(body.size() >> 8), static_cast<uint8_t>(body.size()) };
            rapport.insert(rapport.end(), body.begin(), body.end());
            std::vector<uint8_t> response;
            if (!BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence + 1,
                    clientAcknowledgment, Ipv6TcpAck | Ipv6TcpPsh, 4096,
                    nullptr, 0, rapport.data(), rapport.size(), response)) return false;
            return QueueFrame(response);
        }

        Ipv6TcpEthernetConfig m_Peer;
        NcmNtb16Limits m_Limits;
        uint16_t m_InputSequence = 1;
        const uint32_t m_ServerSequence = 0x55667788;
        std::vector<std::vector<uint8_t>> m_Inputs;
    };

    class SyntheticRapportChannel final
    {
    public:
        SyntheticRapportChannel(const Ipv6TcpEthernetConfig& peer,
            const NcmNtb16Limits& limits, RapportAeadStream& rapport,
            uint32_t serverSequence, uint16_t inputSequence, bool corruptResponse = false,
            bool malformedStreamResponse = false, bool injectIncomingRequest = false,
            bool injectPureAckBeforeResponse = false)
            : m_Peer(peer), m_Limits(limits), m_Rapport(rapport),
              m_ServerSequence(serverSequence), m_InputSequence(inputSequence),
              m_CorruptResponse(corruptResponse),
              m_MalformedStreamResponse(malformedStreamResponse),
              m_InjectIncomingRequest(injectIncomingRequest),
              m_InjectPureAckBeforeResponse(injectPureAckBeforeResponse) {}

        bool IsOpen() const noexcept { return true; }

        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error)
        {
            error = ERROR_SUCCESS;
            NcmNtb16DecodedBlock block{};
            if (!DecodeNcmNtb16(bytes, size, m_Limits, false, block))
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            for (const auto& frame : block.Frames)
            {
                Ipv6TcpSegment sent{};
                if (!ParseIpv6TcpEthernetFrame(m_Peer, frame.data(), frame.size(), sent))
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                m_ClientNextSequence = sent.Sequence + static_cast<uint32_t>(sent.Payload.size()) +
                    ((sent.Flags & Ipv6TcpSyn) ? 1u : 0u) + ((sent.Flags & Ipv6TcpFin) ? 1u : 0u);
                if (sent.Payload.empty()) continue;

                uint8_t tag = 0;
                std::vector<uint8_t> plaintext;
                RapportOpackValue request;
                uint32_t xid = 0;
                uint8_t messageType = 0;
                if (FAILED(m_Rapport.DecryptFrame(sent.Payload.data(), sent.Payload.size(), tag, plaintext)) ||
                    (tag != 0x08 && tag != 0x0C) ||
                    FAILED(DecodeRapportOpack(plaintext.data(), plaintext.size(), request)) ||
                    FAILED(ReadRapportEnvelopeType(request, messageType)) ||
                    FAILED(ReadRapportEnvelopeXid(request, xid)) || xid == 0)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (messageType == RapportEnvelopeResponseType)
                {
                    if (tag != 0x08)
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                    LastResponse = std::move(request);
                    LastResponseFrameTag = tag;
                    std::vector<uint8_t> ethernet, ntb;
                    if (!BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence,
                            sent.Sequence + static_cast<uint32_t>(sent.Payload.size()),
                            Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, ethernet) ||
                        !EncodeNcmNtb16({ ethernet }, m_Limits, m_InputSequence++, ntb))
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                    m_Inputs.push_back(std::move(ntb));
                    ++ApplicationWrites;
                    continue;
                }
                if (messageType != RapportEnvelopeRequestType || tag != 0x0C)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                LastRequest = std::move(request);
                RapportRequestEnvelope decodedRequest{};
                if (FAILED(ReadRapportRequestEnvelope(LastRequest, decodedRequest)))
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                std::vector<std::vector<uint8_t>> peerMessages;
                if (m_InjectIncomingRequest)
                {
                    auto incomingBody = RapportOpackValue::Map({
                        { "_streamID", RapportOpackValue::String("ipad-stream-1") },
                        { "_streamPort", RapportOpackValue::UInt(49152) },
                        { "_streamType", RapportOpackValue::UInt(3) },
                        { "_streamFlags", RapportOpackValue::UInt(2) },
                        { "_tf", RapportOpackValue::UInt(0) },
                        { "_streamAddr", RapportOpackValue::String("fe80::5678") },
                        { "_streamMACAddr", RapportOpackValue::Data({ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }) },
                        { "_streamSrv", RapportOpackValue::String("com.apple.sidecar") }
                    });
                    std::vector<uint8_t> incomingPlaintext, incomingFrame;
                    if (FAILED(EncodeRapportRequestEnvelope(xid, "_streamStart", incomingBody,
                            false, incomingPlaintext)) ||
                        FAILED(m_Rapport.EncryptFrame(0x08, incomingPlaintext.data(),
                            incomingPlaintext.size(), incomingFrame)) || incomingFrame.empty())
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                    peerMessages.push_back(std::move(incomingFrame));
                    m_InjectIncomingRequest = false;
                }
                auto streamOptions = decodedRequest.RequestId == "_sessionStart"
                    ? RapportOpackValue::Map({
                        { "_sid", RapportOpackValue::UInt(99) }
                    })
                    : m_MalformedStreamResponse
                    ? RapportOpackValue::Map({
                        { "_streamAddr", RapportOpackValue::String("fe80::1234") },
                        { "_streamPort", RapportOpackValue::UInt(62001) }
                    })
                    : RapportOpackValue::Map({
                        { "_streamAddr", RapportOpackValue::String("fe80::1234") },
                        { "_streamPort", RapportOpackValue::UInt(62001) },
                        { "_streamKey", RapportOpackValue::Data(std::vector<uint8_t>(32, 0xA5)) },
                        { "_streamMACAddr", RapportOpackValue::Data({ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }) }
                    });
                std::vector<uint8_t> responsePlaintext, responseFrame, ethernet, ntb, responseBytes;
                if (FAILED(EncodeRapportResponseEnvelope(xid, streamOptions, responsePlaintext)) ||
                    FAILED(m_Rapport.EncryptFrame(0x08, responsePlaintext.data(),
                        responsePlaintext.size(), responseFrame)) || responseFrame.empty())
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (m_CorruptResponse) responseFrame.back() ^= 0x80;
                responseBytes.reserve(responsePlaintext.size() + responseFrame.size());
                for (const auto& message : peerMessages)
                    responseBytes.insert(responseBytes.end(), message.begin(), message.end());
                responseBytes.insert(responseBytes.end(), responseFrame.begin(), responseFrame.end());
                if (m_InjectPureAckBeforeResponse)
                {
                    std::vector<uint8_t> ackEthernet, ackNtb;
                    if (!BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence,
                            sent.Sequence + static_cast<uint32_t>(sent.Payload.size()),
                            Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, ackEthernet) ||
                        !EncodeNcmNtb16({ ackEthernet }, m_Limits, m_InputSequence++, ackNtb))
                    {
                        error = ERROR_INVALID_DATA;
                        return false;
                    }
                    m_Inputs.push_back(std::move(ackNtb));
                }
                if (
                    !BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence,
                        sent.Sequence + static_cast<uint32_t>(sent.Payload.size()),
                        Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                        responseBytes.data(), responseBytes.size(), ethernet) ||
                    !EncodeNcmNtb16({ ethernet }, m_Limits, m_InputSequence++, ntb))
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                m_ServerSequence += static_cast<uint32_t>(responseBytes.size());
                m_Inputs.push_back(std::move(ntb));
                ++ApplicationWrites;
            }
            return true;
        }

        bool ReadTransfer(DWORD, DiagnosticNcmBulkReadResult& result, DWORD& error)
        {
            error = ERROR_SUCCESS;
            result = {};
            if (m_Inputs.empty())
            {
                result.Status = DiagnosticNcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            result.Bytes = std::move(m_Inputs.front());
            m_Inputs.erase(m_Inputs.begin());
            result.Status = DiagnosticNcmBulkReadResult::Outcome::Completed;
            return true;
        }

        bool QueueInboundRequest(uint32_t xid, std::string_view requestId,
            const RapportOpackValue& body)
        {
            std::vector<uint8_t> plaintext, frame, ethernet, ntb;
            if (FAILED(EncodeRapportRequestEnvelope(xid, requestId, body, false, plaintext)) ||
                FAILED(m_Rapport.EncryptFrame(0x08, plaintext.data(), plaintext.size(), frame)) ||
                frame.empty() ||
                !BuildIpv6TcpEthernetFrame(m_Peer, m_ServerSequence, m_ClientNextSequence,
                    Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0, frame.data(), frame.size(), ethernet) ||
                !EncodeNcmNtb16({ ethernet }, m_Limits, m_InputSequence++, ntb))
                return false;
            m_ServerSequence += static_cast<uint32_t>(frame.size());
            m_Inputs.push_back(std::move(ntb));
            return true;
        }

        RapportOpackValue LastRequest{};
        RapportOpackValue LastResponse{};
        uint8_t LastResponseFrameTag = 0;
        size_t ApplicationWrites = 0;
        uint32_t NextServerSequence() const noexcept { return m_ServerSequence; }

    private:
        Ipv6TcpEthernetConfig m_Peer;
        NcmNtb16Limits m_Limits;
        RapportAeadStream& m_Rapport;
        uint32_t m_ServerSequence;
        uint32_t m_ClientNextSequence = 0;
        uint16_t m_InputSequence;
        bool m_CorruptResponse;
        bool m_MalformedStreamResponse;
        bool m_InjectIncomingRequest;
        bool m_InjectPureAckBeforeResponse;
        std::vector<std::vector<uint8_t>> m_Inputs;
    };

    bool TestCompanionNcmPairSetupPumpStopsForUserPin()
    {
        CompanionLocalIdentity identity;
        if (FAILED(GenerateCompanionLocalIdentity(identity))) return false;
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        NcmNtb16Limits limits{}; limits.MaxSize = 4096; limits.Divisor = 4;
        limits.Alignment = 4; limits.MaxDatagrams = 16; limits.MaxFrame = 1514;
        NcmIpv6TcpRequestStream link(tx, 0x10203040, {}, limits, limits, 20);
        auto syntheticInfo = RapportOpackValue::Map({
            { "syntheticFixture", RapportOpackValue::Bool(true) }
        });
        NcmIpv6TcpRequestStream collisionLink(tx, 0x1020303F, {}, limits, limits, 20);
        CompanionNcmPairSetup collisionSession(collisionLink, identity, std::string(64, 'a'),
            L"build\\same-pairsetup-credential.dpapi", L"BUILD\\SAME-PAIRSETUP-CREDENTIAL.DPAPI",
            syntheticInfo, syntheticInfo, 3, 0);
        std::vector<uint8_t> collisionOutput;
        if (collisionSession.Start(collisionOutput) || !collisionOutput.empty() ||
            collisionSession.CurrentState() != CompanionNcmPairSetup::State::Failed ||
            collisionLink.CurrentState() != Ipv6TcpRequestStream::State::Idle) return false;

        NcmIpv6TcpRequestStream aliasCollisionLink(tx, 0x1020303E, {}, limits, limits, 20);
        CompanionNcmPairSetup aliasCollisionSession(aliasCollisionLink, identity,
            std::string(64, 'a'), L"build\\same-pairsetup-credential.dpapi",
            L"BUILD/./SAME-PAIRSETUP-CREDENTIAL.DPAPI", syntheticInfo, syntheticInfo, 3, 0);
        if (aliasCollisionSession.Start(collisionOutput) || !collisionOutput.empty() ||
            aliasCollisionSession.CurrentState() != CompanionNcmPairSetup::State::Failed ||
            aliasCollisionLink.CurrentState() != Ipv6TcpRequestStream::State::Idle) return false;

        // Win32 treats trailing periods/spaces in path components as aliases.
        // Reject these before opening TCP; otherwise M5 may be sent and the M6
        // verified credential can fail to save over the pending record.
        NcmIpv6TcpRequestStream trailingDotCollisionLink(tx, 0x1020303D, {}, limits, limits, 20);
        CompanionNcmPairSetup trailingDotCollisionSession(trailingDotCollisionLink, identity,
            std::string(64, 'a'), L"build\\same-pairsetup-credential.dpapi",
            L"build\\same-pairsetup-credential.dpapi.", syntheticInfo, syntheticInfo, 3, 0);
        if (trailingDotCollisionSession.Start(collisionOutput) || !collisionOutput.empty() ||
            trailingDotCollisionSession.CurrentState() != CompanionNcmPairSetup::State::Failed ||
            trailingDotCollisionLink.CurrentState() != Ipv6TcpRequestStream::State::Idle) return false;

        NcmIpv6TcpRequestStream trailingSpaceCollisionLink(tx, 0x1020303C, {}, limits, limits, 20);
        CompanionNcmPairSetup trailingSpaceCollisionSession(trailingSpaceCollisionLink, identity,
            std::string(64, 'a'), L"build\\same-pairsetup-credential.dpapi",
            L"build\\same-pairsetup-credential.dpapi ", syntheticInfo, syntheticInfo, 3, 0);
        if (trailingSpaceCollisionSession.Start(collisionOutput) || !collisionOutput.empty() ||
            trailingSpaceCollisionSession.CurrentState() != CompanionNcmPairSetup::State::Failed ||
            trailingSpaceCollisionLink.CurrentState() != Ipv6TcpRequestStream::State::Idle) return false;

        CompanionNcmPairSetup session(link, identity, std::string(64, 'c'),
            L"build\\pairsetup-pump-pending.bin", L"build\\pairsetup-pump-result.bin",
            syntheticInfo, syntheticInfo, 3, 0);
        SyntheticPairSetupChannel channel(rx, limits);
        std::vector<uint8_t> initialOutput;
        if (!session.Start(initialOutput)) return false;
        const auto report = RunNativeCompanionPairSetup(channel, session, initialOutput, 5000);
        bool pinRequested = false;
        const auto requestPinWithoutProvidingIt = [&pinRequested](std::string&) {
            pinRequested = true;
            return false;
        };
        const std::vector<uint8_t> noInitialOutput;
        const auto resumed = RunNativeCompanionPairSetup(channel, session, noInitialOutput,
            5000, requestPinWithoutProvidingIt);
        const bool passed = report.Status == NativeCompanionPairSetupReport::Result::AwaitingOperatorPin &&
            report.OutputNtbCount == channel.WriteCount && report.InputTransferCount == 2 &&
            session.CurrentState() == CompanionNcmPairSetup::State::WaitingPassword &&
            channel.ApplicationWrites == 1 && channel.UnparsedFrames == 0 && pinRequested &&
            resumed.Status == NativeCompanionPairSetupReport::Result::AwaitingOperatorPin &&
            resumed.InputTransferCount == 0 && resumed.OutputNtbCount == 0;
        if (!passed) wprintf(L"Pair-Setup pump synthetic state: status=%u inputs=%llu outputs=%llu writes=%llu app=%llu unparsed=%llu session=%u error=%lu\n",
            static_cast<unsigned>(report.Status), static_cast<unsigned long long>(report.InputTransferCount),
            static_cast<unsigned long long>(report.OutputNtbCount), static_cast<unsigned long long>(channel.WriteCount),
            static_cast<unsigned long long>(channel.ApplicationWrites), static_cast<unsigned long long>(channel.UnparsedFrames),
            static_cast<unsigned>(session.CurrentState()),
            static_cast<unsigned long>(report.Win32Error));
        return passed;
    }

    bool TestNativeCompanionPairingRequiresOpenChannel()
    {
        class ClosedChannel final
        {
        public:
            bool IsOpen() const noexcept { return false; }
            const NcmNtb16Limits& InputLimits() const noexcept { return Limits; }
            const NcmNtb16Limits& OutputLimits() const noexcept { return Limits; }
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            { error = ERROR_INVALID_HANDLE; return false; }
            bool ReadTransfer(DWORD, DiagnosticNcmBulkReadResult&, DWORD& error)
            { error = ERROR_INVALID_HANDLE; return false; }
            NcmNtb16Limits Limits{};
        } channel;
        CompanionLocalIdentity identity;
        const RapportOpackValue info{};
        const auto report = RunNativeCompanionPairing(channel, 5000, 5000,
            identity, std::string(64, 'd'), L"pending.bin", L"result.bin", info, info);
        NcmNtb16Limits limits{};
        Ipv6TcpEthernetConfig tcpConfig{};
        NcmIpv6TcpRequestStream link(tcpConfig, 1, {}, limits, limits);
        CompanionPairVerifyClient verifier;
        CompanionNcmPairVerify pairVerify(verifier, link, true);
        const auto rapport = RunNativeRapportRequest(channel, pairVerify,
            "_systemInfo", info, false, 0x0C, 5000);
        return report.Discovery.Status == NativeNcmDiscoveryReport::Result::IoFailure &&
            !report.Discovery.CompanionTcpStream && !report.PairSetupStarted &&
            report.PairSetup.Status == NativeCompanionPairSetupReport::Result::ProtocolFailure &&
            rapport.Status == NativeRapportRequestReport::Result::ProtocolFailure;
    }

    bool TestCompanionNcmPairSetupStopsForUserPin()
    {
        CompanionLocalIdentity identity;
        if (FAILED(GenerateCompanionLocalIdentity(identity))) return false;

        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        NcmNtb16Limits limits{}; limits.MaxSize = 4096; limits.Divisor = 4;
        limits.Alignment = 4; limits.MaxDatagrams = 16; limits.MaxFrame = 1514;
        NcmIpv6TcpRequestStream link(tx, 0x10203040, {}, limits, limits, 20);
        auto syntheticInfo = RapportOpackValue::Map({
            { "syntheticFixture", RapportOpackValue::Bool(true) }
        });
        CompanionNcmPairSetup session(link, identity, std::string(64, 'a'),
            L"build\\pairsetup-ncm-test-pending.bin", L"build\\pairsetup-ncm-test-result.bin",
            syntheticInfo, syntheticInfo, 3, 0);

        std::vector<uint8_t> outNtb, inNtb;
        NcmNtb16DecodedBlock decoded{};
        if (!session.Start(outNtb) || session.CurrentState() != CompanionNcmPairSetup::State::TcpHandshake ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 || decoded.Frames[0][67] != Ipv6TcpSyn) return false;
        const std::vector<uint8_t> originalSyn = decoded.Frames[0];
        session.OutputWriteCompleted();
        std::vector<uint8_t> retryNtb;
        if (!session.PrepareRetransmission(retryNtb) ||
            !DecodeNcmNtb16(retryNtb.data(), retryNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 || decoded.Frames[0] != originalSyn) return false;
        session.OutputWriteCompleted();

        std::vector<uint8_t> synAck;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, synAck) ||
            !EncodeNcmNtb16({ synAck }, limits, 1, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb)) return false;
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1)
            return false;
        Ipv6TcpSegment outbound{};
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < 5 || outbound.Payload[0] != 3) return false;
        RapportOpackValue m1Envelope;
        if (FAILED(DecodeRapportOpack(outbound.Payload.data() + 4, outbound.Payload.size() - 4, m1Envelope)) ||
            m1Envelope.Kind != RapportOpackValue::Type::Dictionary) return false;
        const auto passwordType = std::find_if(m1Envelope.Dictionary.begin(), m1Envelope.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_pwTy"; });
        if (passwordType == m1Envelope.Dictionary.end() ||
            passwordType->second.Kind != RapportOpackValue::Type::UnsignedInteger ||
            passwordType->second.Integer != 3) return false;
        const uint32_t m1Sequence = outbound.Sequence;
        const uint32_t m1Length = static_cast<uint32_t>(outbound.Payload.size());
        session.OutputWriteCompleted();

        std::array<uint8_t, 16> salt{};
        std::array<uint8_t, 384> serverPublic{};
        std::vector<uint8_t> pairingData, responsePayload, m2Frame;
        if (FAILED(EncodeCompanionTlv8({ { 2, { salt.begin(), salt.end() } },
                { 3, { serverPublic.begin(), serverPublic.end() } }, { 6, { 2 } } }, pairingData)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(std::move(pairingData)) },
                { "_x", RapportOpackValue::UInt(1) }
            }), responsePayload))) return false;
        if (responsePayload.size() > 0xFFFFFF) return false;
        m2Frame = { 4, static_cast<uint8_t>(responsePayload.size() >> 16),
            static_cast<uint8_t>(responsePayload.size() >> 8), static_cast<uint8_t>(responsePayload.size()) };
        m2Frame.insert(m2Frame.end(), responsePayload.begin(), responsePayload.end());

        std::vector<uint8_t> peerTcp, outAck;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789, 0x10203041 + m1Length,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0, m2Frame.data(), m2Frame.size(), peerTcp) ||
            !EncodeNcmNtb16({ peerTcp }, limits, 2, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck) || outAck.empty()) return false;
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || !outNtb.empty() ||
            session.CurrentState() != CompanionNcmPairSetup::State::WaitingPassword ||
            session.LastXid() != 1) return false;
        std::vector<uint8_t> forbiddenOutput;
        if (session.SubmitPassword({}, forbiddenOutput) != E_UNEXPECTED || !forbiddenOutput.empty() ||
            session.CurrentState() != CompanionNcmPairSetup::State::WaitingPassword || session.LastXid() != 1)
            return false;
        if (session.PrepareRetransmission(retryNtb) || !retryNtb.empty()) return false;
        session.Cancel();
        if (session.CurrentState() != CompanionNcmPairSetup::State::Failed || m1Sequence != 0x10203041)
            return false;

        NcmIpv6TcpRequestStream establishedLink(tx, 0xA0B0C0D0, {}, limits, limits, 40);
        if (!establishedLink.Start(outNtb)) return false;
        establishedLink.OutputWriteCompleted();
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0xA0B0C0D1,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, synAck) ||
            !EncodeNcmNtb16({ synAck }, limits, 41, inNtb) ||
            !establishedLink.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty())
            return false;
        establishedLink.OutputWriteCompleted();
        CompanionNcmPairSetup continued(establishedLink, identity, std::string(64, 'b'),
            L"build\\pairsetup-ncm-test-pending-continued.bin",
            L"build\\pairsetup-ncm-test-result-continued.bin", syntheticInfo, syntheticInfo, 3, 0);
        if (!continued.StartOnEstablishedTcp(outNtb) ||
            continued.CurrentState() != CompanionNcmPairSetup::State::WaitingM2 ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < 5 || outbound.Payload[0] != 3) return false;
        continued.Cancel();
        return true;
    }

    bool TestCompanionNcmPairSetupSyntheticM2ToM3()
    {
        const auto fail = [](int line)
        {
            std::fwprintf(stderr, L"Synthetic Pair-Setup M2-to-M3 fixture failed at line %d.\n", line);
            return false;
        };
        CompanionLocalIdentity identity;
        if (FAILED(GenerateCompanionLocalIdentity(identity))) return fail(__LINE__);
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac);
        std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        NcmNtb16Limits limits{}; limits.MaxSize = 4096; limits.Divisor = 4;
        limits.Alignment = 4; limits.MaxDatagrams = 16; limits.MaxFrame = 1514;
        NcmIpv6TcpRequestStream link(tx, 0x10203040, {}, limits, limits, 20);
        auto syntheticInfo = RapportOpackValue::Map({
            { "syntheticFixture", RapportOpackValue::Bool(true) }
        });
        CompanionNcmPairSetup session(link, identity, std::string(64, 'e'),
            L"build\\unused-synthetic-pending.dpapi", L"build\\unused-synthetic-result.dpapi",
            syntheticInfo, syntheticInfo, 10, 0);

        std::vector<uint8_t> outNtb, inNtb;
        NcmNtb16DecodedBlock decoded{};
        if (!session.Start(outNtb) ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
                decoded.Frames.size() != 1 || decoded.Frames[0][67] != Ipv6TcpSyn) return fail(__LINE__);
        session.OutputWriteCompleted();

        std::vector<uint8_t> synAck;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, synAck) ||
            !EncodeNcmNtb16({ synAck }, limits, 1, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb)) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1)
            return fail(__LINE__);
        Ipv6TcpSegment outbound{};
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < RapportFrameHeaderSize || outbound.Payload[0] != 3) return fail(__LINE__);
        RapportOpackValue m1Envelope;
        if (FAILED(DecodeRapportOpack(outbound.Payload.data() + RapportFrameHeaderSize,
                outbound.Payload.size() - RapportFrameHeaderSize, m1Envelope)) ||
            m1Envelope.Kind != RapportOpackValue::Type::Dictionary || m1Envelope.Dictionary.size() != 4 ||
            m1Envelope.Dictionary[1].first != "_auTy" || m1Envelope.Dictionary[1].second.Integer != 8 ||
            m1Envelope.Dictionary[2].first != "_pwTy" || m1Envelope.Dictionary[2].second.Integer != 10)
            return fail(__LINE__);
        const uint32_t m1Sequence = outbound.Sequence;
        const uint32_t m1Length = static_cast<uint32_t>(outbound.Payload.size());
        session.OutputWriteCompleted();

        std::array<uint8_t, 16> salt{};
        for (size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<uint8_t>(0x20 + i);
        std::array<uint8_t, Companion::Srp3072PublicBytes> serverPublic{};
        serverPublic.back() = 2; // Nonzero, in-range synthetic SRP B; not an iPad challenge.
        std::vector<uint8_t> m2Tlv, m2Body, m2Frame;
        if (FAILED(EncodeCompanionTlv8({
                { 6, { 2 } }, { 2, { salt.begin(), salt.end() } },
                { 3, { serverPublic.begin(), serverPublic.end() } },
            }, m2Tlv)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(std::move(m2Tlv)) },
                { "_x", RapportOpackValue::UInt(1) },
            }), m2Body)) || m2Body.size() > 0xFFFFFF) return fail(__LINE__);
        m2Frame = { 4, static_cast<uint8_t>(m2Body.size() >> 16),
            static_cast<uint8_t>(m2Body.size() >> 8), static_cast<uint8_t>(m2Body.size()) };
        m2Frame.insert(m2Frame.end(), m2Body.begin(), m2Body.end());
        std::vector<uint8_t> peerFrame;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789, m1Sequence + m1Length,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                m2Frame.data(), m2Frame.size(), peerFrame) ||
            !EncodeNcmNtb16({ peerFrame }, limits, 2, inNtb) ||
                !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty()) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || !outNtb.empty() ||
            session.CurrentState() != CompanionNcmPairSetup::State::WaitingPassword ||
            session.LastXid() != 1) return fail(__LINE__);

        std::array<uint8_t, Companion::Srp3072PrivateBytes> privateValue{};
        for (size_t i = 0; i < privateValue.size(); ++i) privateValue[i] = static_cast<uint8_t>(i + 1);
        const HRESULT m3SubmitHr = session.SubmitPasswordForTesting(
            "550E8400-E29B-41D4-A716-446655440000", privateValue, outNtb);
        if (FAILED(m3SubmitHr))
        {
            std::fwprintf(stderr, L"SubmitPasswordForTesting failed: 0x%08lX.\n", static_cast<unsigned long>(m3SubmitHr));
            return fail(__LINE__);
        }
        if (outNtb.empty() || session.CurrentState() != CompanionNcmPairSetup::State::WaitingM4 ||
            session.LastXid() != 2)
        {
            std::fwprintf(stderr, L"M3 state/output mismatch: bytes=%zu state=%u xid=%u.\n",
                outNtb.size(), static_cast<unsigned>(session.CurrentState()), session.LastXid());
            return fail(__LINE__);
        }
        if (!DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1)
        {
            std::fwprintf(stderr, L"M3 NTB decode failed: bytes=%zu frames=%zu.\n", outNtb.size(), decoded.Frames.size());
            return fail(__LINE__);
        }
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound))
            return fail(__LINE__);
        if (outbound.Sequence != m1Sequence + m1Length || outbound.Payload.size() < RapportFrameHeaderSize)
        {
            std::fwprintf(stderr, L"M3 TCP mismatch: seq=%u expected=%u payload=%zu.\n",
                outbound.Sequence, m1Sequence + m1Length, outbound.Payload.size());
            return fail(__LINE__);
        }
        if (outbound.Payload[0] != 4)
        {
            std::fwprintf(stderr, L"Unexpected Pair-Setup M3 Rapport frame tag: %u (payload=%zu, hr=0x%08lX).\n",
                outbound.Payload[0], outbound.Payload.size(), static_cast<unsigned long>(m3SubmitHr));
            return fail(__LINE__);
        }

        RapportOpackValue m3Envelope;
        uint32_t m3Xid = 0;
        std::vector<CompanionTlvItem> m3Fields;
        const bool validM3 = SUCCEEDED(DecodeRapportOpack(outbound.Payload.data() + RapportFrameHeaderSize,
                outbound.Payload.size() - RapportFrameHeaderSize, m3Envelope)) &&
            SUCCEEDED(ReadRapportEnvelopeXid(m3Envelope, m3Xid)) && m3Xid == 2 &&
            m3Envelope.Kind == RapportOpackValue::Type::Dictionary &&
            m3Envelope.Dictionary.size() == 4 &&
            m3Envelope.Dictionary[0].first == "_pd" &&
            m3Envelope.Dictionary[1].first == "_auTy" && m3Envelope.Dictionary[1].second.Integer == 8 &&
            m3Envelope.Dictionary[2].first == "_pwTy" && m3Envelope.Dictionary[2].second.Integer == 10 &&
            m3Envelope.Dictionary[0].second.Kind == RapportOpackValue::Type::Data &&
            SUCCEEDED(DecodeCompanionTlv8(m3Envelope.Dictionary[0].second.Bytes.data(),
                m3Envelope.Dictionary[0].second.Bytes.size(), m3Fields)) && m3Fields.size() == 3 &&
            m3Fields[0].Tag == 6 && m3Fields[0].Value == std::vector<uint8_t>{ 3 } &&
            m3Fields[1].Tag == 3 && m3Fields[1].Value.size() == Companion::Srp3072PublicBytes &&
            m3Fields[2].Tag == 4 && m3Fields[2].Value.size() == Companion::Srp3072DigestBytes;
        session.Cancel();
        SecureZeroMemory(privateValue.data(), privateValue.size());
        SecureZeroMemory(serverPublic.data(), serverPublic.size());
        if (!validM3) return fail(__LINE__);
        if (session.CurrentState() != CompanionNcmPairSetup::State::Failed) return fail(__LINE__);
        return true;
    }

    bool TestDiagnosticBulkReadCompletionValidation()
    {
        using namespace opensidecar::usb;
        const uint8_t payload[] = { 0x4E, 0x43, 0x4D, 0x48, 0x10, 0x20 };
        BulkReply reply{ 1, 0, 0, sizeof(payload), 0, 512 };
        std::vector<uint8_t> transfer(sizeof(reply) + sizeof(payload));
        std::memcpy(transfer.data(), &reply, sizeof(reply));
        std::memcpy(transfer.data() + sizeof(reply), payload, sizeof(payload));
        std::vector<uint8_t> actual;
        bool shortPacket = true;
        if (!DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(transfer.data(),
                static_cast<DWORD>(transfer.size()), 4096, 512, actual, shortPacket) ||
            actual != std::vector<uint8_t>(std::begin(payload), std::end(payload)) || shortPacket)
            return false;

        BulkReply timeoutReply{ 1, 0xC00000B5UL, 0xC0010000UL, 0, 0, 512 };
        std::vector<uint8_t> timeoutTransfer(sizeof(timeoutReply));
        std::memcpy(timeoutTransfer.data(), &timeoutReply, sizeof(timeoutReply));
        DiagnosticNcmBulkReadResult timeoutResult{};
        if (!DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(timeoutTransfer.data(),
                static_cast<DWORD>(timeoutTransfer.size()), 4096, 512, timeoutResult) ||
            timeoutResult.Status != DiagnosticNcmBulkReadResult::Outcome::TimedOut ||
            !timeoutResult.Bytes.empty() || timeoutResult.Actual != 0)
            return false;
        timeoutReply.usbStatus = 0;
        std::memcpy(timeoutTransfer.data(), &timeoutReply, sizeof(timeoutReply));
        if (DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(timeoutTransfer.data(),
                static_cast<DWORD>(timeoutTransfer.size()), 4096, 512, timeoutResult))
            return false;

        reply.flags = BulkShortPacket;
        std::memcpy(transfer.data(), &reply, sizeof(reply));
        if (!DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(transfer.data(),
                static_cast<DWORD>(transfer.size()), 4096, 512, actual, shortPacket) || !shortPacket)
            return false;

        if (DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(transfer.data(),
                static_cast<DWORD>(transfer.size() - 1), 4096, 512, actual, shortPacket) || !actual.empty())
            return false;
        reply.flags = 0x80000000u;
        std::memcpy(transfer.data(), &reply, sizeof(reply));
        if (DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(transfer.data(),
                static_cast<DWORD>(transfer.size()), 4096, 512, actual, shortPacket) || !actual.empty())
            return false;
        reply.flags = BulkShortPacket;
        reply.actual = 4096;
        std::memcpy(transfer.data(), &reply, sizeof(reply));
        return !DiagnosticNcmBulkChannel::DecodeBulkReadCompletion(transfer.data(),
            static_cast<DWORD>(transfer.size()), 4096, 512, actual, shortPacket);
    }

    struct RapportMediaNcmCapture
    {
        NcmNtb16Limits Limits{};
        std::vector<std::vector<uint8_t>> Blocks;
    };

    bool CALLBACK CaptureRapportMediaNcm(const uint8_t* bytes, size_t size,
        DWORD& error, void* context)
    {
        auto* capture = static_cast<RapportMediaNcmCapture*>(context);
        error = ERROR_SUCCESS;
        if (!capture || !bytes || size == 0)
        {
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        try { capture->Blocks.emplace_back(bytes, bytes + size); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }

    bool TestCompanionNcmPairVerifyComposition(int passiveReceive = 0)
    {
        const auto fail = [](int line) {
            std::fwprintf(stderr, L"Companion/NCM media composition failed at line %d.\n", line);
            return false;
        };
        static constexpr uint8_t clientId[] = "windows-test";
        static constexpr uint8_t peerId[] = "ipad-test";
        static constexpr uint8_t m4Tlv[] = { 6, 1, 4 };
        CompanionSigningPublicKey trustedPeer{};
        CompanionIdentitySigner signer;
        if (!CreateFixedTestEd25519Identity(signer, trustedPeer)) return fail(__LINE__);
        auto verifier = CreateSodiumEd25519PeerVerifier();
        if (!verifier) return fail(__LINE__);
        CompanionPairVerifyClient client;
        if (FAILED(client.Initialize(clientId, sizeof(clientId) - 1, peerId, sizeof(peerId) - 1,
                trustedPeer, 8, signer, verifier))) return fail(__LINE__);

        if (passiveReceive >= 4 && FAILED(client.SelectCallbackFlags1Profile())) return fail(__LINE__);
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        NcmNtb16Limits limits{}; limits.MaxSize = 4096; limits.Divisor = 4;
        limits.Alignment = 4; limits.MaxDatagrams = 16; limits.MaxFrame = 1514;
        NcmIpv6TcpRequestStream link(tx, 0x10203040, {}, limits, limits, 20);
        CompanionNcmPairVerify session(client, link, passiveReceive < 4);
        if (session.BeginRapportReceive()) return fail(__LINE__);
        std::vector<uint8_t> outNtb, inNtb;
        NcmNtb16DecodedBlock decoded{};
        if (!session.Start(outNtb) || !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 || decoded.Frames[0][67] != Ipv6TcpSyn) return fail(__LINE__);
        session.OutputWriteCompleted();

        const uint8_t mss[] = { 2, 4, 4, 176 };
        std::vector<uint8_t> synack;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041, Ipv6TcpSyn | Ipv6TcpAck,
                4096, mss, sizeof(mss), nullptr, 0, synack) ||
            !EncodeNcmNtb16({ synack }, limits, 1, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb)) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1)
            return fail(__LINE__);
        Ipv6TcpSegment outbound{};
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < 5 || outbound.Payload[0] != 5) return fail(__LINE__);
        const uint32_t m1Size = static_cast<uint32_t>(outbound.Payload.size());
        session.OutputWriteCompleted();

        RapportX25519KeyPair server;
        RapportX25519Key shared{};
        if (FAILED(server.Initialize()) || FAILED(server.DeriveSharedSecret(client.LocalEphemeralPublicKey(), shared))) return fail(__LINE__);
        static constexpr uint8_t pvSalt[] = "Pair-Verify-Encrypt-Salt";
        static constexpr uint8_t pvInfo[] = "Pair-Verify-Encrypt-Info";
        RapportX25519Key pvKey{};
        if (FAILED(DeriveRapportHkdfSha512(shared.data(), shared.size(), pvSalt, sizeof(pvSalt) - 1,
                pvInfo, sizeof(pvInfo) - 1, pvKey.data()))) return fail(__LINE__);
        std::vector<uint8_t> signedPeer(server.PublicKey().begin(), server.PublicKey().end());
        if (passiveReceive < 4) signedPeer.insert(signedPeer.end(), std::begin(peerId), std::end(peerId) - 1);
        signedPeer.insert(signedPeer.end(), client.LocalEphemeralPublicKey().begin(), client.LocalEphemeralPublicKey().end());
        std::array<uint8_t, 64> peerSignature{};
        if (FAILED(signer(signedPeer.data(), signedPeer.size(), peerSignature.data()))) return fail(__LINE__);
        std::vector<CompanionTlvItem> proof{{1, {std::begin(peerId), std::end(peerId) - 1}},
            {10, {peerSignature.begin(), peerSignature.end()}}};
        if (passiveReceive >= 4) {
            proof.erase(proof.begin());
            proof.push_back({25, {1}});
        }
        std::vector<uint8_t> proofTlv, encrypted, m2Tlv, m2Frame;
        ChaCha20Poly1305Key cipher;
        static constexpr uint8_t nonceM2[] = {0,0,0,0,'P','V','-','M','s','g','0','2'};
        if (FAILED(EncodeCompanionTlv8(proof, proofTlv)) || FAILED(cipher.Initialize(pvKey.data(), pvKey.size())) ||
            FAILED(cipher.Encrypt(nonceM2, sizeof(nonceM2), nullptr, 0, proofTlv.data(), proofTlv.size(), encrypted))) return fail(__LINE__);
        std::vector<CompanionTlvItem> m2Fields{{6,{2}}, {3,{server.PublicKey().begin(),server.PublicKey().end()}}, {5,std::move(encrypted)}};
        if (FAILED(EncodeCompanionTlv8(m2Fields, m2Tlv)) ||
            FAILED(EncodeCompanionPairVerifyFrame(6, 0, m2Tlv.data(), m2Tlv.size(), m2Frame))) return fail(__LINE__);
        std::vector<uint8_t> peerTcp, outAck;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789, 0x10203041 + m1Size,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0, m2Frame.data(), m2Frame.size(), peerTcp) ||
            !EncodeNcmNtb16({ peerTcp }, limits, 2, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck) || outAck.empty()) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < 5 || outbound.Payload[0] != 6) return fail(__LINE__);
        const uint32_t m3Size = static_cast<uint32_t>(outbound.Payload.size());
        session.OutputWriteCompleted();

        RapportX25519Key expectedSend{}, expectedReceive{};
        static constexpr uint8_t clientInfo[] = "ClientEncrypt-main";
        static constexpr uint8_t serverInfo[] = "ServerEncrypt-main";
        const bool keysOkay = SUCCEEDED(DeriveRapportHkdfSha512(shared.data(), shared.size(), nullptr, 0,
                clientInfo, sizeof(clientInfo) - 1, expectedSend.data())) &&
            SUCCEEDED(DeriveRapportHkdfSha512(shared.data(), shared.size(), nullptr, 0,
                serverInfo, sizeof(serverInfo) - 1, expectedReceive.data()));
        if (!keysOkay) return fail(__LINE__);

        RapportAeadStream serverRapport;
        if (FAILED(serverRapport.Initialize(expectedReceive.data(), expectedSend.data(), expectedSend.size())))
            return fail(__LINE__);
        std::vector<uint8_t> passivePlain, passiveWire;
        if (passiveReceive > 0 && passiveReceive < 4 &&
            (FAILED(EncodeRapportRequestEnvelope(901, "_systemInfo", RapportOpackValue::Map({}), false, passivePlain)) ||
             FAILED(serverRapport.EncryptFrame(0x08, passivePlain.data(), passivePlain.size(), passiveWire))))
            return fail(__LINE__);
        const size_t coalescedBytes = passiveReceive == 2 ? 3 : passiveReceive == 3 ? passiveWire.size() : 0;
        std::vector<uint8_t> m4Frame;
        if (FAILED(EncodeCompanionPairVerifyFrame(6, 0, m4Tlv, sizeof(m4Tlv), m4Frame))) return fail(__LINE__);
        auto m4WithControl = m4Frame;
        m4WithControl.insert(m4WithControl.end(), passiveWire.begin(), passiveWire.begin() + coalescedBytes);
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789 + static_cast<uint32_t>(m2Frame.size()),
                0x10203041 + m1Size + m3Size, Ipv6TcpAck | Ipv6TcpPsh, 4096,
                nullptr, 0, m4WithControl.data(), m4WithControl.size(), peerTcp) ||
            !EncodeNcmNtb16({ peerTcp }, limits, 3, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck) || outAck.empty()) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || !outNtb.empty() ||
            session.CurrentState() != CompanionNcmPairVerify::State::Verified ||
            client.State() != CompanionPairVerifyState::CompanionVerified) return fail(__LINE__);
        if (session.ClientSendKey() != expectedSend || session.ClientReceiveKey() != expectedReceive) return fail(__LINE__);

        if (passiveReceive >= 4)
        {
            const auto body = RapportOpackValue::Map({});
            if (session.BeginRapportRequest(1, "_systemInfo", body, false, 0x08, outNtb) ||
                session.BeginDiagnosticCallbackSystemInfo(1, "", outNtb) ||
                session.BeginDiagnosticCallbackSystemInfo(1, "bad\nname", outNtb) ||
                session.BeginDiagnosticCallbackSystemInfo(2, "Fixture PC", outNtb) ||
                !session.BeginDiagnosticCallbackSystemInfo(1, "Fixture PC", outNtb) ||
                !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
                decoded.Frames.size() != 1 ||
                !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound))
                return fail(__LINE__);
            uint8_t tag = 0;
            std::vector<uint8_t> plaintext;
            RapportOpackValue envelope;
            RapportRequestEnvelope request;
            if (FAILED(serverRapport.DecryptFrame(outbound.Payload.data(), outbound.Payload.size(), tag, plaintext)) ||
                tag != 0x08 || FAILED(DecodeRapportOpack(plaintext.data(), plaintext.size(), envelope)) ||
                FAILED(ReadRapportRequestEnvelope(envelope, request)) || request.Xid != 1 ||
                request.RequestId != "_systemInfo" || request.Body.Dictionary.size() != 2 ||
                request.Body.Dictionary[0].first != "name" || request.Body.Dictionary[0].second.Text != "Fixture PC" ||
                request.Body.Dictionary[1].first != "_clSrv" || request.Body.Dictionary[1].second.Text != "_rdlink._tcp")
                return fail(__LINE__);
            session.OutputWriteCompleted();
            std::vector<uint8_t> replyPlain, replyWire;
            const auto response = passiveReceive == 5
                ? RapportOpackValue::Map({ {"_x", RapportOpackValue::UInt(1)},
                    {"_t", RapportOpackValue::UInt(RapportEnvelopeResponseType)},
                    {"_ec", RapportOpackValue::UInt(13)} })
                : RapportOpackValue::Map({ {"_x", RapportOpackValue::UInt(1)},
                    {"_t", RapportOpackValue::UInt(RapportEnvelopeResponseType)},
                    {"_c", RapportOpackValue::Map({})} });
            if (FAILED(EncodeRapportOpack(response, replyPlain)) ||
                FAILED(serverRapport.EncryptFrame(0x08, replyPlain.data(), replyPlain.size(), replyWire)) ||
                !BuildIpv6TcpEthernetFrame(rx,
                    0x55667789 + static_cast<uint32_t>(m2Frame.size() + m4Frame.size()),
                    outbound.Sequence + static_cast<uint32_t>(outbound.Payload.size()),
                    Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                    replyWire.data(), replyWire.size(), peerTcp) ||
                !EncodeNcmNtb16({peerTcp}, limits, 4, inNtb) ||
                !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck)) return fail(__LINE__);
            session.OutputWriteCompleted();
            const bool advanced = session.AdvanceAfterWrite(outNtb);
            if (passiveReceive == 5)
                return !advanced && session.CurrentState() == CompanionNcmPairVerify::State::Failed &&
                    session.RapportErrorCodePresent() && session.RapportErrorCode() == 13;
            return advanced && session.CurrentState() == CompanionNcmPairVerify::State::RapportResponseReceived;
        }
        if (session.BeginDiagnosticCallbackSystemInfo(1, "Fixture PC", outNtb)) return fail(__LINE__);
        uint32_t unsolicitedSize = 0;
        if (passiveReceive)
        {
            if (!session.BeginRapportReceive() || session.BeginRapportReceive()) return fail(__LINE__);
            const auto& wire = passiveWire;
            unsolicitedSize = static_cast<uint32_t>(wire.size());
            // Split a real encrypted request across TCP segments; neither observation
            // nor dequeuing it may consume the client's outbound request XID/nonce.
            for (size_t offset = coalescedBytes; offset < wire.size();)
            {
                const size_t count = offset == 0 ? 3 : wire.size() - offset;
                if (!BuildIpv6TcpEthernetFrame(rx,
                        0x55667789 + static_cast<uint32_t>(m2Frame.size() + m4Frame.size() + offset),
                        0x10203041 + m1Size + m3Size, Ipv6TcpAck | Ipv6TcpPsh, 4096,
                        nullptr, 0, wire.data() + offset, count, peerTcp) ||
                    !EncodeNcmNtb16({ peerTcp }, limits, 4, inNtb) ||
                    !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck)) return fail(__LINE__);
                session.OutputWriteCompleted();
                if (!session.AdvanceAfterWrite(outNtb) || !outNtb.empty()) return fail(__LINE__);
                offset += count;
            }
            CompanionNcmPairVerify::PendingRapportRequest observed{};
            if (session.RapportDecryptedFrameCount() != 1 ||
                !session.TakePendingRapportRequest(observed) || observed.Envelope.Xid != 901 ||
                observed.Envelope.RequestId != "_systemInfo" || session.ExpectedNextRapportXid() != 1)
                return fail(__LINE__);
        }

        auto systemInfoBody = RapportOpackValue::Map({
            { "syntheticFixture", RapportOpackValue::Bool(true) }
        });
        if (session.ExpectedNextRapportXid() != 1 ||
            !session.BeginRapportRequest(session.ExpectedNextRapportXid(),
                "_systemInfo", systemInfoBody, false, 0x0C, outNtb) ||
            outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) || decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < RapportFrameHeaderSize + RapportAeadTagSize ||
            outbound.Payload[0] != 0x0C) return fail(__LINE__);
        const uint32_t requestTcpSequence = outbound.Sequence;
        const uint32_t requestTcpLength = static_cast<uint32_t>(outbound.Payload.size());
        const uint32_t responseTcpSequence = 0x55667789 + static_cast<uint32_t>(m2Frame.size() + m4Frame.size()) + unsolicitedSize;
        session.OutputWriteCompleted();

        uint8_t requestTag = 0;
        std::vector<uint8_t> requestPlaintext;
        RapportOpackValue requestEnvelope;
        if (FAILED(serverRapport.DecryptFrame(outbound.Payload.data(), outbound.Payload.size(),
                requestTag, requestPlaintext)) || requestTag != 0x0C ||
            FAILED(DecodeRapportOpack(requestPlaintext.data(), requestPlaintext.size(), requestEnvelope))) return fail(__LINE__);
        uint32_t requestXid = 0;
        if (FAILED(ReadRapportEnvelopeXid(requestEnvelope, requestXid)) || requestXid != 1 ||
            requestEnvelope.Dictionary.size() != 5) return fail(__LINE__);
        const auto bodyEntry = std::find_if(requestEnvelope.Dictionary.begin(), requestEnvelope.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_c"; });
        if (bodyEntry == requestEnvelope.Dictionary.end() ||
            bodyEntry->second.Kind != RapportOpackValue::Type::Dictionary) return fail(__LINE__);
        const auto proofEntry = std::find_if(bodyEntry->second.Dictionary.begin(), bodyEntry->second.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_sigRP"; });
        if (proofEntry == bodyEntry->second.Dictionary.end() ||
            proofEntry->second.Kind != RapportOpackValue::Type::Data ||
            proofEntry->second.Bytes.size() != 64 ||
            !std::equal(proofEntry->second.Bytes.begin(), proofEntry->second.Bytes.end(),
                session.IdentityProofSignature().begin())) return fail(__LINE__);

        auto responseBody = RapportOpackValue::Map({
            { "accepted", RapportOpackValue::Bool(true) }
        });
        auto responseEnvelope = RapportOpackValue::Map({
            { "_x", RapportOpackValue::UInt(1) }, { "_c", responseBody },
            { "_t", RapportOpackValue::UInt(RapportEnvelopeResponseType) }
        });
        std::vector<uint8_t> responsePlaintext, responseFrame;
        if (FAILED(EncodeRapportOpack(responseEnvelope, responsePlaintext)) ||
            FAILED(serverRapport.EncryptFrame(0x08, responsePlaintext.data(), responsePlaintext.size(), responseFrame)) ||
            !BuildIpv6TcpEthernetFrame(rx, responseTcpSequence, requestTcpSequence + requestTcpLength,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                responseFrame.data(), responseFrame.size(), peerTcp) ||
            !EncodeNcmNtb16({ peerTcp }, limits, 4, inNtb) ||
            !session.ReadCompleted(inNtb.data(), inNtb.size(), false, outAck) || outAck.empty()) return fail(__LINE__);
        session.OutputWriteCompleted();
        if (!session.AdvanceAfterWrite(outNtb) || !outNtb.empty() ||
            session.CurrentState() != CompanionNcmPairVerify::State::RapportResponseReceived ||
            session.RapportRequestXid() != 1 || session.ExpectedNextRapportXid() != 2 ||
            FAILED(ReadRapportEnvelopeXid(session.RapportResponse(), requestXid)) || requestXid != 1)
            return fail(__LINE__);
        const auto responseBodyEntry = std::find_if(session.RapportResponse().Dictionary.begin(),
            session.RapportResponse().Dictionary.end(), [](const auto& entry) { return entry.first == "_c"; });
        if (responseBodyEntry == session.RapportResponse().Dictionary.end() ||
            responseBodyEntry->second.Kind != RapportOpackValue::Type::Dictionary ||
            responseBodyEntry->second.Dictionary.empty() ||
            responseBodyEntry->second.Dictionary[0].first != "accepted" ||
            responseBodyEntry->second.Dictionary[0].second.Kind != RapportOpackValue::Type::Boolean ||
            !responseBodyEntry->second.Dictionary[0].second.Boolean) return fail(__LINE__);

        const UdpNwPathStreamStart type3Request{ "synthetic-session", 49152, 2, 0 };
        RapportOpackValue type3Body;
        if (FAILED(BuildUdpNwPathStreamStartBody(type3Request, type3Body)) ||
            session.BeginRapportRequest(3, "_streamStart", type3Body, false, 0x0C, outNtb) ||
            session.BeginRapportRequest(1, "_streamStart", type3Body, false, 0x0C, outNtb))
            return fail(__LINE__);
        SyntheticRapportChannel rapportChannel(rx, limits, serverRapport,
            responseTcpSequence + static_cast<uint32_t>(responseFrame.size()), 5,
            false, false, true, true);
        const NativeRapportSessionStart sessionStartRequest{
            "com.example.synthetic", 42, true
        };
        const auto sessionStartReport = RunNativeRapportSessionStartRequest(
            rapportChannel, session, sessionStartRequest, false, 0x0C, 5000);
        uint32_t sessionStartXid = 0;
        const HRESULT sessionStartEnvelopeHr = ReadRapportEnvelopeXid(
            rapportChannel.LastRequest, sessionStartXid);
        if (sessionStartReport.Status != NativeRapportRequestReport::Result::ResponseReceived ||
            sessionStartReport.Xid != 2 || sessionStartReport.InputTransferCount != 2 ||
            rapportChannel.ApplicationWrites != 1 ||
            FAILED(sessionStartEnvelopeHr) ||
            sessionStartXid != 2 || rapportChannel.LastRequest.Dictionary.size() != 5)
        {
            std::fwprintf(stderr, L"SessionStart diagnostic: status=%u error=%lu xid=%lu inputs=%llu writes=%u envelope_hr=0x%08lX envelope_xid=%lu entries=%zu\n",
                static_cast<unsigned>(sessionStartReport.Status),
                static_cast<unsigned long>(sessionStartReport.Win32Error),
                static_cast<unsigned long>(sessionStartReport.Xid),
                static_cast<unsigned long long>(sessionStartReport.InputTransferCount),
                static_cast<unsigned>(rapportChannel.ApplicationWrites),
                static_cast<unsigned long>(sessionStartEnvelopeHr),
                static_cast<unsigned long>(sessionStartXid),
                rapportChannel.LastRequest.Dictionary.size());
            return fail(__LINE__);
        }
        CompanionNcmPairVerify::PendingRapportRequest incomingRequest{};
        const auto inboundWait = WaitForNativeRapportInboundRequest(
            rapportChannel, session, 5000, incomingRequest);
        if (inboundWait.Status != NativeRapportInboundWaitReport::Result::RequestReceived ||
            inboundWait.InputTransferCount != 0 ||
            incomingRequest.Envelope.Xid != 2 ||
            incomingRequest.Envelope.RequestId != "_streamStart" ||
            incomingRequest.FrameTag != 0x08 ||
            incomingRequest.Envelope.Body.Kind != RapportOpackValue::Type::Dictionary ||
            session.PendingRapportRequestCount() != 0) return fail(__LINE__);
        std::array<uint8_t, 32> inboundStreamKey{};
        inboundStreamKey.fill(0x5A);
        const std::optional<std::array<uint8_t, 6>> inboundMac =
            std::array<uint8_t, 6>{ 0x02, 0x21, 0x22, 0x23, 0x24, 0x25 };
        if (FAILED(QueueNativeUdpNwPathStreamStartResponse(session, incomingRequest,
                "fe80::9876", 52341, inboundStreamKey, inboundMac, outNtb)) ||
            outNtb.empty()) return fail(__LINE__);
        DWORD responseWriteError = ERROR_SUCCESS;
        if (!rapportChannel.WriteNtb(outNtb.data(), outNtb.size(), responseWriteError) ||
            responseWriteError != ERROR_SUCCESS) return fail(__LINE__);
        session.OutputWriteCompleted();
        DiagnosticNcmBulkReadResult responseAck{};
        if (!rapportChannel.ReadTransfer(5000, responseAck, responseWriteError) ||
            responseAck.Status != DiagnosticNcmBulkReadResult::Outcome::Completed ||
            !session.ReadCompleted(responseAck.Bytes.data(), responseAck.Bytes.size(), false, outNtb) ||
            !outNtb.empty() || !session.AdvanceAfterWrite(outNtb) || !outNtb.empty() ||
            session.CurrentState() != CompanionNcmPairVerify::State::RapportSessionOpen ||
            session.ExpectedNextRapportXid() != 3 || rapportChannel.ApplicationWrites != 2 ||
            rapportChannel.LastResponseFrameTag != 0x08) return fail(__LINE__);
        uint32_t incomingResponseXid = 0;
        uint8_t incomingResponseType = 0;
        if (FAILED(ReadRapportEnvelopeType(rapportChannel.LastResponse, incomingResponseType)) ||
            incomingResponseType != RapportEnvelopeResponseType ||
            FAILED(ReadRapportEnvelopeXid(rapportChannel.LastResponse, incomingResponseXid)) ||
            incomingResponseXid != incomingRequest.Envelope.Xid ||
            rapportChannel.LastResponse.Dictionary.size() != 3) return fail(__LINE__);
        const auto responseContent = std::find_if(rapportChannel.LastResponse.Dictionary.begin(),
            rapportChannel.LastResponse.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_c"; });
        UdpNwPathStreamStartResponse inboundResponse{};
        if (responseContent == rapportChannel.LastResponse.Dictionary.end() ||
            FAILED(ParseUdpNwPathStreamStartResponse(responseContent->second, inboundResponse)) ||
            inboundResponse.Address != "fe80::9876" || inboundResponse.Port != 52341 ||
            inboundResponse.StreamKey != inboundStreamKey || inboundResponse.MacAddress != inboundMac)
            return fail(__LINE__);
        const auto sessionStartBody = std::find_if(rapportChannel.LastRequest.Dictionary.begin(),
            rapportChannel.LastRequest.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_c"; });
        const auto outerPriority = std::find_if(rapportChannel.LastRequest.Dictionary.begin(),
            rapportChannel.LastRequest.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_btHP"; });
        if (sessionStartBody == rapportChannel.LastRequest.Dictionary.end() ||
            sessionStartBody->second.Kind != RapportOpackValue::Type::Dictionary ||
            sessionStartBody->second.Dictionary.size() != 3 ||
            outerPriority == rapportChannel.LastRequest.Dictionary.end() ||
            outerPriority->second.Kind != RapportOpackValue::Type::Boolean ||
            outerPriority->second.Boolean)
            return fail(__LINE__);
        const auto& sessionFields = sessionStartBody->second.Dictionary;
        const auto serviceType = std::find_if(sessionFields.begin(), sessionFields.end(),
            [](const auto& entry) { return entry.first == "_srvT"; });
        const auto sessionId = std::find_if(sessionFields.begin(), sessionFields.end(),
            [](const auto& entry) { return entry.first == "_sid"; });
        const auto sessionPriority = std::find_if(sessionFields.begin(), sessionFields.end(),
            [](const auto& entry) { return entry.first == "_btHP"; });
        if (serviceType == sessionFields.end() ||
            serviceType->second.Kind != RapportOpackValue::Type::String ||
            serviceType->second.Text != "com.example.synthetic" ||
            sessionId == sessionFields.end() ||
            sessionId->second.Kind != RapportOpackValue::Type::UnsignedInteger ||
            sessionId->second.Integer != 42 ||
            sessionPriority == sessionFields.end() ||
            sessionPriority->second.Kind != RapportOpackValue::Type::Boolean ||
            !sessionPriority->second.Boolean || session.ExpectedNextRapportXid() != 3)
            return fail(__LINE__);
        const auto type3Report = RunNativeUdpNwPathStreamStart(rapportChannel, session,
            type3Request, false, 0x0C, 5000);
        if (!type3Report.IsComplete() ||
            type3Report.Request.Xid != 3 || type3Report.Request.InputTransferCount != 2 ||
            type3Report.Request.OutputNtbCount != 2 || rapportChannel.ApplicationWrites != 3 ||
            type3Report.Response.Address != "fe80::1234" || type3Report.Response.Port != 62001 ||
            type3Report.Response.StreamKey != std::array<uint8_t, 32>{
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5,
                0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5, 0xA5 } ||
            !type3Report.Response.MacAddress ||
            *type3Report.Response.MacAddress != std::array<uint8_t, 6>{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 } ||
            FAILED(ReadRapportEnvelopeXid(rapportChannel.LastRequest, requestXid)) || requestXid != 3 ||
            session.CurrentState() != CompanionNcmPairVerify::State::RapportResponseReceived)
        {
            wprintf(L"Rapport type-3 pump regression: status=%u parse=0x%08lX xid=%lu in=%llu out=%llu writes=%llu state=%u error=%lu\n",
                static_cast<unsigned>(type3Report.Request.Status), type3Report.ResponseParseResult,
                static_cast<unsigned long>(type3Report.Request.Xid),
                static_cast<unsigned long long>(type3Report.Request.InputTransferCount),
                static_cast<unsigned long long>(type3Report.Request.OutputNtbCount),
                static_cast<unsigned long long>(rapportChannel.ApplicationWrites),
                static_cast<unsigned>(session.CurrentState()), static_cast<unsigned long>(type3Report.Request.Win32Error));
            return fail(__LINE__);
        }
        const auto type3BodyEntry = std::find_if(rapportChannel.LastRequest.Dictionary.begin(),
            rapportChannel.LastRequest.Dictionary.end(),
            [](const auto& entry) { return entry.first == "_c"; });
        if (type3BodyEntry == rapportChannel.LastRequest.Dictionary.end() ||
            type3BodyEntry->second.Kind != RapportOpackValue::Type::Dictionary ||
            type3BodyEntry->second.Dictionary.size() != 5 ||
            type3BodyEntry->second.Dictionary[2].first != "_streamType" ||
            type3BodyEntry->second.Dictionary[2].second.Kind != RapportOpackValue::Type::UnsignedInteger ||
            type3BodyEntry->second.Dictionary[2].second.Integer != 3) return fail(__LINE__);
        if (session.ExpectedNextRapportXid() != 4 ||
            FAILED(ReadRapportEnvelopeXid(session.RapportResponse(), requestXid)) || requestXid != 3)
            return fail(__LINE__);

        auto unsolicitedStreamBody = RapportOpackValue::Map({
            { "_streamID", RapportOpackValue::String("ipad-stream-after-systeminfo") },
            { "_streamPort", RapportOpackValue::UInt(49153) },
            { "_streamType", RapportOpackValue::UInt(3) },
            { "_streamFlags", RapportOpackValue::UInt(2) },
            { "_tf", RapportOpackValue::UInt(0) },
            { "_streamAddr", RapportOpackValue::String("fe80::5678") },
            { "_streamMACAddr", RapportOpackValue::Data({ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }) },
            { "_streamSrv", RapportOpackValue::String("com.apple.sidecar") }
        });
        if (!rapportChannel.QueueInboundRequest(77, "_streamStart", unsolicitedStreamBody))
            return fail(__LINE__);
        CompanionNcmPairVerify::PendingRapportRequest unsolicitedStream{};
        const auto inboundPump = WaitForNativeRapportInboundRequest(
            rapportChannel, session, 5000, unsolicitedStream);
        if (inboundPump.Status != NativeRapportInboundWaitReport::Result::RequestReceived ||
            inboundPump.InputTransferCount != 1 || inboundPump.OutputNtbCount != 1 ||
            unsolicitedStream.Envelope.Xid != 77 ||
            unsolicitedStream.Envelope.RequestId != "_streamStart" ||
            session.CurrentState() != CompanionNcmPairVerify::State::RapportResponseReceived ||
            session.ExpectedNextRapportXid() != 4)
            return fail(__LINE__);

        // Carry the correlated type-3 stream values all the way through the
        // native media-session initializer and one encrypted RTP/NCM write.
        // The stream UUID and link-side values are explicit test fixtures;
        // this closes a composition gap without implying a live Sidecar reply.
        RapportMediaNcmCapture mediaCapture{};
        mediaCapture.Limits.MaxSize = 4096;
        mediaCapture.Limits.Divisor = 4;
        mediaCapture.Limits.Alignment = 4;
        mediaCapture.Limits.MaxDatagrams = 16;
        mediaCapture.Limits.MaxFrame = 1514;
        H264RtpPacketizerConfig mediaPacketizer{};
        mediaPacketizer.PayloadType = 96;
        mediaPacketizer.Ssrc = 0x4F534331;
        mediaPacketizer.MaxPacketSize = 1200;
        const std::array<uint8_t, 6> mediaLocalMac{ 2, 1, 2, 3, 4, 5 };
        const std::array<uint8_t, 16> mediaLocalAddress = tx.SourceAddress;
        const std::array<uint8_t, 6> observedPeerMac{ 2, 6, 7, 8, 9, 10 };
        NativeSidecarAvcNcmSession mediaSession;
        const HRESULT mediaInit = mediaSession.InitializeFromCallerSuppliedSessionUuid(type3Report,
            "00112233-4455-6677-8899-aabbccddeeff", mediaPacketizer, 12,
            49152, mediaLocalMac, mediaLocalAddress, observedPeerMac,
            mediaCapture.Limits, 0xFFFE, CaptureRapportMediaNcm, &mediaCapture);
        if (FAILED(mediaInit) || !mediaSession.IsReady())
        {
            wprintf(L"Rapport media-session initialization failed: hr=0x%08lX ready=%u complete=%u\n",
                static_cast<unsigned long>(mediaInit), mediaSession.IsReady(), type3Report.IsComplete());
            return fail(__LINE__);
        }
        constexpr uint8_t syntheticAvc[] = {
            0, 0, 1, 0x67, 0x64, 0, 0x1F, 0xAA,
            0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            0, 0, 1, 0x65, 1, 2, 3, 4,
        };
        const HRESULT mediaSend = mediaSession.SendAccessUnit(syntheticAvc, sizeof(syntheticAvc), 0);
        uint16_t expectedNtbSequence = 0xFFFE;
        bool mediaValid = SUCCEEDED(mediaSend) && mediaCapture.Blocks.size() == 3 &&
            mediaSession.PacketsWritten() == 3 && !mediaSession.Failed();
        for (const auto& blockBytes : mediaCapture.Blocks)
        {
            NcmNtb16DecodedBlock mediaNtb{};
            Ipv6UdpEthernetPacket mediaPacket{};
            if (!DecodeNcmNtb16(blockBytes.data(), blockBytes.size(),
                    mediaCapture.Limits, false, mediaNtb) || mediaNtb.Frames.size() != 1 ||
                mediaNtb.Sequence != expectedNtbSequence++ ||
                !ParseIpv6UdpEthernetFrame(mediaNtb.Frames[0].data(),
                    mediaNtb.Frames[0].size(), mediaPacket) ||
                mediaPacket.SourceAddress != mediaLocalAddress ||
                mediaPacket.DestinationAddress != type3Report.Response.AddressBytes ||
                mediaPacket.SourcePort != 49152 ||
                mediaPacket.DestinationPort != type3Report.Response.Port ||
                mediaPacket.Payload.size() < 12 || mediaPacket.Payload[0] != 0x80 ||
                (mediaPacket.Payload[1] & 0x7F) != mediaPacketizer.PayloadType)
            {
                mediaValid = false;
                break;
            }
        }
        if (!mediaValid)
        {
            wprintf(L"Rapport media NCM composition failed: send=0x%08lX blocks=%llu packets=%llu next-sequence=%u failed=%u\n",
                static_cast<unsigned long>(mediaSend),
                static_cast<unsigned long long>(mediaCapture.Blocks.size()),
                static_cast<unsigned long long>(mediaSession.PacketsWritten()),
                mediaSession.NextNtbSequence(), mediaSession.Failed());
            return fail(__LINE__);
        }

        SyntheticRapportChannel corruptRapportChannel(rx, limits, serverRapport,
            rapportChannel.NextServerSequence(), 6, true);
        const auto corruptReport = RunNativeRapportRequest(corruptRapportChannel, session,
            "_streamStart", type3Body, false, 0x0C, 5000);
        if (corruptReport.Status != NativeRapportRequestReport::Result::ProtocolFailure ||
            corruptReport.Win32Error != ERROR_INVALID_DATA ||
            session.CurrentState() != CompanionNcmPairVerify::State::Failed)
        {
            wprintf(L"Rapport corrupt-response regression: status=%u error=%lu state=%u in=%llu out=%llu\n",
                static_cast<unsigned>(corruptReport.Status), static_cast<unsigned long>(corruptReport.Win32Error),
                static_cast<unsigned>(session.CurrentState()),
                static_cast<unsigned long long>(corruptReport.InputTransferCount),
                static_cast<unsigned long long>(corruptReport.OutputNtbCount));
            return fail(__LINE__);
        }

        SecureZeroMemory(shared.data(), shared.size()); SecureZeroMemory(pvKey.data(), pvKey.size());
        SecureZeroMemory(expectedSend.data(), expectedSend.size()); SecureZeroMemory(expectedReceive.data(), expectedReceive.size());
        if (!keysOkay) return fail(__LINE__);

        CompanionPairVerifyClient continuedClient;
        if (FAILED(continuedClient.Initialize(clientId, sizeof(clientId) - 1, peerId, sizeof(peerId) - 1,
                trustedPeer, 8, signer, verifier))) return fail(__LINE__);
        NcmIpv6TcpRequestStream establishedLink(tx, 0xA0B0C0D0, {}, limits, limits, 40);
        if (!establishedLink.Start(outNtb)) return fail(__LINE__);
        establishedLink.OutputWriteCompleted();
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0xA0B0C0D1,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, synack) ||
            !EncodeNcmNtb16({ synack }, limits, 41, inNtb) ||
            !establishedLink.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty())
            return fail(__LINE__);
        establishedLink.OutputWriteCompleted();
        CompanionNcmPairVerify continued(continuedClient, establishedLink, true);
        if (!continued.StartOnEstablishedTcp(outNtb) || outNtb.empty() ||
            continued.CurrentState() != CompanionNcmPairVerify::State::WaitingM2 ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), outbound) ||
            outbound.Payload.size() < 5 || outbound.Payload[0] != 5) return fail(__LINE__);
        return true;
    }

    bool TestCompanionPairVerifyWire()
    {
        RapportX25519Key publicKey{};
        for (size_t i = 0; i < publicKey.size(); ++i) { publicKey[i] = static_cast<uint8_t>(i); }
        std::vector<uint8_t> m1Tlv, m1Frame, expectedM1;
        const std::vector<CompanionTlvItem> m1Fields{
            { 6, { 1 } },
            { 3, std::vector<uint8_t>(publicKey.begin(), publicKey.end()) }
        };
        constexpr char expectedM1Hex[] =
            "05000037e3435f706491250601010320000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f425f7808455f6175547910";
        if (FAILED(EncodeCompanionTlv8(m1Fields, m1Tlv)) ||
            FAILED(EncodeCompanionPairVerifyFrame(5, 8, m1Tlv.data(), m1Tlv.size(), m1Frame)) ||
            !ParseHex(expectedM1Hex, expectedM1) || m1Frame != expectedM1)
        {
            wprintf(L"Companion Pair-Verify M1 OPACK/frame fixture mismatch.\n");
            return false;
        }

        constexpr uint8_t m3Tlv[] = { 6, 1, 3, 5, 3, 'x', 'y', 'z' };
        std::vector<uint8_t> m3Frame, expectedM3;
        constexpr char expectedM3Hex[] = "06000012e2435f706478060103050378797a425f7808";
        if (FAILED(EncodeCompanionPairVerifyFrame(6, 0, m3Tlv, sizeof(m3Tlv), m3Frame)) ||
            !ParseHex(expectedM3Hex, expectedM3) || m3Frame != expectedM3)
        {
            wprintf(L"Companion Pair-Verify M3 OPACK/frame fixture mismatch.\n");
            return false;
        }
        return true;
    }

    bool TestRapportChaCha20Poly1305()
    {
        std::array<uint8_t, 32> key{};
        for (size_t i = 0; i < key.size(); ++i) { key[i] = static_cast<uint8_t>(0x80 + i); }
        constexpr uint8_t nonce[] = {
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47 };
        constexpr uint8_t aad[] = {
            0x50, 0x51, 0x52, 0x53, 0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7 };
        constexpr char message[] =
            "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        constexpr char expected[] =
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
            "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
            "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
            "3ff4def08e4b7a9de576d26586cec64b6116"
            "1ae10b594f09e26a7e902ecbd0600691";

        ChaCha20Poly1305Key aead;
        HRESULT hr = aead.Initialize(key.data(), key.size());
        if (FAILED(hr)) { wprintf(L"Rapport AEAD initialize failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return false; }
        std::vector<uint8_t> encrypted;
        hr = aead.Encrypt(nonce, sizeof(nonce), aad, sizeof(aad),
                reinterpret_cast<const uint8_t*>(message), sizeof(message) - 1, encrypted);
        if (FAILED(hr))
        {
            wprintf(L"Rapport AEAD encryption failed: 0x%08lX\n", static_cast<unsigned long>(hr));
            return false;
        }
        constexpr char digits[] = "0123456789abcdef";
        std::string hex;
        hex.reserve(encrypted.size() * 2);
        for (uint8_t byte : encrypted)
        {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0F]);
        }
        if (hex != expected) { wprintf(L"Rapport AEAD RFC vector mismatch.\n"); return false; }

        std::vector<uint8_t> decrypted;
        if (FAILED(aead.Decrypt(nonce, sizeof(nonce), aad, sizeof(aad),
                encrypted.data(), encrypted.size(), decrypted)) ||
            decrypted.size() != sizeof(message) - 1 ||
            !std::equal(decrypted.begin(), decrypted.end(),
                reinterpret_cast<const uint8_t*>(message)))
        {
            wprintf(L"Rapport AEAD decrypt failed.\n");
            return false;
        }

        std::array<uint8_t, 32> receiveKey{};
        for (size_t i = 0; i < receiveKey.size(); ++i) { receiveKey[i] = static_cast<uint8_t>(0x20 + i); }
        RapportAeadStream sender, receiver;
        if (FAILED(sender.Initialize(key.data(), receiveKey.data(), key.size())) ||
            FAILED(receiver.Initialize(receiveKey.data(), key.data(), key.size())))
        {
            wprintf(L"Rapport stream init failed.\n");
            return false;
        }
        constexpr uint8_t first[] = { 'o', 'n', 'e' };
        constexpr uint8_t second[] = { 't', 'w', 'o' };
        std::vector<uint8_t> firstFrame, secondFrame;
        if (FAILED(sender.EncryptFrame(0x08, first, sizeof(first), firstFrame)) ||
            FAILED(sender.EncryptFrame(0x0C, second, sizeof(second), secondFrame)))
        {
            wprintf(L"Rapport frame encryption failed.\n");
            return false;
        }
        firstFrame.back() ^= 1;
        uint8_t tag = 0;
        if (SUCCEEDED(receiver.DecryptFrame(firstFrame.data(), firstFrame.size(), tag, decrypted)) ||
            receiver.ReceiveNonce()[0] != 1 || !decrypted.empty())
        {
            wprintf(L"Rapport tampered-frame/counter test failed.\n");
            return false;
        }
        const HRESULT secondHr = receiver.DecryptFrame(secondFrame.data(), secondFrame.size(), tag, decrypted);
        if (FAILED(secondHr)) { wprintf(L"Rapport frame decryption failed: 0x%08lX\n", static_cast<unsigned long>(secondHr)); }
        if (FAILED(secondHr) || tag != 0x0C ||
            decrypted != std::vector<uint8_t>(std::begin(second), std::end(second)) ||
            receiver.ReceiveNonce()[0] != 2 || sender.SendNonce()[0] != 2)
        {
            return false;
        }

        const UdpNwPathStreamStart request{ "test-session", 49152, 2, 0 };
        std::vector<uint8_t> requestPayload, requestFrame, receivedPayload;
        if (FAILED(EncodeUdpNwPathStreamStartOpack(request, 3, false, requestPayload)) ||
            FAILED(sender.EncryptFrame(0x0C, requestPayload.data(), requestPayload.size(), requestFrame)) ||
            FAILED(receiver.DecryptFrame(requestFrame.data(), requestFrame.size(), tag, receivedPayload)))
        {
            return false;
        }
        return tag == 0x0C && receivedPayload == requestPayload &&
            receiver.ReceiveNonce()[0] == 3 && sender.SendNonce()[0] == 3;
    }

    bool TestRapportOpackStreamStart()
    {
        const auto fail = [](int line) {
            std::fwprintf(stderr, L"Rapport stream-start fixture failed at line %d.\n", line);
            return false;
        };
        constexpr uint32_t sidecarRequestId = 0x12345678;
        constexpr std::string_view syntheticServiceName = "com.example.synthetic";
        RapportOpackValue sidecarRequest;
        if (FAILED(BuildSidecarCoreServiceRequestMessage(sidecarRequestId,
                syntheticServiceName, sidecarRequest)) ||
            sidecarRequest.Kind != RapportOpackValue::Type::IntegerDictionary ||
            sidecarRequest.IntegerDictionary.size() != 3)
            return fail(__LINE__);
        const auto findIntegerField = [](const RapportOpackValue& value,
            uint64_t key) -> const RapportOpackValue*
        {
            for (const auto& field : value.IntegerDictionary)
                if (field.first == key) return &field.second;
            return nullptr;
        };
        const auto* sidecarRequestType = findIntegerField(sidecarRequest, 0);
        const auto* sidecarRequestIdField = findIntegerField(sidecarRequest, 5);
        const auto* sidecarServiceName = findIntegerField(sidecarRequest, 6);
        std::vector<uint8_t> sidecarRequestBytes;
        RapportOpackValue sidecarRequestRoundTrip;
        if (!sidecarRequestType || sidecarRequestType->Kind != RapportOpackValue::Type::UnsignedInteger ||
            sidecarRequestType->Integer != 1 || !sidecarRequestIdField ||
            sidecarRequestIdField->Kind != RapportOpackValue::Type::UnsignedInteger ||
            sidecarRequestIdField->Integer != sidecarRequestId || !sidecarServiceName ||
            sidecarServiceName->Kind != RapportOpackValue::Type::String ||
            sidecarServiceName->Text != syntheticServiceName ||
            FAILED(EncodeRapportOpack(sidecarRequest, sidecarRequestBytes)) ||
            FAILED(DecodeRapportOpack(sidecarRequestBytes.data(), sidecarRequestBytes.size(),
                sidecarRequestRoundTrip)) ||
            sidecarRequestRoundTrip.Kind != RapportOpackValue::Type::IntegerDictionary)
            return fail(__LINE__);

        RapportOpackValue displayServiceRequest;
        if (FAILED(BuildSidecarCoreDisplayServiceRequestMessage(
                sidecarRequestId, displayServiceRequest)))
            return fail(__LINE__);
        const auto* displayServiceName = findIntegerField(displayServiceRequest, 6);
        if (!displayServiceName ||
            displayServiceName->Kind != RapportOpackValue::Type::String ||
            displayServiceName->Text != SidecarDisplayCoreServiceName ||
            displayServiceName->Text == "com.apple.sidecar.display")
            return fail(__LINE__);

        const auto correlatedAccept = RapportOpackValue::IntegerMap({
            { 0, RapportOpackValue::UInt(2) },
            { 5, RapportOpackValue::UInt(sidecarRequestId) },
        });
        auto mismatchedAccept = RapportOpackValue::IntegerMap({
            { 0, RapportOpackValue::UInt(2) },
            { 5, RapportOpackValue::UInt(sidecarRequestId + 1) },
        });
        auto duplicateAccept = RapportOpackValue::IntegerMap({
            { 0, RapportOpackValue::UInt(2) },
            { 5, RapportOpackValue::UInt(sidecarRequestId) },
            { 5, RapportOpackValue::UInt(sidecarRequestId) },
        });
        auto duplicateTypeAccept = RapportOpackValue::IntegerMap({
            { 0, RapportOpackValue::UInt(2) },
            { 0, RapportOpackValue::UInt(2) },
            { 5, RapportOpackValue::UInt(sidecarRequestId) },
        });
        auto transferIsNotAccept = RapportOpackValue::IntegerMap({
            { 0, RapportOpackValue::UInt(3) },
            { 5, RapportOpackValue::UInt(sidecarRequestId) },
        });
        if (ParseCorrelatedSidecarCoreAcceptMessage(correlatedAccept,
                sidecarRequestId) != S_OK ||
            ParseCorrelatedSidecarCoreAcceptMessage(mismatchedAccept,
                sidecarRequestId) != S_FALSE ||
            ParseCorrelatedSidecarCoreAcceptMessage(duplicateAccept,
                sidecarRequestId) != E_INVALIDARG ||
            ParseCorrelatedSidecarCoreAcceptMessage(duplicateTypeAccept,
                sidecarRequestId) != E_INVALIDARG ||
            ParseCorrelatedSidecarCoreAcceptMessage(transferIsNotAccept,
                sidecarRequestId) != E_INVALIDARG ||
            ParseCorrelatedSidecarCoreAcceptMessage(correlatedAccept, 0) != E_INVALIDARG ||
            BuildSidecarCoreServiceRequestMessage(sidecarRequestId, "",
                sidecarRequest) != E_INVALIDARG ||
            BuildSidecarCoreServiceRequestMessage(0, syntheticServiceName,
                sidecarRequest) != E_INVALIDARG ||
            sidecarRequest.Kind != RapportOpackValue::Type::Null)
            return fail(__LINE__);

        constexpr uint8_t mac[] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
        const UdpNwPathStreamStart request{
            "sid", 23456, 2, 0, "fe80::1", mac, sizeof(mac), "com.apple.sidecar" };
        std::vector<uint8_t> payload;
        if (FAILED(EncodeUdpNwPathStreamStartOpack(request, 1, false, payload))) { return fail(__LINE__); }
        constexpr char digits[] = "0123456789abcdef";
        std::string hex;
        hex.reserve(payload.size() * 2);
        for (uint8_t byte : payload)
        {
            hex.push_back(digits[byte >> 4]);
            hex.push_back(digits[byte & 0x0F]);
        }
        constexpr char expected[] =
            "e5425f63e8495f73747265616d4944437369644b5f73747265616d506f727431a05b"
            "4b5f73747265616d547970650b4c5f73747265616d466c6167730a435f746608"
            "4b5f73747265616d4164647247666538303a3a314e5f73747265616d4d414341646472"
            "760011223344554a5f73747265616d53727651636f6d2e6170706c652e73696465636172"
            "425f694c5f73747265616d5374617274425f740a425f7809455f6274485002";
        if (hex != expected) { return fail(__LINE__); }

        if (EncodeUdpNwPathStreamStartOpack(request, 0, false, payload) != E_INVALIDARG ||
            !payload.empty())
        {
            return fail(__LINE__);
        }
        UdpNwPathStreamStart invalid = request;
        invalid.LocalMacAddressSize = sizeof(mac) - 1;
        if (EncodeUdpNwPathStreamStartOpack(invalid, 1, false, payload) != E_INVALIDARG ||
            !payload.empty()) return fail(__LINE__);

        RapportRequestEnvelope inboundRequest{};
        inboundRequest.Xid = 41;
        inboundRequest.RequestId = "_streamStart";
        inboundRequest.Body = RapportOpackValue::Map({
            { "_streamID", RapportOpackValue::String("ipad-session-1") },
            { "_streamPort", RapportOpackValue::UInt(23456) },
            { "_streamType", RapportOpackValue::UInt(3) },
            { "_streamFlags", RapportOpackValue::UInt(2) },
            { "_tf", RapportOpackValue::UInt(0) },
            { "_streamAddr", RapportOpackValue::String("fe80::1234") },
            { "_streamMACAddr", RapportOpackValue::Data({ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }) },
            { "_streamSrv", RapportOpackValue::String("com.apple.sidecar") },
            { "_future", RapportOpackValue::Bool(true) },
        });
        UdpNwPathStreamStartRequest parsedRequest{};
        if (FAILED(ParseUdpNwPathStreamStartRequest(inboundRequest, parsedRequest)) ||
            parsedRequest.StreamId != "ipad-session-1" || parsedRequest.PeerPort != 23456 ||
            parsedRequest.StreamFlags != 2 || parsedRequest.TrafficFlags != 0 ||
            parsedRequest.PeerAddress != std::optional<std::string>("fe80::1234") ||
            parsedRequest.PeerMacAddress != std::optional<std::array<uint8_t, 6>>(
                std::array<uint8_t, 6>{ 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 }) ||
            parsedRequest.ServiceType != std::optional<std::string>("com.apple.sidecar")) return fail(__LINE__);

        auto badInboundRequest = inboundRequest;
        badInboundRequest.RequestId = "_other";
        if (SUCCEEDED(ParseUdpNwPathStreamStartRequest(badInboundRequest, parsedRequest)) ||
            !parsedRequest.StreamId.empty()) return fail(__LINE__);
        badInboundRequest = inboundRequest;
        badInboundRequest.Body.Dictionary.emplace_back("_streamPort", RapportOpackValue::UInt(1));
        if (SUCCEEDED(ParseUdpNwPathStreamStartRequest(badInboundRequest, parsedRequest))) return fail(__LINE__);
        badInboundRequest = inboundRequest;
        badInboundRequest.Body.Dictionary[2].second = RapportOpackValue::UInt(2);
        if (SUCCEEDED(ParseUdpNwPathStreamStartRequest(badInboundRequest, parsedRequest))) return fail(__LINE__);
        badInboundRequest = inboundRequest;
        badInboundRequest.Body.Dictionary[3].second = RapportOpackValue::UInt(uint64_t{ UINT32_MAX } + 1);
        if (SUCCEEDED(ParseUdpNwPathStreamStartRequest(badInboundRequest, parsedRequest))) return fail(__LINE__);

        std::vector<uint8_t> streamKey(32);
        for (size_t i = 0; i < streamKey.size(); ++i) streamKey[i] = static_cast<uint8_t>(0x80 + i);
        auto responseOptions = RapportOpackValue::Map({
            { "_streamAddr", RapportOpackValue::String("fe80::1234%12") },
            { "_streamPort", RapportOpackValue::UInt(42000) },
            { "_streamKey", RapportOpackValue::Data(streamKey) },
            { "_streamMACAddr", RapportOpackValue::Data({ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 }) },
        });
        auto responseEnvelope = RapportOpackValue::Map({
            { "_t", RapportOpackValue::UInt(RapportEnvelopeResponseType) },
            { "_x", RapportOpackValue::UInt(7) }, { "_c", responseOptions },
        });
        UdpNwPathStreamStartResponse response{};
        const HRESULT parseResponseHr = ParseCorrelatedUdpNwPathStreamStartResponse(responseEnvelope, 7, response);
        if (FAILED(parseResponseHr))
        {
            std::fwprintf(stderr, L"Correlated stream-start parse failed: 0x%08lX.\n",
                static_cast<unsigned long>(parseResponseHr));
            return fail(__LINE__);
        }
        if (
            response.Address != "fe80::1234%12" || response.Port != 42000 ||
            response.AddressBytes != std::array<uint8_t, 16>{
                0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34 } ||
            !std::equal(streamKey.begin(), streamKey.end(), response.StreamKey.begin()) ||
            !response.MacAddress || *response.MacAddress !=
                std::array<uint8_t, 6>{ 0x02, 0x11, 0x22, 0x33, 0x44, 0x55 })
        {
            std::fwprintf(stderr, L"Response mismatch: address=%hs port=%u key0=%02x mac-present=%u mac0=%02x.\n",
                response.Address.c_str(), response.Port, response.StreamKey[0],
                response.MacAddress.has_value(), response.MacAddress ? (*response.MacAddress)[0] : 0);
            return fail(__LINE__);
        }

        std::array<uint8_t, 32> localStreamKey{};
        std::copy(streamKey.begin(), streamKey.end(), localStreamKey.begin());
        const std::optional<std::array<uint8_t, 6>> localMac =
            std::array<uint8_t, 6>{ 0x02, 0x21, 0x22, 0x23, 0x24, 0x25 };
        RapportOpackValue responseBody, responseRoundTrip;
        UdpNwPathStreamStartResponse builtResponse{};
        if (FAILED(BuildUdpNwPathStreamStartResponseBody(
                "fe80::5678", 52341, localStreamKey, localMac, responseBody)) ||
            FAILED(ParseUdpNwPathStreamStartResponse(responseBody, builtResponse)) ||
            builtResponse.Address != "fe80::5678" || builtResponse.Port != 52341 ||
            builtResponse.StreamKey != localStreamKey || builtResponse.MacAddress != localMac ||
            SUCCEEDED(BuildUdpNwPathStreamStartResponseBody(
                "fe80::5678%12", 52341, localStreamKey, localMac, responseRoundTrip)) ||
            SUCCEEDED(BuildUdpNwPathStreamStartResponseBody(
                "fe80::5678", 0, localStreamKey, localMac, responseRoundTrip))) return fail(__LINE__);

        auto missingKey = RapportOpackValue::Map({
            { "_streamAddr", RapportOpackValue::String("fe80::1") },
            { "_streamPort", RapportOpackValue::UInt(1) },
        });
        auto duplicatePort = RapportOpackValue::Map({
            { "_streamAddr", RapportOpackValue::String("fe80::1") },
            { "_streamPort", RapportOpackValue::UInt(1) },
            { "_streamPort", RapportOpackValue::UInt(2) },
            { "_streamKey", RapportOpackValue::Data(streamKey) },
        });
        auto shortKey = RapportOpackValue::Map({
            { "_streamAddr", RapportOpackValue::String("fe80::1") },
            { "_streamPort", RapportOpackValue::UInt(1) },
            { "_streamKey", RapportOpackValue::Data(std::vector<uint8_t>(31)) },
        });
        auto badAddress = RapportOpackValue::Map({
            { "_streamAddr", RapportOpackValue::String("fe80:::1") },
            { "_streamPort", RapportOpackValue::UInt(1) },
            { "_streamKey", RapportOpackValue::Data(streamKey) },
        });
        auto duplicateBody = RapportOpackValue::Map({
            { "_x", RapportOpackValue::UInt(7) }, { "_c", responseOptions }, { "_c", responseOptions },
        });
        auto missingBody = RapportOpackValue::Map({ { "_x", RapportOpackValue::UInt(7) } });
        return FAILED(ParseUdpNwPathStreamStartResponse(missingKey, response)) &&
            response.Address.empty() && response.Port == 0 &&
            FAILED(ParseUdpNwPathStreamStartResponse(duplicatePort, response)) &&
            response.Address.empty() &&
            FAILED(ParseUdpNwPathStreamStartResponse(shortKey, response)) &&
            response.Address.empty() &&
            FAILED(ParseUdpNwPathStreamStartResponse(badAddress, response)) &&
            response.Address.empty() &&
            FAILED(ParseCorrelatedUdpNwPathStreamStartResponse(responseEnvelope, 6, response)) &&
            response.Address.empty() &&
            FAILED(ParseCorrelatedUdpNwPathStreamStartResponse(duplicateBody, 7, response)) &&
            FAILED(ParseCorrelatedUdpNwPathStreamStartResponse(missingBody, 7, response));
    }

    bool TestRapportOpackCodec()
    {
        auto body = RapportOpackValue::Map({
            { "foo", RapportOpackValue::String("bar") }
        });
        std::vector<uint8_t> encoded, expected;
        constexpr char expectedHex[] =
            "e5425f63e143666f6f43626172425f69455f74657374425f740a425f7809455f6274485001";
        if (FAILED(EncodeRapportRequestEnvelope(1, "_test", body, true, encoded)) ||
            !ParseHex(expectedHex, expected) || encoded != expected)
        {
            constexpr char digits[] = "0123456789abcdef";
            std::string actual;
            for (uint8_t byte : encoded) { actual.push_back(digits[byte >> 4]); actual.push_back(digits[byte & 15]); }
            std::fwprintf(stderr, L"OPACK envelope mismatch (%zu bytes): %hs\n", encoded.size(), actual.c_str());
            return false;
        }

        RapportOpackValue decoded;
        uint32_t xid = 0;
        uint8_t messageType = 0;
        RapportRequestEnvelope parsedRequest{};
        if (FAILED(DecodeRapportOpack(encoded.data(), encoded.size(), decoded)) ||
            FAILED(ReadRapportEnvelopeXid(decoded, xid)) || xid != 1 ||
            FAILED(ReadRapportEnvelopeType(decoded, messageType)) ||
            messageType != RapportEnvelopeRequestType ||
            FAILED(ReadRapportRequestEnvelope(decoded, parsedRequest)) ||
            parsedRequest.Xid != 1 || parsedRequest.RequestId != "_test" ||
            !parsedRequest.BluetoothHighPriority ||
            parsedRequest.Body.Kind != RapportOpackValue::Type::Dictionary ||
            decoded.Kind != RapportOpackValue::Type::Dictionary || decoded.Dictionary.size() != 5 ||
            decoded.Dictionary[0].first != "_c" ||
            decoded.Dictionary[0].second.Kind != RapportOpackValue::Type::Dictionary ||
            decoded.Dictionary[0].second.Dictionary.size() != 1 ||
            decoded.Dictionary[0].second.Dictionary[0].first != "foo" ||
            decoded.Dictionary[0].second.Dictionary[0].second.Kind != RapportOpackValue::Type::String ||
            decoded.Dictionary[0].second.Dictionary[0].second.Text != "bar")
        { std::fwprintf(stderr, L"OPACK request decode/xid mismatch\n"); return false; }

        std::vector<uint8_t> responseWire;
        RapportOpackValue responseEnvelope, duplicateType = decoded, duplicateXid = decoded;
        duplicateType.Dictionary.emplace_back("_t", RapportOpackValue::UInt(RapportEnvelopeResponseType));
        duplicateXid.Dictionary.emplace_back("_x", RapportOpackValue::UInt(2));
        if (FAILED(EncodeRapportResponseEnvelope(7, body, responseWire)) ||
            FAILED(DecodeRapportOpack(responseWire.data(), responseWire.size(), responseEnvelope)) ||
            FAILED(ReadRapportEnvelopeType(responseEnvelope, messageType)) ||
            messageType != RapportEnvelopeResponseType ||
            FAILED(ReadRapportEnvelopeXid(responseEnvelope, xid)) || xid != 7 ||
            ReadRapportEnvelopeType(duplicateType, messageType) == S_OK ||
            ReadRapportEnvelopeXid(duplicateXid, xid) == S_OK)
        { std::fwprintf(stderr, L"OPACK response/type duplicate guard failed\n"); return false; }

        std::vector<uint8_t> longData(300, 0xA5), dataWire;
        RapportOpackValue dataValue = RapportOpackValue::Data(longData), dataRoundTrip;
        if (FAILED(EncodeRapportOpack(dataValue, dataWire)) || dataWire.size() != 303 ||
            dataWire[0] != 0x92 || dataWire[1] != 0x2C || dataWire[2] != 0x01 ||
            FAILED(DecodeRapportOpack(dataWire.data(), dataWire.size(), dataRoundTrip)) ||
            dataRoundTrip.Kind != RapportOpackValue::Type::Data || dataRoundTrip.Bytes != longData)
        { std::fwprintf(stderr, L"OPACK long-data round trip failed, bytes=%zu\n", dataWire.size()); return false; }

        const uint8_t invalidReference[] = { 0xA0 };
        const uint8_t invalidUtf8[] = { 0x41, 0xFF };
        auto duplicate = RapportOpackValue::Map({
            { "same", RapportOpackValue::UInt(1) }, { "same", RapportOpackValue::UInt(2) }
        });
        const HRESULT duplicateHr = EncodeRapportOpack(duplicate, dataWire);
        const bool duplicateRejected = FAILED(duplicateHr) && dataWire.empty();
        const HRESULT referenceHr = DecodeRapportOpack(invalidReference, sizeof(invalidReference), dataRoundTrip);
        const HRESULT utf8Hr = DecodeRapportOpack(invalidUtf8, sizeof(invalidUtf8), dataRoundTrip);
        const HRESULT xidHr = EncodeRapportRequestEnvelope(0, "_test", body, true, dataWire);
        if (!duplicateRejected || referenceHr == S_OK || utf8Hr == S_OK || xidHr != E_INVALIDARG ||
            NextRapportXid(0) != 1 || NextRapportXid(1) != 2 ||
            NextRapportXid(0xFFFFFFFEu) != 0xFFFFFFFFu || NextRapportXid(0xFFFFFFFFu) != 1)
        {
            std::fwprintf(stderr, L"OPACK malformed guards: duplicate=0x%08lX ref=0x%08lX utf8=0x%08lX xid=0x%08lX\n",
                static_cast<unsigned long>(duplicateHr), static_cast<unsigned long>(referenceHr),
                static_cast<unsigned long>(utf8Hr), static_cast<unsigned long>(xidHr));
            return false;
        }
        return true;
    }

    bool TestCompanionPairSetupM1Wire()
    {
        constexpr char expectedHex[] =
            "0300001ee4435f706476000100060101455f6175547910455f707754790b425f7809";
        std::vector<uint8_t> expected, frame;
        if (!ParseHex(expectedHex, expected) ||
            FAILED(BuildCompanionPairSetupM1(3, 1, frame)) || frame != expected ||
            frame.size() < 5 || frame[0] != 0x03 ||
            ((static_cast<size_t>(frame[1]) << 16) | (static_cast<size_t>(frame[2]) << 8) | frame[3]) != frame.size() - 4)
            return false;

        RapportOpackValue envelope;
        if (FAILED(DecodeRapportOpack(frame.data() + 4, frame.size() - 4, envelope)) ||
            envelope.Kind != RapportOpackValue::Type::Dictionary || envelope.Dictionary.size() != 4 ||
            envelope.Dictionary[0].first != "_pd" || envelope.Dictionary[0].second.Kind != RapportOpackValue::Type::Data ||
            envelope.Dictionary[1].first != "_auTy" || envelope.Dictionary[1].second.Integer != 8 ||
            envelope.Dictionary[2].first != "_pwTy" || envelope.Dictionary[2].second.Integer != 3 ||
            envelope.Dictionary[3].first != "_x" || envelope.Dictionary[3].second.Integer != 1)
            return false;

        std::vector<uint8_t> publicM1;
        RapportOpackValue publicM1Envelope;
        if (FAILED(BuildCompanionPairSetupM1(0, 5, publicM1)) || publicM1.size() < 5 ||
            FAILED(DecodeRapportOpack(publicM1.data() + 4, publicM1.size() - 4, publicM1Envelope)) ||
            publicM1Envelope.Kind != RapportOpackValue::Type::Dictionary ||
            publicM1Envelope.Dictionary.size() != 2 ||
            publicM1Envelope.Dictionary[0].first != "_pd" ||
            publicM1Envelope.Dictionary[1].first != "_x" ||
            publicM1Envelope.Dictionary[1].second.Integer != 5)
            return false;

        std::vector<CompanionTlvItem> fields;
        const auto& pairing = envelope.Dictionary[0].second.Bytes;
        if (FAILED(DecodeCompanionTlv8(pairing.data(), pairing.size(), fields)) || fields.size() != 2 ||
            fields[0].Tag != 0 || fields[0].Value != std::vector<uint8_t>{ 0 } ||
            fields[1].Tag != 6 || fields[1].Value != std::vector<uint8_t>{ 1 })
            return false;

        std::vector<uint8_t> salt(16, 0xA5), serverPublic(384, 0x5A), responseTlv, responsePayload, responseFrame;
        if (FAILED(EncodeCompanionTlv8({ { 6, { 2 } }, { 2, salt }, { 3, serverPublic } }, responseTlv)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(responseTlv) },
                { "_x", RapportOpackValue::UInt(1) },
            }), responsePayload)) || responsePayload.empty() || responsePayload.size() > 4092)
            return false;
        responseFrame = { 0x04, static_cast<uint8_t>(responsePayload.size() >> 16),
            static_cast<uint8_t>(responsePayload.size() >> 8), static_cast<uint8_t>(responsePayload.size()) };
        responseFrame.insert(responseFrame.end(), responsePayload.begin(), responsePayload.end());
        CompanionPairSetupChallenge challenge{};
        if (FAILED(DecodeCompanionPairSetupM1Response(responseFrame.data(), responseFrame.size(), challenge)) ||
            !IsCompanionPairSetupChallenge(challenge) || challenge.Salt != salt ||
            challenge.ServerPublic != serverPublic)
            return false;

        Companion::Srp3072M3 syntheticM3{};
        syntheticM3.publicKey.fill(0x11);
        syntheticM3.proof.fill(0x22);
        std::vector<uint8_t> m3Frame;
        if (FAILED(BuildCompanionPairSetupM3Frame(3, 7, syntheticM3, m3Frame)) ||
            m3Frame.size() < 5 || m3Frame[0] != 0x04 ||
            ((static_cast<size_t>(m3Frame[1]) << 16) | (static_cast<size_t>(m3Frame[2]) << 8) | m3Frame[3]) != m3Frame.size() - 4)
            return false;
        RapportOpackValue m3Envelope;
        if (FAILED(DecodeRapportOpack(m3Frame.data() + 4, m3Frame.size() - 4, m3Envelope)) ||
            m3Envelope.Kind != RapportOpackValue::Type::Dictionary || m3Envelope.Dictionary.size() != 4 ||
            m3Envelope.Dictionary[0].first != "_pd" || m3Envelope.Dictionary[1].first != "_auTy" ||
            m3Envelope.Dictionary[1].second.Integer != 8 || m3Envelope.Dictionary[2].first != "_pwTy" ||
            m3Envelope.Dictionary[2].second.Integer != 3 || m3Envelope.Dictionary[3].first != "_x" ||
            m3Envelope.Dictionary[3].second.Integer != 7)
            return false;

        std::vector<uint8_t> publicM3;
        RapportOpackValue publicM3Envelope;
        if (FAILED(BuildCompanionPairSetupM3Frame(0, 8, syntheticM3, publicM3)) ||
            FAILED(DecodeRapportOpack(publicM3.data() + 4, publicM3.size() - 4, publicM3Envelope)) ||
            publicM3Envelope.Kind != RapportOpackValue::Type::Dictionary ||
            publicM3Envelope.Dictionary.size() != 2 ||
            publicM3Envelope.Dictionary[0].first != "_pd" ||
            publicM3Envelope.Dictionary[1].first != "_x" ||
            publicM3Envelope.Dictionary[1].second.Integer != 8)
            return false;
        std::vector<CompanionTlvItem> m3Fields;
        const auto& m3PairingData = m3Envelope.Dictionary[0].second.Bytes;
        if (FAILED(DecodeCompanionTlv8(m3PairingData.data(), m3PairingData.size(), m3Fields)) ||
            m3Fields.size() != 3 || m3Fields[0].Tag != 6 || m3Fields[0].Value != std::vector<uint8_t>{ 3 } ||
            m3Fields[1].Tag != 3 || m3Fields[1].Value != std::vector<uint8_t>(384, 0x11) ||
            m3Fields[2].Tag != 4 || m3Fields[2].Value != std::vector<uint8_t>(64, 0x22))
            return false;

        std::vector<uint8_t> type10M1;
        RapportOpackValue type10M1Envelope;
        if (FAILED(BuildCompanionPairSetupM1(10, 8, type10M1)) || type10M1.size() < 5 ||
            FAILED(DecodeRapportOpack(type10M1.data() + 4, type10M1.size() - 4, type10M1Envelope)) ||
            type10M1Envelope.Kind != RapportOpackValue::Type::Dictionary ||
            type10M1Envelope.Dictionary.size() != 4 ||
            type10M1Envelope.Dictionary[1].first != "_auTy" ||
            type10M1Envelope.Dictionary[1].second.Integer != 8 ||
            type10M1Envelope.Dictionary[2].first != "_pwTy" ||
            type10M1Envelope.Dictionary[2].second.Integer != 10 ||
            type10M1Envelope.Dictionary[3].first != "_x" ||
            type10M1Envelope.Dictionary[3].second.Integer != 8)
            return false;

        std::vector<uint8_t> type10M3;
        RapportOpackValue type10M3Envelope;
        if (FAILED(BuildCompanionPairSetupM3Frame(10, 9, syntheticM3, type10M3)) ||
            type10M3.size() < 5 ||
            FAILED(DecodeRapportOpack(type10M3.data() + 4, type10M3.size() - 4, type10M3Envelope)) ||
            type10M3Envelope.Kind != RapportOpackValue::Type::Dictionary ||
            type10M3Envelope.Dictionary.size() != 4 ||
            type10M3Envelope.Dictionary[2].first != "_pwTy" ||
            type10M3Envelope.Dictionary[2].second.Integer != 10)
            return false;

        responseTlv.clear(); responsePayload.clear(); responseFrame.clear();
        if (FAILED(EncodeCompanionTlv8({ { 6, { 4 } }, { 4, std::vector<uint8_t>(64, 0x33) } }, responseTlv)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(responseTlv) },
            }), responsePayload))) return false;
        responseFrame = { 0x04, static_cast<uint8_t>(responsePayload.size() >> 16),
            static_cast<uint8_t>(responsePayload.size() >> 8), static_cast<uint8_t>(responsePayload.size()) };
        responseFrame.insert(responseFrame.end(), responsePayload.begin(), responsePayload.end());
        if (FAILED(DecodeCompanionPairSetupM4Response(responseFrame.data(), responseFrame.size(), challenge)) ||
            !IsCompanionPairSetupM4(challenge) || challenge.ServerProof != std::vector<uint8_t>(64, 0x33) ||
            BuildCompanionPairSetupM3Frame(2, 7, syntheticM3, m3Frame) != E_INVALIDARG || !m3Frame.empty())
            return false;

        responseTlv.clear(); responsePayload.clear(); responseFrame.clear();
        if (FAILED(EncodeCompanionTlv8({ { 6, { 2 } }, { 7, { 2 } }, { 2, salt }, { 3, serverPublic } }, responseTlv)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(responseTlv) },
            }), responsePayload)) || responsePayload.empty() || responsePayload.size() > 4092)
            return false;
        responseFrame = { 0x04, static_cast<uint8_t>(responsePayload.size() >> 16),
            static_cast<uint8_t>(responsePayload.size() >> 8), static_cast<uint8_t>(responsePayload.size()) };
        responseFrame.insert(responseFrame.end(), responsePayload.begin(), responsePayload.end());
        if (FAILED(DecodeCompanionPairSetupM1Response(responseFrame.data(), responseFrame.size(), challenge)) ||
            !challenge.PairingError || challenge.PairingErrorCode != 2 ||
            IsCompanionPairSetupChallenge(challenge)) return false;

        responseTlv.clear(); responsePayload.clear(); responseFrame.clear();
        if (FAILED(EncodeCompanionTlv8({ { 6, { 2 } }, { 7, { 3 } }, { 8, { 17 } } }, responseTlv)) ||
            FAILED(EncodeRapportOpack(RapportOpackValue::Map({
                { "_pd", RapportOpackValue::Data(responseTlv) },
            }), responsePayload))) return false;
        responseFrame = { 0x04, static_cast<uint8_t>(responsePayload.size() >> 16),
            static_cast<uint8_t>(responsePayload.size() >> 8), static_cast<uint8_t>(responsePayload.size()) };
        responseFrame.insert(responseFrame.end(), responsePayload.begin(), responsePayload.end());
        if (FAILED(DecodeCompanionPairSetupM1Response(responseFrame.data(), responseFrame.size(), challenge)) ||
            !challenge.PairingError || !challenge.PairingErrorCodeValid || challenge.PairingErrorCode != 3 ||
            !challenge.RetryDelayPresent || challenge.RetryDelayLength != 1 ||
            !challenge.RetryDelaySecondsValid || challenge.RetryDelaySeconds != 17 ||
            IsCompanionPairSetupChallenge(challenge)) return false;

        if (BuildCompanionPairSetupM1(2, 1, frame) != E_INVALIDARG || !frame.empty() ||
            BuildCompanionPairSetupM1(3, 0, frame) != E_INVALIDARG || !frame.empty()) return false;
        return SUCCEEDED(BuildCompanionPairSetupM1(1, 1, frame)) && !frame.empty() &&
            SUCCEEDED(BuildCompanionPairSetupM1(9, 2, frame)) && !frame.empty() &&
            SUCCEEDED(BuildCompanionPairSetupM1(10, 3, frame)) && !frame.empty() &&
            SUCCEEDED(BuildCompanionPairSetupM1(0, 4, frame)) && !frame.empty();
    }

    bool TestRapportFraming()
    {
        RapportFrameDecoder decoder(8);
        std::vector<std::vector<uint8_t>> frames;
        constexpr uint8_t firstPart[] = { 0x08, 0, 0 };
        constexpr uint8_t secondPart[] = { 2, 0xAA, 0xBB };
        constexpr uint8_t combined[] = { 0x0C, 0, 0, 2, 0xCC, 0xDD };
        if (decoder.Feed(firstPart, sizeof(firstPart), frames) != RapportFrameFeedResult::Accepted ||
            decoder.PendingBytes() != sizeof(firstPart) || !frames.empty() ||
            decoder.Feed(secondPart, sizeof(secondPart), frames) != RapportFrameFeedResult::Accepted ||
            frames.size() != 1 || frames[0] != std::vector<uint8_t>({ 0x08, 0, 0, 2, 0xAA, 0xBB }) ||
            decoder.PendingBytes() != 0 ||
            decoder.Feed(combined, sizeof(combined), frames) != RapportFrameFeedResult::Accepted ||
            frames.size() != 2 || frames[1] != std::vector<uint8_t>({ 0x0C, 0, 0, 2, 0xCC, 0xDD }))
        {
            return false;
        }

        constexpr uint8_t oversized[] = { 0x08, 0, 0, 9 };
        if (decoder.Feed(oversized, sizeof(oversized), frames) != RapportFrameFeedResult::MalformedHeader ||
            decoder.PendingBytes() != 0)
        {
            return false;
        }
        constexpr uint8_t partial[] = { 0x08, 0, 0, 8, 1 };
        constexpr uint8_t overLimit[] = { 2, 3, 4, 5, 6, 7, 8, 9 };
        return decoder.Feed(partial, sizeof(partial), frames) == RapportFrameFeedResult::Accepted &&
            decoder.Feed(overLimit, sizeof(overLimit), frames) == RapportFrameFeedResult::BufferLimitExceeded &&
            decoder.PendingBytes() == 0;
    }

    bool TestAccessUnitQueue()
    {
        constexpr uint8_t idr[] = { 0, 0, 0, 1, 0x65, 1, 2, 3 };
        constexpr uint8_t delta[] = { 0, 0, 0, 1, 0x41, 4, 5, 6 };
        constexpr uint8_t tooLarge[] = { 0, 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
        AvcAccessUnitQueue queue(2, 16);
        if (queue.Push(idr, sizeof(idr), true, 0) != AvcQueuePushResult::Accepted ||
            queue.Push(delta, sizeof(delta), false, 1) != AvcQueuePushResult::Accepted ||
            queue.Push(delta, sizeof(delta), false, 2) != AvcQueuePushResult::QueueClearedNeedIdr)
        {
            return false;
        }
        AvcQueueStats stats = queue.Stats();
        if (stats.queuedFrames != 0 || stats.queuedBytes != 0 || !stats.waitingForIdr ||
            stats.droppedFrames != 3)
        {
            return false;
        }
        if (queue.Push(delta, sizeof(delta), false, 3) != AvcQueuePushResult::DroppedWaitingForIdr ||
            queue.Push(idr, sizeof(idr), true, 4) != AvcQueuePushResult::Accepted)
        {
            return false;
        }
        AvcAccessUnit item;
        if (queue.Pop(item, std::chrono::milliseconds(0)) != AvcQueuePopResult::Item ||
            !item.isIdr || item.timeHns != 4 || item.annexB.size() != sizeof(idr))
        {
            return false;
        }
        if (queue.Push(tooLarge, sizeof(tooLarge), true, 5) != AvcQueuePushResult::TooLarge ||
            !queue.Stats().waitingForIdr)
        {
            return false;
        }
        queue.Close();
        return queue.Pop(item, std::chrono::milliseconds(0)) == AvcQueuePopResult::Closed &&
            queue.Push(idr, sizeof(idr), true, 6) == AvcQueuePushResult::Closed;
    }

    bool TestH264RtpPacketizer()
    {
        H264RtpPacketizerConfig config{};
        config.PayloadType = 96;
        config.Ssrc = 0x11223344;
        config.MaxPacketSize = 20;
        config.InitialSequence = 0xFFFE;
        config.InitialRolloverCounter = 3;
        H264RtpPacketizer packetizer(config);
        const std::vector<uint8_t> accessUnit = {
            0, 0, 0, 1, 0x67, 0x11,
            0, 0, 1, 0x68, 0x22,
            0, 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0,
        };
        std::vector<H264RtpPacket> packets;
        if (FAILED(packetizer.PacketizeAccessUnit(accessUnit.data(), accessUnit.size(), 90000, packets)) ||
            packets.size() != 5)
        {
            return false;
        }
        const uint16_t expectedSequence[] = { 0xFFFE, 0xFFFF, 0, 1, 2 };
        const uint32_t expectedRoc[] = { 3, 3, 4, 4, 4 };
        for (size_t index = 0; index < packets.size(); ++index)
        {
            const auto& packet = packets[index];
            if (packet.Bytes.size() > config.MaxPacketSize || packet.Bytes.size() < 13 ||
                packet.Bytes[0] != 0x80 || packet.Sequence != expectedSequence[index] ||
                packet.RolloverCounter != expectedRoc[index] ||
                packet.PacketIndex != (static_cast<uint64_t>(expectedRoc[index]) << 16) + expectedSequence[index] ||
                packet.Timestamp != 90000 || packet.Marker != (index + 1 == packets.size()) ||
                packet.Bytes[2] != static_cast<uint8_t>(packet.Sequence >> 8) ||
                packet.Bytes[3] != static_cast<uint8_t>(packet.Sequence))
            {
                return false;
            }
        }
        if (packets[0].Bytes[12] != 0x67 || packets[1].Bytes[12] != 0x68 ||
            (packets[2].Bytes[12] & 0x1F) != 28 || packets[2].Bytes[13] != 0x85 ||
            packets[3].Bytes[13] != 0x05 || packets[4].Bytes[13] != 0x45)
        {
            return false;
        }
        std::vector<uint8_t> reconstructedIdr{
            static_cast<uint8_t>((packets[2].Bytes[12] & 0xE0) | (packets[2].Bytes[13] & 0x1F)),
        };
        for (size_t index = 2; index < packets.size(); ++index)
        {
            reconstructedIdr.insert(
                reconstructedIdr.end(), packets[index].Bytes.begin() + 14,
                packets[index].Bytes.end());
        }
        // The final bounded NAL can carry a terminal zero suffix.
        constexpr uint8_t expectedIdr[] = {
            0x65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0, 0,
        };
        if (!std::equal(
                reconstructedIdr.begin(), reconstructedIdr.end(),
                std::begin(expectedIdr), std::end(expectedIdr)))
        {
            return false;
        }

        const uint8_t malformed[] = { 1, 2, 3, 4 };
        const uint16_t nextSequence = packetizer.NextSequence();
        if (SUCCEEDED(packetizer.PacketizeAccessUnit(malformed, sizeof(malformed), 0, packets)) ||
            !packets.empty() || packetizer.NextSequence() != nextSequence)
        {
            return false;
        }

        H264RtpPacketizerConfig exhaustedConfig{};
        exhaustedConfig.MaxPacketSize = 1200;
        exhaustedConfig.InitialSequence = 0xFFFF;
        exhaustedConfig.InitialRolloverCounter = 0xFFFFFFFF;
        H264RtpPacketizer exhausted(exhaustedConfig);
        const uint8_t oneNal[] = { 0, 0, 1, 0x65, 1 };
        if (FAILED(exhausted.PacketizeAccessUnit(oneNal, sizeof(oneNal), 1, packets)) ||
            packets.size() != 1 ||
            exhausted.PacketizeAccessUnit(oneNal, sizeof(oneNal), 2, packets) !=
                HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW) ||
            !packets.empty())
        {
            return false;
        }
        return true;
    }

    bool TestH264RtpDepacketizerLossRecovery()
    {
        H264RtpDepacketizer depacketizer({ 96, 0x11223344, 1024 });
        const auto packet = [](uint16_t sequence, uint32_t timestamp,
            bool marker, uint8_t nalType) {
            return std::vector<uint8_t>{
                0x80, static_cast<uint8_t>((marker ? 0x80 : 0) | 96),
                static_cast<uint8_t>(sequence >> 8), static_cast<uint8_t>(sequence),
                static_cast<uint8_t>(timestamp >> 24), static_cast<uint8_t>(timestamp >> 16),
                static_cast<uint8_t>(timestamp >> 8), static_cast<uint8_t>(timestamp),
                0x11, 0x22, 0x33, 0x44, nalType, 0xAA };
        };
        bool complete = false;
        uint32_t outputTimestamp = 0;
        std::vector<uint8_t> annexB;

        auto first = packet(10, 100, false, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(first.data(), first.size(),
                complete, annexB, &outputTimestamp)) || complete || !annexB.empty())
            return false;

        // A sequence gap inside the same timestamp damages that access unit.
        // The missing packet followed by a marked tail must never be emitted
        // as a standalone, truncated access unit.
        auto gap = packet(12, 100, false, 0x65);
        if (SUCCEEDED(depacketizer.FeedRtpPacket(gap.data(), gap.size(),
                complete, annexB, &outputTimestamp)) || complete || !annexB.empty())
            return false;
        auto sameTimestampTail = packet(13, 100, true, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(sameTimestampTail.data(),
                sameTimestampTail.size(), complete, annexB, &outputTimestamp)) ||
            complete || !annexB.empty())
            return false;

        // The following timestamp is a clean recovery boundary and must be
        // accepted immediately as a complete one-packet access unit.
        auto nextFrame = packet(14, 200, true, 0x65);
        if (FAILED(depacketizer.FeedRtpPacket(nextFrame.data(), nextFrame.size(),
                complete, annexB, &outputTimestamp)) || !complete ||
            outputTimestamp != 200 || annexB.size() != 6 ||
            annexB[0] != 0 || annexB[3] != 1 || annexB[4] != 0x65 || annexB[5] != 0xAA)
            return false;

        // A gap at an access-unit boundary is also ambiguous: the missing
        // packet may have been its first fragment. Do not emit a later marked
        // fragment as if it were a complete picture.
        depacketizer.Reset();
        auto precedingFrame = packet(20, 250, true, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(precedingFrame.data(),
                precedingFrame.size(), complete, annexB, &outputTimestamp)) || !complete)
            return false;
        auto boundaryGap = packet(22, 300, false, 0x61);
        if (SUCCEEDED(depacketizer.FeedRtpPacket(boundaryGap.data(),
                boundaryGap.size(), complete, annexB, &outputTimestamp)) || complete)
            return false;
        auto boundaryTail = packet(23, 300, true, 0x65);
        if (FAILED(depacketizer.FeedRtpPacket(boundaryTail.data(), boundaryTail.size(),
                complete, annexB, &outputTimestamp)) || complete || !annexB.empty())
            return false;
        auto afterBoundary = packet(24, 400, true, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(afterBoundary.data(),
                afterBoundary.size(), complete, annexB, &outputTimestamp)) ||
            !complete || outputTimestamp != 400)
            return false;

        // A timestamp transition does not excuse a sequence gap: the first
        // packet of the new timestamp may itself be a truncated tail.
        auto priorPartial = packet(25, 500, false, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(priorPartial.data(),
                priorPartial.size(), complete, annexB, &outputTimestamp)) || complete)
            return false;
        auto newTimestampGap = packet(27, 600, false, 0x61);
        if (SUCCEEDED(depacketizer.FeedRtpPacket(newTimestampGap.data(),
                newTimestampGap.size(), complete, annexB, &outputTimestamp)) || complete)
            return false;
        auto newTimestampTail = packet(28, 600, true, 0x65);
        if (FAILED(depacketizer.FeedRtpPacket(newTimestampTail.data(),
                newTimestampTail.size(), complete, annexB, &outputTimestamp)) ||
            complete || !annexB.empty())
            return false;
        auto recovered = packet(29, 700, true, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(recovered.data(), recovered.size(),
                complete, annexB, &outputTimestamp)) || !complete || outputTimestamp != 700)
            return false;

        // A gap packet with marker set is still discarded, and later packets
        // with that timestamp cannot be emitted as another partial frame.
        auto markedGap = packet(31, 800, true, 0x65);
        if (SUCCEEDED(depacketizer.FeedRtpPacket(markedGap.data(), markedGap.size(),
                complete, annexB, &outputTimestamp)) || complete)
            return false;
        auto afterMarkedGap = packet(32, 800, true, 0x61);
        if (FAILED(depacketizer.FeedRtpPacket(afterMarkedGap.data(),
                afterMarkedGap.size(), complete, annexB, &outputTimestamp)) ||
            complete || !annexB.empty())
            return false;
        auto afterMarkerBoundary = packet(33, 900, true, 0x61);
        return SUCCEEDED(depacketizer.FeedRtpPacket(afterMarkerBoundary.data(),
                afterMarkerBoundary.size(), complete, annexB, &outputTimestamp)) &&
            complete && outputTimestamp == 900;
    }

    bool TestNcmNtb16()
    {
        uint8_t parameters[28] = { 28, 0, 1, 0, 0, 0x40, 0, 0, 4, 0, 0, 0, 4, 0 };
        NcmNtb16Limits inputLimits{};
        if (!ParseNcmNtb16InputLimits(parameters, sizeof(parameters), 16384, 16, 1514, inputLimits) ||
            inputLimits.MaxSize != 16384 || inputLimits.Divisor != 4 ||
            inputLimits.Remainder != 0 || inputLimits.Alignment != 4 ||
            inputLimits.MaxDatagrams != 16 || inputLimits.MaxFrame != 1514 ||
            ParseNcmNtb16InputLimits(parameters, sizeof(parameters) - 1, 16384, 16, 1514, inputLimits) ||
            inputLimits.MaxSize != 0)
        {
            return false;
        }
        parameters[8] = 0;
        if (ParseNcmNtb16InputLimits(parameters, sizeof(parameters), 16384, 16, 1514, inputLimits))
        {
            return false;
        }
        parameters[8] = 4;
        parameters[2] = 0;
        if (ParseNcmNtb16InputLimits(parameters, sizeof(parameters), 16384, 16, 1514, inputLimits))
        {
            return false;
        }

        Ipv6UdpEthernetConfig network{};
        network.SourceMac = { 0x02, 0, 0, 0, 0, 1 };
        network.DestinationMac = { 0x02, 0, 0, 0, 0, 2 };
        network.SourceAddress[0] = 0xFE; network.SourceAddress[1] = 0x80;
        network.SourceAddress[15] = 1;
        network.DestinationAddress[0] = 0xFE; network.DestinationAddress[1] = 0x80;
        network.DestinationAddress[15] = 2;
        network.SourcePort = 50000; network.DestinationPort = 60000;
        constexpr uint8_t udpPayload[] = { 0x80, 0x60, 0x12, 0x34, 0xAB };
        std::vector<uint8_t> ethernetFrame;
        if (!BuildIpv6UdpEthernetFrame(network, udpPayload, sizeof(udpPayload), ethernetFrame) ||
            ethernetFrame.size() != 67 || ethernetFrame[12] != 0x86 || ethernetFrame[13] != 0xDD ||
            ethernetFrame[14] != 0x60 || ethernetFrame[18] != 0 || ethernetFrame[19] != 13 ||
            ethernetFrame[20] != 17 || ethernetFrame[21] != 64 ||
            ethernetFrame[54] != 0xC3 || ethernetFrame[55] != 0x50 ||
            ethernetFrame[56] != 0xEA || ethernetFrame[57] != 0x60 ||
            ethernetFrame[58] != 0 || ethernetFrame[59] != 13 ||
            ethernetFrame[60] != 0x17 || ethernetFrame[61] != 0x89 ||
            Ipv6UdpChecksum(network.SourceAddress, network.DestinationAddress,
                ethernetFrame.data() + 54, 13) != 0 ||
            !std::equal(std::begin(udpPayload), std::end(udpPayload), ethernetFrame.begin() + 62))
        {
            return false;
        }
        network.DestinationPort = 0;
        if (BuildIpv6UdpEthernetFrame(network, udpPayload, sizeof(udpPayload), ethernetFrame) ||
            !ethernetFrame.empty())
        {
            return false;
        }
        network.DestinationPort = 60000;
        if (!BuildIpv6UdpEthernetFrame(network, udpPayload, sizeof(udpPayload), ethernetFrame))
        {
            return false;
        }

        NcmNtb16Limits limits{};
        limits.MaxSize = 4096;
        limits.Divisor = 4;
        limits.Remainder = 0;
        limits.Alignment = 4;
        limits.MaxDatagrams = 16;
        limits.MaxFrame = 1514;
        const std::vector<std::vector<uint8_t>> frames = {
            ethernetFrame,
            std::vector<uint8_t>(74, 0x5A),
        };
        std::vector<uint8_t> ntb;
        if (!EncodeNcmNtb16(frames, limits, 0x1234, ntb) || ntb.size() != 176 ||
            ntb[0] != 'N' || ntb[1] != 'C' || ntb[2] != 'M' || ntb[3] != 'H' ||
            ntb[4] != 12 || ntb[5] != 0 || ntb[6] != 0x34 || ntb[7] != 0x12 ||
            ntb[8] != ntb.size() || ntb[9] != 0 || ntb[10] != 12 || ntb[11] != 0 ||
            ntb[12] != 'N' || ntb[13] != 'C' || ntb[14] != 'M' || ntb[15] != '0' ||
            ntb[16] != 20 || ntb[17] != 0 || ntb[18] != 0 || ntb[19] != 0)
        {
            return false;
        }
        const size_t firstOffset = ntb[20] | (static_cast<size_t>(ntb[21]) << 8);
        const size_t firstLength = ntb[22] | (static_cast<size_t>(ntb[23]) << 8);
        const size_t secondOffset = ntb[24] | (static_cast<size_t>(ntb[25]) << 8);
        const size_t secondLength = ntb[26] | (static_cast<size_t>(ntb[27]) << 8);
        if (firstOffset != 34 || firstLength != 67 || secondOffset != 102 || secondLength != 74 ||
            (firstOffset + 14) % 4 != 0 || (secondOffset + 14) % 4 != 0 ||
            ntb[28] != 0 || ntb[29] != 0 || ntb[30] != 0 || ntb[31] != 0 ||
            ntb[firstOffset] != 0x02 || ntb[secondOffset] != 0x5A)
        {
            return false;
        }
        NcmNtb16DecodedBlock decoded{};
        if (!DecodeNcmNtb16(ntb.data(), ntb.size(), limits, false, decoded) ||
            decoded.Sequence != 0x1234 || decoded.Frames != frames)
        {
            return false;
        }
        std::vector<uint8_t> zeroLengthBlock = ntb;
        zeroLengthBlock[8] = 0; zeroLengthBlock[9] = 0;
        if (DecodeNcmNtb16(zeroLengthBlock.data(), zeroLengthBlock.size(), limits, false, decoded) ||
            !decoded.Frames.empty() ||
            !DecodeNcmNtb16(zeroLengthBlock.data(), zeroLengthBlock.size(), limits, true, decoded) ||
            decoded.Sequence != 0x1234 || decoded.Frames != frames)
        {
            return false;
        }
        std::vector<uint8_t> overlappingBlock = ntb;
        overlappingBlock[24] = overlappingBlock[20];
        overlappingBlock[25] = overlappingBlock[21];
        if (DecodeNcmNtb16(overlappingBlock.data(), overlappingBlock.size(), limits, false, decoded) ||
            !decoded.Frames.empty())
        {
            return false;
        }
        NcmNtb16Receiver receiver(limits);
        std::vector<NcmNtb16DecodedBlock> received;
        if (!receiver.Feed(ntb.data(), 5, false, received) || !received.empty() ||
            receiver.PendingBytes() != 5 ||
            !receiver.Feed(ntb.data() + 5, ntb.size() - 5, false, received) ||
            received.size() != 1 || received[0].Sequence != 0x1234 ||
            received[0].Frames != frames || receiver.PendingBytes() != 0)
        {
            return false;
        }
        std::vector<uint8_t> concatenated = ntb;
        std::vector<uint8_t> secondNtb;
        if (!EncodeNcmNtb16(frames, limits, 0x1235, secondNtb)) { return false; }
        concatenated.insert(concatenated.end(), secondNtb.begin(), secondNtb.end());
        if (!receiver.Feed(concatenated.data(), concatenated.size(), false, received) ||
            received.size() != 2 || received[0].Sequence != 0x1234 ||
            received[1].Sequence != 0x1235 || received[0].Frames != frames ||
            received[1].Frames != frames)
        {
            return false;
        }
        // Stress one bulk read containing many small complete NTBs. This
        // guards the receiver's packed-block path against per-block prefix
        // erasure, which otherwise repeatedly copies the unread USB payload.
        std::vector<uint8_t> packedNtb;
        constexpr size_t packedBlockCount = 2048;
        try { packedNtb.reserve(ntb.size() * packedBlockCount); }
        catch (...) { return false; }
        for (size_t i = 0; i < packedBlockCount; ++i)
        {
            if (!EncodeNcmNtb16(frames, limits,
                    static_cast<uint16_t>(i), secondNtb)) return false;
            try { packedNtb.insert(packedNtb.end(), secondNtb.begin(), secondNtb.end()); }
            catch (...) { return false; }
        }
        if (!receiver.Feed(packedNtb.data(), packedNtb.size(), false, received) ||
            received.size() != packedBlockCount || received.front().Sequence != 0 ||
            received.back().Sequence != static_cast<uint16_t>(packedBlockCount - 1) ||
            received.front().Frames != frames || received.back().Frames != frames ||
            receiver.PendingBytes() != 0)
        {
            return false;
        }
        // A complete block followed by a partial next block must compare the
        // declared size against the unconsumed suffix, not the whole buffer.
        if (!EncodeNcmNtb16(frames, limits, 0x1235, secondNtb)) return false;
        std::vector<uint8_t> completeThenPartial = ntb;
        try { completeThenPartial.insert(completeThenPartial.end(), secondNtb.begin(), secondNtb.begin() + 12); }
        catch (...) { return false; }
        receiver.Reset();
        if (!receiver.Feed(completeThenPartial.data(), completeThenPartial.size(), false, received) ||
            received.size() != 1 || received[0].Sequence != 0x1234 ||
            receiver.PendingBytes() != 12 ||
            !receiver.Feed(secondNtb.data() + 12, secondNtb.size() - 12, false, received) ||
            received.size() != 1 || received[0].Sequence != 0x1235 ||
            received[0].Frames != frames || receiver.PendingBytes() != 0)
        {
            return false;
        }
        NcmNtb16Receiver shortReceiver(limits);
        if (!shortReceiver.Feed(zeroLengthBlock.data(), 20, false, received) ||
            !received.empty() ||
            !shortReceiver.Feed(zeroLengthBlock.data() + 20, zeroLengthBlock.size() - 20,
                true, received) || received.size() != 1 || received[0].Frames != frames)
        {
            return false;
        }
        NcmNtb16Receiver truncatedReceiver(limits);
        if (truncatedReceiver.Feed(ntb.data(), ntb.size() - 1, true, received) ||
            !truncatedReceiver.Failed() ||
            truncatedReceiver.Feed(ntb.data(), ntb.size(), false, received))
        {
            return false;
        }
        truncatedReceiver.Reset();
        if (truncatedReceiver.Failed() ||
            !truncatedReceiver.Feed(ntb.data(), ntb.size(), false, received) || received.size() != 1)
        {
            return false;
        }
        limits.MaxSize = 100;
        if (EncodeNcmNtb16(frames, limits, 0, ntb) || !ntb.empty()) { return false; }
        limits.MaxSize = 4096;
        limits.Alignment = 3;
        return !EncodeNcmNtb16(frames, limits, 0, ntb) && ntb.empty();
    }

    bool TestSidecarDisplayInitOptionalDefaults()
    {
        using Type = RapportOpackValue::Type;
        const std::pair<const char*, RapportOpackValue> candidates[] = {
            { "cipher", RapportOpackValue::UInt(7) },
            { "codec", RapportOpackValue::UInt(3) },
            { "llw", RapportOpackValue::Bool(true) },
            { "tiles", RapportOpackValue::UInt(4) },
        };
        const auto defaultsMatchMask = [&](const RapportOpackValue& value,
            unsigned int mask)
        {
            size_t expectedCount = 0;
            for (size_t i = 0; i < std::size(candidates); ++i)
                if ((mask & (1u << i)) != 0) ++expectedCount;
            if (value.Kind != Type::Dictionary ||
                value.Dictionary.size() != expectedCount)
                return false;

            unsigned int seen = 0;
            for (const auto& field : value.Dictionary)
            {
                size_t index = 0;
                while (index < std::size(candidates) &&
                    field.first != candidates[index].first) ++index;
                if (index == std::size(candidates)) return false;
                const unsigned int bit = 1u << index;
                const auto& expected = candidates[index].second;
                if ((mask & bit) == 0 || (seen & bit) != 0 ||
                    field.second.Kind != expected.Kind)
                    return false;
                if (expected.Kind == Type::Boolean &&
                    field.second.Boolean != expected.Boolean)
                    return false;
                if (expected.Kind == Type::UnsignedInteger &&
                    field.second.Integer != expected.Integer)
                    return false;
                seen |= bit;
            }
            return seen == mask;
        };

        for (unsigned int mask = 0; mask < 16; ++mask)
        {
            std::vector<std::pair<std::string, RapportOpackValue>> defaults;
            size_t expectedCount = 0;
            for (size_t i = 0; i < std::size(candidates); ++i)
            {
                if ((mask & (1u << i)) == 0) continue;
                defaults.emplace_back(candidates[i].first, candidates[i].second);
                ++expectedCount;
            }

            SidecarDisplayInit init{};
            init.AvcOffer = { 0x01, 0x02, 0x03 };
            init.Defaults = RapportOpackValue::Map(std::move(defaults));
            for (size_t i = 0; i < init.SessionUuid.size(); ++i)
                init.SessionUuid[i] = static_cast<uint8_t>(i + 1);
            init.Version = "14.8.9";

            RapportOpackValue body;
            if (FAILED(BuildSidecarDisplayInitBody(init, body)) ||
                body.Kind != Type::Dictionary || body.Dictionary.size() != 4)
                return false;

            const RapportOpackValue* avc = nullptr;
            const RapportOpackValue* encodedDefaults = nullptr;
            const RapportOpackValue* uuid = nullptr;
            const RapportOpackValue* version = nullptr;
            for (const auto& field : body.Dictionary)
            {
                if (field.first == "avc") avc = &field.second;
                else if (field.first == "defaults") encodedDefaults = &field.second;
                else if (field.first == "uuid") uuid = &field.second;
                else if (field.first == "vers") version = &field.second;
                else return false;
            }
            if (!avc || avc->Kind != Type::Data || avc->Bytes != init.AvcOffer ||
                !encodedDefaults || !defaultsMatchMask(*encodedDefaults, mask) ||
                !uuid || uuid->Kind != Type::Data || uuid->Bytes.size() != 16 ||
                !std::equal(uuid->Bytes.begin(), uuid->Bytes.end(), init.SessionUuid.begin()) ||
                !version || version->Kind != Type::String || version->Text != init.Version)
                return false;

            std::vector<uint8_t> payload;
            RapportOpackValue decoded;
            if (FAILED(EncodeSidecarDisplayInitItemPayload(init, payload)) ||
                payload.empty() || FAILED(DecodeRapportOpack(
                    payload.data(), payload.size(), decoded)) ||
                decoded.Kind != Type::Dictionary || decoded.Dictionary.size() != 4)
                return false;
            const auto decodedDefaults = std::find_if(decoded.Dictionary.begin(),
                decoded.Dictionary.end(), [](const auto& field)
                { return field.first == "defaults"; });
            if (decodedDefaults == decoded.Dictionary.end() ||
                !defaultsMatchMask(decodedDefaults->second, mask))
                return false;
        }

        SidecarDisplayInit invalid{};
        invalid.AvcOffer = { 0x01 };
        invalid.Version = "14.8.9";
        invalid.Defaults = RapportOpackValue::Map({
            { "doubleTapEnabled", RapportOpackValue::Bool(true) },
            { "sidebarRight", RapportOpackValue::Bool(true) },
            { "sidebarShown", RapportOpackValue::Bool(false) },
            { "recents", RapportOpackValue::List({ RapportOpackValue::String("fixture") }) },
            { "showTouchbar", RapportOpackValue::Bool(false) },
            { "touchBarTop", RapportOpackValue::Bool(true) },
        });
        RapportOpackValue uiBody;
        if (FAILED(BuildSidecarDisplayInitBody(invalid, uiBody)))
            return false;
        auto isRejected = [&](RapportOpackValue defaults)
        {
            invalid.Defaults = std::move(defaults);
            RapportOpackValue body;
            return BuildSidecarDisplayInitBody(invalid, body) == E_INVALIDARG &&
                body.Kind == Type::Null;
        };
        return isRejected(RapportOpackValue::Map({
                { "recents", RapportOpackValue::List({ RapportOpackValue::UInt(1) }) } })) &&
            isRejected(RapportOpackValue::Map({
                { "unknown", RapportOpackValue::UInt(1) } })) &&
            isRejected(RapportOpackValue::Map({
                { "cipher", RapportOpackValue::UInt(1) },
                { "cipher", RapportOpackValue::UInt(2) } })) &&
            isRejected(RapportOpackValue::Map({
                { "llw", RapportOpackValue::UInt(1) } }));
    }

    bool TestCorrelatedSidecarAvcAnswerPayload()
    {
        const std::string mediaKey = "avcMediaStreamNegotiatorMediaBlob";
        auto makeAnswerPlist = [&](bool mediaKeyPresent, bool duplicateMediaKey,
            bool mediaValueIsData, bool corruptObjectCount)
        {
            std::vector<uint8_t> bytes{ 'b', 'p', 'l', 'i', 's', 't', '0', '0' };
            std::array<size_t, 5> offsets{};
            auto beginObject = [&](size_t index) { offsets[index] = bytes.size(); };
            auto appendString = [&](const std::string& value)
            {
                if (value.size() < 15)
                    bytes.push_back(static_cast<uint8_t>(0x50 | value.size()));
                else
                {
                    bytes.push_back(0x5f);
                    bytes.push_back(0x10);
                    bytes.push_back(static_cast<uint8_t>(value.size()));
                }
                bytes.insert(bytes.end(), value.begin(), value.end());
            };

            beginObject(0);
            bytes.insert(bytes.end(), { 0xd2, 1, 2, 3, 4 });
            beginObject(1);
            appendString(mediaKeyPresent ? mediaKey : "unresolved-media-key");
            beginObject(2);
            appendString(duplicateMediaKey ? mediaKey : "unresolved-endpoint-key");
            beginObject(3);
            if (mediaValueIsData)
                bytes.insert(bytes.end(), { 0x43, 0x10, 0x20, 0x30 });
            else
                bytes.insert(bytes.end(), { 0x10, 0x01 });
            beginObject(4);
            bytes.insert(bytes.end(), { 0x42, 0xaa, 0xbb });

            const size_t offsetTable = bytes.size();
            for (const size_t offset : offsets)
                bytes.push_back(static_cast<uint8_t>(offset));
            const size_t trailer = bytes.size();
            bytes.resize(trailer + 32, 0);
            bytes[trailer + 6] = 1; // offset width
            bytes[trailer + 7] = 1; // object-reference width
            auto writeU64 = [&](size_t at, uint64_t value)
            {
                for (size_t i = 0; i < 8; ++i)
                    bytes[at + i] = static_cast<uint8_t>(value >> (56 - 8 * i));
            };
            writeU64(trailer + 8, corruptObjectCount ? 4 : 5);
            writeU64(trailer + 16, 0); // top object
            writeU64(trailer + 24, offsetTable);
            return bytes;
        };

        // The exact private spelling of the answer's second dictionary key is
        // unresolved; keep this as a structural fixture, not a claimed wire key.
        const std::vector<uint8_t> answerBytes =
            makeAnswerPlist(true, false, true, false);
        RapportOpackValue body = RapportOpackValue::Map({
            { "avc", RapportOpackValue::Data(answerBytes) },
            { "vers", RapportOpackValue::String("342.4.4") },
        });
        std::vector<uint8_t> payload;
        if (FAILED(EncodeRapportOpack(body, payload)) || payload.empty()) return false;

        SidecarCoreTransferReassembledGroup group{};
        group.RequestId = 0x1234;
        group.TransferId = 0x5678;
        group.InitialMessageType = 4;
        // Type is intentionally not constrained: exact answer-item type
        // metadata was not recovered. The parser selects by documented body.
        group.Items.push_back({ 9, "unresolved-item-type", payload });

        SidecarAvcParsedAnswer parsed{};
        // The reply owns an independent SidecarCore transfer ID. The init
        // transfer ID is not a valid correlation key for the response.
        group.TransferId = 0x66AA;
        if (FAILED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)) ||
            parsed.RequestId != 0x1234 || parsed.TransferId != 0x66AA ||
            parsed.Payload.AvcAnswer != answerBytes ||
            parsed.Payload.Version != "342.4.4")
            return false;

        auto rejectsAnswerPlist = [&](const std::vector<uint8_t>& candidate)
        {
            RapportOpackValue candidateBody = RapportOpackValue::Map({
                { "avc", RapportOpackValue::Data(candidate) },
                { "vers", RapportOpackValue::String("342.4.4") },
            });
            std::vector<uint8_t> candidatePayload;
            if (FAILED(EncodeRapportOpack(candidateBody, candidatePayload))) return false;
            SidecarAvcNegotiationAnswer result{};
            return FAILED(DecodeSidecarAvcNegotiationAnswerPayload(
                    candidatePayload.data(), candidatePayload.size(), result)) &&
                result.AvcAnswer.empty() && result.Version.empty();
        };
        std::vector<uint8_t> badHeader = answerBytes;
        badHeader[0] = 'x';
        std::vector<uint8_t> badTrailer = makeAnswerPlist(true, false, true, true);
        const std::vector<uint8_t> missingMedia =
            makeAnswerPlist(false, false, true, false);
        const std::vector<uint8_t> duplicateMedia =
            makeAnswerPlist(true, true, true, false);
        const std::vector<uint8_t> wrongMediaType =
            makeAnswerPlist(true, false, false, false);
        if (!rejectsAnswerPlist(badHeader) || !rejectsAnswerPlist(badTrailer) ||
            !rejectsAnswerPlist(missingMedia) || !rejectsAnswerPlist(duplicateMedia) ||
            !rejectsAnswerPlist(wrongMediaType))
            return false;

        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1235, parsed)) ||
            !parsed.Payload.AvcAnswer.empty())
            return false;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0, parsed)) || !parsed.Payload.AvcAnswer.empty())
            return false;
        const uint32_t validReplyTransferId = group.TransferId;
        group.TransferId = 0;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)))
            return false;
        group.TransferId = 0x80000000;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)))
            return false;
        group.TransferId = validReplyTransferId;

        group.InitialMessageType = 3;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)))
            return false;
        group.InitialMessageType = 4;

        RapportOpackValue malformed = RapportOpackValue::Map({
            { "avc", RapportOpackValue::String("wrong type") },
            { "vers", RapportOpackValue::String("342.4.4") },
        });
        std::vector<uint8_t> malformedPayload;
        if (FAILED(EncodeRapportOpack(malformed, malformedPayload))) return false;
        group.Items[0].Data = malformedPayload;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)) ||
            !parsed.Payload.AvcAnswer.empty())
            return false;

        group.Items.push_back({ 3, "also-unresolved", payload });
        if (FAILED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)) ||
            parsed.Payload.AvcAnswer != answerBytes)
            return false;

        // Two answer-shaped items are ambiguous even when their payloads match.
        group.Items[0].Data = payload;
        if (SUCCEEDED(DecodeCorrelatedSidecarAvcAnswerGroup(
                group, 0x1234, parsed)) ||
            !parsed.Payload.AvcAnswer.empty())
            return false;
        return true;
    }

    bool TestNativeSidecarDeviceHostRetryPolicy()
    {
        using Host = NativeSidecarDeviceHost;
        Host::Status snapshot{};
        if (Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        Host::DeviceStatus device{};
        device.CompletePairPresent = false;
        device.DiscoveryError = ERROR_NOT_READY;
        snapshot.Devices.emplace(L"incomplete-pair", device);
        if (Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        device.CompletePairPresent = true;
        device.DiscoveryError = ERROR_GEN_FAILURE;
        snapshot.Devices.clear();
        snapshot.Devices.emplace(L"transient-discovery", device);
        if (!Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        device.DiscoveryError = ERROR_SUCCESS;
        device.WorkerStartError = ERROR_NOT_ENOUGH_MEMORY;
        snapshot.Devices.clear();
        snapshot.Devices.emplace(L"transient-worker-start", device);
        if (!Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        device.GenerationNumber = 1;
        device.WorkerStartError = ERROR_SUCCESS;
        device.WorkerCompleted = true;
        device.WorkerExitCode = ERROR_GEN_FAILURE;
        snapshot.Devices.clear();
        snapshot.Devices.emplace(L"terminal-worker", device);
        if (Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        snapshot.Devices.clear();
        snapshot.LastScanError = ERROR_ACCESS_DENIED;
        if (!Host::NeedsPeriodicReconcileRetry(snapshot)) return false;

        DWORD delay = 500;
        for (const DWORD expected : { 1000u, 2000u, 4000u, 8000u, 8000u })
        {
            delay = Host::NextReconcileRetryDelayMs(delay);
            if (delay != expected) return false;
        }
        return Host::NextReconcileRetryDelayMs(0) == 500;
    }

    bool TestEstablishedNcmPumpCancellationDuringReadFailure()
    {
        DWORD readTimeout = 123;
        if (TryGetNativeNcmEstablishedSessionReadTimeout(100, 99, readTimeout) ||
            readTimeout != 0 ||
            TryGetNativeNcmEstablishedSessionReadTimeout(100, 100, readTimeout) ||
            readTimeout != 0 ||
            TryGetNativeNcmEstablishedSessionReadTimeout(100, 109, readTimeout) ||
            readTimeout != 0 ||
            !TryGetNativeNcmEstablishedSessionReadTimeout(100, 110, readTimeout) ||
            readTimeout != 10 ||
            !TryGetNativeNcmEstablishedSessionReadTimeout(100, 199, readTimeout) ||
            readTimeout != 99 ||
            !TryGetNativeNcmEstablishedSessionReadTimeout(100, 200, readTimeout) ||
            readTimeout != 100 ||
            !TryGetNativeNcmEstablishedSessionReadTimeout(100, 1000, readTimeout) ||
            readTimeout != 100)
            return false;

        struct Channel final
        {
            HANDLE CancelEvent = nullptr;
            bool FailWrite = false;
            bool IsOpen() const noexcept { return true; }
            bool ReadTransfer(DWORD, NcmBulkReadResult&, DWORD& error)
            {
                SetEvent(CancelEvent);
                error = ERROR_OPERATION_ABORTED;
                return false;
            }
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            {
                if (!FailWrite) { error = ERROR_SUCCESS; return true; }
                SetEvent(CancelEvent);
                error = ERROR_OPERATION_ABORTED;
                return false;
            }
        };
        struct Session final
        {
            enum class State { Ready, Failed };
            State CurrentState() const noexcept { return State::Ready; }
            void OutputWriteCompleted() noexcept {}
            bool PrepareRetransmission(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool AdvanceAfterWrite(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool ReadCompleted(const uint8_t*, size_t, bool, std::vector<uint8_t>& output)
            { output.clear(); return true; }
            size_t PendingRapportRequestCount() const noexcept { return 0; }
            size_t PendingRapportEventCount() const noexcept { return Events.size(); }
            const std::vector<SidecarRelayPendingEvent>& PendingRapportEvents() const noexcept
            { return Events; }
            std::vector<SidecarRelayPendingEvent> Events;
        };

        // Initial event-pump output must be reflected in peak pending counters
        // even when the owner stops before the first USB read.
        {
            Channel channel{ nullptr, false };
            Session companion, rdLink;
            SidecarRelayPendingEvent pending{};
            pending.Envelope.EventId = "com.apple.sidecar";
            pending.FrameTag = 0x0C;
            companion.Events.push_back(std::move(pending));
            std::atomic<bool> alreadyStopped{ true };
            const auto report = RunNativeNcmEstablishedSessionPumpCore(channel,
                companion, rdLink, alreadyStopped, 1000,
                NativeNcmEstablishedSessionNoRequestHandler{},
                NativeNcmEstablishedSessionNoEventHandler{},
                NativeNcmEstablishedSessionNoEventPump{},
                NativeNcmEstablishedSessionNoInitialOutput{});
            if (report.Status != NativeNcmEstablishedSessionPumpReport::Result::Stopped ||
                report.SessionAPendingRapportEvents != 1 ||
                report.PendingEventSummaryCount != 1 ||
                !report.PendingEventSummaries[0].IsSidecarEvent)
                return false;
        }

        HANDLE cancelEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!cancelEvent) return false;
        Channel channel{ cancelEvent, false };
        Session companion, rdLink;
        std::atomic<bool> stop{ false };
        const auto readReport = RunNativeNcmEstablishedSessionPumpCore(channel,
            companion, rdLink, stop, 1000,
            NativeNcmEstablishedSessionNoRequestHandler{},
            NativeNcmEstablishedSessionNoEventHandler{},
            NativeNcmEstablishedSessionNoEventPump{},
            NativeNcmEstablishedSessionNoInitialOutput{}, cancelEvent);
        if (readReport.Status != NativeNcmEstablishedSessionPumpReport::Result::Cancelled ||
            readReport.Win32Error != ERROR_CANCELLED)
        {
            CloseHandle(cancelEvent);
            return false;
        }

        ResetEvent(cancelEvent);
        channel.FailWrite = true;
        const auto writeReport = RunNativeNcmEstablishedSessionPumpCore(channel,
            companion, rdLink, stop, 1000,
            NativeNcmEstablishedSessionNoRequestHandler{},
            NativeNcmEstablishedSessionNoEventHandler{},
            NativeNcmEstablishedSessionNoEventPump{},
            [](Session&, std::vector<uint8_t>& output) -> HRESULT
            { output.push_back(1); return S_OK; }, cancelEvent);
        CloseHandle(cancelEvent);
        return writeReport.Status == NativeNcmEstablishedSessionPumpReport::Result::Cancelled &&
            writeReport.Win32Error == ERROR_CANCELLED;
    }

    bool TestEstablishedNcmPumpSkipsPreservedEvents()
    {
        struct Channel final
        {
            size_t ReadCount = 0;
            bool IsOpen() const noexcept { return true; }
            bool ReadTransfer(DWORD, NcmBulkReadResult& result, DWORD& error)
            {
                ++ReadCount;
                result = {};
                result.Bytes = { 0x01 };
                error = ERROR_SUCCESS;
                return true;
            }
            bool WriteNtb(const uint8_t*, size_t, DWORD& error)
            { error = ERROR_SUCCESS; return true; }
        };
        struct Session final
        {
            enum class State { Ready, Failed };
            using PendingRapportEvent = SidecarRelayPendingEvent;
            State CurrentState() const noexcept { return State::Ready; }
            void OutputWriteCompleted() noexcept {}
            bool PrepareRetransmission(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool AdvanceAfterWrite(std::vector<uint8_t>& output)
            { output.clear(); return true; }
            bool ReadCompleted(const uint8_t*, size_t, bool, std::vector<uint8_t>& output)
            { output.clear(); return true; }
            size_t PendingRapportRequestCount() const noexcept { return 0; }
            size_t PendingRapportEventCount() const noexcept { return Events.size(); }
            const std::vector<PendingRapportEvent>& PendingRapportEvents() const noexcept
            { return Events; }
            bool PeekPendingRapportEventAt(size_t index,
                const PendingRapportEvent*& event) const noexcept
            {
                event = index < Events.size() ? &Events[index] : nullptr;
                return event != nullptr;
            }
            bool TakePendingRapportEventAt(size_t index, PendingRapportEvent& event)
            {
                event = {};
                if (index >= Events.size()) return false;
                event = std::move(Events[index]);
                Events.erase(Events.begin() + index);
                return true;
            }
            std::vector<PendingRapportEvent> Events;
        };

        std::atomic<bool> stop{ false };
        Channel channel{};
        Session companion, rdLink;
        SidecarRelayPendingEvent before{}, matching{}, after{};
        before.Envelope.EventId = "com.apple.unrelated";
        before.FrameTag = 0x08;
        matching.Envelope.EventId = "com.apple.sidecar";
        matching.FrameTag = 0x0C;
        after.Envelope.EventId = "com.apple.after";
        after.FrameTag = 0x08;
        companion.Events = { std::move(before), std::move(matching), std::move(after) };
        SidecarRelayPendingEvent wrongSession{};
        wrongSession.Envelope.EventId = "com.apple.sidecar";
        wrongSession.FrameTag = 0x0C;
        rdLink.Events.push_back(std::move(wrongSession));

        const auto report = RunNativeNcmEstablishedSessionPumpCore(channel,
            companion, rdLink, stop, 1000,
            NativeNcmEstablishedSessionNoRequestHandler{},
            [&](auto& session, const auto& event) -> HRESULT
            {
                if (&session != &companion ||
                    event.Envelope.EventId != "com.apple.sidecar" ||
                    event.FrameTag != 0x0C)
                    return S_FALSE;
                stop.store(true, std::memory_order_release);
                return S_OK;
            },
            NativeNcmEstablishedSessionNoEventPump{},
            NativeNcmEstablishedSessionNoInitialOutput{});

        return report.Status == NativeNcmEstablishedSessionPumpReport::Result::Stopped &&
            channel.ReadCount == 1 &&
            report.SessionAHandledRapportEvents == 1 &&
            companion.Events.size() == 2 &&
            companion.Events[0].Envelope.EventId == "com.apple.unrelated" &&
            companion.Events[1].Envelope.EventId == "com.apple.after" &&
            rdLink.Events.size() == 1 &&
            rdLink.Events[0].Envelope.EventId == "com.apple.sidecar";
    }

    bool TestNativeSidecarRelayAdmissionGate()
    {
        NativeSidecarRelayOpenReport report{};
        NativeSidecarDisplayServiceRequestReport serviceRequest{};
        report.Status = NativeSidecarRelayOpenReport::Result::PacketReceived;
        report.Channel = 7;
        report.RelayChannelMatched = true;
        report.Packet.Channel = 7;

        for (const uint8_t type : { uint8_t{ 5 }, uint8_t{ 6 }, uint8_t{ 7 } })
        {
            report.Packet.Header = RapportOpackValue::IntegerMap({
                { 2, RapportOpackValue::UInt(type) }
            });
            if (IsNativeSidecarRelayOpenResponseCorrelated(report) ||
                IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                    true, true, report, serviceRequest, 1, 5000, 0x0C))
                return false;
        }

        // The following synthetic status represents a future response parser
        // that has established correlation. A type-7 header alone is not that
        // evidence; this fixture only verifies downstream gate behavior.
        report.Packet.Header = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(7) }
        });
        report.Status = NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated;
        if (!IsNativeSidecarRelayOpenResponseCorrelated(report) ||
            !IsNativeSidecarRelayTransferReceiveEligible(report, 1) ||
            IsNativeSidecarRelayTransferReceiveEligible(report, 0))
            return false;
        // A Relay open response alone is not enough; no Display service
        // request has yet been accepted.
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;

        report.Packet.Channel = report.Channel + 1;
        if (IsNativeSidecarRelayOpenResponseCorrelated(report) ||
            IsNativeSidecarRelayTransferReceiveEligible(report, 1))
            return false;
        report.Packet.Channel = report.Channel;

        for (const uint8_t type : { uint8_t{ 3 }, uint8_t{ 4 },
                 uint8_t{ 5 }, uint8_t{ 6 } })
        {
            report.Packet.Header = RapportOpackValue::IntegerMap({
                { 2, RapportOpackValue::UInt(type) }
            });
            if (IsNativeSidecarRelayOpenResponseCorrelated(report)) return false;
        }

        // The diagnostic receiver may continue after generic traffic or a
        // timeout, but only an explicitly valid correlated report gets the
        // open-response state. Type 3/4 must not masquerade as that response.
        report.Status = NativeSidecarRelayOpenReport::Result::PacketReceived;
        report.Packet.Header = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(7) }
        });
        if (!IsNativeSidecarRelayTransferReceiveEligible(report, 1)) return false;
        report.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        if (!IsNativeSidecarRelayTransferReceiveEligible(report, 1)) return false;
        report.Status = NativeSidecarRelayOpenReport::Result::OpenResponseCorrelated;
        report.Packet.Header = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(3) }
        });
        if (IsNativeSidecarRelayTransferReceiveEligible(report, 1)) return false;

        // Display's SidecarCore type-1 request follows successful local Relay
        // open transmission; Relay does not send an immediate open ACK. A
        // timeout waiting for an optional event therefore does not block the
        // request, while local send failure, peer close, or missing route do.
        report = {};
        report.RelayOpenRequestSent = true;
        report.Channel = 7;
        report.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        if (!IsNativeSidecarDisplayServiceRequestTransportEligible(
                false, true, true, true, true, true, report, 0x40414243, 5000, 0x0C) ||
            IsNativeSidecarDisplayServiceRequestTransportEligible(
                true, true, true, true, true, true, report, 0x40414243, 5000, 0x0C) ||
            IsNativeSidecarDisplayServiceRequestTransportEligible(
                false, false, true, true, true, true, report, 0x40414243, 5000, 0x0C))
            return false;
        report.Status = NativeSidecarRelayOpenReport::Result::PeerClosed;
        report.Win32Error = ERROR_CONNECTION_ABORTED;
        if (IsNativeSidecarDisplayServiceRequestTransportEligible(
                false, true, true, true, true, true, report, 0x40414243, 5000, 0x0C))
            return false;
        report.Status = NativeSidecarRelayOpenReport::Result::IoFailure;
        report.Win32Error = ERROR_GEN_FAILURE;
        if (IsNativeSidecarDisplayServiceRequestTransportEligible(
                false, true, true, true, true, true, report, 0x40414243, 5000, 0x0C))
            return false;

        // A matching type-2 response is required before sending init. It
        // acknowledges the Display request but does not claim admission.
        report.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        serviceRequest.RequestSent = true;
        serviceRequest.CorrelatedAcceptReceived = false;
        serviceRequest.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        serviceRequest.Pump.Win32Error = ERROR_SUCCESS;
        serviceRequest.Pump.InitialApplicationOutputSent = true;
        serviceRequest.AcceptParseResult = S_OK;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        serviceRequest.CorrelatedAcceptReceived = true;
        if (!IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C) ||
            IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 0, 5000, 0x0C) ||
            IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 0, 0x0C))
            return false;
        // The successful Relay-open path has no proven Relay ACK. A clean
        // timeout after the local open write must not strand an otherwise
        // correlated Display type-2 accept behind an unreachable ACK gate.
        if (!IsNativeSidecarCoreTransferTransportEligible(true, true, true,
                true, true, report, serviceRequest, 5000, 0x0C))
            return false;
        report.Win32Error = ERROR_SUCCESS; // inconsistent with TimedOut.
        if (IsNativeSidecarCoreTransferTransportEligible(true, true, true,
                true, true, report, serviceRequest, 5000, 0x0C) ||
            IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        report.Win32Error = WAIT_TIMEOUT;
        report.Status = NativeSidecarRelayOpenReport::Result::PeerClosed;
        report.Win32Error = ERROR_CONNECTION_ABORTED;
        if (IsNativeSidecarCoreTransferTransportEligible(true, true, true,
                true, true, report, serviceRequest, 5000, 0x0C))
            return false;
        report.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        report.Win32Error = WAIT_TIMEOUT;
        // Stale booleans must not authorize init if the request pump failed,
        // recorded a Win32 error, sent no NTB, or parsed no type-2 accept.
        serviceRequest.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::ProtocolFailure;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        serviceRequest.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        serviceRequest.Pump.Win32Error = ERROR_GEN_FAILURE;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        serviceRequest.Pump.Win32Error = ERROR_SUCCESS;
        serviceRequest.Pump.InitialApplicationOutputSent = false;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        serviceRequest.Pump.InitialApplicationOutputSent = true;
        serviceRequest.AcceptParseResult = S_FALSE;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        serviceRequest.AcceptParseResult = S_OK;
        report.Status = NativeSidecarRelayOpenReport::Result::PeerClosed;
        report.Win32Error = ERROR_CONNECTION_ABORTED;
        if (IsNativeSidecarDisplayInitTransportEligible(false, true, true, true,
                true, true, report, serviceRequest, 1, 5000, 0x0C))
            return false;
        return true;
    }

    bool TestNativeSidecarAvcMediaPrepareGate()
    {
        NativeSidecarRelayOpenReport relay{};
        relay.RelayOpenRequestSent = true;
        relay.Channel = 7;
        relay.Status = NativeSidecarRelayOpenReport::Result::TimedOut;
        relay.Win32Error = WAIT_TIMEOUT;
        NativeSidecarDisplayServiceRequestReport service{};
        service.RequestId = 0x12345678;
        service.RequestSent = true;
        service.CorrelatedAcceptReceived = true;
        service.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        service.Pump.Win32Error = ERROR_SUCCESS;
        service.Pump.InitialApplicationOutputSent = true;
        service.AcceptParseResult = S_OK;
        NativeSidecarAvcAnswerReceiveReport answer{};
        answer.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        answer.AnswerParseResult = S_OK;
        answer.CorrelatedCompletedGroupCount = 1;
        answer.ParsedAnswer.RequestId = service.RequestId;
        answer.ParsedAnswer.TransferId = 0x23456789; // peer response owns this ID.
        const auto eligible = [&](bool routeVerified, bool channelOpen,
            bool routeReady, bool rdLink, bool companion, bool relaySent,
            uint32_t requestId, uint32_t transferId,
            HRESULT parseResult, size_t groupCount, uint32_t answerRequestId,
            uint32_t answerTransferId)
        {
            relay.RelayOpenRequestSent = relaySent;
            answer.AnswerParseResult = parseResult;
            answer.CorrelatedCompletedGroupCount = groupCount;
            answer.ParsedAnswer.RequestId = answerRequestId;
            answer.ParsedAnswer.TransferId = answerTransferId;
            return IsNativeSidecarAvcMediaPrepareEligible(routeVerified,
                channelOpen, routeReady, rdLink, companion, relay, service,
                true, requestId, transferId, answer);
        };
        if (!eligible(true, true, true, true, true, true,
                service.RequestId, 0x3456789A, S_OK, 1,
                service.RequestId, 0x23456789))
            return false;
        service.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::TimedOut;
        if (eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789))
            return false;
        service.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        service.Pump.Win32Error = ERROR_GEN_FAILURE;
        if (eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789))
            return false;
        service.Pump.Win32Error = ERROR_SUCCESS;
        answer.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::TimedOut;
        if (eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789))
            return false;
        answer.Pump.Status = NativeNcmEstablishedSessionPumpReport::Result::Stopped;
        answer.Pump.Win32Error = ERROR_GEN_FAILURE;
        if (eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789))
            return false;
        answer.Pump.Win32Error = ERROR_SUCCESS;
        if (eligible(false, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, false, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, false, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, false, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, false, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, false, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, true, 0, 0x3456789A,
                S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, true, service.RequestId,
                0, S_OK, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_FALSE, 1, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 0, service.RequestId, 0x23456789) ||
            eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId + 1, 0x23456789) ||
            eligible(true, true, true, true, true, true, service.RequestId,
                0x3456789A, S_OK, 1, service.RequestId, 0))
            return false;
        return true;
    }

    bool TestNativeSidecarRelayPeerCloseSummary()
    {
        NativeSidecarRelayReceiveReport report{};
        const uint64_t rawError = 0xFEDCBA9876543210ull;
        const auto closeWithError = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(4) },
            { 7, RapportOpackValue::UInt(rawError) },
        });
        RecordNativeSidecarRelayPeerClose(closeWithError, report);
        if (report.PeerClosePacketCount != 1 ||
            !report.PeerCloseErrorCodePresent ||
            report.PeerCloseErrorCodeRaw != rawError)
            return false;

        const auto closeWithoutError = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(4) },
        });
        RecordNativeSidecarRelayPeerClose(closeWithoutError, report);
        if (report.PeerClosePacketCount != 2 ||
            !report.PeerCloseErrorCodePresent ||
            report.PeerCloseErrorCodeRaw != rawError)
            return false;

        const auto duplicateError = RapportOpackValue::IntegerMap({
            { 2, RapportOpackValue::UInt(4) },
            { 7, RapportOpackValue::UInt(1) },
            { 7, RapportOpackValue::UInt(2) },
        });
        RecordNativeSidecarRelayPeerClose(duplicateError, report);
        return report.PeerClosePacketCount == 3 &&
            report.PeerCloseErrorCodePresent &&
            report.PeerCloseErrorCodeRaw == rawError;
    }

    bool TestNativeHidRelayHandlerFailureStopsPump()
    {
        RapportStreamPsk psk{};
        for (size_t i = 0; i < psk.size(); ++i)
            psk[i] = static_cast<uint8_t>(i + 1);

        HidRelayEncryptedTcpStream encrypted;
        if (FAILED(encrypted.Initialize(psk, "HIDRelay", false)) ||
            !encrypted.IsUsable())
            return false;

        NativeHidRelayTcpPumpReport report{};
        report.Status = NativeHidRelayTcpPumpReport::Result::WindowElapsed;
        if (StopNativeHidRelayTcpPumpOnHandlerFailure(
                S_FALSE, encrypted, report) ||
            !encrypted.IsUsable() || report.Status !=
                NativeHidRelayTcpPumpReport::Result::WindowElapsed ||
            report.MessageHandlerStatus != S_FALSE)
            return false;

        HidRelayTcpMessage message{};
        message.Tag = 0x08;
        message.Payload = { 0x01, 0x02, 0x03 };
        const HRESULT handlerStatus = DispatchNativeHidRelayTcpMessage(
            message, [](const HidRelayTcpMessage& received)
            {
                return received.Payload.size() == 3 ? E_ACCESSDENIED : E_FAIL;
            });
        if (handlerStatus != E_ACCESSDENIED || !message.Payload.empty() ||
            message.Tag != 0)
            return false;

        if (!StopNativeHidRelayTcpPumpOnHandlerFailure(
                handlerStatus, encrypted, report) || encrypted.IsUsable() ||
            report.Status != NativeHidRelayTcpPumpReport::Result::ProtocolFailure ||
            report.Win32Error != ERROR_INVALID_DATA ||
            report.MessageHandlerStatus != E_ACCESSDENIED)
            return false;

        SecureZeroMemory(psk.data(), psk.size());
        return true;
    }

    bool TestMdnsDnsSd()
    {
        const auto fail = [](int line) {
            std::fwprintf(stderr, L"mDNS/DNS-SD fixture failed at line %d.\n", line);
            return false;
        };
        {
            NativeNcmNeighborCandidateQueue queue;
            const std::array<uint8_t, 16> duplicateAddress{
                0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x41 };
            const std::array<uint8_t, 16> nextAddress{
                0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0x42 };
            NativeNcmNeighborCandidate candidate{};
            if (!queue.Add(duplicateAddress, 50438, false) ||
                !queue.Add(duplicateAddress, 50438, true) ||
                !queue.Add(duplicateAddress, 50439, true) ||
                !queue.Add(nextAddress, 50440, false) ||
                !queue.Next(candidate) || candidate.Address != duplicateAddress ||
                candidate.Port != 50438 || candidate.FromResponseSource ||
                !queue.Next(candidate) || candidate.Address != duplicateAddress ||
                candidate.Port != 50439 || !candidate.FromResponseSource ||
                !queue.Next(candidate) ||
                candidate.Address != nextAddress || candidate.Port != 50440 ||
                queue.Next(candidate)) return fail(__LINE__);
        }
        if (!ShouldReturnNativeNcmDiscoveryResult(true, true, false, true, false) ||
            ShouldReturnNativeNcmDiscoveryResult(true, false, false, true, false) ||
            ShouldReturnNativeNcmDiscoveryResult(false, false, true, false, false) ||
            ShouldReturnNativeNcmDiscoveryResult(false, false, true, true, false) ||
            !ShouldReturnNativeNcmDiscoveryResult(false, false, false, true, false))
            return fail(__LINE__);

        std::vector<uint8_t> query;
        if (!BuildSidecarMdnsQuery(query) || query.size() < 12 || query[5] != 3 ||
            query[2] != 0 || query[3] != 0) return fail(__LINE__);
        bool isResponse = true;
        std::vector<DnsSdRecord> records;
        if (!ParseDnsSdMessage(query.data(), query.size(), isResponse, records) || isResponse ||
            !records.empty()) return fail(__LINE__);

        std::vector<uint8_t> response(12, 0);
        response[2] = 0x84; // mDNS response, authoritative.
        response[7] = 7;    // Companion PTR/SRV/TXT/AAAA plus RemoteDisplay PTR/SRV/TXT.
        auto append16 = [&response](uint16_t value) {
            response.push_back(static_cast<uint8_t>(value >> 8));
            response.push_back(static_cast<uint8_t>(value));
        };
        auto append32 = [&response](uint32_t value) {
            response.push_back(static_cast<uint8_t>(value >> 24));
            response.push_back(static_cast<uint8_t>(value >> 16));
            response.push_back(static_cast<uint8_t>(value >> 8));
            response.push_back(static_cast<uint8_t>(value));
        };
        auto appendName = [&response](std::initializer_list<std::string_view> labels) {
            for (const auto label : labels) {
                response.push_back(static_cast<uint8_t>(label.size()));
                response.insert(response.end(), label.begin(), label.end());
            }
            response.push_back(0);
        };
        auto appendRecordHeader = [&response, &append16, &append32](uint16_t type, uint16_t length) {
            append16(type); append16(1); append32(120); append16(length);
        };
        appendName({ "_companion-link", "_tcp", "local" });
        appendRecordHeader(12, 0); // PTR length is backfilled after target name.
        const size_t ptrLengthOffset = response.size() - 2;
        const size_t ptrDataOffset = response.size();
        const size_t instanceOffset = response.size();
        appendName({ "ipad", "_companion-link", "_tcp", "local" });
        const size_t ptrLength = response.size() - ptrDataOffset;
        response[ptrLengthOffset] = static_cast<uint8_t>(ptrLength >> 8);
        response[ptrLengthOffset + 1] = static_cast<uint8_t>(ptrLength);

        response.push_back(static_cast<uint8_t>(0xC0 | (instanceOffset >> 8)));
        response.push_back(static_cast<uint8_t>(instanceOffset));
        appendRecordHeader(33, 0);
        const size_t srvLengthOffset = response.size() - 2;
        const size_t srvDataOffset = response.size();
        append16(0); append16(0); append16(49425);
        const size_t hostOffset = response.size();
        appendName({ "ipad", "local" });
        const size_t srvLength = response.size() - srvDataOffset;
        response[srvLengthOffset] = static_cast<uint8_t>(srvLength >> 8);
        response[srvLengthOffset + 1] = static_cast<uint8_t>(srvLength);

        response.push_back(static_cast<uint8_t>(0xC0 | (instanceOffset >> 8)));
        response.push_back(static_cast<uint8_t>(instanceOffset));
        appendRecordHeader(16, 9);
        response.push_back(8); response.insert(response.end(), { 'a','u','t','h','=','8','\0','x' });

        response.push_back(static_cast<uint8_t>(0xC0 | (hostOffset >> 8)));
        response.push_back(static_cast<uint8_t>(hostOffset));
        appendRecordHeader(28, 16);
        response.insert(response.end(), { 0xFE,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,7 });

        appendName({ "_rdlink", "_tcp", "local" });
        appendRecordHeader(12, 0);
        const size_t rdPtrLengthOffset = response.size() - 2;
        const size_t rdPtrDataOffset = response.size();
        const size_t rdInstanceOffset = response.size();
        appendName({ "ipad", "_rdlink", "_tcp", "local" });
        const size_t rdPtrLength = response.size() - rdPtrDataOffset;
        response[rdPtrLengthOffset] = static_cast<uint8_t>(rdPtrLength >> 8);
        response[rdPtrLengthOffset + 1] = static_cast<uint8_t>(rdPtrLength);

        response.push_back(static_cast<uint8_t>(0xC0 | (rdInstanceOffset >> 8)));
        response.push_back(static_cast<uint8_t>(rdInstanceOffset));
        appendRecordHeader(33, 0);
        const size_t rdSrvLengthOffset = response.size() - 2;
        const size_t rdSrvDataOffset = response.size();
        append16(0); append16(0); append16(54321);
        response.push_back(static_cast<uint8_t>(0xC0 | (hostOffset >> 8)));
        response.push_back(static_cast<uint8_t>(hostOffset));
        const size_t rdSrvLength = response.size() - rdSrvDataOffset;
        response[rdSrvLengthOffset] = static_cast<uint8_t>(rdSrvLength >> 8);
        response[rdSrvLengthOffset + 1] = static_cast<uint8_t>(rdSrvLength);

        response.push_back(static_cast<uint8_t>(0xC0 | (rdInstanceOffset >> 8)));
        response.push_back(static_cast<uint8_t>(rdInstanceOffset));
        appendRecordHeader(16, 7);
        response.push_back(6); response.insert(response.end(), { 'r','d','l','i','n','k' });

        if (!ParseDnsSdMessage(response.data(), response.size(), isResponse, records) || !isResponse)
        {
            wprintf(L"mDNS fixture response parse failed (bytes=%zu).\n", response.size());
            return fail(__LINE__);
        }
        if (records.size() != 7)
        {
            wprintf(L"mDNS fixture decoded %zu records; expected 7.\n", records.size());
            return fail(__LINE__);
        }
        std::vector<DnsSdEndpoint> endpoints;
        if (!CollectDnsSdEndpoints(records, "_companion-link._tcp.local.", endpoints) ||
            endpoints.size() != 1 || endpoints[0].Port != 49425 ||
            endpoints[0].Addresses.size() != 1 || endpoints[0].AddressLengths[0] != 16 ||
            endpoints[0].TextKeys.size() != 1 || endpoints[0].TextKeys[0] != "auth")
        {
            wprintf(L"mDNS Companion endpoint fixture failed (count=%zu).\n", endpoints.size());
            return fail(__LINE__);
        }

        std::vector<uint8_t> loopingName(18, 0);
        loopingName[5] = 1;
        loopingName[12] = 0xC0; loopingName[13] = 12;
        if (ParseDnsSdMessage(loopingName.data(), loopingName.size(), isResponse, records) ||
            !records.empty()) return fail(__LINE__);

        Ipv6UdpEthernetConfig frameConfig{};
        frameConfig.SourceMac = { 0x02, 0, 0, 0, 0, 1 };
        frameConfig.DestinationAddress = { 0xFF, 0x02, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0xFB };
        frameConfig.DestinationMac = { 0x33, 0x33, 0, 0, 0, 0xFB };
        frameConfig.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1 };
        frameConfig.SourcePort = 5353; frameConfig.DestinationPort = 5353; frameConfig.HopLimit = 255;
        std::vector<uint8_t> frame;
        Ipv6UdpEthernetPacket parsed{};
        if (!BuildIpv6UdpEthernetFrame(frameConfig, query.data(), query.size(), frame) ||
            !ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), parsed) ||
            parsed.HopLimit != 255 || parsed.Payload != query || parsed.DestinationMac != frameConfig.DestinationMac)
            return fail(__LINE__);
        frame[frame.size() - 1] ^= 1;
        if (ParseIpv6UdpEthernetFrame(frame.data(), frame.size(), parsed)) return fail(__LINE__);

        NcmIpv6MdnsConfig discoveryConfig{};
        discoveryConfig.Network.SourceMac = { 0x02, 0, 0, 0, 0, 1 };
        discoveryConfig.Network.SourceAddress = frameConfig.SourceAddress;
        discoveryConfig.Ncm.MaxSize = 4096;
        discoveryConfig.Ncm.Divisor = 4;
        discoveryConfig.Ncm.Alignment = 4;
        discoveryConfig.Ncm.MaxDatagrams = 16;
        discoveryConfig.Ncm.MaxFrame = 1514;
        NcmIpv6MdnsDiscovery discovery(discoveryConfig);
        std::vector<uint8_t> queryNtb;
        NcmNtb16DecodedBlock queryBlock{};
        if (!discovery.BuildQueryNtb(queryNtb) ||
            !DecodeNcmNtb16(queryNtb.data(), queryNtb.size(), discoveryConfig.Ncm, false, queryBlock) ||
            queryBlock.Frames.size() != 1 ||
            !ParseIpv6UdpEthernetFrame(queryBlock.Frames[0].data(), queryBlock.Frames[0].size(), parsed) ||
            parsed.DestinationAddress[0] != 0xFF || parsed.HopLimit != 255 || parsed.DestinationPort != 5353)
            return fail(__LINE__);

        Ipv6UdpEthernetConfig replyConfig{};
        replyConfig.SourceMac = { 0x02, 0, 0, 0, 0, 2 };
        replyConfig.DestinationMac = discoveryConfig.Network.SourceMac;
        replyConfig.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 7 };
        replyConfig.DestinationAddress = discoveryConfig.Network.SourceAddress;
        replyConfig.SourcePort = 5353; replyConfig.DestinationPort = 5353; replyConfig.HopLimit = 255;
        if (!BuildIpv6UdpEthernetFrame(replyConfig, response.data(), response.size(), frame) ||
            !discovery.FeedFrame(frame.data(), frame.size(), endpoints))
        {
            wprintf(L"mDNS Ethernet/DNS-SD feed failed.\n");
            return fail(__LINE__);
        }
        if (endpoints.size() != 2 || endpoints[0].Service != "_companion-link._tcp.local." ||
            endpoints[0].Port != 49425 || endpoints[0].Addresses.size() != 1 ||
            endpoints[1].Service != "_rdlink._tcp.local." || endpoints[1].Port != 54321 ||
            endpoints[1].Addresses.size() != 1)
        {
            wprintf(L"mDNS endpoint integration returned %zu candidates.\n", endpoints.size());
            return fail(__LINE__);
        }

        std::array<uint8_t, 6> generatedMac{};
        std::array<uint8_t, 16> generatedAddress{};
        if (!GenerateNcmIpv6LocalIdentity(generatedMac, generatedAddress) ||
            !IsUnicastEthernetAddress(generatedMac) || generatedMac[0] != 0x02 ||
            generatedAddress[0] != 0xFE || generatedAddress[1] != 0x80) return fail(__LINE__);

        NcmIpv6DadMdnsConfig dadConfig{};
        dadConfig.Ncm = discoveryConfig.Ncm;
        dadConfig.LocalMac = discoveryConfig.Network.SourceMac;
        dadConfig.LocalAddress = discoveryConfig.Network.SourceAddress;
        NcmIpv6DadMdns dad(dadConfig);
        std::vector<uint8_t> dadNtb;
        NcmNtb16DecodedBlock dadBlock{};
        if (!dad.StartDad(dadNtb) || dad.CurrentState() != NcmIpv6DadMdns::State::DadWritePending ||
            !DecodeNcmNtb16(dadNtb.data(), dadNtb.size(), dadConfig.Ncm, false, dadBlock) ||
            dadBlock.Frames.size() != 1) return fail(__LINE__);
        Ipv6Icmpv6EthernetPacket dadPacket{};
        if (!ParseIpv6Icmpv6EthernetFrame(dadBlock.Frames[0].data(), dadBlock.Frames[0].size(), dadPacket) ||
            dadPacket.Payload[0] != 135 || !IsUnspecifiedIpv6Address(dadPacket.SourceAddress) ||
            !std::equal(dadConfig.LocalAddress.begin(), dadConfig.LocalAddress.end(), dadPacket.Payload.begin() + 8) ||
            !dad.OutputWriteCompleted(100) || dad.Tick(1099, dadNtb) || !dadNtb.empty())
            return fail(__LINE__);
        if (!dad.Tick(1100, dadNtb) || dad.CurrentState() != NcmIpv6DadMdns::State::QueryWritePending ||
            !DecodeNcmNtb16(dadNtb.data(), dadNtb.size(), dadConfig.Ncm, false, dadBlock) ||
            dadBlock.Frames.size() != 1 ||
            !ParseIpv6UdpEthernetFrame(dadBlock.Frames[0].data(), dadBlock.Frames[0].size(), parsed) ||
            parsed.HopLimit != 255 || parsed.DestinationPort != 5353 ||
            !dad.OutputWriteCompleted(1101) || dad.CurrentState() != NcmIpv6DadMdns::State::Discovering)
            return fail(__LINE__);

        NcmIpv6DadMdns conflictCheck(dadConfig);
        if (!conflictCheck.StartDad(dadNtb) || !conflictCheck.OutputWriteCompleted(200)) return fail(__LINE__);
        const auto solicited = Ipv6SolicitedNodeAddress(dadConfig.LocalAddress);
        const std::array<uint8_t, 6> solicitedMac = { 0x33, 0x33, solicited[12],
            solicited[13], solicited[14], solicited[15] };
        uint8_t duplicateNs[24]{};
        duplicateNs[0] = 135;
        std::copy(dadConfig.LocalAddress.begin(), dadConfig.LocalAddress.end(), duplicateNs + 8);
        const std::array<uint8_t, 16> unspecified{};
        if (!BuildIpv6Icmpv6EthernetFrame(replyConfig.SourceMac, solicitedMac,
                unspecified, solicited, 255, duplicateNs, sizeof(duplicateNs), frame) ||
            conflictCheck.ObserveFrame(frame.data(), frame.size(), endpoints) !=
                NcmIpv6DadMdns::Observation::DuplicateAddress ||
            conflictCheck.CurrentState() != NcmIpv6DadMdns::State::DuplicateAddress)
            return fail(__LINE__);

        NcmIpv6NeighborConfig neighborConfig{};
        neighborConfig.Ncm = discoveryConfig.Ncm;
        neighborConfig.LocalMac = discoveryConfig.Network.SourceMac;
        neighborConfig.LocalAddress = discoveryConfig.Network.SourceAddress;
        NcmIpv6NeighborResolver neighbor(neighborConfig);
        if (!neighbor.Start(replyConfig.SourceAddress, dadNtb) ||
            !DecodeNcmNtb16(dadNtb.data(), dadNtb.size(), neighborConfig.Ncm, false, dadBlock) ||
            dadBlock.Frames.size() != 1 ||
            !ParseIpv6Icmpv6EthernetFrame(dadBlock.Frames[0].data(), dadBlock.Frames[0].size(), dadPacket) ||
            dadPacket.Payload[0] != 135 || dadPacket.Payload[24] != 1 || dadPacket.Payload[25] != 1)
            return fail(__LINE__);
        uint8_t advertisement[32]{};
        advertisement[0] = 136;
        advertisement[4] = 0x40; // Solicited flag.
        std::copy(replyConfig.SourceAddress.begin(), replyConfig.SourceAddress.end(), advertisement + 8);
        advertisement[24] = 2; advertisement[25] = 1;
        std::copy(replyConfig.SourceMac.begin(), replyConfig.SourceMac.end(), advertisement + 26);
        if (!BuildIpv6Icmpv6EthernetFrame(replyConfig.SourceMac, neighborConfig.LocalMac,
                replyConfig.SourceAddress, neighborConfig.LocalAddress, 255,
                advertisement, sizeof(advertisement), frame)) return fail(__LINE__);
        std::array<uint8_t, 6> resolvedMac{};
        if (!neighbor.AcceptAdvertisement(frame.data(), frame.size(), resolvedMac) ||
            resolvedMac != replyConfig.SourceMac) return fail(__LINE__);
        frame.back() ^= 1;
        if (neighbor.AcceptAdvertisement(frame.data(), frame.size(), resolvedMac)) return fail(__LINE__);

        NcmIpv6DadMdnsConfig sessionConfig{};
        sessionConfig.Ncm = discoveryConfig.Ncm;
        sessionConfig.Ncm.MaxSize = 2048;
        sessionConfig.LocalMac = discoveryConfig.Network.SourceMac;
        sessionConfig.LocalAddress = discoveryConfig.Network.SourceAddress;
        NcmNtb16Limits sessionInputLimits = discoveryConfig.Ncm;
        NcmIpv6DiscoverySession composed(sessionConfig, sessionInputLimits);
        if (!composed.Start(dadNtb) || composed.CurrentState() != NcmIpv6DiscoverySession::State::NeedOutput ||
            !composed.OutputWriteCompleted(500) ||
            composed.CurrentState() != NcmIpv6DiscoverySession::State::WaitingForDad ||
            composed.Tick(1499, dadNtb) || !dadNtb.empty() || !composed.Tick(1500, dadNtb) ||
            composed.CurrentState() != NcmIpv6DiscoverySession::State::NeedOutput ||
            !composed.OutputWriteCompleted(1500) ||
            composed.CurrentState() != NcmIpv6DiscoverySession::State::WaitingForDiscovery ||
            !BuildIpv6UdpEthernetFrame(replyConfig, response.data(), response.size(), frame)) return fail(__LINE__);
        std::vector<std::vector<uint8_t>> responseFrames{ frame };
        std::vector<uint8_t> responseNtb;
        std::vector<std::vector<uint8_t>> observedFrames;
        if (!EncodeNcmNtb16(responseFrames, sessionInputLimits, 99, responseNtb) ||
            !composed.ReadCompleted(responseNtb.data(), responseNtb.size(), false, endpoints,
                &observedFrames) ||
            composed.CurrentState() != NcmIpv6DiscoverySession::State::CandidatesFound ||
            endpoints.size() != 2 || endpoints[0].Service != "_companion-link._tcp.local." ||
            endpoints[0].Port != 49425 || endpoints[1].Service != "_rdlink._tcp.local." ||
            endpoints[1].Port != 54321 ||
            observedFrames.size() != 1 || observedFrames[0] != frame)
        {
            wprintf(L"mDNS NCM discovery integration failed (candidates=%zu).\n", endpoints.size());
            return fail(__LINE__);
        }
        // Keep receiving after DNS-SD so a subsequent solicited Neighbor
        // Advertisement can resolve the candidate's Ethernet destination.
        if (!EncodeNcmNtb16(responseFrames, sessionInputLimits, 100, responseNtb) ||
            !composed.ReadCompleted(responseNtb.data(), responseNtb.size(), false, endpoints,
                &observedFrames) || observedFrames.size() != 1 ||
            observedFrames[0] != frame) return fail(__LINE__);
        return true;
    }

    bool TestIpv6TcpEthernet()
    {
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        const uint8_t options[] = { 2, 4, 4, 176 };
        const uint8_t payload[] = { 0, 1, 2, 0xFE, 0xFF };
        std::vector<uint8_t> syn;
        if (!BuildIpv6TcpEthernetFrame(tx, 0x10203040, 0, Ipv6TcpSyn, 4096,
                options, sizeof(options), nullptr, 0, syn) || syn.size() != 78 || syn[67] != Ipv6TcpSyn)
            return false;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        std::vector<uint8_t> response;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041, Ipv6TcpAck | Ipv6TcpPsh,
                3072, nullptr, 0, payload, sizeof(payload), response)) return false;
        Ipv6TcpSegment parsed{};
        if (!ParseIpv6TcpEthernetFrame(tx, response.data(), response.size(), parsed) ||
            parsed.SourcePort != rx.SourcePort || parsed.DestinationPort != rx.DestinationPort ||
            parsed.Sequence != 0x55667788 || parsed.Acknowledgment != 0x10203041 ||
            parsed.Flags != (Ipv6TcpAck | Ipv6TcpPsh) || parsed.Window != 3072 ||
            parsed.Payload != std::vector<uint8_t>(payload, payload + sizeof(payload))) return false;
        response.back() ^= 1;
        if (ParseIpv6TcpEthernetFrame(tx, response.data(), response.size(), parsed)) return false;
        response[6] ^= 2;
        if (ParseIpv6TcpEthernetFrame(tx, response.data(), response.size(), parsed)) return false;
        return true;
    }

    bool TestIpv6TcpRequestStream()
    {
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        const std::vector<uint8_t> request = { 'h', 'e', 'l', 'l', 'o' };
        Ipv6TcpRequestStream stream(tx, 0x10203040, request);
        std::vector<uint8_t> syn;
        if (!stream.Start(syn) || stream.CurrentState() != Ipv6TcpRequestStream::State::SynPrepared) return false;
        stream.FrameSent(syn);
        for (unsigned int retry = 0; retry != 4; ++retry)
        {
            std::vector<uint8_t> retransmit;
            if (!stream.PrepareRetransmission(retransmit) || retransmit != syn) return false;
            stream.RetryFrameSent(retransmit);
        }
        std::vector<uint8_t> exhaustedRetry;
        if (stream.PrepareRetransmission(exhaustedRetry)) return false;
        const uint8_t mss[] = { 2, 4, 4, 176 };
        std::vector<uint8_t> synack;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, mss, sizeof(mss), nullptr, 0, synack)) return false;
        std::vector<std::vector<uint8_t>> outgoing;
        if (!stream.Feed(synack.data(), synack.size(), outgoing) || outgoing.size() != 1 ||
            stream.CurrentState() != Ipv6TcpRequestStream::State::DataPrepared) return false;
        Ipv6TcpSegment sent{};
        if (!ParseIpv6TcpEthernetFrame(rx, outgoing[0].data(), outgoing[0].size(), sent) ||
            sent.Payload != request || sent.Sequence != 0x10203041 ||
            sent.Acknowledgment != 0x55667789 || sent.Flags != (Ipv6TcpAck | Ipv6TcpPsh)) return false;
        stream.FrameSent(outgoing[0]);
        std::vector<uint8_t> dataRetry;
        if (!stream.PrepareRetransmission(dataRetry) || dataRetry != outgoing[0]) return false;
        stream.RetryFrameSent(dataRetry);
        const uint8_t response[] = { 'o', 'k' };
        std::vector<uint8_t> reply;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789, 0x10203046,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0,
                response, sizeof(response), reply) ||
            !stream.Feed(reply.data(), reply.size(), outgoing) || outgoing.size() != 1 ||
            stream.Response() != std::vector<uint8_t>(response, response + sizeof(response)) ||
            stream.AcknowledgedRequestBytes() != request.size() ||
            stream.CurrentState() != Ipv6TcpRequestStream::State::WaitingResponse) return false;
        Ipv6TcpSegment ack{};
        return ParseIpv6TcpEthernetFrame(rx, outgoing[0].data(), outgoing[0].size(), ack) &&
            ack.Flags == Ipv6TcpAck && ack.Acknowledgment == 0x5566778B;
    }

    bool TestNcmIpv6TcpRequestStream()
    {
        Ipv6TcpEthernetConfig tx{};
        tx.SourceMac = { 2, 1, 2, 3, 4, 5 }; tx.DestinationMac = { 2, 6, 7, 8, 9, 10 };
        tx.SourceAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        tx.DestinationAddress = { 0xFE, 0x80, 0, 0, 0, 0, 0, 0, 8, 9, 10, 11, 12, 13, 14, 15 };
        tx.SourcePort = 50000; tx.DestinationPort = 62000;
        Ipv6TcpEthernetConfig rx = tx;
        std::swap(rx.SourceMac, rx.DestinationMac); std::swap(rx.SourceAddress, rx.DestinationAddress);
        std::swap(rx.SourcePort, rx.DestinationPort);
        NcmNtb16Limits limits{};
        limits.MaxSize = 4096; limits.Divisor = 4; limits.Alignment = 4;
        limits.MaxDatagrams = 16; limits.MaxFrame = 1514;
        NcmIpv6TcpRequestStream link(tx, 0x10203040, { 'P', 'V', 'M', '1' }, limits, limits, 10);
        std::vector<uint8_t> outNtb;
        if (!link.Start(outNtb)) return false;
        NcmNtb16DecodedBlock decoded{};
        if (!DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Sequence != 10 || decoded.Frames.size() != 1 || decoded.Frames[0][67] != Ipv6TcpSyn)
            return false;
        link.OutputWriteCompleted();
        const uint8_t mss[] = { 2, 4, 4, 176 };
        std::vector<uint8_t> synack, inNtb;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0x10203041,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, mss, sizeof(mss), nullptr, 0, synack) ||
            !EncodeNcmNtb16({ synack }, limits, 1, inNtb) ||
            !link.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1) return false;
        Ipv6TcpSegment request{};
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), request) ||
            request.Payload != std::vector<uint8_t>({ 'P', 'V', 'M', '1' })) return false;
        link.OutputWriteCompleted();
        const uint8_t reply[] = { 'M', '2' };
        std::vector<uint8_t> response;
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667789, 0x10203045,
                Ipv6TcpAck | Ipv6TcpPsh, 4096, nullptr, 0, reply, sizeof(reply), response) ||
            !EncodeNcmNtb16({ response }, limits, 2, inNtb) ||
            !link.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 || link.Response() != std::vector<uint8_t>({ 'M', '2' })) return false;
        Ipv6TcpSegment ack{};
        if (!ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), ack) ||
            ack.Flags != Ipv6TcpAck) return false;
        link.OutputWriteCompleted(); // M2 has been consumed; keep the same TCP connection for M3.
        const uint8_t m3[] = { 'P', 'V', 'M', '3' };
        if (!link.AppendRequest(m3, sizeof(m3), outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), request) ||
            request.Payload != std::vector<uint8_t>(m3, m3 + sizeof(m3)) || request.Sequence != 0x10203045)
            return false;
        link.OutputWriteCompleted();

        NcmIpv6TcpRequestStream connectOnly(tx, 0xA0B0C0D0, {}, limits, limits, 30);
        if (!connectOnly.Start(outNtb) ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1) return false;
        connectOnly.OutputWriteCompleted();
        if (!BuildIpv6TcpEthernetFrame(rx, 0x55667788, 0xA0B0C0D1,
                Ipv6TcpSyn | Ipv6TcpAck, 4096, nullptr, 0, nullptr, 0, synack) ||
            !EncodeNcmNtb16({ synack }, limits, 31, inNtb) ||
            !connectOnly.ReadCompleted(inNtb.data(), inNtb.size(), false, outNtb) || outNtb.empty() ||
            !DecodeNcmNtb16(outNtb.data(), outNtb.size(), limits, false, decoded) ||
            decoded.Frames.size() != 1 ||
            !ParseIpv6TcpEthernetFrame(rx, decoded.Frames[0].data(), decoded.Frames[0].size(), ack) ||
            ack.Flags != Ipv6TcpAck || ack.Sequence != 0xA0B0C0D1 || ack.Acknowledgment != 0x55667789)
            return false;
        connectOnly.OutputWriteCompleted();
        if (connectOnly.CurrentState() != Ipv6TcpRequestStream::State::WaitingResponse) return false;
        return true;
    }

    bool TestAppleRtpExtension()
    {
        // Opt-in Apple RTP header extension: X bit + 8-byte extension carrying
        // the per-frame media-packet count (videoPacketsExpected) and a per-AU
        // block index that increments once per access unit.
        H264RtpPacketizerConfig cfg{};
        cfg.PayloadType = 123;
        cfg.Ssrc = 0x43A9E66Bu;
        cfg.MaxPacketSize = 1200;
        cfg.InitialSequence = 1;
        cfg.EmitAppleRtpExtension = true;
        cfg.InitialFrameBlockIndex = 0;
        H264RtpPacketizer packetizer(cfg);

        std::vector<uint8_t> accessUnit = { 0x00, 0x00, 0x00, 0x01, 0x65 };
        accessUnit.insert(accessUnit.end(), 3000, 0xAB); // forces FU-A fragmentation

        for (uint16_t frame = 0; frame < 3; ++frame)
        {
            std::vector<H264RtpPacket> packets;
            if (FAILED(packetizer.PacketizeAccessUnit(
                    accessUnit.data(), accessUnit.size(), 1000u * (frame + 1), packets)) ||
                packets.size() < 2)
            {
                wprintf(L"Apple RTP extension: packetization failed.\n");
                return false;
            }
            const uint16_t expectedCount = static_cast<uint16_t>(packets.size());
            for (const auto& packet : packets)
            {
                const auto& b = packet.Bytes;
                if (b.size() > cfg.MaxPacketSize || b.size() < 20)
                {
                    wprintf(L"Apple RTP extension: packet size out of range.\n");
                    return false;
                }
                if (b[0] != 0x90)
                {
                    wprintf(L"Apple RTP extension: X bit not set.\n");
                    return false;
                }
                if (b[12] != 0x93 || b[13] != 0x11 || b[14] != 0x00 || b[15] != 0x01)
                {
                    wprintf(L"Apple RTP extension: profile/length wrong.\n");
                    return false;
                }
                const uint16_t count = static_cast<uint16_t>((b[16] << 8) | b[17]);
                const uint16_t index = static_cast<uint16_t>((b[18] << 8) | b[19]);
                if (count != expectedCount || index != frame)
                {
                    wprintf(L"Apple RTP extension: count/index mismatch (count=%u index=%u).\n",
                        count, index);
                    return false;
                }
            }
        }

        // Default config must remain plain RTP (no extension, byte0 0x80).
        H264RtpPacketizerConfig plain{};
        plain.PayloadType = 123;
        plain.Ssrc = 1;
        plain.MaxPacketSize = 1200;
        H264RtpPacketizer plainPacketizer(plain);
        std::vector<uint8_t> sps = { 0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0x00, 0x0A };
        std::vector<H264RtpPacket> plainPackets;
        if (FAILED(plainPacketizer.PacketizeAccessUnit(sps.data(), sps.size(), 90, plainPackets)) ||
            plainPackets.empty() || plainPackets[0].Bytes[0] != 0x80)
        {
            wprintf(L"Apple RTP extension: plain mode regressed.\n");
            return false;
        }

        // Raw-fragmentation mode: no FU-A; concatenating every packet payload
        // (after the 12-byte RTP header + 8-byte extension) must reproduce the AU.
        H264RtpPacketizerConfig raw{};
        raw.PayloadType = 123;
        raw.Ssrc = 0x43A9E66Bu;
        raw.MaxPacketSize = 1200;
        raw.InitialSequence = 1;
        raw.EmitAppleRtpExtension = true;
        raw.RawAccessUnitFragmentation = true;
        H264RtpPacketizer rawPacketizer(raw);
        // Multi-NAL AU (SPS + IDR) -> reconstructed payload must be STAP-A.
        std::vector<uint8_t> spsNal = { 0x67, 0x42 };
        spsNal.insert(spsNal.end(), 3000, 0xCD);
        std::vector<uint8_t> idrNal = { 0x65 };
        idrNal.insert(idrNal.end(), 2500, 0x7E);
        std::vector<uint8_t> rawAu = { 0x00, 0x00, 0x00, 0x01 };
        rawAu.insert(rawAu.end(), spsNal.begin(), spsNal.end());
        rawAu.insert(rawAu.end(), { 0x00, 0x00, 0x00, 0x01 });
        rawAu.insert(rawAu.end(), idrNal.begin(), idrNal.end());
        std::vector<H264RtpPacket> rawPackets;
        if (FAILED(rawPacketizer.PacketizeAccessUnit(rawAu.data(), rawAu.size(), 100, rawPackets)) ||
            rawPackets.size() < 2)
        {
            wprintf(L"Apple RTP extension: raw fragmentation failed.\n");
            return false;
        }
        std::vector<uint8_t> reassembled;
        for (const auto& packet : rawPackets)
        {
            if (packet.Bytes.size() > raw.MaxPacketSize || packet.Bytes.size() < 20 ||
                packet.Bytes[0] != 0x90)
            {
                wprintf(L"Apple RTP extension: raw packet malformed.\n");
                return false;
            }
            const uint16_t count = static_cast<uint16_t>((packet.Bytes[16] << 8) | packet.Bytes[17]);
            if (count != rawPackets.size())
            {
                wprintf(L"Apple RTP extension: raw mediaCount mismatch.\n");
                return false;
            }
            reassembled.insert(reassembled.end(), packet.Bytes.begin() + 20, packet.Bytes.end());
        }
        // Parse the reassembled AVCC payload ([uint32 len][NAL]...).
        std::vector<std::vector<uint8_t>> avccNals;
        size_t pos = 0;
        while (pos + 4 <= reassembled.size())
        {
            const size_t len = (static_cast<size_t>(reassembled[pos]) << 24) |
                (static_cast<size_t>(reassembled[pos + 1]) << 16) |
                (static_cast<size_t>(reassembled[pos + 2]) << 8) |
                static_cast<size_t>(reassembled[pos + 3]);
            pos += 4;
            if (len == 0 || pos + len > reassembled.size())
            {
                wprintf(L"Apple RTP extension: AVCC unit length invalid.\n");
                return false;
            }
            avccNals.emplace_back(reassembled.begin() + pos, reassembled.begin() + pos + len);
            pos += len;
        }
        if (avccNals.size() != 2 || avccNals[0] != spsNal || avccNals[1] != idrNal || pos != reassembled.size())
        {
            wprintf(L"Apple RTP extension: AVCC reassembly mismatch.\n");
            return false;
        }

        // Single-NAL AU -> reconstructed payload is [uint32 len][NAL].
        H264RtpPacketizer singlePacketizer(raw);
        std::vector<uint8_t> oneNal = { 0x65 };
        oneNal.insert(oneNal.end(), 1500, 0x33);
        std::vector<uint8_t> oneAu = { 0x00, 0x00, 0x00, 0x01 };
        oneAu.insert(oneAu.end(), oneNal.begin(), oneNal.end());
        std::vector<H264RtpPacket> onePackets;
        if (FAILED(singlePacketizer.PacketizeAccessUnit(oneAu.data(), oneAu.size(), 200, onePackets)) ||
            onePackets.empty())
        {
            wprintf(L"Apple RTP extension: single-NAL raw failed.\n");
            return false;
        }
        std::vector<uint8_t> oneReassembled;
        for (const auto& packet : onePackets)
        {
            oneReassembled.insert(oneReassembled.end(), packet.Bytes.begin() + 20, packet.Bytes.end());
        }
        std::vector<uint8_t> expectedOne = {
            static_cast<uint8_t>(oneNal.size() >> 24), static_cast<uint8_t>(oneNal.size() >> 16),
            static_cast<uint8_t>(oneNal.size() >> 8), static_cast<uint8_t>(oneNal.size()) };
        expectedOne.insert(expectedOne.end(), oneNal.begin(), oneNal.end());
        if (oneReassembled != expectedOne)
        {
            wprintf(L"Apple RTP extension: single-NAL AVCC reassembly mismatch.\n");
            return false;
        }

        // Apple media-header mode: an IDR access unit (SPS+PPS+IDR) must produce a
        // 0x92 avc1/avcC config packet followed by 0x3d slice packets (IDR flag
        // set, slice RBSP only). Payload begins at offset 20 (12B RTP + 8B ext).
        H264RtpPacketizerConfig mh{};
        mh.PayloadType = 123; mh.Ssrc = 0x43A9E66Bu; mh.MaxPacketSize = 1200;
        mh.InitialSequence = 1; mh.EmitAppleRtpExtension = true;
        mh.RawAccessUnitFragmentation = true; mh.EmitAppleMediaHeader = true;
        mh.AppleVideoWidth = 1288; mh.AppleVideoHeight = 1024;
        H264RtpPacketizer mhPacketizer(mh);
        std::vector<uint8_t> sps2 = { 0x67, 0x42, 0x00, 0x1f, 0x11, 0x22, 0x33 };
        std::vector<uint8_t> pps2 = { 0x68, 0xee, 0x3c, 0x80 };
        std::vector<uint8_t> idrAu = { 0,0,0,1 };
        idrAu.insert(idrAu.end(), sps2.begin(), sps2.end());
        idrAu.insert(idrAu.end(), { 0,0,0,1 });
        idrAu.insert(idrAu.end(), pps2.begin(), pps2.end());
        idrAu.insert(idrAu.end(), { 0,0,0,1, 0x65 });
        idrAu.insert(idrAu.end(), 2000, 0xAA);
        std::vector<H264RtpPacket> mp;
        if (FAILED(mhPacketizer.PacketizeAccessUnit(idrAu.data(), idrAu.size(), 90, mp)) || mp.size() < 2)
        {
            wprintf(L"Apple media header: IDR packetization failed.\n");
            return false;
        }
        const auto& c0 = mp[0].Bytes;
        if (c0.size() < 28 || c0[0] != 0x90 || c0[20] != 0x92)
        {
            wprintf(L"Apple media header: config packet (0x92) not first.\n");
            return false;
        }
        // The imgdesc header is the fixed 0xA3C0E692 magic the iPad's
        // ReadFrameSliceHeader compares byte-for-byte; a frame index here makes
        // every image description unrecognizable.
        if (c0[21] != 0xe6 || c0[22] != 0xc0 || c0[23] != 0xa3)
        {
            wprintf(L"Apple media header: imgdesc magic 0xA3C0E692 missing (%02x %02x).\n",
                c0[22], c0[23]);
            return false;
        }
        // The imgdesc travels in its OWN packet group, one RTP timestamp below
        // the access unit. If it shared the slice group it would be the first
        // chunk of the reconstructed AVCC sample, and VideoToolbox would reject
        // that sample (kVTVideoDecoderBadDataErr) because the leading "NAL"
        // starts with 0x92.
        const uint16_t cfgMediaCount =
            static_cast<uint16_t>((static_cast<uint16_t>(c0[16]) << 8) | c0[17]);
        const uint16_t idrMediaCount = static_cast<uint16_t>(
            (static_cast<uint16_t>(mp[1].Bytes[16]) << 8) | mp[1].Bytes[17]);
        if (cfgMediaCount != 1 || idrMediaCount != mp.size() - 1 ||
            (mp[0].Bytes[1] & 0x80) == 0 ||
            (mp[1].Bytes[1] & 0x80) != 0 ||
            (mp.back().Bytes[1] & 0x80) == 0)
        {
            wprintf(L"Apple media header: imgdesc/slice groups wrong "
                L"(cfgCount %u, idrCount %u, packets %zu, markers %d/%d/%d).\n",
                cfgMediaCount, idrMediaCount, mp.size(),
                (mp[0].Bytes[1] & 0x80) ? 1 : 0, (mp[1].Bytes[1] & 0x80) ? 1 : 0,
                (mp.back().Bytes[1] & 0x80) ? 1 : 0);
            return false;
        }
        if (mp[0].Timestamp == mp[1].Timestamp)
        {
            wprintf(L"Apple media header: imgdesc shares the slice timestamp.\n");
            return false;
        }
        const uint32_t avc1BoxLen =
            (static_cast<uint32_t>(c0[24]) << 24) |
            (static_cast<uint32_t>(c0[25]) << 16) |
            (static_cast<uint32_t>(c0[26]) << 8) |
            static_cast<uint32_t>(c0[27]);
        if (avc1BoxLen != static_cast<uint32_t>(c0.size() - 20 - 4))
        {
            wprintf(L"Apple media header: config avc1 box size mismatch (%u vs %zu).\n",
                avc1BoxLen, c0.size() - 24);
            return false;
        }
        // The config carries SPS 0x67 and PPS 0x68 inside its avcC, and width 1288 (0x0508).
        bool sawSps = false, sawPps = false, sawWidth = false;
        for (size_t i = 20; i + 1 < c0.size(); ++i)
        {
            if (c0[i] == 0x67 && c0[i + 1] == 0x42) sawSps = true;
            if (c0[i] == 0x68 && c0[i + 1] == 0xee) sawPps = true;
            if (c0[i] == 0x05 && c0[i + 1] == 0x08) sawWidth = true;
        }
        if (!sawSps || !sawPps || !sawWidth)
        {
            wprintf(L"Apple media header: config avcC missing SPS/PPS/width (%d %d %d).\n",
                sawSps, sawPps, sawWidth);
            return false;
        }
        bool sawSlice = false, sawIdrFlag = false;
        for (size_t i = 1; i < mp.size(); ++i)
        {
            const auto& b = mp[i].Bytes;
            if (b.size() > 21 && b[20] == 0x3d)
            {
                sawSlice = true;
                if (b[21] & 0x04) sawIdrFlag = true;
            }
        }
        if (!sawSlice || !sawIdrFlag)
        {
            wprintf(L"Apple media header: slice packets (0x3d/IDR) missing.\n");
            return false;
        }

        // Multi-slice access units (the Windows MFT emits several VCL NALs per
        // frame) must become one FU-B start..end chain PER SLICE, not one chain
        // over the concatenated RBSPs: the receiver rebuilds a single NAL unit
        // per chain, so merging slices yields a slice the decoder rejects with
        // kVTVideoDecoderBadDataErr.
        {
            std::vector<uint8_t> multiAu = { 0,0,0,1 };
            multiAu.insert(multiAu.end(), sps2.begin(), sps2.end());
            multiAu.insert(multiAu.end(), { 0,0,0,1 });
            multiAu.insert(multiAu.end(), pps2.begin(), pps2.end());
            for (int sliceIdx = 0; sliceIdx < 3; ++sliceIdx)
            {
                multiAu.insert(multiAu.end(), { 0,0,0,1, 0x65 });
                multiAu.insert(multiAu.end(), 600, static_cast<uint8_t>(0x30 + sliceIdx));
            }
            H264RtpPacketizer multiPacketizer(mh);
            std::vector<H264RtpPacket> multiPackets;
            if (FAILED(multiPacketizer.PacketizeAccessUnit(
                    multiAu.data(), multiAu.size(), 120, multiPackets)) ||
                multiPackets.size() != 4)
            {
                wprintf(L"Apple media header: multi-slice packet count %zu (expected 4: imgdesc + 3 slices).\n",
                    multiPackets.size());
                return false;
            }
            // Each slice is 600 bytes, well under one chunk: exactly one packet
            // with S|E set and the IDR type in the FU header.
            for (size_t i = 1; i < multiPackets.size(); ++i)
            {
                const auto& b = multiPackets[i].Bytes;
                if (b.size() != 20 + 4 + 600 || b[20] != 0x3d || b[21] != 0xc5 ||
                    b[22] != 0x00 || b[23] != 0x00 ||
                    b[24] != static_cast<uint8_t>(0x30 + (i - 1)))
                {
                    wprintf(L"Apple media header: slice %zu not an independent S|E chain "
                        L"(hdr %02x %02x, first %02x).\n",
                        i, b.size() > 21 ? b[21] : 0, b.size() > 20 ? b[20] : 0,
                        b.size() > 24 ? b[24] : 0);
                    return false;
                }
            }
            // The slice packets still share one media count and one block index,
            // and only the last slice packet carries the marker.
            const uint16_t multiCount = static_cast<uint16_t>(
                (static_cast<uint16_t>(multiPackets[1].Bytes[16]) << 8) |
                multiPackets[1].Bytes[17]);
            if (multiCount != 3 ||
                (multiPackets.back().Bytes[1] & 0x80) == 0 ||
                (multiPackets[1].Bytes[1] & 0x80) != 0)
            {
                wprintf(L"Apple media header: multi-slice group metadata wrong (count %u).\n",
                    multiCount);
                return false;
            }
        }

        // The imgdesc must be sent once per parameter-set change, not once per
        // keyframe: our encoder repeats SPS/PPS on every IDR, and re-sending the
        // imgdesc each time makes the receiver rebuild its decoder so the first
        // P frame after each IDR loses its reference picture.
        {
            H264RtpPacketizer dedupPacketizer(mh);
            std::vector<H264RtpPacket> first;
            std::vector<H264RtpPacket> second;
            std::vector<H264RtpPacket> changed;
            if (FAILED(dedupPacketizer.PacketizeAccessUnit(
                    idrAu.data(), idrAu.size(), 300, first)) ||
                FAILED(dedupPacketizer.PacketizeAccessUnit(
                    idrAu.data(), idrAu.size(), 600, second)))
            {
                wprintf(L"Apple media header: imgdesc dedupe packetization failed.\n");
                return false;
            }
            if (dedupPacketizer.ConfigGroupsEmitted() != 1 || second.size() != first.size() - 1)
            {
                wprintf(L"Apple media header: imgdesc re-sent for identical parameter sets "
                    L"(groups %zu, first %zu, second %zu).\n",
                    dedupPacketizer.ConfigGroupsEmitted(), first.size(), second.size());
                return false;
            }
            std::vector<uint8_t> changedAu = { 0,0,0,1, 0x67, 0x42, 0x00, 0x1f, 0x11, 0x22, 0x33, 0x44 };
            changedAu.insert(changedAu.end(), { 0,0,0,1 });
            changedAu.insert(changedAu.end(), pps2.begin(), pps2.end());
            changedAu.insert(changedAu.end(), { 0,0,0,1, 0x65 });
            changedAu.insert(changedAu.end(), 400, static_cast<uint8_t>(0x55));
            if (FAILED(dedupPacketizer.PacketizeAccessUnit(
                    changedAu.data(), changedAu.size(), 900, changed)) ||
                dedupPacketizer.ConfigGroupsEmitted() != 2 || changed.empty() ||
                changed[0].Bytes[20] != 0x92)
            {
                wprintf(L"Apple media header: imgdesc not re-sent after SPS change "
                    L"(groups %zu).\n", dedupPacketizer.ConfigGroupsEmitted());
                return false;
            }
        }

        // Verify AvcRtpPipeline accepts multi-group IDR (0x92 + 0x3d) and P-frame AUs
        // (with AUD skipped) under Suite-5 SRTP encryption.
        H264RtpPacketizerConfig pipeCfg = mh;
        pipeCfg.MaxPacketSize = 1200 - 10;
        pipeCfg.SrtpAuthTagLength = 10;
        pipeCfg.SrtpCipherKeyLabel = 0;
        AvcRtpPipeline pipe(pipeCfg, 20);
        std::array<uint8_t, 32> pipeKey{};
        SidecarSessionId pipeSid{};
        pipeSid[0] = 7;
        CallerSuppliedSidecarSessionId pipeCallerSid{};
        if (FAILED(CallerSuppliedSidecarSessionId::FromBytes(pipeSid, pipeCallerSid)))
            return false;
        uint64_t pipePackets = 0;
        auto countSink = [](const uint8_t*, size_t, const H264RtpPacket&, void* ctx) -> HRESULT
        {
            ++(*static_cast<uint64_t*>(ctx));
            return S_OK;
        };
        if (FAILED(pipe.InitializeWithCallerSuppliedSessionId(
                pipeKey.data(), pipeKey.size(), pipeCallerSid, countSink, &pipePackets)))
        {
            wprintf(L"Apple media header: AvcRtpPipeline init failed.\n");
            return false;
        }
        std::vector<uint8_t> idrWithAud = { 0,0,0,1, 0x09, 0x10 };
        idrWithAud.insert(idrWithAud.end(), idrAu.begin(), idrAu.end());
        if (FAILED(pipe.SendAccessUnit(idrWithAud.data(), idrWithAud.size(), 0)))
        {
            wprintf(L"Apple media header: AvcRtpPipeline SendAccessUnit(IDR) failed.\n");
            return false;
        }
        const std::vector<uint8_t> pFrame = { 0,0,0,1, 0x41, 0x9a, 0x11, 0x22 };
        if (FAILED(pipe.SendAccessUnit(pFrame.data(), pFrame.size(), 333333)) ||
            pipe.Stats().AccessUnitsAccepted != 2 || pipePackets != mp.size() + 1)
        {
            wprintf(L"Apple media header: AvcRtpPipeline SendAccessUnit(P) failed (au=%llu pkts=%llu).\n",
                static_cast<unsigned long long>(pipe.Stats().AccessUnitsAccepted),
                static_cast<unsigned long long>(pipePackets));
            return false;
        }
        // The per-group diagnostic dump must be purely observational: enabling it
        // may not perturb a single RTP byte or the sequence/block-index state.
        H264RtpPacketizerConfig diagCfg = mh;
        diagCfg.EmitGroupDiagnostics = true;
        H264RtpPacketizer diagPacketizer(diagCfg);
        std::vector<H264RtpPacket> diagPackets;
        if (FAILED(diagPacketizer.PacketizeAccessUnit(idrAu.data(), idrAu.size(), 90, diagPackets)) ||
            diagPackets.size() != mp.size() ||
            diagPacketizer.NextFrameBlockIndex() != mhPacketizer.NextFrameBlockIndex())
        {
            wprintf(L"Apple media header: group diagnostics changed packet count/state.\n");
            return false;
        }
        for (size_t i = 0; i < mp.size(); ++i)
        {
            if (diagPackets[i].Bytes != mp[i].Bytes ||
                diagPackets[i].Sequence != mp[i].Sequence ||
                diagPackets[i].Marker != mp[i].Marker)
            {
                wprintf(L"Apple media header: group diagnostics altered packet %zu.\n", i);
                return false;
            }
        }
        return true;
    }

    bool TestSuite5RtpTransform()
    {
        SidecarSessionId parsedSessionId{};
        const SidecarSessionId expectedParsedSessionId{
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF };
        if (FAILED(ParseSidecarSessionId(
                "00112233-4455-6677-8899-aabbccddeeff", parsedSessionId)) ||
            parsedSessionId != expectedParsedSessionId ||
            FAILED(ParseSidecarSessionId(
                "00112233-4455-6677-8899-AABBCCDDEEFF", parsedSessionId)) ||
            parsedSessionId != expectedParsedSessionId ||
            ParseSidecarSessionId("001122334455-6677-8899-aabbccddeeff", parsedSessionId) != E_INVALIDARG ||
            std::any_of(parsedSessionId.begin(), parsedSessionId.end(), [](uint8_t value) { return value != 0; }) ||
            ParseSidecarSessionId("00112233-4455-6677-8899-aabbccddeefg", parsedSessionId) != E_INVALIDARG ||
            std::any_of(parsedSessionId.begin(), parsedSessionId.end(), [](uint8_t value) { return value != 0; }))
        {
            return false;
        }

        SidecarSessionId sessionId{};
        for (size_t i = 0; i < sessionId.size(); ++i)
        {
            sessionId[i] = static_cast<uint8_t>(0x40 + i);
        }
        std::array<uint8_t, 32> streamKey{};
        for (size_t i = 0; i < streamKey.size(); ++i)
        {
            streamKey[i] = static_cast<uint8_t>(i);
        }
        SidecarMediaKey mediaKey{};
        if (FAILED(BuildSidecarMediaKey(streamKey.data(), streamKey.size(), sessionId, mediaKey)) ||
            !std::equal(streamKey.begin(), streamKey.end(), mediaKey.begin()) ||
            !std::equal(sessionId.begin(), sessionId.begin() + 14, mediaKey.begin() + 32) ||
            BuildSidecarMediaKey(streamKey.data(), streamKey.size() - 1, sessionId, mediaKey) != E_INVALIDARG ||
            std::any_of(mediaKey.begin(), mediaKey.end(), [](uint8_t value) { return value != 0; }))
        {
            return false;
        }
        if (FAILED(BuildSidecarMediaKey(streamKey.data(), streamKey.size(), sessionId, mediaKey)))
        {
            return false;
        }

        const SidecarMediaKey& context = mediaKey;
        constexpr uint8_t expectedKey[] = {
            0xB4, 0xCC, 0xD7, 0x05, 0xFE, 0x68, 0xC1, 0x8C,
            0x06, 0xE0, 0x2A, 0x7C, 0xE9, 0x8C, 0x4A, 0xF2,
            0x47, 0x84, 0xEB, 0xE5, 0xA2, 0xAE, 0x87, 0x02,
            0x27, 0xCC, 0xCC, 0x83, 0x06, 0xBE, 0x4D, 0x6A,
        };
        constexpr uint8_t expectedSalt[] = {
            0xC0, 0x20, 0x8B, 0x4B, 0xA7, 0x6D, 0x4A,
            0xEF, 0x1E, 0x60, 0x53, 0x76, 0x55, 0x91,
        };
        Suite5SessionKey key{};
        Suite5SessionSalt salt{};
        const HRESULT deriveHr =
            DeriveSuite5SessionMaterial(context.data(), context.size(), key, salt);
        if (FAILED(deriveHr))
        {
            wprintf(L"Suite-5 key derivation failed: 0x%08lX\n",
                static_cast<unsigned long>(deriveHr));
            return false;
        }
        if (!std::equal(key.begin(), key.end(), std::begin(expectedKey)) ||
            !std::equal(salt.begin(), salt.end(), std::begin(expectedSalt)))
        {
            wprintf(L"Suite-5 derived key/salt vector mismatch.\n");
            for (uint8_t byte : key) { wprintf(L"%02x", byte); }
            wprintf(L"\n");
            for (uint8_t byte : salt) { wprintf(L"%02x", byte); }
            wprintf(L"\n");
            return false;
        }

        constexpr uint8_t packet[] = {
            0x80, 0x60, 0x00, 0x07, 0x11, 0x22, 0x33, 0x44,
            0x55, 0x66, 0x77, 0x88, 'm', 'e', 'd', 'i', 'a', ' ', 'p', 'a', 'y', 'l', 'o', 'a', 'd',
        };
        constexpr uint8_t expectedEncrypted[] = {
            0x80, 0x60, 0x00, 0x07, 0x11, 0x22, 0x33, 0x44,
            0x55, 0x66, 0x77, 0x88, 0x44, 0x6B, 0x81, 0xFD,
            0x93, 0xC3, 0x10, 0x0C, 0x39, 0x60, 0xDF, 0xC7, 0xC1,
        };
        std::vector<uint8_t> transformed;
        const HRESULT encryptHr = TransformSuite5RtpPacket(
            key, salt, 0x11223344, 0x00010007, packet, sizeof(packet), 12, transformed);
        if (FAILED(encryptHr))
        {
            wprintf(L"Suite-5 RTP transform failed: 0x%08lX\n",
                static_cast<unsigned long>(encryptHr));
            return false;
        }
        if (transformed.size() != sizeof(expectedEncrypted) ||
            !std::equal(transformed.begin(), transformed.end(), std::begin(expectedEncrypted)))
        {
            wprintf(L"Suite-5 RTP ciphertext vector mismatch (size=%llu).\n",
                static_cast<unsigned long long>(transformed.size()));
            return false;
        }
        std::vector<uint8_t> clear;
        const HRESULT decryptHr = TransformSuite5RtpPacket(
                key, salt, 0x11223344, 0x00010007,
                transformed.data(), transformed.size(), 12, clear);
        if (FAILED(decryptHr) || clear.size() != sizeof(packet) ||
            !std::equal(clear.begin(), clear.end(), std::begin(packet)))
        {
            wprintf(L"Suite-5 RTP round-trip failed: 0x%08lX\n",
                static_cast<unsigned long>(decryptHr));
            return false;
        }

        Suite5SessionKey srtcpKey{};
        Suite5SessionSalt srtcpSalt{};
        for (size_t index = 0; index < srtcpKey.size(); ++index)
        {
            srtcpKey[index] = static_cast<uint8_t>(index);
        }
        for (size_t index = 0; index < srtcpSalt.size(); ++index)
        {
            srtcpSalt[index] = static_cast<uint8_t>(index);
        }
        Suite5RtpCipher mediaCipher;
        if (FAILED(mediaCipher.Initialize(srtcpKey, srtcpSalt)))
        {
            wprintf(L"Suite-5 reusable CNG cipher initialization failed.\n");
            return false;
        }
        constexpr uint8_t rtcpPacket[] = {
            0x80, 0xC8, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44,
            'r', 't', 'c', 'p', ' ', 'd', 'a', 't', 'a',
        };
        constexpr uint8_t expectedSrtcp[] = {
            0x80, 0xC8, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44,
            0xB0, 0x06, 0x75, 0x05, 0x4E, 0x6D, 0xFB, 0x71,
            0x07, 0x80, 0x00, 0x00, 0x07,
        };
        std::vector<uint8_t> encryptedSrtcp;
        if (FAILED(mediaCipher.EncryptSrtcpPacket(
                7, rtcpPacket, sizeof(rtcpPacket), encryptedSrtcp)) ||
            encryptedSrtcp.size() != sizeof(expectedSrtcp) ||
            !std::equal(encryptedSrtcp.begin(), encryptedSrtcp.end(), std::begin(expectedSrtcp)))
        {
            wprintf(L"Suite-5 SRTCP ciphertext vector mismatch.\n");
            return false;
        }
        uint32_t srtcpIndex = 0;
        bool srtcpEncrypted = false;
        std::vector<uint8_t> decryptedSrtcp;
        if (FAILED(mediaCipher.DecryptSrtcpPacket(
                encryptedSrtcp.data(), encryptedSrtcp.size(),
                decryptedSrtcp, srtcpIndex, srtcpEncrypted)) ||
            srtcpIndex != 7 || !srtcpEncrypted ||
            decryptedSrtcp.size() != sizeof(rtcpPacket) ||
            !std::equal(decryptedSrtcp.begin(), decryptedSrtcp.end(), std::begin(rtcpPacket)))
        {
            wprintf(L"Suite-5 SRTCP decrypt/round-trip failed.\n");
            return false;
        }

        constexpr uint8_t clearSrtcp[] = {
            0x80, 0xC8, 0x00, 0x03, 0x11, 0x22, 0x33, 0x44,
            'c', 'l', 'e', 'a', 'r', 0x00, 0x00, 0x00, 0x05,
        };
        if (FAILED(mediaCipher.DecryptSrtcpPacket(
                clearSrtcp, sizeof(clearSrtcp),
                decryptedSrtcp, srtcpIndex, srtcpEncrypted)) ||
            srtcpIndex != 5 || srtcpEncrypted || decryptedSrtcp.size() != 13 ||
            !std::equal(decryptedSrtcp.begin(), decryptedSrtcp.end(), std::begin(clearSrtcp)))
        {
            wprintf(L"Suite-5 clear SRTCP index case failed.\n");
            return false;
        }

        // SRTP HMAC-SHA1 auth-tag round trip. The live suite-7 ("non-RCCM2")
        // receiver verifies an auth tag, so the AES-CM transform alone is not
        // enough. Exercise derive -> enable -> append -> verify/strip, and
        // confirm a tampered tag fails authentication.
        {
            Suite5AuthKey authKey{};
            if (FAILED(DeriveSuite5AuthKey(context.data(), context.size(), 0x01, authKey)))
            {
                wprintf(L"Suite-5 auth-key derivation failed.\n");
                return false;
            }
            Suite5RtpCipher authedCipher;
            if (FAILED(authedCipher.Initialize(key, salt)) ||
                FAILED(authedCipher.EnableAuthentication(authKey, 10)) ||
                authedCipher.AuthTagLength() != 10)
            {
                wprintf(L"Suite-5 auth enable failed.\n");
                return false;
            }
            std::vector<uint8_t> authed(
                std::begin(expectedEncrypted), std::end(expectedEncrypted));
            const size_t preLen = authed.size();
            if (FAILED(authedCipher.AppendAuthTag(0x11223344, 0x00010007, authed)) ||
                authed.size() != preLen + 10)
            {
                wprintf(L"Suite-5 auth-tag append failed.\n");
                return false;
            }
            std::vector<uint8_t> verify = authed;
            if (FAILED(authedCipher.VerifyAndStripAuthTag(0x11223344, 0x00010007, verify)) ||
                verify.size() != preLen ||
                !std::equal(verify.begin(), verify.end(), std::begin(expectedEncrypted)))
            {
                wprintf(L"Suite-5 auth-tag verify/strip failed.\n");
                return false;
            }
            std::vector<uint8_t> tampered = authed;
            tampered.back() ^= 0x01;
            if (SUCCEEDED(authedCipher.VerifyAndStripAuthTag(
                    0x11223344, 0x00010007, tampered)))
            {
                wprintf(L"Suite-5 auth-tag tamper not detected.\n");
                return false;
            }

            // SRTCP authentication covers the complete SRTCP packet, i.e. the
            // RTCP header, the ciphertext and the E-bit/index word.
            const std::vector<uint8_t> expectedSrtcpVector(
                std::begin(expectedSrtcp), std::end(expectedSrtcp));
            std::vector<uint8_t> srtcpAuthed = expectedSrtcpVector;
            const size_t srtcpPreLen = srtcpAuthed.size();
            if (FAILED(authedCipher.AppendSrtcpAuthTag(srtcpAuthed)) ||
                srtcpAuthed.size() != srtcpPreLen + 10)
            {
                wprintf(L"Suite-5 SRTCP auth-tag append failed.\n");
                return false;
            }
            std::vector<uint8_t> srtcpVerify = srtcpAuthed;
            if (FAILED(authedCipher.VerifyAndStripSrtcpAuthTag(srtcpVerify)) ||
                srtcpVerify != expectedSrtcpVector)
            {
                wprintf(L"Suite-5 SRTCP auth-tag verify/strip failed.\n");
                return false;
            }
            std::vector<uint8_t> srtcpTampered = srtcpAuthed;
            srtcpTampered.back() ^= 0x01;
            if (SUCCEEDED(authedCipher.VerifyAndStripSrtcpAuthTag(srtcpTampered)))
            {
                wprintf(L"Suite-5 SRTCP auth-tag tamper not detected.\n");
                return false;
            }
            SecureZeroMemory(authKey.data(), authKey.size());
        }
        return true;
    }

    struct RtpPipelineTestSink
    {
        H264RtpPacketizerConfig Config{};
        Suite5RtpCipher Verifier;
        uint64_t Packets = 0;
        uint64_t FuAPackets = 0;
        uint64_t Markers = 0;
        uint64_t RoundTrips = 0;
        uint64_t NcmWrappedPackets = 0;
        uint32_t ExpectedTimestamp = 0;
        uint16_t NextNtbSequence = 0;
        NcmIpv6UdpRtpConfig Transport{};
        std::vector<uint8_t> LastNtb;
    };

    HRESULT CALLBACK VerifyEncryptedRtpSink(
        const uint8_t* encrypted,
        size_t encryptedSize,
        const H264RtpPacket& clearMetadata,
        void* context)
    {
        auto* sink = static_cast<RtpPipelineTestSink*>(context);
        if (!sink || !encrypted || encryptedSize != clearMetadata.Bytes.size() ||
            encryptedSize > sink->Config.MaxPacketSize || encryptedSize < 13 ||
            clearMetadata.Bytes.size() < 13 || encrypted[0] != 0x80 ||
            (encrypted[1] & 0x7F) != sink->Config.PayloadType ||
            clearMetadata.Timestamp != sink->ExpectedTimestamp ||
            !std::equal(encrypted, encrypted + 12, clearMetadata.Bytes.begin()))
        {
            return E_INVALIDARG;
        }
        std::vector<uint8_t> clear;
        const HRESULT hr = sink->Verifier.TransformRtpPacket(
            sink->Config.Ssrc, clearMetadata.PacketIndex,
            encrypted, encryptedSize, 12, clear);
        if (FAILED(hr)) { return hr; }
        if (clear != clearMetadata.Bytes ||
            clearMetadata.Marker != ((encrypted[1] & 0x80) != 0) ||
            clear[2] != static_cast<uint8_t>(clearMetadata.Sequence >> 8) ||
            clear[3] != static_cast<uint8_t>(clearMetadata.Sequence))
        {
            return E_UNEXPECTED;
        }
        if (!EncodeRtpDatagramAsNcmNtb16(
                encrypted, encryptedSize, sink->NextNtbSequence, sink->Transport, sink->LastNtb))
        {
            return E_FAIL;
        }
        ++sink->NextNtbSequence;
        ++sink->NcmWrappedPackets;
        ++sink->Packets;
        sink->FuAPackets += (clear[12] & 0x1F) == 28;
        sink->Markers += clearMetadata.Marker;
        ++sink->RoundTrips;
        return S_OK;
    }

    HRESULT CALLBACK RejectEncryptedRtpSink(
        const uint8_t*,
        size_t,
        const H264RtpPacket&,
        void*)
    {
        return E_ABORT;
    }

    struct DeclinedRtpSinkCapture
    {
        size_t Calls = 0;
    };

    HRESULT CALLBACK DeclineEncryptedRtpSink(
        const uint8_t*, size_t, const H264RtpPacket&, void* context)
    {
        auto* capture = static_cast<DeclinedRtpSinkCapture*>(context);
        if (capture) ++capture->Calls;
        return S_FALSE;
    }

    struct NcmWriteCapture
    {
        NcmNtb16Limits Limits{};
        std::vector<std::vector<uint8_t>> Blocks;
        bool Fail = false;
        DWORD FailureCode = ERROR_SUCCESS;
    };

    // In-memory bulk-IN adapter for deterministic transport tests. NTBs are
    // synthetic output from this test's own sender; no real USB device is used.
    class PlaybackTestBulkChannel final : public NcmBulkChannel
    {
    public:
        explicit PlaybackTestBulkChannel(const NcmNtb16Limits& limits,
            const std::vector<std::vector<uint8_t>>& transfers)
            : m_Limits(limits), m_Transfers(transfers) {}

        bool IsOpen() const noexcept override { return true; }
        const NcmNtb16Limits& InputLimits() const noexcept override { return m_Limits; }
        const NcmNtb16Limits& OutputLimits() const noexcept override { return m_Limits; }
        uint16_t NextOutputSequence() const noexcept override { return 0; }
        bool ReadTransfer(DWORD, NcmBulkReadResult& result, DWORD& error) override
        {
            error = ERROR_SUCCESS;
            result = {};
            if (m_Next >= m_Transfers.size())
            {
                result.Status = NcmBulkReadResult::Outcome::TimedOut;
                return true;
            }
            try { result.Bytes = m_Transfers[m_Next++]; }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            result.Status = NcmBulkReadResult::Outcome::Completed;
            result.Actual = static_cast<ULONG>(result.Bytes.size());
            return true;
        }
        bool WriteNtb(const uint8_t*, size_t, DWORD& error) override
        {
            error = ERROR_NOT_SUPPORTED;
            return false;
        }
        size_t TransfersRead() const noexcept { return m_Next; }

    private:
        NcmNtb16Limits m_Limits{};
        const std::vector<std::vector<uint8_t>>& m_Transfers;
        size_t m_Next = 0;
    };

    bool CALLBACK CaptureNcmNtb(const uint8_t* bytes, size_t size,
        DWORD& error, void* context);

    bool TestNativeSidecarAvcPlaybackRoundTrip()
    {
        const auto fail = [](int line, HRESULT hr = E_FAIL) {
            std::fwprintf(stderr,
                L"Synthetic NativeSidecarAvcPlayback round-trip failed at line %d (0x%08lX).\n",
                line, static_cast<unsigned long>(hr));
            return false;
        };

        const HRESULT comHr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(comHr)) return fail(__LINE__, comHr);
        struct ComScope { ~ComScope() { CoUninitialize(); } } comScope;

        // Generate codec-valid, synthetic 64x64 AVC locally. This avoids
        // redistributing an external clip and makes the test independent of
        // the untracked sample blobs in the libdatachannel checkout.
        constexpr UINT width = 64, height = 64;
        LiveAvcConfig encoderConfig{};
        encoderConfig.Width = width;
        encoderConfig.Height = height;
        encoderConfig.FrameRateNum = 30;
        encoderConfig.FrameRateDen = 1;
        encoderConfig.Bitrate = 256000;
        encoderConfig.KeyFrameSpacing = 1;
        std::vector<AvcAccessUnitIpcRecord> accessUnits;
        LiveAvcEncoder encoder;
        HRESULT hr = encoder.Begin(encoderConfig,
            [&accessUnits](const uint8_t* annexB, size_t size, bool isIdr, LONGLONG timeHns) -> HRESULT {
                if (!annexB || size == 0) return E_INVALIDARG;
                try
                {
                    AvcAccessUnitIpcRecord record{};
                    record.AnnexB.assign(annexB, annexB + size);
                    record.IsIdr = isIdr;
                    record.TimeHns = timeHns;
                    accessUnits.push_back(std::move(record));
                }
                catch (...) { return E_OUTOFMEMORY; }
                return S_OK;
            });
        if (FAILED(hr)) return fail(__LINE__, hr);

        std::vector<uint8_t> nv12(width * height * 3 / 2, 128);
        std::fill(nv12.begin(), nv12.begin() + width * height, uint8_t{ 96 });
        hr = encoder.EncodeNv12(nv12.data(), nv12.size(), 0);
        if (SUCCEEDED(hr)) hr = encoder.EncodeNv12(nv12.data(), nv12.size(), 333333);
        const HRESULT encoderEndHr = encoder.End();
        if (FAILED(hr) || FAILED(encoderEndHr)) return fail(__LINE__, FAILED(hr) ? hr : encoderEndHr);
        if (accessUnits.empty()) return fail(__LINE__, MF_E_TRANSFORM_NEED_MORE_INPUT);

        H264RtpPacketizerConfig packetizer{};
        packetizer.PayloadType = 96;
        packetizer.Ssrc = 0x4F535054; // "OSPT", synthetic test-only SSRC.
        packetizer.MaxPacketSize = 1200;
        packetizer.InitialSequence = 0x1200;

        NcmWriteCapture capture{};
        capture.Limits.MaxSize = 16384;
        capture.Limits.Divisor = 4;
        capture.Limits.Remainder = 0;
        capture.Limits.Alignment = 4;
        capture.Limits.MaxDatagrams = 16;
        capture.Limits.MaxFrame = 1514;

        UdpNwPathStreamStartResponse stream{};
        stream.Address = "fe80::2";
        if (!ParseIpv6UnicastAddressLiteral(stream.Address, stream.AddressBytes))
            return fail(__LINE__, E_INVALIDARG);
        stream.Port = 52000;
        for (size_t i = 0; i < stream.StreamKey.size(); ++i)
            stream.StreamKey[i] = static_cast<uint8_t>(0x40 + i);
        stream.MacAddress = std::array<uint8_t, 6>{ 0x02, 6, 7, 8, 9, 10 };

        const std::array<uint8_t, 6> localMac{ 0x02, 1, 2, 3, 4, 5 };
        const std::array<uint8_t, 16> localAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        NativeUdpNwPathStreamStartReport streamStart{};
        streamStart.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
        streamStart.Request.Xid = 1;
        streamStart.ResponseParseResult = S_OK;
        streamStart.Response = stream;
        constexpr char sessionUuid[] = "40414243-4445-4647-4849-4a4b4c4d4e4f";
        SidecarSessionId sessionId{};
        if (FAILED(ParseSidecarSessionId(sessionUuid, sessionId))) return fail(__LINE__, E_INVALIDARG);

        NativeSidecarAvcNcmSession sender;
        hr = sender.InitializeFromCallerSuppliedSessionUuid(streamStart, sessionUuid,
            packetizer, 12, 49152, localMac, localAddress, *stream.MacAddress,
            capture.Limits, 0, CaptureNcmNtb, &capture);
        if (FAILED(hr)) return fail(__LINE__, hr);
        // Only one bounded record is in flight, so a synchronous write fits
        // before the reader runs on this thread.
        constexpr DWORD pipeCapacity = 16 * 1024;
        struct PipeHandles
        {
            HANDLE Read = nullptr;
            HANDLE Write = nullptr;
            ~PipeHandles()
            {
                if (Read) CloseHandle(Read);
                if (Write) CloseHandle(Write);
            }
        } pipe;
        if (!CreatePipe(&pipe.Read, &pipe.Write, nullptr, pipeCapacity))
            return fail(__LINE__, HRESULT_FROM_WIN32(GetLastError()));
        AvcAccessUnitIpcStreamWriter ipcWriter(pipe.Write);
        NativeSidecarAvcIpcPump ipcPump(pipe.Read, sender);
        for (const auto& accessUnit : accessUnits)
        {
            if (accessUnit.AnnexB.size() > pipeCapacity - kAvcAccessUnitIpcHeaderSize)
                return fail(__LINE__, E_INVALIDARG);
            hr = ipcWriter.Push(accessUnit.AnnexB.data(), accessUnit.AnnexB.size(),
                accessUnit.IsIdr, accessUnit.TimeHns);
            if (hr != S_OK) return fail(__LINE__, hr);
            hr = ipcPump.PumpOne();
            if (hr != S_OK) return fail(__LINE__, hr);
        }
        const auto& ipcStats = ipcPump.Stats();
        if (ipcStats.AccessUnitsSent != accessUnits.size() || ipcStats.IdrAccessUnitsSent == 0 ||
            !ipcStats.HasLastSequence || ipcStats.LastSequence != accessUnits.size() - 1 ||
            ipcStats.LastTimeHns != accessUnits.back().TimeHns)
            return fail(__LINE__, E_UNEXPECTED);
        if (capture.Blocks.empty()) return fail(__LINE__, E_UNEXPECTED);

        NcmIpv6AvcRtpReceiverConfig receiverConfig{};
        receiverConfig.LocalSenderRoute = *sender.TransportConfig();
        std::swap(receiverConfig.LocalSenderRoute.Network.SourceMac,
            receiverConfig.LocalSenderRoute.Network.DestinationMac);
        std::swap(receiverConfig.LocalSenderRoute.Network.SourceAddress,
            receiverConfig.LocalSenderRoute.Network.DestinationAddress);
        std::swap(receiverConfig.LocalSenderRoute.Network.SourcePort,
            receiverConfig.LocalSenderRoute.Network.DestinationPort);
        receiverConfig.InboundNcmLimits = capture.Limits;
        receiverConfig.PayloadType = packetizer.PayloadType;
        receiverConfig.Ssrc = packetizer.Ssrc;

        UINT frames = 0;
        size_t callbackBytes = 0;
        uint64_t lumaSum = 0;
        size_t lumaSamples = 0;
        uint64_t nonzeroFrameTimestamps = 0;
        LiveAvcDecoderConfig decoderConfig{};
        decoderConfig.Width = width;
        decoderConfig.Height = height;
        decoderConfig.FrameRateNum = 30;
        decoderConfig.FrameRateDen = 1;
        NativeSidecarAvcPlayback playback;
        hr = playback.Begin(receiverConfig, stream.StreamKey.data(), stream.StreamKey.size(),
            sessionId, decoderConfig,
            [&frames, &callbackBytes, &lumaSum, &lumaSamples, &nonzeroFrameTimestamps](const uint8_t* nv12Frame, size_t size,
                UINT frameWidth, UINT frameHeight, UINT stride, LONGLONG frameTime) -> HRESULT {
                const uint64_t expected = static_cast<uint64_t>(stride) * frameHeight * 3 / 2;
                if (!nv12Frame || frameWidth != width || frameHeight != height ||
                    stride < frameWidth || expected > size || frameTime < 0)
                    return E_INVALIDARG;
                ++frames;
                if (frameTime > 0) ++nonzeroFrameTimestamps;
                callbackBytes = size;
                const size_t yBytes = static_cast<size_t>(stride) * frameHeight;
                for (size_t offset = 0; offset < yBytes; ++offset)
                    lumaSum += nv12Frame[offset];
                lumaSamples += yBytes;
                return S_OK;
            });
        if (FAILED(hr)) return fail(__LINE__, hr);

        PlaybackTestBulkChannel channel(capture.Limits, capture.Blocks);
        while (channel.TransfersRead() < capture.Blocks.size())
        {
            hr = playback.PumpOne(channel, 1);
            if (FAILED(hr))
            {
                (void)playback.End();
                return fail(__LINE__, hr);
            }
        }
        hr = playback.End();
        if (FAILED(hr)) return fail(__LINE__, hr);
        const uint64_t meanLuma = lumaSamples ? lumaSum / lumaSamples : 0;
        if (playback.Stats().AccessUnitsReceived != accessUnits.size() ||
            playback.Stats().FramesDecoded != frames || frames == 0 || callbackBytes == 0 ||
            nonzeroFrameTimestamps == 0 || meanLuma < 40 || meanLuma > 160)
            return fail(__LINE__, E_UNEXPECTED);
        return true;
    }

    bool CALLBACK CaptureNcmNtb(const uint8_t* bytes, size_t size,
        DWORD& error, void* context)
    {
        auto* capture = static_cast<NcmWriteCapture*>(context);
        error = ERROR_SUCCESS;
        if (!capture || !bytes || size == 0) { error = ERROR_INVALID_PARAMETER; return false; }
        if (capture->Fail) { error = capture->FailureCode; return false; }
        try { capture->Blocks.emplace_back(bytes, bytes + size); }
        catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
        return true;
    }

    bool TestAvcRtpPipelineWritesIpv6UdpNcm()
    {
        const auto fail = [](int line) {
            std::fwprintf(stderr, L"AVC/RTP Sidecar media session failed at line %d.\n", line);
            return false;
        };
        // RTP clock conversion: 90 kHz RFC default plus the 24 kHz Sidecar
        // receiver clock (videoTSRate=24000).
        if (AvcRtpTimestampForHns(10000000, 90000) != 90000 ||
            AvcRtpTimestampForHns(10000000, 24000) != 24000 ||
            AvcRtpTimestampForHns(1000000, 24000) != 2400 ||
            AvcRtpTimestampForHns(5000000, 24000) != 12000 ||
            AvcRtpTimestampForHns(0, 24000) != 0 ||
            AvcRtpTimestampForHns(-1, 24000) != 0 ||
            AvcRtpTimestampForHns(10000000, 0) != 0)
            return fail(__LINE__);
        H264RtpPacketizerConfig packetizer{};
        packetizer.PayloadType = 96;
        packetizer.Ssrc = 0x12345678;
        packetizer.MaxPacketSize = 1200;
        packetizer.InitialSequence = 7;

        NcmWriteCapture capture{};
        capture.Limits.MaxSize = 4096;
        capture.Limits.Divisor = 4;
        capture.Limits.Alignment = 4;
        capture.Limits.MaxDatagrams = 8;
        capture.Limits.MaxFrame = 1514;

        UdpNwPathStreamStartResponse stream{};
        stream.Address = "fe80::1234";
        if (!ParseIpv6UnicastAddressLiteral(stream.Address, stream.AddressBytes)) return fail(__LINE__);
        stream.Port = 52000;
        stream.StreamKey.fill(0xA5);
        stream.MacAddress = std::array<uint8_t, 6>{ 0x02, 6, 7, 8, 9, 10 };
        const std::array<uint8_t, 6> localMac{ 0x02, 1, 2, 3, 4, 5 };
        const std::array<uint8_t, 16> localAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        const std::array<uint8_t, 6> observedPeerMac{ 0x02, 6, 7, 8, 9, 10 };
        NcmIpv6UdpRtpConfig transport{};
        if (FAILED(BuildSidecarMediaNcmConfig(stream, 49152, localMac,
                localAddress, observedPeerMac, capture.Limits, transport)) ||
            transport.Network.SourceMac != localMac ||
            transport.Network.DestinationMac != *stream.MacAddress ||
            transport.Network.SourceAddress != localAddress ||
            transport.Network.DestinationAddress != stream.AddressBytes ||
            transport.Network.SourcePort != 49152 ||
            transport.Network.DestinationPort != 52000 ||
            BuildSidecarMediaNcmConfig(stream, 0, localMac, localAddress,
                observedPeerMac, capture.Limits, transport) != E_INVALIDARG) return fail(__LINE__);
        const std::array<uint8_t, 6> unknownPeerMac{};
        if (FAILED(BuildSidecarMediaNcmConfig(stream, 49152, localMac,
                localAddress, unknownPeerMac, capture.Limits, transport)) ||
            transport.Network.DestinationMac != *stream.MacAddress) return fail(__LINE__);
        auto streamWithoutMac = stream;
        streamWithoutMac.MacAddress.reset();
        if (FAILED(BuildSidecarMediaNcmConfig(stream, 49152, localMac,
                localAddress, observedPeerMac, capture.Limits, transport)) ||
            FAILED(BuildSidecarMediaNcmConfig(streamWithoutMac, 49152, localMac,
                localAddress, observedPeerMac, capture.Limits, transport)) ||
            transport.Network.DestinationMac != observedPeerMac ||
            BuildSidecarMediaNcmConfig(streamWithoutMac, 49152, localMac,
                localAddress, unknownPeerMac, capture.Limits, transport) != E_INVALIDARG) return fail(__LINE__);
        auto malformedStream = stream;
        malformedStream.AddressBytes[15] ^= 1;
        if (BuildSidecarMediaNcmConfig(malformedStream, 49152, localMac,
                localAddress, observedPeerMac, capture.Limits, transport) != E_INVALIDARG) return fail(__LINE__);
        if (FAILED(BuildSidecarMediaNcmConfig(stream, 49152, localMac,
                localAddress, observedPeerMac, capture.Limits, transport))) return fail(__LINE__);

        UdpNwPathStreamStartRequest inboundStreamRequest{};
        inboundStreamRequest.StreamId = "ipad-stream-2";
        inboundStreamRequest.PeerPort = 51001;
        inboundStreamRequest.StreamFlags = 2;
        inboundStreamRequest.TrafficFlags = 0;
        inboundStreamRequest.PeerAddress = "fe80::5678";
        // An advertised endpoint MAC must agree with the NDP-observed peer.
        inboundStreamRequest.PeerMacAddress = observedPeerMac;
        inboundStreamRequest.ServiceType = "com.apple.sidecar";
        std::array<uint8_t, 16> observedPeerAddress{};
        if (!ParseIpv6UnicastAddressLiteral("fe80::5678", observedPeerAddress)) return fail(__LINE__);
        NcmIpv6UdpRtpConfig responderTransport{};
        if (FAILED(BuildSidecarMediaNcmConfigForRequest(inboundStreamRequest,
                observedPeerAddress, 52341, localMac, localAddress, observedPeerMac,
                capture.Limits, responderTransport)) ||
            responderTransport.Network.SourceAddress != localAddress ||
            responderTransport.Network.DestinationAddress != std::array<uint8_t, 16>{
                0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x56, 0x78 } ||
            responderTransport.Network.SourcePort != 52341 ||
            responderTransport.Network.DestinationPort != 51001 ||
            responderTransport.Network.DestinationMac != *inboundStreamRequest.PeerMacAddress)
            return fail(__LINE__);

        auto noEndpointRequest = inboundStreamRequest;
        noEndpointRequest.PeerAddress.reset();
        noEndpointRequest.PeerMacAddress.reset();
        if (FAILED(BuildSidecarMediaNcmConfigForRequest(noEndpointRequest,
                observedPeerAddress, 52341, localMac, localAddress, observedPeerMac,
                capture.Limits, responderTransport)) ||
            responderTransport.Network.DestinationAddress != observedPeerAddress ||
            responderTransport.Network.DestinationMac != observedPeerMac) return fail(__LINE__);
        if (FAILED(BuildSidecarMediaNcmConfigForRequest(inboundStreamRequest,
                observedPeerAddress, 52341, localMac, localAddress, observedPeerMac,
                capture.Limits, responderTransport))) return fail(__LINE__);

        NcmWriteCapture responderCapture{};
        responderCapture.Limits = capture.Limits;
        std::array<uint8_t, 32> responderKey{};
        responderKey.fill(0xD4);
        NativeSidecarAvcNcmSession responderMediaSession;
        if (FAILED(responderMediaSession.InitializeAsResponderFromCallerSuppliedSessionUuid(inboundStreamRequest,
                responderKey, "00112233-4455-6677-8899-aabbccddeeff", packetizer, 12,
                52341, localMac, localAddress, observedPeerAddress, observedPeerMac,
                responderCapture.Limits, 77, CaptureNcmNtb, &responderCapture)) ||
            !responderMediaSession.IsReady() ||
            responderMediaSession.TransportConfig()->Network.DestinationAddress !=
                responderTransport.Network.DestinationAddress ||
            responderMediaSession.TransportConfig()->Network.DestinationPort != 51001)
            return fail(__LINE__);

        NativeUdpNwPathStreamStartReport streamStart{};
        streamStart.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
        streamStart.Request.Xid = 7;
        streamStart.ResponseParseResult = S_OK;
        streamStart.Response = stream;
        constexpr char mediaSessionUuid[] = "00112233-4455-6677-8899-aabbccddeeff";
        NativeSidecarAvcNcmSession mediaSession;
        if (mediaSession.InitializeFromCallerSuppliedSessionUuid(streamStart, "not-a-session-uuid", packetizer, 12,
                49152, localMac, localAddress, observedPeerMac, capture.Limits,
                0xFFFE, CaptureNcmNtb, &capture) != E_INVALIDARG || mediaSession.IsReady() ||
            FAILED(mediaSession.InitializeFromCallerSuppliedSessionUuid(streamStart, mediaSessionUuid,
                packetizer, 12, 49152, localMac, localAddress, observedPeerMac,
                capture.Limits, 0xFFFE, CaptureNcmNtb, &capture)) || !mediaSession.IsReady() ||
            !mediaSession.TransportConfig() ||
            mediaSession.TransportConfig()->Network.SourceMac != transport.Network.SourceMac ||
            mediaSession.TransportConfig()->Network.DestinationMac != transport.Network.DestinationMac ||
            mediaSession.TransportConfig()->Network.SourceAddress != transport.Network.SourceAddress ||
            mediaSession.TransportConfig()->Network.DestinationAddress != transport.Network.DestinationAddress ||
            mediaSession.TransportConfig()->Network.SourcePort != transport.Network.SourcePort ||
            mediaSession.TransportConfig()->Network.DestinationPort != transport.Network.DestinationPort)
            return fail(__LINE__);

        constexpr uint8_t accessUnit[] = {
            0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1F, 0xAA,
            0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            0, 0, 0, 1, 0x65, 0x01, 0x02, 0x03, 0x04,
        };
        if (FAILED(responderMediaSession.SendAccessUnit(accessUnit, sizeof(accessUnit), 0)) ||
            responderCapture.Blocks.size() != 3 || responderMediaSession.PacketsWritten() != 3)
            return fail(__LINE__);
        NcmNtb16DecodedBlock responderBlock{};
        Ipv6UdpEthernetPacket responderPacket{};
        const std::array<uint8_t, 16> expectedIpadAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x56, 0x78 };
        if (!DecodeNcmNtb16(responderCapture.Blocks.front().data(),
                responderCapture.Blocks.front().size(), responderCapture.Limits, false,
                responderBlock) || responderBlock.Frames.size() != 1 ||
            !ParseIpv6UdpEthernetFrame(responderBlock.Frames.front().data(),
                responderBlock.Frames.front().size(), responderPacket) ||
            responderPacket.SourceAddress != localAddress ||
            responderPacket.DestinationAddress != expectedIpadAddress ||
            responderPacket.SourcePort != 52341 || responderPacket.DestinationPort != 51001)
            return fail(__LINE__);
        if (FAILED(mediaSession.SendAccessUnit(accessUnit, sizeof(accessUnit), 0)) ||
            capture.Blocks.size() != 3 || mediaSession.PacketsWritten() != 3 ||
            mediaSession.NextNtbSequence() != 1 || mediaSession.Failed()) return fail(__LINE__);

        NcmWriteCapture failedMediaCapture{};
        failedMediaCapture.Fail = true;
        failedMediaCapture.FailureCode = ERROR_WRITE_FAULT;
        NativeSidecarAvcNcmSession failedMediaSession;
        if (FAILED(failedMediaSession.InitializeFromCallerSuppliedSessionUuid(streamStart,
                "00112233-4455-6677-8899-aabbccddeeff", packetizer, 12,
                49152, localMac, localAddress, observedPeerMac, capture.Limits,
                42, CaptureNcmNtb, &failedMediaCapture)) ||
            failedMediaSession.SendAccessUnit(accessUnit, sizeof(accessUnit), 0) !=
                HRESULT_FROM_WIN32(ERROR_WRITE_FAULT) ||
            !failedMediaSession.Failed() ||
            failedMediaSession.LastWriteError() != ERROR_WRITE_FAULT ||
            failedMediaSession.NextNtbSequence() != 42 ||
            failedMediaSession.PacketsWritten() != 0) return fail(__LINE__);

        uint16_t expectedSequence = 0xFFFE;
        for (const auto& bytes : capture.Blocks)
        {
            NcmNtb16DecodedBlock block{};
            if (!DecodeNcmNtb16(bytes.data(), bytes.size(), capture.Limits, false, block) ||
                block.Sequence != expectedSequence++ || block.Frames.size() != 1) return fail(__LINE__);
            Ipv6UdpEthernetPacket packet{};
            if (!ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), packet) ||
                packet.SourceAddress != transport.Network.SourceAddress ||
                packet.DestinationAddress != transport.Network.DestinationAddress ||
                packet.SourcePort != transport.Network.SourcePort ||
                packet.DestinationPort != transport.Network.DestinationPort ||
                packet.Payload.size() < 12 || packet.Payload[0] != 0x80 ||
                (packet.Payload[1] & 0x7F) != packetizer.PayloadType) return fail(__LINE__);
        }

        // Exercise the complete in-memory media wire contract: outbound RTP
        // is encrypted, wrapped as IPv6/UDP Ethernet + NCM16, then accepted
        // by the receive-side route/decrypt/depacketize path. This is a local
        // codec regression only; the synthetic UUID does not establish a
        // Sidecar admission or claim live-device interoperability.
        NcmIpv6AvcRtpReceiverConfig receiverConfig{};
        receiverConfig.LocalSenderRoute = transport;
        std::swap(receiverConfig.LocalSenderRoute.Network.SourceMac,
            receiverConfig.LocalSenderRoute.Network.DestinationMac);
        std::swap(receiverConfig.LocalSenderRoute.Network.SourceAddress,
            receiverConfig.LocalSenderRoute.Network.DestinationAddress);
        std::swap(receiverConfig.LocalSenderRoute.Network.SourcePort,
            receiverConfig.LocalSenderRoute.Network.DestinationPort);
        receiverConfig.InboundNcmLimits = capture.Limits;
        receiverConfig.PayloadType = packetizer.PayloadType;
        receiverConfig.Ssrc = packetizer.Ssrc;
        NcmIpv6AvcRtpReceiver receiver(receiverConfig);
        SidecarSessionId mediaSessionId{};
        if (FAILED(ParseSidecarSessionId(mediaSessionUuid, mediaSessionId)) ||
            FAILED(receiver.InitializeForSidecarSession(
                stream.StreamKey.data(), stream.StreamKey.size(), mediaSessionId)))
            return fail(__LINE__);

        std::vector<NcmIpv6AvcAccessUnit> recoveredAccessUnits;
        std::vector<NcmIpv6AvcAccessUnit> completed;
        for (const auto& bytes : capture.Blocks)
        {
            if (FAILED(receiver.FeedUsbTransfer(bytes.data(), bytes.size(), false, completed)))
                return fail(__LINE__);
            recoveredAccessUnits.insert(recoveredAccessUnits.end(),
                std::make_move_iterator(completed.begin()),
                std::make_move_iterator(completed.end()));
        }
        if (recoveredAccessUnits.size() != 1 ||
            recoveredAccessUnits.front().AnnexB.size() != sizeof(accessUnit) ||
            !std::equal(recoveredAccessUnits.front().AnnexB.begin(),
                recoveredAccessUnits.front().AnnexB.end(), std::begin(accessUnit)) ||
            receiver.Stats().EthernetFramesAccepted != capture.Blocks.size() ||
            receiver.Stats().AccessUnitsCompleted != 1)
            return fail(__LINE__);

        NcmIpv6AvcRtpReceiverConfig wrongRouteConfig = receiverConfig;
        ++wrongRouteConfig.LocalSenderRoute.Network.DestinationPort;
        NcmIpv6AvcRtpReceiver wrongRouteReceiver(wrongRouteConfig);
        if (FAILED(wrongRouteReceiver.InitializeForSidecarSession(
                stream.StreamKey.data(), stream.StreamKey.size(), mediaSessionId)) ||
            FAILED(wrongRouteReceiver.FeedUsbTransfer(capture.Blocks.front().data(),
                capture.Blocks.front().size(), false, completed)) ||
            !completed.empty() || wrongRouteReceiver.Stats().MediaPacketsRejected != 1 ||
            wrongRouteReceiver.Stats().EthernetFramesAccepted != 0)
            return fail(__LINE__);

        NcmWriteCapture failedCapture{};
        failedCapture.Fail = true;
        failedCapture.FailureCode = ERROR_WRITE_FAULT;
        NcmIpv6UdpRtpNtbSink failedSink(transport, 42, CaptureNcmNtb, &failedCapture);
        H264RtpPacket packet{};
        packet.Bytes = { 0x80, 96, 0, 7, 0, 0, 0, 0, 0, 0, 0, 1, 0x65 };
        const HRESULT failedWrite = NcmIpv6UdpRtpNtbSink::WriteEncryptedPacket(
            packet.Bytes.data(), packet.Bytes.size(), packet, &failedSink);
        return failedWrite == HRESULT_FROM_WIN32(ERROR_WRITE_FAULT) &&
            failedSink.Failed() && failedSink.LastWriteError() == ERROR_WRITE_FAULT &&
            failedSink.NextNtbSequence() == 42 && failedSink.PacketsWritten() == 0 &&
            NcmIpv6UdpRtpNtbSink::WriteEncryptedPacket(packet.Bytes.data(),
                packet.Bytes.size(), packet, &failedSink) == E_INVALIDARG;
    }

    bool TestAvcRtpPipelineStopsAfterSinkFailure()
    {
        H264RtpPacketizerConfig config{};
        config.PayloadType = 96;
        config.Ssrc = 1;
        config.MaxPacketSize = 1200;
        std::array<uint8_t, 32> streamKey{};
        SidecarSessionId sessionId{};
        sessionId[0] = 1;
        CallerSuppliedSidecarSessionId callerSessionId{};
        if (FAILED(CallerSuppliedSidecarSessionId::FromBytes(sessionId, callerSessionId)))
            return false;
        AvcRtpPipeline pipeline(config, 12);
        if (FAILED(pipeline.InitializeWithCallerSuppliedSessionId(
                streamKey.data(), streamKey.size(), callerSessionId,
                RejectEncryptedRtpSink, nullptr)))
        {
            return false;
        }
        constexpr uint8_t accessUnit[] = { 0, 0, 1, 0x65, 1, 2, 3 };
        return pipeline.SendAccessUnit(accessUnit, sizeof(accessUnit), 0) == E_ABORT &&
            pipeline.SendAccessUnit(accessUnit, sizeof(accessUnit), 333333) == E_UNEXPECTED &&
            pipeline.Stats().AccessUnitsAccepted == 0 &&
            pipeline.Stats().PacketsAcceptedBySink == 0;
    }

    bool TestAvcRtpPipelineStopsAfterSinkDecline()
    {
        H264RtpPacketizerConfig config{};
        config.PayloadType = 96;
        config.Ssrc = 1;
        config.MaxPacketSize = 15; // force the access unit into multiple RTP packets
        std::array<uint8_t, 32> streamKey{};
        SidecarSessionId sessionId{};
        sessionId[0] = 1;
        CallerSuppliedSidecarSessionId callerSessionId{};
        if (FAILED(CallerSuppliedSidecarSessionId::FromBytes(sessionId, callerSessionId)))
            return false;
        DeclinedRtpSinkCapture capture{};
        AvcRtpPipeline pipeline(config, 12);
        if (FAILED(pipeline.InitializeWithCallerSuppliedSessionId(
                streamKey.data(), streamKey.size(), callerSessionId,
                DeclineEncryptedRtpSink, &capture)))
            return false;

        constexpr uint8_t accessUnit[] = { 0, 0, 1, 0x65, 1, 2, 3, 4, 5, 6 };
        return pipeline.SendAccessUnit(accessUnit, sizeof(accessUnit), 0) == E_ABORT &&
            capture.Calls == 1 && pipeline.Failed() &&
            pipeline.SendAccessUnit(accessUnit, sizeof(accessUnit), 333333) == E_UNEXPECTED &&
            pipeline.Stats().AccessUnitsAccepted == 0 &&
            pipeline.Stats().PacketsAcceptedBySink == 0;
    }

    // RTCP sender report: the receiver anchors the RTP timestamp to wall
    // clock from this packet, so verify the composed SRTCP datagram on the
    // wire (RTCP port, NCM sequence, SRTCP index) and the decrypted SR body.
    bool TestAvcRtcpSenderReport()
    {
        const auto fail = [](int line) {
            std::fwprintf(stderr,
                L"RTCP sender report regression failed at line %d.\n", line);
            return false;
        };

        H264RtpPacketizerConfig packetizer{};
        packetizer.PayloadType = 96;
        packetizer.Ssrc = 0x43A9E66B;
        packetizer.MaxPacketSize = 1200;
        packetizer.InitialSequence = 100;
        // Match the live device path: standard-label cipher key plus the
        // suite-7 HMAC-SHA1 auth tag (the iPad drops untagged SRTCP).
        packetizer.SrtpCipherKeyLabel = 0x00;
        packetizer.SrtpAuthTagLength = 10;
        packetizer.SrtpAuthKeyLabel = 0x01;

        NcmWriteCapture capture{};
        capture.Limits.MaxSize = 4096;
        capture.Limits.Divisor = 4;
        capture.Limits.Alignment = 4;
        capture.Limits.MaxDatagrams = 8;
        capture.Limits.MaxFrame = 1514;

        UdpNwPathStreamStartResponse stream{};
        stream.Address = "fe80::1234";
        if (!ParseIpv6UnicastAddressLiteral(stream.Address, stream.AddressBytes))
            return fail(__LINE__);
        stream.Port = 52000;
        stream.StreamKey.fill(0x5A);
        stream.MacAddress = std::array<uint8_t, 6>{ 0x02, 6, 7, 8, 9, 10 };
        const std::array<uint8_t, 6> localMac{ 0x02, 1, 2, 3, 4, 5 };
        const std::array<uint8_t, 16> localAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        const std::array<uint8_t, 6> observedPeerMac{ 0x02, 6, 7, 8, 9, 10 };

        NativeUdpNwPathStreamStartReport streamStart{};
        streamStart.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
        streamStart.Request.Xid = 9;
        streamStart.ResponseParseResult = S_OK;
        streamStart.Response = stream;
        constexpr char mediaSessionUuid[] = "00112233-4455-6677-8899-aabbccddeeff";

        NativeSidecarAvcNcmSession uninitialized;
        if (uninitialized.SendRtcpSenderReport(0, 0, 0) != E_UNEXPECTED)
            return fail(__LINE__);

        NativeSidecarAvcNcmSession session;
        if (FAILED(session.InitializeFromCallerSuppliedSessionUuid(streamStart,
                mediaSessionUuid, packetizer, 12, 49152, localMac, localAddress,
                observedPeerMac, capture.Limits, 0xFFFE, CaptureNcmNtb, &capture)) ||
            !session.IsReady())
            return fail(__LINE__);

        constexpr uint8_t accessUnit[] = {
            0, 0, 0, 1, 0x67, 0x64, 0x00, 0x1F, 0xAA,
            0, 0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            0, 0, 0, 1, 0x65, 0x01, 0x02, 0x03, 0x04,
        };
        if (FAILED(session.SendAccessUnit(accessUnit, sizeof(accessUnit), 1000000)) ||
            session.PacketsWritten() != 3 || session.RtcpPacketsWritten() != 0)
            return fail(__LINE__);
        const AvcRtpPipelineStats* stats = session.Stats();
        if (!stats || stats->PacketsAcceptedBySink != 3 ||
            stats->PayloadOctetsAcceptedBySink == 0 ||
            stats->PayloadOctetsAcceptedBySink >= sizeof(accessUnit))
            return fail(__LINE__);

        constexpr uint32_t rtpTimestamp = 0x11223344u;
        if (FAILED(session.SendRtcpSenderReport(rtpTimestamp,
                static_cast<uint32_t>(stats->PacketsAcceptedBySink),
                static_cast<uint32_t>(stats->PayloadOctetsAcceptedBySink))))
            return fail(__LINE__);
        // RTCP rides the same NCM sequence space but is not an RTP packet.
        if (session.PacketsWritten() != 3 || session.RtcpPacketsWritten() != 1 ||
            session.NextSrtcpIndex() != 1 || capture.Blocks.size() != 4 ||
            session.NextNtbSequence() != 0x0002)
            return fail(__LINE__);

        NcmNtb16DecodedBlock block{};
        Ipv6UdpEthernetPacket packet{};
        if (!DecodeNcmNtb16(capture.Blocks.back().data(), capture.Blocks.back().size(),
                capture.Limits, false, block) || block.Sequence != 0x0001 ||
            block.Frames.size() != 1 ||
            !ParseIpv6UdpEthernetFrame(block.Frames.front().data(),
                block.Frames.front().size(), packet) ||
            packet.SourcePort != 49152 || packet.DestinationPort != 52000 ||
            packet.DestinationAddress != stream.AddressBytes ||
            // SR 28 + E-bit/index 4 + HMAC-SHA1-80 tag 10.
            packet.Payload.size() != 42 ||
            (packet.Payload[packet.Payload.size() - 14] & 0x80) == 0)
            return fail(__LINE__);

        SidecarSessionId sessionId{};
        SidecarMediaKey mediaKey{};
        Suite5SessionKey key{};
        Suite5SessionSalt salt{};
        Suite5AuthKey authKey{};
        if (FAILED(ParseSidecarSessionId(mediaSessionUuid, sessionId)) ||
            FAILED(BuildSidecarMediaKey(stream.StreamKey.data(), stream.StreamKey.size(),
                sessionId, mediaKey)) ||
            // The live device keys SRTCP with cipher label 3, salt label 5
            // and auth label 4 (captured iPad receiver reports).
            FAILED(DeriveSuite5SessionMaterial(mediaKey.data(), mediaKey.size(),
                key, salt, 3, 5)) ||
            FAILED(DeriveSuite5AuthKey(mediaKey.data(), mediaKey.size(), 4, authKey)))
            return fail(__LINE__);
        Suite5RtpCipher verifier;
        if (FAILED(verifier.Initialize(key, salt)) ||
            FAILED(verifier.EnableAuthentication(authKey, packetizer.SrtpAuthTagLength)))
            return fail(__LINE__);

        // The receiver authenticates first, then strips the tag and decrypts.
        std::vector<uint8_t> srtcpDatagram = packet.Payload;
        if (FAILED(verifier.VerifyAndStripSrtcpAuthTag(srtcpDatagram)) ||
            srtcpDatagram.size() != 32)
            return fail(__LINE__);

        std::vector<uint8_t> clearReport;
        uint32_t srtcpIndex = 0xFFFFFFFFu;
        bool srtcpEncrypted = false;
        if (FAILED(verifier.DecryptSrtcpPacket(srtcpDatagram.data(),
                srtcpDatagram.size(), clearReport, srtcpIndex, srtcpEncrypted)) ||
            !srtcpEncrypted || srtcpIndex != 0 || clearReport.size() != 28)
            return fail(__LINE__);
        const auto readBigEndian32 = [](const std::vector<uint8_t>& bytes, size_t offset)
        {
            return (static_cast<uint32_t>(bytes[offset]) << 24) |
                (static_cast<uint32_t>(bytes[offset + 1]) << 16) |
                (static_cast<uint32_t>(bytes[offset + 2]) << 8) |
                static_cast<uint32_t>(bytes[offset + 3]);
        };
        if (clearReport[0] != 0x80 || clearReport[1] != 200 ||
            clearReport[2] != 0 || clearReport[3] != 6 ||
            readBigEndian32(clearReport, 4) != packetizer.Ssrc ||
            readBigEndian32(clearReport, 16) != rtpTimestamp ||
            readBigEndian32(clearReport, 20) != stats->PacketsAcceptedBySink ||
            readBigEndian32(clearReport, 24) != stats->PayloadOctetsAcceptedBySink)
        {
            std::fwprintf(stderr,
                L"SR body v=%02x pt=%u len=%u word ssrc=%08x rtp=%08x pkts=%u octets=%u (expected ssrc=%08x rtp=%08x pkts=%llu octets=%llu)\n",
                clearReport[0], clearReport[1], readBigEndian32(clearReport, 2),
                readBigEndian32(clearReport, 4), readBigEndian32(clearReport, 16),
                readBigEndian32(clearReport, 20), readBigEndian32(clearReport, 24),
                packetizer.Ssrc, rtpTimestamp,
                static_cast<unsigned long long>(stats->PacketsAcceptedBySink),
                static_cast<unsigned long long>(stats->PayloadOctetsAcceptedBySink));
            return fail(__LINE__);
        }
        // The report's NTP time is sampled inside the call, so it must match
        // the wall clock closely. This catches epoch and unit mistakes (a
        // FILETIME value converted with the Unix->NTP offset, for example).
        FILETIME nowFileTime{};
        ::GetSystemTimePreciseAsFileTime(&nowFileTime);
        const uint64_t nowTicks =
            (static_cast<uint64_t>(nowFileTime.dwHighDateTime) << 32) |
            static_cast<uint64_t>(nowFileTime.dwLowDateTime);
        const uint64_t nowNtpSeconds =
            nowTicks / 10000000ull - 11644473600ull + 2208988800ull;
        const uint32_t reportNtpSeconds = readBigEndian32(clearReport, 8);
        const uint32_t expectedNtpSeconds = static_cast<uint32_t>(nowNtpSeconds);
        const uint32_t ntpDelta = reportNtpSeconds > expectedNtpSeconds
            ? reportNtpSeconds - expectedNtpSeconds
            : expectedNtpSeconds - reportNtpSeconds;
        if (ntpDelta > 60u)
        {
            std::fwprintf(stderr,
                L"SR NTP seconds %u is not near the local clock %u.\n",
                reportNtpSeconds, expectedNtpSeconds);
            return fail(__LINE__);
        }

        // The SRTCP index is a separate counter and advances per report.
        if (FAILED(session.SendRtcpSenderReport(rtpTimestamp + 90000u,
                static_cast<uint32_t>(session.PacketsWritten()), 4096)) ||
            session.RtcpPacketsWritten() != 2 || session.NextSrtcpIndex() != 2 ||
            session.PacketsWritten() != 3)
            return fail(__LINE__);
        if (!DecodeNcmNtb16(capture.Blocks.back().data(), capture.Blocks.back().size(),
                capture.Limits, false, block) || block.Sequence != 0x0002 ||
            !ParseIpv6UdpEthernetFrame(block.Frames.front().data(),
                block.Frames.front().size(), packet) ||
            packet.DestinationPort != 52000 || packet.Payload.size() != 42)
            return fail(__LINE__);
        srtcpDatagram = packet.Payload;
        if (FAILED(verifier.VerifyAndStripSrtcpAuthTag(srtcpDatagram)) ||
            FAILED(verifier.DecryptSrtcpPacket(srtcpDatagram.data(),
                srtcpDatagram.size(), clearReport, srtcpIndex, srtcpEncrypted)) ||
            srtcpIndex != 1 || !srtcpEncrypted ||
            readBigEndian32(clearReport, 16) != rtpTimestamp + 90000u ||
            readBigEndian32(clearReport, 24) != 4096u)
            return fail(__LINE__);

        // A receiver that sees a corrupted SRTCP tag must reject the report.
        std::vector<uint8_t> tamperedReport = packet.Payload;
        tamperedReport.back() ^= 0x01;
        if (SUCCEEDED(verifier.VerifyAndStripSrtcpAuthTag(tamperedReport)) ||
            tamperedReport.size() != 42)
            return fail(__LINE__);

        // Invalid RTCP datagrams are rejected without poisoning the shared
        // RTP/RTCP NTB sequence state.
        NcmIpv6UdpRtpNtbSink edgeSink(*session.TransportConfig(), 5,
            CaptureNcmNtb, &capture);
        const uint8_t shortRtcp[8]{};
        if (edgeSink.WriteRtcpDatagram(nullptr, 28) ||
            edgeSink.WriteRtcpDatagram(shortRtcp, 4) || edgeSink.Failed() ||
            edgeSink.NextNtbSequence() != 5 || edgeSink.RtcpPacketsWritten() != 0)
            return fail(__LINE__);

        return true;
    }

    bool TestNativeSidecarLiveSenderRequiresReadySession()
    {
        NativeSidecarAvcNcmSession uninitializedSession;
        NativeSidecarLiveAvcSender sender(uninitializedSession, 2, 1024);
        const LiveAvcConfig config{};
        constexpr uint8_t nv12[] = { 0, 0, 0, 0, 0, 0 };
        return sender.Begin(config) == E_UNEXPECTED &&
            sender.EncodeNv12(nv12, sizeof(nv12), 0) == MF_E_NOT_INITIALIZED &&
            sender.WorkerResult() == S_OK &&
            SUCCEEDED(sender.End()) && sender.QueueStats().closed;
    }

    bool TestNativeSidecarLiveSenderQueuedMedia()
    {
        NcmWriteCapture capture{};
        capture.Limits.MaxSize = 4096;
        capture.Limits.Divisor = 4;
        capture.Limits.Alignment = 4;
        capture.Limits.MaxDatagrams = 8;
        capture.Limits.MaxFrame = 1514;

        NativeUdpNwPathStreamStartReport start{};
        start.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
        start.Request.Xid = 1;
        start.ResponseParseResult = S_OK;
        start.Response.Address = "fe80::1234";
        if (!ParseIpv6UnicastAddressLiteral(start.Response.Address, start.Response.AddressBytes)) return false;
        start.Response.Port = 52000;
        start.Response.StreamKey.fill(0xA5);
        start.Response.MacAddress = std::array<uint8_t, 6>{ 2, 6, 7, 8, 9, 10 };

        H264RtpPacketizerConfig packetizer{};
        packetizer.PayloadType = 96;
        packetizer.Ssrc = 0x12345678;
        packetizer.MaxPacketSize = 1200;
        const std::array<uint8_t, 6> localMac{ 2, 1, 2, 3, 4, 5 };
        const std::array<uint8_t, 16> localAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 2, 1, 2, 3, 4, 5, 6, 7 };
        const std::array<uint8_t, 6> observedPeerMac{ 2, 6, 7, 8, 9, 10 };

        NativeSidecarAvcNcmSession media;
        if (FAILED(media.InitializeFromCallerSuppliedSessionUuid(start, "00112233-4455-6677-8899-aabbccddeeff",
                packetizer, 12, 49152, localMac, localAddress, observedPeerMac,
                capture.Limits, 0xFFFE, CaptureNcmNtb, &capture))) return false;

        NativeSidecarLiveAvcSender sender(media, 2, 1024);
        constexpr uint8_t accessUnit[] = {
            0, 0, 0, 1, 0x67, 0x64, 0, 0x1F, 0xAA,
            0, 0, 1, 0x68, 0xEE, 0x3C, 0x80,
            0, 0, 1, 0x65, 1, 2, 3, 4,
        };
        HRESULT senderHr = sender.Start();
        if (FAILED(senderHr)) { wprintf(L"native queued sender start: 0x%08lX\n", static_cast<unsigned long>(senderHr)); return false; }
        senderHr = sender.QueueAccessUnit(accessUnit, sizeof(accessUnit), true, 0);
        if (FAILED(senderHr)) { wprintf(L"native queued access unit: 0x%08lX\n", static_cast<unsigned long>(senderHr)); return false; }
        senderHr = sender.End();
        if (FAILED(senderHr)) { wprintf(L"native queued sender end: 0x%08lX worker=0x%08lX mediaFailed=%u\n",
            static_cast<unsigned long>(senderHr), static_cast<unsigned long>(sender.WorkerResult()), media.Failed()); return false; }

        if (!sender.QueueStats().closed || sender.QueueStats().acceptedFrames != 1 ||
            sender.QueueStats().droppedFrames != 0 || capture.Blocks.size() != 3 ||
            media.PacketsWritten() != 3 || media.NextNtbSequence() != 1 || media.Failed())
        { wprintf(L"native queued sender counts: closed=%u accepted=%llu dropped=%llu blocks=%llu packets=%llu seq=%u failed=%u\n",
            sender.QueueStats().closed, static_cast<unsigned long long>(sender.QueueStats().acceptedFrames),
            static_cast<unsigned long long>(sender.QueueStats().droppedFrames),
            static_cast<unsigned long long>(capture.Blocks.size()),
            static_cast<unsigned long long>(media.PacketsWritten()), media.NextNtbSequence(), media.Failed()); return false; }

        uint16_t expectedSequence = 0xFFFE;
        for (const auto& blockBytes : capture.Blocks)
        {
            NcmNtb16DecodedBlock block{};
            if (!DecodeNcmNtb16(blockBytes.data(), blockBytes.size(), capture.Limits, false, block) ||
                block.Sequence != expectedSequence++ || block.Frames.size() != 1)
            { wprintf(L"native queued sender NCM decode failed\n"); return false; }
            Ipv6UdpEthernetPacket packet{};
            if (!ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), packet) ||
                packet.SourcePort != 49152 || packet.DestinationPort != 52000 ||
                packet.Payload.size() < 13 || packet.Payload[0] != 0x80 ||
                (packet.Payload[1] & 0x7F) != packetizer.PayloadType)
            { wprintf(L"native queued sender IP/RTP parse failed\n"); return false; }
        }
        return true;
    }

    int RunNativeDesktopToNcm(long seconds, long fps, bool syntheticPattern = false)
    {
        if (seconds < 1 || seconds > 30 || fps < 1 || fps > 60) return 2;
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (FAILED(hr))
        {
            wprintf(L"CoInitializeEx failed: 0x%08lX\n", static_cast<unsigned long>(hr));
            return 1;
        }
        struct CoApartmentGuard final { ~CoApartmentGuard() { CoUninitialize(); } } coGuard;

        int result = 1;
        std::wstring target;
        for (DWORD index = 0; !syntheticPattern; ++index)
        {
            DISPLAY_DEVICEW display{};
            display.cb = sizeof(display);
            if (!EnumDisplayDevicesW(nullptr, index, &display, 0)) break;
            if (wcsstr(display.DeviceString, L"OpenSidecar") &&
                (display.StateFlags & DISPLAY_DEVICE_ATTACHED_TO_DESKTOP) &&
                !(display.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE))
            {
                if (!target.empty())
                {
                    wprintf(L"Multiple OpenSidecar outputs; refusing ambiguous capture.\n");
                    return 1;
                }
                target = display.DeviceName;
            }
        }
        if (!syntheticPattern && target.empty())
        {
            wprintf(L"No attached secondary OpenSidecar display is available.\n");
            return 1;
        }

        ComPtr<IDXGIFactory1> factory;
        ComPtr<IDXGIAdapter1> adapter;
        ComPtr<IDXGIOutput> output;
        if (!syntheticPattern)
        {
            hr = CreateDXGIFactory1(IID_PPV_ARGS(&factory));
            if (FAILED(hr)) { wprintf(L"CreateDXGIFactory1 failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
            for (UINT a = 0; !output; ++a)
            {
                ComPtr<IDXGIAdapter1> candidateAdapter;
                hr = factory->EnumAdapters1(a, &candidateAdapter);
                if (hr == DXGI_ERROR_NOT_FOUND) break;
                if (FAILED(hr)) { wprintf(L"EnumAdapters1 failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
                for (UINT o = 0;; ++o)
                {
                    ComPtr<IDXGIOutput> candidateOutput;
                    hr = candidateAdapter->EnumOutputs(o, &candidateOutput);
                    if (hr == DXGI_ERROR_NOT_FOUND) break;
                    if (FAILED(hr)) { wprintf(L"EnumOutputs failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
                    DXGI_OUTPUT_DESC desc{};
                    hr = candidateOutput->GetDesc(&desc);
                    if (FAILED(hr)) { wprintf(L"IDXGIOutput::GetDesc failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
                    if (target == desc.DeviceName)
                    {
                        adapter = candidateAdapter;
                        output = candidateOutput;
                        if (desc.Rotation != DXGI_MODE_ROTATION_IDENTITY)
                        {
                            wprintf(L"Rotated OpenSidecar output is not supported by this capture path.\n");
                            return 1;
                        }
                        break;
                    }
                }
            }
            if (!output)
            {
                wprintf(L"OpenSidecar display is not present in DXGI outputs.\n");
                return 1;
            }
        }

        ComPtr<ID3D11Device> device;
        ComPtr<ID3D11DeviceContext> context;
        hr = D3D11CreateDevice(adapter.Get(), syntheticPattern ? D3D_DRIVER_TYPE_HARDWARE : D3D_DRIVER_TYPE_UNKNOWN, nullptr,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            nullptr, 0, D3D11_SDK_VERSION, &device, nullptr, &context);
        if (FAILED(hr)) { wprintf(L"D3D11CreateDevice failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
        ComPtr<IDXGIOutputDuplication> duplication;
        DXGI_OUTDUPL_DESC duplicationDesc{};
        if (!syntheticPattern)
        {
            ComPtr<IDXGIOutput1> output1;
            hr = output.As(&output1);
            if (FAILED(hr)) { wprintf(L"Query IDXGIOutput1 failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
            hr = output1->DuplicateOutput(device.Get(), &duplication);
            if (FAILED(hr)) { wprintf(L"DuplicateOutput failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }
            duplication->GetDesc(&duplicationDesc);
        }

        LiveAvcConfig config{};
        config.Width = syntheticPattern ? 640 : duplicationDesc.ModeDesc.Width;
        config.Height = syntheticPattern ? 360 : duplicationDesc.ModeDesc.Height;
        config.FrameRateNum = static_cast<UINT>(fps);
        config.KeyFrameSpacing = static_cast<UINT>(fps);

        NcmNtb16Limits ncm{};
        ncm.MaxSize = 16384;
        ncm.Divisor = 4;
        ncm.Remainder = 0;
        ncm.Alignment = 4;
        ncm.MaxDatagrams = 16;
        ncm.MaxFrame = 1514;
        NcmWriteCapture capture{};
        capture.Limits = ncm;
        NativeUdpNwPathStreamStartReport syntheticStart{};
        syntheticStart.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
        syntheticStart.Request.Xid = 1;
        syntheticStart.ResponseParseResult = S_OK;
        syntheticStart.Response.Address = "fe80::2";
        if (!ParseIpv6UnicastAddressLiteral(syntheticStart.Response.Address,
                syntheticStart.Response.AddressBytes))
        { wprintf(L"Invalid synthetic Sidecar address.\n"); return 1; }
        syntheticStart.Response.Port = 60000;
        for (size_t i = 0; i < syntheticStart.Response.StreamKey.size(); ++i)
            syntheticStart.Response.StreamKey[i] = static_cast<uint8_t>(i);
        syntheticStart.Response.MacAddress = std::array<uint8_t, 6>{ 2, 0, 0, 0, 0, 2 };
        const std::array<uint8_t, 6> localMac{ 2, 0, 0, 0, 0, 1 };
        const std::array<uint8_t, 16> localAddress{
            0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
        const std::array<uint8_t, 6> peerMac{ 2, 0, 0, 0, 0, 2 };
        H264RtpPacketizerConfig packetizer{};
        packetizer.PayloadType = 96;
        packetizer.Ssrc = 0x4F534331;
        packetizer.MaxPacketSize = 1200;
        NativeSidecarAvcNcmSession media;
        hr = media.InitializeFromCallerSuppliedSessionUuid(syntheticStart, "00010203-0405-0607-0809-0a0b0c0d0e0f",
            packetizer, 12, 49152, localMac, localAddress, peerMac, ncm,
            0xFFFE, CaptureNcmNtb, &capture);
        if (FAILED(hr)) { wprintf(L"Synthetic Sidecar media setup failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }

        NativeSidecarLiveAvcSender sender(media);
        hr = sender.Begin(config, device.Get());
        if (FAILED(hr)) { wprintf(L"Native AVC sender start failed: 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }

        UINT updates = 0;
        UINT repeats = 0;
        ComPtr<ID3D11Texture2D> lastTexture;
        ComPtr<ID3D11RenderTargetView> patternTarget;
        if (syntheticPattern)
        {
            D3D11_TEXTURE2D_DESC textureDesc{};
            textureDesc.Width = config.Width;
            textureDesc.Height = config.Height;
            textureDesc.MipLevels = 1;
            textureDesc.ArraySize = 1;
            textureDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            textureDesc.SampleDesc.Count = 1;
            textureDesc.Usage = D3D11_USAGE_DEFAULT;
            textureDesc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
            ComPtr<ID3D11Texture2D> patternTexture;
            hr = device->CreateTexture2D(&textureDesc, nullptr, &patternTexture);
            if (SUCCEEDED(hr)) hr = device->CreateRenderTargetView(patternTexture.Get(), nullptr, &patternTarget);
            if (FAILED(hr))
            {
                sender.End();
                wprintf(L"Synthetic BGRA texture setup failed: 0x%08lX\n", static_cast<unsigned long>(hr));
                return 1;
            }
            lastTexture = std::move(patternTexture);
        }
        const auto startTime = std::chrono::steady_clock::now();
        const auto frameDuration = std::chrono::nanoseconds(1000000000ll / fps);
        const long frameCount = seconds * fps;
        for (long frame = 0; frame < frameCount; ++frame)
        {
            std::this_thread::sleep_until(startTime + frameDuration * frame);
            if (syntheticPattern)
            {
                const FLOAT color[4] = {
                    static_cast<FLOAT>((frame * 37 + 31) % 255) / 255.0f,
                    static_cast<FLOAT>((frame * 71 + 83) % 255) / 255.0f,
                    static_cast<FLOAT>((frame * 113 + 17) % 255) / 255.0f,
                    1.0f,
                };
                context->ClearRenderTargetView(patternTarget.Get(), color);
                context->Flush();
                ++updates;
                hr = S_OK;
            }
            else
            {
                DXGI_OUTDUPL_FRAME_INFO info{};
                ComPtr<IDXGIResource> resource;
                hr = duplication->AcquireNextFrame(lastTexture ? 0 : 1000, &info, &resource);
                if (hr == DXGI_ERROR_WAIT_TIMEOUT)
                {
                    if (!lastTexture)
                    {
                        wprintf(L"No initial OpenSidecar desktop frame arrived.\n");
                        break;
                    }
                    ++repeats;
                    hr = S_OK;
                }
                else if (SUCCEEDED(hr))
                {
                    struct ReleaseFrame final
                    {
                        IDXGIOutputDuplication* value;
                        ~ReleaseFrame() { value->ReleaseFrame(); }
                    } release{ duplication.Get() };
                    ComPtr<ID3D11Texture2D> source;
                    hr = resource.As(&source);
                    if (SUCCEEDED(hr))
                    {
                        D3D11_TEXTURE2D_DESC desc{};
                        source->GetDesc(&desc);
                        if (desc.Width != config.Width || desc.Height != config.Height ||
                            desc.Format != DXGI_FORMAT_B8G8R8A8_UNORM)
                        {
                            hr = MF_E_INVALIDMEDIATYPE;
                        }
                        else
                        {
                            desc.Usage = D3D11_USAGE_DEFAULT;
                            desc.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
                            desc.CPUAccessFlags = 0;
                            desc.MiscFlags = 0;
                            ComPtr<ID3D11Texture2D> copy;
                            hr = device->CreateTexture2D(&desc, nullptr, &copy);
                            if (SUCCEEDED(hr))
                            {
                                context->CopyResource(copy.Get(), source.Get());
                                lastTexture = std::move(copy);
                                ++updates;
                            }
                        }
                    }
                }
            }
            if (FAILED(hr))
            {
                wprintf(L"Desktop capture failed at frame %ld: 0x%08lX\n",
                    frame, static_cast<unsigned long>(hr));
                break;
            }
            hr = sender.EncodeBgraTexture(lastTexture.Get(), frame * 10000000ll / fps);
            if (FAILED(hr))
            {
                wprintf(L"AVC encode failed at frame %ld: 0x%08lX\n",
                    frame, static_cast<unsigned long>(hr));
                break;
            }
        }
        const HRESULT endHr = sender.End();
        const AvcQueueStats queueStats = sender.QueueStats();
        const bool complete = SUCCEEDED(hr) && SUCCEEDED(endHr) &&
            sender.FramesSubmitted() == static_cast<UINT64>(frameCount) &&
            sender.AccessUnitsEmitted() > 0 && !media.Failed() &&
            media.PacketsWritten() == capture.Blocks.size() &&
            !queueStats.waitingForIdr && queueStats.closed;

        uint16_t expectedNtb = 0xFFFE;
        uint16_t expectedRtp = packetizer.InitialSequence;
        for (const auto& bytes : capture.Blocks)
        {
            NcmNtb16DecodedBlock block{};
            Ipv6UdpEthernetPacket packet{};
            if (!DecodeNcmNtb16(bytes.data(), bytes.size(), ncm, false, block) ||
                block.Sequence != expectedNtb++ || block.Frames.size() != 1 ||
                !ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), packet) ||
                packet.SourceAddress != localAddress ||
                packet.DestinationAddress != syntheticStart.Response.AddressBytes ||
                packet.SourcePort != 49152 || packet.DestinationPort != syntheticStart.Response.Port ||
                packet.Payload.size() < 12 || packet.Payload[0] != 0x80 ||
                packet.Payload[2] != static_cast<uint8_t>(expectedRtp >> 8) ||
                packet.Payload[3] != static_cast<uint8_t>(expectedRtp))
            {
                wprintf(L"Captured desktop NCM output failed validation.\n");
                return 1;
            }
            ++expectedRtp;
        }

        wprintf(L"%ls: source=%ls size=%ux%u submitted=%llu access_units=%llu queue_drops=%llu updates=%u repeats=%u ncm_packets=%llu profile=synthetic\n",
            complete ? L"OK" : L"FAILED", syntheticPattern ? L"synthetic-pattern" : target.c_str(), config.Width, config.Height,
            static_cast<unsigned long long>(sender.FramesSubmitted()),
            static_cast<unsigned long long>(sender.AccessUnitsEmitted()),
            static_cast<unsigned long long>(queueStats.droppedFrames), updates, repeats,
            static_cast<unsigned long long>(media.PacketsWritten()));
        result = complete ? 0 : 1;
        return result;
    }

    UINT ParseArg(int argc, wchar_t** argv, int index, UINT fallback, UINT maximum)
    {
        if (argc <= index) { return fallback; }
        wchar_t* end = nullptr;
        const unsigned long value = wcstoul(argv[index], &end, 10);
        if (!end || *end != L'\0' || value == 0 || value > maximum) { return 0; }
        return static_cast<UINT>(value);
    }

    bool HasAnnexBStartCode(const uint8_t* data, size_t size)
    {
        return size >= 4 && data[0] == 0 && data[1] == 0 &&
            (data[2] == 1 || (data[2] == 0 && data[3] == 1));
    }
}

static int RunSelfTests();
static int RunEncodeCommand(int argc, wchar_t** argv);
bool TestCompanionImportedCredentials();

int wmain(int argc, wchar_t** argv)
{
    if (argc == 2 && wcscmp(argv[1], L"--usb-tcp-active-open-self-test") == 0)
    {
        const bool passed = TestNativeNcmTcpActiveOpen();
        std::fwprintf(stderr, L"USB TCP active-open regression: %ls\n", passed ? L"passed" : L"failed");
        return passed ? 0 : 1;
    }
    if (argc == 2 && wcscmp(argv[1], L"--callback-systeminfo-probe-self-test") == 0)
    {
        const bool passed = TestNativeCallbackSystemInfoObservation() && TestNativeCallbackSystemInfoSocketObservation() &&
            TestNativeSidecarRelayDisplaySocketProbe() &&
            TestCompanionNcmPairVerifyComposition(4) && TestCompanionNcmPairVerifyComposition(5) &&
            TestCompanionNcmPairVerifyComposition();
        std::fwprintf(stderr, L"Callback system-info diagnostic regression: %ls\n", passed ? L"passed" : L"failed");
        return passed ? 0 : 1;
    }

    if (argc == 2 && wcscmp(argv[1], L"--usb-concurrent-media-self-test") == 0)
    {
        const bool passed = TestNativeSidecarConcurrentMedia();
        std::fwprintf(stderr, L"USB concurrent media/control regression: %ls\n", passed ? L"passed" : L"failed");
        return passed ? 0 : 1;
    }
    if (argc == 2 && wcscmp(argv[1], L"--companion-passive-receive-self-test") == 0)
    {
        const bool passed = TestCompanionNcmPairVerifyComposition(0) &&
            TestCompanionNcmPairVerifyComposition(1) &&
            TestCompanionNcmPairVerifyComposition(2) &&
            TestCompanionNcmPairVerifyComposition(3);
        std::fwprintf(stderr, L"Companion passive receive composition: %s\n", passed ? L"passed" : L"failed");
        return passed ? 0 : 1;
    }
    if (argc == 2 && wcscmp(argv[1], L"--imported-credential-self-test") == 0)
    {
        const bool passed = TestCompanionImportedCredentials();
        std::fwprintf(stderr, L"Imported credential mutual Pair-Verify regression %s.\n", passed ? L"passed" : L"failed");
        return passed ? 0 : 1;
    }
    const bool selfTestMode = argc == 2 && wcscmp(argv[1], L"--self-test") == 0;
    traceCredentialEnrollment = selfTestMode ||
        (argc == 2 && wcscmp(argv[1], L"--credential-enrollment-self-test") == 0);
    if (argc == 2 && wcscmp(argv[1], L"--mdns-dns-sd-self-test") == 0)
    {
        if (!TestMdnsDnsSd())
        {
            std::fwprintf(stderr, L"mDNS/DNS-SD and IPv6 discovery regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"mDNS/DNS-SD and IPv6 discovery regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--avconference-mode1-protobuf-self-test") == 0)
    {
        if (!OpenSidecar::RunAvConferenceMode1ProtobufTests()) return 1;
        std::fwprintf(stderr, L"Exact-schema AVConference mode-1 nested protobuf regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--zlib-stored-deflate-self-test") == 0)
    {
        if (!OpenSidecar::RunZlibStoredDeflateTests()) return 1;
        std::fwprintf(stderr, L"RFC 1950/1951 zlib stored-block regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-avc-offer-plist-self-test") == 0)
    {
        if (!OpenSidecar::RunSidecarAvcOfferBinaryPlistValidatorTests()) return 1;
        std::fwprintf(stderr, L"AVConference mode-1 protobuf/zlib/binary-plist offer composition passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-admission-self-test") == 0)
    {
        if (!TestNativeSidecarDeviceHostRetryPolicy() ||
            !TestEstablishedNcmPumpCancellationDuringReadFailure() ||
            !TestEstablishedNcmPumpSkipsPreservedEvents() ||
            !TestNativeSidecarRelayAdmissionGate() ||
            !OpenSidecar::NativeSidecarApplicationSessionHostTest::RunTests())
        {
            std::fwprintf(stderr, L"Native Sidecar host retry, NCM cancellation/event dispatch, Relay admission-gate, or application-session-owner regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Native Sidecar host retry and fail-closed Relay admission-gate regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-route-bootstrap-self-test") == 0)
    {
        if (!OpenSidecar::NativeSidecarRouteBootstrapTest::RunTests())
        {
            std::fwprintf(stderr, L"Native Sidecar authenticated route bootstrap sequencing regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Native Sidecar authenticated route bootstrap sequencing and cancellation regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-display-readiness-self-test") == 0)
    {
        if (!TestNativeSidecarRelayAdmissionGate())
        {
            std::fwprintf(stderr, L"Native Sidecar Relay/display handoff regression failed.\n");
            return 1;
        }
        if (!TestNativeSidecarAvcMediaPrepareGate())
        {
            std::fwprintf(stderr, L"Native Sidecar AVC media readiness regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Native Sidecar display handoff/readiness regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-display-init-eligibility-self-test") == 0)
    {
        if (!TestNativeSidecarAvcMediaPrepareGate())
        {
            std::fwprintf(stderr, L"Fail-closed Sidecar AVC media-prepare gate regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Fail-closed Sidecar AVC media-prepare gate regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-session-composition-self-test") == 0)
    {
        if (!RunNativeSidecarSessionCompositionSelfTest())
        {
            std::fwprintf(stderr, L"Synthetic native Sidecar route/Relay/display/init/AVC-answer composition failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Synthetic native Sidecar route/Relay/display/init/AVC-answer composition passed; no admission/video was tested.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-relay-close-summary-self-test") == 0)
    {
        if (!TestNativeSidecarRelayPeerCloseSummary())
        {
            std::fwprintf(stderr, L"Raw Sidecar Relay peer-close summary regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Raw Sidecar Relay peer-close summary regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-display-init-defaults-self-test") == 0)
    {
        if (!TestSidecarDisplayInitOptionalDefaults())
        {
            std::fwprintf(stderr, L"Sidecar init optional-defaults schema regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Sidecar init optional-defaults schema regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-hidrelay-case4-input-self-test") == 0)
    {
        if (!TestSidecarHidRelayCase4InputCandidate())
        {
            std::fwprintf(stderr, L"Sidecar HIDRelay case-4 typed input-candidate regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Sidecar HIDRelay case-4 typed input-candidate regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-avc-answer-payload-self-test") == 0)
    {
        if (!TestCorrelatedSidecarAvcAnswerPayload())
        {
            std::fwprintf(stderr, L"Correlated Sidecar AVC answer payload regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Correlated Sidecar AVC answer payload regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-hidrelay-handler-failure-self-test") == 0)
    {
        if (!TestNativeHidRelayHandlerFailureStopsPump())
        {
            std::fwprintf(stderr, L"HIDRelay handler failure/cleanup regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"HIDRelay handler failure/cleanup regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--rapport-stream-start-self-test") == 0)
    {
        if (!TestRapportOpackStreamStart())
        {
            std::fwprintf(stderr, L"Rapport stream-start regression failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Rapport stream-start regression passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--credential-enrollment-self-test") == 0)
    {
        if (!TestCompanionCredentialLoader())
        {
            std::fwprintf(stderr, L"Credential-loader regression failed.\n");
            return 1;
        }
        if (!TestCompanionCredentialEnrollment())
        {
            std::fwprintf(stderr, L"Credential-enrollment regression failed.\n");
            return 1;
        }
        if (!TestCompanionPairSetupM1Wire())
        {
            std::fwprintf(stderr, L"Pair-Setup M1 regression after credential enrollment failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Credential enrollment and Pair-Setup lifetime regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--pairsetup-m2-m3-self-test") == 0)
    {
        if (!TestCompanionNcmPairSetupSyntheticM2ToM3())
        {
            std::fwprintf(stderr, L"Companion-over-NCM Pair-Setup M2-to-M3 synthetic transcript failed.\n");
            return 1;
        }
        std::fwprintf(stderr, L"Companion-over-NCM Pair-Setup M2-to-M3 synthetic transcript passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--sidecar-media-session-self-test") == 0)
    {
        bool passed = true;
        if (!TestH264RtpPacketizer())
        {
            std::fwprintf(stderr, L"H.264 RTP packetizer regression failed.\n");
            passed = false;
        }
        if (!TestCompanionNcmPairVerifyComposition())
        {
            std::fwprintf(stderr, L"Companion/NCM media-session composition regression failed.\n");
            passed = false;
        }
        if (!TestAvcRtpPipelineWritesIpv6UdpNcm())
        {
            std::fwprintf(stderr, L"AVC/RTP Sidecar media-session regression failed.\n");
            passed = false;
        }
        if (!TestNativeSidecarAvcPlaybackRoundTrip())
        {
            std::fwprintf(stderr, L"Synthetic AVC playback round-trip regression failed.\n");
            passed = false;
        }
        if (!TestAvcRtpPipelineStopsAfterSinkFailure())
        {
            std::fwprintf(stderr, L"AVC/RTP sink-failure regression failed.\n");
            passed = false;
        }
        if (!TestAvcRtpPipelineStopsAfterSinkDecline())
        {
            std::fwprintf(stderr, L"AVC/RTP sink-decline regression failed.\n");
            passed = false;
        }
        if (!TestAvcRtcpSenderReport())
        {
            std::fwprintf(stderr, L"RTCP sender report regression failed.\n");
            passed = false;
        }
        if (!TestNativeSidecarLiveSenderQueuedMedia())
        {
            std::fwprintf(stderr, L"Queued Sidecar media-session regression failed.\n");
            passed = false;
        }
        if (!passed) return 1;
        std::fwprintf(stderr, L"Sidecar media-session regressions passed.\n");
        return 0;
    }
    if (argc == 2 && wcscmp(argv[1], L"--native-sidecar-avc-playback-self-test") == 0)
    {
        if (!TestNativeSidecarAvcPlaybackRoundTrip()) return 1;
        std::fwprintf(stderr,
            L"Synthetic AVC -> local IPC -> encrypted RTP -> IPv6/UDP/NCM -> NV12 callback passed.\n");
        return 0;
    }
    return selfTestMode ? RunSelfTests() : RunEncodeCommand(argc, argv);
}

static int RunSelfTests()
{
    const auto traceTest = [](const wchar_t* name)
    {
        std::fwprintf(stderr, L"[self-test] %ls\n", name);
        std::fflush(stderr);
    };
    traceTest(L"TestCompanionPairVerifyWire");
    if (!TestCompanionPairVerifyWire())
    {
        std::fwprintf(stderr, L"Companion Pair-Verify wire regression failed.\n");
        return 1;
    }
    traceTest(L"RunAvConferenceMode1ProtobufTests");
    if (!OpenSidecar::RunAvConferenceMode1ProtobufTests())
    {
        std::fwprintf(stderr, L"AVConference mode-1 nested protobuf regressions failed.\n");
        return 1;
    }
    traceTest(L"RunZlibStoredDeflateTests");
    if (!OpenSidecar::RunZlibStoredDeflateTests())
    {
        std::fwprintf(stderr, L"zlib stored-block protocol regressions failed.\n");
        return 1;
    }
    traceTest(L"RunSidecarAvcOfferBinaryPlistValidatorTests");
    if (!OpenSidecar::RunSidecarAvcOfferBinaryPlistValidatorTests())
    {
        std::fwprintf(stderr, L"Sidecar AVC protobuf/zlib/plist offer composition failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionPairSetupM1Wire");
    if (!TestCompanionPairSetupM1Wire())
    {
        std::fwprintf(stderr, L"Companion Pair-Setup M1 wire regression failed.\n");
        return 1;
    }
    traceTest(L"RunSodiumEd25519KnownAnswerTest");
    if (!RunSodiumEd25519KnownAnswerTest())
    {
        std::fwprintf(stderr, L"libsodium Ed25519 RFC 8032 known-answer test failed.\n");
        return 1;
    }
    traceTest(L"TestSodiumEd25519ProviderGuards");
    if (!TestSodiumEd25519ProviderGuards())
    {
        std::fwprintf(stderr, L"libsodium Ed25519 credential guard regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionCredentialLoader");
    if (!TestCompanionCredentialLoader())
    {
        std::fwprintf(stderr, L"DPAPI Companion credential-loader regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionCredentialEnrollment");
    if (!TestCompanionCredentialEnrollment())
    {
        std::fwprintf(stderr, L"DPAPI Companion credential-enrollment regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionPairVerifyTranscript");
    if (!TestCompanionPairVerifyTranscript())
    {
        std::fwprintf(stderr, L"Companion Pair-Verify transcript regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionNcmPairVerifyComposition");
    if (!TestCompanionNcmPairVerifyComposition())
    {
        std::fwprintf(stderr, L"Companion-over-NCM Pair-Verify composition regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionNcmPairSetupStopsForUserPin");
    if (!TestCompanionNcmPairSetupStopsForUserPin())
    {
        std::fwprintf(stderr, L"Companion-over-NCM Pair-Setup user PIN gate regression failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionNcmPairSetupSyntheticM2ToM3");
    if (!TestCompanionNcmPairSetupSyntheticM2ToM3())
    {
        std::fwprintf(stderr, L"Companion-over-NCM Pair-Setup M2-to-M3 synthetic transcript failed.\n");
        return 1;
    }
    traceTest(L"TestCompanionNcmPairSetupPumpStopsForUserPin");
    if (!TestCompanionNcmPairSetupPumpStopsForUserPin())
    {
        std::fwprintf(stderr, L"Native Pair-Setup USB pump PIN gate regression failed.\n");
        return 1;
    }
    traceTest(L"TestNativeCompanionPairingRequiresOpenChannel");
    if (!TestNativeCompanionPairingRequiresOpenChannel())
    {
        std::fwprintf(stderr, L"Native Companion pairing channel-open gate regression failed.\n");
        return 1;
    }
    traceTest(L"TestDiagnosticBulkReadCompletionValidation");
    if (!TestDiagnosticBulkReadCompletionValidation())
    {
        std::fwprintf(stderr, L"Diagnostic USB bulk-IN completion validation regression failed.\n");
        return 1;
    }
    traceTest(L"TestMdnsDnsSd");
    traceTest(L"TestNativeSidecarRelayAdmissionGate");
    traceTest(L"NativeIpv6TcpSocketConnectTest");
    uint32_t nativeSocketConnectFailedStep = 0;
    NativeIpv6TcpConnectReport nativeSocketConnectFailure{};
    if (!OpenSidecar::NativeIpv6TcpSocketConnectTest::RunTests(
        &nativeSocketConnectFailedStep, &nativeSocketConnectFailure))
    {
        std::fwprintf(stderr,
            L"Scoped IPv6 TCP socket connect regression failed at step %u (stage %u, status 0x%08lX, socket_error %d).\n",
            nativeSocketConnectFailedStep,
            static_cast<unsigned>(nativeSocketConnectFailure.Stage),
            static_cast<unsigned long>(nativeSocketConnectFailure.Status),
            nativeSocketConnectFailure.SocketError);
        return 1;
    }
    traceTest(L"TestNativePairSetupSocketEnvelope");
    if (!OpenSidecar::TestNativePairSetupSocketEnvelope()) return 1;
    traceTest(L"TestNativeUsbNcmNetworkAttachmentSelection");
    if (!OpenSidecar::TestNativeUsbNcmNetworkAttachmentSelection()) return 1;
    traceTest(L"TestNativeRdLinkSocketEndpointValidation");
    if (!OpenSidecar::TestNativeRdLinkSocketEndpointValidation())
    {
        std::fwprintf(stderr, L"RDLink socket endpoint validation regression failed.\n");
        return 1;
    }
    if (!TestNativeSidecarDeviceHostRetryPolicy())
    {
        std::fwprintf(stderr, L"Native Sidecar device-host retry/backoff regression failed.\n");
        return 1;
    }
    if (!OpenSidecar::NativeSidecarRouteBootstrapTest::RunTests())
    {
        std::fwprintf(stderr, L"Native Sidecar authenticated route bootstrap sequencing regression failed.\n");
        return 1;
    }
    if (!OpenSidecar::NativeSidecarApplicationSessionHostTest::RunTests())
    {
        std::fwprintf(stderr, L"Native Sidecar application session owner regression failed.\n");
        return 1;
    }
    traceTest(L"TestEstablishedNcmPumpCancellationDuringReadFailure");
    if (!TestEstablishedNcmPumpCancellationDuringReadFailure())
    {
        std::fwprintf(stderr, L"Established NCM pump cancellation race regression failed.\n");
        return 1;
    }
    traceTest(L"TestEstablishedNcmPumpSkipsPreservedEvents");
    if (!TestEstablishedNcmPumpSkipsPreservedEvents())
    {
        std::fwprintf(stderr, L"Established NCM pump preserved-event scan regression failed.\n");
        return 1;
    }
    traceTest(L"TestNativeSidecarRelayPeerCloseSummary");
    traceTest(L"TestSidecarDisplayInitOptionalDefaults");
    if (!TestSidecarDisplayInitOptionalDefaults())
    {
        std::fwprintf(stderr, L"Sidecar init optional-defaults schema regression failed.\n");
        return 1;
    }
    traceTest(L"TestSidecarHidRelayCase4InputCandidate");
    if (!TestSidecarHidRelayCase4InputCandidate())
    {
        std::fwprintf(stderr, L"Sidecar HIDRelay case-4 typed input-candidate regression failed.\n");
        return 1;
    }
    traceTest(L"TestCorrelatedSidecarAvcAnswerPayload");
    if (!TestCorrelatedSidecarAvcAnswerPayload())
    {
        std::fwprintf(stderr, L"Correlated Sidecar AVC answer payload regression failed.\n");
        return 1;
    }
    if (!TestNativeSidecarRelayAdmissionGate())
    {
        wprintf(L"Fail-closed Sidecar Relay admission-gate regression failed.\n");
        return 1;
    }
    if (!TestNativeSidecarAvcMediaPrepareGate())
    {
        std::fwprintf(stderr, L"Fail-closed Sidecar AVC media-prepare gate regression failed.\n");
        return 1;
    }
    if (!TestNativeSidecarRelayPeerCloseSummary())
    {
        std::fwprintf(stderr, L"Raw Sidecar Relay peer-close summary regression failed.\n");
        return 1;
    }
    if (!TestMdnsDnsSd())
    {
        std::fwprintf(stderr, L"mDNS/DNS-SD parsing and IPv6 multicast regression failed.\n");
        return 1;
    }
    traceTest(L"TestRapportKeyAgreement");
    if (!TestRapportKeyAgreement())
    {
        std::fwprintf(stderr, L"Rapport key-agreement regression failed.\n");
        return 1;
    }
    traceTest(L"TestRapportChaCha20Poly1305");
    if (!TestRapportChaCha20Poly1305())
    {
        std::fwprintf(stderr, L"Rapport ChaCha20-Poly1305 test failed.\n");
        return 1;
    }
    traceTest(L"TestRapportOpackStreamStart");
    if (!TestRapportOpackStreamStart())
    {
        std::fwprintf(stderr, L"Rapport type-3 stream-start OPACK test failed.\n");
        return 1;
    }
    traceTest(L"TestRapportOpackCodec");
    if (!TestRapportOpackCodec())
    {
        std::fwprintf(stderr, L"Rapport OPACK codec regression failed.\n");
        return 1;
    }
    traceTest(L"TestRapportFraming");
    if (!TestRapportFraming())
    {
        std::fwprintf(stderr, L"Rapport framing test failed.\n");
        return 1;
    }
    traceTest(L"TestAccessUnitQueue");
    if (!TestAccessUnitQueue())
    {
        wprintf(L"Bounded AVC access-unit queue regression failed.\n");
        return 1;
    }
    traceTest(L"TestH264RtpPacketizer");
    if (!TestH264RtpPacketizer())
    {
        wprintf(L"RFC 6184 H.264 RTP packetizer regression failed.\n");
        return 1;
    }
    traceTest(L"TestH264RtpDepacketizerLossRecovery");
    if (!TestH264RtpDepacketizerLossRecovery())
    {
        wprintf(L"H.264 RTP damaged-access-unit loss recovery regression failed.\n");
        return 1;
    }
    traceTest(L"TestNcmNtb16");
    if (!TestNcmNtb16())
    {
        wprintf(L"NCM NTB16 regression failed.\n");
        return 1;
    }
    traceTest(L"TestIpv6TcpEthernet");
    if (!TestIpv6TcpEthernet())
    {
        wprintf(L"IPv6/TCP Ethernet framing regression failed.\n");
        return 1;
    }
    traceTest(L"TestIpv6TcpRequestStream");
    if (!TestIpv6TcpRequestStream())
    {
        wprintf(L"IPv6/TCP request-stream regression failed.\n");
        return 1;
    }
    traceTest(L"TestNcmIpv6TcpRequestStream");
    if (!TestNcmIpv6TcpRequestStream())
    {
        wprintf(L"NCM/IPv6/TCP request-stream regression failed.\n");
        return 1;
    }
    traceTest(L"TestAppleRtpExtension");
    if (!TestAppleRtpExtension())
    {
        wprintf(L"Apple RTP header-extension regression failed.\n");
        return 1;
    }
    traceTest(L"TestSuite5RtpTransform");
    if (!TestSuite5RtpTransform())
    {
        wprintf(L"Suite-5 AES-CTR transform regression failed.\n");
        return 1;
    }
    traceTest(L"TestAvcRtpPipelineWritesIpv6UdpNcm");
    if (!TestAvcRtpPipelineWritesIpv6UdpNcm())
    {
        wprintf(L"AVC/RTP to IPv6/UDP/NCM sender integration regression failed.\n");
        return 1;
    }
    traceTest(L"TestNativeSidecarAvcPlaybackRoundTrip");
    if (!TestNativeSidecarAvcPlaybackRoundTrip())
    {
        wprintf(L"Synthetic NativeSidecarAvcPlayback round-trip regression failed.\n");
        return 1;
    }
    traceTest(L"TestAvcRtpPipelineStopsAfterSinkFailure");
    if (!TestAvcRtpPipelineStopsAfterSinkFailure())
    {
        wprintf(L"AVC RTP pipeline failure-state regression failed.\n");
        return 1;
    }
    traceTest(L"TestAvcRtpPipelineStopsAfterSinkDecline");
    if (!TestAvcRtpPipelineStopsAfterSinkDecline())
    {
        wprintf(L"AVC RTP pipeline sink-decline regression failed.\n");
        return 1;
    }
    traceTest(L"TestAvcRtcpSenderReport");
    if (!TestAvcRtcpSenderReport())
    {
        wprintf(L"RTCP sender report regression failed.\n");
        return 1;
    }
    traceTest(L"TestNativeSidecarLiveSenderRequiresReadySession");
    if (!TestNativeSidecarLiveSenderRequiresReadySession())
    {
        wprintf(L"Native Sidecar live sender session-readiness regression failed.\n");
        return 1;
    }
    traceTest(L"TestNativeSidecarLiveSenderQueuedMedia");
    if (!TestNativeSidecarLiveSenderQueuedMedia())
    {
        wprintf(L"Native Sidecar queued media sender regression failed.\n");
        return 1;
    }
    wprintf(L"Rapport framing and in-memory media pipeline regressions passed.\n");
    return 0;
}

static int RunEncodeCommand(int argc, wchar_t** argv)
{
    if (argc == 4 && (wcscmp(argv[1], L"--native-desktop-to-ncm") == 0 ||
        wcscmp(argv[1], L"--native-pattern-to-ncm") == 0))
    {
        wchar_t* secondsEnd = nullptr;
        wchar_t* fpsEnd = nullptr;
        const long seconds = wcstol(argv[2], &secondsEnd, 10);
        const long fps = wcstol(argv[3], &fpsEnd, 10);
        if (!secondsEnd || *secondsEnd || !fpsEnd || *fpsEnd) return 2;
        return RunNativeDesktopToNcm(seconds, fps,
            wcscmp(argv[1], L"--native-pattern-to-ncm") == 0);
    }
    if (argc < 2 || argc > 13 || wcsncmp(argv[1], L"--", 2) == 0)
    {
        wprintf(L"Usage: OpenSidecarLiveAvcTest output.h264 [width] [height] [frames] [fps]"
            L" [sliceGenerationMode] [sliceBytes] [sliceControlMode] [sliceControlSize]"
            L" [h264Profile] [bFrameCount] [cabac]\n"
            L"       OpenSidecarLiveAvcTest --native-desktop-to-ncm seconds fps\n"
            L"       OpenSidecarLiveAvcTest --native-pattern-to-ncm seconds fps\n"
            L"       OpenSidecarLiveAvcTest --self-test\n");
        return 2;
    }
    if (GetFileAttributesW(argv[1]) != INVALID_FILE_ATTRIBUTES)
    {
        wprintf(L"Output already exists; refusing to overwrite.\n");
        return 2;
    }

    LiveAvcConfig config;
    config.Width = ParseArg(argc, argv, 2, 640, 4096);
    config.Height = ParseArg(argc, argv, 3, 360, 4096);
    const UINT frameCount = ParseArg(argc, argv, 4, 60, 300);
    config.FrameRateNum = ParseArg(argc, argv, 5, 30, 60);
    config.SliceGenerationMode = ParseArg(argc, argv, 6, 0, 32);
    config.MaxSliceBytes = ParseArg(argc, argv, 7, 0, 65536);
    config.SliceControlMode = ParseArg(argc, argv, 8, 0, 8);
    config.SliceControlSize = ParseArg(argc, argv, 9, 0, 1000000);
    config.H264Profile = ParseArg(argc, argv, 10, 0, 300);
    config.BFrameCount = ParseArg(argc, argv, 11, 0, 16);
    config.CabacEnabled = ParseArg(argc, argv, 12, 0, 1) != 0;
    config.KeyFrameSpacing = config.FrameRateNum;
    if (config.Width < 16 || config.Height < 16 || (config.Width & 1) || (config.Height & 1) ||
        frameCount == 0 || config.FrameRateNum == 0)
    {
        wprintf(L"Invalid size or frame rate; dimensions must be even.\n");
        return 2;
    }
    if (!TestAccessUnitQueue())
    {
        wprintf(L"Bounded AVC access-unit queue regression failed.\n");
        return 1;
    }
    const LONGLONG frameDuration =
        10000000ll * config.FrameRateDen / config.FrameRateNum;
    std::ofstream output(argv[1], std::ios::binary | std::ios::out);
    if (!output) { wprintf(L"Could not create output.\n"); return 1; }

    AvcAccessUnitQueue queue(64, 16 * 1024 * 1024);
    std::atomic<bool> requestKeyFrame{ false };
    std::atomic<HRESULT> consumerHr{ S_OK };
    UINT64 callbackCount = 0;
    UINT64 writtenAccessUnits = 0, writtenIdrs = 0, writtenSps = 0, writtenPps = 0;
    UINT64 packetizedAccessUnits = 0, rtpPacketsWritten = 0, fuaPackets = 0;
    UINT64 suite5ModelPackets = 0, suite5ModelRoundTrips = 0;
    LONGLONG lastCallbackTime = -1;
    std::vector<LONGLONG> idrTimes;
    idrTimes.reserve(frameCount);
    std::thread consumer;
    H264RtpPacketizerConfig rtpConfig{};
    HRESULT hr = S_OK;
    rtpConfig.PayloadType = 96;
    rtpConfig.Ssrc = 0x4F534331; // Synthetic test profile only; not negotiated Sidecar data.
    rtpConfig.MaxPacketSize = 1200;
    std::array<uint8_t, 46> syntheticMediaContext{};
    for (size_t index = 0; index < 32; ++index)
    {
        syntheticMediaContext[index] = static_cast<uint8_t>(index);
    }
    for (size_t index = 0; index < 14; ++index)
    {
        syntheticMediaContext[32 + index] = static_cast<uint8_t>(0x40 + index);
    }
    Suite5SessionKey syntheticSessionKey{};
    Suite5SessionSalt syntheticSessionSalt{};
    hr = DeriveSuite5SessionMaterial(
        syntheticMediaContext.data(), syntheticMediaContext.size(),
        syntheticSessionKey, syntheticSessionSalt);
    if (FAILED(hr))
    {
        wprintf(L"Could not initialize synthetic suite-5 test context: 0x%08lX\n",
            static_cast<unsigned long>(hr));
        return 1;
    }
    RtpPipelineTestSink rtpSink;
    rtpSink.Config = rtpConfig;
    rtpSink.Transport.Network.SourceMac = { 0x02, 0, 0, 0, 0, 1 };
    rtpSink.Transport.Network.DestinationMac = { 0x02, 0, 0, 0, 0, 2 };
    rtpSink.Transport.Network.SourceAddress[0] = 0xFE;
    rtpSink.Transport.Network.SourceAddress[1] = 0x80;
    rtpSink.Transport.Network.SourceAddress[15] = 1;
    rtpSink.Transport.Network.DestinationAddress[0] = 0xFE;
    rtpSink.Transport.Network.DestinationAddress[1] = 0x80;
    rtpSink.Transport.Network.DestinationAddress[15] = 2;
    rtpSink.Transport.Network.SourcePort = 49152;
    rtpSink.Transport.Network.DestinationPort = 60000;
    rtpSink.Transport.Ncm.MaxSize = 4096;
    rtpSink.Transport.Ncm.Divisor = 4;
    rtpSink.Transport.Ncm.Remainder = 0;
    rtpSink.Transport.Ncm.Alignment = 4;
    rtpSink.Transport.Ncm.MaxDatagrams = 16;
    rtpSink.Transport.Ncm.MaxFrame = 1514;
    NcmWriteCapture sidecarNcmCapture{};
    sidecarNcmCapture.Limits = rtpSink.Transport.Ncm;
    hr = rtpSink.Verifier.Initialize(syntheticSessionKey, syntheticSessionSalt);
    if (FAILED(hr))
    {
        wprintf(L"Could not initialize RTP verification sink: 0x%08lX\n",
            static_cast<unsigned long>(hr));
        return 1;
    }
    NativeUdpNwPathStreamStartReport syntheticStreamStart{};
    syntheticStreamStart.Request.Status = NativeRapportRequestReport::Result::ResponseReceived;
    syntheticStreamStart.Request.Xid = 1;
    syntheticStreamStart.ResponseParseResult = S_OK;
    syntheticStreamStart.Response.Address = "fe80::2";
    if (!ParseIpv6UnicastAddressLiteral(syntheticStreamStart.Response.Address,
            syntheticStreamStart.Response.AddressBytes))
    {
        wprintf(L"Could not prepare synthetic Sidecar IPv6 endpoint.\n");
        return 1;
    }
    syntheticStreamStart.Response.Port = rtpSink.Transport.Network.DestinationPort;
    std::copy_n(syntheticMediaContext.begin(), 32, syntheticStreamStart.Response.StreamKey.begin());
    syntheticStreamStart.Response.MacAddress = rtpSink.Transport.Network.DestinationMac;
    const std::array<uint8_t, 6> sidecarLocalMac = rtpSink.Transport.Network.SourceMac;
    const std::array<uint8_t, 16> sidecarLocalAddress = rtpSink.Transport.Network.SourceAddress;
    const std::array<uint8_t, 6> sidecarPeerMac = rtpSink.Transport.Network.DestinationMac;
    NativeSidecarAvcNcmSession sidecarMediaSession;
    hr = sidecarMediaSession.InitializeFromCallerSuppliedSessionUuid(syntheticStreamStart,
        "40414243-4445-4647-4849-4a4b4c4d4e4f", rtpConfig, 12,
        rtpSink.Transport.Network.SourcePort, sidecarLocalMac, sidecarLocalAddress,
        sidecarPeerMac, sidecarNcmCapture.Limits, 0xFFFE, CaptureNcmNtb, &sidecarNcmCapture);
    if (FAILED(hr))
    {
        wprintf(L"Could not initialize synthetic native Sidecar media session: 0x%08lX\n",
            static_cast<unsigned long>(hr));
        return 1;
    }
    NativeSidecarLiveAvcSender sidecarSender(sidecarMediaSession);
    hr = sidecarSender.Start();
    if (FAILED(hr))
    {
        wprintf(L"Could not start synthetic native Sidecar sender: 0x%08lX\n",
            static_cast<unsigned long>(hr));
        return 1;
    }
    AvcRtpPipeline rtpPipeline(rtpConfig, 12);
    hr = rtpPipeline.Initialize(
        syntheticMediaContext.data(), syntheticMediaContext.size(),
        VerifyEncryptedRtpSink, &rtpSink);
    if (FAILED(hr))
    {
        wprintf(L"Could not initialize AVC/RTP pipeline: 0x%08lX\n",
            static_cast<unsigned long>(hr));
        return 1;
    }
    LiveAvcEncoder encoder;
    hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (FAILED(hr)) { wprintf(L"CoInitializeEx failed 0x%08lX\n", static_cast<unsigned long>(hr)); return 1; }

    ComPtr<ID3D11Device> device;
    ComPtr<ID3D11DeviceContext> context;
    ComPtr<ID3D11DeviceContext1> context1;
    D3D_FEATURE_LEVEL featureLevel{};
    hr = D3D11CreateDevice(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr,
        D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
        nullptr, 0, D3D11_SDK_VERSION, &device, &featureLevel, &context);
    if (FAILED(hr)) { wprintf(L"D3D11CreateDevice failed 0x%08lX\n", static_cast<unsigned long>(hr)); CoUninitialize(); return 1; }
    hr = context.As(&context1);
    if (FAILED(hr)) { wprintf(L"ID3D11DeviceContext1 unavailable 0x%08lX\n", static_cast<unsigned long>(hr)); CoUninitialize(); return 1; }

    D3D11_TEXTURE2D_DESC textureDesc{};
    textureDesc.Width = config.Width;
    textureDesc.Height = config.Height;
    textureDesc.MipLevels = 1;
    textureDesc.ArraySize = 1;
    textureDesc.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    textureDesc.SampleDesc.Count = 1;
    textureDesc.Usage = D3D11_USAGE_DEFAULT;
    textureDesc.BindFlags = D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE;
    ComPtr<ID3D11Texture2D> texture;
    hr = device->CreateTexture2D(&textureDesc, nullptr, &texture);
    if (FAILED(hr)) { wprintf(L"CreateTexture2D failed 0x%08lX\n", static_cast<unsigned long>(hr)); CoUninitialize(); return 1; }
    ComPtr<ID3D11RenderTargetView> renderTarget;
    hr = device->CreateRenderTargetView(texture.Get(), nullptr, &renderTarget);
    if (FAILED(hr)) { wprintf(L"CreateRenderTargetView failed 0x%08lX\n", static_cast<unsigned long>(hr)); CoUninitialize(); return 1; }

    consumer = std::thread([&]
    {
        AvcAccessUnit item;
        while (true)
        {
            const AvcQueuePopResult popResult = queue.Pop(item, std::chrono::milliseconds(100));
            if (popResult == AvcQueuePopResult::Timeout) { continue; }
            if (popResult == AvcQueuePopResult::Closed) { break; }
            if (item.timeHns < 0 || !HasAnnexBStartCode(item.annexB.data(), item.annexB.size()))
            {
                consumerHr.store(E_INVALIDARG);
                continue;
            }
            output.write(reinterpret_cast<const char*>(item.annexB.data()),
                static_cast<std::streamsize>(item.annexB.size()));
            if (!output)
            {
                consumerHr.store(HRESULT_FROM_WIN32(ERROR_WRITE_FAULT));
                continue;
            }

            const uint64_t ticks = static_cast<uint64_t>(item.timeHns);
            rtpSink.ExpectedTimestamp = static_cast<uint32_t>(
                (ticks / 1000 * 9 + ticks % 1000 * 9 / 1000) & 0xFFFFFFFFull);
            const HRESULT sendHr = rtpPipeline.SendAccessUnit(
                item.annexB.data(), item.annexB.size(), item.timeHns);
            if (FAILED(sendHr))
            {
                consumerHr.store(sendHr);
                continue;
            }
            const HRESULT nativeQueueHr = sidecarSender.QueueAccessUnit(
                item.annexB.data(), item.annexB.size(), item.isIdr, item.timeHns);
            if (nativeQueueHr == S_FALSE)
            {
                requestKeyFrame.store(true);
            }
            else if (FAILED(nativeQueueHr))
            {
                consumerHr.store(nativeQueueHr);
                continue;
            }
            ++packetizedAccessUnits;
            rtpPacketsWritten = rtpSink.Packets;
            fuaPackets = rtpSink.FuAPackets;
            suite5ModelPackets = rtpSink.Packets;
            suite5ModelRoundTrips = rtpSink.RoundTrips;

            ++writtenAccessUnits;
            writtenIdrs += item.isIdr;
            const auto& data = item.annexB;
            for (size_t pos = 0; pos + 4 < data.size(); ++pos)
            {
                size_t header = data.size();
                if (data[pos] == 0 && data[pos + 1] == 0 && data[pos + 2] == 1) { header = pos + 3; }
                else if (pos + 4 <= data.size() && data[pos] == 0 && data[pos + 1] == 0 &&
                         data[pos + 2] == 0 && data[pos + 3] == 1) { header = pos + 4; }
                if (header < data.size())
                {
                    const uint8_t type = data[header] & 0x1f;
                    writtenSps += type == 7;
                    writtenPps += type == 8;
                    pos = header;
                }
            }
        }
    });

    hr = encoder.Begin(config, device.Get(), [&](const uint8_t* data, size_t size, bool idr, LONGLONG timeHns) -> HRESULT
    {
        if (!data || size == 0 || !HasAnnexBStartCode(data, size) || timeHns < lastCallbackTime)
        {
            return E_INVALIDARG;
        }
        lastCallbackTime = timeHns;
        ++callbackCount;
        if (idr) { idrTimes.push_back(timeHns); }
        const AvcQueuePushResult result = queue.Push(data, size, idr, timeHns);
        if (result == AvcQueuePushResult::Closed || result == AvcQueuePushResult::Invalid)
        {
            return E_FAIL;
        }
        if (result != AvcQueuePushResult::Accepted) { requestKeyFrame.store(true); }
        return S_OK;
    });
    if (FAILED(hr))
    {
        queue.Close(true);
        consumer.join();
        wprintf(L"LiveAvcEncoder.Begin failed at %S: 0x%08lX\n",
            encoder.LastFailureStage() ? encoder.LastFailureStage() : "argument validation",
            static_cast<unsigned long>(hr));
        CoUninitialize();
        return 1;
    }

    const auto encodeStart = std::chrono::steady_clock::now();
    for (UINT frame = 0; frame < frameCount && SUCCEEDED(hr); ++frame)
    {
        const FLOAT background[4] = { 0.03f, 0.04f, 0.06f, 1.0f };
        context->ClearRenderTargetView(renderTarget.Get(), background);
        constexpr UINT columns = 8, rows = 6;
        for (UINT row = 0; row < rows; ++row)
        {
            for (UINT column = 0; column < columns; ++column)
            {
                const UINT phase = (column * 3 + row * 5 + frame / 2) % 11;
                const FLOAT color[4] = {
                    static_cast<FLOAT>((phase * 37 + 31) % 255) / 255.0f,
                    static_cast<FLOAT>((phase * 71 + 83) % 255) / 255.0f,
                    static_cast<FLOAT>((phase * 113 + 17) % 255) / 255.0f,
                    1.0f,
                };
                const LONG left = static_cast<LONG>(column * config.Width / columns);
                const LONG right = static_cast<LONG>((column + 1) * config.Width / columns);
                const LONG top = static_cast<LONG>(row * config.Height / rows);
                const LONG bottom = static_cast<LONG>((row + 1) * config.Height / rows);
                const D3D11_RECT rect{ left, top, right, bottom };
                context1->ClearView(renderTarget.Get(), color, &rect, 1);
            }
        }
        context->Flush();
        hr = encoder.EncodeBgraTexture(texture.Get(), static_cast<LONGLONG>(frame) * frameDuration);
        if (SUCCEEDED(hr) && requestKeyFrame.exchange(false)) { hr = encoder.ForceKeyFrame(); }
    }
    const double encodeSeconds = std::chrono::duration<double>(
        std::chrono::steady_clock::now() - encodeStart).count();
    const UINT64 submitted = encoder.FramesSubmitted();
    const HRESULT endHr = encoder.End();
    queue.Close();
    consumer.join();
    const HRESULT sidecarEndHr = sidecarSender.End();
    output.flush();
    const bool outputGood = output.good();
    output.close();
    CoUninitialize();

    if (FAILED(hr) || FAILED(endHr) || FAILED(consumerHr.load()) ||
        FAILED(sidecarEndHr) || !outputGood)
    {
        wprintf(L"Encode failed input=0x%08lX end=0x%08lX sidecar_sender=0x%08lX consumer=0x%08lX\n",
            static_cast<unsigned long>(hr), static_cast<unsigned long>(endHr),
            static_cast<unsigned long>(sidecarEndHr), static_cast<unsigned long>(consumerHr.load()));
        return 1;
    }
    const UINT64 sps = encoder.SpsUnitsEmitted();
    const UINT64 pps = encoder.PpsUnitsEmitted();
    const UINT64 idrs = encoder.IdRFramesEmitted();
    const UINT64 accessUnits = encoder.AccessUnitsEmitted();
    const AvcQueueStats queueStats = queue.Stats();
    const AvcQueueStats sidecarQueueStats = sidecarSender.QueueStats();
    bool sidecarNcmValid = true;
    uint16_t expectedNtbSequence = 0xFFFE;
    uint16_t expectedRtpSequence = rtpConfig.InitialSequence;
    for (const auto& bytes : sidecarNcmCapture.Blocks)
    {
        NcmNtb16DecodedBlock block{};
        if (!DecodeNcmNtb16(bytes.data(), bytes.size(), sidecarNcmCapture.Limits, false, block) ||
            block.Sequence != expectedNtbSequence++ || block.Frames.size() != 1)
        {
            sidecarNcmValid = false;
            break;
        }
        Ipv6UdpEthernetPacket packet{};
        if (!ParseIpv6UdpEthernetFrame(block.Frames[0].data(), block.Frames[0].size(), packet) ||
            packet.SourceMac != sidecarLocalMac || packet.DestinationMac != sidecarPeerMac ||
            packet.SourceAddress != sidecarLocalAddress ||
            packet.DestinationAddress != syntheticStreamStart.Response.AddressBytes ||
            packet.SourcePort != rtpSink.Transport.Network.SourcePort ||
            packet.DestinationPort != syntheticStreamStart.Response.Port ||
            packet.Payload.size() < 12 || packet.Payload[0] != 0x80 ||
            (packet.Payload[1] & 0x7F) != rtpConfig.PayloadType ||
            packet.Payload[2] != static_cast<uint8_t>(expectedRtpSequence >> 8) ||
            packet.Payload[3] != static_cast<uint8_t>(expectedRtpSequence) ||
            packet.Payload[8] != static_cast<uint8_t>(rtpConfig.Ssrc >> 24) ||
            packet.Payload[9] != static_cast<uint8_t>(rtpConfig.Ssrc >> 16) ||
            packet.Payload[10] != static_cast<uint8_t>(rtpConfig.Ssrc >> 8) ||
            packet.Payload[11] != static_cast<uint8_t>(rtpConfig.Ssrc))
        {
            sidecarNcmValid = false;
            break;
        }
        ++expectedRtpSequence;
    }
    const UINT64 minimumIdrCount =
        (static_cast<UINT64>(frameCount) + config.KeyFrameSpacing - 1) / config.KeyFrameSpacing;
    if (submitted != frameCount || callbackCount != accessUnits || accessUnits == 0 ||
        idrs == 0 || sps == 0 || pps == 0 || writtenAccessUnits == 0 || writtenIdrs == 0 ||
        packetizedAccessUnits != writtenAccessUnits || rtpPacketsWritten < packetizedAccessUnits ||
        suite5ModelPackets != rtpPacketsWritten ||
        suite5ModelRoundTrips != suite5ModelPackets ||
        rtpSink.Markers != packetizedAccessUnits ||
        rtpSink.NcmWrappedPackets != rtpSink.Packets || rtpSink.LastNtb.empty() ||
        rtpPipeline.Stats().AccessUnitsAccepted != packetizedAccessUnits ||
        rtpPipeline.Stats().PacketsAcceptedBySink != rtpSink.Packets ||
        !sidecarQueueStats.closed || sidecarQueueStats.acceptedFrames == 0 ||
        sidecarMediaSession.Failed() ||
        sidecarMediaSession.PacketsWritten() != sidecarNcmCapture.Blocks.size() ||
        !sidecarNcmValid)
    {
        wprintf(L"Incomplete output submitted=%llu callbacks=%llu access_units=%llu encoded_IDR=%llu encoded_SPS=%llu encoded_PPS=%llu queued=%llu written=%llu written_IDR=%llu written_SPS=%llu written_PPS=%llu\n",
            submitted, callbackCount, accessUnits, idrs, sps, pps, queueStats.acceptedFrames,
            writtenAccessUnits, writtenIdrs, writtenSps, writtenPps);
        return 1;
    }
    const LONGLONG maxKeyFrameGapHns = frameDuration * config.KeyFrameSpacing;
    bool cadenceValid = !idrTimes.empty() && idrTimes.front() <= maxKeyFrameGapHns;
    LONGLONG maxObservedIdrGapHns = 0;
    for (size_t i = 1; i < idrTimes.size(); ++i)
    {
        const LONGLONG gap = idrTimes[i] - idrTimes[i - 1];
        maxObservedIdrGapHns = (std::max)(maxObservedIdrGapHns, gap);
        cadenceValid = cadenceValid && gap <= maxKeyFrameGapHns;
    }
    const LONGLONG streamEndHns = frameDuration * submitted;
    if (!idrTimes.empty())
    {
        const LONGLONG trailingGap = streamEndHns - idrTimes.back();
        maxObservedIdrGapHns = (std::max)(maxObservedIdrGapHns, trailingGap);
        cadenceValid = cadenceValid && trailingGap <= maxKeyFrameGapHns;
    }
    if (writtenIdrs < minimumIdrCount || !cadenceValid)
    {
        wprintf(L"Keyframe cadence failed: minimum_IDRs=%llu frames=%u spacing=%u actual_IDRs=%llu max_gap_frames=%.2f.\n",
            minimumIdrCount, frameCount, config.KeyFrameSpacing, writtenIdrs,
            frameDuration > 0 ? static_cast<double>(maxObservedIdrGapHns) / frameDuration : 0.0);
        return 1;
    }

    WIN32_FILE_ATTRIBUTE_DATA fileInfo{};
    if (!GetFileAttributesExW(argv[1], GetFileExInfoStandard, &fileInfo)) { return 1; }
    const ULONGLONG fileSize = (static_cast<ULONGLONG>(fileInfo.nFileSizeHigh) << 32) | fileInfo.nFileSizeLow;
    wprintf(L"OK: encoder=%ls hardware_url=%ls submitted=%llu encoded_AU=%llu encoded_IDR=%llu encoded_SPS=%llu encoded_PPS=%llu accepted_AU=%llu dropped_AU=%llu written_AU=%llu written_IDR=%llu written_SPS=%llu written_PPS=%llu rtp_test_profile=RFC6184-noninterleaved packetized_AU=%llu rtp_packets=%llu fua_packets=%llu suite5_static_model_packets=%llu suite5_static_model_roundtrips=%llu ncm_in_memory_packets=%llu native_sender_queued_AU=%llu native_sender_dropped_AU=%llu native_sender_ncm_packets=%llu suite5_rtp_srtcp_reference=passed max_packet_bytes=%llu ssrc=synthetic payload_type=synthetic max_IDR_gap_frames=%.2f bytes=%llu %ux%u@%u Annex-B AVC effective_fps=%.1f\n",
        encoder.EncoderName().c_str(), encoder.HardwareUrlPresent() ? L"present" : L"absent_or_unknown",
        submitted, accessUnits, idrs, sps, pps, queueStats.acceptedFrames, queueStats.droppedFrames,
        writtenAccessUnits, writtenIdrs, writtenSps, writtenPps,
        packetizedAccessUnits, rtpPacketsWritten, fuaPackets,
        suite5ModelPackets, suite5ModelRoundTrips, rtpSink.NcmWrappedPackets,
        static_cast<UINT64>(sidecarQueueStats.acceptedFrames),
        static_cast<UINT64>(sidecarQueueStats.droppedFrames),
        static_cast<UINT64>(sidecarMediaSession.PacketsWritten()),
        static_cast<UINT64>(rtpConfig.MaxPacketSize),
        frameDuration > 0 ? static_cast<double>(maxObservedIdrGapHns) / frameDuration : 0.0,
        fileSize, config.Width, config.Height,
        config.FrameRateNum, encodeSeconds > 0 ? submitted / encodeSeconds : 0.0);
    return fileSize > 0 ? 0 : 1;
}
