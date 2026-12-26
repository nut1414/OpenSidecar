#pragma once

#include "NativeNcmDiscoveryPump.h"
#include "NativeCompanionPairSetupPump.h"
#include "NativeCompanionPairVerifyPump.h"
#include "CompanionCredentialLoader.h"

#include <memory>
#include <string>

namespace OpenSidecar
{
    struct NativeCompanionPairingReport
    {
        NativeNcmDiscoveryReport Discovery;
        NativeCompanionPairSetupReport PairSetup;
        NativeCompanionPairVerifyReport PairVerify;
        HRESULT PairVerifyCredentialLoad = E_PENDING;
        bool PairSetupStarted = false;
        bool PairVerifyStarted = false;
        // Retained at AwaitingOperatorPin so a later caller can resume with an
        // empty initial output and an explicit PIN callback. The caller must
        // keep localIdentity and channel alive while this session is retained.
        std::unique_ptr<CompanionNcmPairSetup> PairSetupSession;
        // Keep both objects alive after verified M4 so the same stream and
        // directional Rapport keys remain available for _systemInfo.
        std::unique_ptr<CompanionPairVerifyClient> PairVerifyClient;
        std::unique_ptr<CompanionNcmPairVerify> PairVerifySession;
    };

    template<class Channel>
    inline void ContinueNativeCompanionPairVerify(Channel& channel,
        NativeCompanionPairingReport& report, const std::string& usbBinding,
        const std::wstring& resultCredentialPath, DWORD pairVerifyBudgetMs)
    {
        if (!channel.IsOpen() || !report.PairSetupSession ||
            report.PairSetupSession->CurrentState() != CompanionNcmPairSetup::State::Complete ||
            !report.Discovery.CompanionTcpStream || report.PairVerifySession)
        {
            report.PairVerify.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.PairVerify.Win32Error = ERROR_INVALID_STATE;
            return;
        }

        try
        {
            report.PairVerifyClient = std::make_unique<CompanionPairVerifyClient>();
        }
        catch (...)
        {
            report.PairVerify.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.PairVerify.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
            return;
        }
        report.PairVerifyCredentialLoad = InitializeCompanionPairVerifyClientFromDpapiFile(
            resultCredentialPath, usbBinding, *report.PairVerifyClient);
        if (FAILED(report.PairVerifyCredentialLoad))
        {
            report.PairVerify.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            return;
        }
        try
        {
            report.PairVerifySession = std::make_unique<CompanionNcmPairVerify>(
                *report.PairVerifyClient, *report.Discovery.CompanionTcpStream,
                true, report.PairSetupSession->LastXid());
        }
        catch (...)
        {
            report.PairVerify.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.PairVerify.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
            return;
        }
        std::vector<uint8_t> initialOutput;
        if (!report.PairVerifySession->StartOnEstablishedTcp(initialOutput) || initialOutput.empty())
        {
            report.PairVerify.Status = NativeCompanionPairVerifyReport::Result::ProtocolFailure;
            report.PairVerify.Win32Error = ERROR_INVALID_STATE;
            return;
        }
        report.PairVerifyStarted = true;
        report.PairVerify = RunNativeCompanionPairVerify(channel, *report.PairVerifySession,
            initialOutput, pairVerifyBudgetMs);
    }

    // One open USB channel is kept alive across discovery, TCP connect,
    // Pair-Setup, credential reload and Pair-Verify. Identity, device
    // metadata, USB binding and file paths are caller-sourced. The optional
    // PIN provider remains behind validated M2.
    template<class Channel>
    inline NativeCompanionPairingReport RunNativeCompanionPairing(
        Channel& channel, DWORD discoveryBudgetMs, DWORD pairSetupBudgetMs,
        CompanionLocalIdentity& localIdentity, const std::string& usbBinding,
        const std::wstring& pendingCredentialPath,
        const std::wstring& resultCredentialPath,
        const RapportOpackValue& encryptedClientInfo,
        const RapportOpackValue& outerPeerInfo,
        uint8_t passwordType = 3, uint32_t lastXid = 0,
        const CompanionPairSetupPinProvider& pinProvider = {},
        bool pendingIdentityAlreadySaved = false, DWORD challengeBudgetMs = 0)
    {
        NativeCompanionPairingReport report{};
        if (!RunNativeNcmDiscovery(channel, discoveryBudgetMs, report.Discovery) ||
            report.Discovery.Status != NativeNcmDiscoveryReport::Result::CompanionTcpConnected ||
            !report.Discovery.CompanionTcpStream) return report;

        try
        {
            report.PairSetupSession = std::make_unique<CompanionNcmPairSetup>(
                *report.Discovery.CompanionTcpStream, localIdentity, usbBinding,
                pendingCredentialPath, resultCredentialPath, encryptedClientInfo,
                outerPeerInfo, passwordType, lastXid, pendingIdentityAlreadySaved);
        }
        catch (...)
        {
            report.PairSetup.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
            report.PairSetup.Win32Error = ERROR_NOT_ENOUGH_MEMORY;
            return report;
        }
        std::vector<uint8_t> initialOutput;
        if (!report.PairSetupSession->StartOnEstablishedTcp(initialOutput) || initialOutput.empty())
        {
            report.PairSetup.Status = NativeCompanionPairSetupReport::Result::ProtocolFailure;
            report.PairSetup.Win32Error = ERROR_INVALID_STATE;
            return report;
        }
        report.PairSetupStarted = true;
        report.PairSetup = RunNativeCompanionPairSetup(channel, *report.PairSetupSession,
            initialOutput, pairSetupBudgetMs, pinProvider, challengeBudgetMs);
        if (report.PairSetup.Status != NativeCompanionPairSetupReport::Result::Complete)
            return report;
        ContinueNativeCompanionPairVerify(channel, report, usbBinding,
            resultCredentialPath, pairSetupBudgetMs);
        return report;
    }
}
