#pragma once
#include "NativeUsbNcmNetworkAttachment.h"
#include "NativeCompanionSocketSession.h"
#include "CompanionCredentialLoader.h"
#include "NativeSidecarHostConfig.h"

namespace OpenSidecar
{
    struct NativeInboxNcmVerificationReport final
    {
        HRESULT Status = E_UNEXPECTED;
        const char* Stage = "not_started";
        bool CompanionVerified = false;
        bool RdLinkVerified = false;
        bool SamePeer = false;
    };

    // Diagnostic only; caller owns the same-user WinRT/COM apartment. A process
    // supervisor must bound Windows DNS-SD cancellation waits.
    inline NativeInboxNcmVerificationReport VerifyNativeInboxNcmPeer(
        const std::wstring& targetFile, const std::wstring& credentialFile,
        std::wstring_view requiredVersion)
    {
        NativeInboxNcmVerificationReport report;
        auto run = [&]() -> HRESULT
        {
            if (targetFile.empty() || credentialFile.empty() || requiredVersion.empty())
                return E_INVALIDARG;
            report.Stage = "attachment";
            std::wstring parent;
            DWORD error = ReadUniqueNativeUsbNcmAppleParent(parent);
            if (error != ERROR_SUCCESS) return HRESULT_FROM_WIN32(error);
            NativeUsbNcmNetworkAttachment attachment;
            HRESULT hr = ReadNativeUsbNcmNetworkAttachment(parent, attachment);
            if (FAILED(hr)) return hr;
            report.Stage = "credential_binding";
            std::string binding;
            if (!HostConfig::LoadCredentialTarget(targetFile, parent, binding, error))
                return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
            CompanionPairVerifyClient companionVerifier, rdLinkVerifier;
            hr = InitializeCompanionPairVerifyClientFromDpapiFile(credentialFile,
                binding, companionVerifier);
            if (FAILED(hr)) return hr;
            hr = InitializeCompanionPairVerifyClientFromDpapiFile(credentialFile,
                binding, rdLinkVerifier);
            if (FAILED(hr)) return hr;
            auto recheck = [&]() -> HRESULT
            {
                std::wstring currentParent;
                const DWORD selected = ReadUniqueNativeUsbNcmAppleParent(currentParent);
                if (selected != ERROR_SUCCESS || !EqualNativeUsbNcmId(parent, currentParent))
                    return HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
                NativeUsbNcmNetworkAttachment current;
                const HRESULT checked = ReadNativeUsbNcmNetworkAttachment(parent, current);
                if (FAILED(checked)) return checked;
                return SameNativeUsbNcmNetworkAttachment(attachment, current)
                    ? S_OK : HRESULT_FROM_WIN32(ERROR_DEVICE_NOT_CONNECTED);
            };
            report.Stage = "attachment_recheck";
            hr = recheck();
            if (FAILED(hr)) return hr;
            WSADATA data{};
            const int started = WSAStartup(MAKEWORD(2, 2), &data);
            if (started) return HRESULT_FROM_WIN32(started);
            struct Cleanup final { ~Cleanup() { WSACleanup(); } } cleanup;
            report.Stage = "companion_verify";
            NativeCompanionSocketSession companion;
            NativeCompanionSocketSessionReport companionReport;
            hr = companion.DiscoverConnectAndVerify(attachment.InterfaceIndex,
                requiredVersion, 5000, 15000, companionVerifier, companionReport);
            if (FAILED(hr)) return hr;
            report.CompanionVerified = companionReport.PeerVerified;
            report.Stage = "attachment_recheck";
            hr = recheck();
            if (FAILED(hr)) return hr;
            report.Stage = "rdlink_verify";
            NativeRdLinkSocketSession rdLink;
            NativeRdLinkSocketSessionReport rdLinkReport;
            hr = rdLink.DiscoverConnectAndVerify(attachment.InterfaceIndex,
                requiredVersion, 5000, companionVerifier, rdLinkVerifier,
                true, 15000, rdLinkReport);
            if (FAILED(hr)) return hr;
            report.RdLinkVerified = rdLinkReport.PairVerifySucceeded;
            report.Stage = "final_attachment_recheck";
            hr = recheck();
            if (FAILED(hr)) return hr;
            report.SamePeer = rdLinkReport.SameAuthenticatedCompanionPeer;
            report.Stage = "verified";
            return report.SamePeer ? S_OK : E_ACCESSDENIED;
        };
        try { report.Status = run(); }
        catch (const std::bad_alloc&) { report.Status = E_OUTOFMEMORY; }
        catch (...) { report.Status = E_FAIL; }
        return report;
    }
}
