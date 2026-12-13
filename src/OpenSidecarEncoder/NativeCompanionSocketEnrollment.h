#pragma once
#include "NativeCompanionPairSetupSocket.h"
#include "NativeSidecarHostConfig.h"

namespace OpenSidecar
{
    // Caller supplies a dedicated socket and current parent binding, owns its
    // lifetime/WinRT apartment, and rechecks the attachment through the callback.
    // Types 3/10 require operator/provisioned input. Type 0 is the separate
    // firmware-defined public profile and never invokes the password provider.
    inline HRESULT EnrollNativeCompanionSocket(SOCKET socket,
        const std::wstring& currentParent, const std::wstring& targetPath,
        const std::wstring& selfInfoPath, const std::wstring& pendingPath,
        const std::wstring& resultPath, uint8_t passwordType,
        const std::function<HRESULT()>& recheckAttachment,
        const std::function<bool(std::string&)>& passwordProvider,
        const char*& stage)
    {
        stage = "validate_inputs";
        if (socket == INVALID_SOCKET || !recheckAttachment ||
            (passwordType != 0 && passwordType != 3 && passwordType != 10) ||
            (passwordType != 0 && !passwordProvider)) return E_INVALIDARG;
        struct Password final
        {
            std::string Value;
            ~Password() { if (!Value.empty()) SecureZeroMemory(Value.data(), Value.size()); }
        } password;
        auto run = [&]() -> HRESULT
        {
            stage = "credential_target";
            std::string binding;
            DWORD error = ERROR_SUCCESS;
            if (!HostConfig::LoadCredentialTarget(targetPath, currentParent, binding, error))
                return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
            stage = "self_info";
            RapportOpackValue selfInfo;
            if (!HostConfig::LoadPairingSelfInfo(selfInfoPath, selfInfo, error))
                return HRESULT_FROM_WIN32(error ? error : ERROR_INVALID_DATA);
            stage = "generate_identity";
            CompanionLocalIdentity identity;
            HRESULT hr = GenerateCompanionLocalIdentity(identity);
            if (FAILED(hr)) return hr;
            stage = "attachment_recheck";
            hr = recheckAttachment();
            if (FAILED(hr)) return hr;
            CompanionPairSetupSrpClient client;
            CompanionPairSetupChallenge challenge;
            std::vector<uint8_t> m2;
            DWORD socketError = ERROR_SUCCESS;
            hr = BeginNativeCompanionPairSetupSocket(socket, passwordType, 1,
                15000, client, m2, challenge, socketError, stage);
            if (FAILED(hr)) return hr;
            if (passwordType == 0)
            {
                stage = "firmware_public_profile";
                password.Value = "public";
            }
            else
            {
                stage = "operator_password";
                if (!passwordProvider(password.Value) || password.Value.empty())
                    return HRESULT_FROM_WIN32(ERROR_CANCELLED);
            }
            stage = "attachment_recheck";
            hr = recheckAttachment();
            if (FAILED(hr)) return hr;
            stage = "pair_setup_complete";
            hr = FinishNativeCompanionPairSetupSocket(socket, client, m2,
                password.Value, passwordType, 2, 30000, identity, binding,
                pendingPath, resultPath, selfInfo, selfInfo, socketError);
            if (SUCCEEDED(hr)) stage = "enrollment_saved";
            return hr;
        };
        HRESULT result = E_FAIL;
        try { result = run(); }
        catch (const std::bad_alloc&) { result = E_OUTOFMEMORY; }
        catch (...) { result = E_FAIL; }
        if (FAILED(result)) shutdown(socket, SD_BOTH);
        return result;
    }
}
