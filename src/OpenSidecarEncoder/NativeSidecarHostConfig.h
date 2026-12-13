#pragma once

#include "RapportCompanionLinkAdvertisement.h"
#include "RapportOpack.h"

#include <string>
#include <windows.h>

namespace OpenSidecar::HostConfig
{
    struct LoadedHostConfig final
    {
        std::string UsbBinding;
        RapportCompanionLinkTxtProfile Profile{};
        RapportOpackValue SelfInfo{};
        bool CredentialTargetLoaded = false;
        bool ProfileLoaded = false;
        bool SelfInfoLoaded = false;
        DWORD Error = ERROR_SUCCESS;
    };

    // Loads the validated per-user host inputs in dependency order. A profile
    // is not accepted until the target is bound to the currently selected USB
    // instance, and self-info is parsed only after both prior files validate.
    bool LoadHostConfigFiles(const std::wstring& credentialTargetPath,
        const std::wstring& profilePath, const std::wstring& selfInfoPath,
        const std::wstring& actualInstanceId, LoadedHostConfig& config);

    // Loads a credential enrollment target and verifies that it is bound to
    // the currently selected USB device instance.
    bool LoadCredentialTarget(const std::wstring& path,
        const std::wstring& actualInstanceId, std::string& binding, DWORD& error);

    // Loads the validated, explicit Companion Link advertisement profile.
    bool LoadCompanionHostProfile(const std::wstring& path,
        RapportCompanionLinkTxtProfile& profile, DWORD& error);

    // Loads the operator's local pairing identity fields for the Companion
    // Link self-info request.
    bool LoadPairingSelfInfo(const std::wstring& path,
        RapportOpackValue& result, DWORD& error);
}
