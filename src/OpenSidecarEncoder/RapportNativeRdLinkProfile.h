#pragma once

#include "RapportRdLinkAdvertisement.h"

#include <array>
#include <string>

namespace OpenSidecar
{
    struct RapportNativeRdLinkProfile
    {
        static constexpr wchar_t ServiceInstanceLabel[] = L"RDLink";
        static constexpr wchar_t ServiceType[] = L"_rdlink._tcp.local";
        static constexpr wchar_t Version[] = L"580.4";

        RapportRdLinkTxtIdentity Identity;
        std::array<std::pair<std::wstring, std::wstring>, 3> TxtItems;
    };

    inline HRESULT BuildRapportNativeRdLinkProfile(const uint8_t localIrk[16],
        RapportNativeRdLinkProfile& profile)
    {
        profile = {};
        HRESULT hr = GenerateRapportRdLinkTxtIdentity(localIrk, profile.Identity);
        if (FAILED(hr)) return hr;
        try
        {
            profile.TxtItems = {{
                {L"rpAD", std::wstring(profile.Identity.RpAd.begin(), profile.Identity.RpAd.end())},
                {L"rpBA", std::wstring(profile.Identity.RpBa.begin(), profile.Identity.RpBa.end())},
                {L"rpVr", std::wstring(profile.Identity.RpVr.begin(), profile.Identity.RpVr.end())},
            }};
        }
        catch (...)
        {
            profile = {};
            return E_OUTOFMEMORY;
        }
        return S_OK;
    }

    inline bool ValidateRapportNativeRdLinkProfile(const RapportNativeRdLinkProfile& profile)
    {
        return profile.Identity.RpAd.size() == 12 && profile.Identity.RpBa.size() == 17 &&
            profile.Identity.RpVr == "580.4" &&
            profile.TxtItems[0].first == L"rpAD" && profile.TxtItems[0].second ==
                std::wstring(profile.Identity.RpAd.begin(), profile.Identity.RpAd.end()) &&
            profile.TxtItems[1].first == L"rpBA" && profile.TxtItems[1].second ==
                std::wstring(profile.Identity.RpBa.begin(), profile.Identity.RpBa.end()) &&
            profile.TxtItems[2].first == L"rpVr" && profile.TxtItems[2].second == L"580.4";
    }
}
