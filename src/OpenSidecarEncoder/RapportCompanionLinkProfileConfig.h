#pragma once

#include "RapportCompanionLinkAdvertisement.h"

#include <string_view>

namespace OpenSidecar
{
    // Parse the explicit, non-secret host profile used to construct a
    // Companion Link advertisement. Credential material is loaded separately
    // from the DPAPI enrollment store.
    bool ParseRapportCompanionLinkTxtProfileJson(
        std::string_view json,
        RapportCompanionLinkTxtProfile& profile,
        unsigned long& error) noexcept;
}
