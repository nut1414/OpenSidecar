#pragma once

#include "CompanionPairSetup.h"
#include "RapportOpack.h"

#include <array>
#include <string>

namespace OpenSidecar
{
    class CompanionLocalIdentity final
    {
    public:
        CompanionLocalIdentity() = default;
        ~CompanionLocalIdentity();
        CompanionLocalIdentity(const CompanionLocalIdentity&) = delete;
        CompanionLocalIdentity& operator=(const CompanionLocalIdentity&) = delete;

        std::string Identifier;
        std::array<uint8_t, 32> PrivateSeed{};
        CompanionSigningPublicKey PublicKey{};
        // The local IRK is the Pair-Setup altIRK used for this identity.
        // It is generated once and persisted with the same DPAPI record.
        std::array<uint8_t, 16> DeviceIrk{};
        bool HasDeviceIrk() const noexcept { return m_irkAvailable; }

    private:
        bool m_seedLocked = false;
        bool m_irkLocked = false;
        bool m_irkAvailable = false;
        friend HRESULT GenerateCompanionLocalIdentity(CompanionLocalIdentity&);
        friend HRESULT InitializeCompanionPendingIdentityFromDpapiFile(
            const std::wstring&, const std::string&, CompanionLocalIdentity&);
        friend HRESULT InitializeCompanionTrustedIdentityFromDpapiFile(
            const std::wstring&, const std::string&, CompanionLocalIdentity&);
        friend HRESULT InitializeCompanionImportedIrkFromDpapiFile(
            const std::wstring&, const std::string&, CompanionLocalIdentity&);
    };

    // Generate and page-lock one new per-host Ed25519 identity. The caller
    // must DPAPI-save the pending record before it sends Pair-Setup M5.
    HRESULT GenerateCompanionLocalIdentity(CompanionLocalIdentity& identity);
    // Reloads only a same-user DPAPI Pair-Setup pending record for the exact
    // current USB binding. Windows Runtime must already be initialized.
    HRESULT InitializeCompanionPendingIdentityFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity);
    HRESULT CreateCompanionLocalIdentitySigner(const CompanionLocalIdentity& identity,
        CompanionIdentitySigner& signer);
    // Adds the identity's exact persisted altIRK to the M5 client-info map.
    // Refuses a caller-supplied altIRK so metadata cannot silently diverge.
    HRESULT BuildCompanionClientInfoWithAltIrk(const CompanionLocalIdentity& identity,
        const RapportOpackValue& clientInfo, RapportOpackValue& result);

    // These functions write new files only and never replace an existing
    // credential. Initialize WinRT on the calling thread before calling them.
    HRESULT SaveCompanionPendingCredential(const std::wstring& path,
        const std::string& usbBinding, const CompanionLocalIdentity& identity,
        uint8_t pairingAuthType = 8);
    HRESULT SaveCompanionResultCredential(const std::wstring& path,
        const std::string& usbBinding, const CompanionLocalIdentity& identity,
        const CompanionPairSetupIdentity& verifiedPeer, uint8_t pairingAuthType = 8);
}
