#pragma once

#include "CompanionPairVerify.h"
#include "CompanionCredentialEnrollment.h"

#include <string>

namespace OpenSidecar
{
    // Fail closed when a worker is running as LocalSystem, LocalService,
    // NetworkService, or under thread impersonation. DPAPI records are
    // intended for the interactive account that enrolled the Companion peer.
    HRESULT ValidateSameUserDpapiWorkerContext() noexcept;

    // Loads one explicitly selected, same-user DPAPI enrollment result. The
    // caller must bind expectedUsbBinding to the currently enumerated device.
    // Windows Runtime must already be initialized on the calling thread.
    HRESULT InitializeCompanionPairVerifyClientFromDpapiFile(
        const std::wstring& credentialFile,
        const std::string& expectedUsbBinding,
        CompanionPairVerifyClient& client);

    // Loads the same verified enrollment as a Pair-Verify responder: Windows
    // signs as the enrolled host and verifies the already-trusted iPad peer.
    HRESULT InitializeCompanionPairVerifyServerFromDpapiFile(
        const std::wstring& credentialFile,
        const std::string& expectedUsbBinding,
        CompanionPairVerifyServer& server);

    // Explicit operator-import path. Requires a separately authenticated peer
    // identifier/key; does not infer enrollment, Owner status or Sidecar admission.
    // Enrollment loaders deliberately reject this distinct record format.
    // m3Profile selects the outbound-M3 proof shape for this experimental
    // imported clone only. IdentifierAndSignature (default) keeps the ordinary
    // 3-part transcript; SignatureOnly emits the two-ephemeral profile observed
    // on the live Mac controller branch. Incoming-M2 trust policy and the wire
    // auth type are unchanged either way.
    HRESULT InitializeCompanionImportedClientFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyClient& client,
        CompanionM3ProofProfile m3Profile = CompanionM3ProofProfile::IdentifierAndSignature);
    HRESULT InitializeCompanionImportedServerFromDpapiFile(
        const std::wstring& credentialFile, const std::string& expectedUsbBinding,
        CompanionPairVerifyServer& server);

    // Loads a same-user DPAPI pending Pair-Setup identity so a later, new
    // Companion connection can retry with the same controller identity.
    HRESULT InitializeCompanionPendingIdentityFromDpapiFile(
        const std::wstring& credentialFile,
        const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity);

    // Loads only a verified Pair-Setup result and keeps its local altIRK
    // page-locked for host-side Companion Link identity advertisements.
    HRESULT InitializeCompanionTrustedIdentityFromDpapiFile(
        const std::wstring& credentialFile,
        const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity);

    // Explicitly loads an operator-supplied 16-byte local_alt_irk bound to
    // expectedUsbBinding for Companion Link TXT advertisement only.
    HRESULT InitializeCompanionImportedIrkFromDpapiFile(
        const std::wstring& credentialFile,
        const std::string& expectedUsbBinding,
        CompanionLocalIdentity& identity);
}
