#pragma once

#include "CompanionPairVerify.h"

namespace OpenSidecar
{
    // Imports a raw 32-byte Ed25519 seed, checks its derived public key against
    // the enrolled value, and returns a signer whose secret lifetime is bound
    // to the callback. The secret page must be lockable by the current process.
    HRESULT CreateSodiumEd25519IdentitySigner(
        const uint8_t* seed, size_t seedSize,
        const CompanionSigningPublicKey& expectedPublicKey,
        CompanionIdentitySigner& signer);

    CompanionPeerSignatureVerifier CreateSodiumEd25519PeerVerifier();
    bool RunSodiumEd25519KnownAnswerTest();
}
