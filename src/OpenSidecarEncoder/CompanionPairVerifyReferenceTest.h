#pragma once

// Test-executable-only pipe bridge. Fixed RFC 8032 identity, no credential files,
// sockets, USB or device discovery. Python independently supplies M2 and checks M3.
static int RunPairVerifyReferenceTest(uint8_t authType,
    CompanionM3ProofProfile profile = CompanionM3ProofProfile::IdentifierAndSignature,
    bool omitAuth = false, bool callbackFlags1 = false)
{
    const auto readFrame = [](std::vector<uint8_t>& frame) {
        std::array<char, 16386> line{};
        if (!std::fgets(line.data(), static_cast<int>(line.size()), stdin)) return false;
        const auto size = std::strcspn(line.data(), "\r\n");
        if (!size || size > 16384 || size % 2 || line[size] == '\0') return false;
        frame.resize(size / 2);
        return FromHex(std::string_view(line.data(), size), frame.data(), frame.size());
    };
    const auto writeFrame = [](const std::vector<uint8_t>& frame) {
        for (const auto byte : frame) std::printf("%02x", static_cast<unsigned>(byte));
        std::printf("\n");
        std::fflush(stdout);
    };
    constexpr char localId[] = "reference-host";
    constexpr char peerId[] = "reference-peer";
    CompanionSigningPublicKey publicKey{};
    CompanionIdentitySigner signer;
    if (!CreateTestSigner(publicKey, signer)) return 70;
    CompanionPairVerifyClient client;
    if (FAILED(client.Initialize(reinterpret_cast<const uint8_t*>(localId), sizeof(localId) - 1,
        reinterpret_cast<const uint8_t*>(peerId), sizeof(peerId) - 1, publicKey,
        authType, signer, CreateSodiumEd25519PeerVerifier(), profile))) return 71;
    if (FAILED(client.SelectAuthFieldMode(omitAuth ? CompanionAuthFieldMode::Omitted : CompanionAuthFieldMode::Explicit))) return 78;
    if (callbackFlags1 && FAILED(client.SelectCallbackFlags1Profile())) return 80;
    CompanionPairVerifyM1 m1;
    if (FAILED(client.Start(m1))) return 72;
    if (SUCCEEDED(client.SelectAuthFieldMode(CompanionAuthFieldMode::Explicit))) return 79;
    writeFrame(m1.WireFrame);
    std::vector<uint8_t> input, m3;
    if (!readFrame(input)) return 73;
    if (FAILED(client.ReceiveM2Frame(input.data(), input.size(), m3))) {
        std::puts("M2_REJECTED");
        std::printf("M2_CANDIDATES %d %d\n", client.LastM2TwoEphemeralSignature(), client.LastM2ReversedSignature());
        return client.State() == CompanionPairVerifyState::Failed ? 0 : 74;
    }
    if (client.State() != CompanionPairVerifyState::WaitingM4 ||
        client.VerifiedPeerIdentifier() || client.VerifiedPeerSigningKey()) return 75;
    writeFrame(m3);
    if (!readFrame(input)) return 76;
    RapportX25519Key send{}, receive{};
    std::array<uint8_t, 64> proof{};
    const auto hr = client.FinishM4Frame(input.data(), input.size(), false, send, receive, proof);
    bool cleared = true;
    for (auto b : send) cleared &= b == 0;
    for (auto b : receive) cleared &= b == 0;
    for (auto b : proof) cleared &= b == 0;
    const bool accepted = SUCCEEDED(hr) && client.State() == CompanionPairVerifyState::CompanionVerified &&
        client.VerifiedPeerIdentifier() && client.VerifiedPeerSigningKey();
    const bool rejected = FAILED(hr) && client.State() == CompanionPairVerifyState::Failed && cleared &&
        !client.VerifiedPeerIdentifier() && !client.VerifiedPeerSigningKey();
    SecureZeroMemory(send.data(), send.size());
    SecureZeroMemory(receive.data(), receive.size());
    SecureZeroMemory(proof.data(), proof.size());
    if (!accepted && !rejected) return 77;
    std::puts(accepted ? "M4_ACCEPTED" : "M4_REJECTED_KEYS_CLEARED");
    return 0;
}
