#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace OpenSidecar::Companion {

#if defined(_M_ARM64)
inline constexpr wchar_t OpenSslCryptoDll[] = L"libcrypto-3-arm64.dll";
#else
inline constexpr wchar_t OpenSslCryptoDll[] = L"libcrypto-3-x64.dll";
#endif

inline constexpr std::size_t Srp3072SaltBytes = 16;
inline constexpr std::size_t Srp3072PublicBytes = 384;
inline constexpr std::size_t Srp3072DigestBytes = 64;
inline constexpr std::size_t Srp3072PrivateBytes = 32;

enum class Srp3072Status {
    Success,
    ProviderUnavailable,
    InvalidState,
    InvalidPassword,
    InvalidChallenge,
    RandomFailure,
    CryptoFailure,
    ServerProofMismatch,
};

enum class Srp3072PasswordKind : std::uint8_t {
    NumericPin,
    PairingUuid,
    FirmwarePublic
};

struct Srp3072M3 {
    std::array<std::uint8_t, Srp3072PublicBytes> publicKey{};
    std::array<std::uint8_t, Srp3072DigestBytes> proof{};
};

// One Companion Pair-Setup SRP-3072/SHA-512 exchange. The provider DLL must
// be bundled beside the executable for the target architecture. Password input is
// a numeric PIN, the canonical UUIDString used by profile 10, or the exact
// firmware-defined public Pair-Setup value used only by that explicit profile.
class CompanionSrp3072Client final {
public:
    CompanionSrp3072Client();
    ~CompanionSrp3072Client();
    CompanionSrp3072Client(const CompanionSrp3072Client&) = delete;
    CompanionSrp3072Client& operator=(const CompanionSrp3072Client&) = delete;
    CompanionSrp3072Client(CompanionSrp3072Client&&) = delete;
    CompanionSrp3072Client& operator=(CompanionSrp3072Client&&) = delete;

    bool ProviderAvailable() const noexcept;

    Srp3072Status Start(Srp3072PasswordKind passwordKind, std::string_view password,
        const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
        const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
        Srp3072M3& m3) noexcept;

    // M4 is accepted once. On success the SRP session key can be consumed
    // once by the future Pair-Setup M5 encryption layer, then is erased here.
    Srp3072Status VerifyM4(
        const std::array<std::uint8_t, Srp3072DigestBytes>& serverProof) noexcept;
    bool TakeSessionKey(
        std::array<std::uint8_t, Srp3072DigestBytes>& sessionKey) noexcept;
    void Abort() noexcept;

#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
    // Deterministic ephemeral injection is available only to the isolated test
    // target. Never define this macro for the application build.
    Srp3072Status StartForTesting(Srp3072PasswordKind passwordKind, std::string_view password,
        const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
        const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
        const std::array<std::uint8_t, Srp3072PrivateBytes>& privateValue,
        Srp3072M3& m3) noexcept;
#endif

private:
    struct Impl;
    std::unique_ptr<Impl> m_impl;
};

} // namespace OpenSidecar::Companion
