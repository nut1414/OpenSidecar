#include "CompanionSrp3072.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <initializer_list>
#include <limits>
#include <memory>
#include <vector>

namespace OpenSidecar::Companion {
namespace {

struct bignum_st;
struct bignum_ctx;
using BIGNUM = bignum_st;
using BN_CTX = bignum_ctx;
using BNNew = BIGNUM* (__cdecl*)();
using BNClearFree = void (__cdecl*)(BIGNUM*);
using BNCtxNew = BN_CTX* (__cdecl*)();
using BNCtxFree = void (__cdecl*)(BN_CTX*);
using BNBin2Bn = BIGNUM* (__cdecl*)(const unsigned char*, int, BIGNUM*);
using BNBn2Bin = int (__cdecl*)(const BIGNUM*, unsigned char*);
using BNBn2BinPad = int (__cdecl*)(const BIGNUM*, unsigned char*, int);
using BNHextoBn = int (__cdecl*)(BIGNUM**, const char*);
using BNNumbits = int (__cdecl*)(const BIGNUM*);
using BNCmp = int (__cdecl*)(const BIGNUM*, const BIGNUM*);
using BNIsZero = int (__cdecl*)(const BIGNUM*);
using BNAdd = int (__cdecl*)(BIGNUM*, const BIGNUM*, const BIGNUM*);
using BNMul = int (__cdecl*)(BIGNUM*, const BIGNUM*, const BIGNUM*, BN_CTX*);
using BNModMul = int (__cdecl*)(BIGNUM*, const BIGNUM*, const BIGNUM*, const BIGNUM*, BN_CTX*);
using BNModSub = int (__cdecl*)(BIGNUM*, const BIGNUM*, const BIGNUM*, const BIGNUM*, BN_CTX*);
using BNModExpConstTime = int (__cdecl*)(BIGNUM*, const BIGNUM*, const BIGNUM*, const BIGNUM*, BN_CTX*, void*);
using CryptoMemcmp = int (__cdecl*)(const void*, const void*, std::size_t);

struct OpenSslApi final {
    HMODULE module = nullptr;
    BNNew bnNew = nullptr;
    BNClearFree bnClearFree = nullptr;
    BNCtxNew bnCtxNew = nullptr;
    BNCtxFree bnCtxFree = nullptr;
    BNBin2Bn bnBin2Bn = nullptr;
    BNBn2Bin bnBn2Bin = nullptr;
    BNBn2BinPad bnBn2BinPad = nullptr;
    BNHextoBn bnHex2Bn = nullptr;
    BNNumbits bnNumBits = nullptr;
    BNCmp bnCmp = nullptr;
    BNIsZero bnIsZero = nullptr;
    BNAdd bnAdd = nullptr;
    BNMul bnMul = nullptr;
    BNModMul bnModMul = nullptr;
    BNModSub bnModSub = nullptr;
    BNModExpConstTime bnModExpConstTime = nullptr;
    CryptoMemcmp cryptoMemcmp = nullptr;

    OpenSslApi() noexcept {
        std::array<wchar_t, 32768> exePath{};
        const DWORD length = GetModuleFileNameW(nullptr, exePath.data(),
            static_cast<DWORD>(exePath.size()));
        if (length == 0 || length >= exePath.size()) return;

        const auto dllPath = std::filesystem::path(exePath.data()).parent_path()
            / L"libcrypto-3-x64.dll";
        module = LoadLibraryExW(dllPath.c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
        if (!module) return;

#define LOAD_OPENSSL(member, symbol) \
        do { \
            const FARPROC address = GetProcAddress(module, symbol); \
            if (!address || sizeof(address) != sizeof(member)) { FreeLibrary(module); module = nullptr; return; } \
            std::memcpy(&member, &address, sizeof(member)); \
        } while (false)
        LOAD_OPENSSL(bnNew, "BN_new");
        LOAD_OPENSSL(bnClearFree, "BN_clear_free");
        LOAD_OPENSSL(bnCtxNew, "BN_CTX_new");
        LOAD_OPENSSL(bnCtxFree, "BN_CTX_free");
        LOAD_OPENSSL(bnBin2Bn, "BN_bin2bn");
        LOAD_OPENSSL(bnBn2Bin, "BN_bn2bin");
        LOAD_OPENSSL(bnBn2BinPad, "BN_bn2binpad");
        LOAD_OPENSSL(bnHex2Bn, "BN_hex2bn");
        LOAD_OPENSSL(bnNumBits, "BN_num_bits");
        LOAD_OPENSSL(bnCmp, "BN_cmp");
        LOAD_OPENSSL(bnIsZero, "BN_is_zero");
        LOAD_OPENSSL(bnAdd, "BN_add");
        LOAD_OPENSSL(bnMul, "BN_mul");
        LOAD_OPENSSL(bnModMul, "BN_mod_mul");
        LOAD_OPENSSL(bnModSub, "BN_mod_sub");
        LOAD_OPENSSL(bnModExpConstTime, "BN_mod_exp_mont_consttime");
        LOAD_OPENSSL(cryptoMemcmp, "CRYPTO_memcmp");
#undef LOAD_OPENSSL
    }

    ~OpenSslApi() { if (module) FreeLibrary(module); }
    OpenSslApi(const OpenSslApi&) = delete;
    OpenSslApi& operator=(const OpenSslApi&) = delete;
    bool Ready() const noexcept { return module != nullptr; }
};

struct BnClearDeleter {
    BNClearFree freeFunction = nullptr;
    void operator()(BIGNUM* value) const noexcept { if (value && freeFunction) freeFunction(value); }
};
struct BnContextDeleter {
    BNCtxFree freeFunction = nullptr;
    void operator()(BN_CTX* value) const noexcept { if (value && freeFunction) freeFunction(value); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnClearDeleter>;
using BnContextPtr = std::unique_ptr<BN_CTX, BnContextDeleter>;

struct BytePart { const std::uint8_t* data; std::size_t size; };

template<class T>
struct WipeOnExit final {
    T& value;
    explicit WipeOnExit(T& input) noexcept : value(input) {}
    ~WipeOnExit() {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size() * sizeof(typename T::value_type));
    }
};

bool Sha512(std::initializer_list<BytePart> parts,
    std::array<std::uint8_t, Srp3072DigestBytes>& digest) noexcept {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<std::uint8_t> object;
    bool okay = false;
    ULONG objectLength = 0;
    ULONG resultLength = 0;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm,
        BCRYPT_SHA512_ALGORITHM, nullptr, 0);
    if (status >= 0) status = BCryptGetProperty(algorithm,
        BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectLength),
        sizeof(objectLength), &resultLength, 0);
    if (status >= 0 && resultLength == sizeof(objectLength) && objectLength != 0) {
        try { object.resize(objectLength); }
        catch (...) { status = static_cast<NTSTATUS>(0xC0000017L); }
    } else if (status >= 0) status = static_cast<NTSTATUS>(0xC000000DL);
    if (status >= 0) status = BCryptCreateHash(algorithm, &hash,
        object.data(), objectLength, nullptr, 0, 0);
    for (const auto& part : parts) {
        if (status < 0 || part.size > static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())) break;
        if (part.size != 0) status = BCryptHashData(hash,
            const_cast<PUCHAR>(part.data), static_cast<ULONG>(part.size), 0);
    }
    if (status >= 0) status = BCryptFinishHash(hash, digest.data(),
        static_cast<ULONG>(digest.size()), 0);
    okay = status >= 0;
    if (hash) BCryptDestroyHash(hash);
    if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    if (!object.empty()) SecureZeroMemory(object.data(), object.size());
    if (!okay) SecureZeroMemory(digest.data(), digest.size());
    return okay;
}

bool IsNumericPin(std::string_view pin) noexcept {
    if (pin.size() < 4 || pin.size() > 8) return false;
    for (const char value : pin) if (value < '0' || value > '9') return false;
    return true;
}

bool IsPairingUuid(std::string_view value) noexcept {
    if (value.size() != 36) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (value[i] != '-') return false;
        } else {
            const char c = value[i];
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
                return false;
        }
    }
    return true;
}

bool IsValidPassword(Srp3072PasswordKind kind, std::string_view password) noexcept {
    switch (kind) {
    case Srp3072PasswordKind::NumericPin: return IsNumericPin(password);
    case Srp3072PasswordKind::PairingUuid: return IsPairingUuid(password);
    case Srp3072PasswordKind::FirmwarePublic: return password == "public";
    default: return false;
    }
}

bool ImportBn(const OpenSslApi& api, const std::uint8_t* bytes,
    std::size_t length, BnPtr& result) noexcept {
    if (length > static_cast<std::size_t>(INT_MAX)) return false;
    BIGNUM* value = api.bnBin2Bn(bytes, static_cast<int>(length), nullptr);
    if (!value) return false;
    result.reset(value);
    return true;
}

bool ExportMinimal(const OpenSslApi& api, const BIGNUM* value,
    std::vector<std::uint8_t>& bytes) {
    const int bits = api.bnNumBits(value);
    if (bits < 0) return false;
    const auto length = static_cast<std::size_t>((bits + 7) / 8);
    if (length == 0) { bytes.clear(); return true; }
    bytes.resize(length);
    return api.bnBn2Bin(value, bytes.data()) == static_cast<int>(length);
}

constexpr char Prime3072Hex[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF";

} // namespace

struct CompanionSrp3072Client::Impl {
    enum class State { Fresh, WaitingM4, Verified, Consumed, Failed };
    OpenSslApi api;
    State state = State::Fresh;
    std::array<std::uint8_t, Srp3072DigestBytes> expectedServerProof{};
    std::array<std::uint8_t, Srp3072DigestBytes> sessionKey{};

    Srp3072Status Start(std::string_view password,
        const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
        const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
        const std::array<std::uint8_t, Srp3072PrivateBytes>& privateValue,
        Srp3072M3& m3) noexcept {
        SecureZeroMemory(&m3, sizeof(m3));
        if (state != State::Fresh) return Srp3072Status::InvalidState;
        state = State::Failed;
        if (!api.Ready()) return Srp3072Status::ProviderUnavailable;
        std::uint8_t privateAggregate = 0;
        for (const auto value : privateValue) privateAggregate |= value;
        if (privateAggregate == 0) return Srp3072Status::InvalidChallenge;

        bool success = false;
        std::array<std::uint8_t, Srp3072DigestBytes> innerPasswordHash{};
        std::array<std::uint8_t, Srp3072DigestBytes> xHash{};
        std::array<std::uint8_t, Srp3072DigestBytes> multiplierHash{};
        std::array<std::uint8_t, Srp3072DigestBytes> scramblingHash{};
        std::array<std::uint8_t, Srp3072DigestBytes> hashN{};
        std::array<std::uint8_t, Srp3072DigestBytes> hashG{};
        std::array<std::uint8_t, Srp3072DigestBytes> proofXor{};
        std::array<std::uint8_t, Srp3072DigestBytes> pairSetupHash{};
        std::array<std::uint8_t, Srp3072DigestBytes> sharedKey{};
        std::array<std::uint8_t, Srp3072PublicBytes> paddedA{};
        std::array<std::uint8_t, Srp3072PublicBytes> paddedG{};
        paddedG.back() = 5;
        std::array<std::uint8_t, 64> passwordInput{};
        const WipeOnExit wipeInner{ innerPasswordHash };
        const WipeOnExit wipeX{ xHash };
        const WipeOnExit wipeK{ multiplierHash };
        const WipeOnExit wipeU{ scramblingHash };
        const WipeOnExit wipeHashN{ hashN };
        const WipeOnExit wipeHashG{ hashG };
        const WipeOnExit wipeXor{ proofXor };
        const WipeOnExit wipePairSetup{ pairSetupHash };
        const WipeOnExit wipeSharedKey{ sharedKey };
        const WipeOnExit wipePaddedA{ paddedA };
        const WipeOnExit wipePaddedG{ paddedG };
        const WipeOnExit wipePasswordInput{ passwordInput };
        constexpr char passwordPrefix[] = "Pair-Setup:";
        std::memcpy(passwordInput.data(), passwordPrefix, sizeof(passwordPrefix) - 1);
        std::memcpy(passwordInput.data() + sizeof(passwordPrefix) - 1,
            password.data(), password.size());
        const std::size_t passwordInputSize = sizeof(passwordPrefix) - 1 + password.size();

        try {
            BIGNUM* rawN = nullptr;
            if (api.bnHex2Bn(&rawN, Prime3072Hex) != static_cast<int>(sizeof(Prime3072Hex) - 1) || !rawN) {
                if (rawN) api.bnClearFree(rawN);
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                return Srp3072Status::CryptoFailure;
            }
            BnPtr n(rawN, BnClearDeleter{ api.bnClearFree });
            BnPtr g(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr b(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr a(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr x(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr u(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr k(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr v(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr kv(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr base(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr ux(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr exponent(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr publicA(nullptr, BnClearDeleter{ api.bnClearFree });
            BnPtr shared(nullptr, BnClearDeleter{ api.bnClearFree });
            BnContextPtr context(api.bnCtxNew(), BnContextDeleter{ api.bnCtxFree });
            if (!context || !ImportBn(api, paddedG.data() + paddedG.size() - 1, 1, g) ||
                !ImportBn(api, serverPublic.data(), serverPublic.size(), b) ||
                !ImportBn(api, privateValue.data(), privateValue.size(), a) ||
                !api.bnNew || !(x.reset(api.bnNew()), x) || !(u.reset(api.bnNew()), u) ||
                !(k.reset(api.bnNew()), k) || !(v.reset(api.bnNew()), v) ||
                !(kv.reset(api.bnNew()), kv) || !(base.reset(api.bnNew()), base) ||
                !(ux.reset(api.bnNew()), ux) || !(exponent.reset(api.bnNew()), exponent) ||
                !(publicA.reset(api.bnNew()), publicA) || !(shared.reset(api.bnNew()), shared)) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                return Srp3072Status::CryptoFailure;
            }
            if (api.bnIsZero(b.get()) || api.bnCmp(b.get(), n.get()) >= 0) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                return Srp3072Status::InvalidChallenge;
            }

            std::vector<std::uint8_t> nMinimal;
            const WipeOnExit wipeNMinimal{ nMinimal };
            if (!ExportMinimal(api, n.get(), nMinimal) ||
                !Sha512({ BytePart{passwordInput.data(), passwordInputSize} }, innerPasswordHash) ||
                !Sha512({ BytePart{salt.data(), salt.size()},
                    BytePart{innerPasswordHash.data(), innerPasswordHash.size()} }, xHash) ||
                !Sha512({ BytePart{nMinimal.data(), nMinimal.size()},
                    BytePart{paddedG.data(), paddedG.size()} }, multiplierHash)) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                if (!nMinimal.empty()) SecureZeroMemory(nMinimal.data(), nMinimal.size());
                return Srp3072Status::CryptoFailure;
            }
            if (api.bnBin2Bn(xHash.data(), static_cast<int>(xHash.size()), x.get()) != x.get()) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                return Srp3072Status::CryptoFailure;
            }
            if (api.bnBin2Bn(multiplierHash.data(), static_cast<int>(multiplierHash.size()), k.get()) != k.get() ||
                api.bnModExpConstTime(v.get(), g.get(), x.get(), n.get(), context.get(), nullptr) != 1 ||
                api.bnModExpConstTime(publicA.get(), g.get(), a.get(), n.get(), context.get(), nullptr) != 1 ||
                api.bnBn2BinPad(publicA.get(), paddedA.data(), static_cast<int>(paddedA.size())) != static_cast<int>(paddedA.size())) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                return Srp3072Status::CryptoFailure;
            }
            if (!Sha512({ BytePart{paddedA.data(), paddedA.size()},
                    BytePart{serverPublic.data(), serverPublic.size()} }, scramblingHash) ||
                api.bnBin2Bn(scramblingHash.data(), static_cast<int>(scramblingHash.size()), u.get()) != u.get() ||
                api.bnModMul(kv.get(), k.get(), v.get(), n.get(), context.get()) != 1 ||
                api.bnModSub(base.get(), b.get(), kv.get(), n.get(), context.get()) != 1 ||
                api.bnIsZero(base.get()) || api.bnMul(ux.get(), u.get(), x.get(), context.get()) != 1 ||
                api.bnAdd(exponent.get(), a.get(), ux.get()) != 1 ||
                api.bnModExpConstTime(shared.get(), base.get(), exponent.get(), n.get(), context.get(), nullptr) != 1) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                return Srp3072Status::CryptoFailure;
            }

            std::vector<std::uint8_t> aMinimal;
            std::vector<std::uint8_t> bMinimal;
            std::vector<std::uint8_t> sharedMinimal;
            const WipeOnExit wipeAMinimal{ aMinimal };
            const WipeOnExit wipeBMinimal{ bMinimal };
            const WipeOnExit wipeSharedMinimal{ sharedMinimal };
            if (!ExportMinimal(api, publicA.get(), aMinimal) ||
                !ExportMinimal(api, b.get(), bMinimal) ||
                !ExportMinimal(api, shared.get(), sharedMinimal) ||
                aMinimal.empty() || bMinimal.empty() || sharedMinimal.empty() ||
                !Sha512({ BytePart{sharedMinimal.data(), sharedMinimal.size()} }, sharedKey) ||
                !Sha512({ BytePart{nMinimal.data(), nMinimal.size()} }, hashN)) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                if (!aMinimal.empty()) SecureZeroMemory(aMinimal.data(), aMinimal.size());
                if (!bMinimal.empty()) SecureZeroMemory(bMinimal.data(), bMinimal.size());
                if (!sharedMinimal.empty()) SecureZeroMemory(sharedMinimal.data(), sharedMinimal.size());
                return Srp3072Status::CryptoFailure;
            }
            const std::uint8_t generator = 5;
            if (!Sha512({ BytePart{&generator, 1} }, hashG) ||
                !Sha512({ BytePart{reinterpret_cast<const std::uint8_t*>("Pair-Setup"), 10} }, pairSetupHash)) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                SecureZeroMemory(aMinimal.data(), aMinimal.size());
                SecureZeroMemory(bMinimal.data(), bMinimal.size());
                SecureZeroMemory(sharedMinimal.data(), sharedMinimal.size());
                return Srp3072Status::CryptoFailure;
            }
            for (std::size_t i = 0; i < proofXor.size(); ++i) proofXor[i] = hashN[i] ^ hashG[i];
            std::size_t xorStart = 0;
            while (xorStart < proofXor.size() - 1 && proofXor[xorStart] == 0) ++xorStart;
            std::array<std::uint8_t, Srp3072DigestBytes * 3 + Srp3072SaltBytes + Srp3072PublicBytes * 2> proofInput{};
            const WipeOnExit wipeProofInput{ proofInput };
            std::size_t offset = 0;
            const auto append = [&proofInput, &offset](const std::uint8_t* value, std::size_t length) {
                std::memcpy(proofInput.data() + offset, value, length);
                offset += length;
            };
            append(proofXor.data() + xorStart, proofXor.size() - xorStart);
            append(pairSetupHash.data(), pairSetupHash.size());
            append(salt.data(), salt.size());
            append(aMinimal.data(), aMinimal.size());
            append(bMinimal.data(), bMinimal.size());
            append(sharedKey.data(), sharedKey.size());
            std::array<std::uint8_t, Srp3072DigestBytes> clientProof{};
            const WipeOnExit wipeClientProof{ clientProof };
            if (!Sha512({ BytePart{proofInput.data(), offset} }, clientProof) ||
                !Sha512({ BytePart{aMinimal.data(), aMinimal.size()},
                    BytePart{clientProof.data(), clientProof.size()},
                    BytePart{sharedKey.data(), sharedKey.size()} }, expectedServerProof)) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                SecureZeroMemory(aMinimal.data(), aMinimal.size());
                SecureZeroMemory(bMinimal.data(), bMinimal.size());
                SecureZeroMemory(sharedMinimal.data(), sharedMinimal.size());
                SecureZeroMemory(proofInput.data(), proofInput.size());
                SecureZeroMemory(clientProof.data(), clientProof.size());
                SecureZeroMemory(sharedKey.data(), sharedKey.size());
                return Srp3072Status::CryptoFailure;
            }
            if (api.bnBn2BinPad(publicA.get(), m3.publicKey.data(),
                    static_cast<int>(m3.publicKey.size())) != static_cast<int>(m3.publicKey.size())) {
                SecureZeroMemory(passwordInput.data(), passwordInput.size());
                SecureZeroMemory(nMinimal.data(), nMinimal.size());
                SecureZeroMemory(aMinimal.data(), aMinimal.size());
                SecureZeroMemory(bMinimal.data(), bMinimal.size());
                SecureZeroMemory(sharedMinimal.data(), sharedMinimal.size());
                SecureZeroMemory(proofInput.data(), proofInput.size());
                SecureZeroMemory(clientProof.data(), clientProof.size());
                SecureZeroMemory(sharedKey.data(), sharedKey.size());
                SecureZeroMemory(expectedServerProof.data(), expectedServerProof.size());
                return Srp3072Status::CryptoFailure;
            }
            m3.proof = clientProof;
            sessionKey = sharedKey;
            state = State::WaitingM4;
            success = true;
            SecureZeroMemory(passwordInput.data(), passwordInput.size());
            SecureZeroMemory(nMinimal.data(), nMinimal.size());
            SecureZeroMemory(aMinimal.data(), aMinimal.size());
            SecureZeroMemory(bMinimal.data(), bMinimal.size());
            SecureZeroMemory(sharedMinimal.data(), sharedMinimal.size());
            SecureZeroMemory(proofInput.data(), proofInput.size());
            SecureZeroMemory(clientProof.data(), clientProof.size());
            SecureZeroMemory(sharedKey.data(), sharedKey.size());
        } catch (...) {
            SecureZeroMemory(passwordInput.data(), passwordInput.size());
            SecureZeroMemory(expectedServerProof.data(), expectedServerProof.size());
            SecureZeroMemory(sessionKey.data(), sessionKey.size());
            state = State::Failed;
            return Srp3072Status::CryptoFailure;
        }
        if (!success) state = State::Failed;
        return success ? Srp3072Status::Success : Srp3072Status::CryptoFailure;
    }

    Srp3072Status StartRandom(std::string_view password,
        const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
        const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
        Srp3072M3& m3) noexcept {
        std::array<std::uint8_t, Srp3072PrivateBytes> privateValue{};
        const WipeOnExit wipePrivate{ privateValue };
        const NTSTATUS status = BCryptGenRandom(nullptr, privateValue.data(),
            static_cast<ULONG>(privateValue.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (status < 0) {
            state = State::Failed;
            SecureZeroMemory(privateValue.data(), privateValue.size());
            return Srp3072Status::RandomFailure;
        }
        const auto result = Start(password, salt, serverPublic, privateValue, m3);
        return result;
    }

    Srp3072Status Verify(const std::array<std::uint8_t, Srp3072DigestBytes>& proof) noexcept {
        if (state != State::WaitingM4) return Srp3072Status::InvalidState;
        if (!api.Ready()) { state = State::Failed; return Srp3072Status::ProviderUnavailable; }
        if (api.cryptoMemcmp(expectedServerProof.data(), proof.data(), proof.size()) != 0) {
            SecureZeroMemory(expectedServerProof.data(), expectedServerProof.size());
            SecureZeroMemory(sessionKey.data(), sessionKey.size());
            state = State::Failed;
            return Srp3072Status::ServerProofMismatch;
        }
        SecureZeroMemory(expectedServerProof.data(), expectedServerProof.size());
        state = State::Verified;
        return Srp3072Status::Success;
    }

    bool TakeKey(std::array<std::uint8_t, Srp3072DigestBytes>& key) noexcept {
        SecureZeroMemory(key.data(), key.size());
        if (state != State::Verified) return false;
        key = sessionKey;
        SecureZeroMemory(sessionKey.data(), sessionKey.size());
        state = State::Consumed;
        return true;
    }

    void Clear() noexcept {
        SecureZeroMemory(expectedServerProof.data(), expectedServerProof.size());
        SecureZeroMemory(sessionKey.data(), sessionKey.size());
        if (state == State::Fresh || state == State::WaitingM4 || state == State::Verified)
            state = State::Failed;
    }
};

CompanionSrp3072Client::CompanionSrp3072Client() : m_impl(std::make_unique<Impl>()) {}
CompanionSrp3072Client::~CompanionSrp3072Client() { Abort(); }

bool CompanionSrp3072Client::ProviderAvailable() const noexcept {
    return m_impl && m_impl->api.Ready();
}

Srp3072Status CompanionSrp3072Client::Start(Srp3072PasswordKind passwordKind,
    std::string_view password,
    const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
    const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
    Srp3072M3& m3) noexcept {
    if (!m_impl) return Srp3072Status::CryptoFailure;
    if (!m_impl->api.Ready()) return Srp3072Status::ProviderUnavailable;
    if (m_impl->state != Impl::State::Fresh) return Srp3072Status::InvalidState;
    if (!IsValidPassword(passwordKind, password)) { m_impl->state = Impl::State::Failed; return Srp3072Status::InvalidPassword; }
    return m_impl->StartRandom(password, salt, serverPublic, m3);
}

#if defined(OPENSIDECAR_COMPANION_SRP_TEST_HOOKS)
Srp3072Status CompanionSrp3072Client::StartForTesting(Srp3072PasswordKind passwordKind,
    std::string_view password,
    const std::array<std::uint8_t, Srp3072SaltBytes>& salt,
    const std::array<std::uint8_t, Srp3072PublicBytes>& serverPublic,
    const std::array<std::uint8_t, Srp3072PrivateBytes>& privateValue,
    Srp3072M3& m3) noexcept {
    if (!m_impl) return Srp3072Status::CryptoFailure;
    if (!IsValidPassword(passwordKind, password)) {
        m_impl->state = Impl::State::Failed;
        return Srp3072Status::InvalidPassword;
    }
    return m_impl->Start(password, salt, serverPublic, privateValue, m3);
}
#endif

Srp3072Status CompanionSrp3072Client::VerifyM4(
    const std::array<std::uint8_t, Srp3072DigestBytes>& serverProof) noexcept {
    return m_impl ? m_impl->Verify(serverProof) : Srp3072Status::CryptoFailure;
}

bool CompanionSrp3072Client::TakeSessionKey(
    std::array<std::uint8_t, Srp3072DigestBytes>& sessionKey) noexcept {
    return m_impl && m_impl->TakeKey(sessionKey);
}

void CompanionSrp3072Client::Abort() noexcept { if (m_impl) m_impl->Clear(); }

} // namespace OpenSidecar::Companion
