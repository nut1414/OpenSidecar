#include "ModeOwnerJournal.h"

#include "../OpenSidecarUsbModeFilter/ModeRequestFilterProtocol.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <limits>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")

namespace OpenSidecar::ModeOwner
{
    namespace
    {
        constexpr uint32_t c_RecordMagic = 0x4D534F4A; // "JOSM" in little endian
        constexpr uint16_t c_RecordVersion = 2;
        constexpr wchar_t c_RegistryPath[] = L"SOFTWARE\\OpenSidecarModeOwnerJournal";
        constexpr wchar_t c_RecordValueName[] = L"TransactionV2";
        constexpr wchar_t c_MutexName[] = L"Global\\OpenSidecar.ModeOwnerJournal.v1";
        constexpr wchar_t c_ProtectedSddl[] = L"D:P(A;;KA;;;SY)(A;;KA;;;BA)";
        constexpr wchar_t c_ProtectedMutexSddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
        constexpr ULONG c_SetMode3TransferInvoked = 0x00000001;

#pragma pack(push, 1)
        struct PackedDiskRecord final
        {
            uint32_t Magic;
            uint16_t Version;
            uint16_t Size;
            uint64_t Sequence;
            uint64_t PreviousSequence;
            UCHAR OperationId[16];
            uint32_t State;
            UCHAR ExpectedGetModeReply[4];
            uint32_t EvidenceFlags;
            uint32_t ActiveConfiguration;
            uint32_t AdvertisedConfigurationCount;
            uint32_t NcmFunctionalDescriptorCount;
            uint32_t CdcUnionDescriptorCount;
            uint32_t UnionFunctionPdoCandidateCount;
            uint32_t ReplyPresent;
            ULONG ReplySize;
            ULONG ReplyVersion;
            ULONG ReplyOperation;
            DWORD OuterWin32Error;
            LONG OperationStatus;
            uint32_t TransferInvokedKnown;
            uint32_t TransferInvoked;
            ULONG BytesTransferred;
            ULONG ModeBeforeRequestBytes;
            ULONG Flags;
            UCHAR ModeBeforeRequest[4];
            UCHAR Data[4];
            uint32_t PostObservationReceiptPresent;
            uint64_t PostObservationSequence;
            uint32_t Crc32;
        };
#pragma pack(pop)
        static_assert(sizeof(PackedDiskRecord) <= (std::numeric_limits<uint16_t>::max)());

        constexpr uint32_t c_EvidenceFresh = 0x00000001;
        constexpr uint32_t c_EvidencePnpComplete = 0x00000002;
        constexpr uint32_t c_EvidenceDescriptorsComplete = 0x00000004;
        constexpr uint32_t c_EvidenceSameTargetBracketed = 0x00000008;
        constexpr uint32_t c_EvidenceOneAppleTarget = 0x00000010;
        constexpr uint32_t c_EvidenceOneReadyFilter = 0x00000020;
        constexpr uint32_t c_EvidencePreviousGetModeBaselineMatched = 0x00000040;
        constexpr uint32_t c_EvidenceOperatorConfirmed = 0x00000080;
        constexpr uint32_t c_EvidenceGetModeTransferComplete = 0x00000100;
        constexpr uint32_t c_AllEvidenceFlags = 0x000001FF;

        class UniqueHandle final
        {
        public:
            explicit UniqueHandle(HANDLE handle = nullptr) noexcept : m_Handle(handle) {}
            ~UniqueHandle() { if (m_Handle && m_Handle != INVALID_HANDLE_VALUE) CloseHandle(m_Handle); }
            UniqueHandle(const UniqueHandle&) = delete;
            UniqueHandle& operator=(const UniqueHandle&) = delete;
            UniqueHandle(UniqueHandle&& other) noexcept : m_Handle(other.m_Handle)
            { other.m_Handle = nullptr; }
            UniqueHandle& operator=(UniqueHandle&& other) noexcept
            {
                if (this != &other)
                {
                    if (m_Handle && m_Handle != INVALID_HANDLE_VALUE) CloseHandle(m_Handle);
                    m_Handle = other.m_Handle;
                    other.m_Handle = nullptr;
                }
                return *this;
            }
            HANDLE Get() const noexcept { return m_Handle; }
            HANDLE Release() noexcept
            {
                const HANDLE result = m_Handle;
                m_Handle = nullptr;
                return result;
            }
        private:
            HANDLE m_Handle;
        };

        class LocalMemory final
        {
        public:
            explicit LocalMemory(void* value = nullptr) noexcept : m_Value(value) {}
            ~LocalMemory() { if (m_Value) LocalFree(m_Value); }
            LocalMemory(const LocalMemory&) = delete;
            LocalMemory& operator=(const LocalMemory&) = delete;
            LocalMemory(LocalMemory&& other) noexcept : m_Value(other.m_Value)
            { other.m_Value = nullptr; }
            LocalMemory& operator=(LocalMemory&& other) noexcept
            {
                if (this != &other)
                {
                    if (m_Value) LocalFree(m_Value);
                    m_Value = other.m_Value;
                    other.m_Value = nullptr;
                }
                return *this;
            }
            void* Get() const noexcept { return m_Value; }
        private:
            void* m_Value;
        };

        class RegistryKey final
        {
        public:
            RegistryKey() noexcept = default;
            ~RegistryKey() { if (m_Key) RegCloseKey(m_Key); }
            RegistryKey(const RegistryKey&) = delete;
            RegistryKey& operator=(const RegistryKey&) = delete;
            HKEY* Address() noexcept { return &m_Key; }
            HKEY Get() const noexcept { return m_Key; }
        private:
            HKEY m_Key = nullptr;
        };

        bool BuildProtectedSecurityDescriptor(LocalMemory& descriptor,
            SECURITY_ATTRIBUTES& attributes, DWORD& error,
            const wchar_t* sddl = c_ProtectedSddl) noexcept
        {
            PSECURITY_DESCRIPTOR raw = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl, SDDL_REVISION_1, &raw, nullptr))
            {
                error = GetLastError();
                return false;
            }
            descriptor = LocalMemory(raw);
            attributes = {};
            attributes.nLength = sizeof(attributes);
            attributes.lpSecurityDescriptor = raw;
            attributes.bInheritHandle = FALSE;
            error = ERROR_SUCCESS;
            return true;
        }

        bool GetWellKnownSid(WELL_KNOWN_SID_TYPE type, std::vector<BYTE>& storage,
            PSID& sid) noexcept
        {
            sid = nullptr;
            try { storage.resize(SECURITY_MAX_SID_SIZE); }
            catch (...) { return false; }
            DWORD size = static_cast<DWORD>(storage.size());
            if (!CreateWellKnownSid(type, nullptr, storage.data(), &size)) return false;
            sid = storage.data();
            return true;
        }

        bool ValidateProtectedSecurity(HANDLE handle, SE_OBJECT_TYPE objectType,
            ACCESS_MASK expectedMask, DWORD& error) noexcept
        {
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR raw = nullptr;
            const DWORD securityResult = GetSecurityInfo(handle, objectType,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &owner, nullptr, &dacl, nullptr, &raw);
            LocalMemory descriptor(raw);
            if (securityResult != ERROR_SUCCESS)
            {
                error = securityResult;
                return false;
            }
            if (!owner || !dacl)
            {
                error = ERROR_INVALID_SECURITY_DESCR;
                return false;
            }

            SECURITY_DESCRIPTOR_CONTROL control = 0;
            DWORD revision = 0;
            if (!GetSecurityDescriptorControl(raw, &control, &revision) ||
                (control & (SE_DACL_PRESENT | SE_DACL_PROTECTED)) !=
                    (SE_DACL_PRESENT | SE_DACL_PROTECTED))
            {
                error = ERROR_INVALID_SECURITY_DESCR;
                return false;
            }

            std::vector<BYTE> systemStorage;
            std::vector<BYTE> adminStorage;
            PSID systemSid = nullptr;
            PSID adminSid = nullptr;
            if (!GetWellKnownSid(WinLocalSystemSid, systemStorage, systemSid) ||
                !GetWellKnownSid(WinBuiltinAdministratorsSid, adminStorage, adminSid))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            if (!EqualSid(owner, systemSid))
            {
                error = ERROR_INVALID_OWNER;
                return false;
            }

            ACL_SIZE_INFORMATION aclInfo{};
            if (!GetAclInformation(dacl, &aclInfo, sizeof(aclInfo), AclSizeInformation) ||
                aclInfo.AceCount != 2)
            {
                error = ERROR_INVALID_ACL;
                return false;
            }
            bool systemAllowed = false;
            bool administratorsAllowed = false;
            for (DWORD index = 0; index < aclInfo.AceCount; ++index)
            {
                void* rawAce = nullptr;
                if (!GetAce(dacl, index, &rawAce) || !rawAce)
                {
                    error = ERROR_INVALID_ACL;
                    return false;
                }
                auto* header = static_cast<ACE_HEADER*>(rawAce);
                if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceFlags != 0)
                {
                    error = ERROR_INVALID_ACL;
                    return false;
                }
                auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(rawAce);
                PSID aceSid = &ace->SidStart;
                if (ace->Mask != expectedMask)
                {
                    error = ERROR_INVALID_ACL;
                    return false;
                }
                if (EqualSid(aceSid, systemSid) && !systemAllowed)
                    systemAllowed = true;
                else if (EqualSid(aceSid, adminSid) && !administratorsAllowed)
                    administratorsAllowed = true;
                else
                {
                    error = ERROR_INVALID_ACL;
                    return false;
                }
            }
            if (!systemAllowed || !administratorsAllowed)
            {
                error = ERROR_INVALID_ACL;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

        bool IsUnimpersonatedLocalSystem(DWORD& error) noexcept
        {
            HANDLE threadToken = nullptr;
            if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &threadToken))
            {
                CloseHandle(threadToken);
                error = ERROR_ACCESS_DENIED;
                return false;
            }
            if (GetLastError() != ERROR_NO_TOKEN)
            {
                error = GetLastError();
                return false;
            }

            HANDLE processToken = nullptr;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &processToken))
            {
                error = GetLastError();
                return false;
            }
            UniqueHandle tokenGuard(processToken);
            DWORD required = 0;
            (void)GetTokenInformation(processToken, TokenUser, nullptr, 0, &required);
            if (required < sizeof(TOKEN_USER))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_INVALID_DATA;
                return false;
            }
            std::vector<BYTE> tokenBuffer;
            try { tokenBuffer.resize(required); }
            catch (...) { error = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (!GetTokenInformation(processToken, TokenUser, tokenBuffer.data(),
                    required, &required))
            {
                error = GetLastError();
                return false;
            }
            std::vector<BYTE> systemStorage;
            PSID systemSid = nullptr;
            if (!GetWellKnownSid(WinLocalSystemSid, systemStorage, systemSid))
            {
                error = GetLastError();
                if (error == ERROR_SUCCESS) error = ERROR_NOT_ENOUGH_MEMORY;
                return false;
            }
            auto* user = reinterpret_cast<TOKEN_USER*>(tokenBuffer.data());
            if (!EqualSid(user->User.Sid, systemSid))
            {
                error = ERROR_ACCESS_DENIED;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }

        class MachineJournalMutex final
        {
        public:
            MachineJournalMutex() noexcept = default;
            ~MachineJournalMutex()
            {
                if (m_Owned) (void)ReleaseMutex(m_Handle.Get());
            }
            MachineJournalMutex(const MachineJournalMutex&) = delete;
            MachineJournalMutex& operator=(const MachineJournalMutex&) = delete;

            bool Acquire(DWORD& error) noexcept
            {
                if (!IsUnimpersonatedLocalSystem(error)) return false;
                LocalMemory descriptor;
                SECURITY_ATTRIBUTES attributes{};
                if (!BuildProtectedSecurityDescriptor(descriptor, attributes, error,
                        c_ProtectedMutexSddl))
                    return false;
                HANDLE mutex = CreateMutexW(&attributes, FALSE, c_MutexName);
                if (!mutex)
                {
                    error = GetLastError();
                    return false;
                }
                m_Handle = UniqueHandle(mutex);
                // The kernel maps the SDDL's generic GA to object-specific
                // rights when it creates the mutex, so the stored ACE mask is
                // MUTEX_ALL_ACCESS (0x001F0001), never GENERIC_ALL. Comparing
                // with GENERIC_ALL failed every start with ERROR_INVALID_ACL
                // (observed on hardware, Stage A3 2026-11-04 03:21).
                if (!ValidateProtectedSecurity(mutex, SE_KERNEL_OBJECT,
                        MUTEX_ALL_ACCESS, error))
                    return false;
                const DWORD wait = WaitForSingleObject(mutex, 30000);
                if (wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED)
                {
                    error = wait == WAIT_FAILED ? GetLastError() : ERROR_TIMEOUT;
                    return false;
                }
                m_Owned = true;
                error = ERROR_SUCCESS;
                return true;
            }

            HANDLE DetachHandle() noexcept
            {
                m_Owned = false;
                return m_Handle.Release();
            }

        private:
            UniqueHandle m_Handle;
            bool m_Owned = false;
        };

        uint32_t Crc32(const void* data, size_t length) noexcept
        {
            const auto* bytes = static_cast<const UCHAR*>(data);
            uint32_t crc = 0xFFFFFFFF;
            for (size_t i = 0; i < length; ++i)
            {
                crc ^= bytes[i];
                for (unsigned bit = 0; bit < 8; ++bit)
                    crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
            }
            return ~crc;
        }

        bool OperationIdIsNonzero(const UCHAR id[16]) noexcept
        {
            UCHAR aggregate = 0;
            for (size_t i = 0; i < 16; ++i) aggregate |= id[i];
            return aggregate != 0;
        }

        bool AttachmentTokenIsNonzero(const UCHAR token[16]) noexcept
        {
            UCHAR aggregate = 0;
            for (size_t i = 0; i < 16; ++i) aggregate |= token[i];
            return aggregate != 0;
        }

        bool IsValidRecord(const PackedDiskRecord& record) noexcept
        {
            if (record.Magic != c_RecordMagic || record.Version != c_RecordVersion ||
                record.Size != sizeof(PackedDiskRecord) || record.Sequence == 0 ||
                record.PreviousSequence >= record.Sequence ||
                !OperationIdIsNonzero(record.OperationId) ||
                record.EvidenceFlags & ~c_AllEvidenceFlags ||
                record.Crc32 != Crc32(&record, offsetof(PackedDiskRecord, Crc32)))
                return false;

            if (record.State != static_cast<uint32_t>(PersistedState::Armed) &&
                record.State != static_cast<uint32_t>(PersistedState::MayHaveBeenSent) &&
                record.State != static_cast<uint32_t>(PersistedState::ReplyRecorded))
                return false;
            if (record.ReplyPresent > 1 ||
                record.ModeBeforeRequestBytes > sizeof(record.ModeBeforeRequest) ||
                record.TransferInvokedKnown > 1 || record.TransferInvoked > 1 ||
                (record.Flags & ~c_SetMode3TransferInvoked) != 0)
                return false;
            if (record.State == static_cast<uint32_t>(PersistedState::Armed) &&
                (record.ReplyPresent != 0 || record.Flags != 0 ||
                    record.OuterWin32Error != ERROR_SUCCESS ||
                    record.OperationStatus != 0 || record.BytesTransferred != 0 ||
                    record.ModeBeforeRequestBytes != 0))
                return false;
            if (record.State == static_cast<uint32_t>(PersistedState::MayHaveBeenSent) &&
                (record.ReplyPresent != 0 || record.Flags != 0 ||
                    record.OuterWin32Error != ERROR_SUCCESS ||
                    record.OperationStatus != 0 || record.BytesTransferred != 0 ||
                    record.ModeBeforeRequestBytes != 0))
                return false;
            if (record.State == static_cast<uint32_t>(PersistedState::ReplyRecorded) &&
                record.ReplyPresent != 1)
                return false;
            const bool attemptedState =
                record.State == static_cast<uint32_t>(PersistedState::MayHaveBeenSent) ||
                record.State == static_cast<uint32_t>(PersistedState::ReplyRecorded);
            if (record.PostObservationReceiptPresent > 1 ||
                (!record.PostObservationReceiptPresent &&
                    record.PostObservationSequence != 0) ||
                (record.PostObservationReceiptPresent &&
                    (!attemptedState || record.PostObservationSequence != record.Sequence)))
                return false;
            if (record.State == static_cast<uint32_t>(PersistedState::ReplyRecorded) &&
                (record.TransferInvokedKnown > 1 ||
                    (!record.TransferInvokedKnown && record.TransferInvoked != 0) ||
                    (record.OuterWin32Error == ERROR_SUCCESS &&
                        record.TransferInvokedKnown == 0)))
                return false;
            if (record.ReplyPresent == 0)
            {
                if (record.OuterWin32Error != ERROR_SUCCESS ||
                    record.OperationStatus != 0 || record.BytesTransferred != 0 ||
                    record.ModeBeforeRequestBytes != 0 || record.Flags != 0 ||
                    record.TransferInvokedKnown != 0 || record.TransferInvoked != 0)
                    return false;
            }
            else if (record.OuterWin32Error == ERROR_SUCCESS)
            {
                if (record.BytesTransferred > 1 ||
                    record.ModeBeforeRequestBytes > sizeof(record.ModeBeforeRequest))
                    return false;
            }
            else if (record.OperationStatus != 0 || record.BytesTransferred != 0 ||
                record.ModeBeforeRequestBytes != 0)
                return false;
            if (((record.Flags & c_SetMode3TransferInvoked) != 0) !=
                (record.TransferInvoked != 0))
                return false;
            return true;
        }

        void FinalizeRecord(PackedDiskRecord& record) noexcept
        {
            record.Magic = c_RecordMagic;
            record.Version = c_RecordVersion;
            record.Size = static_cast<uint16_t>(sizeof(record));
            record.Crc32 = Crc32(&record, offsetof(PackedDiskRecord, Crc32));
        }

        class RegistryJournal final
        {
        public:
            bool Load(bool& present, PackedDiskRecord& record, DWORD& error) noexcept
            {
                present = false;
                record = {};
                RegistryKey key;
                if (!Open(key, error)) return false;
                DWORD subkeyCount = 0;
                DWORD valueCount = 0;
                const LONG infoStatus = RegQueryInfoKeyW(key.Get(), nullptr, nullptr, nullptr,
                    &subkeyCount, nullptr, nullptr, &valueCount, nullptr, nullptr,
                    nullptr, nullptr);
                if (infoStatus != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(infoStatus);
                    return false;
                }
                if (subkeyCount != 0 || valueCount > 1)
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                if (valueCount == 0)
                {
                    error = ERROR_SUCCESS;
                    return true;
                }

                std::array<wchar_t, 64> valueName{};
                DWORD nameLength = static_cast<DWORD>(valueName.size());
                DWORD type = 0;
                const LONG enumStatus = RegEnumValueW(key.Get(), 0, valueName.data(),
                    &nameLength, nullptr, &type, nullptr, nullptr);
                if (enumStatus != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(enumStatus);
                    return false;
                }
                if (std::wcscmp(valueName.data(), c_RecordValueName) != 0)
                {
                    // V1 and unknown schemas are preserved for operator
                    // review; never synthesize a post-observation receipt.
                    error = ERROR_REVISION_MISMATCH;
                    return false;
                }
                DWORD size = 0;
                const LONG sizeStatus = RegQueryValueExW(key.Get(), c_RecordValueName,
                    nullptr, &type, nullptr, &size);
                if (sizeStatus != ERROR_SUCCESS || type != REG_BINARY ||
                    size != sizeof(record))
                {
                    error = sizeStatus == ERROR_SUCCESS ? ERROR_INVALID_DATA :
                        static_cast<DWORD>(sizeStatus);
                    return false;
                }
                DWORD readSize = sizeof(record);
                const LONG readStatus = RegQueryValueExW(key.Get(), c_RecordValueName,
                    nullptr, &type, reinterpret_cast<BYTE*>(&record), &readSize);
                if (readStatus != ERROR_SUCCESS || type != REG_BINARY ||
                    readSize != sizeof(record) || !IsValidRecord(record))
                {
                    error = readStatus == ERROR_SUCCESS ? ERROR_INVALID_DATA :
                        static_cast<DWORD>(readStatus);
                    record = {};
                    return false;
                }
                present = true;
                error = ERROR_SUCCESS;
                return true;
            }

            bool Save(PackedDiskRecord record, DWORD& error) noexcept
            {
                if (!IsValidRecord(record))
                {
                    error = ERROR_INVALID_DATA;
                    return false;
                }
                RegistryKey key;
                if (!Open(key, error)) return false;
                const LONG writeStatus = RegSetValueExW(key.Get(), c_RecordValueName,
                    0, REG_BINARY, reinterpret_cast<const BYTE*>(&record), sizeof(record));
                if (writeStatus != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(writeStatus);
                    return false;
                }
                // A failed flush yields no caller capability. The registry may
                // contain either old or new bytes; either recovered state is
                // non-sendable until an operator reconciles and explicitly rearms.
                const LONG flushStatus = RegFlushKey(key.Get());
                if (flushStatus != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(flushStatus);
                    return false;
                }
                error = ERROR_SUCCESS;
                return true;
            }

            // A registry value written before a failed RegFlushKey may still
            // be visible from the system cache. Re-flush before a caller
            // treats a recovered receipt as durable or uses it to rearm.
            bool Flush(DWORD& error) noexcept
            {
                RegistryKey key;
                if (!Open(key, error)) return false;
                const LONG flushStatus = RegFlushKey(key.Get());
                if (flushStatus != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(flushStatus);
                    return false;
                }
                error = ERROR_SUCCESS;
                return true;
            }

        private:
            bool Open(RegistryKey& output, DWORD& error) noexcept
            {
                if (!IsUnimpersonatedLocalSystem(error)) return false;
                LocalMemory descriptor;
                SECURITY_ATTRIBUTES attributes{};
                if (!BuildProtectedSecurityDescriptor(descriptor, attributes, error))
                    return false;
                DWORD disposition = 0;
                const LONG status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, c_RegistryPath,
                    0, nullptr, REG_OPTION_NON_VOLATILE,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | READ_CONTROL,
                    &attributes, output.Address(), &disposition);
                if (status != ERROR_SUCCESS)
                {
                    error = static_cast<DWORD>(status);
                    return false;
                }
                if (!ValidateProtectedSecurity(reinterpret_cast<HANDLE>(output.Get()),
                        SE_REGISTRY_KEY, KEY_ALL_ACCESS, error))
                    return false;
                error = ERROR_SUCCESS;
                return true;
            }
        };

        uint32_t EvidenceFlags(const FreshTopologyEvidence& evidence,
            bool operatorConfirmed, bool getModeTransferComplete) noexcept
        {
            uint32_t flags = 0;
            if (evidence.FreshForCurrentAttachment) flags |= c_EvidenceFresh;
            if (evidence.PnpInventoryComplete) flags |= c_EvidencePnpComplete;
            if (evidence.DescriptorCaptureComplete) flags |= c_EvidenceDescriptorsComplete;
            if (evidence.SameTargetBracketed) flags |= c_EvidenceSameTargetBracketed;
            if (evidence.ExactlyOneAppleTarget) flags |= c_EvidenceOneAppleTarget;
            if (evidence.ExactlyOneReadyModeFilter) flags |= c_EvidenceOneReadyFilter;
            if (evidence.PreviousGetModeBaselineMatched)
                flags |= c_EvidencePreviousGetModeBaselineMatched;
            if (operatorConfirmed) flags |= c_EvidenceOperatorConfirmed;
            if (getModeTransferComplete) flags |= c_EvidenceGetModeTransferComplete;
            return flags;
        }

        bool IsValidPreTransitionTopology(const FreshTopologyEvidence& evidence) noexcept
        {
            return evidence.FreshForCurrentAttachment && evidence.PnpInventoryComplete &&
                evidence.DescriptorCaptureComplete && evidence.SameTargetBracketed &&
                evidence.ExactlyOneAppleTarget && evidence.ExactlyOneReadyModeFilter &&
                evidence.ActiveConfiguration == 1 &&
                evidence.AdvertisedConfigurationCount == 4 &&
                evidence.NcmFunctionalDescriptorCount == 0 &&
                evidence.CdcUnionDescriptorCount == 0 &&
                evidence.UnionFunctionPdoCandidateCount == 0;
        }

        bool IsValidPreTransitionTopologyBeforeFilterQuery(
            const FreshTopologyEvidence& evidence) noexcept
        {
            return evidence.FreshForCurrentAttachment && evidence.PnpInventoryComplete &&
                evidence.DescriptorCaptureComplete && evidence.SameTargetBracketed &&
                evidence.ExactlyOneAppleTarget &&
                evidence.ActiveConfiguration == 1 &&
                evidence.AdvertisedConfigurationCount == 4 &&
                evidence.NcmFunctionalDescriptorCount == 0 &&
                evidence.CdcUnionDescriptorCount == 0 &&
                evidence.UnionFunctionPdoCandidateCount == 0;
        }

        bool PhraseEquals(const wchar_t* actual, const wchar_t* expected) noexcept
        {
            return actual && std::wcscmp(actual, expected) == 0;
        }

        bool SameOperation(const UCHAR left[16], const UCHAR right[16]) noexcept
        {
            return std::memcmp(left, right, 16) == 0;
        }
    }

    bool GetModeReplyValidator::CaptureObservedBaseline(
        const BracketedPreTransitionTopology& topology,
        const CapturedGetModeFilterReply& reply,
        CapturedGetModeBaseline& output, DWORD& error,
        uint32_t* failedChecks) noexcept
    {
        SecureZeroMemory(output.m_Reply, sizeof(output.m_Reply));
        SecureZeroMemory(output.m_AttachmentToken, sizeof(output.m_AttachmentToken));
        output.m_Topology = {};
        output.m_AttachmentGeneration = 0;
        output.m_Valid = false;
        if (failedChecks) *failedChecks = 0;
        constexpr UCHAR zeroReply[4]{};
        if (!topology.Valid() || !reply.Valid())
        { error = ERROR_INVALID_PARAMETER; return false; }
        const auto& observedTopology = topology.m_Topology;
        uint32_t checks = 0;
        if (reply.m_OuterWin32Error != ERROR_SUCCESS) checks |= c_CheckOuterWin32Error;
        if (reply.m_Size != sizeof(OpenSidecarModeFilterReply)) checks |= c_CheckReplySize;
        if (reply.m_Version != OPENSIDECAR_MODE_FILTER_REPLY_VERSION) checks |= c_CheckReplyVersion;
        if (reply.m_Operation != 1) checks |= c_CheckReplyOperation;
        if (reply.m_BytesReturned != sizeof(OpenSidecarModeFilterReply)) checks |= c_CheckBytesReturned;
        if (reply.m_OperationStatus < 0) checks |= c_CheckOperationStatus;
        if (reply.m_BytesTransferred != sizeof(output.m_Reply)) checks |= c_CheckBytesTransferred;
        if (reply.m_ModeBeforeRequestBytes != 0) checks |= c_CheckModeBeforeBytes;
        if (reply.m_Flags != 0) checks |= c_CheckFlags;
        if (std::memcmp(reply.m_ModeBeforeRequest, zeroReply, sizeof(zeroReply)) != 0)
            checks |= c_CheckModeBeforeNonzero;
        if (!AttachmentTokenIsNonzero(reply.m_AttachmentToken)) checks |= c_CheckAttachmentTokenZero;
        if (topology.m_AttachmentGeneration == 0) checks |= c_CheckGenerationZero;
        if (topology.m_AttachmentGeneration != reply.m_AttachmentGeneration)
            checks |= c_CheckGenerationMismatch;
        if (!IsValidPreTransitionTopologyBeforeFilterQuery(observedTopology))
            checks |= c_CheckTopology;
        if (checks != 0)
        {
            if (failedChecks) *failedChecks = checks;
            error = ERROR_INVALID_DATA;
            return false;
        }
        output.m_Topology = observedTopology;
        // The validated GET_MODE reply can exist only after the filter's
        // FindAndReferenceSingleReadyDevice accepted exactly one ready device.
        output.m_Topology.ExactlyOneReadyModeFilter = true;
        output.m_AttachmentGeneration = topology.m_AttachmentGeneration;
        std::memcpy(output.m_Reply, reply.m_Reply, sizeof(output.m_Reply));
        std::memcpy(output.m_AttachmentToken, reply.m_AttachmentToken,
            sizeof(output.m_AttachmentToken));
        output.m_Valid = true;
        error = ERROR_SUCCESS;
        return true;
    }

    void ArmedOperation::Invalidate() noexcept
    {
        m_Sequence = 0;
        m_AttachmentGeneration = 0;
        SecureZeroMemory(m_OperationId, sizeof(m_OperationId));
        SecureZeroMemory(m_AttachmentToken, sizeof(m_AttachmentToken));
        m_Valid = false;
    }

    ArmedOperation::ArmedOperation(ArmedOperation&& other) noexcept
        : m_Sequence(other.m_Sequence),
          m_AttachmentGeneration(other.m_AttachmentGeneration),
          m_OperationId{}, m_AttachmentToken{}, m_Valid(other.m_Valid)
    {
        std::memcpy(m_OperationId, other.m_OperationId, sizeof(m_OperationId));
        std::memcpy(m_AttachmentToken, other.m_AttachmentToken,
            sizeof(m_AttachmentToken));
        other.Invalidate();
    }

    ArmedOperation& ArmedOperation::operator=(ArmedOperation&& other) noexcept
    {
        if (this != &other)
        {
            Invalidate();
            m_Sequence = other.m_Sequence;
            m_AttachmentGeneration = other.m_AttachmentGeneration;
            std::memcpy(m_OperationId, other.m_OperationId, sizeof(m_OperationId));
            std::memcpy(m_AttachmentToken, other.m_AttachmentToken,
                sizeof(m_AttachmentToken));
            m_Valid = other.m_Valid;
            other.Invalidate();
        }
        return *this;
    }

    void SetMode3SendPermit::Invalidate() noexcept
    {
        if (m_MutexHandle)
        {
            if (m_OwningThreadId == GetCurrentThreadId())
                (void)ReleaseMutex(m_MutexHandle);
            CloseHandle(m_MutexHandle);
        }
        m_Sequence = 0;
        m_AttachmentGeneration = 0;
        SecureZeroMemory(m_OperationId, sizeof(m_OperationId));
        SecureZeroMemory(m_ExpectedModeReply, sizeof(m_ExpectedModeReply));
        SecureZeroMemory(m_ExpectedAttachmentToken,
            sizeof(m_ExpectedAttachmentToken));
        m_Valid = false;
        m_MutexHandle = nullptr;
        m_OwningThreadId = 0;
        m_IoctlInvoked = false;
    }

    SetMode3SendPermit::~SetMode3SendPermit()
    {
        Invalidate();
    }

    SetMode3SendPermit::SetMode3SendPermit(SetMode3SendPermit&& other) noexcept
        : m_Sequence(0), m_AttachmentGeneration(0), m_OperationId{},
          m_ExpectedModeReply{}, m_ExpectedAttachmentToken{}, m_Valid(false),
          m_MutexHandle(nullptr), m_OwningThreadId(0),
          m_IoctlInvoked(false)
    {
        if (other.m_OwningThreadId != GetCurrentThreadId()) return;
        if (!other.m_Valid || !other.m_MutexHandle) return;
        m_Sequence = other.m_Sequence;
        m_AttachmentGeneration = other.m_AttachmentGeneration;
        m_Valid = other.m_Valid;
        m_MutexHandle = other.m_MutexHandle;
        m_OwningThreadId = other.m_OwningThreadId;
        m_IoctlInvoked = other.m_IoctlInvoked;
        std::memcpy(m_OperationId, other.m_OperationId, sizeof(m_OperationId));
        std::memcpy(m_ExpectedModeReply, other.m_ExpectedModeReply,
            sizeof(m_ExpectedModeReply));
        std::memcpy(m_ExpectedAttachmentToken, other.m_ExpectedAttachmentToken,
            sizeof(m_ExpectedAttachmentToken));
        other.m_MutexHandle = nullptr;
        other.m_OwningThreadId = 0;
        other.m_IoctlInvoked = false;
        other.m_Sequence = 0;
        other.m_AttachmentGeneration = 0;
        other.m_Valid = false;
        SecureZeroMemory(other.m_OperationId, sizeof(other.m_OperationId));
        SecureZeroMemory(other.m_ExpectedModeReply,
            sizeof(other.m_ExpectedModeReply));
        SecureZeroMemory(other.m_ExpectedAttachmentToken,
            sizeof(other.m_ExpectedAttachmentToken));
    }

    bool SetMode3SendPermit::MarkIoctlInvoked(
        const std::atomic<uint64_t>& attachmentGeneration,
        DWORD& error) noexcept
    {
        if (!Valid())
        {
            error = ERROR_INVALID_STATE;
            return false;
        }
        if (m_IoctlInvoked)
        {
            error = ERROR_INVALID_STATE;
            return false;
        }
        const uint64_t currentAttachmentGeneration =
            attachmentGeneration.load(std::memory_order_acquire);
        if (m_AttachmentGeneration == 0 ||
            m_AttachmentGeneration != currentAttachmentGeneration)
        {
            // A stale permit must not become usable again if the caller later
            // presents the old generation. The durable journal remains
            // MayHaveBeenSent; invalidation releases the in-process send gate.
            Invalidate();
            error = ERROR_DEVICE_NOT_CONNECTED;
            return false;
        }
        m_IoctlInvoked = true;
        error = ERROR_SUCCESS;
        return true;
    }

    bool ModeTransitionCoordinator::Recover(
        RecoverySnapshot& snapshot, DWORD& error) noexcept
    {
        snapshot = {};
        snapshot.Disposition = RecoveryDisposition::Empty;
        try
        {
            std::lock_guard<std::mutex> localLock(m_Mutex);
            MachineJournalMutex machineLock;
            if (!machineLock.Acquire(error)) return false;
            RegistryJournal journal;
            PackedDiskRecord record{};
            bool present = false;
            if (!journal.Load(present, record, error)) return false;
            if (!present)
            {
                error = ERROR_SUCCESS;
                return true;
            }
            if (record.PostObservationReceiptPresent && !journal.Flush(error))
            {
                // Do not expose a cached-but-unconfirmed receipt as durable.
                snapshot = {};
                return false;
            }
            snapshot.Disposition = RecoveryDisposition::OperatorReviewRequired;
            snapshot.LastPersistedState = static_cast<PersistedState>(record.State);
            snapshot.Sequence = record.Sequence;
            snapshot.PreviousSequence = record.PreviousSequence;
            snapshot.ReplyPresent = record.ReplyPresent != 0;
            snapshot.OuterWin32Error = record.OuterWin32Error;
            snapshot.OperationStatus = record.OperationStatus;
            snapshot.BytesTransferred = record.BytesTransferred;
            snapshot.ModeBeforeRequestBytes = record.ModeBeforeRequestBytes;
            snapshot.TransferInvokedKnown = record.TransferInvokedKnown != 0;
            snapshot.TransferInvoked = snapshot.TransferInvokedKnown &&
                record.TransferInvoked != 0;
            snapshot.PostObservationReceiptPresent =
                record.PostObservationReceiptPresent != 0;
            snapshot.PostObservationSequence = record.PostObservationSequence;
            std::memcpy(snapshot.ModeBeforeRequest, record.ModeBeforeRequest,
                sizeof(snapshot.ModeBeforeRequest));
            std::memcpy(snapshot.Data, record.Data, sizeof(snapshot.Data));
            snapshot.ArmedFromTopology.FreshForCurrentAttachment =
                (record.EvidenceFlags & c_EvidenceFresh) != 0;
            snapshot.ArmedFromTopology.PnpInventoryComplete =
                (record.EvidenceFlags & c_EvidencePnpComplete) != 0;
            snapshot.ArmedFromTopology.DescriptorCaptureComplete =
                (record.EvidenceFlags & c_EvidenceDescriptorsComplete) != 0;
            snapshot.ArmedFromTopology.SameTargetBracketed =
                (record.EvidenceFlags & c_EvidenceSameTargetBracketed) != 0;
            snapshot.ArmedFromTopology.ExactlyOneAppleTarget =
                (record.EvidenceFlags & c_EvidenceOneAppleTarget) != 0;
            snapshot.ArmedFromTopology.ExactlyOneReadyModeFilter =
                (record.EvidenceFlags & c_EvidenceOneReadyFilter) != 0;
            snapshot.ArmedFromTopology.PreviousGetModeBaselineMatched =
                (record.EvidenceFlags & c_EvidencePreviousGetModeBaselineMatched) != 0;
            snapshot.GetModeTransferComplete =
                (record.EvidenceFlags & c_EvidenceGetModeTransferComplete) != 0;
            snapshot.ArmedFromTopology.ActiveConfiguration = record.ActiveConfiguration;
            snapshot.ArmedFromTopology.AdvertisedConfigurationCount =
                record.AdvertisedConfigurationCount;
            snapshot.ArmedFromTopology.NcmFunctionalDescriptorCount =
                record.NcmFunctionalDescriptorCount;
            snapshot.ArmedFromTopology.CdcUnionDescriptorCount =
                record.CdcUnionDescriptorCount;
            snapshot.ArmedFromTopology.UnionFunctionPdoCandidateCount =
                record.UnionFunctionPdoCandidateCount;
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_LOCK_FAILED; return false; }
    }

    bool ModeTransitionCoordinator::RecordPostMode3ObservationReceipt(
        uint64_t expectedSequence, PersistedState expectedState,
        PostMode3ObservationEvidence&& observation, DWORD& error) noexcept
    {
        if (!observation.m_Valid || expectedSequence == 0 ||
            (expectedState != PersistedState::MayHaveBeenSent &&
                expectedState != PersistedState::ReplyRecorded))
        {
            observation.m_Valid = false;
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        observation.m_Valid = false;
        try
        {
            std::lock_guard<std::mutex> localLock(m_Mutex);
            MachineJournalMutex machineLock;
            if (!machineLock.Acquire(error)) return false;
            RegistryJournal journal;
            PackedDiskRecord record{};
            bool present = false;
            if (!journal.Load(present, record, error)) return false;
            if (!present || record.Sequence != expectedSequence ||
                record.State != static_cast<uint32_t>(expectedState))
            {
                error = ERROR_REVISION_MISMATCH;
                return false;
            }
            if (record.PostObservationReceiptPresent &&
                record.PostObservationSequence == record.Sequence)
            {
                // Repeating the read-only observation is idempotent, but a
                // previous failed flush may have left cached bytes visible.
                if (!journal.Flush(error)) return false;
                error = ERROR_SUCCESS;
                return true;
            }
            record.PostObservationReceiptPresent = 1;
            record.PostObservationSequence = record.Sequence;
            FinalizeRecord(record);
            if (!journal.Save(record, error)) return false;
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_LOCK_FAILED; return false; }
    }

    bool ModeTransitionCoordinator::ArmAfterExplicitOperatorReconciliation(
        const CapturedGetModeBaseline& getModeObservation,
        const wchar_t* operatorConfirmation,
        ArmedOperation& operation, DWORD& error) noexcept
    {
        operation.Invalidate();
        if (!getModeObservation.Valid() ||
            !AttachmentTokenIsNonzero(getModeObservation.m_AttachmentToken) ||
            !IsValidPreTransitionTopology(getModeObservation.m_Topology))
        {
            error = ERROR_INVALID_PARAMETER;
            return false;
        }
        try
        {
            std::lock_guard<std::mutex> localLock(m_Mutex);
            MachineJournalMutex machineLock;
            if (!machineLock.Acquire(error)) return false;
            RegistryJournal journal;
            PackedDiskRecord previous{};
            bool previousPresent = false;
            if (!journal.Load(previousPresent, previous, error)) return false;
            const bool rearm = previousPresent;
            FreshTopologyEvidence evidence = getModeObservation.m_Topology;
            const wchar_t* requiredPhrase = rearm ? L"REARM MODE3" : L"ARM MODE3";
            if (!PhraseEquals(operatorConfirmation, requiredPhrase) ||
                !IsValidPreTransitionTopology(evidence))
            {
                error = ERROR_INVALID_STATE;
                return false;
            }
            if (rearm)
            {
                const bool attemptedState =
                    previous.State == static_cast<uint32_t>(PersistedState::MayHaveBeenSent) ||
                    previous.State == static_cast<uint32_t>(PersistedState::ReplyRecorded);
                if (attemptedState &&
                    (!previous.PostObservationReceiptPresent ||
                     previous.PostObservationSequence != previous.Sequence))
                {
                    error = ERROR_INVALID_STATE;
                    return false;
                }
                if (attemptedState && !journal.Flush(error))
                {
                    // A cached receipt is insufficient: verify the journal
                    // can flush before consuming the receipt into a new Armed
                    // sequence.
                    return false;
                }
                // REARM is allowed only after a fresh, complete config-1
                // baseline observes the exact opaque GET_MODE bytes from the
                // previous journal record, an operator-observed stable topology
                // snapshot was durably receipted for attempted prior states,
                // and the operator explicitly confirms review. No mode-byte
                // interpretation or physical-continuity claim is made.
                if (std::memcmp(getModeObservation.m_Reply,
                        previous.ExpectedGetModeReply,
                        sizeof(previous.ExpectedGetModeReply)) != 0)
                {
                    error = ERROR_REVISION_MISMATCH;
                    return false;
                }
                evidence.PreviousGetModeBaselineMatched = true;
            }
            if (rearm && previous.Sequence == (std::numeric_limits<uint64_t>::max)())
            {
                error = ERROR_ARITHMETIC_OVERFLOW;
                return false;
            }

            PackedDiskRecord next{};
            next.Sequence = rearm ? previous.Sequence + 1 : 1;
            next.PreviousSequence = rearm ? previous.Sequence : 0;
            if (BCryptGenRandom(nullptr, next.OperationId, sizeof(next.OperationId),
                    BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
            {
                error = ERROR_GEN_FAILURE;
                return false;
            }
            if (!OperationIdIsNonzero(next.OperationId))
            {
                error = ERROR_GEN_FAILURE;
                return false;
            }
            next.State = static_cast<uint32_t>(PersistedState::Armed);
            std::memcpy(next.ExpectedGetModeReply, getModeObservation.m_Reply,
                sizeof(next.ExpectedGetModeReply));
            next.EvidenceFlags = EvidenceFlags(evidence, true,
                getModeObservation.Valid());
            next.ActiveConfiguration = evidence.ActiveConfiguration;
            next.AdvertisedConfigurationCount = evidence.AdvertisedConfigurationCount;
            next.NcmFunctionalDescriptorCount = evidence.NcmFunctionalDescriptorCount;
            next.CdcUnionDescriptorCount = evidence.CdcUnionDescriptorCount;
            next.UnionFunctionPdoCandidateCount = evidence.UnionFunctionPdoCandidateCount;
            FinalizeRecord(next);
            if (!journal.Save(next, error)) return false;

            operation.m_Sequence = next.Sequence;
            operation.m_AttachmentGeneration = getModeObservation.m_AttachmentGeneration;
            std::memcpy(operation.m_OperationId, next.OperationId,
                sizeof(operation.m_OperationId));
            std::memcpy(operation.m_AttachmentToken,
                getModeObservation.m_AttachmentToken,
                sizeof(operation.m_AttachmentToken));
            operation.m_Valid = true;
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_LOCK_FAILED; return false; }
    }

    bool ModeTransitionCoordinator::CommitMayHaveBeenSent(
        ArmedOperation&& operation,
        const BracketedPreTransitionTopology& currentTopology,
        SetMode3SendPermit& permit,
        DWORD& error) noexcept
    {
        if (permit.m_Valid || permit.m_MutexHandle)
        {
            error = ERROR_INVALID_STATE;
            return false;
        }
        if (!operation.m_Valid || operation.m_AttachmentGeneration == 0 ||
            !AttachmentTokenIsNonzero(operation.m_AttachmentToken) ||
            !currentTopology.Valid() || currentTopology.m_AttachmentGeneration == 0 ||
            operation.m_AttachmentGeneration != currentTopology.m_AttachmentGeneration ||
            !IsValidPreTransitionTopologyBeforeFilterQuery(currentTopology.m_Topology))
        {
            operation.Invalidate();
            error = ERROR_DEVICE_NOT_CONNECTED;
            return false;
        }
        const uint64_t sequence = operation.m_Sequence;
        UCHAR operationId[16]{};
        UCHAR attachmentToken[16]{};
        struct AttachmentTokenWiper final
        {
            UCHAR* Value;
            ~AttachmentTokenWiper() { SecureZeroMemory(Value, 16); }
        } attachmentTokenWiper{ attachmentToken };
        std::memcpy(operationId, operation.m_OperationId, sizeof(operationId));
        std::memcpy(attachmentToken, operation.m_AttachmentToken,
            sizeof(attachmentToken));
        operation.Invalidate();
        try
        {
            std::lock_guard<std::mutex> localLock(m_Mutex);
            MachineJournalMutex machineLock;
            if (!machineLock.Acquire(error)) return false;
            RegistryJournal journal;
            PackedDiskRecord record{};
            bool present = false;
            if (!journal.Load(present, record, error)) return false;
            if (!present || record.Sequence != sequence ||
                !SameOperation(record.OperationId, operationId) ||
                record.State != static_cast<uint32_t>(PersistedState::Armed) ||
                record.ActiveConfiguration != currentTopology.m_Topology.ActiveConfiguration ||
                record.AdvertisedConfigurationCount !=
                    currentTopology.m_Topology.AdvertisedConfigurationCount ||
                record.NcmFunctionalDescriptorCount !=
                    currentTopology.m_Topology.NcmFunctionalDescriptorCount ||
                record.CdcUnionDescriptorCount !=
                    currentTopology.m_Topology.CdcUnionDescriptorCount ||
                record.UnionFunctionPdoCandidateCount !=
                    currentTopology.m_Topology.UnionFunctionPdoCandidateCount)
            {
                error = ERROR_INVALID_STATE;
                return false;
            }
            record.State = static_cast<uint32_t>(PersistedState::MayHaveBeenSent);
            FinalizeRecord(record);
            if (!journal.Save(record, error)) return false;

            permit.m_Sequence = sequence;
            permit.m_AttachmentGeneration = currentTopology.m_AttachmentGeneration;
            std::memcpy(permit.m_OperationId, operationId,
                sizeof(permit.m_OperationId));
            std::memcpy(permit.m_ExpectedModeReply, record.ExpectedGetModeReply,
                sizeof(permit.m_ExpectedModeReply));
            std::memcpy(permit.m_ExpectedAttachmentToken, attachmentToken,
                sizeof(permit.m_ExpectedAttachmentToken));
            SecureZeroMemory(attachmentToken, sizeof(attachmentToken));
            permit.m_Valid = true;
            permit.m_MutexHandle = machineLock.DetachHandle();
            permit.m_OwningThreadId = GetCurrentThreadId();
            if (!permit.m_MutexHandle)
            {
                permit.Invalidate();
                error = ERROR_INVALID_HANDLE;
                return false;
            }
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_LOCK_FAILED; return false; }
    }

    bool ModeTransitionCoordinator::RecordSetMode3Reply(
        SetMode3SendPermit&& permit, const SetMode3Reply& reply,
        DWORD& error) noexcept
    {
        SetMode3SendPermit consumed(std::move(permit));
        if (!consumed.m_Valid || !consumed.m_MutexHandle ||
            consumed.m_OwningThreadId != GetCurrentThreadId() ||
            consumed.m_AttachmentGeneration == 0 ||
            !consumed.m_IoctlInvoked)
        {
            error = ERROR_INVALID_STATE;
            return false;
        }
        DWORD systemError = ERROR_SUCCESS;
        if (!IsUnimpersonatedLocalSystem(systemError))
        {
            error = systemError;
            return false;
        }
        const uint64_t sequence = consumed.m_Sequence;
        UCHAR operationId[16]{};
        std::memcpy(operationId, consumed.m_OperationId, sizeof(operationId));
        if ((reply.OuterWin32Error == ERROR_SUCCESS) != reply.ReplyValid ||
            (reply.ReplyValid &&
                (reply.OuterBytesReturned != sizeof(OpenSidecarModeFilterReply) ||
                    reply.Size != sizeof(OpenSidecarModeFilterReply) ||
                    reply.Version != OPENSIDECAR_MODE_FILTER_REPLY_VERSION ||
                    reply.Operation != 2 ||
                    (reply.Flags & ~c_SetMode3TransferInvoked) != 0 ||
                    !reply.TransferInvokedKnown ||
                    (((reply.Flags & c_SetMode3TransferInvoked) != 0) != reply.TransferInvoked) ||
                    (AttachmentTokenIsNonzero(reply.AttachmentToken) &&
                        std::memcmp(reply.AttachmentToken,
                            consumed.m_ExpectedAttachmentToken,
                            sizeof(reply.AttachmentToken)) != 0) ||
                    (reply.TransferInvoked &&
                        !AttachmentTokenIsNonzero(reply.AttachmentToken)) ||
                    reply.BytesTransferred > 1 ||
                    reply.ModeBeforeRequestBytes > sizeof(reply.ModeBeforeRequest) ||
                    (!reply.TransferInvoked && reply.BytesTransferred != 0) ||
                    (reply.TransferInvoked &&
                        reply.ModeBeforeRequestBytes != sizeof(reply.ModeBeforeRequest)) ||
                    (reply.OperationStatus >= 0 &&
                        (!reply.TransferInvoked || reply.BytesTransferred != 1 ||
                            reply.ModeBeforeRequestBytes != sizeof(reply.ModeBeforeRequest))))) ||
            (!reply.ReplyValid && (reply.BytesTransferred != 0 ||
                reply.ModeBeforeRequestBytes != 0 || reply.OperationStatus != 0 ||
                AttachmentTokenIsNonzero(reply.AttachmentToken) ||
                (reply.TransferInvokedKnown &&
                    (((reply.Flags & c_SetMode3TransferInvoked) != 0) != reply.TransferInvoked)) ||
                (reply.Flags & ~c_SetMode3TransferInvoked) != 0 ||
                (!reply.TransferInvokedKnown && reply.Flags != 0))))
        {
            error = ERROR_INVALID_DATA;
            return false;
        }
        try
        {
            std::lock_guard<std::mutex> localLock(m_Mutex);
            RegistryJournal journal;
            PackedDiskRecord record{};
            bool present = false;
            if (!journal.Load(present, record, error)) return false;
            if (!present || record.Sequence != sequence ||
                !SameOperation(record.OperationId, operationId) ||
                record.State != static_cast<uint32_t>(PersistedState::MayHaveBeenSent))
            {
                error = ERROR_INVALID_STATE;
                return false;
            }
            if (reply.ReplyValid && reply.TransferInvoked &&
                std::memcmp(record.ExpectedGetModeReply, reply.ModeBeforeRequest,
                    sizeof(reply.ModeBeforeRequest)) != 0)
            {
                error = ERROR_INVALID_DATA;
                return false;
            }
            record.State = static_cast<uint32_t>(PersistedState::ReplyRecorded);
            record.ReplyPresent = 1;
            record.ReplySize = reply.ReplyValid ? reply.Size : 0;
            record.ReplyVersion = reply.ReplyValid ? reply.Version : 0;
            record.ReplyOperation = reply.ReplyValid ? reply.Operation : 0;
            record.OuterWin32Error = reply.OuterWin32Error;
            record.OperationStatus = reply.ReplyValid ? reply.OperationStatus : 0;
            record.TransferInvokedKnown = reply.TransferInvokedKnown ? 1 : 0;
            record.TransferInvoked = reply.TransferInvokedKnown && reply.TransferInvoked ? 1 : 0;
            record.BytesTransferred = reply.ReplyValid ? reply.BytesTransferred : 0;
            record.ModeBeforeRequestBytes = reply.ReplyValid
                ? reply.ModeBeforeRequestBytes : 0;
            record.Flags = record.TransferInvoked ? c_SetMode3TransferInvoked : 0;
            if (reply.ReplyValid)
            {
                std::memcpy(record.ModeBeforeRequest, reply.ModeBeforeRequest,
                    sizeof(record.ModeBeforeRequest));
                std::memcpy(record.Data, reply.Data, sizeof(record.Data));
            }
            FinalizeRecord(record);
            if (!journal.Save(record, error)) return false;
            error = ERROR_SUCCESS;
            return true;
        }
        catch (...) { error = ERROR_LOCK_FAILED; return false; }
    }
}
