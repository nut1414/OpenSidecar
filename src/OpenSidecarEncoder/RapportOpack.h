#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <windows.h>

namespace OpenSidecar
{
    constexpr size_t RapportOpackMaximumSize = 2 * 1024 * 1024;

    struct RapportOpackValue
    {
        enum class Type { Null, Boolean, UnsignedInteger, Real, String, Data, Uuid, AbsoluteTime, Array, Dictionary, IntegerDictionary };
        Type Kind = Type::Null;
        bool Boolean = false;
        uint64_t Integer = 0;
        double Real = 0;
        std::string Text;
        std::vector<uint8_t> Bytes;
        std::vector<RapportOpackValue> Array;
        std::vector<std::pair<std::string, RapportOpackValue>> Dictionary;
        std::vector<std::pair<uint64_t, RapportOpackValue>> IntegerDictionary;

        static RapportOpackValue Null();
        static RapportOpackValue Bool(bool value);
        static RapportOpackValue UInt(uint64_t value);
        static RapportOpackValue Number(double value);
        static RapportOpackValue String(std::string value);
        static RapportOpackValue Data(std::vector<uint8_t> value);
        static RapportOpackValue Uuid(std::vector<uint8_t> value);
        static RapportOpackValue Time(std::vector<uint8_t> value);
        static RapportOpackValue List(std::vector<RapportOpackValue> value);
        static RapportOpackValue Map(std::vector<std::pair<std::string, RapportOpackValue>> value);
        static RapportOpackValue IntegerMap(std::vector<std::pair<uint64_t, RapportOpackValue>> value);
    };

    // OPACK values decoded from authenticated input can contain touch data or
    // other peer-provided material. Wipe owned variable-length storage before
    // releasing it; this deliberately does not interpret the value schema.
    inline void SecureClearRapportOpackValue(RapportOpackValue& value) noexcept
    {
        if (!value.Text.empty())
            SecureZeroMemory(value.Text.data(), value.Text.size());
        value.Text.clear();
        if (!value.Bytes.empty())
            SecureZeroMemory(value.Bytes.data(), value.Bytes.size());
        value.Bytes.clear();
        for (auto& child : value.Array)
            SecureClearRapportOpackValue(child);
        value.Array.clear();
        for (auto& field : value.Dictionary)
        {
            if (!field.first.empty())
                SecureZeroMemory(field.first.data(), field.first.size());
            SecureClearRapportOpackValue(field.second);
        }
        value.Dictionary.clear();
        for (auto& field : value.IntegerDictionary)
            SecureClearRapportOpackValue(field.second);
        value.IntegerDictionary.clear();
        value.Kind = RapportOpackValue::Type::Null;
        value.Boolean = false;
        value.Integer = 0;
        value.Real = 0;
    }

    class RapportOpackValueClearGuard final
    {
    public:
        explicit RapportOpackValueClearGuard(RapportOpackValue& value) noexcept
            : m_Value(value) {}
        ~RapportOpackValueClearGuard() { SecureClearRapportOpackValue(m_Value); }
        RapportOpackValueClearGuard(const RapportOpackValueClearGuard&) = delete;
        RapportOpackValueClearGuard& operator=(const RapportOpackValueClearGuard&) = delete;

    private:
        RapportOpackValue& m_Value;
    };

    inline constexpr uint8_t RapportEnvelopeRequestType = 2;
    inline constexpr uint8_t RapportEnvelopeResponseType = 3;
    inline constexpr uint8_t RapportEnvelopeEventType = 1;

    struct RapportRequestEnvelope
    {
        uint32_t Xid = 0;
        std::string RequestId;
        RapportOpackValue Body;
        bool BluetoothHighPriority = false;
    };

    struct RapportEventEnvelope
    {
        std::string EventId;
        RapportOpackValue Body;
    };

    HRESULT EncodeRapportOpack(const RapportOpackValue& value, std::vector<uint8_t>& output);
    HRESULT DecodeRapportOpack(const uint8_t* bytes, size_t size, RapportOpackValue& value);
    HRESULT EncodeRapportRequestEnvelope(uint32_t xid, std::string_view requestId,
        const RapportOpackValue& body, bool bluetoothHighPriority, std::vector<uint8_t>& output);
    HRESULT EncodeRapportResponseEnvelope(uint32_t xid, const RapportOpackValue& body,
        std::vector<uint8_t>& output);
    HRESULT EncodeRapportEventEnvelope(uint32_t xid, std::string_view eventId,
        const RapportOpackValue& body, std::vector<uint8_t>& output);
    HRESULT ReadRapportEnvelopeType(const RapportOpackValue& envelope, uint8_t& messageType);
    HRESULT ReadRapportEnvelopeXid(const RapportOpackValue& envelope, uint32_t& xid);
    HRESULT ReadRapportEventEnvelope(const RapportOpackValue& envelope, RapportEventEnvelope& event);
    // Envelope errors must be checked before advancing application setup.
    // Error-message contents are deliberately not returned to diagnostics.
    HRESULT ReadRapportResponseError(const RapportOpackValue& envelope, bool& rejected);
// Securely clear one data field in the `_c` options dictionary of a decoded
// response while retaining its correlation and other response fields.
void SecureClearRapportResponseDataField(
    RapportOpackValue& envelope, std::string_view fieldName) noexcept;

class RapportResponseDataFieldClearGuard final
{
public:
    RapportResponseDataFieldClearGuard(
        RapportOpackValue& envelope, std::string_view fieldName) noexcept
        : m_Envelope(envelope), m_FieldName(fieldName) {}
    ~RapportResponseDataFieldClearGuard()
    { SecureClearRapportResponseDataField(m_Envelope, m_FieldName); }
    RapportResponseDataFieldClearGuard(const RapportResponseDataFieldClearGuard&) = delete;
    RapportResponseDataFieldClearGuard& operator=(const RapportResponseDataFieldClearGuard&) = delete;

private:
    RapportOpackValue& m_Envelope;
    std::string_view m_FieldName;
};

    HRESULT ReadRapportRequestEnvelope(const RapportOpackValue& envelope,
        RapportRequestEnvelope& request);
    // RPConnection advances an unsigned 32-bit xid and skips zero on wrap.
    uint32_t NextRapportXid(uint32_t previous) noexcept;
}
