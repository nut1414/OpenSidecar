#include "RapportOpack.h"

#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <new>

namespace OpenSidecar
{
    RapportOpackValue RapportOpackValue::Null() { return {}; }
    RapportOpackValue RapportOpackValue::Bool(bool value) { RapportOpackValue r; r.Kind = Type::Boolean; r.Boolean = value; return r; }
    RapportOpackValue RapportOpackValue::UInt(uint64_t value) { RapportOpackValue r; r.Kind = Type::UnsignedInteger; r.Integer = value; return r; }
    RapportOpackValue RapportOpackValue::Number(double value) { RapportOpackValue r; r.Kind = Type::Real; r.Real = value; return r; }
    RapportOpackValue RapportOpackValue::String(std::string value) { RapportOpackValue r; r.Kind = Type::String; r.Text = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::Data(std::vector<uint8_t> value) { RapportOpackValue r; r.Kind = Type::Data; r.Bytes = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::Uuid(std::vector<uint8_t> value) { RapportOpackValue r; r.Kind = Type::Uuid; r.Bytes = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::Time(std::vector<uint8_t> value) { RapportOpackValue r; r.Kind = Type::AbsoluteTime; r.Bytes = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::List(std::vector<RapportOpackValue> value) { RapportOpackValue r; r.Kind = Type::Array; r.Array = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::Map(std::vector<std::pair<std::string, RapportOpackValue>> value) { RapportOpackValue r; r.Kind = Type::Dictionary; r.Dictionary = std::move(value); return r; }
    RapportOpackValue RapportOpackValue::IntegerMap(std::vector<std::pair<uint64_t, RapportOpackValue>> value) { RapportOpackValue r; r.Kind = Type::IntegerDictionary; r.IntegerDictionary = std::move(value); return r; }

    namespace
    {
        constexpr size_t MaxNodes = 10000;
        constexpr size_t MaxDepth = 32;

        bool ValidUtf8(std::string_view text)
        {
            if (text.empty()) return true;
            if (text.size() > RapportOpackMaximumSize || text.size() > static_cast<size_t>(std::numeric_limits<int>::max()))
                return false;
            return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(),
                static_cast<int>(text.size()), nullptr, 0) > 0;
        }

        struct Writer
        {
            std::vector<uint8_t>& Out;
            size_t Nodes = 0;

            bool Put(uint8_t value)
            {
                if (Out.size() >= RapportOpackMaximumSize) return false;
                Out.push_back(value);
                return true;
            }
            bool Put(const uint8_t* bytes, size_t size)
            {
                if ((size && !bytes) || size > RapportOpackMaximumSize - Out.size()) return false;
                if (size == 0) return true;
                Out.insert(Out.end(), bytes, bytes + size);
                return true;
            }
            bool Length(size_t size, bool text)
            {
                if (size > RapportOpackMaximumSize) return false;
                const uint8_t base = text ? 0x40 : 0x70;
                if (size <= 32) return Put(static_cast<uint8_t>(base + size));
                size_t width = 1;
                while (width < 8 && size >= (uint64_t{1} << (width * 8))) ++width;
                if (text && width > 4) return false;
                if (text)
                {
                    if (!Put(static_cast<uint8_t>(0x60 + width))) return false;
                }
                else
                {
                    const size_t widthCode = width == 1 ? 1 : width == 2 ? 2 : width == 4 ? 3 : 4;
                    if (!Put(static_cast<uint8_t>(0x90 + widthCode))) return false;
                }
                for (size_t i = 0; i < width; ++i)
                    if (!Put(static_cast<uint8_t>(size >> (i * 8)))) return false;
                return true;
            }
            bool Integer(uint64_t value)
            {
                if (value < 40) return Put(static_cast<uint8_t>(value + 8));
                // Apple CoreUtils OPACKDecodeBytes treats 0x30..0x33 as signed
                // 1/2/4/8-byte integers; values with the sign bit set at a given
                // width must promote to the next width so they stay positive.
                size_t width = value <= 0x7F ? 1 : value <= 0x7FFF ? 2 : value <= 0x7FFFFFFF ? 4 : 8;
                const uint8_t widthTag = width == 1 ? 0x30 : width == 2 ? 0x31 :
                    width == 4 ? 0x32 : 0x33;
                if (!Put(widthTag)) return false;
                for (size_t i = 0; i < width; ++i)
                    if (!Put(static_cast<uint8_t>(value >> (i * 8)))) return false;
                return true;
            }
            bool Value(const RapportOpackValue& value, size_t depth = 0)
            {
                if (depth > MaxDepth || ++Nodes > MaxNodes) return false;
                switch (value.Kind)
                {
                case RapportOpackValue::Type::Null: return Put(0x04);
                case RapportOpackValue::Type::Boolean: return Put(value.Boolean ? 0x01 : 0x02);
                case RapportOpackValue::Type::UnsignedInteger: return Integer(value.Integer);
                case RapportOpackValue::Type::Real:
                {
                    if (!std::isfinite(value.Real) || !Put(0x36)) return false;
                    uint64_t bits = 0; std::memcpy(&bits, &value.Real, sizeof(bits));
                    for (size_t i = 0; i < 8; ++i) if (!Put(static_cast<uint8_t>(bits >> (i * 8)))) return false;
                    return true;
                }
                case RapportOpackValue::Type::String:
                    return ValidUtf8(value.Text) && Length(value.Text.size(), true) &&
                        Put(reinterpret_cast<const uint8_t*>(value.Text.data()), value.Text.size());
                case RapportOpackValue::Type::Data:
                    return Length(value.Bytes.size(), false) && Put(value.Bytes.data(), value.Bytes.size());
                case RapportOpackValue::Type::Uuid:
                case RapportOpackValue::Type::AbsoluteTime:
                {
                    if (value.Bytes.size() != (value.Kind == RapportOpackValue::Type::Uuid ? 16u : 8u) ||
                        !Put(value.Kind == RapportOpackValue::Type::Uuid ? 0x05 : 0x06)) return false;
                    return Put(value.Bytes.data(), value.Bytes.size());
                }
                case RapportOpackValue::Type::Array:
                {
                    if (value.Array.size() > MaxNodes) return false;
                    const size_t count = value.Array.size();
                    if (!Put(static_cast<uint8_t>(0xD0 + std::min<size_t>(count, 15)))) return false;
                    for (const auto& item : value.Array) if (!Value(item, depth + 1)) return false;
                    return count < 15 || Put(0x03);
                }
                case RapportOpackValue::Type::Dictionary:
                {
                    if (value.Dictionary.size() > MaxNodes) return false;
                    const size_t count = value.Dictionary.size();
                    if (!Put(static_cast<uint8_t>(0xE0 + std::min<size_t>(count, 15)))) return false;
                    for (size_t i = 0; i < count; ++i)
                    {
                        if (!ValidUtf8(value.Dictionary[i].first) ||
                            std::any_of(value.Dictionary.begin(), value.Dictionary.begin() + static_cast<ptrdiff_t>(i),
                                [&](const auto& prior) { return prior.first == value.Dictionary[i].first; }) ||
                            !Value(RapportOpackValue::String(value.Dictionary[i].first), depth + 1) ||
                            !Value(value.Dictionary[i].second, depth + 1)) return false;
                    }
                    return count < 15 || Put(0x03);
                }
                case RapportOpackValue::Type::IntegerDictionary:
                {
                    if (value.IntegerDictionary.size() > MaxNodes) return false;
                    const size_t count = value.IntegerDictionary.size();
                    if (!Put(static_cast<uint8_t>(0xE0 + std::min<size_t>(count, 15)))) return false;
                    for (size_t i = 0; i < count; ++i)
                    {
                        if (std::any_of(value.IntegerDictionary.begin(),
                                value.IntegerDictionary.begin() + static_cast<ptrdiff_t>(i),
                                [&](const auto& prior) { return prior.first == value.IntegerDictionary[i].first; }) ||
                            !Value(RapportOpackValue::UInt(value.IntegerDictionary[i].first), depth + 1) ||
                            !Value(value.IntegerDictionary[i].second, depth + 1)) return false;
                    }
                    return count < 15 || Put(0x03);
                }
                }
                return false;
            }
        };

        bool EqualCacheable(const RapportOpackValue& a, const RapportOpackValue& b)
        {
            if (a.Kind != b.Kind) return false;
            switch (a.Kind)
            {
            case RapportOpackValue::Type::UnsignedInteger: return a.Integer == b.Integer;
            case RapportOpackValue::Type::Real: return a.Real == b.Real;
            case RapportOpackValue::Type::String: return a.Text == b.Text;
            case RapportOpackValue::Type::Data:
            case RapportOpackValue::Type::Uuid:
            case RapportOpackValue::Type::AbsoluteTime: return a.Bytes == b.Bytes;
            default: return false;
            }
        }

        struct Reader
        {
            const uint8_t* Data;
            size_t Size;
            size_t Offset = 0;
            size_t Nodes = 0;
            size_t Materialized = 0;
            std::vector<RapportOpackValue> Objects;

            bool Take(size_t count, const uint8_t*& bytes)
            {
                if (count > Size - Offset) return false;
                bytes = Data + Offset; Offset += count; return true;
            }
            bool Number(size_t width, uint64_t& value)
            {
                const uint8_t* bytes = nullptr;
                if (!width || width > 8 || !Take(width, bytes)) return false;
                value = 0;
                for (size_t i = 0; i < width; ++i) value |= static_cast<uint64_t>(bytes[i]) << (8 * i);
                return true;
            }
            bool Cache(const RapportOpackValue& value)
            {
                if (value.Kind == RapportOpackValue::Type::Boolean ||
                    value.Kind == RapportOpackValue::Type::Null ||
                    value.Kind == RapportOpackValue::Type::Array ||
                    value.Kind == RapportOpackValue::Type::Dictionary ||
                    value.Kind == RapportOpackValue::Type::IntegerDictionary) return true;
                if (std::none_of(Objects.begin(), Objects.end(),
                    [&](const auto& old) { return EqualCacheable(old, value); }))
                    Objects.push_back(value);
                return Objects.size() <= MaxNodes;
            }
            bool Value(RapportOpackValue& output, size_t depth = 0)
            {
                if (depth > MaxDepth || ++Nodes > MaxNodes) return false;
                const uint8_t* ptr = nullptr;
                if (!Take(1, ptr)) return false;
                const uint8_t tag = ptr[0];
                uint64_t length = 0;
                if (tag == 0x01 || tag == 0x02 || tag == 0x04)
                {
                    output = tag == 0x04 ? RapportOpackValue::Null() : RapportOpackValue::Bool(tag == 0x01);
                    return true;
                }
                if (tag >= 8 && tag <= 0x2F)
                {
                    output = RapportOpackValue::UInt(tag - 8);
                    return Cache(output);
                }
                if (tag >= 0x30 && tag <= 0x33)
                {
                    if (!Number(size_t{1} << (tag - 0x30), length)) return false;
                    output = RapportOpackValue::UInt(length);
                    return Cache(output);
                }
                if (tag == 0x05 || tag == 0x06)
                {
                    const size_t bytes = tag == 0x05 ? 16 : 8;
                    if (Materialized > RapportOpackMaximumSize ||
                        bytes > RapportOpackMaximumSize - Materialized || !Take(bytes, ptr)) return false;
                    Materialized += bytes;
                    std::vector<uint8_t> raw(ptr, ptr + bytes);
                    output = tag == 0x05 ? RapportOpackValue::Uuid(std::move(raw)) : RapportOpackValue::Time(std::move(raw));
                    return Cache(output);
                }
                if (tag == 0x35 || tag == 0x36)
                {
                    const size_t width = tag == 0x35 ? 4 : 8;
                    if (!Take(width, ptr)) return false;
                    if (tag == 0x35)
                    {
                        float real = 0; std::memcpy(&real, ptr, sizeof(real));
                        if (!std::isfinite(real)) return false;
                        output = RapportOpackValue::Number(real);
                    }
                    else
                    {
                        double real = 0; std::memcpy(&real, ptr, sizeof(real));
                        if (!std::isfinite(real)) return false;
                        output = RapportOpackValue::Number(real);
                    }
                    return Cache(output);
                }
                if ((tag >= 0x40 && tag <= 0x64) || (tag >= 0x70 && tag <= 0x94))
                {
                    const bool text = tag <= 0x64;
                    const uint8_t inlineBase = text ? 0x40 : 0x70;
                    const uint8_t lengthBase = text ? 0x60 : 0x90;
                    if (tag <= inlineBase + 0x20) length = tag - inlineBase;
                    else
                    {
                        size_t width = 0;
                        if (text) width = tag - lengthBase;
                        else
                        {
                            const unsigned widthCode = tag - lengthBase;
                            if (widthCode < 1 || widthCode > 4) return false;
                            width = size_t{1} << (widthCode - 1);
                        }
                        if (!Number(width, length)) return false;
                    }
                    if (Materialized > RapportOpackMaximumSize ||
                        length > RapportOpackMaximumSize - Materialized || length > Size - Offset ||
                        !Take(static_cast<size_t>(length), ptr)) return false;
                    Materialized += static_cast<size_t>(length);
                    if (text)
                    {
                        std::string value(reinterpret_cast<const char*>(ptr), static_cast<size_t>(length));
                        if (!ValidUtf8(value)) return false;
                        output = RapportOpackValue::String(std::move(value));
                    }
                    else output = RapportOpackValue::Data(std::vector<uint8_t>(ptr, ptr + length));
                    return Cache(output);
                }
                if (tag >= 0xD0 && tag <= 0xEF)
                {
                    const bool dictionary = tag >= 0xE0;
                    const size_t count = tag & 15;
                    output = dictionary ? RapportOpackValue::Map({}) : RapportOpackValue::List({});
                    size_t index = 0;
                    uint8_t dictionaryKeyType = 0;
                    while (count == 15 || index < count)
                    {
                        if (count == 15 && Offset < Size && Data[Offset] == 0x03) { ++Offset; break; }
                        if (index >= MaxNodes || Materialized > RapportOpackMaximumSize - sizeof(RapportOpackValue)) return false;
                        if (dictionary)
                        {
                            RapportOpackValue key, value;
                            if (!Value(key, depth + 1) || !Value(value, depth + 1)) return false;
                            const uint8_t currentKeyType = key.Kind == RapportOpackValue::Type::String ? 1 :
                                key.Kind == RapportOpackValue::Type::UnsignedInteger ? 2 : 0;
                            if (currentKeyType == 0 ||
                                (dictionaryKeyType != 0 && dictionaryKeyType != currentKeyType)) return false;
                            dictionaryKeyType = currentKeyType;
                            Materialized += sizeof(RapportOpackValue);
                            if (currentKeyType == 1)
                            {
                                if (std::find_if(output.Dictionary.begin(), output.Dictionary.end(),
                                        [&](const auto& entry) { return entry.first == key.Text; }) != output.Dictionary.end()) return false;
                                output.Dictionary.emplace_back(std::move(key.Text), std::move(value));
                            }
                            else
                            {
                                if (output.Kind == RapportOpackValue::Type::Dictionary)
                                {
                                    if (!output.Dictionary.empty()) return false;
                                    output.Kind = RapportOpackValue::Type::IntegerDictionary;
                                }
                                if (std::find_if(output.IntegerDictionary.begin(), output.IntegerDictionary.end(),
                                        [&](const auto& entry) { return entry.first == key.Integer; }) != output.IntegerDictionary.end()) return false;
                                output.IntegerDictionary.emplace_back(key.Integer, std::move(value));
                            }
                        }
                        else
                        {
                            RapportOpackValue item;
                            if (!Value(item, depth + 1)) return false;
                            Materialized += sizeof(RapportOpackValue);
                            output.Array.push_back(std::move(item));
                        }
                        ++index;
                    }
                    return count != 15 || (Offset && Data[Offset - 1] == 0x03);
                }
                if (tag >= 0xA0 && tag <= 0xC4)
                {
                    size_t index = 0;
                    if (tag <= 0xC0) index = tag - 0xA0;
                    else
                    {
                        uint64_t wideIndex = 0;
                        if (!Number(tag - 0xC0, wideIndex) || wideIndex > std::numeric_limits<size_t>::max()) return false;
                        index = static_cast<size_t>(wideIndex);
                    }
                    if (index >= Objects.size()) return false;
                    output = Objects[index];
                    return true;
                }
                return false;
            }
        };

        const RapportOpackValue* Find(const RapportOpackValue& value, std::string_view key)
        {
            if (value.Kind != RapportOpackValue::Type::Dictionary) return nullptr;
            const auto found = std::find_if(value.Dictionary.begin(), value.Dictionary.end(),
                [&](const auto& entry) { return entry.first == key; });
            return found == value.Dictionary.end() ? nullptr : &found->second;
        }
    }

    HRESULT EncodeRapportOpack(const RapportOpackValue& value, std::vector<uint8_t>& output)
    {
        output.clear();
        try
        {
            Writer writer{ output };
            if (!writer.Value(value)) { output.clear(); return E_INVALIDARG; }
            return S_OK;
        }
        catch (const std::bad_alloc&) { output.clear(); return E_OUTOFMEMORY; }
        catch (...) { output.clear(); return E_FAIL; }
    }

    HRESULT DecodeRapportOpack(const uint8_t* bytes, size_t size, RapportOpackValue& value)
    {
        value = {};
        if ((!bytes && size) || size == 0 || size > RapportOpackMaximumSize) return E_INVALIDARG;
        try
        {
            Reader reader{ bytes, size };
            if (!reader.Value(value) || reader.Offset != size) { value = {}; return HRESULT_FROM_WIN32(ERROR_INVALID_DATA); }
            return S_OK;
        }
        catch (const std::bad_alloc&) { value = {}; return E_OUTOFMEMORY; }
        catch (...) { value = {}; return E_FAIL; }
    }

    HRESULT EncodeRapportRequestEnvelope(uint32_t xid, std::string_view requestId,
        const RapportOpackValue& body, bool bluetoothHighPriority, std::vector<uint8_t>& output)
    {
        output.clear();
        if (xid == 0 || requestId.empty() || body.Kind != RapportOpackValue::Type::Dictionary ||
            !ValidUtf8(requestId)) return E_INVALIDARG;
        try
        {
            auto envelope = RapportOpackValue::Map({
                { "_c", body }, { "_i", RapportOpackValue::String(std::string(requestId)) },
                { "_t", RapportOpackValue::UInt(2) }, { "_x", RapportOpackValue::UInt(xid) },
                { "_btHP", RapportOpackValue::Bool(bluetoothHighPriority) }
            });
            return EncodeRapportOpack(envelope, output);
        }
        catch (const std::bad_alloc&) { output.clear(); return E_OUTOFMEMORY; }
        catch (...) { output.clear(); return E_FAIL; }
    }

    HRESULT EncodeRapportResponseEnvelope(uint32_t xid, const RapportOpackValue& body,
        std::vector<uint8_t>& output)
    {
        output.clear();
        if (xid == 0 || body.Kind != RapportOpackValue::Type::Dictionary) return E_INVALIDARG;
        try
        {
            auto envelope = RapportOpackValue::Map({
                { "_c", body }, { "_t", RapportOpackValue::UInt(RapportEnvelopeResponseType) },
                { "_x", RapportOpackValue::UInt(xid) }
            });
            return EncodeRapportOpack(envelope, output);
        }
        catch (const std::bad_alloc&) { output.clear(); return E_OUTOFMEMORY; }
        catch (...) { output.clear(); return E_FAIL; }
    }

    HRESULT EncodeRapportEventEnvelope(uint32_t xid, std::string_view eventId,
        const RapportOpackValue& body, std::vector<uint8_t>& output)
    {
        output.clear();
        if (xid == 0 || eventId.empty() || !ValidUtf8(eventId) ||
            (body.Kind != RapportOpackValue::Type::Dictionary &&
                body.Kind != RapportOpackValue::Type::IntegerDictionary))
            return E_INVALIDARG;
        try
        {
            // macOS Rapport (RPConnection sendEncryptedEventID:event:options:) always
            // builds the event envelope with four keys {_c,_i,_t,_x}, where _x is a
            // per-connection monotonic XID (verified by disassembly of the 14.8.9
            // Rapport image at 0x7ff817331a3c). Earlier code omitted _x; a missing XID
            // lets the peer's rapportd transport drop the event before dispatch.
            auto envelope = RapportOpackValue::Map({
                { "_c", body }, { "_i", RapportOpackValue::String(std::string(eventId)) },
                { "_t", RapportOpackValue::UInt(RapportEnvelopeEventType) },
                { "_x", RapportOpackValue::UInt(xid) }
            });
            return EncodeRapportOpack(envelope, output);
        }
        catch (const std::bad_alloc&) { output.clear(); return E_OUTOFMEMORY; }
        catch (...) { output.clear(); return E_FAIL; }
    }

    HRESULT ReadRapportEnvelopeType(const RapportOpackValue& envelope, uint8_t& messageType)
    {
        messageType = 0;
        if (envelope.Kind != RapportOpackValue::Type::Dictionary)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const auto* value = Find(envelope, "_t");
        if (std::count_if(envelope.Dictionary.begin(), envelope.Dictionary.end(),
                [](const auto& entry) { return entry.first == "_t"; }) != 1)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        if (!value || value->Kind != RapportOpackValue::Type::UnsignedInteger ||
            (value->Integer != RapportEnvelopeEventType &&
                value->Integer != RapportEnvelopeRequestType &&
                value->Integer != RapportEnvelopeResponseType))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        messageType = static_cast<uint8_t>(value->Integer);
        return S_OK;
    }

    HRESULT ReadRapportEventEnvelope(const RapportOpackValue& envelope,
        RapportEventEnvelope& event)
    {
        event = {};
        uint8_t messageType = 0;
        if (FAILED(ReadRapportEnvelopeType(envelope, messageType)) ||
            messageType != RapportEnvelopeEventType)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const RapportOpackValue* identifier = nullptr;
        const RapportOpackValue* content = nullptr;
        size_t identifierCount = 0, contentCount = 0;
        for (const auto& entry : envelope.Dictionary)
        {
            if (entry.first == "_i") { ++identifierCount; identifier = &entry.second; }
            else if (entry.first == "_c") { ++contentCount; content = &entry.second; }
        }
        if (identifierCount != 1 || contentCount != 1 ||
            !identifier || identifier->Kind != RapportOpackValue::Type::String ||
            identifier->Text.empty() || !ValidUtf8(identifier->Text) ||
            !content || (content->Kind != RapportOpackValue::Type::Dictionary &&
                content->Kind != RapportOpackValue::Type::IntegerDictionary))
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        try
        {
            event.EventId = identifier->Text;
            event.Body = *content;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            event = {};
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            event = {};
            return E_FAIL;
        }
    }

    HRESULT ReadRapportEnvelopeXid(const RapportOpackValue& envelope, uint32_t& xid)
    {
        xid = 0;
        if (envelope.Kind != RapportOpackValue::Type::Dictionary ||
            std::count_if(envelope.Dictionary.begin(), envelope.Dictionary.end(),
                [](const auto& entry) { return entry.first == "_x"; }) != 1)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        const auto* value = Find(envelope, "_x");
        if (!value || value->Kind != RapportOpackValue::Type::UnsignedInteger ||
            value->Integer > std::numeric_limits<uint32_t>::max()) return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        xid = static_cast<uint32_t>(value->Integer);
        return S_OK;
    }

    HRESULT ReadRapportResponseError(const RapportOpackValue& envelope, bool& rejected)
    {
        rejected = false;
        uint8_t type = 0;
        if (FAILED(ReadRapportEnvelopeType(envelope, type)) || type != RapportEnvelopeResponseType)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        bool hasCode = false, hasMessage = false;
        for (const auto& entry : envelope.Dictionary)
        {
            const auto& value = entry.second;
            if (entry.first == "_ec")
            {
                if (hasCode || (value.Kind != RapportOpackValue::Type::UnsignedInteger &&
                    value.Kind != RapportOpackValue::Type::Null))
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                hasCode = true;
                rejected = rejected || (value.Kind == RapportOpackValue::Type::UnsignedInteger && value.Integer != 0);
            }
            else if (entry.first == "_em")
            {
                if (hasMessage || (value.Kind != RapportOpackValue::Type::String &&
                    value.Kind != RapportOpackValue::Type::Data))
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                hasMessage = true;
                rejected = true;
            }
        }
        return S_OK;
    }

    void SecureClearRapportResponseDataField(
        RapportOpackValue& envelope, std::string_view fieldName) noexcept
    {
        if (fieldName.empty() || envelope.Kind != RapportOpackValue::Type::Dictionary)
            return;
        for (auto& entry : envelope.Dictionary)
        {
            if (entry.first != "_c" ||
                entry.second.Kind != RapportOpackValue::Type::Dictionary)
                continue;
            for (auto& option : entry.second.Dictionary)
            {
                if (option.first == fieldName &&
                    option.second.Kind == RapportOpackValue::Type::Data &&
                    !option.second.Bytes.empty())
                {
                    SecureZeroMemory(option.second.Bytes.data(),
                        option.second.Bytes.size());
                }
            }
        }
    }

    HRESULT ReadRapportRequestEnvelope(const RapportOpackValue& envelope,
        RapportRequestEnvelope& request)
    {
        request = {};
        uint8_t messageType = 0;
        if (FAILED(ReadRapportEnvelopeType(envelope, messageType)) ||
            messageType != RapportEnvelopeRequestType ||
            FAILED(ReadRapportEnvelopeXid(envelope, request.Xid)) || request.Xid == 0)
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);

        const RapportOpackValue* content = nullptr;
        const RapportOpackValue* requestId = nullptr;
        const RapportOpackValue* highPriority = nullptr;
        size_t contentCount = 0, requestIdCount = 0, highPriorityCount = 0;
        for (const auto& entry : envelope.Dictionary)
        {
            if (entry.first == "_c") { ++contentCount; content = &entry.second; }
            else if (entry.first == "_i") { ++requestIdCount; requestId = &entry.second; }
            else if (entry.first == "_btHP") { ++highPriorityCount; highPriority = &entry.second; }
        }
        if (contentCount != 1 || requestIdCount != 1 || highPriorityCount > 1 ||
            !content || content->Kind != RapportOpackValue::Type::Dictionary ||
            !requestId || requestId->Kind != RapportOpackValue::Type::String ||
            requestId->Text.empty() || !ValidUtf8(requestId->Text) ||
            (highPriority && highPriority->Kind != RapportOpackValue::Type::Boolean))
        {
            request = {};
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        try
        {
            request.RequestId = requestId->Text;
            request.Body = *content;
            request.BluetoothHighPriority = highPriority && highPriority->Boolean;
            return S_OK;
        }
        catch (const std::bad_alloc&)
        {
            request = {};
            return E_OUTOFMEMORY;
        }
        catch (...)
        {
            request = {};
            return E_FAIL;
        }
    }

    uint32_t NextRapportXid(uint32_t previous) noexcept
    {
        const uint32_t next = previous + 1;
        return next == 0 ? 1 : next;
    }
}
