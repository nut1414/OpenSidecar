#include "JsonLineParser.h"

#include <windows.h>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <string>
#include <utility>

namespace sidecar::ui {
namespace {

constexpr std::size_t kMaxJsonDepth = 32;
constexpr std::size_t kMaxReadPerPoll = 4u * 1024u * 1024u;
constexpr std::size_t kMaxPendingLine = 512u * 1024u;

class Parser {
public:
    Parser(std::string_view text, std::string* error) : text_(text), error_(error) {}

    bool ParseTopLevel(std::map<std::string, JsonValue, std::less<>>* values) {
        SkipWhitespace();
        if (!Consume('{')) {
            return Fail("expected a JSON object");
        }
        if (!ParseObjectBody(values, 1)) {
            return false;
        }
        SkipWhitespace();
        if (position_ != text_.size()) {
            return Fail("unexpected trailing content");
        }
        return true;
    }

private:
    bool Fail(const char* message) {
        if (error_ != nullptr) {
            *error_ = std::string(message) + " at byte " + std::to_string(position_);
        }
        return false;
    }

    void SkipWhitespace() {
        while (position_ < text_.size()) {
            const char c = text_[position_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++position_;
            } else {
                break;
            }
        }
    }

    bool Consume(char expected) {
        if (position_ < text_.size() && text_[position_] == expected) {
            ++position_;
            return true;
        }
        return false;
    }

    bool Expect(char expected) {
        SkipWhitespace();
        if (!Consume(expected)) {
            return Fail("unexpected token");
        }
        return true;
    }

    static bool IsDigit(char c) {
        return c >= '0' && c <= '9';
    }

    static int HexValue(char c) {
        if (c >= '0' && c <= '9') {
            return c - '0';
        }
        if (c >= 'a' && c <= 'f') {
            return c - 'a' + 10;
        }
        if (c >= 'A' && c <= 'F') {
            return c - 'A' + 10;
        }
        return -1;
    }

    static void AppendUtf8(std::string* output, std::uint32_t codePoint) {
        if (codePoint <= 0x7FU) {
            output->push_back(static_cast<char>(codePoint));
        } else if (codePoint <= 0x7FFU) {
            output->push_back(static_cast<char>(0xC0U | (codePoint >> 6U)));
            output->push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else if (codePoint <= 0xFFFFU) {
            output->push_back(static_cast<char>(0xE0U | (codePoint >> 12U)));
            output->push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
            output->push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        } else {
            output->push_back(static_cast<char>(0xF0U | (codePoint >> 18U)));
            output->push_back(static_cast<char>(0x80U | ((codePoint >> 12U) & 0x3FU)));
            output->push_back(static_cast<char>(0x80U | ((codePoint >> 6U) & 0x3FU)));
            output->push_back(static_cast<char>(0x80U | (codePoint & 0x3FU)));
        }
    }

    bool ParseHex4(std::uint32_t* value) {
        if (position_ + 4 > text_.size()) {
            return Fail("truncated unicode escape");
        }
        std::uint32_t result = 0;
        for (int i = 0; i < 4; ++i) {
            const int digit = HexValue(text_[position_]);
            if (digit < 0) {
                return Fail("invalid unicode escape");
            }
            result = (result << 4U) | static_cast<std::uint32_t>(digit);
            ++position_;
        }
        *value = result;
        return true;
    }

    bool ParseString(std::string* output) {
        output->clear();
        if (!Consume('"')) {
            return Fail("expected a string");
        }
        while (position_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[position_]);
            if (c == '"') {
                ++position_;
                return true;
            }
            if (c == '\\') {
                ++position_;
                if (position_ >= text_.size()) {
                    return Fail("truncated escape");
                }
                const char escape = text_[position_++];
                switch (escape) {
                case '"': output->push_back('"'); break;
                case '\\': output->push_back('\\'); break;
                case '/': output->push_back('/'); break;
                case 'b': output->push_back('\b'); break;
                case 'f': output->push_back('\f'); break;
                case 'n': output->push_back('\n'); break;
                case 'r': output->push_back('\r'); break;
                case 't': output->push_back('\t'); break;
                case 'u': {
                    std::uint32_t codePoint = 0;
                    if (!ParseHex4(&codePoint)) {
                        return false;
                    }
                    if (codePoint >= 0xD800U && codePoint <= 0xDBFFU) {
                        if (position_ + 6 <= text_.size() && text_[position_] == '\\' &&
                            text_[position_ + 1] == 'u') {
                            position_ += 2;
                            std::uint32_t low = 0;
                            if (!ParseHex4(&low)) {
                                return false;
                            }
                            if (low >= 0xDC00U && low <= 0xDFFFU) {
                                codePoint =
                                    0x10000U + ((codePoint - 0xD800U) << 10U) + (low - 0xDC00U);
                            } else {
                                codePoint = 0xFFFDU;
                            }
                        } else {
                            codePoint = 0xFFFDU;
                        }
                    } else if (codePoint >= 0xDC00U && codePoint <= 0xDFFFU) {
                        codePoint = 0xFFFDU;
                    }
                    AppendUtf8(output, codePoint);
                    break;
                }
                default:
                    return Fail("invalid escape");
                }
                continue;
            }
            if (c < 0x20U) {
                return Fail("control character in string");
            }
            output->push_back(static_cast<char>(c));
            ++position_;
        }
        return Fail("unterminated string");
    }

    bool ParseNumber(JsonValue* value) {
        const std::size_t start = position_;
        if (position_ < text_.size() && text_[position_] == '-') {
            ++position_;
        }
        if (position_ >= text_.size()) {
            return Fail("truncated number");
        }
        if (text_[position_] == '0') {
            ++position_;
        } else if (text_[position_] >= '1' && text_[position_] <= '9') {
            while (position_ < text_.size() && IsDigit(text_[position_])) {
                ++position_;
            }
        } else {
            return Fail("invalid number");
        }
        if (position_ < text_.size() && text_[position_] == '.') {
            ++position_;
            if (position_ >= text_.size() || !IsDigit(text_[position_])) {
                return Fail("invalid number fraction");
            }
            while (position_ < text_.size() && IsDigit(text_[position_])) {
                ++position_;
            }
        }
        if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
            ++position_;
            if (position_ < text_.size() &&
                (text_[position_] == '+' || text_[position_] == '-')) {
                ++position_;
            }
            if (position_ >= text_.size() || !IsDigit(text_[position_])) {
                return Fail("invalid number exponent");
            }
            while (position_ < text_.size() && IsDigit(text_[position_])) {
                ++position_;
            }
        }
        const std::string token(text_.substr(start, position_ - start));
        char* end = nullptr;
        const double parsed = std::strtod(token.c_str(), &end);
        if (end == nullptr || *end != '\0' || !std::isfinite(parsed)) {
            return Fail("invalid number");
        }
        value->type = JsonType::Number;
        value->number = parsed;
        return true;
    }

    bool ParseLiteral(const char* literal, JsonValue* value, JsonType type, bool boolean) {
        const std::size_t length = std::char_traits<char>::length(literal);
        if (text_.compare(position_, length, literal) != 0) {
            return Fail("invalid literal");
        }
        position_ += length;
        value->type = type;
        value->boolean = boolean;
        return true;
    }

    bool ParseValue(JsonValue* value, std::size_t depth) {
        if (depth > kMaxJsonDepth) {
            return Fail("JSON nesting is too deep");
        }
        SkipWhitespace();
        if (position_ >= text_.size()) {
            return Fail("unexpected end of JSON");
        }
        const char c = text_[position_];
        switch (c) {
        case '"': {
            std::string stringValue;
            if (!ParseString(&stringValue)) {
                return false;
            }
            value->type = JsonType::String;
            value->text = std::move(stringValue);
            return true;
        }
        case '{': {
            ++position_;
            std::map<std::string, JsonValue, std::less<>> ignored;
            if (!ParseObjectBody(&ignored, depth + 1)) {
                return false;
            }
            value->type = JsonType::Object;
            return true;
        }
        case '[': {
            ++position_;
            if (!ParseArrayBody(depth + 1)) {
                return false;
            }
            value->type = JsonType::Array;
            return true;
        }
        case 't':
            return ParseLiteral("true", value, JsonType::Boolean, true);
        case 'f':
            return ParseLiteral("false", value, JsonType::Boolean, false);
        case 'n':
            return ParseLiteral("null", value, JsonType::Null, false);
        default:
            if (c == '-' || IsDigit(c)) {
                return ParseNumber(value);
            }
            return Fail("unexpected value");
        }
    }

    bool ParseArrayBody(std::size_t depth) {
        SkipWhitespace();
        if (Consume(']')) {
            return true;
        }
        while (true) {
            JsonValue ignored;
            if (!ParseValue(&ignored, depth)) {
                return false;
            }
            SkipWhitespace();
            if (Consume(']')) {
                return true;
            }
            if (!Consume(',')) {
                return Fail("expected ',' or ']'");
            }
        }
    }

    bool ParseObjectBody(std::map<std::string, JsonValue, std::less<>>* values, std::size_t depth) {
        SkipWhitespace();
        if (Consume('}')) {
            return true;
        }
        while (true) {
            SkipWhitespace();
            std::string key;
            if (!ParseString(&key)) {
                return false;
            }
            if (!Expect(':')) {
                return false;
            }
            JsonValue value;
            if (!ParseValue(&value, depth)) {
                return false;
            }
            (*values)[std::move(key)] = std::move(value);
            SkipWhitespace();
            if (Consume('}')) {
                return true;
            }
            if (!Consume(',')) {
                return Fail("expected ',' or '}'");
            }
        }
    }

    std::string_view text_;
    std::string* error_ = nullptr;
    std::size_t position_ = 0;
};

const JsonValue* FindValue(
    const std::map<std::string, JsonValue, std::less<>>& values, std::string_view key) {
    const auto iterator = values.find(key);
    return iterator == values.end() ? nullptr : &iterator->second;
}

std::string TrimTrailingCarriageReturn(std::string line) {
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

} // namespace

bool JsonObject::Parse(std::string_view text, JsonObject* out, std::string* error) {
    if (out == nullptr) {
        if (error != nullptr) {
            *error = "null output object";
        }
        return false;
    }
    std::map<std::string, JsonValue, std::less<>> values;
    Parser parser(text, error);
    if (!parser.ParseTopLevel(&values)) {
        return false;
    }
    out->values_ = std::move(values);
    return true;
}

bool JsonObject::Has(std::string_view key) const {
    return FindValue(values_, key) != nullptr;
}

bool JsonObject::GetBool(std::string_view key, bool* value) const {
    const JsonValue* entry = FindValue(values_, key);
    if (entry == nullptr || entry->type != JsonType::Boolean) {
        return false;
    }
    if (value != nullptr) {
        *value = entry->boolean;
    }
    return true;
}

bool JsonObject::GetString(std::string_view key, std::string* value) const {
    const JsonValue* entry = FindValue(values_, key);
    if (entry == nullptr || entry->type != JsonType::String) {
        return false;
    }
    if (value != nullptr) {
        *value = entry->text;
    }
    return true;
}

bool JsonObject::GetDouble(std::string_view key, double* value) const {
    const JsonValue* entry = FindValue(values_, key);
    if (entry == nullptr || entry->type != JsonType::Number) {
        return false;
    }
    if (value != nullptr) {
        *value = entry->number;
    }
    return true;
}

bool JsonObject::GetUInt64(std::string_view key, std::uint64_t* value) const {
    const JsonValue* entry = FindValue(values_, key);
    if (entry == nullptr || entry->type != JsonType::Number || entry->number < 0.0 ||
        entry->number > 9007199254740991.0) {
        return false;
    }
    if (value != nullptr) {
        *value = static_cast<std::uint64_t>(entry->number);
    }
    return true;
}

bool JsonObject::GetInt(std::string_view key, int* value) const {
    const JsonValue* entry = FindValue(values_, key);
    if (entry == nullptr || entry->type != JsonType::Number ||
        entry->number < static_cast<double>(std::numeric_limits<int>::min()) ||
        entry->number > static_cast<double>(std::numeric_limits<int>::max())) {
        return false;
    }
    if (value != nullptr) {
        *value = static_cast<int>(entry->number);
    }
    return true;
}

const std::map<std::string, JsonValue, std::less<>>& JsonObject::Values() const {
    return values_;
}

std::wstring Utf8ToWide(std::string_view text) {
    if (text.empty()) {
        return std::wstring();
    }
    const int required = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (required <= 0) {
        return Utf8ToWideLossy(text);
    }
    std::wstring output(static_cast<std::size_t>(required), L'\0');
    const int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()),
        output.data(), required);
    if (written <= 0) {
        return Utf8ToWideLossy(text);
    }
    output.resize(static_cast<std::size_t>(written));
    return output;
}

std::wstring Utf8ToWideLossy(std::string_view text) {
    if (text.empty()) {
        return std::wstring();
    }
    const int required = MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (required <= 0) {
        return std::wstring();
    }
    std::wstring output(static_cast<std::size_t>(required), L'\0');
    const int written = MultiByteToWideChar(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), output.data(), required);
    if (written <= 0) {
        return std::wstring();
    }
    output.resize(static_cast<std::size_t>(written));
    return output;
}

std::string WideToUtf8(std::wstring_view text) {
    if (text.empty()) {
        return std::string();
    }
    const int required = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
    if (required <= 0) {
        return std::string();
    }
    std::string output(static_cast<std::size_t>(required), '\0');
    const int written = WideCharToMultiByte(
        CP_UTF8, 0, text.data(), static_cast<int>(text.size()), output.data(), required,
        nullptr, nullptr);
    if (written <= 0) {
        return std::string();
    }
    output.resize(static_cast<std::size_t>(written));
    return output;
}

ProbeLogTailer::ProbeLogTailer() = default;

ProbeLogTailer::ProbeLogTailer(std::wstring path) : path_(std::move(path)) {}

void ProbeLogTailer::SetPath(std::wstring path) {
    path_ = std::move(path);
    Reset();
}

const std::wstring& ProbeLogTailer::Path() const {
    return path_;
}

void ProbeLogTailer::Reset() {
    offset_ = 0;
    started_ = false;
    pending_.clear();
}

bool ProbeLogTailer::Exists() const {
    if (path_.empty()) {
        return false;
    }
    const DWORD attributes = GetFileAttributesW(path_.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool ProbeLogTailer::BeginAtEnd() {
    started_ = true;
    pending_.clear();
    offset_ = 0;
    if (path_.empty()) {
        return false;
    }
    HANDLE handle = CreateFileW(
        path_.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size)) {
        CloseHandle(handle);
        return false;
    }
    CloseHandle(handle);
    offset_ = size.QuadPart > 0 ? static_cast<std::uint64_t>(size.QuadPart) : 0;
    return true;
}

std::vector<std::string> ProbeLogTailer::Poll() {
    std::vector<std::string> lines;
    if (path_.empty()) {
        return lines;
    }
    if (!started_) {
        BeginAtEnd();
    }
    HANDLE handle = CreateFileW(
        path_.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return lines;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size)) {
        CloseHandle(handle);
        return lines;
    }
    const std::uint64_t fileSize =
        size.QuadPart > 0 ? static_cast<std::uint64_t>(size.QuadPart) : 0;
    if (fileSize < offset_) {
        offset_ = 0;
        pending_.clear();
    }
    if (fileSize == offset_) {
        CloseHandle(handle);
        return lines;
    }
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(offset_);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) {
        CloseHandle(handle);
        return lines;
    }
    const std::uint64_t remaining = fileSize - offset_;
    const std::size_t toRead = static_cast<std::size_t>(
        std::min<std::uint64_t>(remaining, kMaxReadPerPoll));
    std::string buffer(toRead, '\0');
    DWORD bytesRead = 0;
    if (!ReadFile(handle, buffer.data(), static_cast<DWORD>(toRead), &bytesRead, nullptr)) {
        CloseHandle(handle);
        return lines;
    }
    CloseHandle(handle);
    offset_ += bytesRead;
    buffer.resize(bytesRead);
    pending_.append(buffer);
    if (pending_.size() > kMaxPendingLine) {
        pending_.clear();
        return lines;
    }

    std::size_t lineStart = 0;
    while (true) {
        const std::size_t newline = pending_.find('\n', lineStart);
        if (newline == std::string::npos) {
            break;
        }
        std::string line = pending_.substr(lineStart, newline - lineStart);
        line = TrimTrailingCarriageReturn(std::move(line));
        if (!line.empty()) {
            lines.push_back(std::move(line));
        }
        lineStart = newline + 1;
    }
    if (lineStart > 0) {
        pending_.erase(0, lineStart);
    }
    if (pending_.size() > kMaxPendingLine) {
        pending_.clear();
    }
    return lines;
}

std::uint64_t ProbeLogTailer::offset() const {
    return offset_;
}

std::vector<std::string> ReadRecentLogLines(
    const std::wstring& path, std::size_t maxLines, std::size_t maxBytes) {
    std::vector<std::string> lines;
    if (path.empty() || maxLines == 0 || maxBytes == 0) {
        return lines;
    }
    HANDLE handle = CreateFileW(
        path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return lines;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle, &size)) {
        CloseHandle(handle);
        return lines;
    }
    const std::uint64_t fileSize =
        size.QuadPart > 0 ? static_cast<std::uint64_t>(size.QuadPart) : 0;
    const std::uint64_t start =
        fileSize > maxBytes ? fileSize - static_cast<std::uint64_t>(maxBytes) : 0;
    LARGE_INTEGER position{};
    position.QuadPart = static_cast<LONGLONG>(start);
    if (!SetFilePointerEx(handle, position, nullptr, FILE_BEGIN)) {
        CloseHandle(handle);
        return lines;
    }
    const std::size_t toRead = static_cast<std::size_t>(
        std::min<std::uint64_t>(fileSize - start, static_cast<std::uint64_t>(maxBytes)));
    std::string buffer(toRead, '\0');
    DWORD bytesRead = 0;
    if (!ReadFile(handle, buffer.data(), static_cast<DWORD>(toRead), &bytesRead, nullptr)) {
        CloseHandle(handle);
        return lines;
    }
    CloseHandle(handle);
    buffer.resize(bytesRead);
    if (start > 0) {
        const std::size_t firstNewline = buffer.find('\n');
        if (firstNewline == std::string::npos) {
            return lines;
        }
        buffer.erase(0, firstNewline + 1);
    }
    std::size_t lineStart = 0;
    while (true) {
        const std::size_t newline = buffer.find('\n', lineStart);
        if (newline == std::string::npos) {
            break;
        }
        std::string line = buffer.substr(lineStart, newline - lineStart);
        line = TrimTrailingCarriageReturn(std::move(line));
        if (!line.empty()) {
            lines.push_back(std::move(line));
        }
        lineStart = newline + 1;
    }
    if (lines.size() > maxLines) {
        lines.erase(lines.begin(), lines.end() - static_cast<std::ptrdiff_t>(maxLines));
    }
    return lines;
}

} // namespace sidecar::ui
