#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

namespace sidecar::ui {

class JsonParser;

enum class JsonType {
    Null,
    Boolean,
    Number,
    String,
    Object,
    Array,
};

struct JsonValue {
    JsonType type = JsonType::Null;
    bool boolean = false;
    double number = 0.0;
    std::string text;
};

class JsonObject {
public:
    static bool Parse(std::string_view text, JsonObject* out, std::string* error);

    bool Has(std::string_view key) const;
    bool GetBool(std::string_view key, bool* value) const;
    bool GetString(std::string_view key, std::string* value) const;
    bool GetUInt64(std::string_view key, std::uint64_t* value) const;
    bool GetInt(std::string_view key, int* value) const;
    bool GetDouble(std::string_view key, double* value) const;

    const std::map<std::string, JsonValue, std::less<>>& Values() const;

private:
    friend class JsonParser;
    std::map<std::string, JsonValue, std::less<>> values_;
};

std::wstring Utf8ToWide(std::string_view text);
std::string WideToUtf8(std::wstring_view text);
std::wstring Utf8ToWideLossy(std::string_view text);

class ProbeLogTailer {
public:
    ProbeLogTailer();
    explicit ProbeLogTailer(std::wstring path);

    void SetPath(std::wstring path);
    const std::wstring& Path() const;

    // Positions the read cursor at the current end of the file. Subsequent
    // Poll() calls return only lines appended after this point.
    bool BeginAtEnd();
    void Reset();
    bool Exists() const;

    // Reads newly appended bytes, returning complete lines. A trailing partial
    // line is buffered until its newline arrives.
    std::vector<std::string> Poll();

    std::uint64_t offset() const;

private:
    std::wstring path_;
    std::uint64_t offset_ = 0;
    bool started_ = false;
    std::string pending_;
};

std::vector<std::string> ReadRecentLogLines(
    const std::wstring& path, std::size_t maxLines, std::size_t maxBytes);

} // namespace sidecar::ui
