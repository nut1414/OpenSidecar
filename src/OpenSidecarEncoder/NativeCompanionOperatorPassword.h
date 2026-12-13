#pragma once
#include <Windows.h>
#include <algorithm>
#include <string>
#include <cwchar>

namespace OpenSidecar
{
    inline bool ReadNativeCompanionOperatorPassword(uint8_t passwordType, std::string& password)
    {
        password.clear();
        HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
        HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (input == INVALID_HANDLE_VALUE || output == INVALID_HANDLE_VALUE || !GetConsoleMode(input, &mode))
            return false;
        const wchar_t* prompt = passwordType == 10
            ? L"Enter the trusted Pair-Setup type-10 UUIDString secret (36 characters with hyphens), or press Enter to cancel: "
            : L"Enter the pairing code displayed on the iPad (4-8 digits), or press Enter to cancel if no code appears: ";
        DWORD written = 0;
        const DWORD promptLength = static_cast<DWORD>(wcslen(prompt));
        if (!WriteConsoleW(output, prompt, promptLength, &written, nullptr) ||
            written != promptLength || !SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT)) return false;
        struct SecretBuffer { char Bytes[64]{}; ~SecretBuffer() { SecureZeroMemory(Bytes, sizeof(Bytes)); } } secret;
        char* buffer = secret.Bytes;
        struct RestoreEcho { HANDLE Input; DWORD Mode; ~RestoreEcho() { SetConsoleMode(Input, Mode); } } restore{ input, mode };
        DWORD received = 0;
        const BOOL readOk = ReadConsoleA(input, buffer, static_cast<DWORD>(sizeof(secret.Bytes) - 1), &received, nullptr);
        SetConsoleMode(input, mode);
        if (readOk)
        {
            while (received && (buffer[received - 1] == '\r' || buffer[received - 1] == '\n')) --received;
            bool valid = false;
            if (passwordType == 10 && received == 36)
            {
                valid = true;
                for (size_t index = 0; index < received; ++index)
                {
                    const unsigned char ch = static_cast<unsigned char>(buffer[index]);
                    const bool separator = index == 8 || index == 13 || index == 18 || index == 23;
                    const bool hex = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                        (ch >= 'A' && ch <= 'F');
                    if ((separator && ch != '-') || (!separator && !hex))
                    {
                        valid = false;
                        break;
                    }
                }
            }
            else if (passwordType == 3 && received >= 4 && received <= 8)
            {
                valid = std::all_of(buffer, buffer + received,
                    [](unsigned char ch) { return ch >= '0' && ch <= '9'; });
            }
            if (valid) password.assign(buffer, buffer + received);
        }
        SecureZeroMemory(buffer, sizeof(secret.Bytes));
        WriteConsoleW(output, L"\r\n", 2, &written, nullptr);
        return !password.empty();
    }

}
