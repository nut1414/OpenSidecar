#include "Log.h"

#include <stdio.h>
#include <stdarg.h>

// {8B5C0F6E-3B2D-4C47-9E1A-6D0F4A2B7C31}
TRACELOGGING_DEFINE_PROVIDER(
    g_OpenSidecarProvider,
    "OpenSidecar.Driver",
    (0x8b5c0f6e, 0x3b2d, 0x4c47, 0x9e, 0x1a, 0x6d, 0x0f, 0x4a, 0x2b, 0x7c, 0x31));

namespace
{
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
    bool g_ProviderRegistered = false;
#else
    constexpr LONGLONG c_MaxLogFileBytes = 4 * 1024 * 1024;

    SRWLOCK g_FileLock = SRWLOCK_INIT;
    HANDLE g_File = INVALID_HANDLE_VALUE;
    LONGLONG g_FileBytes = 0;
    bool g_FileOpenAttempted = false;
    bool g_ProviderRegistered = false;
    wchar_t g_FilePath[MAX_PATH] = {};
    wchar_t g_RotatedPath[MAX_PATH] = {};

    const char* LevelName(OpenSidecar::LogLevel Level)
    {
        switch (Level)
        {
        case OpenSidecar::LogLevel::Error: return "ERROR";
        case OpenSidecar::LogLevel::Warning: return "WARN ";
        case OpenSidecar::LogLevel::Info: return "INFO ";
        default: return "VERB ";
        }
    }

    // Called with g_FileLock held exclusively.
    void OpenFileLocked()
    {
        g_FileOpenAttempted = true;

        wchar_t Directory[MAX_PATH] = {};
#if defined(OPENSIDECAR_TEST_LOG_TO_MODULE_DIR)
        DWORD ModuleLength = GetModuleFileNameW(nullptr, Directory, ARRAYSIZE(Directory));
        if (ModuleLength == 0 || ModuleLength >= ARRAYSIZE(Directory))
        {
            return;
        }
        wchar_t* ModuleSeparator = wcsrchr(Directory, L'\\');
        if (!ModuleSeparator)
        {
            return;
        }
        *ModuleSeparator = L'\0';
        if (wcscat_s(Directory, L"\\test-logs") != 0)
        {
            return;
        }
        if (!CreateDirectoryW(Directory, nullptr) && GetLastError() != ERROR_ALREADY_EXISTS)
        {
            return;
        }
#else
        DWORD Length = ExpandEnvironmentStringsW(L"%ProgramData%\\OpenSidecar\\Logs", Directory, ARRAYSIZE(Directory));
        if (Length == 0 || Length > ARRAYSIZE(Directory) || Directory[0] == L'%')
        {
            wcscpy_s(Directory, L"C:\\ProgramData\\OpenSidecar\\Logs");
        }

        // The installer creates this folder with the right ACL; creating it here is a best-effort fallback.
        wchar_t Parent[MAX_PATH] = {};
        wcscpy_s(Parent, Directory);
        wchar_t* LastSlash = wcsrchr(Parent, L'\\');
        if (LastSlash)
        {
            *LastSlash = L'\0';
            CreateDirectoryW(Parent, nullptr);
        }
        CreateDirectoryW(Directory, nullptr);
#endif

        swprintf_s(g_FilePath, L"%s\\OpenSidecarDriver.log", Directory);
        swprintf_s(g_RotatedPath, L"%s\\OpenSidecarDriver.1.log", Directory);

        g_File = CreateFileW(g_FilePath, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (g_File == INVALID_HANDLE_VALUE)
        {
            TraceLoggingWrite(g_OpenSidecarProvider, "LogFileOpenFailed",
                TraceLoggingLevel(WINEVENT_LEVEL_WARNING),
                TraceLoggingWideString(g_FilePath, "Path"),
                TraceLoggingWinError(GetLastError(), "Error"));
            return;
        }

        LARGE_INTEGER Size = {};
        g_FileBytes = GetFileSizeEx(g_File, &Size) ? Size.QuadPart : 0;
    }

    // Called with g_FileLock held exclusively.
    void RotateFileLocked()
    {
        CloseHandle(g_File);
        g_File = INVALID_HANDLE_VALUE;
        MoveFileExW(g_FilePath, g_RotatedPath, MOVEFILE_REPLACE_EXISTING);
        OpenFileLocked();
    }

    void WriteFileLine(const char* Line, int Length)
    {
        AcquireSRWLockExclusive(&g_FileLock);

        if (!g_FileOpenAttempted)
        {
            OpenFileLocked();
        }

        if (g_File != INVALID_HANDLE_VALUE)
        {
            DWORD Written = 0;
            if (WriteFile(g_File, Line, (DWORD)Length, &Written, nullptr))
            {
                g_FileBytes += Written;
                if (g_FileBytes > c_MaxLogFileBytes)
                {
                    RotateFileLocked();
                }
            }
        }

        ReleaseSRWLockExclusive(&g_FileLock);
    }
#endif
}

namespace OpenSidecar
{
    void LogInitialize()
    {
        if (!g_ProviderRegistered)
        {
            g_ProviderRegistered = SUCCEEDED(TraceLoggingRegister(g_OpenSidecarProvider));
        }
    }

    void LogShutdown()
    {
#if !defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        AcquireSRWLockExclusive(&g_FileLock);
        if (g_File != INVALID_HANDLE_VALUE)
        {
            CloseHandle(g_File);
            g_File = INVALID_HANDLE_VALUE;
        }
        g_FileOpenAttempted = false;
        ReleaseSRWLockExclusive(&g_FileLock);
#endif

        if (g_ProviderRegistered)
        {
            TraceLoggingUnregister(g_OpenSidecarProvider);
            g_ProviderRegistered = false;
        }
    }

    void LogFlush()
    {
#if !defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        DWORD Error = ERROR_SUCCESS;
        AcquireSRWLockExclusive(&g_FileLock);
        if (g_File != INVALID_HANDLE_VALUE)
        {
            if (!FlushFileBuffers(g_File))
            {
                Error = GetLastError();
            }
        }
        else
        {
            Error = ERROR_INVALID_HANDLE;
        }
        ReleaseSRWLockExclusive(&g_FileLock);

        if (Error != ERROR_SUCCESS)
        {
            TraceLoggingWrite(g_OpenSidecarProvider, "LogFileFlushFailed",
                TraceLoggingLevel(WINEVENT_LEVEL_WARNING),
                TraceLoggingWinError(Error, "Error"));
        }
#endif
    }

    void LogAddDeviceStage(AddDeviceStage Stage, LONG Status)
    {
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        // The dedicated keyword lets a real-time consumer enable only this
        // numeric, identity-free event. No strings, paths, or timestamps.
        TraceLoggingWrite(g_OpenSidecarProvider, "AddDeviceStage",
            TraceLoggingLevel(WINEVENT_LEVEL_INFO),
            TraceLoggingKeyword(0x1),
            TraceLoggingUInt32(0x4f534144, "SchemaMagic"),
            TraceLoggingUInt32(1, "SchemaVersion"),
            TraceLoggingUInt32(static_cast<ULONG>(Stage), "Stage"),
            TraceLoggingUInt32(static_cast<ULONG>(Status), "Status"));
#else
        UNREFERENCED_PARAMETER(Stage);
        UNREFERENCED_PARAMETER(Status);
#endif
    }

    _Use_decl_annotations_
    void LogWrite(LogLevel Level, const char* Event, const char* Format, ...)
    {
#if defined(OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE)
        // This diagnostic build must not produce the normal free-form ETW
        // records or the persistent text log.
        UNREFERENCED_PARAMETER(Level);
        UNREFERENCED_PARAMETER(Event);
        UNREFERENCED_PARAMETER(Format);
#else
        char Message[768];
        va_list Args;
        va_start(Args, Format);
        int MessageLength = _vsnprintf_s(Message, _TRUNCATE, Format, Args);
        va_end(Args);
        if (MessageLength < 0)
        {
            // Truncated; the buffer is still null-terminated.
            MessageLength = (int)strlen(Message);
        }

        // TraceLoggingLevel needs a compile-time constant, so each level is a separate write.
        switch (Level)
        {
        case LogLevel::Error:
            TraceLoggingWrite(g_OpenSidecarProvider, "Log", TraceLoggingLevel(WINEVENT_LEVEL_ERROR),
                TraceLoggingString(Event, "Event"), TraceLoggingString(Message, "Message"));
            break;
        case LogLevel::Warning:
            TraceLoggingWrite(g_OpenSidecarProvider, "Log", TraceLoggingLevel(WINEVENT_LEVEL_WARNING),
                TraceLoggingString(Event, "Event"), TraceLoggingString(Message, "Message"));
            break;
        case LogLevel::Info:
            TraceLoggingWrite(g_OpenSidecarProvider, "Log", TraceLoggingLevel(WINEVENT_LEVEL_INFO),
                TraceLoggingString(Event, "Event"), TraceLoggingString(Message, "Message"));
            break;
        default:
            TraceLoggingWrite(g_OpenSidecarProvider, "Log", TraceLoggingLevel(WINEVENT_LEVEL_VERBOSE),
                TraceLoggingString(Event, "Event"), TraceLoggingString(Message, "Message"));
            break;
        }

        // Verbose messages are ETW-only so the text file stays small.
        if (Level == LogLevel::Verbose)
        {
            return;
        }

        SYSTEMTIME Now;
        GetLocalTime(&Now);

        char Line[1024];
        int LineLength = _snprintf_s(Line, _TRUNCATE,
            "%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu tid=%lu %s %-22s %s\r\n",
            Now.wYear, Now.wMonth, Now.wDay, Now.wHour, Now.wMinute, Now.wSecond, Now.wMilliseconds,
            GetCurrentProcessId(), GetCurrentThreadId(), LevelName(Level), Event, Message);
        if (LineLength < 0)
        {
            LineLength = (int)strlen(Line);
        }

        WriteFileLine(Line, LineLength);
#endif
    }
}
