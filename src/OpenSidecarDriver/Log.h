#pragma once

//
// Driver diagnostics.
//
// Normal builds send messages to two sinks:
//  * TraceLogging (ETW) provider "OpenSidecar.Driver" {8B5C0F6E-3B2D-4C47-9E1A-6D0F4A2B7C31}. Collect it with
//    scripts\collect-logs.ps1 -TraceSeconds N, or any ETW tool. Frame events are only emitted to ETW, at verbose level.
//  * A text file, %ProgramData%\OpenSidecar\Logs\OpenSidecarDriver.log (rotated to .1.log at 4 MB). It is always on,
//    survives reboots, and needs no tools to read. scripts\install.ps1 creates the folder with write access for the
//    LOCAL SERVICE account that WUDFHost runs as.
//
// Never log per frame to the text file; the frame path logs a summary once per second.
// OPENSIDECAR_SANITIZED_ADDDEVICE_TRACE disables the normal sinks and enables
// only the numeric AddDeviceStage ETW event on keyword 0x1.
//

#include <windows.h>
#include <winmeta.h>
#include <TraceLoggingProvider.h>
#include <sal.h>

TRACELOGGING_DECLARE_PROVIDER(g_OpenSidecarProvider);

namespace OpenSidecar
{
    enum class LogLevel
    {
        Error,
        Warning,
        Info,
        Verbose,
    };

    // Stable numeric values for the bounded AddDevice diagnostic event.
    enum class AddDeviceStage : ULONG
    {
        DriverEntryEntered = 1,
        WdfDriverCreateResult = 2,
        DeviceAddEntered = 3,
        IddCxDeviceInitConfigResult = 4,
        WdfDeviceCreateResult = 5,
        IddCxDeviceInitializeResult = 6,
        ContextAllocationResult = 7,
    };

    void LogInitialize();
    void LogShutdown();
    void LogFlush();

    void LogAddDeviceStage(AddDeviceStage Stage, LONG Status);

    void LogWrite(LogLevel Level, _In_z_ const char* Event, _In_z_ _Printf_format_string_ const char* Format, ...);
}

#define LOG_ERROR(Event, ...)   ::OpenSidecar::LogWrite(::OpenSidecar::LogLevel::Error, Event, __VA_ARGS__)
#define LOG_WARNING(Event, ...) ::OpenSidecar::LogWrite(::OpenSidecar::LogLevel::Warning, Event, __VA_ARGS__)
#define LOG_INFO(Event, ...)    ::OpenSidecar::LogWrite(::OpenSidecar::LogLevel::Info, Event, __VA_ARGS__)
#define LOG_VERBOSE(Event, ...) ::OpenSidecar::LogWrite(::OpenSidecar::LogLevel::Verbose, Event, __VA_ARGS__)
