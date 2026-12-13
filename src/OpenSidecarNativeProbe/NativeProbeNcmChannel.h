#pragma once

#include "../OpenSidecarEncoder/DiagnosticNcmBulkChannel.h"
#include "../OpenSidecarEncoder/WinUsbNcmBulkChannel.h"
#include "UsbSessionResume.h"

#include <cstdio>
#include <memory>

namespace OpenSidecar
{
    // Keeps the established diagnostic commands unchanged while allowing an
    // explicit host command to use the user-mode WinUSB NCM transport.
    class NativeProbeNcmChannel final : public NcmBulkChannel
    {
    public:
        explicit NativeProbeNcmChannel(bool useWinUsb) noexcept : m_UseWinUsb(useWinUsb) {}
        ~NativeProbeNcmChannel() override
        {
            CloseActive();
            if (m_UseWinUsb && m_WinUsb.LastRestoreError() != ERROR_SUCCESS)
                std::fwprintf(stderr, L"WinUSB data alternate-setting restore failed (Win32 error %lu). Reconnect the iPad before retrying.\n",
                    static_cast<unsigned long>(m_WinUsb.LastRestoreError()));
        }

        bool Open(unsigned function, DWORD& error)
        {
            CloseActive();
            if (!m_UseWinUsb)
            {
                if (!m_Diagnostic.Open(function, error)) return false;
                // Cache the negotiated state because Reattach() must close the
                // diagnostic handle before the runner can re-arm config 5.
                m_InputLimits = m_Diagnostic.InputLimits();
                m_OutputLimits = m_Diagnostic.OutputLimits();
                m_DeviceInstanceId = m_Diagnostic.DeviceInstanceId();
                return true;
            }
            if (m_WinUsb.LastRestoreError() != ERROR_SUCCESS)
            {
                error = m_WinUsb.LastRestoreError();
                m_FailureStage = m_WinUsb.FailureStage();
                return false;
            }
            if (function != 1)
            {
                m_FailureStage = L"winusb-requires-ncm4";
                error = ERROR_INVALID_PARAMETER;
                return false;
            }
            if (!m_HasDiscoveredPair && !Discover(function, error)) return false;
            if (!m_WinUsb.OpenDiscoveredPair(m_DiscoveredPair, 0, error))
            {
                m_FailureStage = m_WinUsb.FailureStage();
                return false;
            }
            m_InputLimits = m_WinUsb.InputLimits();
            m_OutputLimits = m_WinUsb.OutputLimits();
            m_DeviceInstanceId = m_WinUsb.DeviceInstanceId().empty()
                ? m_DiscoveredPair.DeviceInstanceId : m_WinUsb.DeviceInstanceId();
            m_FailureStage = L"";
            return true;
        }

        bool Discover(unsigned function, DWORD& error)
        {
            CloseActive();
            m_DiscoveredPair = {};
            m_HasDiscoveredPair = false;
            if (!m_UseWinUsb || function != 1)
            {
                error = ERROR_INVALID_PARAMETER;
                m_FailureStage = L"winusb-requires-ncm4";
                return false;
            }
            if (!WinUsbNcmInterfaceDiscovery::Discover(4, m_DiscoveredPair, error))
            {
                m_FailureStage = L"interface-discovery";
                return false;
            }
            m_HasDiscoveredPair = true;
            m_FailureStage = L"";
            return true;
        }

        void Close() noexcept
        {
            CloseActive();
            m_DiscoveredPair = {};
            m_HasDiscoveredPair = false;
        }

        void CloseActive() noexcept
        {
            m_ResumeEnabled = false;
            m_Reattached.reset();
            m_WinUsb.Close();
            m_Diagnostic.Close();
            m_FailureStage = L"";
        }

        void EnableMediaResume()
        {
            m_ResumeEnabled = !m_UseWinUsb && m_Diagnostic.IsOpen() &&
                m_Diagnostic.Function() == 1 && m_Resume.Enable();
        }
        UsbSessionResume& Resume() noexcept { return m_Resume; }

        bool IsOpen() const noexcept override
        {
            if (m_UseWinUsb) return m_WinUsb.IsOpen();
            const bool open = m_Reattached ? m_Reattached->IsOpen() : m_Diagnostic.IsOpen();
            return open && m_Resume.Current() != UsbSessionResume::State::Failed;
        }
        const NcmNtb16Limits& InputLimits() const noexcept override
        { return m_InputLimits; }
        const NcmNtb16Limits& OutputLimits() const noexcept override
        { return m_OutputLimits; }
        uint16_t NextOutputSequence() const noexcept override
        {
            if (m_UseWinUsb) return m_WinUsb.NextOutputSequence();
            if (m_Reattached) return m_Reattached->NextOutputSequence();
            return m_Diagnostic.NextOutputSequence();
        }
        bool ReadTransfer(DWORD timeoutMs, NcmBulkReadResult& result,
            DWORD& error) override
        {
            if (m_UseWinUsb) return m_WinUsb.ReadTransfer(timeoutMs, result, error);
            const bool ok = m_ResumeEnabled
                ? m_Resume.Transfer(false, error,
                    [&] { return ActiveDiagnostic().ReadTransfer(timeoutMs, result, error); },
                    [&] { return Reattach(error); })
                : m_Diagnostic.ReadTransfer(timeoutMs, result, error);
            if (ok) return true;
            // A normal poll timeout is a readable outcome, not an I/O failure:
            // the established pump continues on TimedOut.
            if (result.Status == NcmBulkReadResult::Outcome::TimedOut) return true;
            // While the reattached link is being confirmed, a failed probe read
            // is not proof that the session is gone. Keep the pump cycling
            // until the confirmation deadline.
            if (m_ResumeEnabled && m_Resume.Current() == UsbSessionResume::State::Checking &&
                !m_Resume.Expired())
            {
                result = {};
                result.Status = NcmBulkReadResult::Outcome::TimedOut;
                error = ERROR_TIMEOUT;
                return true;
            }
            return false;
        }
        bool WriteNtb(const uint8_t* bytes, size_t size, DWORD& error) override
        { return Write(bytes, size, error, false); }

        static bool CALLBACK WriteMedia(const uint8_t* bytes, size_t size, DWORD& error, void* context)
        { return static_cast<NativeProbeNcmChannel*>(context)->Write(bytes, size, error, true); }
        bool ReadUsbmux(DWORD timeoutMs, NcmBulkReadResult& result, DWORD& error)
        {
            if (m_UseWinUsb) { error = ERROR_NOT_SUPPORTED; return false; }
            return m_Diagnostic.ReadUsbmux(timeoutMs, result, error);
        }

        const std::wstring& DeviceInstanceId() const noexcept
        { return m_DeviceInstanceId; }
        bool DeviceStateMayHaveChanged() const noexcept
        { return m_UseWinUsb && m_WinUsb.DeviceStateMayHaveChanged(); }
        DWORD LastRestoreError() const noexcept
        { return m_UseWinUsb ? m_WinUsb.LastRestoreError() : ERROR_SUCCESS; }
        const wchar_t* FailureStage() const noexcept
        { return m_UseWinUsb ? m_FailureStage : m_Diagnostic.FailureStage(); }
        NcmNotificationDrainResult NotificationDrain() const noexcept
        { return m_UseWinUsb ? m_WinUsb.LastNotificationDrain()
            : NcmNotificationDrainResult{}; }
        DWORD NotificationDrainError() const noexcept
        { return m_UseWinUsb ? m_WinUsb.NotificationDrainError() : ERROR_SUCCESS; }

    private:
        DiagnosticNcmBulkChannel& ActiveDiagnostic() noexcept
        { return m_Reattached ? *m_Reattached : m_Diagnostic; }

        bool Write(const uint8_t* bytes, size_t size, DWORD& error, bool media)
        {
            if (m_UseWinUsb) return m_WinUsb.WriteNtb(bytes, size, error);
            if (!m_ResumeEnabled) return m_Diagnostic.WriteNtb(bytes, size, error);
            return m_Resume.Transfer(media, error,
                [&] { return ActiveDiagnostic().WriteNtb(bytes, size, error); },
                [&] { return Reattach(error); });
        }

        bool Reattach(DWORD& error)
        {
            // The driver's diagnostic interface allows one open at a time and
            // the runner must query/select configuration 5 through it. Keep the
            // negotiated identifiers, drop the stale handles, then ask the
            // runner to re-arm the USB link.
            m_Reattached.reset();
            if (m_DeviceInstanceId.empty()) { error = ERROR_INVALID_DATA; return false; }
            const std::wstring instanceId = m_DeviceInstanceId;
            const NcmNtb16Limits inputLimits = m_InputLimits;
            const NcmNtb16Limits outputLimits = m_OutputLimits;
            m_Diagnostic.Close();
            if (!m_Resume.RequestSetup()) return false;
            auto next = std::make_unique<DiagnosticNcmBulkChannel>();
            if (!next->Open(1, error, &instanceId)) return false;
            const auto same = [](const NcmNtb16Limits& a, const NcmNtb16Limits& b) {
                return a.MaxSize == b.MaxSize && a.Divisor == b.Divisor &&
                    a.Remainder == b.Remainder && a.Alignment == b.Alignment &&
                    a.MaxDatagrams == b.MaxDatagrams && a.MaxFrame == b.MaxFrame;
            };
            if (!same(next->InputLimits(), inputLimits) || !same(next->OutputLimits(), outputLimits))
            { error = ERROR_INVALID_DATA; return false; }
            m_Reattached = std::move(next);
            return true;
        }

        bool m_ResumeEnabled = false;
        UsbSessionResume m_Resume;
        std::unique_ptr<DiagnosticNcmBulkChannel> m_Reattached;
        bool m_UseWinUsb = false;
        DiagnosticNcmBulkChannel m_Diagnostic;
        WinUsbNcmSession m_WinUsb;
        WinUsbNcmInterfacePair m_DiscoveredPair{};
        bool m_HasDiscoveredPair = false;
        NcmNtb16Limits m_InputLimits{};
        NcmNtb16Limits m_OutputLimits{};
        std::wstring m_DeviceInstanceId;
        const wchar_t* m_FailureStage = L"";
    };
}
