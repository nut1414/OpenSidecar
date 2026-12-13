#pragma once

#include <Windows.h>
#include <atomic>
#include <cstdio>
#include <shared_mutex>
#include <mutex>
#include <string>
#include <thread>

namespace OpenSidecar
{
    // Replacing a USB handle does not establish that the iPad retained RDLink.
    // Only the control pump can confirm its fresh, authenticated round trip.
    class UsbSessionResume final
    {
    public:
        enum class State { Streaming, Waiting, Checking, Failed };

        // The runner watches for the reattached iPad for up to 60 s, then
        // prepares configuration 5 and restarts NCM. Leave margin for that
        // preparation so a slow replug is not rejected here first.
        static constexpr ULONGLONG ReattachWaitMs = 90000;
        // The iPad answered `_systemInfo` in about 5 s on hardware. The
        // fresh-session confirmation is a single round trip after the NCM
        // channel is back, so allow several times the observed latency.
        static constexpr ULONGLONG ConfirmWaitMs = 20000;
        UsbSessionResume() = default;
        ~UsbSessionResume()
        {
            if (m_Request) CloseHandle(m_Request);
            if (m_Ready) CloseHandle(m_Ready);
        }

        bool Enable()
        {
            wchar_t name[96]{};
            const auto n = GetEnvironmentVariableW(L"OPENSIDECAR_RESUME_EVENT", name, 96);
            if (!n || n >= 96) return false;
            // Latch admission in the runner before any removable I/O. It
            // survives probe exit, including a failed cleanup or log write.
            if (HANDLE active = OpenEventW(EVENT_MODIFY_STATE, FALSE,
                    (std::wstring(name) + L"-active").c_str()))
            {
                SetEvent(active);
                CloseHandle(active);
            }
            m_Request = OpenEventW(EVENT_MODIFY_STATE, FALSE, name);
            m_Ready = OpenEventW(SYNCHRONIZE, FALSE, (std::wstring(name) + L"-ready").c_str());
            const auto len = GetEnvironmentVariableW(L"OPENSIDECAR_STOP_FILE", m_Stop, MAX_PATH);
            return m_Request && m_Ready && len && len < MAX_PATH;
        }

        State Current() const noexcept { return m_State.load(); }
        bool Stopped() const noexcept
        { return m_Stop[0] && GetFileAttributesW(m_Stop) != INVALID_FILE_ATTRIBUTES; }

        bool RequestSetup() const noexcept
        {
            if (Stopped() || !SetEvent(m_Request)) return false;
            const auto start = GetTickCount64();
            while (!Stopped() && GetTickCount64() - start < ReattachWaitMs)
            {
                const DWORD result = WaitForSingleObject(m_Ready, 100);
                if (result != WAIT_TIMEOUT) return result == WAIT_OBJECT_0 && !Stopped();
            }
            return false;
        }

        static bool TransportLoss(DWORD error) noexcept
        {
            return error == ERROR_READ_FAULT || error == ERROR_WRITE_FAULT ||
                error == ERROR_DEVICE_NOT_CONNECTED || error == ERROR_GEN_FAILURE ||
                error == ERROR_NO_SUCH_DEVICE || error == ERROR_OPERATION_ABORTED ||
                error == ERROR_INVALID_HANDLE || error == ERROR_NOT_READY;
        }

        // A read and a write may fail together. Serialize replacement only,
        // preserving full duplex on the normal path. Never re-encrypt or
        // advance a counter twice when completing an interrupted write.
        template<class Io, class Reopen>
        bool Transfer(bool media, DWORD& error, Io io, Reopen reopen)
        {
            for (int attempt = 0; attempt < 2; ++attempt)
            {
                unsigned generation;
                {
                    std::shared_lock lock(m_Io);
                    while (media && Current() == State::Checking)
                    {
                        lock.unlock();
                        if (Stopped() || GetTickCount64() - m_CheckStarted.load() >= ConfirmWaitMs)
                        { Fail(); error = ERROR_TIMEOUT; return false; }
                        Sleep(10);
                        lock.lock();
                    }
                    if (Current() == State::Failed) { error = ERROR_DEVICE_NOT_CONNECTED; return false; }
                    generation = m_Generation;
                    if (io()) return true;
                }
                if (!TransportLoss(error) || attempt || Stopped()) return false;
                std::unique_lock lock(m_Io);
                if (generation != m_Generation) continue;
                if (Current() != State::Streaming) { Fail(); return false; }
                m_State.store(State::Waiting);
                std::printf("{\"usb_session_resume\":\"waiting\"}\n");
                bool ready = false;
                try { ready = reopen(); } catch (...) { error = ERROR_GEN_FAILURE; }
                if (!ready) { Fail(); return false; }
                ++m_Generation;
                m_CheckStarted.store(GetTickCount64());
                m_State.store(State::Checking);
                std::printf("{\"usb_session_resume\":\"checking_rdlink\"}\n");
            }
            return false;
        }

        bool Expired() const noexcept
        { return Current() == State::Checking && GetTickCount64() - m_CheckStarted.load() >= ConfirmWaitMs; }

        void Confirm() noexcept
        {
            State expected = State::Checking;
            if (m_State.compare_exchange_strong(expected, State::Streaming))
                std::printf("{\"usb_session_resume\":\"authenticated\"}\n");
        }

        void Fail() noexcept
        {
            if (m_State.exchange(State::Failed) != State::Failed)
                std::printf("{\"usb_session_resume\":\"unavailable\"}\n");
        }

    private:
        std::shared_mutex m_Io;
        unsigned m_Generation = 0;
        std::atomic<State> m_State{State::Streaming};
        std::atomic<ULONGLONG> m_CheckStarted{0};
        HANDLE m_Request = nullptr, m_Ready = nullptr;
        wchar_t m_Stop[MAX_PATH]{};
    };

    inline bool TestUsbSessionResume()
    {
        UsbSessionResume resume;
        using State = UsbSessionResume::State;
        std::atomic<int> opens{0}, writes{0};
        std::atomic<bool> sent{false};
        std::thread media([&] {
            DWORD error = ERROR_WRITE_FAULT;
            sent = resume.Transfer(true, error, [&] { return ++writes == 2; },
                [&] { ++opens; return true; });
        });
        for (int i = 0; i < 500 && resume.Current() == State::Streaming; ++i) Sleep(2);
        DWORD error = ERROR_SUCCESS;
        const bool blocked = resume.Current() == State::Checking && writes == 1 && !sent;
        const bool control = resume.Transfer(false, error, [] { return true; }, [] { return false; });
        resume.Confirm();
        media.join();
        if (!blocked || !control || !sent || writes != 2 || opens != 1) return false;
        error = ERROR_INVALID_DATA;
        if (resume.Transfer(false, error, [] { return false; }, [&] { ++opens; return true; }) ||
            opens != 1 || resume.Current() != State::Streaming) return false;
        error = ERROR_READ_FAULT;
        if (resume.Transfer(false, error, [] { return false; }, [&] { ++opens; return false; }) ||
            opens != 2 || resume.Current() != State::Failed) return false;
        resume.Confirm();
        return resume.Current() == State::Failed;
    }
}
