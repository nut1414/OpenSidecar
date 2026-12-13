#pragma once

#include <Windows.h>
#include <objbase.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>

namespace OpenSidecar
{
    // Owns one joinable MTA worker per device attachment. COM is initialized
    // for the callback and uninitialized before its thread exits. The worker
    // callback must treat cancelEvent as borrowed and return after observing
    // it. Removal signals and joins before releasing the event or allowing a
    // new device generation to replace the old one.
    class NativeSidecarAttachmentSupervisor final
    {
    public:
        using Generation = uint64_t;
        using Worker = std::function<DWORD(Generation generation, HANDLE cancelEvent)>;

        struct AttachmentStatus final
        {
            Generation CurrentGeneration = 0;
            bool Running = false;
            bool Completed = false;
            DWORD ExitCode = ERROR_SUCCESS;
        };

        NativeSidecarAttachmentSupervisor() = default;
        ~NativeSidecarAttachmentSupervisor() { StopAll(); }
        NativeSidecarAttachmentSupervisor(const NativeSidecarAttachmentSupervisor&) = delete;
        NativeSidecarAttachmentSupervisor& operator=(const NativeSidecarAttachmentSupervisor&) = delete;

        // Newer generations replace an older worker only after it has observed
        // stop and joined. Same/older generations are rejected as stale.
        HRESULT OnArrival(std::wstring deviceInstanceId, Generation generation,
            Worker worker)
        {
            if (deviceInstanceId.empty() || generation == 0 || !worker)
                return HRESULT_FROM_WIN32(ERROR_INVALID_PARAMETER);

            std::lock_guard<std::mutex> transition(m_TransitionMutex);
            std::shared_ptr<WorkerState> oldState;
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto latest = m_LatestGeneration.find(deviceInstanceId);
                if (latest != m_LatestGeneration.end() && generation <= latest->second)
                    return HRESULT_FROM_WIN32(generation == latest->second
                        ? ERROR_ALREADY_EXISTS : ERROR_REVISION_MISMATCH);
                const auto current = m_Attachments.find(deviceInstanceId);
                if (current != m_Attachments.end()) oldState = current->second;
            }
            if (oldState) oldState->StopAndJoin();
            if (oldState)
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto current = m_Attachments.find(deviceInstanceId);
                if (current != m_Attachments.end() && current->second == oldState)
                    m_Attachments.erase(current);
            }

            std::shared_ptr<WorkerState> state;
            try { state = std::make_shared<WorkerState>(); }
            catch (...) { return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY); }
            state->CancelEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!state->CancelEvent)
                return HRESULT_FROM_WIN32(GetLastError());

            try
            {
                state->Thread = std::thread([state, generation, worker = std::move(worker)]() mutable
                {
                    DWORD result = ERROR_GEN_FAILURE;
                    const HRESULT apartmentResult = CoInitializeEx(nullptr,
                        COINIT_MULTITHREADED);
                    if (SUCCEEDED(apartmentResult))
                    {
                        try { result = worker(generation, state->CancelEvent); }
                        catch (...) { result = ERROR_GEN_FAILURE; }
                        CoUninitialize();
                    }
                    else
                    {
                        result = HRESULT_FACILITY(apartmentResult) == FACILITY_WIN32
                            ? HRESULT_CODE(apartmentResult) : ERROR_INVALID_STATE;
                    }
                    state->ExitCode.store(result, std::memory_order_release);
                    state->Completed.store(true, std::memory_order_release);
                });
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto inserted = m_Attachments.emplace(deviceInstanceId, state);
                if (!inserted.second) throw std::bad_alloc();
                try
                {
                    m_LatestGeneration.insert_or_assign(deviceInstanceId, generation);
                }
                catch (...)
                {
                    m_Attachments.erase(inserted.first);
                    throw;
                }
            }
            catch (...)
            {
                state->StopAndJoin();
                return HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY);
            }
            return S_OK;
        }

        // S_FALSE means this is an old removal notification or no worker is
        // active. It cannot stop a newer attachment with the same instance ID.
        HRESULT OnRemoval(const std::wstring& deviceInstanceId, Generation generation)
        {
            std::lock_guard<std::mutex> transition(m_TransitionMutex);
            std::shared_ptr<WorkerState> state;
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto latest = m_LatestGeneration.find(deviceInstanceId);
                if (latest == m_LatestGeneration.end() || generation != latest->second)
                    return S_FALSE;
                const auto current = m_Attachments.find(deviceInstanceId);
                if (current == m_Attachments.end()) return S_FALSE;
                state = current->second;
            }
            state->StopAndJoin();
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                const auto current = m_Attachments.find(deviceInstanceId);
                if (current != m_Attachments.end() && current->second == state)
                    m_Attachments.erase(current);
            }
            return S_OK;
        }

        void StopAll() noexcept
        {
            std::lock_guard<std::mutex> transition(m_TransitionMutex);
            std::unordered_map<std::wstring, std::shared_ptr<WorkerState>> attachments;
            {
                std::lock_guard<std::mutex> lock(m_Mutex);
                attachments.swap(m_Attachments);
            }
            for (auto& item : attachments) item.second->StopAndJoin();
        }

        bool Query(const std::wstring& deviceInstanceId,
            AttachmentStatus& status) const noexcept
        {
            status = {};
            std::lock_guard<std::mutex> lock(m_Mutex);
            const auto latest = m_LatestGeneration.find(deviceInstanceId);
            if (latest == m_LatestGeneration.end()) return false;
            status.CurrentGeneration = latest->second;
            const auto current = m_Attachments.find(deviceInstanceId);
            if (current == m_Attachments.end()) return true;
            status.Completed = current->second->Completed.load(std::memory_order_acquire);
            status.Running = !status.Completed;
            status.ExitCode = current->second->ExitCode.load(std::memory_order_acquire);
            return true;
        }

        size_t ActiveCount() const noexcept
        {
            std::lock_guard<std::mutex> lock(m_Mutex);
            return m_Attachments.size();
        }

    private:
        struct WorkerState final
        {
            ~WorkerState()
            {
                StopAndJoin();
                if (CancelEvent) CloseHandle(CancelEvent);
            }
            WorkerState() = default;
            WorkerState(const WorkerState&) = delete;
            WorkerState& operator=(const WorkerState&) = delete;

            void StopAndJoin() noexcept
            {
                if (CancelEvent) SetEvent(CancelEvent);
                if (Thread.joinable()) Thread.join();
            }

            HANDLE CancelEvent = nullptr;
            std::thread Thread;
            std::atomic<bool> Completed{ false };
            std::atomic<DWORD> ExitCode{ ERROR_SUCCESS };
        };

        mutable std::mutex m_Mutex;
        std::mutex m_TransitionMutex;
        std::unordered_map<std::wstring, std::shared_ptr<WorkerState>> m_Attachments;
        std::unordered_map<std::wstring, Generation> m_LatestGeneration;
    };
}
