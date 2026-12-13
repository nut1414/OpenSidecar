#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>
#include <winioctl.h>
#include <SetupAPI.h>
#include <fstream>
#include <cstring>
#include <iostream>
#include <iomanip>
#include <iterator>
#include <string>
#include <vector>
#include "DiagnosticProtocol.h"
#include "../OpenSidecarEncoder/NcmNtb16.h"
using namespace opensidecar::usb;
int wmain(int argc, wchar_t** argv) {
    const std::wstring command = argc > 1 ? argv[1] : L"";
    const bool writeNcm2 = command == L"send-frame2";
    const bool writeNcm4 = command == L"send-frame4";
    const bool readNcm2 = command == L"read-ncm2";
    const bool readNcm4 = command == L"read-ncm4";
    const bool notify2 = command == L"notify2";
    const bool ncmTransfer = writeNcm2 || writeNcm4 || readNcm2 || readNcm4;
    if ((writeNcm2 || writeNcm4) ? argc != 3 : argc != 2) {
        std::wcerr << L"Usage: OpenSidecarUsbCtl status|mode3|select5|ncm2|ncm4|start2|start4|notify2|release|send-frame2 <ethernet-frame.bin>|send-frame4 <ethernet-frame.bin>|read-ncm2|read-ncm4\n";
        return 2;
    }
    ULONG ioctl = 0;
    if (ncmTransfer || notify2) ioctl = Query;
    else if (command == L"status") ioctl = Query;
    else if (command == L"mode3") ioctl = Mode3;
    else if (command == L"select5") ioctl = Configure5;
    else if (command == L"ncm2") ioctl = Ncm2;
    else if (command == L"ncm4") ioctl = Ncm4;
    else if (command == L"start2") ioctl = StartNcm2;
    else if (command == L"start4") ioctl = StartNcm4;
    else if (command == L"release") ioctl = Deconfigure;
    else { std::wcerr << L"Unknown command\n"; return 2; }
    auto list = SetupDiGetClassDevsW(&DiagnosticInterface, nullptr, nullptr,
        DIGCF_DEVICEINTERFACE | DIGCF_PRESENT);
    if (list == INVALID_HANDLE_VALUE) { std::cerr << "enumeration error " << GetLastError() << '\n'; return 1; }
    std::vector<std::wstring> paths;
    DWORD enumerationError = 0;
    for (DWORD index = 0;; ++index) {
        SP_DEVICE_INTERFACE_DATA info{}; info.cbSize = sizeof(info);
        if (!SetupDiEnumDeviceInterfaces(list, nullptr, &DiagnosticInterface, index, &info)) {
            enumerationError = GetLastError(); break;
        }
        DWORD required = 0;
        SetupDiGetDeviceInterfaceDetailW(list, &info, nullptr, 0, &required, nullptr);
        if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required < sizeof(SP_DEVICE_INTERFACE_DETAIL_DATA_W)) {
            enumerationError = GetLastError(); break;
        }
        std::vector<BYTE> bytes(required);
        auto* detail = reinterpret_cast<SP_DEVICE_INTERFACE_DETAIL_DATA_W*>(bytes.data());
        detail->cbSize = sizeof(*detail);
        if (!SetupDiGetDeviceInterfaceDetailW(list, &info, detail, required, nullptr, nullptr)) {
            enumerationError = GetLastError(); break;
        }
        paths.emplace_back(detail->DevicePath);
    }
    SetupDiDestroyDeviceInfoList(list);
    if (enumerationError != ERROR_NO_MORE_ITEMS || paths.size() != 1) {
        std::cerr << "Need exactly one diagnostic iPad; found " << paths.size()
            << ", enumeration error " << enumerationError << '\n'; return 1;
    }
    // Paths contain device identifiers: neither print nor persist them.
    auto handle = CreateFileW(paths[0].c_str(), GENERIC_READ | GENERIC_WRITE,
        0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) { std::cerr << "open error " << GetLastError() << '\n'; return 1; }
    DiagnosticReply reply{}; DWORD actual = 0;
    const auto ok = DeviceIoControl(handle, ioctl, nullptr, 0, &reply, sizeof(reply), &actual, nullptr);
    const auto error = GetLastError();
    const bool failedStart = ok && (ioctl == StartNcm2 || ioctl == StartNcm4) &&
        (reply.operationStatus & 0x80000000UL);
    const bool failedControlIoctl = !ok && (ioctl == Mode3 || ioctl == Query);
    if (failedStart || failedControlIoctl) {
        // This reads cached metadata only; it does not issue a USB request.
        ControlTrace trace{}; DWORD traceLength = 0;
        const bool traceRead = DeviceIoControl(handle, QueryLastControl, nullptr, 0,
            &trace, sizeof(trace), &traceLength, nullptr) && traceLength == sizeof(trace);
        const UCHAR expectedRequest = ioctl == Mode3 ? 0x52 : 0x45;
        const USHORT expectedIndex = ioctl == Mode3 ? 3 : 0;
        const ULONG expectedLength = ioctl == Mode3 ? 1 : 4;
        const bool expectedControl = failedStart ||
            (trace.function == 0x0017 && trace.request == expectedRequest && trace.value == 0 &&
             trace.index == expectedIndex && trace.directionIn == 1 && trace.requested == expectedLength);
        const bool controlFailed = (trace.operationStatus & 0x80000000UL) ||
            trace.usbStatus != 0 || trace.actual != trace.requested;
        if (traceRead && trace.version == 1 && expectedControl && (failedStart || controlFailed)) {
            std::cout << "last_control request=0x" << std::hex << static_cast<unsigned>(trace.request)
                << " function=0x" << trace.function << " value=0x" << trace.value
                << " status=0x" << trace.operationStatus << " usb_status=0x" << trace.usbStatus
                << std::dec << " index=" << trace.index << " in=" << static_cast<unsigned>(trace.directionIn)
                << " requested=" << trace.requested << " reported_length=" << trace.actual << '\n';
        } else std::cerr << "Last control trace unavailable or did not match the failed request\n";
    }
    if (!ok) { CloseHandle(handle); std::cerr << "IOCTL error " << error << '\n'; return 1; }
    if (actual != sizeof(reply) || reply.size != sizeof(reply) || reply.version != 2 ||
        reply.vid != 0x05ac || reply.pid != 0x12ab || reply.modeReplyLength > 4 ||
        reply.ntbParametersLength > 28 || static_cast<ULONG>(reply.phase) > 4) {
        CloseHandle(handle); std::cerr << "Invalid diagnostic ABI reply\n"; return 1;
    }
    if (notify2) {
        NotifyDrainReply drain{}; DWORD drainLen = 0;
        const BOOL drained = DeviceIoControl(handle, DrainNotify2, nullptr, 0,
            &drain, sizeof(drain), &drainLen, nullptr);
        const DWORD drainErr = GetLastError();
        CloseHandle(handle);
        if (!drained || drainLen != sizeof(drain) || drain.version != 1) {
            std::cerr << "notify2 IOCTL error " << drainErr << '\n';
            return 1;
        }
        std::cout << "notify2 pipe=" << static_cast<unsigned>(drain.pipePresent)
            << " drained=" << drain.drained
            << " net_connect=" << drain.networkConnection
            << " speed_change=" << drain.speedChange
            << " other=" << drain.other
            << " last_connect=" << static_cast<unsigned>(drain.lastConnectValue)
            << " last_status=0x" << std::hex << std::setw(8) << std::setfill('0')
            << drain.lastStatus << std::dec << '\n';
        return 0;
    }
    if (ncmTransfer) {
        const bool function2 = writeNcm2 || readNcm2;
        const unsigned function = function2 ? 0 : 1;
        const ULONG inSlot = function2 ? 2 : 4;
        const ULONG outSlot = function2 ? 3 : 5;
        const NcmState& state = reply.ncm[function];
        if ((reply.operationStatus & 0x80000000UL) ||
            reply.phase != Phase::Configured || reply.configuration != 5 ||
            state.alternate != 1 || state.format != 0 || state.crc != 0 ||
            state.maxFrame < 14) {
            CloseHandle(handle);
            std::cerr << "Refusing NCM transfer: configuration 5, active NTB16/CRC-off NCM alternate is required.\n";
            return 1;
        }

        if (readNcm2 || readNcm4) {
            DiagnosticReply parameters{}; DWORD parametersLength = 0;
            const ULONG getParameters = function2 ? Ncm2 : Ncm4;
            const BOOL queried = DeviceIoControl(handle, getParameters, nullptr, 0,
                &parameters, sizeof(parameters), &parametersLength, nullptr);
            const NcmState& configured = parameters.ncm[function];
            OpenSidecar::NcmNtb16Limits limits{};
            if (!queried || parametersLength != sizeof(parameters) ||
                parameters.size != sizeof(parameters) || parameters.version != 2 ||
                parameters.vid != 0x05ac || parameters.pid != 0x12ab ||
                parameters.phase != Phase::Configured || parameters.configuration != 5 ||
                (parameters.operationStatus & 0x80000000UL) ||
                parameters.ntbParametersLength != sizeof(parameters.ntbParameters) ||
                configured.alternate != 1 || configured.format != 0 || configured.crc != 0 ||
                configured.inputSize != state.inputSize ||
                configured.inputSize < 32 || configured.inputSize > BulkMaximum ||
                !OpenSidecar::ParseNcmNtb16InputLimits(parameters.ntbParameters,
                    parameters.ntbParametersLength, configured.inputSize,
                    configured.inputDatagrams, configured.maxFrame, limits)) {
                CloseHandle(handle);
                std::cerr << "Could not validate the selected NCM IN parameters.\n";
                return 1;
            }

            PipeReply pipes{}; DWORD pipeLength = 0;
            if (!DeviceIoControl(handle, QueryPipes, nullptr, 0,
                    &pipes, sizeof(pipes), &pipeLength, nullptr) ||
                pipeLength != sizeof(pipes) || pipes.version != 1 ||
                !pipes.packetSizes[inSlot] || configured.inputSize % pipes.packetSizes[inSlot] != 0) {
                CloseHandle(handle);
                std::cerr << "NCM IN bulk pipe metadata is invalid.\n";
                return 1;
            }

            OpenSidecar::NcmNtb16Receiver receiver(limits);
            std::vector<OpenSidecar::NcmNtb16DecodedBlock> blocks;
            std::vector<OpenSidecar::NcmNtb16DecodedBlock> allBlocks;
            bool received = false;
            for (unsigned attempt = 0; attempt < 8 && !received; ++attempt) {
                BulkRequest request{ 1, inSlot, configured.inputSize, 3000 };
                BulkReply bulkReply{}; DWORD transferLength = 0;
                std::vector<uint8_t> packet(sizeof(BulkReply) + configured.inputSize);
                const BOOL read = DeviceIoControl(handle, BulkRead,
                    &request, sizeof(request), packet.data(), static_cast<DWORD>(packet.size()),
                    &transferLength, nullptr);
                if (!read || transferLength < sizeof(BulkReply)) {
                    const DWORD readError = GetLastError();
                    CloseHandle(handle);
                    std::cerr << "NCM IN bulk read failed; Win32=" << readError << '\n';
                    return 1;
                }
                std::memcpy(&bulkReply, packet.data(), sizeof(bulkReply));
                if (bulkReply.version != 1 ||
                    (bulkReply.operationStatus & 0x80000000UL) ||
                    bulkReply.actual > configured.inputSize ||
                    bulkReply.flags & ~BulkShortPacket ||
                    bulkReply.packetSize != pipes.packetSizes[inSlot] ||
                    transferLength != sizeof(BulkReply) + bulkReply.actual ||
                    ((bulkReply.flags & BulkShortPacket) && bulkReply.actual >= configured.inputSize)) {
                    CloseHandle(handle);
                    std::cerr << "NCM IN completion metadata is invalid or reports USB failure.\n";
                    return 1;
                }
                if (!receiver.Feed(packet.data() + sizeof(BulkReply), bulkReply.actual,
                        (bulkReply.flags & BulkShortPacket) != 0, blocks)) {
                    CloseHandle(handle);
                    std::cerr << "NCM IN stream rejected a malformed or truncated NTB.\n";
                    return 1;
                }
                allBlocks.insert(allBlocks.end(),
                    std::make_move_iterator(blocks.begin()), std::make_move_iterator(blocks.end()));
                received = !allBlocks.empty() && receiver.PendingBytes() == 0;
            }
            CloseHandle(handle);
            if (!received) {
                std::cerr << "No complete NCM NTB arrived within the bounded eight-read window.\n";
                return 1;
            }
            std::cout << "NCM IN completed function=" << (function2 ? 2 : 4)
                << " blocks=" << allBlocks.size() << " frames=";
            size_t frameCount = 0;
            for (const auto& block : allBlocks) { frameCount += block.Frames.size(); }
            std::cout << frameCount << " sequences=";
            for (size_t i = 0; i < allBlocks.size(); ++i) {
                if (i) { std::cout << ','; }
                std::cout << allBlocks[i].Sequence;
            }
            std::cout << " (payloads kept in memory; no packet contents logged)\n";
            return 0;
        }

        const ULONG slot = outSlot;
        if (state.outputSize < 32 || state.outputSize > BulkMaximum ||
            state.outputDatagrams == 0 || !state.outputDivisor ||
            state.outputRemainder >= state.outputDivisor || state.outputAlignment < 4 ||
            (state.outputAlignment & (state.outputAlignment - 1)) != 0) {
            CloseHandle(handle);
            std::cerr << "Refusing NCM OUT: negotiated OUT limits are invalid.\n";
            return 1;
        }

        std::ifstream input(argv[2], std::ios::binary | std::ios::ate);
        const auto frameEnd = input ? input.tellg() : std::streampos(-1);
        if (!input || frameEnd < 14 || frameEnd > state.maxFrame) {
            CloseHandle(handle);
            std::cerr << "Ethernet frame file is missing, empty, or larger than the selected NCM frame limit.\n";
            return 1;
        }
        std::vector<uint8_t> frame(static_cast<size_t>(frameEnd));
        input.seekg(0, std::ios::beg);
        if (!input.read(reinterpret_cast<char*>(frame.data()), static_cast<std::streamsize>(frame.size()))) {
            CloseHandle(handle); std::cerr << "Could not read the complete Ethernet frame.\n"; return 1;
        }
        OpenSidecar::NcmNtb16Limits limits{};
        limits.MaxSize = state.outputSize;
        limits.Divisor = state.outputDivisor;
        limits.Remainder = state.outputRemainder;
        limits.Alignment = state.outputAlignment;
        limits.MaxDatagrams = state.outputDatagrams;
        limits.MaxFrame = state.maxFrame;
        std::vector<uint8_t> ntb;
        if (!OpenSidecar::EncodeNcmNtb16({ frame }, limits, 0, ntb)) {
            CloseHandle(handle); std::cerr << "Ethernet frame does not fit negotiated NCM OUT limits.\n"; return 1;
        }
        std::vector<uint8_t> requestBuffer(sizeof(BulkRequest) + ntb.size());
        const BulkRequest request{ 1, slot, static_cast<ULONG>(ntb.size()), 3000 };
        std::memcpy(requestBuffer.data(), &request, sizeof(request));
        std::memcpy(requestBuffer.data() + sizeof(request), ntb.data(), ntb.size());
        BulkReply bulkReply{}; DWORD bulkActual = 0;
        const BOOL sent = DeviceIoControl(handle, BulkWrite,
            requestBuffer.data(), static_cast<DWORD>(requestBuffer.size()),
            &bulkReply, sizeof(bulkReply), &bulkActual, nullptr);
        const DWORD sendError = GetLastError();
        CloseHandle(handle);
        if (!sent || bulkActual != sizeof(bulkReply) || bulkReply.version != 1 ||
            (bulkReply.operationStatus & 0x80000000UL) || bulkReply.actual != ntb.size() ||
            !bulkReply.packetSize || bulkReply.flags != 0) {
            std::cerr << "NCM OUT failed or was incomplete; Win32=" << sendError
                << " status=0x" << std::hex << bulkReply.operationStatus
                << " usb=0x" << bulkReply.usbStatus << std::dec
                << " actual=" << bulkReply.actual << " expected=" << ntb.size() << '\n';
            return 1;
        }
        std::cout << "NCM OUT completed function=" << (function == 0 ? 2 : 4)
            << " slot=" << slot << " NTB16_bytes=" << ntb.size()
            << " USB_bytes=" << bulkReply.actual << " packet_size=" << bulkReply.packetSize << '\n';
        return 0;
    }
    CloseHandle(handle);
    std::cout << "phase=" << static_cast<ULONG>(reply.phase)
        << " configurations=" << static_cast<unsigned>(reply.configurationCount)
        << " selected=" << static_cast<unsigned>(reply.configuration)
        << " status=0x" << std::hex << std::setw(8) << std::setfill('0') << reply.operationStatus << '\n';
    auto print = [](const char* label, const UCHAR* bytes, ULONG length) {
        std::cout << label << '=';
        for (ULONG i = 0; i < length; ++i) std::cout << std::setw(2) << static_cast<unsigned>(bytes[i]);
        std::cout << '\n';
    };
    print("GET_MODE", reply.modeReply, reply.modeReplyLength);
    print("bulk_endpoints", reply.bulkEndpoints, 6);
    print("GET_NTB_PARAMETERS", reply.ntbParameters, reply.ntbParametersLength);
    std::cout << std::dec << std::setfill(' ');
    for (unsigned f = 0; f < 2; ++f) {
        const auto& state = reply.ncm[f];
        if (state.alternate > 1 || state.format > 1 || state.crc > 1) {
            std::cerr << "Invalid NCM ABI state\n"; return 1;
        }
        std::cout << "NCM" << (f == 0 ? 2 : 4) << " alt=" << static_cast<unsigned>(state.alternate)
            << " ntb=" << (state.format ? 32 : 16) << " input=" << state.inputSize
            << " output=" << state.outputSize << " frame=" << state.maxFrame
            << " in_count=" << state.inputDatagrams << " out_count=" << state.outputDatagrams
            << " out_divisor=" << state.outputDivisor << " out_remainder=" << state.outputRemainder
            << " out_alignment=" << state.outputAlignment << " crc=" << static_cast<unsigned>(state.crc) << '\n';
    }
    return (reply.operationStatus & 0x80000000UL) ? 1 : 0;
}
