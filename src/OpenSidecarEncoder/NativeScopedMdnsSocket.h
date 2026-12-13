#pragma once
#include "NativeIpv6TcpSocketConnect.h"
#include "MdnsDnsSd.h"
#include "NativeRdLinkDnsSdBrowser.h"

namespace OpenSidecar
{
    // Caller owns Winsock initialization. Record data stays in memory.
    inline HRESULT DiscoverNativeScopedMdns(ULONG interfaceIndex, DWORD budgetMs,
        std::string_view service, std::vector<DnsSdEndpoint>& endpoints)
    {
        endpoints.clear();
        if (!interfaceIndex || budgetMs < 1000 || budgetMs > 10000 ||
            (service != "_companion-link._tcp.local." && service != "_rdlink._tcp.local."))
            return E_INVALIDARG;
        struct SocketOwner final
        {
            SOCKET Value = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
            ~SocketOwner() { if (Value != INVALID_SOCKET) closesocket(Value); }
        } socketOwner;
        const SOCKET stream = socketOwner.Value;
        auto socketError = [] { return HRESULT_FROM_WIN32(WSAGetLastError()); };
        if (stream == INVALID_SOCKET) return socketError();
        auto set = [&](int level, int option, const auto& value)
        { return setsockopt(stream, level, option, reinterpret_cast<const char*>(&value), sizeof(value)) == 0; };
        const DWORD one = 1, hops = 255, timeoutMs = 200;
        if (!set(SOL_SOCKET, SO_REUSEADDR, one) || !set(SOL_SOCKET, SO_RCVTIMEO, timeoutMs) ||
            !set(IPPROTO_IPV6, IPV6_MULTICAST_IF, interfaceIndex) ||
            !set(IPPROTO_IPV6, IPV6_MULTICAST_HOPS, hops)) return socketError();
        sockaddr_in6 local{};
        local.sin6_family = AF_INET6;
        local.sin6_port = htons(5353);
        if (bind(stream, reinterpret_cast<const sockaddr*>(&local), sizeof(local))) return socketError();
        sockaddr_in6 group = local;
        group.sin6_scope_id = interfaceIndex;
        if (InetPtonW(AF_INET6, L"ff02::fb", &group.sin6_addr) != 1) return E_UNEXPECTED;
        ipv6_mreq membership{};
        membership.ipv6mr_multiaddr = group.sin6_addr;
        membership.ipv6mr_interface = interfaceIndex;
        if (!set(IPPROTO_IPV6, IPV6_JOIN_GROUP, membership)) return socketError();
        std::vector<uint8_t> query;
        if (!BuildSidecarMdnsQuery(query)) return E_FAIL;
        if (sendto(stream, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()),
            0, reinterpret_cast<const sockaddr*>(&group), sizeof(group)) != static_cast<int>(query.size()))
            return socketError();

        std::vector<uint8_t> packet(65535);
        std::vector<DnsSdRecord> records;
        const ULONGLONG deadline = GetTickCount64() + budgetMs;
        while (GetTickCount64() < deadline)
        {
            sockaddr_in6 source{};
            int sourceBytes = sizeof(source);
            const int received = recvfrom(stream, reinterpret_cast<char*>(packet.data()),
                static_cast<int>(packet.size()), 0, reinterpret_cast<sockaddr*>(&source), &sourceBytes);
            if (received == SOCKET_ERROR)
            {
                if (WSAGetLastError() == WSAETIMEDOUT) continue;
                return socketError();
            }
            if (sourceBytes < sizeof(source) || source.sin6_family != AF_INET6 ||
                source.sin6_scope_id != interfaceIndex || source.sin6_port != htons(5353) ||
                !IN6_IS_ADDR_LINKLOCAL(&source.sin6_addr)) continue;
            std::vector<DnsSdRecord> incoming;
            bool response = false;
            if (!ParseDnsSdMessage(packet.data(), received, response, incoming) || !response) continue;
            for (auto& row : incoming)
            {
                const auto duplicate = std::find_if(records.begin(), records.end(), [&](const auto& prior)
                {
                    return prior.Owner == row.Owner && prior.Type == row.Type && prior.Target == row.Target &&
                        prior.Port == row.Port && prior.TextProperties == row.TextProperties &&
                        prior.AddressLength == row.AddressLength && prior.Address == row.Address &&
                        (prior.Ttl == 0) == (row.Ttl == 0);
                });
                if (duplicate != records.end()) continue;
                if (records.size() == 256) return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
                records.push_back(std::move(row));
            }
        }
        if (!CollectDnsSdEndpoints(records, service, endpoints)) return E_FAIL;
        return endpoints.empty() ? HRESULT_FROM_WIN32(ERROR_NOT_FOUND) : S_OK;
    }

    inline HRESULT DiscoverNativeScopedMdnsEndpoints(ULONG interfaceIndex, DWORD budgetMs,
        std::string_view service, std::vector<NativeRdLinkDnsSdEndpoint>& endpoints)
    {
        endpoints.clear();
        std::vector<DnsSdEndpoint> discovered;
        const HRESULT status = DiscoverNativeScopedMdns(interfaceIndex, budgetMs, service, discovered);
        if (FAILED(status)) return status;
        if (discovered.size() > 32) return HRESULT_FROM_WIN32(ERROR_BUFFER_OVERFLOW);
        for (const auto& source : discovered)
        {
            if (source.Addresses.size() != source.AddressLengths.size())
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            NativeRdLinkDnsSdEndpoint endpoint;
            endpoint.interfaceIndex = interfaceIndex;
            endpoint.port = source.Port;
            for (const auto& property : source.TextProperties)
                endpoint.properties.emplace_back(
                    std::wstring(property.first.begin(), property.first.end()),
                    std::wstring(property.second.begin(), property.second.end()));
            for (size_t index = 0; index < source.Addresses.size(); ++index)
            {
                if (source.AddressLengths[index] != 16) continue;
                IN6_ADDR address{};
                std::copy(source.Addresses[index].begin(), source.Addresses[index].end(), address.u.Byte);
                if (!IN6_IS_ADDR_LINKLOCAL(&address)) continue;
                wchar_t text[INET6_ADDRSTRLEN]{};
                if (!InetNtopW(AF_INET6, &address, text, INET6_ADDRSTRLEN))
                    return HRESULT_FROM_WIN32(WSAGetLastError());
                endpoint.addresses.emplace_back(text);
            }
            endpoints.push_back(std::move(endpoint));
        }
        return S_OK;
    }
}
