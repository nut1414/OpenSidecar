#pragma once
#include "NativeNcmDiscoveryPump.h"
#include <deque>
#include <cstdio>
#include <string_view>

namespace OpenSidecar
{
    // Closed-loop fake NCM peer: DAD -> mDNS -> NA -> SYN/ACK. This runs the
    // production discovery loop, including unrelated input after resolution.
    inline bool TestNativeNcmDiscoveryPreservesPeerMac()
    {
        struct Channel
        {
            NcmNtb16Limits Limits{4096,4,0,4,16,1514};
            std::array<uint8_t,6> PeerMac{2,0,0,0,0,2}, LocalMac{};
            std::array<uint8_t,16> PeerIp{0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,2}, LocalIp{};
            std::deque<std::vector<uint8_t>> Pending;
            bool Announced=false;
            unsigned SynCount=0;
            bool IsOpen() const { return true; }
            const NcmNtb16Limits& InputLimits() const { return Limits; }
            const NcmNtb16Limits& OutputLimits() const { return Limits; }
            static void Put16(std::vector<uint8_t>& out,uint16_t n)
            { out.push_back(static_cast<uint8_t>(n>>8)); out.push_back(static_cast<uint8_t>(n)); }
            static void Name(std::vector<uint8_t>& out,std::string_view name)
            {
                while (!name.empty())
                {
                    const auto end=name.find('.');
                    const auto label=name.substr(0,end);
                    out.push_back(static_cast<uint8_t>(label.size()));
                    out.insert(out.end(),label.begin(),label.end());
                    if (end==std::string_view::npos) break;
                    name.remove_prefix(end+1);
                }
                out.push_back(0);
            }
            static void Record(std::vector<uint8_t>& dns,std::string_view name,uint16_t type,
                const std::vector<uint8_t>& payload)
            {
                Name(dns,name); Put16(dns,type); Put16(dns,1);
                dns.insert(dns.end(),{0,0,0,120}); Put16(dns,static_cast<uint16_t>(payload.size()));
                dns.insert(dns.end(),payload.begin(),payload.end());
            }
            bool Queue(const std::vector<uint8_t>& frame)
            {
                std::vector<uint8_t> ntb;
                if (!EncodeNcmNtb16({frame},Limits,0,ntb)) return false;
                Pending.push_back(std::move(ntb)); return true;
            }
            bool WriteNtb(const uint8_t* bytes,size_t size,DWORD& error)
            {
                error=ERROR_SUCCESS; NcmNtb16DecodedBlock block{};
                if (!DecodeNcmNtb16(bytes,size,Limits,false,block)) return false;
                for (const auto& frame:block.Frames)
                {
                    Ipv6UdpEthernetPacket udp{};
                    if (ParseIpv6UdpEthernetFrame(frame.data(),frame.size(),udp) && !Announced)
                    {
                        Announced=true; LocalMac=udp.SourceMac; LocalIp=udp.SourceAddress;
                        std::vector<uint8_t> dns{0,0,0x84,0,0,0,0,2,0,0,0,0}, ptr,srv;
                        Name(ptr,"fixture._companion-link._tcp.local");
                        Record(dns,"_companion-link._tcp.local",12,ptr);
                        srv={0,0,0,0}; Put16(srv,51001); Name(srv,"peer.local");
                        Record(dns,"fixture._companion-link._tcp.local",33,srv);
                        Ipv6UdpEthernetConfig network{};
                        network.SourceMac=PeerMac;network.DestinationMac=LocalMac;
                        network.SourceAddress=PeerIp;network.DestinationAddress=LocalIp;
                        network.SourcePort=5353;network.DestinationPort=5353;network.HopLimit=255;
                        std::vector<uint8_t> reply;
                        if (!BuildIpv6UdpEthernetFrame(network,dns.data(),dns.size(),reply) || !Queue(reply)) return false;
                    }
                    Ipv6Icmpv6EthernetPacket nd{};
                    if (ParseIpv6Icmpv6EthernetFrame(frame.data(),frame.size(),nd) &&
                        nd.Payload[0]==135 && nd.SourceAddress==LocalIp &&
                        std::equal(PeerIp.begin(),PeerIp.end(),nd.Payload.begin()+8))
                    {
                        uint8_t na[32]{};na[0]=136;na[4]=0x60;na[24]=2;na[25]=1;
                        std::copy(PeerIp.begin(),PeerIp.end(),na+8);
                        std::copy(PeerMac.begin(),PeerMac.end(),na+26);
                        std::vector<uint8_t> reply;
                        if (!BuildIpv6Icmpv6EthernetFrame(PeerMac,LocalMac,PeerIp,LocalIp,255,na,sizeof(na),reply) ||
                            !Queue(reply) || !Queue(reply)) return false;
                    }
                    if (frame.size()>=78 && frame[20]==6 && frame[67]==Ipv6TcpSyn)
                    {
                        ++SynCount;
                        Ipv6TcpEthernetConfig reverse{};
                        reverse.SourceMac=PeerMac;reverse.DestinationMac=LocalMac;
                        reverse.SourceAddress=PeerIp;reverse.DestinationAddress=LocalIp;
                        reverse.SourcePort=51001;
                        reverse.DestinationPort=static_cast<uint16_t>((frame[54]<<8)|frame[55]);
                        Ipv6TcpSegment syn{};
                        if (!ParseIpv6TcpEthernetFrame(reverse,frame.data(),frame.size(),syn)) return false;
                        const uint8_t mss[]{2,4,4,176}; std::vector<uint8_t> reply;
                        if (!BuildIpv6TcpEthernetFrame(reverse,123,syn.Sequence+1,
                                Ipv6TcpSyn|Ipv6TcpAck,4096,mss,sizeof(mss),nullptr,0,reply) || !Queue(reply)) return false;
                    }
                }
                return true;
            }
            bool ReadTransfer(DWORD timeout,NcmBulkReadResult& read,DWORD& error)
            {
                error=ERROR_SUCCESS;read={};
                if (Pending.empty()) { Sleep((std::min)(timeout,DWORD{10})); read.Status=NcmBulkReadResult::Outcome::TimedOut; }
                else { read.Bytes=std::move(Pending.front());Pending.pop_front();read.ShortPacket=true; }
                return true;
            }
        } channel;
        NativeNcmDiscoveryReport report{};
        const bool ran=RunNativeNcmDiscovery(channel,4000,report,false,true);
        if (!ran || !report.CompanionTcpConnected || !report.NeighborResolved ||
            report.ResolvedPeerMac!=channel.PeerMac || channel.SynCount!=1)
        {
            std::fprintf(stderr,"Discovery MAC preservation failed: ran=%d connected=%d resolved=%d mac_preserved=%d\n",
                ran,report.CompanionTcpConnected,report.NeighborResolved,report.ResolvedPeerMac==channel.PeerMac);
            return false;
        }
        return true;
    }
}
