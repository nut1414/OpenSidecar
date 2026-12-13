#Requires -Version 5.1
[CmdletBinding()]
param([string]$MacSshTarget=$env:OPENSIDECAR_MAC_SSH_TARGET,
      [string]$MacSshKey=$env:OPENSIDECAR_MAC_SSH_KEY)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'mac-ssh.ps1')
$macSsh = Resolve-MacSshConnection -Target $MacSshTarget -KeyPath $MacSshKey
$remote = @'
python3 -u - <<'PY'
import subprocess,re,json,os,hashlib,ipaddress,plistlib,socket
salt=os.urandom(32)
def label(s): return hashlib.sha256(salt+s.encode()).hexdigest()[:12]
def canonical(host):
    host=host.strip('[]').split('%')[0]
    try:
        value=ipaddress.ip_address(host)
        if value.version==6 and value.is_link_local:
            # Darwin can embed the interface scope in the second IPv6 word.
            data=bytearray(value.packed);data[2:4]=b'\0\0'
            value=ipaddress.IPv6Address(bytes(data))
        return str(value)
    except ValueError: return host
address_interfaces={}; interface_usb={}; mapping_status='unavailable'
try:
    raw=subprocess.run(['/usr/sbin/ioreg','-a','-p','IOService','-l'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
    if raw.returncode or len(raw.stdout)>32*1024*1024: raise ValueError()
    def visit(node,number=None,ncm=False):
        if isinstance(node,list):
            for child in node: visit(child,number,ncm)
        elif isinstance(node,dict):
            if node.get('IOObjectClass')=='IOUSBHostInterface':
                value=node.get('bInterfaceNumber',node.get('USB Interface Number'))
                number=value if isinstance(value,int) and not isinstance(value,bool) else None
                ncm=False
            if node.get('IOObjectClass')=='AppleUSBNCMData': ncm=True
            name=node.get('BSD Name')
            if ncm and number is not None and isinstance(name,str): interface_usb[name]=number
            visit(node.get('IORegistryEntryChildren',[]),number,ncm)
    visit(plistlib.loads(raw.stdout))
    interfaces=subprocess.run(['/sbin/ifconfig'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=5)
    current=None
    for line in interfaces.stdout.splitlines():
        if line and not line[0].isspace(): current=line.split(':',1)[0]
        match=re.search(r'\binet6\s+(\S+)',line)
        if match and current: address_interfaces.setdefault(canonical(match.group(1)),set()).add(current)
    mapping_status='parsed'
except (OSError,ValueError,subprocess.TimeoutExpired): pass
print(json.dumps({'usb_interface_mapping':mapping_status,'mapped_ncm_count':len(interface_usb),
    'usb_data_interface_numbers':sorted(set(interface_usb.values())),
    'mapped_ncm_with_ipv6':sum(any(n in names for names in address_interfaces.values()) for n in interface_usb)}),flush=True)
def usb_numbers(endpoint):
    host=endpoint.rpartition(':')[0].strip('[]')
    names=set(address_interfaces.get(canonical(host),set()))
    if '%' in host: names.add(host.split('%',1)[1])
    return sorted({interface_usb[n] for n in names if n in interface_usb})
route_cache={}
def route_numbers(remote):
    host=remote.rpartition(':')[0].strip('[]')
    if host in route_cache: return route_cache[host]
    result={'status':'unavailable','usb_data_interfaces':[]}
    try:
        ipaddress.IPv6Address(host.split('%')[0])
        query=subprocess.run(['/sbin/route','-n','get','-inet6',host],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=3)
        match=re.search(r'^\s*interface:\s*(\S+)',query.stdout,re.M)
        if query.returncode==0 and match:
            name=match.group(1)
            result={'status':'route_lookup_only','usb_data_interfaces':[interface_usb[name]] if name in interface_usb else []}
    except (ValueError,OSError,subprocess.TimeoutExpired): pass
    route_cache[host]=result
    return result
services={}
rdlink_resolved=[]
def collect_command(argv,seconds):
    process=subprocess.Popen(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try: data,_=process.communicate(timeout=seconds)
    except subprocess.TimeoutExpired:
        process.terminate()
        try: data,_=process.communicate(timeout=2)
        except subprocess.TimeoutExpired: process.kill();data,_=process.communicate()
    return data.decode('utf-8','replace')
for name in ('_companion-link._tcp','_rdlink._tcp','_remoted._tcp'):
    # Browse callbacks carry the receiving interface index; -Z alone does not.
    browse=subprocess.Popen(['/usr/bin/dns-sd','-B',name,'local.'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try: browse_output,_=browse.communicate(timeout=4)
    except subprocess.TimeoutExpired:
        browse.terminate()
        try: browse_output,_=browse.communicate(timeout=2)
        except subprocess.TimeoutExpired: browse.kill();browse_output,_=browse.communicate()
    observations=set()
    for line in browse_output.decode('utf-8','replace').splitlines():
        match=re.match(r'^\S+\s+(Add|Rmv)\s+\S+\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$',line)
        if not match: continue
        change,index,domain,regtype,instance=match.groups()
        try: interface_name=socket.if_indextoname(int(index))
        except (OSError,ValueError): interface_name=''
        number=interface_usb.get(interface_name)
        observation=(change,label(instance+'|'+domain+'|'+regtype),number,interface_name in interface_usb)
        if observation in observations: continue
        observations.add(observation)
        print(json.dumps({'bonjour_interface_observation':True,'service':name,
            'change':change,'instance_label':observation[1],
            'usb_data_interface':number,'mapped_usb_ncm':observation[3]}),flush=True)
        if name=='_rdlink._tcp' and number==5 and change=='Add':
            resolved=collect_command(['/usr/bin/dns-sd','-L',instance,regtype,domain],4)
            for entry in resolved.splitlines():
                srv=re.search(r'can be reached at (\S+):(\d+)\s+\(interface (\d+)\)',entry)
                if not srv or int(srv.group(3))!=int(index): continue
                host,port,_=srv.groups()
                addresses=set()
                answer=collect_command(['/usr/bin/dns-sd','-G','v6',host],4)
                for answer_line in answer.splitlines():
                    for token in answer_line.split():
                        try:
                            addr=ipaddress.IPv6Address(token.split('%')[0])
                            addresses.add(canonical(str(addr)))
                        except ValueError: pass
                rdlink_resolved.append((int(port),addresses,observation[1]))
                print(json.dumps({'rdlink_usb_resolution':True,'instance_label':observation[1],
                    'ipv6_count':len(addresses),'target_matches_mac_local_address':bool(addresses.intersection(address_interfaces))}),flush=True)
    print(json.dumps({'bonjour_browse_summary':True,'service':name,'observations':len(observations)}),flush=True)
    child=subprocess.Popen(['/usr/bin/dns-sd','-Z',name,'local.'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    try: output,_=child.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        child.terminate()
        try: output,_=child.communicate(timeout=2)
        except subprocess.TimeoutExpired: child.kill();output,_=child.communicate()
    ports=set()
    for line in output.decode('utf-8','replace').splitlines():
        match=re.search(r'\bSRV\s+\d+\s+\d+\s+(\d+)\s+',line)
        if match: ports.add(int(match.group(1)))
    services[name]=ports
    print(json.dumps({'service':name,'srv_port_count':len(ports),'collection':'five_second_bonjour_window'}),flush=True)
def endpoint(s):
    host,sep,port=s.rpartition(':')
    try: number=int(port)
    except ValueError: number=None
    host=host.strip('[]').split('%')[0]
    try:
        addr=ipaddress.ip_address(host)
        scope='loopback' if addr.is_loopback else 'link_local' if addr.is_link_local else 'other_ip'
    except ValueError: scope='wildcard_or_unknown'
    return number,scope
result=subprocess.run(['/usr/sbin/lsof','-nP','-iTCP','-FpcfntT'],stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
proc='';pid='';row=None
def finish():
    if not row or 'endpoint' not in row or proc not in ('rapportd','SidecarRelay','SidecarDisplayAgent','remoted','remotepairingd','remotepairingdeviced'): return
    parts=row['endpoint'].split('->');lp,ls=endpoint(parts[0]);rp,rs=endpoint(parts[1]) if len(parts)>1 else (None,None)
    print(json.dumps({'process':proc,'tuple_label':label(row['endpoint']),'fd_label':label(pid+':'+row['fd']),
        'state':row.get('state','unknown'),'local_scope':ls,'remote_scope':rs,
        'local_usb_data_interfaces':usb_numbers(parts[0]),
        'peer_route_inference':route_numbers(parts[1]) if len(parts)>1 else None,
        'resolved_usb_rdlink_remote_matches':sum(rp==port and canonical(parts[1].rpartition(':')[0]) in addresses
            for port,addresses,_ in rdlink_resolved) if len(parts)>1 else 0,
        'local_service_port_candidates':[k for k,v in services.items() if lp in v],
        'remote_service_port_candidates':[k for k,v in services.items() if rp in v]}),flush=True)
for line in result.stdout.splitlines():
    if not line: continue
    k,v=line[0],line[1:]
    if k=='p': finish();row=None;pid=v;proc=''
    elif k=='c': proc=v
    elif k=='f': finish();row={'fd':v}
    elif k=='n' and row is not None: row['endpoint']=v
    elif k=='T' and v.startswith('ST=') and row is not None: row['state']=v[3:]
finish()
print(json.dumps({'inspection_complete':True,'lsof_exit':result.returncode,'visibility':'current account only','port_matches':'candidates only; peer and service not authenticated'}))
PY
'@
Write-Host 'Keep Sidecar running on the Mac. Reading Bonjour interfaces and TCP metadata (about 30 seconds).'
& $macSsh.Ssh -i $macSsh.KeyPath -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=10 $macSsh.Target ($remote.Replace("`r", ''))
if ($LASTEXITCODE -ne 0) { throw "Read-only service inspection failed (exit $LASTEXITCODE)." }
