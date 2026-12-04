"""Deterministically serialize recorded request fields into offline, plaintext HTTP/1.1."""
import argparse,collections,gzip,hashlib,ipaddress,json,math,random,re,struct
from pathlib import Path
from urllib.parse import urlsplit
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('requests_jsonl_gz', type=Path)
parser.add_argument('output_dir', type=Path)
args = parser.parse_args()
base = args.output_dir
base.mkdir(parents=True, exist_ok=True)
if (base / 'ha-240000.pcap').exists():
    parser.error('output PCAP already exists')
source = args.requests_jsonl_gz
digest=hashlib.sha256(source.read_bytes()).hexdigest()
assert digest=='f9c421e6d5d97642a6e18efcb132e5add29a33077c5a8b9919d0d9ee22819874'
token=re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
request_line=re.compile(r'^([A-Z]+) \S+ HTTP/\d',re.I)
removed={'host','connection','proxy-connection','keep-alive','upgrade','transfer-encoding','content-length','expect','trailer','te'}
counts=collections.Counter()
clients=collections.Counter()
def render(row):
    url=urlsplit(row['url'])
    target=(url.path or '/')+('?' + url.query if url.query else '')
    raw=row['request_headers']; headers=[]; inferred=None; authority=None
    for line in raw:
        if line.startswith(':'):
            key,_,value=line[1:].partition(':')
            if key.lower()=='method':inferred=value.strip()
            if key.lower()=='authority':authority=value.strip()
            continue
        match=request_line.match(line)
        if match:
            inferred=match[1];continue
        key,colon,value=line.partition(':')
        if colon and token.fullmatch(key) and '\r' not in value and '\n' not in value:
            if key.lower()=='host':authority=value.strip()
            if key.lower() not in removed:headers.append(key+':'+value)
        else:counts['ignored_nonfield_lines']+=1
    m=row['method'] or inferred or 'GET'
    if not row['method']:counts['method_recovered' if inferred else 'method_default_GET']+=1
    assert token.fullmatch(m)
    host=authority or url.netloc.rsplit('@',1)[-1]
    assert host and all(not ch.isspace() for ch in target+host)
    head=[m+' '+target+' HTTP/1.1','Host: '+host,*headers]
    if m in ('POST','PUT','PATCH'):head.append('Content-Length: 0')
    counts['https' if url.scheme=='https' else 'http']+=1
    clients[row['client']]+=1
    return ('\r\n'.join(head)+'\r\n\r\n').encode()
requests = []
with gzip.open(source, 'rt') as stream:
    for line in stream:
        row = json.loads(line)
        host = urlsplit(row['page']).hostname
        if host and int.from_bytes(hashlib.sha256(host.encode()).digest()[:4], 'big') % 5 != 0:
            requests.append(render(row))
assert len(requests) == 147927
def permutation(seed):
    ids=list(range(len(requests)));random.Random(seed).shuffle(ids);return ids
fg=permutation(20261120)+permutation(20261121)
bg=permutation(20261122)
def make(n):
    sides=[ipaddress.IPv4Address(x).packed for x in ['198.51.100.2']*4+['203.0.113.2','192.0.2.2','169.254.12.2']]
    cli=ipaddress.IPv4Address('10.0.0.7').packed
    eth=bytes.fromhex('0200000000020200000000010800')
    seq=[1001]*7;ack=[2001]*7
    pack=[0]*7
    pcap=base/f'ha-{n}.pcap'
    response=b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'
    with pcap.open('wb') as out:
        out.write(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1))
        def pkt(flow,reverse,s,a,flag,data,us):
            src,dst,sp,dp=(sides[flow],cli,80,20000+flow) if reverse else (cli,sides[flow],20000+flow,80)
            tcp=struct.pack('!HHIIBBHHH',sp,dp,s,a,0x50,flag,64240,0,0)+data
            ip=struct.pack('!BBHHHBBH4s4s',0x45,0,len(tcp)+20,0,0x4000,64,6,0,src,dst)
            frame=eth+ip+tcp
            out.write(struct.pack('<IIII',1700000000+us//1000000,us%1000000,len(frame),len(frame))+frame);pack[flow]+=1
        for f in range(7):
            pkt(f,0,1000,0,2,b'',3*f);pkt(f,1,2000,1001,18,b'',3*f+1);pkt(f,0,1001,2001,16,b'',3*f+2)
        total=n+3*(n//32)
        for i in range(total):
            w=i*n//total
            if (i+1)*n//total>w:
                f=w%4; data=requests[fg[w]]
            else:
                f=4+(i-w)%3;data=requests[bg[i-w]]
            us=1000+i*1000000//17500
            for j in range(0,len(data),1460):
                seg=data[j:j+1460];pkt(f,0,seq[f],ack[f],24,seg,us);seq[f]+=len(seg)
            pkt(f,1,ack[f],seq[f],24,response,us+1);ack[f]+=len(response)
    return dict(packets=sum(pack),w1_packets=sum(pack[:4]),pcap_bytes=pcap.stat().st_size,
                w1_unique_rows=len(set(fg[:n])),sha256=hashlib.sha256(pcap.read_bytes()).hexdigest())
result = make(240000)
assert result['sha256'] == '5e7e27d386e1b6ef691a072fd77350147d158450c14b83784ccaddff5a8c2894'
print(json.dumps(result, indent=2))
