"""Linux guest. Only two fixed demo flows can cross the isolated tunnel."""
import ctypes,hashlib,hmac,json,os,signal,socket,struct,subprocess,sys,time
from pathlib import Path

HERE=Path(__file__).resolve().parent
def ip(*args):
    subprocess.run(['ip',*args],check=True)
def enter(name):
    with open('/run/netns/'+name,'rb') as ns:
        if ctypes.CDLL(None).setns(ns.fileno(),0):raise RuntimeError('setns failed')
def frame(dev):
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x0800))
    s.bind((dev,0))
    s.settimeout(.6)
    return s
def setup():
    for name in ('fg-out','fg-edge','fg-srv'):
        ip('netns','add',name)
        created.append(name)
        ip('netns','exec',name,'sysctl','-qw','net.ipv6.conf.all.disable_ipv6=1','net.ipv6.conf.default.disable_ipv6=1')
        ip('-n',name,'link','set','lo','up')
    for a,b,x,y in [('fg-out','fg-edge','west','east'),('fg-edge','fg-srv','lan','srv')]:
        ip('-n',a,'link','add',x,'type','veth','peer','name',y)
        ip('-n',a,'link','set',y,'netns',b)
    for ns,dev,addr in [('fg-out','west','172.30.47.1/30'),('fg-edge','east','172.30.47.2/30'),
                        ('fg-edge','lan','10.0.0.1/24'),('fg-srv','srv','10.0.0.10/24'),('fg-srv','srv','10.0.0.53/24')]:
        ip('-n',ns,'addr','add',addr,'dev',dev)
        ip('-n',ns,'link','set',dev,'up')
    for ns,local,remote in [('fg-out','1','2'),('fg-edge','2','1')]:
        ip('-n',ns,'tunnel','add','fgre','mode','gre','local','172.30.47.'+local,'remote','172.30.47.'+remote,'ttl','64')
        ip('-n',ns,'link','set','fgre','up')
    ip('-n','fg-out','route','add','10.0.0.0/24','dev','fgre')
    for addr in ('10.0.0.21','10.0.0.22'):
        ip('-n','fg-edge','route','add',addr+'/32','dev','fgre')
    ip('netns','exec','fg-edge','sysctl','-qw','net.ipv4.ip_forward=1')
    ip('netns','exec','fg-srv','iptables','-P','OUTPUT','DROP')
    enter('fg-srv')
    server=frame('srv')
    udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    udp.bind(('10.0.0.53',5300))
    udp.settimeout(.6)
    enter('fg-edge')
    outer=frame('east')
    enter('fg-out')
    tx=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_RAW)
    return tx,outer,server,udp

def allowed():
    data=(HERE/'demo.pcap').read_bytes()
    if hashlib.sha256(data).hexdigest()!='598375093d1e253cf724f81c936b1616b8785cee47db5aaac7764bfb87d87670':
        raise ValueError('Unexpected demo')
    pos=24
    result=set()
    while pos<len(data):
        size=struct.unpack_from('<I',data,pos+8)[0]
        p=data[pos+30:pos+16+size]
        pos+=16+size
        if p[12:20] in (bytes([10,0,0,21,10,0,0,10]),bytes([10,0,0,22,10,0,0,53])):
            result.add(p)
    return result

def transfer(p):
    tx.sendto(p,(socket.inet_ntoa(p[16:20]),0))
    g=outer.recv(2048)
    while g[23]!=47 or g[36:38]!=b'\x08\x00':g=outer.recv(2048)
    r=server.recv(2048)
    if g[23]!=47 or g[34:38]!=b'\x00\x00\x08\x00' or g[38:]!=p:
        raise ValueError('GRE mismatch '+g[38:].hex())
    q=r[14:]
    if q[:8]!=p[:8] or q[8]+1!=p[8] or q[9]!=p[9] or q[12:]!=p[12:]:
        raise ValueError('Delivery mismatch')
    if p[9]==17:
        msg,src=udp.recvfrom(256)
        if msg!=p[28:] or src[0]!='10.0.0.22':raise ValueError('UDP mismatch')
    return [g.hex(),r.hex()]

def handle(conn):
    conn.settimeout(2)
    data=conn.makefile('rb').readline(8192)
    if not data:return
    req=json.loads(data)
    if not hmac.compare_digest(req['token'],key):return
    ps=[bytes.fromhex(v) for v in req['packets']]
    if len(ps)>20 or not all(p in valid for p in ps):raise ValueError('Not a demo window')
    result=[transfer(p) for p in ps]
    conn.sendall(json.dumps(result).encode()+b'\n')

if __name__=='__main__':
    valid=allowed()
    key=(HERE/'token').read_text().strip()
    created=[]
    listener=socket.socket()
    listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    listener.bind((sys.argv[1],18766))
    listener.listen(4)
    listener.settimeout(2)
    def stop(*args):raise SystemExit()
    signal.signal(signal.SIGTERM,stop)
    try:
        tx,outer,server,udp=setup()
        print('READY',flush=True)
        last=time.monotonic()
        while time.monotonic()-last<14400:
            try:conn,address=listener.accept()
            except socket.timeout:continue
            with conn:
                if address[0]!=sys.argv[2]:continue
                try:
                    handle(conn)
                    last=time.monotonic()
                except Exception as exc:print(type(exc).__name__,str(exc)[:100],flush=True)
    finally:
        for ns in reversed(created):ip('netns','del',ns)


