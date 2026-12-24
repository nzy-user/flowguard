import json,socket,hashlib
from pathlib import Path
from ipaddress import IPv4Address,IPv4Network
from scapy.all import IP,RawPcapWriter

ROOT=Path(__file__).resolve().parent
PAIRS={('10.0.0.21','10.0.0.10'),('10.0.0.22','10.0.0.53')}
class Tunnel:
    def __init__(self,path):
        if path!=ROOT/'demo.pcap' or hashlib.sha256(path.read_bytes()).hexdigest()!='598375093d1e253cf724f81c936b1616b8785cee47db5aaac7764bfb87d87670':
            raise ValueError('GRE 仅支持原版内置演示')
        cfg=ROOT/'.gre-local.json'
        if not cfg.exists():raise ValueError('请先运行 setup-gre.ps1 启动隔离实验')
        c=json.loads(cfg.read_text())
        addr=IPv4Address(c['ip'])
        if addr not in IPv4Network('192.168.237.0/24'):raise ValueError('非实验网段')
        self.addr=(str(addr),18766)
        self.key=c['token']
        self.stats=dict(confirmed=0,udp=0,excluded=0,unconfirmed=0,error='')
        self.batch=[]
        try:self.request([])
        except Exception as e:raise ValueError('GRE 实验未就绪，请重新运行 setup-gre.ps1。'+str(e))
    def request(self,ps):
        with socket.create_connection(self.addr,2) as conn:
            conn.sendall(json.dumps(dict(token=self.key,packets=[p.hex() for p in ps])).encode()+b'\n')
            result=json.loads(conn.makefile('rb').readline(16384))
            if len(result)!=len(ps):raise ValueError('确认数量不一致')
            return result
    def open(self,folder):
        self.files=[]
        for name in ['gre-wire.pcap','delivered.pcap']:
            w=RawPcapWriter(str(folder/name),linktype=1,sync=True)
            w.write_header(None)
            self.files.append(w)
    def add(self,p):
        if (p[IP].src,p[IP].dst) not in PAIRS:
            self.stats['excluded']+=1
        else:self.batch.append(bytes(p[IP]))
    def flush(self):
        ps,self.batch=self.batch,[]
        if not ps:return
        if self.stats['error']:
            self.stats['unconfirmed']+=len(ps)
            return
        try:
            frames=self.request(ps)
            for p,(a,b) in zip(ps,frames):
                g,r=bytes.fromhex(a),bytes.fromhex(b)
                if g[23]!=47 or g[38:]!=p or r[26:]!=p[12:] or r[22]!=p[8]-1:
                    raise ValueError('回注校验失败')
                self.files[0].write(g)
                self.files[1].write(r)
            self.stats['confirmed']+=len(ps)
            self.stats['udp']+=sum(p[9]==17 for p in ps)
        except Exception as e:
            self.stats['error']='回注中断，已保留本地清洗结果。'+str(e)
            self.stats['unconfirmed']+=len(ps)
    def close(self):
        for w in self.files:w.close()
