from pathlib import Path
from scapy.all import Ether,IP,TCP,UDP,ICMP,Raw,wrpcap
from decimal import Decimal

def generate():
    packets=[]
    def add(s,d,l4,payload=b''):
        p=Ether(src='02:00:00:00:01:01',dst='02:00:00:00:02:02')/IP(src=s,dst=d)/l4
        if payload:p/=Raw(payload)
        batch.append(p)
    for t in range(20):
        batch=[]
        for i in range(12+t%5):
            add('10.0.0.21','10.0.0.10',TCP(sport=30000+t*20+i,dport=443,flags='S' if i<3 else 'A'))
        for i in range(4):add('10.0.0.22','10.0.0.53',UDP(sport=45000+i,dport=5300),b'heartbeat')
        k=t//2
        s='192.0.2.'+str(k+10)
        d='10.0.0.10'
        for i in range([0,160,180,130,55,32,20,320,240,0][k]):
            port=40000+i
            if k==1:add(s,d,TCP(sport=port,dport=443,flags='S'))
            if k==2:add(s,d,UDP(sport=port,dport=9000),b'u'*180)
            if k==3:add(s,d,ICMP(seq=i))
            if k==4:add(s,d,TCP(sport=port,dport=80,flags='PA'),b'GET /demo HTTP/1.1\r\nHost: demo.test\r\n\r\n')
            if k==5:add(s,d,TCP(sport=port,dport=1000+i,flags='S'))
            if k==6:add(s,d,TCP(sport=port,dport=22,flags='S'))
            if k==7:add(s,d,TCP(sport=port,dport=9001,flags='PA'),b'p'*128)
            if k==8:add('10.0.0.32','203.0.113.70',TCP(sport=50100,dport=443,flags='PA',seq=i*1200),b'x'*1200)
        for j,p in enumerate(batch):
            p.time=Decimal(1788000000+t)+Decimal(j)/len(batch)
            packets.append(p)
    wrpcap(str(Path(__file__).with_name('demo.pcap')),packets)
if __name__=='__main__':generate()
