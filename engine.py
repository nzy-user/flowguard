from collections import defaultdict,Counter
from ipaddress import ip_address,ip_network
from scapy.all import IP,TCP,UDP,ICMP
from datetime import datetime

LIMIT={'SYN Flood':80,'UDP Flood':100,'ICMP Flood':80,'CC 攻击':30,'端口扫描':10,'疑似暴力破解':12,'突发灌包':300,'疑似大流量外泄':250000}
def inspect(sec,packets,cfg):
    groups=defaultdict(list)
    proto=Counter()
    connections=set()
    reasons={}
    alerts=[]
    for i,p in enumerate(packets):
        if IP not in p:
            proto['其他']+=1
            continue
        ip=p[IP]
        s,d=ip.src,ip.dst
        l=ip.payload
        tcp=isinstance(l,TCP)
        name='TCP' if tcp else 'UDP' if isinstance(l,UDP) else 'ICMP' if isinstance(l,ICMP) else '其他'
        proto[name]+=1
        syn=tcp and int(l.flags)&18==2
        port=getattr(l,'dport',0)
        http=tcp and bytes(l.payload).startswith((b'GET ',b'POST ',b'HEAD ',b'PUT '))
        if syn:connections.add((s,d,l.sport,port))
        groups[s,d].append((i,name,syn,port,http))
    for (s,d),rows in groups.items():
        def hit(kind,items,metric=None,unit='包'):
            if not items:return
            val=len(items) if metric is None else metric
            if val<cfg['limits'][kind]:return
            alerts.append(dict(kind=kind,src=s,dst=d,time=datetime.fromtimestamp(sec).strftime('%Y-%m-%d %H:%M:%S'),
                epoch=sec,count=len(items),size=sum(len(packets[r[0]]) for r in items),value=val,unit=unit,threshold=cfg['limits'][kind]))
            for r in items:reasons.setdefault(r[0],kind)
        syn=[r for r in rows if r[2]]
        hit('端口扫描',syn,len({r[3] for r in syn}),'端口')
        byport=defaultdict(list)
        for r in syn:byport[r[3]].append(r)
        for port,items in byport.items():
            hit('SYN Flood',items)
            if port in (21,22,23,3389):hit('疑似暴力破解',items)
        for name in ('UDP','ICMP'):hit(name+' Flood',[r for r in rows if r[1]==name])
        hit('CC 攻击',[r for r in rows if r[4]])
        if ip_address(s) in cfg['lan'] and ip_address(d) not in cfg['lan']:
            hit('疑似大流量外泄',rows,sum(len(packets[r[0]]) for r in rows),'B')
        if not any(r[0] in reasons for r in rows):hit('突发灌包',rows)
        for n,(idx,name,*_) in enumerate(rows,1):
            if s in cfg['white']:reasons.pop(idx,None)
            elif s in cfg['black']:reasons[idx]='黑名单'
            elif name in cfg['deny']:reasons[idx]='协议过滤'
            elif cfg['finger'] and cfg['finger'] in bytes(packets[idx][IP].payload.payload):reasons[idx]='载荷指纹'
            elif cfg['rate'] and n>cfg['rate']:reasons[idx]='速率限制'
    stats=dict(t=datetime.fromtimestamp(sec).strftime('%H:%M:%S'),pps=len(packets),bps=sum(map(len,packets)),cps=len(connections),proto=proto,bad=len(reasons))
    return stats,alerts,reasons
