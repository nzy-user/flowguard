from collections import Counter
from tempfile import TemporaryDirectory
from pathlib import Path
from scapy.all import rdpcap,IP
import app

def packets(path):
    return Counter((int(p.time*1000000),bytes(p)) for p in rdpcap(str(path)))

def test(name,manual=False,drop=True,**options):
    path=app.files()[name+'.pcap']
    j=app.Job(dict(source=name,manual=manual,speed=20,**options),path)
    j.run()
    s=j.s
    assert s['status']=='已完成',s['status']
    if manual:
        assert s['pending'] and not s['dropped']
        assert len(rdpcap(str(j.dir/'clean.pcap')))==s['passed']
        j.decide(drop)
    clean=j.dir/'clean.pcap'
    blocked=j.dir/'blocked.pcap'
    assert packets(path)==packets(clean)+packets(blocked)
    assert s['total']==s['passed']+s['dropped']
    print(name,'manual' if manual else 'auto',s['total'],s['passed'],s['dropped'],s['events'],s['reasons'])
    if name=='demo':
        assert set(s['reasons'])==set(app.LIMIT)
        assert all(p[IP].src in ('10.0.0.21','10.0.0.22') for p in rdpcap(str(clean)))
        assert all(p[IP].src not in ('10.0.0.21','10.0.0.22') for p in rdpcap(str(blocked)))
    return s['dropped']

if __name__=='__main__':
    with TemporaryDirectory(dir=app.ROOT) as tmp:
        app.RUNS=Path(tmp)
        assert test('demo')==2274
        if 'syn_flood.pcap' in app.files():
            assert test('normal_traffic')==0
            assert test('syn_flood')==300
            assert test('port_scan')==80
            test('combined_findings')
            assert test('syn_flood',True)==300
            assert test('syn_flood',True,False)==0
            assert test('syn_flood',white='192.0.2.100')==0
            assert test('port_scan',limits={'端口扫描':99},rate=5)==40
            assert test('normal_traffic',deny=['UDP'])>0
            assert test('normal_traffic',finger='example')>0
            assert test('normal_traffic',black='192.0.2.10')>0
        print('PASS')


