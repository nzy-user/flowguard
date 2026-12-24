"""Check an existing default demo run without sending any packets."""
from pathlib import Path
import json,sys
from scapy.all import rdpcap,IP,GRE,UDP

root=Path(__file__).resolve().parent
folder=Path(sys.argv[1]) if len(sys.argv)>1 else sorted((root/'runs').glob('*/gre-wire.pcap'))[-1].parent
def read(name):return rdpcap(str(folder/(name+'.pcap')))
clean,blocked,wire,received=map(read,['clean','blocked','gre-wire','delivered'])
assert len(clean)==len(wire)==len(received)==360 and len(blocked)==2274
assert all(p[IP].src not in ['10.0.0.21','10.0.0.22'] for p in blocked)
for c,g,r in zip(clean,wire,received):
    assert g[IP].proto==47 and g[IP].src=='172.30.47.1' and g[IP].dst=='172.30.47.2'
    assert g[GRE].proto==0x0800 and bytes(g[GRE].payload)==bytes(c[IP])
    expected=c[IP].copy()
    expected.ttl-=1
    del expected.chksum
    assert bytes(expected)==bytes(r[IP])
stats=json.loads((folder/'audit.jsonl').read_text(encoding='utf8').splitlines()[-1])['gre']
assert stats['confirmed']==360 and stats['udp']==sum(UDP in p for p in received)==80
assert stats['unconfirmed']==stats['excluded']==0
print(folder.name,'PASS | 2274 blocked | 360 GRE encapsulations | 360 delivered | 80 UDP application receipts')
