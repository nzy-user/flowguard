from pathlib import Path
import hashlib
from urllib.request import urlopen
folder=Path('D:/Codex/Data/NetSleuth')
folder.mkdir(parents=True,exist_ok=True)
expected={'combined_findings.pcap': 'c7deeafd6f6fca8f98a0fe52bc33a18539b3330f8e0f2e327ea197cab333b5a9', 'normal_traffic.pcap': '1f1922f2fa73549a11fe8b0e792028e2cddb6b8767d5a42918b92e80120b6f8f', 'port_scan.pcap': 'eb2a0dda3876148649352391fe0736b808cc208a6278b3240e4983a60bdee5de', 'syn_flood.pcap': 'd574479658e5117b7ffc1e3eb8d80c3a7b7653a25407859bb8ceb820c5c7af8c'}
for name,digest in expected.items():
    path=folder/name
    if path.exists():
        data=path.read_bytes()
    else:
        with urlopen('https://raw.githubusercontent.com/ariwooze/NetSleuth/main/sample_pcaps/'+name,timeout=30) as response:
            data=response.read(1000000)
    if hashlib.sha256(data).hexdigest()!=digest:
        raise ValueError('Sample changed: '+name)
    if not path.exists():path.write_bytes(data)
    print('Verified',name)
