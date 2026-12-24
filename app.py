import json,threading,time,queue,uuid
from pathlib import Path
from datetime import datetime
from ipaddress import IPv4Address,IPv4Network
from flask import Flask,request,jsonify,render_template,send_from_directory,abort
from scapy.all import PcapReader,PcapWriter,AsyncSniffer,Ether,conf
from reinject import Tunnel
from engine import inspect,LIMIT

ROOT=Path(__file__).resolve().parent
DATA=Path('D:/Codex/Data/NetSleuth')
RUNS=ROOT/'runs'
app=Flask(__name__)
app.config['MAX_CONTENT_LENGTH']=128*1024*1024
lock=threading.RLock()
job=None
def files():
    return {p.name:p for p in [ROOT/'demo.pcap',*sorted(DATA.glob('*.pcap'))]}
def interfaces():
    return {str(i.index):i for i in conf.ifaces.values() if i.index is not None}
def config(x):
    def ips(key):return {str(IPv4Address(a.strip())) for a in x.get(key,'').split(',') if a.strip()}
    c=dict(lan=IPv4Network(x.get('lan','10.0.0.0/8'),strict=False),white=ips('white'),black=ips('black'),
        rate=int(x.get('rate',0)),deny=x.get('deny',[]),finger=x.get('finger','').encode(),
        limits={k:int(x.get('limits',{}).get(k,v)) for k,v in LIMIT.items()})
    if c['white']&c['black'] or c['rate']<0 or min(c['limits'].values())<1:raise ValueError('名单冲突或阈值不合法')
    return c

class Job:
    def __init__(self,x,path):
        self.cfg=config(x)
        self.path=path
        self.manual=x.get('manual',False)
        self.speed=float(x.get('speed',1))
        if self.speed not in (1,5,20):raise ValueError('倍速无效')
        self.gre=Tunnel(path) if x.get("gre") else None
        self.stop=threading.Event()
        self.pending=[]
        self.dir=RUNS/(datetime.now().strftime('%Y%m%d-%H%M%S-')+uuid.uuid4().hex[:6])
        self.dir.mkdir(parents=True)
        (self.dir/'settings.json').write_text(json.dumps(x,ensure_ascii=False,indent=2),encoding='utf8')
        self.s=dict(id=self.dir.name,status='运行中',source=x['source'],manual=self.manual,total=0,passed=0,dropped=0,pending=0,lost=0,history=[],alerts=[],events=0,reasons={})
        if self.gre:
            self.gre.open(self.dir)
            self.s["gre"]=self.gre.stats
        self.out=[]
        for name in ('clean','blocked'):
            w=PcapWriter(str(self.dir/(name+'.pcap')),linktype=1,sync=True)
            w.write_header(None)
            self.out.append(w)
        self.log=(self.dir/'audit.jsonl').open('w',encoding='utf8')
    def record(self,**data):
        if self.gre:data["gre"]=self.gre.stats
        self.log.write(json.dumps(data,ensure_ascii=False)+'\n')
        self.log.flush()
    def write(self,p,drop):
        if self.gre and not drop:self.gre.add(p)
        self.out[int(drop)].write(p)
        self.s['dropped' if drop else 'passed']+=1
    def decide(self,drop):
        self.record(action='拦截' if drop else '放行',count=len(self.pending),at=time.time())
        for p in self.pending:self.write(p,drop)
        if self.gre:
            self.gre.flush()
            self.record(action='手动决策后回注',at=time.time())
        self.pending.clear()
        self.s['pending']=0
        if self.s['status']!='运行中':self.close()
    def close(self):
        for w in self.out:w.close()
        if self.gre:self.gre.close()
        self.log.close()
    def window(self,t,batch):
        stat,alerts,reasons=inspect(t,batch,self.cfg)
        with lock:
            s=self.s
            s['total']+=len(batch)
            s['history']=(s['history']+[stat])[-60:]
            s['alerts']=(alerts+s['alerts'])[:100]
            s['events']+=len(alerts)
            for i,p in enumerate(batch):
                if i in reasons:
                    r=reasons[i]
                    s['reasons'][r]=s['reasons'].get(r,0)+1
                    if self.manual and len(self.pending)<20000:
                        self.pending.append(p)
                        continue
                self.write(p,i in reasons)
            if self.gre:self.gre.flush()
            s['pending']=len(self.pending)
            self.record(epoch=t,stats=stat,alerts=alerts,matches=reasons,passed=s['passed'],dropped=s['dropped'],pending=s['pending'],lost=s['lost'])
    def replay(self):
        with PcapReader(str(self.path)) as reader:
            t=None
            batch=[]
            start=time.monotonic()
            for p in reader:
                if self.stop.is_set():break
                if not isinstance(p,Ether):raise ValueError('仅支持以太网抓包')
                sec=int(p.time)
                if t is None:t=first=sec
                if sec<t:raise ValueError('抓包时间倒序，请先按时间排序')
                while sec>t and not self.stop.is_set():
                    self.window(t,batch)
                    batch=[]
                    t+=1
                    self.stop.wait(max(0,start+(t-first)/self.speed-time.monotonic()))
                if self.stop.is_set():break
                batch.append(p)
                if len(batch)>50000:raise ValueError('单秒超过 5 万包，请裁剪样本')
            if batch:self.window(t,batch)
    def live(self):
        q=queue.Queue(30000)
        def receive(p):
            if isinstance(p,Ether):
                try:q.put_nowait(p)
                except queue.Full:self.s['lost']+=1
        sn=AsyncSniffer(iface=self.path,store=False,prn=receive)
        sn.start()
        try:
            t=int(time.time())
            batch=[]
            while not self.stop.is_set():
                if not sn.thread.is_alive():raise RuntimeError(str(sn.exception or '无法采集'))
                try:p=q.get(timeout=.1)
                except queue.Empty:p=None
                sec=int(p.time if p is not None else time.time())
                if sec>t:
                    self.window(t,batch)
                    batch=[]
                    t=sec
                if p is not None:
                    if len(batch)<50000:batch.append(p)
                    else:self.s['lost']+=1
            if batch:self.window(t,batch)
            self.s['lost']+=q.qsize()
        finally:
            if sn.running:sn.stop()
    def run(self):
        try:
            if isinstance(self.path,Path):self.replay()
            else:self.live()
            status='已停止' if self.stop.is_set() else '已完成'
        except Exception as e:status='错误 '+str(e)
        with lock:
            self.s['status']=status
            self.record(status=status,lost=self.s['lost'])
            if not self.pending:self.close()

@app.get('/')
def home():
    return render_template('index.html',files=files(),ifaces=interfaces(),limits=LIMIT)
@app.get('/state')
def state():
    with lock:return jsonify(job.s if job else {})
@app.post('/control')
def control():
    global job
    if request.headers.get('X-Flow')!='local' or request.host.split(':')[0] not in ('localhost','127.0.0.1'):abort(403)
    with lock:
        try:
            x=json.loads(request.form['data'])
            act=x['action']
            if act=='start':
                if job and (job.s['status']=='运行中' or job.pending):raise ValueError('请先停止任务并处理待审报文')
                src=x['source']
                if src=='upload':
                    path=ROOT/'imports'/(uuid.uuid4().hex+'.pcap')
                    path.parent.mkdir(exist_ok=True)
                    request.files['file'].save(path)
                elif src.startswith('nic-'):path=interfaces()[src[4:]]
                else:path=files()[src]
                job=Job(x,path)
                threading.Thread(target=job.run,daemon=True).start()
            elif job and act=='stop':job.stop.set()
            elif job and job.pending and act in ('drop','pass'):job.decide(act=='drop')
            else:raise ValueError('当前没有可以处理的报文')
            return jsonify(ok=True)
        except Exception as e:return jsonify(error=str(e)),400
@app.get('/download/<name>')
def download(name):
    if not job or name not in ['clean.pcap','blocked.pcap','audit.jsonl','settings.json','gre-wire.pcap','delivered.pcap']:abort(404)
    with lock:return send_from_directory(job.dir,name,as_attachment=True)
if __name__=='__main__':app.run('127.0.0.1',port=18765,threaded=True)
