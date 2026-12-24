'use strict'
const $=id=>document.getElementById(id),val=id=>$(id).value,fmt=n=>(n||0).toLocaleString()
let state={}, timer, data, windows, cursor, cfg, log, decisions
function pick(){$('file').hidden=val('source')!='upload'}
function ipv4(s){
  const parts=s.split('.')
  if(parts.length!==4||parts.some(n=>!/^\d{1,3}$/.test(n)||+n>255))throw Error('请检查 IPv4 地址')
  return parts.reduce((a,n)=>a*256+Number(n),0)
}
function settings(){
  const c={limits:{},manual:val('mode')==='manual',speed:+val('speed'),rate:+val('rate'),
    deny:[...document.querySelectorAll('.opts input:checked')].map(i=>i.value),
    finger:new TextEncoder().encode(val('finger'))}
  for(const e of document.querySelectorAll('[data-k]')){
    if(!Number.isSafeInteger(+e.value)||+e.value<1)throw Error('阈值须为正整数')
    c.limits[e.dataset.k]=+e.value
  }
  if(!Number.isSafeInteger(c.rate)||c.rate<0)throw Error('限速须为非负整数')
  for(const k of ['white','black'])c[k]=val(k).split(',').map(x=>x.trim()).filter(Boolean).map(ipv4)
  if(c.white.some(x=>c.black.includes(x)))throw Error('黑白名单不能重叠')
  const parts=val('lan').split('/')
  if(parts.length!==2||!/^\d+$/.test(parts[1])||+parts[1]>32)throw Error('请检查内网 CIDR')
  const block=2**(32-Number(parts[1])),net=Math.floor(ipv4(parts[0])/block)
  c.internal=n=>Math.floor(n/block)===net
  return c
}
// Preserve the original record bytes and timestamps for both output streams.
function parse(buf){
  if(buf.byteLength<24||buf.byteLength>16*1024*1024)throw Error('请选择有效的 PCAP 文件，最大 16 MiB')
  const v=new DataView(buf),b=new Uint8Array(buf),magic=v.getUint32(0)
  if(![0xd4c3b2a1,0xa1b2c3d4,0x4d3cb2a1,0xa1b23c4d].includes(magic))throw Error('只支持传统 PCAP，PCAPNG 请使用本地版')
  const le=[0xd4c3b2a1,0x4d3cb2a1].includes(magic),u=i=>v.getUint32(i,le)
  if(u(20)!==1)throw Error('只支持以太网帧')
  const frames=[],groups=[]
  let prev=-1
  for(let pos=24;pos<buf.byteLength;){
    if(pos+16>buf.byteLength)throw Error('记录头不完整')
    const sec=u(pos),size=u(pos+8),start=pos+16,end=start+size
    if(end>buf.byteLength||size<14||sec<prev||frames.length>=50000)throw Error('记录截断、时间倒序或超过 5 万包')
    if(prev<0)prev=sec
    if(sec-prev>3600||sec-(groups[0]?.sec??sec)>3600)throw Error('回放跨度上限为 1 小时')
    if(!groups.length)groups.push({sec,rows:[]})
    while(prev<sec)groups.push({sec:++prev,rows:[]})
    const r={index:frames.length,pos,end,size,proto:'其他'}
    frames.push(r);groups.at(-1).rows.push(r)
    pos=end
    let ip=start+14,type=v.getUint16(ip-2)
    while([0x8100,0x88a8].includes(type)&&ip+4<=end){ip+=4;type=v.getUint16(ip-2)}
    if(type!==0x800)continue
    if(ip+20>end||b[ip]>>4!==4)throw Error('IPv4 头不完整')
    const l=ip+4*(b[ip]&15),limit=ip+v.getUint16(ip+2)
    if(l<ip+20||limit>end||l>limit)throw Error('IPv4 包截断或长度无效')
    r.src=b.slice(ip+12,ip+16).join('.');r.dst=b.slice(ip+16,ip+20).join('.')
    r.proto=({6:'TCP',17:'UDP',1:'ICMP'})[b[ip+9]]||'其他'
    if(v.getUint16(ip+6)&8191)continue
    const tcp=r.proto==='TCP'
    if(l+(tcp?20:8)>limit)continue
    r.port=v.getUint16(l+2);r.sport=v.getUint16(l)
    r.syn=tcp&&(b[l+13]&18)===2
    const off=l+(tcp?(b[l+12]>>4)*4:8)
    r.payload=b.subarray(off,limit)
    r.http=tcp&&/^(GET|POST|HEAD|PUT) /.test(String.fromCharCode(...r.payload.subarray(0,5)))
  }
  if(!frames.length)throw Error('文件没有报文')
  return {buf,frames,groups}
}
function contains(bytes,pattern){
  if(!bytes||!pattern.length||pattern.length>bytes.length)return false
  for(let i=0;i<=bytes.length-pattern.length;i++)if(bytes[i]===pattern[0]&&pattern.every((v,j)=>bytes[i+j]===v))return true
  return false
}
const sum=rows=>rows.reduce((a,r)=>a+r.size,0)
function processWindow({sec,rows}){
  const date=new Date(sec*1000),time=date.toLocaleDateString('sv-SE')+' '+date.toTimeString().slice(0,8)
  const proto={},syns=new Set(),pairs=new Map(),alerts=[],matches={}
  for(const r of rows){
    proto[r.proto]=(proto[r.proto]||0)+1
    if(!r.src)continue
    const k=r.src+' '+r.dst
    if(!pairs.has(k))pairs.set(k,[])
    pairs.get(k).push(r)
    if(r.syn)syns.add(k+' '+r.sport+' '+r.port)
  }
  for(const group of pairs.values()){
    const {src,dst}=group[0],source=ipv4(src)
    function hit(kind,items,value=items.length,unit='包'){
      const threshold=cfg.limits[kind]
      if(!items.length||value<threshold)return
      alerts.push({kind,src,dst,time,epoch:sec,count:items.length,size:sum(items),value,unit,threshold})
      for(const r of items)r.reason??=kind
    }
    const syn=group.filter(r=>r.syn),ports=new Map()
    for(const r of syn){
      if(!ports.has(r.port))ports.set(r.port,[])
      ports.get(r.port).push(r)
    }
    hit('端口扫描',syn,ports.size,'端口')
    for(const [port,items] of ports){
      hit('SYN Flood',items)
      if([21,22,23,3389].includes(port))hit('疑似暴力破解',items)
    }
    for(const k of ['UDP','ICMP'])hit(k+' Flood',group.filter(r=>r.proto===k))
    hit('CC 攻击',group.filter(r=>r.http))
    if(cfg.internal(source)&&!cfg.internal(ipv4(dst)))hit('疑似大流量外泄',group,sum(group),'B')
    if(!group.some(r=>r.reason))hit('突发灌包',group)
    group.forEach((r,i)=>{
      if(cfg.white.includes(source))delete r.reason
      else if(cfg.black.includes(source))r.reason='黑名单'
      else if(cfg.deny.includes(r.proto))r.reason='协议过滤'
      else if(contains(r.payload,cfg.finger))r.reason='载荷指纹'
      else if(cfg.rate&&i>=cfg.rate)r.reason='速率限制'
    })
  }
  rows.forEach((r,i)=>{
    if(r.reason){
      matches[i]=r.reason
      state.reasons[r.reason]=(state.reasons[r.reason]||0)+1
    }
    r.action=!r.reason?'passed':cfg.manual&&state.pending<20000?'pending':'dropped'
    state[r.action]++
    if(r.action==='pending')decisions.push(r)
  })
  const stats={t:time.slice(-8),pps:rows.length,bps:sum(rows),cps:syns.size,proto,bad:Object.keys(matches).length}
  state.total+=rows.length;state.events+=alerts.length
  state.alerts=alerts.concat(state.alerts).slice(0,100)
  state.history=state.history.concat(stats).slice(-60)
  log.push({epoch:sec,stats,alerts,matches,passed:state.passed,dropped:state.dropped,pending:state.pending})
}
function tick(){
  processWindow(windows[cursor++])
  if(cursor===windows.length)state.status='已完成'
  else timer=setTimeout(tick,1000/cfg.speed)
  refresh()
}
async function act(action){
  $('msg').textContent=''
  if(action==='start'){
    if(state.pending||state.status==='运行中'||state.status==='加载中')return
    try{
      const c=settings(),file=$('file').files[0],local=val('source')==='upload'
      if(local&&(!file||file.size>16777216))throw Error('请选择 16 MiB 以内的 PCAP')
      state={status:'加载中'};data=null;refresh()
      let buf
      if(local)buf=await file.arrayBuffer()
      else{
        const res=await fetch('./demo.pcap')
        if(!res.ok)throw Error('演示文件加载失败，请刷新重试')
        buf=await res.arrayBuffer()
      }
      data=parse(buf);cfg=c;windows=data.groups;cursor=0;decisions=[];log=[]
      state={id:windows.length+' 秒',manual:c.manual,source:local?file.name:'demo.pcap',status:'运行中',
        passed:0,dropped:0,pending:0,total:0,events:0,history:[],alerts:[],reasons:{}}
      tick()
    }catch(e){$('msg').textContent=e.message;if(state.status==='加载中')state={};refresh()}
    return
  }
  if(action==='stop'){clearTimeout(timer);state.status='已停止'}
  else if(state.pending){
    const key=action==='pass'?'passed':'dropped'
    log.push({action:key,count:decisions.length,at:Date.now()/1000})
    for(const r of decisions)r.action=key
    state[key]+=decisions.length;decisions=[];state.pending=0
  }
  refresh()
}
function save(name){
  if(!data)return
  const key=name==='clean.pcap'?'passed':'dropped'
  const parts=name==='audit.jsonl'?log.map(x=>JSON.stringify(x)+'\n'):
    [data.buf.slice(0,24),...data.frames.filter(r=>r.action===key).map(r=>data.buf.slice(r.pos,r.end))]
  const a=document.createElement('a')
  a.download=name;a.href=URL.createObjectURL(new Blob(parts));a.click()
  setTimeout(()=>URL.revokeObjectURL(a.href),5000)
}
