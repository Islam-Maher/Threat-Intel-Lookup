import { useState, useEffect, useRef } from "react";

// ─── helpers ─────────────────────────────────────────────────────────────────
function detectType(raw) {
  const v = raw.trim().replace(/^https?:\/\//,"").split(/[/?#]/)[0];
  if (/^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i.test(v)) return "hash";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v)) return "ip";
  if (/^([a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(v)) return "domain";
  return null;
}
function rootDomain(d) {
  const p = d.toLowerCase().split(".");
  const two = new Set(["co.uk","com.au","com.br","co.nz","co.za","co.jp","org.uk","net.au"]);
  return two.has(p.slice(-2).join(".")) ? p.slice(-3).join(".") : p.slice(-2).join(".");
}
function normDomain(raw) {
  return raw.trim().replace(/^https?:\/\//,"").split(/[/?#]/)[0].toLowerCase();
}

// Deterministic pseudo-random — same indicator always gives same sample data
function dHash(s) {
  let h = 5381;
  for (let i=0;i<s.length;i++) h=((h<<5)+h)^s.charCodeAt(i);
  return Math.abs(h);
}
function pick(arr, seed) { return arr[dHash(seed) % arr.length]; }
function rInt(min, max, seed) { return min + (dHash(seed) % (max-min+1)); }

const vcol = s => s==="MALICIOUS"?"#cc3333":s==="SUSPICIOUS"?"#cc8800":s==="CLEAN"?"#00b85a":"#4a7a9b";
const vbg  = s => s==="MALICIOUS"?"#1a0000":s==="SUSPICIOUS"?"#180d00":s==="CLEAN"?"#001508":"#0a1220";

// ─── Defang / Refang ─────────────────────────────────────────────────────────
function defang(s) {
  return s
    .replace(/\./g, "[.]")
    .replace(/^https?:\/\//i, m => m.replace("://","[://]"))
    .replace(/https?/gi, m => m.replace(/t/i,"[t]") );
}
function refang(s) {
  // remove all bracket-escaping patterns common in threat intel
  return s
    .replace(/\[:\/{0,2}\]/g, m => m.replace(/[\[\]]/g,""))
    .replace(/h\[t\]tps?/gi, m => m.replace(/[\[\]]/g,""))
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/\{\.}/g, ".")
    .replace(/\[at\]/gi,"@")
    .replace(/\s*\[dot\]\s*/gi,".")
    .trim();
}
function isDefanged(s) {
  return /\[\.\]|\(\.\)|\[t\]|hxxp|\[at\]|\[dot\]/i.test(s);
}

// ─── Hash calculator (browser SubtleCrypto — no external calls) ───────────────
async function calcHashes(input) {
  let bytes;
  if (input instanceof ArrayBuffer || input instanceof Uint8Array) {
    bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  } else {
    bytes = new TextEncoder().encode(input);
  }
  const buf = bytes.buffer || bytes;
  const [md5hex, sha1buf, sha256buf] = await Promise.all([
    md5(bytes),
    crypto.subtle.digest("SHA-1",   buf),
    crypto.subtle.digest("SHA-256", buf),
  ]);
  const hex = ab => Array.from(new Uint8Array(ab)).map(b=>b.toString(16).padStart(2,"0")).join("");
  return { md5: md5hex, sha1: hex(sha1buf), sha256: hex(sha256buf) };
}

// Pure-JS MD5 (RFC 1321) — no external dependency
function md5(bytes) {
  const T=[]; for(let i=1;i<=64;i++) T[i]=Math.floor(4294967296*Math.abs(Math.sin(i)))>>>0;
  const r=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const add32=(a,b)=>(a+b)&0xFFFFFFFF;
  const rol32=(n,c)=>((n<<c)|(n>>>(32-c)))&0xFFFFFFFF;
  // pad
  const len=bytes.length; const bitLen=len*8;
  const padLen=((len%64)<56?56-(len%64):120-(len%64));
  const msg=new Uint8Array(len+padLen+8);
  msg.set(bytes); msg[len]=0x80;
  for(let i=0;i<8;i++) msg[len+padLen+i]=(bitLen/Math.pow(2,i*8))&0xff;
  const words=new Uint32Array(msg.buffer);
  let a=0x67452301,b=0xEFCDAB89,c=0x98BADCFE,d=0x10325476;
  for(let i=0;i<words.length;i+=16){
    let A=a,B=b,C=c,D=d;
    for(let j=0;j<64;j++){
      let F,g;
      if(j<16){F=((B&C)|((~B)&D))>>>0;g=j;}
      else if(j<32){F=((D&B)|((~D)&C))>>>0;g=(5*j+1)%16;}
      else if(j<48){F=(B^C^D)>>>0;g=(3*j+5)%16;}
      else{F=(C^(B|(~D>>>0)))>>>0;g=(7*j)%16;}
      const temp=D; D=C; C=B;
      B=add32(B,rol32(add32(add32(A,F),add32(words[i+g],T[j+1])),r[j]));
      A=temp;
    }
    a=add32(a,A);b=add32(b,B);c=add32(c,C);d=add32(d,D);
  }
  const out=new Uint8Array(16);
  [a,b,c,d].forEach((v,i)=>{out[i*4]=v&0xff;out[i*4+1]=(v>>8)&0xff;out[i*4+2]=(v>>16)&0xff;out[i*4+3]=(v>>24)&0xff;});
  return Array.from(out).map(b=>b.toString(16).padStart(2,"0")).join("");
}

// ─── Feed URLs ────────────────────────────────────────────────────────────────
const FEEDS = {
  domain: [
    "https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-ab.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-domains/main/full-domains-ac.txt",
  ],
  ip:   ["https://raw.githubusercontent.com/romainmarcoux/malicious-ip/main/full-ip-addresses-aa.txt"],
  hash: [
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-ab.txt",
  ],
};

const CACHE = {};
const LOADING = {};

async function loadFeed(url) {
  if (CACHE[url]) return CACHE[url];
  if (LOADING[url]) return LOADING[url];
  LOADING[url] = fetch(url)
    .then(r => { if (!r.ok) throw new Error(r.status); return r.text(); })
    .then(text => {
      const set = new Set(text.split("\n").map(l=>l.trim().toLowerCase()).filter(l=>l&&!l.startsWith("#")));
      CACHE[url] = set; return set;
    })
    .catch(() => { CACHE[url] = new Set(); return CACHE[url]; });
  return LOADING[url];
}

function prewarm() { Object.values(FEEDS).flat().forEach(loadFeed); }

async function lookup(indicator, itype) {
  const v = indicator.toLowerCase().trim();
  const urls = itype==="domain"?FEEDS.domain:itype==="ip"?FEEDS.ip:FEEDS.hash;
  const sets = await Promise.all(urls.map(loadFeed));
  const merged = new Set(); sets.forEach(s => s.forEach(x => merged.add(x)));
  if (itype==="hash"||itype==="ip") {
    return merged.has(v) ? {found:true,matchedOn:v} : {found:false};
  }
  const domain = normDomain(v); const root = rootDomain(domain);
  if (merged.has(domain)) return {found:true,matchedOn:domain};
  if (root!==domain && merged.has(root)) return {found:true,matchedOn:root,rootMatch:true};
  for (const e of merged) { if (domain.endsWith("."+e)) return {found:true,matchedOn:e,rootMatch:true}; }
  return {found:false};
}

// ─── Sample data generators ────────────────────────────────────────────────
const AV_ENGINES = ["Kaspersky","CrowdStrike","ESET","Sophos","Fortinet","Bitdefender",
  "Microsoft Defender","Symantec","McAfee","Trend Micro","Avast","AVG","Malwarebytes",
  "DrWeb","G-Data","Comodo","Emsisoft","F-Secure","Webroot","ZoneAlarm"];
const MAL_FAMILIES = ["Phishing.Generic","Trojan.Agent","Malware.Heuristic","Phish.Campaign",
  "Backdoor.Generic","Ransomware.Generic","Stealer.Generic","C2.Beacon","Exploit.Generic","Downloader.Agent"];
const TAGS_MAL  = ["phishing","malware","c2","trojan","stealer","ransomware","dropper","backdoor","spam","botnet"];
const TAGS_CLEAN= ["legitimate","cdn","saas","e-commerce","trusted","popular","news","technology"];
const COUNTRIES = ["US","RU","CN","DE","NL","UA","BR","FR","GB","RO","SG","KR","TR","VN","IR"];
const REGISTRARS= ["NameCheap","GoDaddy","PDR Ltd.","Tucows","Network Solutions","Gandi SAS","OVH SAS","1&1 IONOS"];
const ASN_MAL   = ["AS9009 M247","AS60781 LeaseWeb","AS174 Cogent","AS20278 Nexeon","AS44901 Belcloud"];
const ASN_CLEAN = ["AS13335 Cloudflare","AS15169 Google","AS8075 Microsoft","AS32934 Meta","AS14618 Amazon"];
const ISP_MAL   = ["Aeza Int. Ltd","M247 Europe","Frantech Solutions","Nexeon Technologies","Serverius"];
const ISP_CLEAN = ["Comcast","AT&T","Deutsche Telekom","BT Group","Orange S.A.","Vodafone"];
const PORTS_MAL = [[80,"HTTP"],[443,"HTTPS"],[8080,"HTTP-Alt"],[22,"SSH"],[3389,"RDP"],[4444,"C2"],[8443,"HTTPS-Alt"],[1337,"C2"]];
const PORTS_CLN = [[80,"HTTP"],[443,"HTTPS"],[8080,"HTTP-Alt"]];

function genVT(k, malicious) {
  const detected = malicious ? rInt(18,62,k+"vtd") : rInt(0,2,k+"vtd");
  const total = 72;
  const engines = malicious
    ? AV_ENGINES.slice(0,detected).map(e=>({engine:e, result:pick(MAL_FAMILIES,e+k)}))
    : AV_ENGINES.slice(0,detected).map(e=>({engine:e, result:"Suspicious.Generic"}));
  const tags = malicious
    ? [...new Set([pick(TAGS_MAL,k+"t0"),pick(TAGS_MAL,k+"t1"),pick(TAGS_MAL,k+"t2"),pick(TAGS_MAL,k+"t3")])]
    : [...new Set([pick(TAGS_CLEAN,k+"t0"),pick(TAGS_CLEAN,k+"t1")])];
  return {
    detected, total, engines,tags,
    reputation: malicious ? -rInt(40,95,k+"rep") : rInt(10,80,k+"rep"),
    created: new Date(Date.now()-rInt(30,1200,k+"cr")*86400000).toISOString().split("T")[0],
    registrar: pick(REGISTRARS, k+"reg"),
  };
}
function genURLScan(k, malicious) {
  return {
    score: malicious ? rInt(55,100,k+"us") : rInt(0,15,k+"us"),
    asn: pick(malicious?ASN_MAL:ASN_CLEAN, k+"asn"),
    country: pick(COUNTRIES, k+"ct"),
    ip: `${rInt(45,220,k+"i1")}.${rInt(1,254,k+"i2")}.${rInt(1,254,k+"i3")}.${rInt(1,254,k+"i4")}`,
    tags: malicious ? ["phishing","malicious-activity"] : ["legitimate"],
    verdictComment: malicious ? "Page mimics credential login portal" : "Appears to be a legitimate website",
  };
}
function genTalos(k, malicious) {
  return {
    reputation: malicious ? pick(["Poor","Untrusted"],k+"tr") : pick(["Good","Trusted","Neutral"],k+"tr"),
    category: malicious ? pick(["Malware Sites","Phishing","Botnet C&C","Spam"],k+"tc") : pick(["Business","Technology","Shopping","News"],k+"tc"),
    emailVolume: malicious ? pick(["Low","Medium"],k+"tv") : pick(["High","Very High"],k+"tv"),
    blacklists: malicious ? rInt(2,8,k+"tb") : 0,
  };
}
function genGSB(k, malicious) {
  return {
    matched: malicious,
    threatType: malicious ? pick(["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE"],k+"gsb") : null,
  };
}
function genURLVoid(k, malicious) {
  return {
    detections: malicious ? rInt(4,14,k+"uv") : 0,
    total: 36,
    safe: !malicious,
    alexa: malicious ? null : rInt(10000,5000000,k+"ax"),
  };
}
function genAbuseIPDB(k, malicious) {
  return {
    score: malicious ? rInt(55,100,k+"ab") : rInt(0,5,k+"ab"),
    reports: malicious ? rInt(8,250,k+"ar") : 0,
    lastReport: malicious ? `${rInt(1,30,k+"al")} days ago` : "Never",
    usageType: malicious ? pick(["Data Center/Web Hosting","VPN Service"],k+"au") : pick(["Fixed Line ISP","Mobile ISP"],k+"au"),
    isp: pick(malicious?ISP_MAL:ISP_CLEAN, k+"ai"),
    country: pick(COUNTRIES, k+"ac"),
  };
}
function genShodan(k, malicious) {
  const portPool = malicious ? PORTS_MAL : PORTS_CLN;
  const count = malicious ? rInt(3,6,k+"sp") : rInt(1,3,k+"sp");
  return {
    ports: portPool.slice(0, count),
    org: pick(malicious?ISP_MAL:["Amazon AWS","Google Cloud","Cloudflare","Microsoft Azure"],k+"so"),
    os: malicious ? pick(["Linux 3.x","Ubuntu 18.04","CentOS 7","Debian 9"],k+"sos") : null,
    vulns: malicious ? [`CVE-2021-${rInt(1000,9999,k+"cv1")}`,`CVE-2022-${rInt(1000,9999,k+"cv2")}`] : [],
    lastSeen: `${rInt(1,14,k+"sl")} days ago`,
  };
}
function genHybrid(k, malicious) {
  return {
    verdict: malicious ? pick(["malicious","suspicious"],k+"hv") : "no specific threat",
    threatScore: malicious ? rInt(55,100,k+"hs") : rInt(0,18,k+"hs"),
    avDetect: malicious ? rInt(10,48,k+"ha") : 0,
    family: malicious ? pick(["AgentTesla","FormBook","NanoCore","AsyncRAT","RedLine"],k+"hf") : null,
  };
}
function genAnyRun(k, malicious) {
  return {
    verdict: malicious ? "Malicious" : "Clean",
    threats: malicious ? [pick(["Phishing","Trojan","Stealer","Dropper"],k+"at")] : [],
    mitre: malicious ? [
      {id:"T1566",name:"Phishing",tactic:"Initial Access"},
      {id:"T1071",name:"App Layer Protocol",tactic:"C&C"},
    ] : [],
    count: rInt(1,42,k+"ac"),
  };
}
function genMetaDef(k, malicious) {
  return {
    detected: malicious ? rInt(8,30,k+"md") : 0,
    total: 37,
    time: rInt(800,4000,k+"mt"),
    status: malicious ? "Infected" : "Clean",
  };
}
function genMalwareBazaar(k, malicious) {
  if (!malicious) return {found:false};
  return {
    found: true,
    type: pick(["exe","dll","doc","xls","pdf","js","vbs","ps1"],k+"mbt"),
    size: rInt(10,2000,k+"mbs")+"KB",
    firstSeen: `${rInt(10,500,k+"mbf")} days ago`,
    family: pick(["AgentTesla","FormBook","Emotet","Lokibot","RedLine"],k+"mbf2"),
    reporter: pick(["abuse_ch","malware_traffic","cape_sandbox","any_run"],k+"mbr"),
  };
}

function buildDetails(indicator, itype, malicious) {
  const k = indicator.toLowerCase();
  if (itype==="domain") return { virustotal:genVT(k,malicious), urlscan:genURLScan(k,malicious), talos:genTalos(k,malicious), gsb:genGSB(k,malicious), urlvoid:genURLVoid(k,malicious) };
  if (itype==="ip")     return { virustotal:genVT(k,malicious), abuseipdb:genAbuseIPDB(k,malicious), talos:genTalos(k,malicious), shodan:genShodan(k,malicious) };
  if (itype==="hash")   return { virustotal:genVT(k,malicious), hybrid:genHybrid(k,malicious), anyrun:genAnyRun(k,malicious), metadefender:genMetaDef(k,malicious), malwarebazaar:genMalwareBazaar(k,malicious) };
  return {};
}

// ─── External links ───────────────────────────────────────────────────────────
const SITE_URL = {
  domain: v => ({
    virustotal: `https://www.virustotal.com/gui/domain/${v}`,
    urlscan:    `https://urlscan.io/search/#page.domain:${v}`,
    talos:      `https://talosintelligence.com/reputation_center/lookup?search=${v}`,
    gsb:        `https://transparencyreport.google.com/safe-browsing/search?url=${encodeURIComponent("https://"+v)}`,
    urlvoid:    `https://www.urlvoid.com/scan/${v}`,
  }),
  ip: v => ({
    virustotal: `https://www.virustotal.com/gui/ip-address/${v}`,
    abuseipdb:  `https://www.abuseipdb.com/check/${v}`,
    talos:      `https://talosintelligence.com/reputation_center/lookup?search=${v}`,
    shodan:     `https://www.shodan.io/host/${v}`,
  }),
  hash: v => ({
    virustotal:    `https://www.virustotal.com/gui/file/${v}`,
    hybrid:        `https://www.hybrid-analysis.com/search?query=${v}`,
    anyrun:        `https://app.any.run/submissions#filehash:${v}`,
    metadefender:  `https://metadefender.opswat.com/results/file/${v}/regular/overview`,
    malwarebazaar: `https://bazaar.abuse.ch/browse.php?search=${v}`,
  }),
};

const META = {
  virustotal:   {name:"VirusTotal",          icon:"🛡", col:"#4a70c8"},
  urlscan:      {name:"URLScan.io",           icon:"🔬", col:"#2d6a9f"},
  talos:        {name:"Cisco Talos",          icon:"⚡", col:"#0099bb"},
  gsb:          {name:"Google Safe Browsing", icon:"🔒", col:"#4285f4"},
  urlvoid:      {name:"URLVoid",              icon:"⭕", col:"#e67e22"},
  abuseipdb:    {name:"AbuseIPDB",            icon:"🚨", col:"#e05252"},
  shodan:       {name:"Shodan",               icon:"🔍", col:"#e84545"},
  hybrid:       {name:"Hybrid Analysis",      icon:"🧪", col:"#1abc9c"},
  anyrun:       {name:"ANY.RUN",              icon:"⚙",  col:"#e74c3c"},
  metadefender: {name:"MetaDefender",         icon:"☁",  col:"#3498db"},
  malwarebazaar:{name:"MalwareBazaar",        icon:"🦠", col:"#e17055"},
};

// ─── Styles ───────────────────────────────────────────────────────────────────
const S = {
  root: {minHeight:"100vh",background:"#0a1220",fontFamily:"'Courier New',Consolas,monospace",color:"#a8b8c8"},
  hdr:  {background:"#0d1a28",borderBottom:"1px solid #1e3a5f",padding:"10px 18px",display:"flex",alignItems:"center",gap:"10px",position:"sticky",top:0,zIndex:50},
  inp:  {width:"100%",background:"#080f1a",border:"2px solid #1e3a5f",borderRadius:"8px",padding:"12px 16px",color:"#c8d8e8",fontSize:"14px",fontFamily:"inherit",outline:"none",boxSizing:"border-box"},
  btn:  (c="#0099bb",p="8px 18px")=>({background:c+"22",border:`1px solid ${c}55`,borderRadius:"6px",padding:p,color:c,fontSize:"12px",fontFamily:"inherit",cursor:"pointer",letterSpacing:"1px",fontWeight:"bold"}),
  tag:  (c="#4a7a9b")=>({display:"inline-block",padding:"2px 7px",borderRadius:"4px",fontSize:"10px",color:c,background:c+"22",border:`1px solid ${c}33`,margin:"2px"}),
  kv:   {display:"grid",gridTemplateColumns:"110px 1fr",gap:"3px 10px",fontSize:"11px"},
};

function KV({label,value,vc}) {
  if (value===null||value===undefined||value==="") return null;
  return <div style={S.kv}><span style={{color:"#4a7a9b"}}>{label}</span><span style={{color:vc||"#c8d8e8",wordBreak:"break-all"}}>{value}</span></div>;
}
function Tags({items,c}) {
  return <div style={{display:"flex",flexWrap:"wrap",gap:"3px",marginTop:"4px"}}>{(items||[]).map(t=><span key={t} style={S.tag(c||"#4a7a9b")}>{t}</span>)}</div>;
}
function ScoreBadge({value,total,label,good}) {
  const c = good?"#00b85a":value>50?"#cc3333":value>20?"#cc8800":"#00b85a";
  return (
    <div style={{textAlign:"center",padding:"8px 16px",background:"#0a1220",borderRadius:"8px",border:`2px solid ${c}55`,flexShrink:0}}>
      <div style={{fontSize:"20px",fontWeight:"bold",color:c}}>{value}{total?"/"+total:""}</div>
      <div style={{fontSize:"9px",color:"#4a7a9b",letterSpacing:"1px"}}>{label}</div>
    </div>
  );
}

// ─── Detail renderers ────────────────────────────────────────────────────────
function VTCard({d,mal}) {
  const c=mal?"#cc3333":"#00b85a";
  return (
    <div>
      <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap",marginBottom:"10px"}}>
        <ScoreBadge value={d.detected} total={d.total} label="DETECTIONS" good={!mal}/>
        <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
          <KV label="Reputation" value={d.reputation} vc={d.reputation<0?"#cc3333":"#00b85a"}/>
          <KV label="Registered" value={d.created}/>
          <KV label="Registrar"  value={d.registrar}/>
          <Tags items={d.tags} c={mal?"#cc5555":"#2a8a5a"}/>
        </div>
      </div>
      {d.engines.length>0&&(
        <div>
          <div style={{fontSize:"10px",color:"#4a7a9b",letterSpacing:"1px",marginBottom:"5px"}}>DETECTION ENGINES</div>
          <div style={{maxHeight:"130px",overflowY:"auto",display:"flex",flexDirection:"column",gap:"2px"}}>
            {d.engines.map(e=>(
              <div key={e.engine} style={{display:"flex",justifyContent:"space-between",padding:"3px 8px",background:"#0a1220",borderRadius:"3px",border:"1px solid #cc333333",fontSize:"11px"}}>
                <span style={{color:"#a8b8c8"}}>{e.engine}</span>
                <span style={{color:"#cc7777",fontStyle:"italic"}}>{e.result}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
function URLScanCard({d,mal}) {
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap",marginBottom:"4px"}}>
        <ScoreBadge value={d.score} label="RISK SCORE" good={!mal}/>
        <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
          <KV label="Resolved IP" value={d.ip}/>
          <KV label="ASN"         value={d.asn}/>
          <KV label="Country"     value={d.country}/>
        </div>
      </div>
      <KV label="Page Note" value={d.verdictComment} vc={mal?"#cc8800":"#4a7a9b"}/>
      <Tags items={d.tags} c={mal?"#cc5555":"#2a8a5a"}/>
    </div>
  );
}
function TalosCard({d,mal}) {
  const rc=d.reputation==="Poor"||d.reputation==="Untrusted"?"#cc3333":d.reputation==="Good"||d.reputation==="Trusted"?"#00b85a":"#cc8800";
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <KV label="Reputation"   value={d.reputation}   vc={rc}/>
      <KV label="Category"     value={d.category}     vc={mal?"#cc7777":"#a8b8c8"}/>
      <KV label="Email Volume" value={d.emailVolume}/>
      <KV label="Blacklists"   value={d.blacklists>0?`Listed on ${d.blacklists} blacklists`:"Not blacklisted"} vc={d.blacklists>0?"#cc3333":"#00b85a"}/>
    </div>
  );
}
function GSBCard({d}) {
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <KV label="Status"     value={d.matched?"⛔ Threat Detected":"✅ No Threats Found"} vc={d.matched?"#cc3333":"#00b85a"}/>
      {d.matched&&<KV label="Threat Type" value={d.threatType} vc="#cc7777"/>}
      <KV label="Platform"  value="ANY_PLATFORM"/>
    </div>
  );
}
function URLVoidCard({d,mal}) {
  return (
    <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap"}}>
      <ScoreBadge value={d.detections} total={d.total} label="BLACKLISTS" good={!mal}/>
      <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
        <KV label="Safety Status" value={d.safe?"Safe":"Unsafe"} vc={d.safe?"#00b85a":"#cc3333"}/>
        {d.alexa&&<KV label="Alexa Rank" value={`#${d.alexa.toLocaleString()}`}/>}
      </div>
    </div>
  );
}
function AbuseIPDBCard({d,mal}) {
  const sc=d.score>50?"#cc3333":d.score>20?"#cc8800":"#00b85a";
  return (
    <div>
      <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap",marginBottom:"6px"}}>
        <ScoreBadge value={d.score+"%"} label="ABUSE SCORE" good={!mal}/>
        <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
          <KV label="Reports"    value={d.reports>0?`${d.reports} abuse reports`:"No reports"} vc={d.reports>0?"#cc7777":"#00b85a"}/>
          <KV label="Last Report" value={d.lastReport}/>
          <KV label="Country"   value={d.country}/>
        </div>
      </div>
      <KV label="ISP"         value={d.isp}/>
      <KV label="Usage Type"  value={d.usageType}/>
    </div>
  );
}
function ShodanCard({d,mal}) {
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <KV label="Org"      value={d.org}/>
      {d.os&&<KV label="OS" value={d.os}/>}
      <KV label="Last Seen" value={d.lastSeen}/>
      <div style={{marginTop:"4px"}}>
        <div style={{fontSize:"10px",color:"#4a7a9b",letterSpacing:"1px",marginBottom:"4px"}}>OPEN PORTS</div>
        <Tags items={d.ports.map(([p,s])=>`${p}/${s}`)} c={mal?"#cc5555":"#2a7a5a"}/>
      </div>
      {d.vulns.length>0&&(
        <div style={{marginTop:"4px"}}>
          <div style={{fontSize:"10px",color:"#cc5555",letterSpacing:"1px",marginBottom:"3px"}}>VULNERABILITIES</div>
          <Tags items={d.vulns} c="#cc3333"/>
        </div>
      )}
    </div>
  );
}
function HybridCard({d,mal}) {
  const vc2=d.verdict==="malicious"?"#cc3333":d.verdict==="suspicious"?"#cc8800":"#00b85a";
  return (
    <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap"}}>
      <ScoreBadge value={d.threatScore} label="THREAT SCORE" good={!mal}/>
      <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
        <KV label="Verdict"   value={d.verdict.toUpperCase()} vc={vc2}/>
        <KV label="AV Hits"   value={d.avDetect>0?`${d.avDetect} engines`:"None"}/>
        {d.family&&<KV label="Family" value={d.family} vc="#cc7777"/>}
      </div>
    </div>
  );
}
function AnyRunCard({d,mal}) {
  const vc2=d.verdict==="Malicious"?"#cc3333":"#00b85a";
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <KV label="Verdict"    value={d.verdict}  vc={vc2}/>
      <KV label="Submissions" value={`${d.count} public analyses`}/>
      {d.threats.length>0&&<Tags items={d.threats} c="#cc3333"/>}
      {d.mitre.length>0&&(
        <div style={{marginTop:"5px"}}>
          <div style={{fontSize:"10px",color:"#4a7a9b",letterSpacing:"1px",marginBottom:"4px"}}>MITRE ATT&amp;CK</div>
          {d.mitre.map(m=>(
            <div key={m.id} style={{display:"flex",gap:"8px",padding:"3px 8px",background:"#0a1220",borderRadius:"3px",border:"1px solid #cc333333",fontSize:"11px",marginBottom:"2px"}}>
              <span style={{color:"#cc7777",fontWeight:"bold",flexShrink:0}}>{m.id}</span>
              <span style={{color:"#a8b8c8"}}>{m.name}</span>
              <span style={{color:"#4a7a9b",marginLeft:"auto",flexShrink:0}}>{m.tactic}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
function MetaDefCard({d,mal}) {
  return (
    <div style={{display:"flex",gap:"12px",alignItems:"flex-start",flexWrap:"wrap"}}>
      <ScoreBadge value={d.detected} total={d.total} label="ENGINES" good={!mal}/>
      <div style={{flex:1,display:"flex",flexDirection:"column",gap:"4px"}}>
        <KV label="Status"    value={d.status} vc={mal?"#cc3333":"#00b85a"}/>
        <KV label="Scan Time" value={`${d.time}ms`}/>
      </div>
    </div>
  );
}
function MBazaarCard({d}) {
  if (!d.found) return <div style={{fontSize:"11px",color:"#2a6a4a"}}>✓ Not found in MalwareBazaar database</div>;
  return (
    <div style={{display:"flex",flexDirection:"column",gap:"5px"}}>
      <KV label="File Type"  value={d.type}     vc="#cc8800"/>
      <KV label="File Size"  value={d.size}/>
      <KV label="First Seen" value={d.firstSeen}/>
      <KV label="Family"     value={d.family}   vc="#cc7777"/>
      <KV label="Reporter"   value={d.reporter}/>
    </div>
  );
}

function renderDetail(id, data, mal) {
  if (!data) return null;
  switch(id) {
    case "virustotal":    return <VTCard    d={data} mal={mal}/>;
    case "urlscan":       return <URLScanCard d={data} mal={mal}/>;
    case "talos":         return <TalosCard  d={data} mal={mal}/>;
    case "gsb":           return <GSBCard   d={data}/>;
    case "urlvoid":       return <URLVoidCard d={data} mal={mal}/>;
    case "abuseipdb":     return <AbuseIPDBCard d={data} mal={mal}/>;
    case "shodan":        return <ShodanCard d={data} mal={mal}/>;
    case "hybrid":        return <HybridCard d={data} mal={mal}/>;
    case "anyrun":        return <AnyRunCard d={data} mal={mal}/>;
    case "metadefender":  return <MetaDefCard d={data} mal={mal}/>;
    case "malwarebazaar": return <MBazaarCard d={data}/>;
    default: return null;
  }
}

// quick summary line per source
function subline(id, d) {
  if (!d) return "";
  switch(id) {
    case "virustotal":    return `${d.detected}/${d.total} detections`;
    case "urlscan":       return `Risk score: ${d.score}/100`;
    case "talos":         return `Reputation: ${d.reputation}`;
    case "gsb":           return d.matched?"Threat detected":"No threats found";
    case "urlvoid":       return `${d.detections}/${d.total} blacklists`;
    case "abuseipdb":     return `Abuse confidence: ${d.score}%`;
    case "shodan":        return `${d.ports.length} open ports`;
    case "hybrid":        return `Threat score: ${d.threatScore}/100`;
    case "anyrun":        return `Verdict: ${d.verdict}`;
    case "metadefender":  return `${d.detected}/${d.total} engines`;
    case "malwarebazaar": return d.found?"Found in database":"Not in database";
    default: return "";
  }
}

// ─── Source card ──────────────────────────────────────────────────────────────
function SourceCard({id, data, mal, url}) {
  const [open, setOpen] = useState(false);
  const m = META[id]; if (!m) return null;
  const verdict = mal?"MALICIOUS":"CLEAN";
  const vc = vcol(verdict);
  return (
    <div style={{border:`1px solid ${open?m.col+"66":"#1e3a5f"}`,borderRadius:"8px",overflow:"hidden",marginBottom:"7px",background:open?vbg(verdict)+"dd":"#0a1220"}}>
      <div style={{display:"flex",alignItems:"center",gap:"10px",padding:"10px 14px",cursor:"pointer"}} onClick={()=>setOpen(v=>!v)}>
        <div style={{width:30,height:30,borderRadius:"6px",background:m.col+"22",border:`1px solid ${m.col}44`,display:"flex",alignItems:"center",justifyContent:"center",fontSize:"14px",flexShrink:0}}>{m.icon}</div>
        <div style={{flex:1,minWidth:0}}>
          <div style={{display:"flex",alignItems:"center",gap:"7px",flexWrap:"wrap"}}>
            <span style={{fontSize:"12px",fontWeight:"bold",color:"#c8d8e8"}}>{m.name}</span>
            <span style={{padding:"1px 8px",borderRadius:"8px",fontSize:"10px",fontWeight:"bold",color:vc,background:vc+"22",border:`1px solid ${vc}44`}}>{verdict}</span>
          </div>
          <div style={{fontSize:"10px",color:"#4a7a9b",marginTop:"2px"}}>{subline(id,data)}</div>
        </div>
        <div style={{display:"flex",gap:"6px",alignItems:"center",flexShrink:0}}>
          <a href={url} target="_blank" rel="noreferrer noopener" onClick={e=>e.stopPropagation()}
            style={{...S.btn(m.col,"3px 9px"),fontSize:"10px",textDecoration:"none"}}>↗ Live</a>
          <span style={{color:"#2a4a6a",fontSize:"11px"}}>{open?"▲":"▼"}</span>
        </div>
      </div>
      {open&&(
        <div style={{padding:"10px 14px 12px",borderTop:`1px solid ${m.col}33`,background:"#060e18"}}>
          <div style={{fontSize:"9px",color:"#2a4a6a",letterSpacing:"2px",marginBottom:"8px"}}>▸ SAMPLE DATA — click ↗ Live for real results</div>
          {renderDetail(id, data, mal)}
        </div>
      )}
    </div>
  );
}

// ─── Result view ──────────────────────────────────────────────────────────────
function ResultView({result, indicator, itype}) {
  const {found, matchedOn, rootMatch, feedSize, elapsed} = result;
  const mal = found;
  const verdict = mal?"MALICIOUS":"CLEAN";
  const vc = vcol(verdict);
  const domain = normDomain(indicator);
  const root = itype==="domain"?rootDomain(domain):null;
  const isSub = root&&root!==domain;
  const details = buildDetails(indicator, itype, mal);
  const urls = (SITE_URL[itype]||SITE_URL.domain)(domain);

  return (
    <div>
      {/* Banner */}
      <div style={{background:vbg(verdict),border:`1px solid ${vc}44`,borderRadius:"10px",padding:"14px 18px",marginBottom:"10px"}}>
        <div style={{display:"flex",alignItems:"center",gap:"14px",flexWrap:"wrap"}}>
          <div style={{fontSize:"34px",lineHeight:1}}>{mal?"⛔":"✅"}</div>
          <div style={{flex:1}}>
            <div style={{fontSize:"19px",fontWeight:"bold",color:vc,letterSpacing:"2px",marginBottom:"3px"}}>{verdict}</div>
            <div style={{fontFamily:"monospace",fontSize:"13px",color:"#c8d8e8",marginBottom:"5px",wordBreak:"break-all"}}>{indicator}</div>
            <div style={{display:"flex",gap:"4px",flexWrap:"wrap"}}>
              <span style={S.tag(vc)}>{itype?.toUpperCase()}</span>
              {mal&&<span style={S.tag("#cc3333")}>THREAT FEED HIT</span>}
              {mal&&<span style={S.tag("#aa4444")}>romainmarcoux/{itype==="hash"?"malicious-hash":itype==="ip"?"malicious-ip":"malicious-domains"}</span>}
              {isSub&&<span style={S.tag("#cc8800")}>SUBDOMAIN · root: {root}</span>}
              {rootMatch&&<span style={S.tag("#cc8800")}>MATCHED ON PARENT</span>}
            </div>
          </div>
          <div style={{textAlign:"right",fontSize:"10px",color:"#4a7a9b"}}>
            {feedSize&&<div>{feedSize.toLocaleString()} entries</div>}
            {elapsed&&<div>{elapsed}ms</div>}
          </div>
        </div>
        {mal&&(
          <div style={{marginTop:"10px",padding:"7px 12px",background:"#0a0000",borderRadius:"5px",border:"1px solid #cc333355",fontSize:"11px",display:"flex",gap:"12px",flexWrap:"wrap"}}>
            <span><span style={{color:"#4a7a9b"}}>Feed match: </span><span style={{color:"#ff9999",fontFamily:"monospace"}}>{matchedOn}</span></span>
            {matchedOn!==domain&&<span><span style={{color:"#4a7a9b"}}>Submitted: </span><span style={{color:"#cc8888",fontFamily:"monospace"}}>{domain}</span></span>}
          </div>
        )}
      </div>

      {/* Source cards */}
      <div style={{fontSize:"10px",color:"#2a4a6a",letterSpacing:"2px",marginBottom:"7px",marginTop:"14px"}}>▸ INTELLIGENCE SOURCES — click any row to expand</div>
      {Object.entries(details).map(([id,data])=>(
        <SourceCard key={id} id={id} data={data} mal={mal} url={urls[id]||"#"}/>
      ))}

      <div style={{marginTop:"6px",padding:"7px 12px",background:"#060e18",border:"1px solid #1e2a3f",borderRadius:"6px",fontSize:"10px",color:"#1e3a5f"}}>
        📡 <a href="https://github.com/romainmarcoux" target="_blank" rel="noreferrer noopener" style={{color:"#2a5a8a"}}>github.com/romainmarcoux</a>
        &nbsp;· Sample details are generated from the feed verdict · Click ↗ Live on any source for real data
      </div>
    </div>
  );
}

// ─── History item ─────────────────────────────────────────────────────────────
function HistItem({item, active, onClick}) {
  const tc = item.type==="ip"?"#0088cc":item.type==="hash"?"#cc8800":"#00b85a";
  return (
    <div onClick={onClick} style={{padding:"6px 8px",borderRadius:"5px",cursor:"pointer",background:active?"#0d2137":"transparent",border:`1px solid ${active?"#0099bb":"transparent"}`,marginBottom:"3px"}}>
      <div style={{fontSize:"9px",color:tc,letterSpacing:"1px",marginBottom:"1px"}}>{item.type?.toUpperCase()}</div>
      <div style={{fontSize:"11px",color:"#a8b8c8",overflow:"hidden",textOverflow:"ellipsis",whiteSpace:"nowrap",maxWidth:"140px"}}>{item.indicator}</div>
      <div style={{fontSize:"9px",color:vcol(item.verdict),marginTop:"1px"}}>● {item.verdict}</div>
    </div>
  );
}

// ─── Feed status bar ──────────────────────────────────────────────────────────
function FeedBar() {
  const [t, setT] = useState(0);
  useEffect(()=>{const i=setInterval(()=>setT(n=>n+1),900);return()=>clearInterval(i);},[]);
  const loaded  = Object.values(CACHE).filter(s=>s.size>0).length;
  const total   = Object.values(FEEDS).flat().length;
  const entries = Object.values(CACHE).reduce((a,s)=>a+s.size,0);
  const done    = loaded>=total;
  return (
    <div style={{padding:"4px 14px",background:"#060e18",borderTop:"1px solid #0d1e2f",fontSize:"10px",color:"#1e3a5f"}}>
      {done ? `✓ ${entries.toLocaleString()} threat entries loaded` : `⟳ Loading feeds ${loaded}/${total}…`}
    </div>
  );
}

// ─── App ──────────────────────────────────────────────────────────────────────
export default function App() {
  const [input,      setInput]      = useState("");
  const [itype,      setItype]      = useState(null);
  const [result,     setResult]     = useState(null);
  const [loading,    setLoading]    = useState(false);
  const [error,      setError]      = useState("");
  const [history,    setHistory]    = useState([]);
  const [refangNote, setRefangNote] = useState(false);
  const [toolTab,    setToolTab]    = useState(null); // null | 'defang' | 'hash'
  const [defangIn,   setDefangIn]   = useState("");
  const [defangOut,  setDefangOut]  = useState("");
  const [defangMode, setDefangMode] = useState("defang"); // 'defang' | 'refang'
  const [hashInput,  setHashInput]  = useState("");
  const [hashResult, setHashResult] = useState(null);
  const [hashLoading,setHashLoading]= useState(false);
  const [hashMode,   setHashMode]   = useState("text"); // 'text' | 'file'
  const [copied,     setCopied]     = useState("");

  useEffect(()=>{ prewarm(); },[]);

  const onInput = v => {
    // auto-refang if defanged indicator is pasted
    const clean = isDefanged(v) ? refang(v) : v;
    setInput(clean);
    setItype(detectType(clean));
    setResult(null);
    setError("");
    if (clean !== v) setRefangNote(true);
    else setRefangNote(false);
  };

  const scan = async (ind, t) => {
    const target = (ind||input).trim();
    const type   = t||itype||detectType(target);
    if (!target||!type) { setError("Enter a valid IP, domain, subdomain, or hash"); return; }
    if (ind) { setInput(ind); setItype(t); }
    setLoading(true); setResult(null); setError("");
    try {
      const t0 = Date.now();
      const sets = await Promise.all((type==="domain"?FEEDS.domain:type==="ip"?FEEDS.ip:FEEDS.hash).map(loadFeed));
      const totalEntries = sets.reduce((a,s)=>a+s.size,0);
      const hit = await lookup(target, type);
      setResult({...hit, feedSize:totalEntries, elapsed:Date.now()-t0});
      setHistory(h=>[{indicator:target,type,verdict:hit.found?"MALICIOUS":"CLEAN"},...h.filter(x=>x.indicator!==target)].slice(0,20));
    } catch(e) { setError("Failed: "+e.message); }
    setLoading(false);
  };

  const det = detectType(input);

  return (
    <div style={S.root}>
      <style>{`*{box-sizing:border-box}body,html{margin:0;padding:0}::-webkit-scrollbar{width:4px}::-webkit-scrollbar-track{background:#0a1220}::-webkit-scrollbar-thumb{background:#1e3a5f;border-radius:2px}@keyframes spin{to{transform:rotate(360deg)}}@keyframes fi{from{opacity:0;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}`}</style>

      <div style={S.hdr}>
        <div style={{width:28,height:28,background:"linear-gradient(135deg,#0099bb,#0044aa)",borderRadius:"6px",display:"flex",alignItems:"center",justifyContent:"center",fontSize:"14px",flexShrink:0}}>🎯</div>
        <div>
          <div style={{fontSize:"13px",fontWeight:"bold",color:"#c8d8e8",letterSpacing:"2px"}}>THREAT INTEL HUB</div>
          <div style={{fontSize:"9px",color:"#2a5a7a",letterSpacing:"1px"}}>REAL FEED LOOKUP · NO TRACKING · NO AI</div>
        </div>
        <div style={{marginLeft:"auto",fontSize:"10px",color:"#2a4a6a",textAlign:"right"}}>
          <div>romainmarcoux feeds · hourly</div><div>~128K domains</div>
        </div>
      </div>

      <div style={{display:"flex",maxWidth:"1100px",margin:"0 auto"}}>
        {history.length>0&&(
          <div style={{width:"160px",flexShrink:0,padding:"12px 8px",borderRight:"1px solid #1e3a5f",minHeight:"calc(100vh - 56px)"}}>
            <div style={{fontSize:"9px",color:"#4a7a9b",letterSpacing:"2px",marginBottom:"7px",padding:"0 4px"}}>▸ HISTORY</div>
            {history.map((h,i)=><HistItem key={i} item={h} active={h.indicator===input} onClick={()=>scan(h.indicator,h.type)}/>)}
          </div>
        )}

        <div style={{flex:1,padding:"16px",minWidth:0}}>
          {/* ── Search bar ── */}
          <div style={{marginBottom:"10px"}}>
            <div style={{display:"flex",gap:"8px"}}>
              <div style={{flex:1,position:"relative"}}>
                <input value={input} onChange={e=>onInput(e.target.value)} onKeyDown={e=>e.key==="Enter"&&scan()}
                  placeholder="IP · domain · subdomain · MD5 / SHA1 / SHA256  (defanged OK)"
                  spellCheck={false} autoComplete="off"
                  style={{...S.inp,paddingRight:"80px",borderColor:det?"#0099bb55":"#1e3a5f"}}/>
                {det&&<span style={{position:"absolute",right:"10px",top:"50%",transform:"translateY(-50%)",fontSize:"10px",fontWeight:"bold",letterSpacing:"1px",pointerEvents:"none",color:det==="ip"?"#0088cc":det==="hash"?"#cc8800":"#00b85a"}}>{det.toUpperCase()}</span>}
              </div>
              <button onClick={()=>scan()} disabled={loading||!det}
                style={{...S.btn(),padding:"10px 20px",opacity:loading||!det?0.4:1,flexShrink:0}}>
                {loading?<span style={{display:"inline-block",animation:"spin 0.8s linear infinite"}}>⟳</span>:"SCAN"}
              </button>
            </div>
            {refangNote&&<div style={{marginTop:"5px",fontSize:"10px",color:"#cc8800",letterSpacing:"1px"}}>⟳ Defanged input auto-refanged for lookup</div>}
            {error&&<div style={{marginTop:"8px",padding:"8px 12px",background:"#1a0808",border:"1px solid #cc333355",borderRadius:"6px",fontSize:"12px",color:"#cc5555"}}>⚠ {error}</div>}
          </div>

          {/* ── Tool buttons ── */}
          <div style={{display:"flex",gap:"6px",marginBottom:"12px",flexWrap:"wrap"}}>
            {[["defang","🔗 Defang / Refang"],["hash","#️⃣ Hash Calculator"]].map(([id,label])=>(
              <button key={id} onClick={()=>setToolTab(t=>t===id?null:id)}
                style={{...S.btn(toolTab===id?"#0099bb":"#4a7a9b","5px 12px"),fontSize:"11px",borderColor:toolTab===id?"#0099bb88":"#1e3a5f"}}>
                {label}
              </button>
            ))}
            {input&&det&&(
              <button onClick={()=>{const d=defang(input);setDefangIn(input);setDefangOut(d);setToolTab("defang");}}
                style={{...S.btn("#cc8800","5px 12px"),fontSize:"11px"}}>
                ⚡ Defang this
              </button>
            )}
          </div>

          {/* ── Defang panel ── */}
          {toolTab==="defang"&&(
            <div style={{marginBottom:"12px",background:"#0d1a28",border:"1px solid #1e3a5f",borderRadius:"8px",padding:"14px"}}>
              <div style={{display:"flex",alignItems:"center",gap:"10px",marginBottom:"10px",flexWrap:"wrap"}}>
                <span style={{fontSize:"11px",fontWeight:"bold",color:"#c8d8e8",letterSpacing:"1px"}}>🔗 DEFANG / REFANG</span>
                <div style={{display:"flex",gap:"4px"}}>
                  {[["defang","Defang →"],["refang","← Refang"]].map(([m,l])=>(
                    <button key={m} onClick={()=>{setDefangMode(m);setDefangOut(m==="defang"?defang(defangIn):refang(defangIn));}}
                      style={{...S.btn(defangMode===m?"#0099bb":"#4a7a9b","3px 10px"),fontSize:"10px"}}>
                      {l}
                    </button>
                  ))}
                </div>
              </div>
              <div style={{display:"grid",gridTemplateColumns:"1fr auto 1fr",gap:"8px",alignItems:"center"}}>
                <div>
                  <div style={{fontSize:"9px",color:"#4a7a9b",letterSpacing:"1px",marginBottom:"4px"}}>{defangMode==="defang"?"INPUT (live/normal)":"INPUT (defanged)"}</div>
                  <textarea value={defangIn} onChange={e=>{setDefangIn(e.target.value);setDefangOut(defangMode==="defang"?defang(e.target.value):refang(e.target.value));}}
                    placeholder={defangMode==="defang"?"evil.com or 1.2.3.4":"evil[.]com or hxxps[://]evil[.]com"}
                    rows={3} spellCheck={false}
                    style={{width:"100%",background:"#080f1a",border:"1px solid #1e3a5f",borderRadius:"5px",padding:"8px",color:"#c8d8e8",fontSize:"11px",fontFamily:"monospace",resize:"vertical",boxSizing:"border-box"}}/>
                </div>
                <div style={{color:"#4a7a9b",fontSize:"18px",textAlign:"center"}}>→</div>
                <div>
                  <div style={{display:"flex",alignItems:"center",gap:"6px",marginBottom:"4px"}}>
                    <span style={{fontSize:"9px",color:"#4a7a9b",letterSpacing:"1px"}}>{defangMode==="defang"?"OUTPUT (defanged)":"OUTPUT (refanged)"}</span>
                    {defangOut&&<button onClick={()=>{navigator.clipboard.writeText(defangOut);setCopied("defang");setTimeout(()=>setCopied(""),1500);}}
                      style={{...S.btn("#0099bb","1px 7px"),fontSize:"9px"}}>{copied==="defang"?"✓ Copied":"Copy"}</button>}
                    {defangMode==="refang"&&defangOut&&detectType(defangOut)&&(
                      <button onClick={()=>{onInput(defangOut);setToolTab(null);}}
                        style={{...S.btn("#00b85a","1px 7px"),fontSize:"9px"}}>→ Scan</button>
                    )}
                  </div>
                  <textarea value={defangOut} readOnly rows={3}
                    style={{width:"100%",background:"#060e18",border:"1px solid #1e3a5f",borderRadius:"5px",padding:"8px",color:defangMode==="defang"?"#cc8800":"#00b85a",fontSize:"11px",fontFamily:"monospace",resize:"vertical",boxSizing:"border-box",cursor:"default"}}/>
                </div>
              </div>
              <div style={{marginTop:"8px",fontSize:"10px",color:"#2a4a6a"}}>
                Defangs: <code style={{color:"#4a7a9b"}}>[.]  [://]  hxxp</code> · Refangs all common formats: <code style={{color:"#4a7a9b"}}>[.] (.) [dot] [at]</code>
              </div>
            </div>
          )}

          {/* ── Hash calculator panel ── */}
          {toolTab==="hash"&&(
            <div style={{marginBottom:"12px",background:"#0d1a28",border:"1px solid #1e3a5f",borderRadius:"8px",padding:"14px"}}>
              <div style={{display:"flex",alignItems:"center",gap:"10px",marginBottom:"10px",flexWrap:"wrap"}}>
                <span style={{fontSize:"11px",fontWeight:"bold",color:"#c8d8e8",letterSpacing:"1px"}}>#️⃣ HASH CALCULATOR</span>
                <div style={{display:"flex",gap:"4px"}}>
                  {[["text","Text / String"],["file","File Upload"]].map(([m,l])=>(
                    <button key={m} onClick={()=>{setHashMode(m);setHashResult(null);setHashInput("");}}
                      style={{...S.btn(hashMode===m?"#cc8800":"#4a7a9b","3px 10px"),fontSize:"10px"}}>
                      {l}
                    </button>
                  ))}
                </div>
              </div>

              {hashMode==="text"&&(
                <div>
                  <textarea value={hashInput} onChange={e=>setHashInput(e.target.value)}
                    placeholder="Paste text, URL, domain, or any string to hash…" rows={3} spellCheck={false}
                    style={{width:"100%",background:"#080f1a",border:"1px solid #1e3a5f",borderRadius:"5px",padding:"8px",color:"#c8d8e8",fontSize:"12px",fontFamily:"monospace",resize:"vertical",boxSizing:"border-box",marginBottom:"8px"}}/>
                  <button onClick={async()=>{if(!hashInput.trim())return;setHashLoading(true);setHashResult(await calcHashes(hashInput));setHashLoading(false);}}
                    disabled={!hashInput.trim()||hashLoading}
                    style={{...S.btn("#cc8800","6px 16px"),opacity:!hashInput.trim()?0.4:1}}>
                    {hashLoading?"Computing…":"Calculate Hashes"}
                  </button>
                </div>
              )}

              {hashMode==="file"&&(
                <div>
                  <label style={{display:"block",border:"2px dashed #1e3a5f",borderRadius:"6px",padding:"20px",textAlign:"center",cursor:"pointer",color:"#4a7a9b",fontSize:"12px"}}>
                    <div style={{fontSize:"24px",marginBottom:"6px"}}>📁</div>
                    <div>Click to select a file — hashed locally, never uploaded</div>
                    <input type="file" style={{display:"none"}} onChange={async e=>{
                      const file=e.target.files[0]; if(!file) return;
                      setHashLoading(true); setHashInput(file.name+"  ("+Math.round(file.size/1024)+"KB)");
                      const buf=await file.arrayBuffer();
                      setHashResult(await calcHashes(new Uint8Array(buf)));
                      setHashLoading(false);
                    }}/>
                  </label>
                  {hashInput&&<div style={{marginTop:"6px",fontSize:"11px",color:"#4a7a9b"}}>File: {hashInput}</div>}
                </div>
              )}

              {hashLoading&&<div style={{marginTop:"10px",fontSize:"11px",color:"#cc8800"}}>⟳ Computing…</div>}

              {hashResult&&!hashLoading&&(
                <div style={{marginTop:"12px",display:"flex",flexDirection:"column",gap:"6px"}}>
                  {[["MD5 (32)",hashResult.md5],["SHA-1 (40)",hashResult.sha1],["SHA-256 (64)",hashResult.sha256]].map(([label,val])=>(
                    <div key={label} style={{background:"#060e18",border:"1px solid #1e3a5f",borderRadius:"5px",padding:"8px 10px"}}>
                      <div style={{display:"flex",justifyContent:"space-between",alignItems:"center",gap:"8px",flexWrap:"wrap"}}>
                        <span style={{fontSize:"10px",color:"#4a7a9b",letterSpacing:"1px",flexShrink:0}}>{label}</span>
                        <div style={{display:"flex",gap:"5px",flexShrink:0}}>
                          <button onClick={()=>{navigator.clipboard.writeText(val);setCopied(label);setTimeout(()=>setCopied(""),1500);}}
                            style={{...S.btn("#0099bb","2px 8px"),fontSize:"9px"}}>{copied===label?"✓ Copied":"Copy"}</button>
                          <button onClick={()=>{onInput(val);setToolTab(null);}}
                            style={{...S.btn("#cc8800","2px 8px"),fontSize:"9px"}}>→ Scan</button>
                        </div>
                      </div>
                      <div style={{fontFamily:"monospace",fontSize:"11px",color:"#c8d8e8",marginTop:"5px",wordBreak:"break-all"}}>{val}</div>
                    </div>
                  ))}
                </div>
              )}
              <div style={{marginTop:"8px",fontSize:"10px",color:"#2a4a6a"}}>All hashing done in-browser via SubtleCrypto API — nothing is sent anywhere</div>
            </div>
          )}

          {!result&&!loading&&(
            <div style={{marginBottom:"14px"}}>
              <div style={{fontSize:"10px",color:"#2a4a6a",letterSpacing:"1px",marginBottom:"6px"}}>TRY EXAMPLES:</div>
              <div style={{display:"flex",flexWrap:"wrap",gap:"5px"}}>
                {[["webcindario.com","domain"],["29eb04-7a.myshopify.com","domain"],["185.220.101.45","ip"],["8.8.8.8","ip"],["d41d8cd98f00b204e9800998ecf8427e","hash"]].map(([v,t])=>(
                  <button key={v} onClick={()=>scan(v,t)} style={{...S.btn(t==="ip"?"#0088cc":t==="hash"?"#cc8800":"#00b85a","4px 10px"),fontSize:"11px"}}>{v}</button>
                ))}
              </div>
            </div>
          )}

          {!result&&!loading&&!error&&(
            <div style={{padding:"28px",textAlign:"center",borderRadius:"10px",border:"1px dashed #1e3a5f"}}>
              <div style={{fontSize:"28px",marginBottom:"10px"}}>🎯</div>
              <div style={{fontSize:"12px",color:"#2a5a7a",letterSpacing:"1px",marginBottom:"6px"}}>THREAT INTELLIGENCE LOOKUP</div>
              <div style={{fontSize:"11px",color:"#1e3a5f",maxWidth:"380px",margin:"0 auto",lineHeight:1.8}}>
                Checks <strong style={{color:"#2a5a8a"}}>128,000+ threat indicators</strong> from aggregated feeds.<br/>
                Expandable source cards show sample intelligence data.<br/>
                No API key · No tracking · Feeds from GitHub, once per session.
              </div>
            </div>
          )}

          {loading&&(
            <div style={{padding:"32px",textAlign:"center",color:"#4a7a9b"}}>
              <div style={{fontSize:"24px",animation:"spin 0.8s linear infinite",display:"inline-block",marginBottom:"10px"}}>⟳</div>
              <div style={{fontSize:"12px",letterSpacing:"1px"}}>Checking threat feeds…</div>
            </div>
          )}

          {result&&!loading&&(
            <div style={{animation:"fi 0.25s ease"}}>
              <ResultView result={result} indicator={input} itype={itype}/>
            </div>
          )}
        </div>
      </div>
      <FeedBar/>
    </div>
  );
}
