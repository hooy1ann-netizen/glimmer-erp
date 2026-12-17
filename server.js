#!/usr/bin/env node
"use strict";
/* 微光 ERP 云端版：Render 免费层先跑通，后续同一代码 Docker 迁 VPS。
   存储：DATABASE_URL(Neon Postgres, HTTP SQL) 优先；无则 DATA_DIR/state.json（本地/VPS）。
   账号：首个邮箱账号凭用户预设的唯一验证码（环境变量 GLIMMER_REGISTRATION_CODE，只在 Render/VPS 环境设置，用户在网页填写，绝不进聊天/代码/日志）注册为超管；超管登录后台生成一次性注册验证码（只存哈希、限时、显示一次），普通邮箱账号凭码注册；密码 scrypt 哈希，会话令牌只存 sha256 哈希（网页 Cookie / 插件记住）。 */
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto");
const PORT=Number(process.env.PORT||10000), HOST=process.env.HOST||"0.0.0.0";
const DATA_DIR=process.env.DATA_DIR||path.join(__dirname,"data");
const DB_URL=(process.env.DATABASE_URL||"").trim();
const REG_CODE=String(process.env.GLIMMER_REGISTRATION_CODE||"");
const MAX_BODY=512*1024;
const sha=s=>crypto.createHash("sha256").update(String(s),"utf8").digest("hex");
const safe=(v,n)=>{if(typeof v!=="string")return"";let s=v.replace(/\u0000/g,"").replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g,"�").trim().slice(0,n||300);
  if(/[\ud800-\udbff]$/.test(s))s=s.slice(0,-1);return s};
const parsePrice=v=>{if(typeof v==="number")return v;if(typeof v==="string"&&/^-?\d+(\.\d+)?$/.test(v.trim()))return Number(v.trim());return NaN};
const optPrice=v=>{if(v===null||v===undefined||v==="")return null;const n=parsePrice(v);if(!Number.isFinite(n)||n<=0||n>=1e9)return null;const r=Math.round(n*100)/100;return r>0?r:null};
const optInt=(v,cap)=>{if(v===null||v===undefined||v==="")return null;const n=typeof v==="number"?v:(typeof v==="string"&&/^\d+$/.test(v.trim())?Number(v.trim()):NaN);
  if(!Number.isFinite(n)||n<0)return null;return Math.min(Math.floor(n),cap||999999999)};
function cleanUrlList(arr,max){const out=[],seen=new Set();if(!Array.isArray(arr))return out;
  for(const e of arr){if(out.length>=max)break;let u=safe(e,2048);if(!/^https?:\/\//i.test(u))continue;
    if(/avatar|shop[-_]?logo|company[-_]?logo|wangwang|qrcode|sprite|placeholder|favicon|spacer|blank\.gif|\/(?:icon|icons|logo|banner|avatar)s?\//i.test(u))continue;
    u=u.replace(/(\.(?:jpg|jpeg|png|webp))_\d+x\d+(?:q\d+)?\.(?:jpg|jpeg|png|webp)(?=\?|$)/i,"$1");
    if(!seen.has(u)){seen.add(u);out.push(u)}}return out}
function cleanSkus(raw){const out=[],seen=new Set();if(!Array.isArray(raw))return out;
  for(const e of raw){if(out.length>=200)break;if(!e||typeof e!=="object"||Array.isArray(e))continue;
    const skuId=safe(typeof e.skuId==="number"?String(e.skuId):e.skuId,80),specName=safe(e.specName,120),
      specValue=safe(typeof e.specValue==="number"?String(e.specValue):e.specValue,200),
      price=optPrice(e.price),stock=optInt(e.stock,999999999),imgRaw=safe(e.image,2048),image=/^https?:\/\//i.test(imgRaw)?imgRaw:"";
    if(!skuId&&!specName&&!specValue&&price===null&&stock===null&&!image)continue;
    const sig=skuId+"\u0001"+specName+"\u0001"+specValue;if(seen.has(sig))continue;seen.add(sig);
    const rec={specName,specValue,price,stock,image};if(skuId)rec.skuId=skuId;out.push(rec)}return out}
function cleanAttributes(raw){const out=[],seen=new Set();
  const push=(rk,rv)=>{if(out.length>=80)return;const name=safe(rk,60),value=safe(typeof rv==="number"?String(rv):rv,200);
    if(!name||!value||name==="__proto__"||name==="constructor"||name==="prototype")return;
    const sig=name+"\u0001"+value;if(seen.has(sig))return;seen.add(sig);out.push({name,value})};
  if(Array.isArray(raw)){for(const it of raw){if(out.length>=80)break;if(it&&typeof it==="object"&&!Array.isArray(it))push(it.name||it.key,it.value)}}
  else if(raw&&typeof raw==="object"){for(const k of Object.keys(raw)){if(out.length>=80)break;push(k,raw[k])}}
  return out}
/* 规格筛选：颜色/尺码等轴可勾选保存；聊天指令（如“只上架藏青色和灰色的110、120、150尺码”）
   由助手解析后经 PATCH specInstruction/specSelection 落库，上架阶段只取 selectedSkus 命中的组合。 */
const splitSpecParts=v=>String(v||"").split(/\s*\/\s*/).map(s=>safe(s,80)).filter(Boolean);
function specAxesOf(item){const axes={},order=[];
  const add=(axis,value)=>{axis=safe(axis,40)||"规格";value=safe(value,80);if(!value)return;
    if(!axes[axis]){axes[axis]=[];order.push(axis)}if(!axes[axis].includes(value))axes[axis].push(value)};
  if(item&&Array.isArray(item.skus))for(const s of item.skus){
    const names=splitSpecParts(s&&s.specName),values=splitSpecParts(s&&s.specValue);
    if(values.length)values.forEach((v,i)=>add(names[i]||names[0]||"规格",v))}
  if(!order.length&&item&&item.specs){const text=String(item.specs);
    const colorM=text.match(/颜色[:：]?\s*([^|；;]+?)(?=\s*(?:尺码|尺寸)[:：]?|\s*\||$)/);
    if(colorM)colorM[1].split(/[\s,，、]+/).map(s=>s.replace(/\.\.\.$|…$/,"")).filter(s=>s&&s!=="...").forEach(v=>add("颜色",v));
    const sizeM=text.match(/(?:尺码|尺寸)[:：]?\s*([^|；;]+?)(?=\s*\||$)/);
    if(sizeM)sizeM[1].split(/[\s,，、]+/).filter(s=>/^[A-Za-z0-9.]+$/.test(s)).forEach(v=>add("尺码",v));
    if(!order.length)text.split(/\s*\|\s*/).forEach(seg=>{const p=splitSpecParts(seg);p.forEach(v=>add("规格",v))})}
  return{axes,order}}
function skuAxisValues(sku,order){const names=splitSpecParts(sku&&sku.specName),values=splitSpecParts(sku&&sku.specValue),out={};
  values.forEach((v,i)=>{out[names[i]||order[i]||names[0]||"规格"]=v});return out}
function selectedSkus(item,selection){const sel=selection||(item&&item.specSelection);
  if(!item||!Array.isArray(item.skus)||!item.skus.length)return[];
  if(!sel||!sel.axes)return item.skus.slice();
  const{order}=specAxesOf(item);
  return item.skus.filter(sku=>{const vals=skuAxisValues(sku,order);
    return Object.keys(sel.axes).every(axis=>!vals[axis]||sel.axes[axis].includes(vals[axis]))})}
function cleanSpecSelection(raw,item,source,instruction){
  const{axes:avail,order}=specAxesOf(item);
  if(!order.length)return{error:"该商品暂无可筛选规格，请重新采集多规格商品"};
  const input=raw&&typeof raw==="object"&&!Array.isArray(raw)?(raw.axes&&typeof raw.axes==="object"?raw.axes:raw):null;
  if(!input)return{error:"规格筛选格式无效"};
  const axes={};
  for(const axis of order){const wanted=input[axis];
    if(wanted===undefined){axes[axis]=avail[axis].slice();continue}
    if(!Array.isArray(wanted))return{error:"规格筛选格式无效"};
    const vals=[...new Set(wanted.map(v=>safe(typeof v==="number"?String(v):v,80)).filter(v=>avail[axis].includes(v)))];
    if(!vals.length)return{error:"「"+axis+"」至少勾选一项"};
    axes[axis]=avail[axis].filter(v=>vals.includes(v))}
  const matched=item&&Array.isArray(item.skus)&&item.skus.length?selectedSkus(item,{axes}).length
    :order.reduce((n,a)=>n*axes[a].length,1);
  if(!matched)return{error:"所选规格没有对应 SKU，请重新勾选"};
  const total=item&&Array.isArray(item.skus)&&item.skus.length?item.skus.length:order.reduce((n,a)=>n*avail[a].length,1);
  const sel={axes,matchedSkuCount:matched,totalSkuCount:total,source:source==="chat"?"chat":"manual",updatedAt:new Date().toISOString()};
  if(instruction)sel.instruction=safe(instruction,300);
  return{selection:sel}}
function parseSpecInstruction(text,item){const raw=safe(text,300);
  if(!raw)return{error:"请提供规格指令"};
  const{axes:avail,order}=specAxesOf(item);if(!order.length)return{error:"该商品暂无可筛选规格"};
  const input={};let hit=false;
  for(const axis of order){const vals=avail[axis].filter(v=>{
      if(/^\d+(?:\.\d+)?$/.test(v))return new RegExp("(^|[^0-9])"+v.replace(".","\\.")+"(?![0-9])").test(raw);
      if(raw.includes(v))return true;
      const short=v.replace(/色$/,"");return short.length>=2&&raw.includes(short)});
    if(vals.length){input[axis]=vals;hit=true}}
  if(!hit)return{error:"指令里没找到该商品的颜色或尺码，请核对规格名称"};
  return cleanSpecSelection(input,item,"chat",raw)}
function specSelectionSummary(sel){if(!sel||!sel.axes)return"全部规格";
  return Object.keys(sel.axes).map(a=>sel.axes[a].join("、")).join(" × ")+"（"+sel.matchedSkuCount+" 个 SKU）"}
const editedFieldsOf=it=>Array.isArray(it.editedFields)?it.editedFields:(it.userEdited?["title","price"]:[]);
const hasStructuredVal=v=>Array.isArray(v)?v.length>0:(v!==null&&v!==undefined&&v!=="");
function mergeDuplicate(cur,item){const locked=new Set(editedFieldsOf(cur));let updated=false;
  for(const f of["title","price","shop","images","specs","url"])if(!locked.has(f)&&!(!hasStructuredVal(item[f])&&hasStructuredVal(cur[f]))&&JSON.stringify(cur[f])!==JSON.stringify(item[f])){cur[f]=item[f];updated=true}
  for(const f of["skus","skuCount","attributes","detailImages","minPrice","maxPrice","priceRange"]){
    if(locked.has(f))continue;if(f==="minPrice"||f==="maxPrice"||f==="priceRange"){if(locked.has("price")&&hasStructuredVal(cur[f]))continue;}
    if(!hasStructuredVal(item[f])&&hasStructuredVal(cur[f]))continue;
    if(JSON.stringify(cur[f])!==JSON.stringify(item[f])){cur[f]=item[f];updated=true}}
  return updated}
function normalizeUrl(raw){const str=safe(raw,2048);try{const u=new URL(str);const host=u.hostname.toLowerCase();
  const m=u.pathname.match(/\/offer\/(\d+)\.html/i);
  if((host==="1688.com"||host.endsWith(".1688.com"))&&m)return"https://detail.1688.com/offer/"+m[1]+".html";
  const g=u.searchParams.get("goods_id");if(host.endsWith("yangkeduo.com")&&g&&/^\d+$/.test(g))return"https://mobile.yangkeduo.com/goods.html?goods_id="+g;
  const id=u.searchParams.get("id");if((host==="item.taobao.com"||host==="detail.tmall.com")&&id&&/^\d+$/.test(id))return"https://"+host+"/item.htm?id="+id;
  u.hash="";const keep=[];u.searchParams.forEach((v,k)=>{if(!/^(utm_|spm|scm|pvid|tracelog|bxsign|ali_trackid|clickid|_t|timestamp|skuId)/i.test(k))keep.push([k,v])});
  keep.sort();const q=keep.map(x=>encodeURIComponent(x[0])+"="+encodeURIComponent(x[1])).join("&");
  return u.protocol+"//"+host+u.pathname.replace(/\/+$/,"")+(q?"?"+q:"");}catch(_e){return str}}
function dedupeKey(url){const c=normalizeUrl(url);try{const u=new URL(c),h=u.hostname.toLowerCase(),m=u.pathname.match(/\/offer\/(\d+)\.html/i);
  if(h.endsWith("1688.com")&&m)return"1688:"+m[1];const g=u.searchParams.get("goods_id");if(h.endsWith("yangkeduo.com")&&g)return"pdd:"+g;
  const id=u.searchParams.get("id");if(h==="item.taobao.com"&&id)return"taobao:"+id;if(h==="detail.tmall.com"&&id)return"tmall:"+id;}catch(_e){}
  return"url:"+c}
function sanitize(raw){if(!raw||typeof raw!=="object"||Array.isArray(raw))return{error:"请求体必须为 JSON 对象"};
  const url=safe(raw.url,2048),title=safe(raw.title,300);
  if(!/^https?:\/\//i.test(url))return{error:"缺少有效的商品链接 url"};if(!title)return{error:"缺少商品标题 title"};
  let price=null;if(raw.price!==null&&raw.price!==undefined&&raw.price!==""){const n=parsePrice(raw.price);
    if(!Number.isFinite(n)||n>=1e9)return{error:"价格字段 price 无效"};price=n>0?Math.round(n*100)/100:null;if(price!==null&&price<=0)price=null;}
  const images=cleanUrlList(raw.images,30),detailImages=cleanUrlList(raw.detailImages,40),
    skus=cleanSkus(raw.skus),rawSkuCount=optInt(raw.skuCount,10000),
    skuCount=skus.length>0?skus.length:(rawSkuCount&&rawSkuCount>0?rawSkuCount:null),
    attributes=cleanAttributes(raw.attributes);
  let minPrice=optPrice(raw.minPrice),maxPrice=optPrice(raw.maxPrice);
  if(skus.length>0&&(minPrice===null||maxPrice===null)){
    const sp=skus.map(s=>s.price).filter(p=>typeof p==="number");
    if(sp.length){if(minPrice===null)minPrice=Math.min(...sp);if(maxPrice===null)maxPrice=Math.max(...sp)}}
  if(minPrice!==null&&maxPrice!==null&&minPrice>maxPrice){const t=minPrice;minPrice=maxPrice;maxPrice=t}
  if(price===null&&minPrice!==null)price=minPrice;
  let priceRange=safe(raw.priceRange,64);
  if(!priceRange&&minPrice!==null&&maxPrice!==null)priceRange=minPrice===maxPrice?String(minPrice):(minPrice+"-"+maxPrice);
  const canonicalUrl=normalizeUrl(url),now=new Date().toISOString();
  return{item:{id:"gl_"+crypto.randomBytes(6).toString("hex"),dedupeKey:dedupeKey(url),
    platform:canonicalUrl.includes("1688.com")?"1688":canonicalUrl.includes("yangkeduo")?"pdd":canonicalUrl.includes("tmall")?"tmall":canonicalUrl.includes("taobao")?"taobao":"other",
    title,url,canonicalUrl,price,minPrice,maxPrice,priceRange,shop:safe(raw.shop,120),note:safe(raw.note,500),
    images,detailImages,skus,skuCount,attributes,specs:safe(raw.specs,1500),
    collectedAt:safe(raw.collectedAt,64)||now,receivedAt:now,status:"inbox"}}}

/* ---------- 存储层 ---------- */
class FileStore{constructor(){this.file=path.join(DATA_DIR,"state.json");this.state={account:null,sessions:{},items:[],deletedKeys:[]};
    try{const s=JSON.parse(fs.readFileSync(this.file,"utf8"));if(s&&Array.isArray(s.items))this.state=s;}catch(_e){}}
  save(){fs.mkdirSync(DATA_DIR,{recursive:true});const t=this.file+".tmp";fs.writeFileSync(t,JSON.stringify(this.state,null,2),{mode:0o600});fs.renameSync(t,this.file);}
  async getAuth(){if(this.state.auth)return this.state.auth;
    const auth={accounts:{},inviteCodes:{}};
    if(this.state.account&&this.state.account.username)auth.accounts[this.state.account.username]={...this.state.account,email:this.state.account.email||this.state.account.username,role:"superadmin"};
    return auth}
  async putAuth(auth){this.state.auth=auth;delete this.state.account;this.save()}
  async getSessions(){return this.state.sessions||{}}
  async putSessions(v){this.state.sessions=v;this.save()}
  async list(){return this.state.items.slice()}
  async listDeleted(){return (this.state.deletedKeys||[]).slice()}
  async add(item){const ex=this.state.items.find(i=>i.dedupeKey===item.dedupeKey);
    if(ex){const updated=mergeDuplicate(ex,item);if(updated)this.save();
      return{duplicate:true,updated,item:ex,total:this.state.items.length}}
    this.state.deletedKeys=(this.state.deletedKeys||[]).filter(k=>k!==item.dedupeKey);
    this.state.items.unshift(item);this.save();return{duplicate:false,item,total:this.state.items.length}}
  async patch(id,p){const it=this.state.items.find(i=>i.id===id);if(!it)return null;
    it.editedFields=[...new Set([...editedFieldsOf(it),...Object.keys(p)])];
    Object.assign(it,p,{userEdited:true,updatedAt:new Date().toISOString()});this.save();return it}
  async remove(id){const ix=this.state.items.findIndex(i=>i.id===id);if(ix<0)return null;const[it]=this.state.items.splice(ix,1);
    this.state.deletedKeys=[...(this.state.deletedKeys||[]),it.dedupeKey];this.save();return it}}
function stripSecret(s,conn){let m=String(s||"");if(conn){m=m.split(conn).join("[redacted]");
  try{const u=new URL(conn);for(const raw of [u.password,u.username]){if(!raw)continue;const vs=new Set([raw]);try{vs.add(decodeURIComponent(raw))}catch(_e){}
    for(const v of [...vs])vs.add(encodeURIComponent(v));for(const v of [...vs].sort((x,y)=>y.length-x.length))if(v)m=m.split(v).join("[redacted]")}}catch(_e){}}
  return m.replace(/postgres(?:ql)?:\/\/\S+/gi,"[redacted]").slice(0,240)}
function pickEndpoint(override,host){const d="https://"+host+"/sql";const o=String(override||"").trim();if(!o)return d;
  try{const u=new URL(o);const lo=["127.0.0.1","localhost","[::1]"].includes(u.hostname);if((u.protocol==="https:"||(u.protocol==="http:"&&lo))&&!u.username&&!u.password&&!u.search&&!u.hash)return o}catch(_e){}
  console.error("[glimmer-db] invalid NEON_HTTP_ENDPOINT ignored (need https URL)");return d}
const safeCode=v=>{const s=safe(String(v||""),64);return/^[A-Za-z0-9_.-]{1,32}$/.test(s)?s:""};
function cleanConn(raw){let s=String(raw||"").trim().replace(/^psql\s+/i,"").trim();
  if((s.startsWith("'")&&s.endsWith("'"))||(s.startsWith('"')&&s.endsWith('"')))s=s.slice(1,-1).trim();
  try{const u=new URL(s);if(u.searchParams.has("channel_binding")){u.searchParams.delete("channel_binding");return u.href}}catch(_e){}
  return s}
class NeonStore{constructor(url){this.lastError=null;this.ready=null;try{const cleaned=cleanConn(url);const u=new URL(cleaned);if(!/^postgres(?:ql)?:$/i.test(u.protocol))throw 0;
    const host=u.hostname.replace(/-pooler(?=\.)/i,"")+(u.port?":"+u.port:"");this.endpoint=pickEndpoint(process.env.NEON_HTTP_ENDPOINT,host);
    this.altEndpoint=pickEndpoint(process.env.NEON_HTTP_ENDPOINT,u.hostname+(u.port?":"+u.port:""));this.conn=cleaned;}
    catch(_e){this.endpoint="";this.altEndpoint="";this.conn="";this.lastError={code:"invalid_db_url"};console.error("[glimmer-db] invalid DATABASE_URL format")}}
  async sql(query,params,_retried){if(!this.endpoint){this.lastError={code:"invalid_db_url"};throw new Error("db_invalid_url")}
    let r;try{r=await fetch(this.endpoint,{method:"POST",headers:{"Content-Type":"application/json","Neon-Connection-String":this.conn},
      body:JSON.stringify({query,params:params||[]})});}catch(err){let ec=safeCode(err&&err.code);if(ec&&stripSecret(ec,this.conn)!==ec)ec="";ec=ec||"network_error";this.lastError={status:"network_error",code:ec};
      console.error(`[glimmer-db] status=network_error code=${ec} message=${stripSecret(err&&err.message||"fetch_failed",this.conn)}`);throw new Error("db_network_error")}
    const j=await r.json().catch(()=>({}));
    if(!r.ok){if(r.status===400&&!_retried&&this.altEndpoint&&this.altEndpoint!==this.endpoint){const t=this.endpoint;this.endpoint=this.altEndpoint;this.altEndpoint=t;
        console.error("[glimmer-db] status=400 retry alternate endpoint");return this.sql(query,params,true)}
      let code=safeCode(j&&j.code);if(code&&stripSecret(code,this.conn)!==code)code="";this.lastError=code?{status:r.status,code}:{status:r.status};const msg=stripSecret(j.message||j.error||r.statusText||"http_error",this.conn);
      console.error(`[glimmer-db] status=${r.status} code=${code||"-"} message=${msg}`);throw new Error("db_error_"+r.status)}
    this.lastError=null;return j.rows||[]}
  init(){if(!this.ready){const p=(async()=>{await this.sql("CREATE TABLE IF NOT EXISTS glimmer_state(k TEXT PRIMARY KEY,v TEXT)");
      await this.sql("CREATE TABLE IF NOT EXISTS glimmer_items(id TEXT PRIMARY KEY,dedupe_key TEXT UNIQUE,data JSONB,created_at TIMESTAMPTZ DEFAULT now())");
      await this.sql("CREATE TABLE IF NOT EXISTS glimmer_deleted(dedupe_key TEXT PRIMARY KEY,deleted_at TIMESTAMPTZ DEFAULT now())");})();this.ready=p;p.catch(()=>{if(this.ready===p)this.ready=null})}
    return this.ready}
  async getAuth(){await this.init();const r=await this.sql("SELECT v FROM glimmer_state WHERE k='auth'");
    if(r[0]){try{const a=JSON.parse(r[0].v);if(a&&a.accounts)return{accounts:a.accounts||{},inviteCodes:a.inviteCodes||{}}}catch(_e){}}
    const old=await this.sql("SELECT v FROM glimmer_state WHERE k='account'");const auth={accounts:{},inviteCodes:{}};
    if(old[0]){try{const a=JSON.parse(old[0].v);if(a&&a.username)auth.accounts[a.username]={...a,email:a.email||a.username,role:"superadmin"}}catch(_e){}}
    return auth}
  async putAuth(auth){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('auth',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(auth)])}
  async getSessions(){await this.init();const r=await this.sql("SELECT v FROM glimmer_state WHERE k='sessions'");try{return r[0]?JSON.parse(r[0].v):{}}catch(_e){return{}}}
  async putSessions(v){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('sessions',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(v)])}
  async list(){await this.init();const r=await this.sql("SELECT data FROM glimmer_items ORDER BY created_at DESC,id DESC LIMIT 1000");return r.map(x=>x.data)}
  async listDeleted(){await this.init();const r=await this.sql("SELECT dedupe_key FROM glimmer_deleted ORDER BY deleted_at DESC LIMIT 1000");return r.map(x=>x.dedupe_key)}
  async add(item){await this.init();const ex=await this.sql("SELECT data FROM glimmer_items WHERE dedupe_key=$1",[item.dedupeKey]);
    if(ex[0]){const cur=ex[0].data;const updated=mergeDuplicate(cur,item);
      if(updated)await this.sql("UPDATE glimmer_items SET data=$2 WHERE dedupe_key=$1",[item.dedupeKey,JSON.stringify(cur)]);
      const c=await this.sql("SELECT count(*)::int AS n FROM glimmer_items");return{duplicate:true,updated,item:cur,total:c[0].n}}
    const ins=await this.sql("INSERT INTO glimmer_items(id,dedupe_key,data) VALUES($1,$2,$3) ON CONFLICT(dedupe_key) DO NOTHING RETURNING id",[item.id,item.dedupeKey,JSON.stringify(item)]);
    const c=await this.sql("SELECT count(*)::int AS n FROM glimmer_items");
    if(!ins[0]){const again=await this.sql("SELECT data FROM glimmer_items WHERE dedupe_key=$1",[item.dedupeKey]);
      return{duplicate:true,updated:false,item:again[0]?again[0].data:item,total:c[0].n}}
    await this.sql("DELETE FROM glimmer_deleted WHERE dedupe_key=$1",[item.dedupeKey]);
    return{duplicate:false,item,total:c[0].n}}
  async patch(id,p){await this.init();const r=await this.sql("SELECT data FROM glimmer_items WHERE id=$1",[id]);if(!r[0])return null;
    const it=r[0].data;it.editedFields=[...new Set([...editedFieldsOf(it),...Object.keys(p)])];
    Object.assign(it,p,{userEdited:true,updatedAt:new Date().toISOString()});
    await this.sql("UPDATE glimmer_items SET data=$2 WHERE id=$1",[id,JSON.stringify(it)]);return it}
  async remove(id){await this.init();const r=await this.sql("DELETE FROM glimmer_items WHERE id=$1 RETURNING data",[id]);if(!r[0])return null;
    await this.sql("INSERT INTO glimmer_deleted(dedupe_key) VALUES($1) ON CONFLICT(dedupe_key) DO NOTHING",[r[0].data.dedupeKey]);return r[0].data}}
if(!DB_URL&&(process.env.RENDER||process.env.RENDER_SERVICE_ID||process.env.RENDER_EXTERNAL_URL||process.env.REQUIRE_DB==="1"||process.env.REQUIRE_DB==="true")){console.error("[glimmer-erp] 云端必须配置 DATABASE_URL，拒绝以临时文件存储启动（防休眠丢数据）");process.exit(1)}
const store=DB_URL?new NeonStore(DB_URL):new FileStore();
const storageMode=DB_URL?"neon-postgres":"file";

/* ---------- HTTP ---------- */
const fails=new Map();
function rateLimited(ip){const now=Date.now(),a=(fails.get(ip)||[]).filter(t=>now-t<600000);fails.set(ip,a);return a.length>=30}
function noteFail(ip){const a=fails.get(ip)||[];a.push(Date.now());fails.set(ip,a)}
function send(res,code,obj){const b=JSON.stringify(obj);res.writeHead(code,{"Content-Type":"application/json; charset=utf-8","Content-Length":Buffer.byteLength(b),"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; sandbox"});res.end(b)}
/* 黑盒：未登录/未知路径统一无结构响应，不暴露接口存在与否、字段与数据 */
function deny(res,code){return send(res,code||404,{ok:false})}
function readBody(req){return new Promise((resolve,reject)=>{let n=0;const c=[];req.on("data",d=>{n+=d.length;if(n>MAX_BODY){const e=new Error("bad");e.code=400;reject(e);req.resume();}else c.push(d)});
  req.on("end",()=>{try{resolve(JSON.parse(Buffer.concat(c).toString("utf8")||"{}"))}catch(_e){const e=new Error("bad");e.code=400;reject(e)}});req.on("error",reject)})}
function bearer(req){const a=req.headers.authorization||"";const m=String(a).match(/^Bearer\s+(.+)$/i);return m?m[1].trim():""}
function cookieVal(req,name){const c=String(req.headers.cookie||"");for(const part of c.split(";")){const i=part.indexOf("=");if(i>0&&part.slice(0,i).trim()===name){try{return decodeURIComponent(part.slice(i+1).trim())}catch(_e){return part.slice(i+1).trim()}}}return""}
const SESSION_MS=180*24*3600*1000;
async function issueSession(username,role){const token=crypto.randomBytes(32).toString("hex");const sessions=await store.getSessions();const now=Date.now();
  for(const k of Object.keys(sessions))if(!sessions[k]||sessions[k].exp<=now)delete sessions[k];
  sessions[sha(token)]={username,role:role||"user",exp:now+SESSION_MS};await store.putSessions(sessions);
  return{token,expiresAt:new Date(now+SESSION_MS).toISOString()}}
async function authInfo(req){const bt=bearer(req),ct=cookieVal(req,"glimmer_session");const t=bt||ct;if(!t)return null;
  const sessions=await store.getSessions();const sess=sessions[sha(t)];
  if(!sess||sess.exp<=Date.now())return null;
  let role=sess.role||"user";try{const auth=await store.getAuth();const acct=auth.accounts[sess.username];if(!acct)return null;role=acct.role||role}catch(_e){}
  return{username:sess.username,email:sess.username,role,via:bt?"bearer":"cookie",token:t}}
async function authed(req){return Boolean(await authInfo(req))}
function hashPassword(pw){const salt=crypto.randomBytes(16).toString("hex");
  return{salt,hash:crypto.scryptSync(pw,salt,64).toString("hex")}}
const EMAIL_RE=/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
function verifyRegCode(code){if(!REG_CODE||typeof code!=="string"||!code)return false;
  return crypto.timingSafeEqual(Buffer.from(sha(code),"hex"),Buffer.from(sha(REG_CODE),"hex"))}
const canonCode=c=>String(c||"").toUpperCase().replace(/[^A-Z0-9]/g,"");
function newInviteCode(){const alphabet="ABCDEFGHJKMNPQRSTUVWXYZ23456789";const bytes=crypto.randomBytes(12);
  let raw="";for(const b of bytes)raw+=alphabet[b%alphabet.length];
  return"GLM-"+raw.slice(0,4)+"-"+raw.slice(4,8)+"-"+raw.slice(8,12)}
let authQueue=Promise.resolve();
function withAuthLock(fn){const run=authQueue.then(fn,fn);authQueue=run.catch(()=>{});return run}
function publicAccount(a){return{email:a.email||a.username,role:a.role||"user",createdAt:a.createdAt||null}}
function publicInvite(c){const now=Date.now();return{id:c.id,createdAt:c.createdAt,expiresAt:c.expiresAt,usedBy:c.usedBy||null,usedAt:c.usedAt||null,
  revokedAt:c.revokedAt||null,status:c.revokedAt?"revoked":c.usedBy?"used":Date.parse(c.expiresAt)<=now?"expired":"active"}}
function verifyPassword(pw,acct){try{const h=crypto.scryptSync(pw,acct.salt,64);
  return crypto.timingSafeEqual(h,Buffer.from(acct.hash,"hex"))}catch(_e){return false}}
function sessionCookie(req,token,maxAge){const secure=String(req.headers["x-forwarded-proto"]||"").split(",")[0].trim()==="https"||/^https:/i.test(String(req.headers.origin||""));
  return"glimmer_session="+encodeURIComponent(token)+"; HttpOnly; SameSite=Lax; Path=/; Max-Age="+maxAge+(secure?"; Secure":"")}
const HTML=fs.readFileSync(path.join(__dirname,"workbench.html"),"utf8");
const LOGIN_HTML=`<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>微光Glimmer-ERP</title><link id="favicon-light" rel="icon" type="image/svg+xml" sizes="any" media="(prefers-color-scheme: light)" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2064%2064%22%3E%3Crect%20width%3D%2264%22%20height%3D%2264%22%20rx%3D%2214%22%20fill%3D%22%23FAF6EF%22%2F%3E%3Cg%20transform%3D%22translate%28-11.2%2C-11.2%29%20scale%282.7%29%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22sL%22%20x1%3D%224%22%20y1%3D%226%22%20x2%3D%2218%22%20y2%3D%2226%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%25%22%20stop-color%3D%22%2392400E%22%2F%3E%3Cstop%20offset%3D%22100%25%22%20stop-color%3D%22%23D97706%22%2F%3E%3C%2FlinearGradient%3E%3ClinearGradient%20id%3D%22gL%22%20x1%3D%2212%22%20y1%3D%226%22%20x2%3D%2228%22%20y2%3D%2226%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%25%22%20stop-color%3D%22%23F59E0B%22%20stop-opacity%3D%220.9%22%2F%3E%3Cstop%20offset%3D%22100%25%22%20stop-color%3D%22%23FBBF24%22%20stop-opacity%3D%220.45%22%2F%3E%3C%2FlinearGradient%3E%3C%2Fdefs%3E%3Cpath%20d%3D%22M5%208.5C5%207.1%206.1%206%207.5%206H14.5L19.5%2026H11.5C10.3%2026%209.3%2025.2%209.1%2024L5%208.5Z%22%20fill%3D%22url%28%23sL%29%22%2F%3E%3Cpath%20d%3D%22M13.5%2010.5C13.8%209.1%2015%208%2016.4%208H24.5C25.9%208%2027%209.1%2027%2010.5L22.5%2024C22.2%2025.2%2021.1%2026%2019.9%2026H11.5L13.5%2010.5Z%22%20fill%3D%22url%28%23gL%29%22%2F%3E%3Cpath%20d%3D%22M14.5%206L19.5%2026%22%20stroke%3D%22%23FFFFFF%22%20stroke-width%3D%221.2%22%20stroke-opacity%3D%220.8%22%2F%3E%3C%2Fg%3E%3C%2Fsvg%3E"><link id="favicon-dark" rel="icon" type="image/svg+xml" sizes="any" media="(prefers-color-scheme: dark)" href="data:image/svg+xml,%3Csvg%20xmlns%3D%22http%3A%2F%2Fwww.w3.org%2F2000%2Fsvg%22%20viewBox%3D%220%200%2064%2064%22%3E%3Crect%20width%3D%2264%22%20height%3D%2264%22%20rx%3D%2214%22%20fill%3D%22%2316130F%22%2F%3E%3Cg%20transform%3D%22translate%28-11.2%2C-11.2%29%20scale%282.7%29%22%3E%3Cdefs%3E%3ClinearGradient%20id%3D%22sD%22%20x1%3D%224%22%20y1%3D%226%22%20x2%3D%2218%22%20y2%3D%2226%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%25%22%20stop-color%3D%22%23D97706%22%2F%3E%3Cstop%20offset%3D%22100%25%22%20stop-color%3D%22%23F59E0B%22%2F%3E%3C%2FlinearGradient%3E%3ClinearGradient%20id%3D%22gD%22%20x1%3D%2212%22%20y1%3D%226%22%20x2%3D%2228%22%20y2%3D%2226%22%20gradientUnits%3D%22userSpaceOnUse%22%3E%3Cstop%20offset%3D%220%25%22%20stop-color%3D%22%23FBBF24%22%20stop-opacity%3D%220.9%22%2F%3E%3Cstop%20offset%3D%22100%25%22%20stop-color%3D%22%23FDE68A%22%20stop-opacity%3D%220.45%22%2F%3E%3C%2FlinearGradient%3E%3C%2Fdefs%3E%3Cpath%20d%3D%22M5%208.5C5%207.1%206.1%206%207.5%206H14.5L19.5%2026H11.5C10.3%2026%209.3%2025.2%209.1%2024L5%208.5Z%22%20fill%3D%22url%28%23sD%29%22%2F%3E%3Cpath%20d%3D%22M13.5%2010.5C13.8%209.1%2015%208%2016.4%208H24.5C25.9%208%2027%209.1%2027%2010.5L22.5%2024C22.2%2025.2%2021.1%2026%2019.9%2026H11.5L13.5%2010.5Z%22%20fill%3D%22url%28%23gD%29%22%2F%3E%3Cpath%20d%3D%22M14.5%206L19.5%2026%22%20stroke%3D%22%23FFFBEB%22%20stroke-width%3D%221.2%22%20stroke-opacity%3D%220.8%22%2F%3E%3C%2Fg%3E%3C%2Fsvg%3E"><style>
*{box-sizing:border-box}html{-webkit-font-smoothing:antialiased}
:root{--bg:#f5f5f7;--card:#fff;--text:#1d1d1f;--muted:#6e6e73;--line:#d2d2d7;--accent:#b45f06;--accent-h:#9a5005;--shadow:0 18px 50px rgba(0,0,0,.08),0 2px 8px rgba(0,0,0,.04)}
html[data-theme=dark]{--bg:#16130f;--card:#221e19;--text:#f5f1eb;--muted:#a89f93;--line:#3a342c;--accent:#d97706;--accent-h:#f59e0b;--shadow:0 18px 50px rgba(0,0,0,.45)}
body{font-family:-apple-system,BlinkMacSystemFont,"SF Pro Display","SF Pro Text","PingFang SC","Helvetica Neue",Arial,sans-serif;margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--text);padding:24px 16px}
.card{width:100%;max-width:380px;background:var(--card);border-radius:22px;box-shadow:var(--shadow);padding:38px 34px 30px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:8px}
.brand svg{width:40px;height:40px;flex:none}
.brand b{font-size:20px;letter-spacing:-.01em}
h1{font-size:26px;letter-spacing:-.02em;margin:18px 0 6px}
p.sub{color:var(--muted);font-size:14px;margin:0 0 24px}
label{display:block;font-size:13px;font-weight:600;margin:16px 0 6px}
input{width:100%;font:inherit;font-size:15px;color:var(--text);background:transparent;border:1px solid var(--line);border-radius:12px;padding:12px 14px;outline:none;}
input:focus{border-color:var(--accent);box-shadow:0 0 0 4px rgba(180,95,6,.16)}
.row{display:flex;gap:10px;margin-top:26px}
button{flex:1;font:inherit;font-size:15px;font-weight:600;border:1px solid transparent;border-radius:980px;padding:12px 18px;cursor:pointer;background:var(--accent);color:#fff;transition:transform 150ms cubic-bezier(.2,0,0,1),opacity 150ms ease}
button:active{transform:scale(.97)}
button:disabled{opacity:.38;cursor:not-allowed;transform:none}
button.ghost{background:transparent;color:var(--text);border-color:var(--line)}
@media(hover:hover){button:hover{background:var(--accent-h)}button.ghost:hover{background:var(--bg)}}
#msg{min-height:20px;font-size:13px;color:#d70015;margin-top:16px;text-align:center}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body><main class="card">
<div class="brand"><svg viewBox="0 0 32 32" aria-hidden="true"><path d="M5 8.5C5 7.1 6.1 6 7.5 6H14.5L19.5 26H11.5C10.3 26 9.3 25.2 9.1 24L5 8.5Z" fill="#D97706"/><path d="M13.5 10.5C13.8 9.1 15 8 16.4 8H24.5C25.9 8 27 9.1 27 10.5L22.5 24C22.2 25.2 21.1 26 19.9 26H11.5L13.5 10.5Z" fill="#F59E0B" fill-opacity=".75"/><path d="M14.5 6L19.5 26" stroke="#FFFBEB" stroke-width="1.2" stroke-opacity=".8"/></svg><b>微光Glimmer</b></div>
<h1>登录</h1><p class="sub">使用你的邮箱账号继续</p>
<label for="email">邮箱账号</label><input id="email" type="email" autocomplete="username" placeholder="邮箱账号">
<label for="password">密码</label><input id="password" type="password" autocomplete="current-password" placeholder="密码">
<label for="code">注册验证码</label><input id="code" type="password" autocomplete="one-time-code" placeholder="注册时填写">
<div class="row"><button id="loginBtn">登录</button><button id="registerBtn" class="ghost">凭验证码注册</button></div>
<div id="msg" role="status"></div></main>
<script>
function theme(){var dark=window.matchMedia&&matchMedia("(prefers-color-scheme: dark)").matches;var h=new Date().getHours();if(!dark&&(h>=19||h<7))dark=true;document.documentElement.setAttribute("data-theme",dark?"dark":"light");var fl=document.getElementById("favicon-light"),fd=document.getElementById("favicon-dark");if(fl&&fd){fl.media=dark?"not all":"(prefers-color-scheme: light)";fd.media=dark?"all":"(prefers-color-scheme: dark)"}}
theme();if(window.matchMedia)matchMedia("(prefers-color-scheme: dark)").addEventListener?.("change",theme);setInterval(theme,60000);
function $(id){return document.getElementById(id)}
function go(kind){var email=$("email").value.trim().toLowerCase(),pw=$("password").value,code=$("code").value;
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)){$("msg").textContent="请输入有效邮箱账号";return}
 if(!pw){$("msg").textContent="请输入密码";return}
 if(kind==="register"&&!code){$("msg").textContent="注册须填写验证码";return}
 $("loginBtn").disabled=true;$("registerBtn").disabled=true;$("msg").textContent="";
 var body={email:email,password:pw};if(kind==="register")body.code=code;
 fetch("/api/v1/auth/"+kind,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})
 .then(function(r){return r.json().catch(function(){return{}}).then(function(j){return{ok:r.ok&&j.ok}})})
 .then(function(r){if(r.ok){location.reload();return}$("loginBtn").disabled=false;$("registerBtn").disabled=false;
  $("msg").textContent=kind==="register"?"注册失败，请核对邮箱、密码与验证码":"邮箱或密码不正确"})
 .catch(function(){$("loginBtn").disabled=false;$("registerBtn").disabled=false;$("msg").textContent="连不上服务，稍后再试"})}
$("loginBtn").onclick=function(){go("login")};
$("registerBtn").onclick=function(){go("register")};
$("password").addEventListener("keydown",function(e){if(e.key==="Enter")go("login")});
</script></body></html>`;

const server=http.createServer(async(req,res)=>{try{
  const u=new URL(req.url||"/","http://x"),p=u.pathname.replace(/\/+$/,"")||"/";
  const trustProxy=process.env.TRUST_PROXY==="1"||process.env.TRUST_PROXY==="true";
  const ip=trustProxy?String(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"").split(",")[0].trim():String(req.socket.remoteAddress||"");
  res.on("finish",()=>console.log(`[glimmer] ${req.method} ${p} ${res.statusCode}`));
  const pageHeaders={"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","X-Robots-Tag":"noindex, nofollow",
    "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src https: http: data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
  if(req.method==="GET"&&(p==="/"||p==="/index.html")){const info=await authInfo(req);
    res.writeHead(200,pageHeaders);return res.end(info?HTML:LOGIN_HTML)}
  if(req.method==="GET"&&p==="/health"){try{await store.getAuth()}catch(_e){return send(res,503,{ok:false})}return send(res,200,{ok:true})}
  if(!p.startsWith("/api/v1/"))return deny(res);
  if(rateLimited(ip))return send(res,429,{ok:false,message:"稍后再试"});
  if(req.method==="POST"&&(p==="/api/v1/auth/register"||p==="/api/v1/auth/login")){
    const body=await readBody(req);
    const username=safe(body&&(body.email||body.username),254).toLowerCase(),password=typeof(body&&body.password)==="string"?body.password:"";
    const isLogin=p.endsWith("/login");
    if(username.length>254||!EMAIL_RE.test(username)||password.length<8||password.length>128){noteFail(ip);
      return isLogin?send(res,401,{ok:false,message:"邮箱或密码不正确"}):send(res,400,{ok:false,message:"注册失败，请核对邮箱、密码与验证码"})}
    const outcome=await withAuthLock(async()=>{
      const auth=await store.getAuth();const existing=auth.accounts[username]||null;
      const hasSuper=Object.values(auth.accounts).some(a=>a.role==="superadmin");
      if(p.endsWith("/login")){
        if(!existing||!verifyPassword(password,existing))return{status:401,body:{ok:false,status:"auth_error",message:"邮箱或密码不正确"}};
        return{status:200,acct:existing};
      }
      if(existing)return{status:409,body:{ok:false,status:"already_registered",message:"该邮箱已注册，请直接登录"}};
      const regCode=body&&(body.code||body.inviteCode||body.registrationCode||body.verificationCode);
      let role="user",invite=null;
      if(!hasSuper){
        if(!REG_CODE)return{status:503,body:{ok:false,status:"registration_code_not_configured",message:"超管注册验证码未设置，暂不能注册（请先在服务器环境变量中设置）"}};
        if(!verifyRegCode(typeof regCode==="string"?regCode:""))return{status:403,body:{ok:false,status:"bad_registration_code",message:"注册验证码不正确"}};
        role="superadmin";
      }else{
        const hash=sha(canonCode(regCode));
        invite=Object.values(auth.inviteCodes).find(c=>c.hash===hash)||null;
        if(!invite||invite.usedBy||invite.revokedAt||Date.parse(invite.expiresAt)<=Date.now())
          return{status:403,body:{ok:false,status:"bad_registration_code",message:"注册验证码不正确、已使用或已过期"}};
      }
      const hp=hashPassword(password);
      const acct={username,email:username,role,salt:hp.salt,hash:hp.hash,createdAt:new Date().toISOString()};
      auth.accounts[username]=acct;
      if(invite){invite.usedBy=username;invite.usedAt=new Date().toISOString()}
      await store.putAuth(auth);
      return{status:200,acct,created:true};
    });
    if(!outcome.acct){noteFail(ip);return isLogin?send(res,401,{ok:false,message:"邮箱或密码不正确"})
      :send(res,400,{ok:false,message:"注册失败，请核对邮箱、密码与验证码"})}
    const acct=outcome.acct,sess=await issueSession(acct.username,acct.role);
    res.setHeader("Set-Cookie",sessionCookie(req,sess.token,SESSION_MS/1000));
    return send(res,200,{ok:true,email:acct.email,role:acct.role,sessionToken:sess.token});}
  if(req.method==="GET"&&p==="/api/v1/auth/me"){const info=await authInfo(req);
    if(!info)return deny(res,bearer(req)||cookieVal(req,"glimmer_session")?401:404);
    return send(res,200,{ok:true,email:info.email,role:info.role})}
  if(req.method==="POST"&&p==="/api/v1/auth/logout"){const info=await authInfo(req);
    if(info){const sessions=await store.getSessions();delete sessions[sha(info.token)];await store.putSessions(sessions)}
    res.setHeader("Set-Cookie",sessionCookie(req,"",0));return send(res,200,{ok:true})}
  const info=await authInfo(req);
  if(!info){noteFail(ip);return deny(res,bearer(req)||cookieVal(req,"glimmer_session")?401:404)}
  if(info.via==="cookie"&&req.method!=="GET"){const origin=String(req.headers.origin||"");
    if(origin){try{if(new URL(origin).host!==String(req.headers.host||"")){noteFail(ip);return deny(res,403)}}catch(_e){noteFail(ip);return deny(res,403)}}}
  if(p.startsWith("/api/v1/admin/")){
    if(info.role!=="superadmin")return deny(res);
    if(req.method==="GET"&&p==="/api/v1/admin/invite-codes"){
      const auth=await store.getAuth();
      return send(res,200,{ok:true,inviteCodes:Object.values(auth.inviteCodes).sort((a,b)=>String(b.createdAt).localeCompare(String(a.createdAt))).map(publicInvite),
        accounts:Object.values(auth.accounts).sort((a,b)=>String(a.createdAt).localeCompare(String(b.createdAt))).map(publicAccount)})}
    if(req.method==="POST"&&p==="/api/v1/admin/invite-codes"){
      const body=await readBody(req);
      const days=Math.min(30,Math.max(1,Number(body&&body.expiresDays)||7));
      const created=await withAuthLock(async()=>{
        const auth=await store.getAuth();let code,hash;
        do{code=newInviteCode();hash=sha(canonCode(code))}while(Object.values(auth.inviteCodes).some(c=>c.hash===hash));
        const rec={id:"inv_"+crypto.randomBytes(6).toString("hex"),hash,createdAt:new Date().toISOString(),
          expiresAt:new Date(Date.now()+days*24*3600*1000).toISOString(),usedBy:null,usedAt:null,revokedAt:null,createdBy:info.email};
        auth.inviteCodes[rec.id]=rec;await store.putAuth(auth);return{code,rec}});
      return send(res,201,{ok:true,status:"created",inviteCode:created.code,code:created.code,
        invite:publicInvite(created.rec),message:"注册验证码已生成，只显示这一次，请复制保存"})}
    const im=p.match(/^\/api\/v1\/admin\/invite-codes\/([^/]+)$/);
    if(im&&req.method==="DELETE"){
      const id=decodeURIComponent(im[1]);
      const result=await withAuthLock(async()=>{const auth=await store.getAuth();const rec=auth.inviteCodes[id];
        if(!rec)return null;if(!rec.usedBy&&!rec.revokedAt){rec.revokedAt=new Date().toISOString();await store.putAuth(auth)}return rec});
      if(!result)return send(res,404,{ok:false,status:"not_found",message:"未找到该验证码"});
      return send(res,200,{ok:true,status:"revoked",invite:publicInvite(result),message:"验证码已作废"})}
    return deny(res)}
  if(req.method==="GET"&&p==="/api/v1/status"){const items=await store.list();return send(res,200,{ok:true,count:items.length})}
  if(req.method==="GET"&&p==="/api/v1/inbox"){const items=await store.list();return send(res,200,{ok:true,total:items.length,items,deletedKeys:await store.listDeleted()})}
  if(req.method==="GET"&&p==="/api/v1/export"){const items=await store.list();return send(res,200,{ok:true,exportedAt:new Date().toISOString(),total:items.length,items,deletedKeys:await store.listDeleted()})}
  if(req.method==="POST"&&p==="/api/v1/collect"){const body=await readBody(req);const s=sanitize(body);
    if(s.error)return send(res,400,{ok:false,status:"bad_request",message:s.error});
    const r=await store.add(s.item);
    if(r.duplicate)return send(res,409,{ok:false,status:"duplicate",updated:r.updated,itemId:r.item.id,total:r.total,message:"该商品已在采集箱中（已自动去重）"});
    return send(res,201,{ok:true,status:"created",itemId:r.item.id,total:r.total,message:"已直达微光 ERP 采集箱"})}
  const m=p.match(/^\/api\/v1\/inbox\/([^/]+)$/);
  if(m&&(req.method==="PATCH"||req.method==="DELETE")){let id;try{id=decodeURIComponent(m[1])}catch(_e){return send(res,400,{ok:false,status:"bad_request",message:"商品 ID 编码无效"})}
    if(req.method==="DELETE"){const it=await store.remove(id);if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const items=await store.list();return send(res,200,{ok:true,status:"deleted",itemId:id,total:items.length,message:"已删除"})}
    const body=await readBody(req),patch={};
    if(!body||typeof body!=="object"||Array.isArray(body))return send(res,400,{ok:false,message:"请求体必须为 JSON 对象"});
    if(Object.prototype.hasOwnProperty.call(body,"title")){const t=safe(body.title,300);if(!t)return send(res,400,{ok:false,message:"标题不能为空"});patch.title=t}
    if(Object.prototype.hasOwnProperty.call(body,"price")){const n=parsePrice(body.price);if(!Number.isFinite(n)||n<=0||n>=1e9)return send(res,400,{ok:false,message:"价格必须为大于 0 的数字"});patch.price=Math.round(n*100)/100}
    if(Object.prototype.hasOwnProperty.call(body,"note"))patch.note=safe(body.note,500);
    let specMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"specSelection")||Object.prototype.hasOwnProperty.call(body,"specInstruction")){
      const cur=(await store.list()).find(x=>x.id===id);
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const r=Object.prototype.hasOwnProperty.call(body,"specInstruction")
        ?parseSpecInstruction(body.specInstruction,cur)
        :cleanSpecSelection(body.specSelection,cur,body.specSource==="chat"?"chat":"manual",body.specInstructionText);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.specSelection=r.selection;specMsg="规格筛选已保存："+specSelectionSummary(r.selection)+"，上架只上这些"}
    if(!Object.keys(patch).length)return send(res,400,{ok:false,message:"请提供标题、价格、备注或规格筛选"});
    const it=await store.patch(id,patch);if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
    const items=await store.list();return send(res,200,{ok:true,status:"updated",item:it,total:items.length,message:specMsg||"已保存"})}
  return deny(res);
}catch(e){if(!res.headersSent)deny(res,e.code===400?400:500);else res.end()}});
if(require.main===module)server.listen(PORT,HOST,()=>console.log(`[glimmer-erp] http://${HOST}:${PORT} storage=${storageMode}`));
module.exports={server,store,NeonStore,stripSecret,sanitize,dedupeKey,normalizeUrl,specAxesOf,cleanSpecSelection,parseSpecInstruction,selectedSkus,specSelectionSummary};
