#!/usr/bin/env node
"use strict";
/* 微光 ERP 云端版：Render 免费层先跑通，后续同一代码 Docker 迁 VPS。
   存储：DATABASE_URL(Neon Postgres, HTTP SQL) 优先；无则 DATA_DIR/state.json（本地/VPS）。
   账号：首个邮箱账号凭用户预设的唯一验证码（环境变量 GLIMMER_REGISTRATION_CODE，只在 Render/VPS 环境设置，用户在网页填写，绝不进聊天/代码/日志）注册为超管；超管登录后台生成一次性注册验证码（只存哈希、限时、显示一次），普通邮箱账号凭码注册；密码 scrypt 哈希，会话令牌只存 sha256 哈希（网页 Cookie / 插件记住）。 */
const http=require("http"),fs=require("fs"),path=require("path"),crypto=require("crypto"),zlib=require("zlib"),{domainToUnicode}=require("url");
const PORT=Number(process.env.PORT||10000), HOST=process.env.HOST||"0.0.0.0";
const DATA_DIR=process.env.DATA_DIR||path.join(__dirname,"data");
const DB_URL=(process.env.DATABASE_URL||"").trim();
const REG_CODE=String(process.env.GLIMMER_REGISTRATION_CODE||"");
const MAX_BODY=512*1024;
const sha=s=>crypto.createHash("sha256").update(String(s),"utf8").digest("hex");
const safe=(v,n)=>{if(typeof v!=="string")return"";let s=v.replace(/\u0000/g,"").replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g,"�").trim().slice(0,n||300);
  if(/[\ud800-\udbff]$/.test(s))s=s.slice(0,-1);return s};
const overlongErr=(field,max)=>`采集字段 ${field} 过长（最多${max}字），请精简后重新采集`;
const cleanStr=(v,max,field)=>{if(typeof v!=="string")return{val:""};const s=safe(v,v.length+1);if(s.length>max)return{error:overlongErr(field,max)};return{val:s}};
const parsePrice=v=>{if(typeof v==="number")return v;if(typeof v==="string"&&/^-?\d+(\.\d+)?$/.test(v.trim()))return Number(v.trim());return NaN};
const optPrice=v=>{if(v===null||v===undefined||v==="")return null;const n=parsePrice(v);if(!Number.isFinite(n)||n<=0||n>=1e9)return null;const r=Math.round(n*100)/100;return r>0&&r<1e9?r:null};
const optInt=(v,cap)=>{if(v===null||v===undefined||v==="")return null;const n=typeof v==="number"?v:(typeof v==="string"&&/^\d+$/.test(v.trim())?Number(v.trim()):NaN);
  if(!Number.isFinite(n)||n<0)return null;return Math.min(Math.floor(n),cap||999999999)};
function* safeArrayItems(arr){const CAP=10000;let custom=false;try{custom=arr[Symbol.iterator]!==Array.prototype[Symbol.iterator]}catch(_e){return}
  if(!custom){let len;try{len=arr.length}catch(_e){return}if(!Number.isInteger(len)||len<0)return;
    const n=Math.min(len,CAP);for(let i=0;i<n;i++){let v;try{v=arr[i]}catch(_e){continue}yield v}return}
  let it;try{it=arr[Symbol.iterator]()}catch(_e){return}let failed=false;
  for(let step=0;step<CAP;step++){let v;try{const r=it.next();if(r.done)return;v=r.value;failed=false}catch(_e){if(failed)return;failed=true;continue}yield v}}
function tooManyError(field,max){return{error:`采集字段 ${field} 条数过多（最多${max}条），请精简后重新采集`}}
const SENSITIVE_PARAM_PARTS=new Set(["token","secret","password","passwd","pwd","auth","session","signature","sign","credential","jwt","cookie","csrf","xsrf"]);
const SENSITIVE_PARAM_WHOLE=new Set(["apikey","accesskey","sid","ossaccesskeyid","authorization","authheader"]);
function isSensitiveParamName(name){
  if(typeof name!=="string"||!name)return false;
  const lower=name.toLowerCase();
  const parts=lower.split(/[-_]+/);
  for(const p of parts){if(SENSITIVE_PARAM_PARTS.has(p))return true}
  return SENSITIVE_PARAM_WHOLE.has(lower.replace(/[-_]/g,""));
}
function cleanCollectedUrl(u){
  if(typeof u!=="string")return u;
  try{
    const parsed=new URL(u);
    const hasUserinfo=Boolean(parsed.username||parsed.password);
    const sensitiveKeys=[];
    parsed.searchParams.forEach((_,k)=>{if(isSensitiveParamName(k))sensitiveKeys.push(k)});
    let hasSensitiveHash=false;
    if(parsed.hash&&parsed.hash.length>1){
      const frag=parsed.hash.slice(1);
      const qIdx=frag.indexOf("?");
      const fragQuery=qIdx>=0?frag.slice(qIdx+1):frag;
      if(fragQuery.includes("=")){
        const fp=new URLSearchParams(fragQuery);
        fp.forEach((_,k)=>{if(isSensitiveParamName(k))hasSensitiveHash=true});
      }
    }
    if(!hasUserinfo&&sensitiveKeys.length===0&&!hasSensitiveHash)return u;
    parsed.username="";
    parsed.password="";
    for(const k of sensitiveKeys)parsed.searchParams.delete(k);
    if(hasSensitiveHash)parsed.hash="";
    return parsed.toString();
  }catch(_e){return u}
}
function stripUrlUserinfo(u){
  if(typeof u!=="string")return u;
  try{
    const parsed=new URL(u);
    if(!parsed.username&&!parsed.password)return u;
    parsed.username="";
    parsed.password="";
    return parsed.toString();
  }catch(_e){return u}
}
function cleanUrlList(arr,max,field="images[]"){const out=[],seen=new Set();try{if(!Array.isArray(arr))return{list:out}}catch(_e){return{list:out}}
  for(const e of safeArrayItems(arr)){try{const r=cleanStr(e,2048,field);if(r.error)return{error:r.error};let u=r.val;if(!/^https?:\/\//i.test(u))continue;
    u=stripUrlUserinfo(u);
    if(/avatar|shop[-_]?logo|company[-_]?logo|wangwang|qrcode|sprite|placeholder|favicon|spacer|blank\.gif|\/(?:icon|icons|logo|banner|avatar)s?\//i.test(u))continue;
    u=u.replace(/(\.(?:jpg|jpeg|png|webp))_\d+x\d+(?:q\d+)?\.(?:jpg|jpeg|png|webp)(?=\?|$)/i,"$1");
    if(!seen.has(u)){if(out.length>=max)return tooManyError(field.replace(/\[\]$/,""),max);seen.add(u);out.push(u)}}catch(_e){continue}}return{list:out}}
function cleanSkus(raw){const out=[],seen=new Set();try{if(!Array.isArray(raw))return{list:out}}catch(_e){return{list:out}}
  for(const e of safeArrayItems(raw)){try{if(!e||typeof e!=="object"||Array.isArray(e))continue;
    const rId=cleanStr(typeof e.skuId==="number"?String(e.skuId):e.skuId,80,"skus[].skuId");if(rId.error)return{error:rId.error};
    const rSn=cleanStr(e.specName,120,"skus[].specName");if(rSn.error)return{error:rSn.error};
    const rSv=cleanStr(typeof e.specValue==="number"?String(e.specValue):e.specValue,200,"skus[].specValue");if(rSv.error)return{error:rSv.error};
    const rImg=cleanStr(e.image,2048,"skus[].image");if(rImg.error)return{error:rImg.error};
    const skuId=rId.val,specName=rSn.val,specValue=rSv.val,
      price=optPrice(e.price),stock=optInt(e.stock,999999999),imgRaw=rImg.val,image=/^https?:\/\//i.test(imgRaw)?stripUrlUserinfo(imgRaw):"";
    if(!skuId&&!specName&&!specValue&&price===null&&stock===null&&!image)continue;
    const sig=skuId+"\u0001"+specName+"\u0001"+specValue;if(seen.has(sig))continue;
    if(out.length>=200)return tooManyError("skus",200);
    seen.add(sig);
    const rec={specName,specValue,price,stock,image};if(skuId)rec.skuId=skuId;
    const wg=optPrice(e.weightG);if(wg!==null&&wg>=1&&wg<=200000)rec.weightG=Math.ceil(wg);
    for(const k of["lenCm","widCm","heiCm"]){const d=optPrice(e[k]);if(d!==null&&d>=0.1&&d<=1000)rec[k]=d}
    out.push(rec)}catch(_e){continue}}return{list:out}}
function cleanAttributes(raw){const out=[],seen=new Set();
  const push=(rk,rv)=>{const rN=cleanStr(rk,60,"attributes[].name");if(rN.error)return rN.error;
    const rV=cleanStr(typeof rv==="number"?String(rv):rv,200,"attributes[].value");if(rV.error)return rV.error;
    const name=rN.val,value=rV.val;
    if(!name||!value||name==="__proto__"||name==="constructor"||name==="prototype")return null;
    const sig=name+"\u0001"+value;if(seen.has(sig))return null;
    if(out.length>=80)return tooManyError("attributes",80).error;
    seen.add(sig);out.push({name,value});return null};
  let isArr;try{isArr=Array.isArray(raw)}catch(_e){return{list:out}}
  if(isArr){for(const it of safeArrayItems(raw)){try{if(it&&typeof it==="object"&&!Array.isArray(it)){const err=push(it.name||it.key,it.value);if(err)return{error:err}}}catch(_e){continue}}}
  else if(raw&&typeof raw==="object"){let keys;try{keys=Reflect.ownKeys(raw)}catch(_e){return{list:out}}
    for(const k of keys){if(typeof k!=="string")continue;
      try{const d=Object.getOwnPropertyDescriptor(raw,k);if(!d||!d.enumerable)continue;const err=push(k,raw[k]);if(err)return{error:err}}catch(_e){continue}}}
  return{list:out}}
/* 类目属性填草稿：保留 Ozon 属性 id/字典值 id，自由文本与字典值分开存，真提交时原样组装。 */
function cleanListingAttributesMeta(raw){const out=[],seen=new Set();
  if(raw===null||raw===undefined)return {attributes:out,truncated:false,total:0,invalid:0};
  let isArr;try{isArr=Array.isArray(raw)}catch(_e){return {attributes:out,truncated:false,total:0,invalid:1}}
  if(!isArr)return {attributes:out,truncated:false,total:0,invalid:1};
  const parsePosSafeInt=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(!/^\d+$/.test(s))return null;const n=Number(s);return Number.isSafeInteger(n)&&n>0?n:null;}
    return null;
  };
  const parseOptPosSafeInt=v=>{
    if(v===undefined||v===null)return {provided:false,val:null};
    if(typeof v==="string"&&v.trim()==="")return {provided:false,val:null};
    return {provided:true,val:parsePosSafeInt(v)};
  };
  let total=0,invalid=0;
  const processEntry=it=>{try{if(!it||typeof it!=="object"||Array.isArray(it)){invalid++;return;}
    const id=parsePosSafeInt(it.id),name=safe(it.name,120),value=safe(typeof it.value==="number"?String(it.value):it.value,500);
    const dvRes=parseOptPosSafeInt(it.dictionaryValueId??it.dictionary_value_id);
    const cxRes=parseOptPosSafeInt(it.complexId??it.complex_id);
    if(id===null||(dvRes.provided&&dvRes.val===null)||(cxRes.provided&&cxRes.val===null)||(!value&&dvRes.val===null)){invalid++;return;}
    const dv=dvRes.val,cx=cxRes.val;
    const sig=id+"\u0001"+value+"\u0001"+(dv!==null?dv:"");if(seen.has(sig))return;seen.add(sig);
    total++;
    if(out.length<80){
      const rec={id,name,value};if(dv!==null)rec.dictionaryValueId=dv;
      if(cx!==null)rec.complexId=cx;
      out.push(rec)}}catch(_e){invalid++}};
  let customIter=false;try{customIter=raw[Symbol.iterator]!==Array.prototype[Symbol.iterator]}catch(_e){return {attributes:out,truncated:false,total:0,invalid:1}}
  if(customIter){try{for(const it of raw)processEntry(it)}catch(_e){invalid++}}
  else{let len;try{len=raw.length}catch(_e){return {attributes:out,truncated:false,total:0,invalid:1}}
    if(!Number.isInteger(len)||len<0)return {attributes:out,truncated:false,total:0,invalid:1};
    for(let i=0;i<len;i++){let it;try{it=raw[i]}catch(_e){invalid++;continue}processEntry(it)}}
  return {attributes:out,truncated:total>80,total,invalid}}
function cleanListingAttributes_raw(raw){return cleanListingAttributesMeta(raw).attributes}
function mergeCategoryAttributes(schema,existing){
  let bad=false,list=[];
  let schemaIsArr=false;try{schemaIsArr=Array.isArray(schema)}catch(_e){bad=true}
  if(schemaIsArr)list=schema;
  else if(schema&&typeof schema==="object"){let res;try{res=schema.result}catch(_e){bad=true}
    let resIsArr=false;try{resIsArr=Array.isArray(res)}catch(_e){bad=true}
    if(resIsArr)list=res}
  const have=cleanListingAttributes(existing);const haveIds=new Set(have.map(a=>a.id));
  const required=[],missing=[];
  let len=0;try{len=list.length}catch(_e){bad=true}
  if(!Number.isInteger(len)||len<0){bad=true;len=0}
  if(len>10000)bad=true;
  for(let i=0;i<Math.min(len,10000);i++){let a;try{a=list[i]}catch(_e){bad=true;continue}
    if(!a||typeof a!=="object")continue;
    let idRaw;try{idRaw=a.id}catch(_e){bad=true;continue}
    let id;try{id=Number(idRaw)}catch(_e){bad=true;continue}
    if(!Number.isInteger(id)||id<=0)continue;
    let req;try{req=a.is_required}catch(_e){bad=true;continue}
    if(!req){try{req=a.required}catch(_e){bad=true;continue}}
    if(req){let nameRaw,dictRaw;
      try{nameRaw=a.name}catch(_e){bad=true}
      try{dictRaw=a.dictionary_id}catch(_e){bad=true}
      const rec={id,name:safe(nameRaw,120),dictionary:Boolean(dictRaw)};required.push(rec);
      if(!haveIds.has(id))missing.push(rec)}}
  const out={attributes:have,requiredAttributes:required,missingRequired:missing};
  if(bad)out.inputUnreadable=true;
  return out}
/* 图片公开链接：Drive 分享链接/ID 只生成候选直链；是否已设“知道链接的人可查看”
   必须 confirm=true 才写回草稿与资产，绝不把未确认分享的 ID 冒充公开图。 */
const DRIVE_ID_RE=/^[A-Za-z0-9_-]{10,128}$/;
function driveFileIdFromRef(v){
  let t;
  try{t=safe(v,2048)}catch(_e){return""}
  if(!t)return"";
  if(DRIVE_ID_RE.test(t))return t;
  let u;
  try{u=new URL(t)}catch(_e){return""}
  if(u.protocol!=="https:"||u.hostname!=="drive.google.com"||u.username||u.password)return"";
  const p=u.pathname;
  if(p.startsWith("/file/d/")){
    const seg=p.slice(8).split("/")[0];
    return DRIVE_ID_RE.test(seg)?seg:"";
  }
  if(p==="/open"||p==="/uc"){
    const ids=u.searchParams.getAll("id");
    if(ids.length!==1)return"";
    return DRIVE_ID_RE.test(ids[0])?ids[0]:"";
  }
  return"";
}
function drivePublicUrl(id){
  try{
    if(typeof id!=="string")return"";
    const t=id.trim();
    return DRIVE_ID_RE.test(t)?"https://drive.google.com/uc?export=view&id="+t:"";
  }catch(_e){return""}
}
function cleanHttpsUrl(v){const t=safe(v,2048);return /^https:\/\/[^\s"'<>]{1,2000}$/.test(t)?t:""}
const IMAGE_STRIP_PARAMS=new Set(["v","version","t","ts","timestamp","cache","cb","_","rand","random","w","h","width","height","q","quality","fit","crop","resize"]);
function canonicalImageKey(v){
  const u=cleanHttpsUrl(v);
  if(!u||/^https:\/\/[/?#]/i.test(u))return null;
  let parsed;
  try{parsed=new URL(u)}catch(_e){return null}
  if(parsed.protocol!=="https:"||!parsed.hostname)return null;
  let pathname=parsed.pathname.replace(/%([0-9A-Fa-f]{2})/g,(m,hex)=>{
    const code=parseInt(hex,16);
    if((code>=0x41&&code<=0x5A)||(code>=0x61&&code<=0x7A)||(code>=0x30&&code<=0x39)||code===0x2D||code===0x2E||code===0x5F||code===0x7E){
      return String.fromCharCode(code);
    }
    return "%"+hex.toUpperCase();
  });
  pathname=pathname.replace(/\/{2,}/g,"/");
  if(pathname.length>1){pathname=pathname.replace(/\/+$/,"");if(!pathname)pathname="/"}
  const params=[];
  for(const[k,val]of parsed.searchParams.entries()){
    const kl=k.toLowerCase();
    if(IMAGE_STRIP_PARAMS.has(kl)||kl.startsWith("utm_"))continue;
    params.push([k,val]);
  }
  params.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:a[1]<b[1]?-1:a[1]>b[1]?1:0);
  const qs=params.map(([k,val])=>encodeURIComponent(k)+"="+encodeURIComponent(val)).join("&");
  return parsed.origin+pathname+(qs?"?"+qs:"");
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function validateImageGate_raw(images,opts){
  opts=opts&&typeof opts==="object"?opts:{};
  const validImages=[],seen=new Set();
  let duplicateCount=0,nonHttpsCount=0;
  for(const v of(Array.isArray(images)?images:[])){
    const key=canonicalImageKey(v);
    if(!key){nonHttpsCount++;continue}
    if(seen.has(key)){duplicateCount++;continue}
    seen.add(key);validImages.push(cleanHttpsUrl(v));
  }
  const required=8,count=validImages.length,missing=Math.max(0,required-count),reasons=[];
  if(missing>0)reasons.push("有效 https 去重图片不足 8 张（当前 "+count+" 张，还差 "+missing+" 张）");
  const imageApproved=opts.imageApproved===true,cleanMasterSaved=opts.cleanMasterSaved===true;
  if(!imageApproved)reasons.push("未批图（须 imageApproved=true）");
  if(!cleanMasterSaved)reasons.push("未留干净底稿（须 cleanMasterSaved=true）");
  return{ok:reasons.length===0,required,count,missing,duplicateCount,nonHttpsCount,
    imageApproved,cleanMasterSaved,
    validImages,reasons,message:reasons.length?reasons.join("；"):"8图硬门禁通过"};
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function validateImageGate(images,opts){try{return validateImageGate_raw(images,opts)}catch(_e){
  let r;try{r=validateImageGate_raw(images,{})}catch(_e2){r=validateImageGate_raw([],{})}
  r.ok=false;r.reasons.unshift("图片门禁输入不可读");r.message=r.reasons.join("；");return r}}
function validateImageFidelityGate_raw(input){
  const inp=input&&typeof input==="object"&&!Array.isArray(input)?input:{};
  const reasons=[];
  const sampleApproved=inp.sampleApproved===true;
  if(!sampleApproved)reasons.push("未批图（sampleApproved !== true）");

  const sc=inp.sampleComparison&&typeof inp.sampleComparison==="object"&&!Array.isArray(inp.sampleComparison)?inp.sampleComparison:{};
  const compared=sc.compared===true;
  const validAgainst=["original","video_frame","both"].includes(sc.comparedAgainst)?sc.comparedAgainst:"";
  const originalRefs=(Array.isArray(sc.originalRefs)?sc.originalRefs:[]).map(r=>typeof r==="string"?r.trim():"").filter(Boolean);
  const videoFrameRefs=(Array.isArray(sc.videoFrameRefs)?sc.videoFrameRefs:[]).map(r=>typeof r==="string"?r.trim():"").filter(Boolean);
  const deviations=Array.isArray(sc.deviations)?sc.deviations:[];
  const unresolvedDeviations=deviations.filter(d=>!d||d.resolved!==true);

  if(!compared||!validAgainst){
    reasons.push("无有效对照（须 compared=true 且 comparedAgainst 为 original/video_frame/both）");
  }else{
    if((validAgainst==="original"||validAgainst==="both")&&originalRefs.length===0){
      reasons.push("对照模式为 "+validAgainst+" 但缺少 originalRefs");
    }
    if((validAgainst==="video_frame"||validAgainst==="both")&&videoFrameRefs.length===0){
      reasons.push("对照模式为 "+validAgainst+" 但缺少 videoFrameRefs");
    }
  }
  if(unresolvedDeviations.length>0){
    const descs=unresolvedDeviations.map(d=>d&&d.desc?String(d.desc):"未命名偏差").join("、");
    reasons.push("存在未解决偏差（"+unresolvedDeviations.length+" 项）："+descs);
  }

  const variants=Array.isArray(inp.variants)?inp.variants:[];
  const variantImages=Array.isArray(inp.variantImages)?inp.variantImages:[];
  const checkedVariants=[];
  const mainImageOwner=new Map();

  for(let i=0;i<variants.length;i++){
    const v=variants[i]&&typeof variants[i]==="object"?variants[i]:{};
    const label=typeof v.label==="string"&&v.label.trim()?v.label.trim():([v.style,v.color,v.size].filter(Boolean).join("/")||("变体#"+i));
    const vi=variantImages.find(item=>item&&typeof item==="object"&&(item.variantIndex===i||(typeof item.label==="string"&&item.label.trim()===label)));
    const vReasons=[];
    let mainImage="",referenceRef="",colorMatchesVariant=false,structureMatchesReference=false;
    if(!vi){
      vReasons.push("变体 "+label+" 缺少 variantImages 条目");
    }else{
      mainImage=typeof vi.mainImage==="string"?vi.mainImage.trim():"";
      referenceRef=typeof vi.referenceRef==="string"?vi.referenceRef.trim():"";
      colorMatchesVariant=vi.colorMatchesVariant===true;
      structureMatchesReference=vi.structureMatchesReference===true;
      if(!mainImage)vReasons.push("变体 "+label+" 缺少 mainImage");
      if(!referenceRef)vReasons.push("变体 "+label+" 缺少 referenceRef（原图/视频帧参照）");
      if(!colorMatchesVariant)vReasons.push("变体 "+label+" 颜色与变体不一致（colorMatchesVariant !== true）");
      if(!structureMatchesReference)vReasons.push("变体 "+label+" 结构与参照不一致（structureMatchesReference !== true）");
      if(mainImage){
        const mainKey=canonicalImageKey(mainImage);
        if(!mainKey){
          vReasons.push("变体 "+label+" mainImage 无效（主图须为 https）");
        }else{
          const strKey=x=>x==null?"":(typeof x==="string"?x.trim():"\0invalid:"+i);
          const colorKey=strKey(v.color);
          const styleKey=strKey(v.style);
          if(mainImageOwner.has(mainKey)){
            const prev=mainImageOwner.get(mainKey);
            if(prev.colorKey!==colorKey||prev.styleKey!==styleKey){
              vReasons.push("不同颜色或款式变体共用同一 mainImage（串色/复用）："+label+" 与 "+prev.label);
            }
          }else{
            mainImageOwner.set(mainKey,{label,colorKey,styleKey});
          }
        }
      }
    }
    reasons.push(...vReasons);
    checkedVariants.push({index:i,label,ok:vReasons.length===0,mainImage,referenceRef,colorMatchesVariant,structureMatchesReference});
  }

  return{
    ok:reasons.length===0,
    reasons,
    checkedVariants,
    comparison:{
      sampleApproved,
      compared,
      comparedAgainst:validAgainst,
      originalRefsCount:originalRefs.length,
      videoFrameRefsCount:videoFrameRefs.length,
      unresolvedDeviationsCount:unresolvedDeviations.length
    }
  };
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function validateImageFidelityGate(input){try{return validateImageFidelityGate_raw(input)}catch(_e){
  const r=validateImageFidelityGate_raw({});r.reasons.unshift("实物对照门禁输入不可读");return r}}
function cleanVideo_raw(raw,prev){
  if(raw===undefined){
    if(prev===undefined||prev===null)return{video:null};
    if(typeof prev!=="object")return{error:"视频 video 须为对象"};
    raw=prev;
  }
  if(raw===null||raw==="")return{video:null};
  {let _ok=false;try{if(Array.isArray(raw)){if(!raw.length)return{video:null}}else _ok=!!raw&&typeof raw==="object"}catch(_e){return{error:"视频不可读"}}if(!_ok)return{error:"视频 video 须为对象"}}
  {let _empty=false;try{_empty=!Object.keys(raw).length}catch(_e){return{error:"视频不可读"}}if(_empty)return{video:null}}
  const urlV=safeGet(raw,"url");if(urlV===UNREADABLE)return{error:"视频字段 url 不可读"};
  const coverV=safeGet(raw,"coverUrl");if(coverV===UNREADABLE)return{error:"视频字段 coverUrl 不可读"};
  const url=cleanHttpsUrl(urlV),coverRaw=safe(coverV,2048);
  const isPublicHttps=(u)=>{
    if(!u||/^https:\/\/\//i.test(u))return false;
    let parsed;
    try{parsed=new URL(u);}catch(_e){return false;}
    if(parsed.protocol!=="https:")return false;
    const h=parsed.hostname;
    return !!h&&(h.includes(".")||h.startsWith("["));
  };
  const coverId=driveFileIdFromRef(coverRaw);
  const coverUrl=cleanHttpsUrl(coverRaw)&&!coverId?coverRaw:(coverId?drivePublicUrl(coverId):"");
  if(!url||!isPublicHttps(url))return{error:"视频链接须为 https 公开链接"};
  if(coverRaw&&(!coverUrl||(!coverId&&!isPublicHttps(coverUrl))))return{error:"视频封面须为 https 链接或 Google 网盘文件 ID/分享链接"};
  const num=(v,max)=>{
    if(v===undefined||v===null||v==="")return null;
    let n;
    if(typeof v==="number"){if(!Number.isFinite(v))return null;n=v;}
    else if(typeof v==="string"){const t=v.trim();if(!/^\d+(\.\d+)?$/.test(t))return null;n=Number(t);if(!Number.isFinite(n))return null;}
    else return null;
    if(!(n>0&&n<=max))return null;
    const r=Math.round(n*100)/100;
    return r>0?r:null;
  };
  const intNum=(v,max)=>{
    if(v===undefined||v===null||v==="")return null;
    let n;
    if(typeof v==="number"){if(!Number.isInteger(v))return null;n=v;}
    else if(typeof v==="string"){const t=v.trim();if(!/^\d+$/.test(t))return null;n=Number(t);if(!Number.isInteger(n))return null;}
    else return null;
    return n>0&&n<=max?n:null;
  };
  const durationV=safeGet(raw,"durationSec");if(durationV===UNREADABLE)return{error:"视频字段 durationSec 不可读"};
  const widthV=safeGet(raw,"width");if(widthV===UNREADABLE)return{error:"视频字段 width 不可读"};
  const heightV=safeGet(raw,"height");if(heightV===UNREADABLE)return{error:"视频字段 height 不可读"};
  const sizeV=safeGet(raw,"sizeMb");if(sizeV===UNREADABLE)return{error:"视频字段 sizeMb 不可读"};
  const durationSec=num(durationV,30),width=intNum(widthV,10000),height=intNum(heightV,10000),sizeMb=num(sizeV,20);
  if((durationV!=null&&durationV!==""&&durationSec===null)||(widthV!=null&&widthV!==""&&width===null)||
     (heightV!=null&&heightV!==""&&height===null)||(sizeV!=null&&sizeV!==""&&sizeMb===null))
    return{error:"视频时长/宽高/大小须为有效正数（时长 8-30 秒、大小 ≤20MB）"};
  if(durationSec!==null&&durationSec<8)return{error:"视频时长须为 8-30 秒"};
  if(width!==null&&height!==null&&!(height>width))return{error:"视频须为竖版（高度须大于宽度）"};
  const statusV=safeGet(raw,"status");if(statusV===UNREADABLE)return{error:"视频字段 status 不可读"};
  const status=safe(statusV||"ready",20);
  if(!["draft","ready","approved"].includes(status))return{error:"视频状态须为 draft/ready/approved"};
  if(status==="approved"&&(durationSec===null||width===null||height===null||sizeMb===null))
    return{error:"已批准（approved）视频须提供完整时长、宽高与大小"};
  const noteV=safeGet(raw,"note");if(noteV===UNREADABLE)return{error:"视频字段 note 不可读"};
  return{video:{url,coverUrl,durationSec,width,height,sizeMb,status,
    note:safe(noteV,300)}}}
/* 导出纯函数入参门禁（2026-12-23 Codex 做设计、Antigravity 互查）：撤销 Proxy/throwing
   getter 不抛错；被采用字段单读、未采用不读；不可读 fail-closed 不误报成功/不产假
   利润/不发假货号/不误命中。合法语义不变。 */
function pureObj(v){try{return !!v&&typeof v==="object"&&!Array.isArray(v)}catch(_e){return false}}
function convertImagePublicLinks(item,confirm){
  const fail=(message,links)=>({ok:false,status:422,message,links:links||[]});
  if(!item||typeof item!=="object")return fail("没有可转换的图片（草稿图片或已批准网盘原图为空）");
  if(!pureObj(item))return fail("图片字段不可读，未转换");
  const draftRaw=safeGet(item,"listingDraft"),lcRaw=safeGet(item,"assetLifecycle");
  if(draftRaw===UNREADABLE||lcRaw===UNREADABLE)return fail("图片字段不可读，未转换");
  const d=pureObj(draftRaw)?draftRaw:{},lc=pureObj(lcRaw)?lcRaw:{};
  const imagesRaw=pureObj(draftRaw)?safeGet(d,"images"):undefined;
  const assetsRaw=pureObj(lcRaw)?safeGet(lc,"assets"):undefined;
  if(imagesRaw===UNREADABLE||assetsRaw===UNREADABLE)return fail("图片字段不可读，未转换");
  const imgSnap=pureArr(imagesRaw,10000),assetSnap=pureArr(assetsRaw,10000);
  if(imgSnap.truncated||assetSnap.truncated)return fail("图片条目过多，未转换");
  const draftImages=imgSnap.notArray?[]:imgSnap.items;
  const lcAssets=[];
  for(const a of (assetSnap.notArray?[]:assetSnap.items)){
    if(!pureObj(a))continue;
    const status=safeGet(a,"status");
    if(status===UNREADABLE){lcAssets.push({a,status:null,id:null,badStatus:true});continue}
    if(status!=="approved"){lcAssets.push({a,status,id:null});continue}
    const id=safeGet(a,"driveFileId");
    if(id===UNREADABLE){lcAssets.push({a,status,id:null,badId:true});continue}
    lcAssets.push({a,status,id})}
  const refs=[...draftImages,...lcAssets.filter(x=>x.status==="approved").map(x=>x.id)];
  const links=[],seen=new Set();
  for(const ref of refs){const id=driveFileIdFromRef(ref);const url=id?drivePublicUrl(id):cleanHttpsUrl(ref);
    if(url&&!seen.has(url)){seen.add(url);links.push({driveFileId:id||null,publicUrl:url,source:id?"google-drive":"https"})}}
  if(!links.length)return fail("没有可转换的图片（草稿图片或已批准网盘原图为空）",links);
  if(confirm!==true)return{ok:true,dryRun:true,submitted:false,links,
    message:"dry-run 预览，未写回；请先在 Google 网盘把图片设为“知道链接的人可查看”，确认后 confirm=true 才写公开链接"};
  /* 写回完整性：坏条目被跳过时写回会删条目，整体禁止提交 */
  if(imgSnap.bad||assetSnap.bad||lcAssets.some(x=>x.badId))return fail("图片条目不可读，未写回",links);
  const byId=new Map(links.filter(x=>x.driveFileId).map(x=>[x.driveFileId,x.publicUrl]));
  const images=draftImages.map(ref=>byId.get(driveFileIdFromRef(ref))||ref);
  const assets=[];
  for(const x of lcAssets){
    if(x.status==="approved"&&byId.has(x.id)){
      let keys;try{keys=Reflect.ownKeys(x.a)}catch(_e){return fail("已批准原图不可读，未写回",links)}
      const copy={};
      for(const k of keys){if(typeof k!=="string")continue;
        let desc;try{desc=Object.getOwnPropertyDescriptor(x.a,k)}catch(_e){return fail("已批准原图不可读，未写回",links)}
        if(!desc||!desc.enumerable)continue;
        const v=safeGet(x.a,k);if(v===UNREADABLE)return fail("已批准原图不可读，未写回",links);
        Object.defineProperty(copy,k,{value:v,writable:true,enumerable:true,configurable:true})}
      copy.publicUrl=byId.get(x.id);copy.sharingConfirmed=true;copy.publicStatus="confirmed";
      assets.push(copy);
    }else assets.push(x.a)}
  return{ok:true,dryRun:false,submitted:true,links,images,assets,
    message:"图片公开链接已写回草稿与已批准原图（分享权限由确认人负责）"}}
function cleanListingDraft_raw(rawIn,itemIn){
  const errors=[], add=(field,message)=>errors.push({field,message});
  /* 入口逐字段快照（2026-12-23）：raw/item 任一 throwing getter/撤销 Proxy 不再经 wrapper
     重试整草稿清空/丢上下文；被采用字段不可读记专属 error 且 fail-closed，合法字段保留。
     后续逻辑只读快照，防 TOCTOU 二次读。 */
  const unreadSeen=new Set();
  const unread=(field,label)=>{const m=label+"不可读";if(!unreadSeen.has(field+m)){unreadSeen.add(field+m);add(field,m)}};
  const isObj=v=>{try{return !!v&&typeof v==="object"&&!Array.isArray(v)}catch(_e){return false}};
  const snapObj=(o,keys,field,label)=>{const out={};if(!isObj(o))return out;
    for(const k of keys){const v=safeGet(o,k);if(v===UNREADABLE)unread(field,label+"字段 "+k+" ");else if(v!==undefined)out[k]=v}return out};
  const snapArr=(arr,field,label)=>{let isA=false;try{isA=Array.isArray(arr)}catch(_e){unread(field,label);return[]}
    if(!isA)return arr;let len;try{len=arr.length}catch(_e){unread(field,label);return[]}
    if(!Number.isInteger(len)||len<0){unread(field,label);return[]}
    if(len>10000)unread(field,label+"条目过多（"+len+"）");
    const out=[];for(let i=0;i<Math.min(len,10000);i++){let v;try{v=arr[i]}catch(_e){unread(field,label+"第"+(i+1)+"条");out.push(undefined);continue}out.push(v)}return out};
  const snapEntry=(o,field,label)=>{if(!isObj(o))return o;const out={};let keys=[];
    try{keys=Reflect.ownKeys(o)}catch(_e){unread(field,label);return out}
    for(const k of keys){if(typeof k!=="string"||k==="__proto__"||k==="constructor"||k==="prototype")continue;
      let d;try{d=Object.getOwnPropertyDescriptor(o,k)}catch(_e){unread(field,label+"字段 "+k+" ");continue}
      if(!d||!d.enumerable)continue;const v=safeGet(o,k);
      if(v===UNREADABLE){unread(field,label+"字段 "+k+" ");continue}out[k]=v}return out};
  let rawIsObj=false;try{rawIsObj=!!rawIn&&typeof rawIn==="object"&&!Array.isArray(rawIn)}catch(_e){unread("listingDraft","草稿 ")}
  const raw=rawIsObj?snapObj(rawIn,["store","offerId","titleRu","categoryId","warehouseId","typeId","categoryName","warehouseName","price","stock","package","images","requireEightImages","imageGate","descriptionRu","hashtags","variants","attributes","contentRating","requiredAttributes","missingRequired","video"],"listingDraft","草稿"):{};
  if(isObj(raw.price))raw.price=snapObj(raw.price,["highest","card","old"],"price","价格");
  if(isObj(raw.package))raw.package=snapObj(raw.package,["length","width","height","weight"],"package","包装");
  if(isObj(raw.imageGate))raw.imageGate=snapObj(raw.imageGate,["imageApproved","cleanMasterSaved"],"imagesGate","图片门禁");
  else if(rawIsObj){for(const k of["imageApproved","cleanMasterSaved"]){const v=safeGet(rawIn,k);
    if(v===UNREADABLE)unread("imagesGate","草稿字段 "+k+" ");else if(v!==undefined)raw[k]=v}}
  if(isObj(raw.contentRating))raw.contentRating=snapObj(raw.contentRating,["rating"],"contentRating","内容评级");
  if(Array.isArray(raw.images))raw.images=snapArr(raw.images,"images","图片");
  if(Array.isArray(raw.hashtags))raw.hashtags=snapArr(raw.hashtags,"hashtags","标签");
  if(Array.isArray(raw.attributes))raw.attributes=snapArr(raw.attributes,"attributes","属性").map(a=>snapEntry(a,"attributes","属性条目"));
  if(Array.isArray(raw.requiredAttributes))raw.requiredAttributes=snapArr(raw.requiredAttributes,"requiredAttributes","必填属性清单").map(a=>isObj(a)?snapObj(a,["id","name","dictionary"],"requiredAttributes","必填属性条目"):a);
  if(Array.isArray(raw.missingRequired))raw.missingRequired=snapArr(raw.missingRequired,"missingRequired","缺失必填属性").map(a=>isObj(a)?snapObj(a,["id","name","dictionary"],"missingRequired","缺失必填条目"):a);
  if(Array.isArray(raw.variants))raw.variants=snapArr(raw.variants,"variants","变体").map(v=>{
    if(!isObj(v))return v;const out=snapObj(v,["offerId","titleRu","color","size","spec","price","stock","images","primaryImage","attributes"],"variants","变体");
    if(isObj(out.price))out.price=snapObj(out.price,["highest","card","old"],"variants","变体价格");
    if(Array.isArray(out.images))out.images=snapArr(out.images,"variants","变体图片");
    if(Array.isArray(out.attributes))out.attributes=snapArr(out.attributes,"variants","变体属性").map(a=>snapEntry(a,"variants","变体属性条目"));
    return out});
  let itemIsObj=false;try{itemIsObj=!!itemIn&&typeof itemIn==="object"&&!Array.isArray(itemIn)}catch(_e){unread("item","商品上下文 ")}
  const item=itemIsObj?snapObj(itemIn,["assetLifecycle","pricing","skus","specSelection","skuCount","specs"],"item","商品上下文"):{};
  if(itemIsObj&&raw.video===undefined){const vv=safeGet(itemIn,"video");
    if(vv===UNREADABLE)unread("video","商品上下文字段 video ");else if(vv!==undefined)item.video=vv}
  if(isObj(item.assetLifecycle)){const lc=snapObj(item.assetLifecycle,["evidenceStatus","assets"],"evidence","资产生命周期");
    if(Array.isArray(lc.assets))lc.assets=snapArr(lc.assets,"originals","原图").map(a=>isObj(a)?snapObj(a,["status"],"originals","原图条目"):a);
    item.assetLifecycle=lc}
  if(Array.isArray(item.skus))item.skus=snapArr(item.skus,"selectedSkus","规格明细").map(a=>snapEntry(a,"selectedSkus","规格条目"));
  if(isObj(item.specSelection)){const sel=snapObj(item.specSelection,["matchedSkuCount","axes"],"selectedSkus","规格筛选");
    if(isObj(sel.axes)){let aks=[];try{aks=Reflect.ownKeys(sel.axes)}catch(_e){unread("selectedSkus","规格筛选轴 ")}
      const axes={};for(const k of aks){if(typeof k!=="string")continue;const v=safeGet(sel.axes,k);
        if(v===UNREADABLE){unread("selectedSkus","规格筛选轴 "+k+" ");continue}
        axes[k]=Array.isArray(v)?snapArr(v,"selectedSkus","规格筛选轴值"):v}
      sel.axes=axes}
    item.specSelection=sel}
  const cleanNoTrunc=v=>typeof v==="string"?safe(v,v.length+1):"";
  const store=safe(raw.store,10),offerId=safe(raw.offerId,80),titleRu=cleanNoTrunc(raw.titleRu);
  const parsePositiveSafeId=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?String(v):null;
    if(typeof v==="string"){
      const t=safe(v,100);
      if(/^\d+$/.test(t)){const n=Number(t);if(Number.isSafeInteger(n)&&n>0)return t;}
    }
    return null;
  };
  const isIdTypeInvalid=v=>v!=null&&!(typeof v==="string"&&safe(v,100)==="")&&typeof v!=="number"&&typeof v!=="string";
  const isIdBlank=v=>v===undefined||v===null||(typeof v==="string"&&safe(v,100)==="");
  const categoryIdParsed=parsePositiveSafeId(raw.categoryId);
  const warehouseIdParsed=parsePositiveSafeId(raw.warehouseId);
  const typeIdBlank=isIdBlank(raw.typeId);
  const typeIdParsed=typeIdBlank?"":parsePositiveSafeId(raw.typeId);
  const categoryIdTypeInvalid=isIdTypeInvalid(raw.categoryId);
  const warehouseIdTypeInvalid=isIdTypeInvalid(raw.warehouseId);
  const typeIdTypeInvalid=isIdTypeInvalid(raw.typeId);
  const categoryId=categoryIdParsed||"",warehouseId=warehouseIdParsed||"",typeId=typeIdParsed||"";
  const categoryName=cleanNoTrunc(raw.categoryName),warehouseName=cleanNoTrunc(raw.warehouseName);
  const price=raw.price&&typeof raw.price==="object"?raw.price:{};
  const prices={highest:optPrice(price.highest),card:optPrice(price.card),old:optPrice(price.old)};
  const stockValid=x=>(typeof x==="number"&&Number.isInteger(x)&&x>0)||(typeof x==="string"&&/^\d+$/.test(x.trim())&&Number.isFinite(Number(x.trim()))&&Number(x.trim())>0);
  const stockTypeInvalid=raw.stock!=null&&raw.stock!==""&&typeof raw.stock!=="number"&&typeof raw.stock!=="string";
  const stock=stockValid(raw.stock)?(typeof raw.stock==="number"?raw.stock:Number(raw.stock.trim())):null;
  const pack=raw.package&&typeof raw.package==="object"&&!Array.isArray(raw.package)?raw.package:{};
  const pkgNum=v=>typeof v==="number"?(Number.isFinite(v)&&v>0?v:null):(typeof v==="string"&&/^\d+(\.\d+)?$/.test(v.trim())&&Number.isFinite(Number(v.trim()))&&Number(v.trim())>0?Number(v.trim()):null);
  const pkg={};
  const packageBadFields=[];
  for(const k of["length","width","height","weight"]){const n=pkgNum(pack[k]);pkg[k]=n;if(n===null)packageBadFields.push(k);}
  const images=Array.isArray(raw.images)?raw.images:[];
  if(!["old","new"].includes(store))add("store","请选择店铺");
  if(!(store==="old"?/^hooy1ann-\d{8}-\d{2}$/:store==="new"?/^G\.ice\.\d{6}\.\d{2}$/:/a^/).test(offerId))add("offerId","商品编号格式与店铺不匹配");
  if(!titleRu||!/[Ѐ-ӿ]/.test(titleRu))add("titleRu","请填写俄文标题");
  if(/\p{Script=Han}/u.test(titleRu))add("titleRu","俄文标题不能包含中文字符");
  if(titleRu.length>300)add("titleRu","俄文标题过长（最多 300 字，当前 "+titleRu.length+" 字），请精简");
  if(categoryName.length>120)add("categoryName","类目名称过长（最多 120 字，当前 "+categoryName.length+" 字），请精简");
  if(warehouseName.length>120)add("warehouseName","仓库名称过长（最多 120 字，当前 "+warehouseName.length+" 字），请精简");
  if(categoryIdParsed===null)add("categoryId","类目 ID 须为正整数数字 ID");
  if(warehouseIdParsed===null)add("warehouseId","仓库 ID 须为正整数数字 ID");
  if(!typeIdBlank&&typeIdParsed===null)add("typeId","类型 ID 须为正整数数字 ID");
  if(Object.values(prices).some(v=>v===null))add("price","请填写有效价格");
  else if(!(prices.card<=prices.highest&&prices.highest<=prices.old))add("price","价格须满足卡价≤最高价≤划线价");
  if(stock===null)add("stock","库存须为大于零的整数（数字或数字字符串）");
  if(packageBadFields.length)add("package","包装尺寸和重量无效（"+packageBadFields.join("、")+"），须为大于零的数字");
  const imgOk=v=>typeof v==="string"&&(/^[A-Za-z0-9_-]{1,128}$/.test(v)||/^https:\/\/[^\s]{1,2000}$/.test(v));
  const imagesInvalid=images.filter(v=>!imgOk(v)).length;
  const cleanImages=[...new Set(images.filter(imgOk))];
  if(!cleanImages.length)add("images","至少一张图片，且只能使用 Google 网盘文件 ID 或 https 图片链接");
  if(imagesInvalid>0)add("images","有 "+imagesInvalid+" 张图片链接无效（须为 https 链接或 Google 网盘文件 ID），已被丢弃，请修正后重新保存");
  const imageGateEnabled=raw.requireEightImages===true||Boolean(raw.imageGate);
  const imageGateOpts=raw.imageGate&&typeof raw.imageGate==="object"&&!Array.isArray(raw.imageGate)
    ?raw.imageGate:{imageApproved:raw.imageApproved,cleanMasterSaved:raw.cleanMasterSaved};
  const imageGate=imageGateEnabled?validateImageGate(images,imageGateOpts):null;
  if(imageGate&&!imageGate.ok)add("imagesGate",imageGate.message);
  const lc=item.assetLifecycle||{};
  if(lc.evidenceStatus!=="ready")add("evidence","证据尚未就绪");
  if(!item.pricing)add("pricing","尚未保存定价测算");
  if(!(lc.assets||[]).some(a=>a.status==="approved"))add("originals","缺少已批准原图");
  const vr=cleanVideo(raw.video===undefined?item.video:raw.video);
  if(vr.error)add("video",vr.error);
  const selSkus=selectedSkus(item);
  /* SKU 口径与采集箱一致（skuCountOf）：列表不剥离明细，但采集可能只有 skuCount/规格文本、
     无 skus 明细（如真机 SKU×54 明细为空）。已知多规格却无明细时如实报未就绪，
     不能报成 0，也不能假装明细齐全放行 ready。 */
  const skuDetailCount=Array.isArray(item.skus)?item.skus.length:0;
  const matchedRaw=item.specSelection&&item.specSelection.matchedSkuCount;
  const matchedCount=Number.isInteger(matchedRaw)&&matchedRaw>0?matchedRaw:0;
  const knownSkuCount=Math.max(skuCountOf(item),matchedCount);
  if(skuDetailCount&&!selSkus.length)add("selectedSkus","口头筛选未命中任何规格");
  else if(skuDetailCount&&matchedCount&&matchedCount!==selSkus.length)
    add("selectedSkus","规格筛选计数（"+matchedCount+"）与明细命中（"+selSkus.length+"）不一致，请重新口头筛选");
  else if(!skuDetailCount&&knownSkuCount>1)
    add("selectedSkus","已知 SKU × "+knownSkuCount+" 但规格明细未采集，无法确认上架规格，请重新采集该商品");
  const descriptionRu=cleanNoTrunc(raw.descriptionRu);
  if(descriptionRu.length>5000)add("descriptionRu","俄文描述过长（最多 5000 字，当前 "+descriptionRu.length+" 字），请精简");
  const rawHashtags=Array.isArray(raw.hashtags)?raw.hashtags.map(x=>typeof x==="string"?x.trim():x):(typeof raw.hashtags==="string"?raw.hashtags.trim().split(/\s+/).filter(Boolean):(raw.hashtags!=null?[raw.hashtags]:[]));
  const hashtagOk=x=>typeof x==="string"&&/^#[A-Za-zА-Яа-яЁё0-9_]{1,30}$/.test(x);
  const hashtagsInvalid=rawHashtags.filter(x=>!hashtagOk(x)).length;
  const validHashtags=[...new Set(rawHashtags.filter(hashtagOk))];
  const hashtagsTruncated=validHashtags.length>30;
  const hashtags=validHashtags.slice(0,30);
  if(hashtagsInvalid>0)add("hashtags","有 "+hashtagsInvalid+" 个标签无效（须为 # 开头、仅俄英文字母数字下划线、# 后不超过 30 字符），已被丢弃，请修正后重新保存");
  if(hashtagsTruncated)add("hashtags","标签一次最多 30 个（本次 "+validHashtags.length+" 个），请精简");
  if(!hashtags.length)add("hashtags","标签 hashtags 不能为空，请至少提供 1 个有效标签（如 #пример）");
  const variantsTypeInvalid=raw.variants!=null&&!Array.isArray(raw.variants);
  if(variantsTypeInvalid)add("variants","变体 variants 须为数组，当前类型无效，已被忽略，请修正后重新保存");
  const rawVariants=Array.isArray(raw.variants)?raw.variants:[];
  const variantsTruncated=rawVariants.length>100;
  if(variantsTruncated)add("variants","变体一次最多 100 个（本次 "+rawVariants.length+" 个），请拆分上架");
  let maxVariantAttrTotal=0;
  const rawVariantsSlice=rawVariants.slice(0,100);
  const vStockOk=x=>(typeof x==="number"&&Number.isInteger(x)&&x>0)||(typeof x==="string"&&/^\d+$/.test(x.trim())&&Number.isFinite(Number(x.trim()))&&Number(x.trim())>0);
  const variantsWithMeta=rawVariantsSlice.map(v=>{
    const vm=cleanListingAttributesMeta(v&&v.attributes);
    if(vm.truncated&&vm.total>maxVariantAttrTotal)maxVariantAttrTotal=vm.total;
    const rawVImgs=Array.isArray(v&&v.images)?v.images:[];
    return {
    offerId:safe(v&&v.offerId,80),titleRu:cleanNoTrunc(v&&v.titleRu),
    color:cleanNoTrunc(v&&v.color),size:cleanNoTrunc(v&&v.size),spec:cleanNoTrunc(v&&v.spec),
    price:{highest:optPrice(v&&v.price&&v.price.highest),card:optPrice(v&&v.price&&v.price.card),old:optPrice(v&&v.price&&v.price.old)},
    stock:v&&vStockOk(v.stock)?(typeof v.stock==="number"?v.stock:Number(v.stock.trim())):null,
    images:[...new Set(rawVImgs.filter(imgOk))],
    primaryImage:imgOk(v&&v.primaryImage)?v.primaryImage:(rawVImgs.find(imgOk)||""),
    attributes:vm.attributes,
    _badStock:Boolean(v&&v.stock!=null&&!vStockOk(v.stock)),
    _badImagesType:Boolean(v&&v.images!=null&&!Array.isArray(v.images)),
    _badPrimaryImageInvalid:Boolean(v&&v.primaryImage!=null&&v.primaryImage!==""&&!imgOk(v.primaryImage)),
    _invalidImages:rawVImgs.filter(x=>!imgOk(x)).length,
    _invalidAttributes:vm.invalid}})
    .filter(v=>v.offerId&&v.titleRu&&v.price.highest&&v.price.card&&v.price.old);
  const badStockIds=variantsWithMeta.filter(v=>v._badStock).map(v=>v.offerId);
  const variantsBadStock=badStockIds.length;
  const badImagesTypeIds=variantsWithMeta.filter(v=>v._badImagesType).map(v=>v.offerId);
  const variantsBadImagesType=badImagesTypeIds.length;
  const badPrimaryImageInvalidIds=variantsWithMeta.filter(v=>v._badPrimaryImageInvalid).map(v=>v.offerId);
  const variantsBadPrimaryImageInvalid=badPrimaryImageInvalidIds.length;
  const badImagesIds=variantsWithMeta.filter(v=>v._invalidImages>0).map(v=>v.offerId);
  const variantsBadImages=badImagesIds.length;
  const badAttributesIds=variantsWithMeta.filter(v=>v._invalidAttributes>0).map(v=>v.offerId);
  const variantsBadAttributes=badAttributesIds.length;
  const variants=variantsWithMeta.map(({_invalidImages,_invalidAttributes,_badImagesType,_badPrimaryImageInvalid,_badStock,...v})=>v);
  const variantsDropped=rawVariantsSlice.length-variants.length;
  if(variantsDropped>0)add("variants","有 "+variantsDropped+" 个变体缺少编号/标题/价格，已被丢弃，请补齐后重新保存（本次共 "+rawVariants.length+" 个变体）");
  const variantsSelectedMismatch=variants.length>0&&selSkus.length>0&&variants.length!==selSkus.length;
  if(variantsSelectedMismatch)add("variants","变体数（"+variants.length+"）与口头筛选规格数（"+selSkus.length+"）不一致，请重新口头筛选/补齐变体");
  const badTitleIds=variants.filter(v=>!/[Ѐ-ӿ]/.test(v.titleRu)).map(v=>v.offerId);
  const badPriceIds=variants.filter(v=>!(v.price.card<=v.price.highest&&v.price.highest<=v.price.old)).map(v=>v.offerId);
  if(badTitleIds.length)add("variants","变体标题缺少俄文（"+badTitleIds.length+" 个）："+badTitleIds.join("、"));
  const vOverlong=[];
  variants.forEach((v,i)=>{
    const vid=v.offerId||("第"+(i+1)+"个");
    if(v.titleRu.length>300)vOverlong.push(vid+" 俄文标题（"+v.titleRu.length+"/300）");
    if(v.color.length>80)vOverlong.push(vid+" 颜色（"+v.color.length+"/80）");
    if(v.size.length>80)vOverlong.push(vid+" 尺码（"+v.size.length+"/80）");
    if(v.spec.length>80)vOverlong.push(vid+" 规格（"+v.spec.length+"/80）");
  });
  if(vOverlong.length)add("variants","变体文本过长："+vOverlong.join("、")+"，请精简");
  if(badPriceIds.length)add("variants","变体价格须满足卡价≤最高价≤划线价（"+badPriceIds.length+" 个）："+badPriceIds.join("、"));
  const offerIdCounts=new Map();
  for(const v of variants)offerIdCounts.set(v.offerId,(offerIdCounts.get(v.offerId)||0)+1);
  const dupOfferIds=[...offerIdCounts.entries()].filter(([,c])=>c>1).map(([id])=>id);
  if(dupOfferIds.length)add("variants","变体货号重复（"+dupOfferIds.length+" 个，共 "+variants.length+" 个变体）："+dupOfferIds.join("、"));
  const offerIdRe=store==="old"?/^hooy1ann-\d{8}-\d{2}$/:store==="new"?/^G\.ice\.\d{6}\.\d{2}$/:null;
  const badOfferFormatIds=offerIdRe?variants.filter(v=>!offerIdRe.test(v.offerId)).map(v=>v.offerId):[];
  if(badOfferFormatIds.length)add("variants","变体货号与店铺编号格式不匹配（"+badOfferFormatIds.length+" 个）："+badOfferFormatIds.join("、"));
  const normSpecPart=s=>String(s||"").trim().replace(/\s+/g," ");
  const specGroups=new Map();
  for(const v of variants){
    const cRaw=normSpecPart(v.color),sRaw=normSpecPart(v.size),pRaw=normSpecPart(v.spec);
    if(!cRaw&&!sRaw&&!pRaw)continue;
    const key=cRaw.toLowerCase()+"|"+sRaw.toLowerCase()+"|"+pRaw.toLowerCase();
    const cur=specGroups.get(key);
    if(cur)cur.count++;
    else specGroups.set(key,{count:1,label:[cRaw,sRaw,pRaw].filter(Boolean).join("/")});
  }
  const dupSpecs=[...specGroups.values()].filter(g=>g.count>1).map(g=>g.label);
  if(dupSpecs.length)add("variants","变体规格重复（"+dupSpecs.length+" 组）："+dupSpecs.join("、")+"，请核对颜色/尺码");
  const badPrimaryImageIds=variants.filter(v=>v.primaryImage&&v.primaryImage.startsWith("https://")&&!v.images.includes(v.primaryImage)).map(v=>v.offerId);
  if(badPrimaryImageIds.length)add("variants","变体主图不在变体图片列表内（"+badPrimaryImageIds.length+" 个）："+badPrimaryImageIds.join("、")+"，请把主图加入该变体图片或改主图");
  if(variantsBadStock>0)add("variants","变体库存 stock 无效（须为大于零的整数），已被忽略（"+variantsBadStock+" 个变体）："+badStockIds.join("、")+"，请修正后重新保存");
  if(variantsBadPrimaryImageInvalid>0)add("variants","变体主图 primaryImage 无效（须为 https 链接或 Google 网盘文件 ID），已被忽略/替换（"+variantsBadPrimaryImageInvalid+" 个变体）："+badPrimaryImageInvalidIds.join("、")+"，请修正后重新保存");
  if(variantsBadImagesType>0)add("variants","变体图片 images 须为数组，当前类型无效，已被忽略（"+variantsBadImagesType+" 个变体）："+badImagesTypeIds.join("、")+"，请修正后重新保存");
  if(variantsBadImages>0)add("variants","变体图片含无效链接（"+variantsBadImages+" 个变体）："+badImagesIds.join("、")+"，请修正为 https 链接或 Google 网盘文件 ID");
  if(variantsBadAttributes>0)add("variants","变体属性含无效条目（"+variantsBadAttributes+" 个变体）："+badAttributesIds.join("、")+"，请修正后重新保存");
  if(maxVariantAttrTotal>80)add("variants","变体属性一次最多 80 条（本次 "+maxVariantAttrTotal+" 条），请精简属性");
  const attrMeta=cleanListingAttributesMeta(raw.attributes);
  const attributesInvalid=attrMeta.invalid;
  if(attributesInvalid>0)add("attributes","有 "+attributesInvalid+" 条属性无效（须为数字 id 且有值或字典值 id），已被丢弃，请修正后重新保存");
  if(attrMeta.truncated)add("attributes","属性一次最多 80 条（本次 "+attrMeta.total+" 条），请精简属性");
  const attributesTruncated=attrMeta.truncated||maxVariantAttrTotal>80;
  /* 评级估算落草稿：≤80 直接判 invalid，绕过预览直调真提交也拦得住（2026-12-20 互查收紧） */
  const crRaw=raw.contentRating&&typeof raw.contentRating==="object"&&!Array.isArray(raw.contentRating)?raw.contentRating:null;
  const crRating=crRaw&&typeof crRaw.rating==="number"&&Number.isFinite(crRaw.rating)&&crRaw.rating>=0&&crRaw.rating<=100?crRaw.rating:NaN;
  const contentRating=Number.isFinite(crRating)?{rating:crRating,pass:crRating>80,threshold:80}:null;
  const contentRatingTypeInvalid=raw.contentRating!=null&&!contentRating;
  if(contentRatingTypeInvalid)add("contentRating","内容评级 contentRating 须为 {rating:数字} 形式，当前类型/数值无效，已被忽略，请修正后重新保存");
  else if(contentRating&&!contentRating.pass)add("contentRating","内容评级估算 "+crRating+" 分 ≤80，强制拦截提交（须 >80）");
  const requiredAttributesTypeInvalid=raw.requiredAttributes!=null&&!Array.isArray(raw.requiredAttributes);
  if(requiredAttributesTypeInvalid)add("requiredAttributes","必填属性清单 requiredAttributes 须为数组，当前类型无效，已被忽略，请修正后重新保存");
  const rawRequired=Array.isArray(raw.requiredAttributes)?raw.requiredAttributes:[];
  const missingRequiredTypeInvalid=raw.missingRequired!=null&&!Array.isArray(raw.missingRequired);
  if(missingRequiredTypeInvalid)add("missingRequired","缺失必填属性 missingRequired 须为数组，当前类型无效，已被忽略，请修正后重新保存");
  const rawMissing=Array.isArray(raw.missingRequired)?raw.missingRequired:[];
  if(rawMissing.length){
    const missNames=rawMissing.slice(0,8).map(a=>a&&typeof a==="object"?(a.name||a.id):a).filter(v=>v!==undefined&&v!==null&&v!=="");
    add("missingRequired","类目必填属性还缺 "+rawMissing.length+" 项："+missNames.join("、")+(rawMissing.length>8?"等":""));
  }
  return {store,offerId,titleRu,descriptionRu,hashtags,hashtagsInvalid,hashtagsTruncated,variants,variantsTypeInvalid,variantsTruncated,variantsTotal:rawVariants.length,variantsDropped,variantsSelectedMismatch,variantsBadTitle:badTitleIds.length,variantsBadPrice:badPriceIds.length,variantsDuplicateOfferIds:dupOfferIds.length,variantsBadOfferFormat:badOfferFormatIds.length,variantsDuplicateSpecs:dupSpecs.length,variantsBadPrimaryImage:badPrimaryImageIds.length,variantsBadPrimaryImageInvalid,variantsBadStock,variantsBadImagesType,variantsBadImages,variantsBadAttributes,categoryId,categoryIdTypeInvalid,categoryName,typeId,typeIdTypeInvalid,warehouseId,warehouseIdTypeInvalid,warehouseName,price:prices,stock,stockTypeInvalid,package:pkg,packageBadFields,attributes:attrMeta.attributes,attributesInvalid,attributesTruncated,requiredAttributes:rawRequired.slice(0,80),requiredAttributesTypeInvalid,requiredAttributesTotal:rawRequired.length,missingRequired:rawMissing.slice(0,80),missingRequiredTypeInvalid,missingRequiredTotal:rawMissing.length,images:cleanImages,imagesInvalid,imageGate,video:vr.video||null,selectedSkus:selSkus,skuCount:knownSkuCount,skuDetailCount,selectedSkuCount:selSkus.length,contentRating,contentRatingTypeInvalid,errors,status:errors.length?"invalid":"ready_to_submit"};
}
/* 阶段5真提交准备：只生成dry-run payload，不调外部接口、不真上架。ready才生成。 */
function buildListingPayload(item){
  const fail=(field,message)=>({dryRun:true,ok:false,errors:[{field,message}]});
  const read=(o,k)=>{try{return o[k]}catch(_e){return UNREADABLE}};
  let d;
  if(!item)d=undefined;
  else{d=read(item,"listingDraft");if(d===UNREADABLE)return fail("listingDraft","草稿不可读")}
  let status;
  if(d){status=read(d,"status");if(status===UNREADABLE)return fail("status","草稿状态不可读")}
  if(!d||status!=="ready_to_submit"){
    let errs;
    if(d){errs=read(d,"errors");if(errs===UNREADABLE)errs=undefined}
    if(Array.isArray(errs)){
      let len;try{len=errs.length}catch(_e){len=-1}
      if(!Number.isInteger(len)||len<0||len>10000)errs=undefined;
      else{const copy=[];let bad=false;
        for(let i=0;i<len;i++){const e=read(errs,i);if(e===UNREADABLE){bad=true;break}copy.push(e)}
        errs=bad?undefined:copy}}
    return {dryRun:true,ok:false,errors:errs||[{field:"listingDraft",message:"草稿未就绪"}]}}
  const F={};
  const take=k=>{F[k]=read(d,k);return F[k]===UNREADABLE?fail(k,"草稿字段 "+k+" 不可读"):null};
  const num=(v,field)=>{try{return{value:Number(v)}}catch(_e){return{error:fail(field,"草稿字段 "+field+" 不可读")}}};
  const str=(v,field)=>{try{return{value:String(v)}}catch(_e){return{error:fail(field,"草稿字段 "+field+" 不可读")}}};
  for(const k of ["store","offerId","titleRu","categoryId"]){const e=take(k);if(e)return e}
  const cat=num(F.categoryId,"categoryId");if(cat.error)return cat.error;
  {const e=take("typeId");if(e)return e}
  let typeId;if(F.typeId){const t=num(F.typeId,"typeId");if(t.error)return t.error;typeId=t.value}
  {const e=take("warehouseId");if(e)return e}
  const wh=num(F.warehouseId,"warehouseId");if(wh.error)return wh.error;
  for(const k of ["price","stock"]){const e=take(k);if(e)return e}
  if(!F.price||typeof F.price!=="object")return fail("price","草稿定价不可读");
  const price={};
  for(const k of ["highest","old","card"]){price[k]=read(F.price,k);
    if(price[k]===UNREADABLE)return fail("price."+k,"草稿定价 "+k+" 不可读")}
  const pHigh=str(price.highest,"price.highest");if(pHigh.error)return pHigh.error;
  const pOld=str(price.old,"price.old");if(pOld.error)return pOld.error;
  {const e=take("package");if(e)return e}
  if(!F.package||typeof F.package!=="object")return fail("package","草稿包装不可读");
  const pkg={};
  for(const k of ["length","width","height","weight"]){pkg[k]=read(F.package,k);
    if(pkg[k]===UNREADABLE)return fail("package."+k,"草稿包装 "+k+" 不可读")}
  {const e=take("images");if(e)return e}
  let imgIsArr=false;try{imgIsArr=Array.isArray(F.images)}catch(_e){}
  if(!imgIsArr)return fail("images","草稿图片不可读");
  let imgLen;try{imgLen=F.images.length}catch(_e){return fail("images","草稿图片不可读")}
  if(!Number.isInteger(imgLen)||imgLen<0||imgLen>10000)return fail("images","草稿图片不可读或超限");
  const images=[];
  for(let i=0;i<imgLen;i++){const v=read(F.images,i);
    if(v===UNREADABLE)return fail("images["+i+"]","草稿图片不可读");
    let isHttps=false;try{isHttps=/^https:/.test(v)}catch(_e){return fail("images["+i+"]","草稿图片不可读")}
    images.push(isHttps?{url:v}:{driveFileId:v})}
  for(const k of ["attributes","descriptionRu","hashtags","variants","video","selectedSkus"]){const e=take(k);if(e)return e}
  return {dryRun:true,ok:true,store:F.store,items:[{offer_id:F.offerId,name:F.titleRu,description_category_id:cat.value,...(F.typeId?{type_id:typeId}:{}),warehouse_id:wh.value,price:pHigh.value,old_price:pOld.value,card_price:price.card,stock:F.stock,package:pkg,images,attributes:F.attributes,descriptionRu:F.descriptionRu||"",hashtags:F.hashtags||[],variants:F.variants||[],video:F.video||null,selectedSkus:F.selectedSkus}]};
}
/* 真提交组装：Ozon /v3/product/import。图片必须是 https 公开链接，Drive ID 不能直接提交。 */
function buildOzonImportItems(item){
  const p=buildListingPayload(item);if(!p.ok)return p;
  const fail=(field,message)=>({dryRun:true,ok:false,errors:[{field,message}]});
  const read=(o,k)=>{try{return o[k]}catch(_e){return UNREADABLE}};
  const it=p.items[0],urls=it.images.filter(i=>i.url).map(i=>i.url);
  const errors=[];
  if(urls.length!==it.images.length)errors.push({field:"images",message:"真提交图片须为 https 公开链接，Google 网盘文件 ID 需先转公开链接"});
  if(!it.type_id)errors.push({field:"typeId",message:"真提交须填写类型 ID（type_id），先查类目树核实"});
  if(errors.length)return{dryRun:true,ok:false,errors};
  const snapAttrs=(list,field)=>{
    if(list===null||list===undefined)return{value:[]};
    let isArr=false;try{isArr=Array.isArray(list)}catch(_e){}
    if(!isArr)return{error:fail(field,"属性不可读")};
    let len;try{len=list.length}catch(_e){return{error:fail(field,"属性不可读")}}
    if(!Number.isInteger(len)||len<0||len>10000)return{error:fail(field,"属性不可读或超限")};
    const out=[];
    for(let i=0;i<len;i++){const a=read(list,i);
      if(a===UNREADABLE||!a||typeof a!=="object")return{error:fail(field+"["+i+"]","属性条目不可读")};
      const rec={};
      for(const k of ["complexId","id","dictionaryValueId","value"]){rec[k]=read(a,k);
        if(rec[k]===UNREADABLE)return{error:fail(field+"["+i+"]."+k,"属性字段不可读")}}
      let val;try{val=String(rec.value||"")}catch(_e){return{error:fail(field+"["+i+"].value","属性值不可读")}}
      out.push({id:rec.id,mapped:{complex_id:rec.complexId||0,id:rec.id,
        values:[rec.dictionaryValueId?{dictionary_value_id:rec.dictionaryValueId,value:val}:{value:val}]}})}
    return{value:out}};
  let varIsArr=false;try{varIsArr=Array.isArray(it.variants)}catch(_e){}
  let varLen=0;
  if(varIsArr){try{varLen=it.variants.length}catch(_e){return fail("variants","变体不可读")}
    if(!Number.isInteger(varLen)||varLen<0||varLen>10000)return fail("variants","变体不可读或超限")}
  if(varIsArr&&varLen){
    const seenOffers=new Set(),dupOffers=[],badImgOffers=[],firstPass=[];
    for(let i=0;i<varLen;i++){const v=read(it.variants,i);
      if(v===UNREADABLE||!v||typeof v!=="object")return fail("variants["+i+"]","变体条目不可读");
      const offerId=read(v,"offerId");
      if(offerId===UNREADABLE)return fail("variants["+i+"].offerId","变体 offerId 不可读");
      const vImages=read(v,"images");
      if(vImages===UNREADABLE)return fail("variants["+i+"].images","变体图片不可读");
      let vUrls=null;
      let vImgIsArr=false;try{vImgIsArr=Array.isArray(vImages)}catch(_e){}
      if(vImgIsArr){
        let n;try{n=vImages.length}catch(_e){return fail("variants["+i+"].images","变体图片不可读")}
        if(!Number.isInteger(n)||n<0||n>10000)return fail("variants["+i+"].images","变体图片不可读或超限");
        if(n){vUrls=[];
          for(let j=0;j<n;j++){const u=read(vImages,j);
            if(u===UNREADABLE)return fail("variants["+i+"].images["+j+"]","变体图片不可读");
            let isHttps=false;try{isHttps=/^https:/.test(u)}catch(_e){return fail("variants["+i+"].images["+j+"]","变体图片不可读")}
            if(isHttps)vUrls.push(u)}}}
      firstPass.push({v,offerId,vUrls});
      if(seenOffers.has(offerId))dupOffers.push(offerId);else seenOffers.add(offerId);
      if(vUrls&&!vUrls.length)badImgOffers.push(offerId);}
    if(dupOffers.length)return{dryRun:true,ok:false,errors:[{field:"variants",message:"同一批次存在重复 offer_id："+[...new Set(dupOffers)].join("、")}]};
    if(badImgOffers.length)return{dryRun:true,ok:false,errors:[{field:"variants",message:`变体 ${badImgOffers.join("、")} 的专属图片须为 https 公开链接，Google 网盘文件 ID 需先转公开链接（共 ${badImgOffers.length} 个变体待转）`}]};
    const topAttrs=snapAttrs(it.attributes,"attributes");if(topAttrs.error)return topAttrs.error;
    const items=[];
    for(let i=0;i<firstPass.length;i++){const{v,offerId,vUrls}=firstPass[i];
      const titleRu=read(v,"titleRu");
      if(titleRu===UNREADABLE)return fail("variants["+i+"].titleRu","变体标题不可读");
      const vPrice=read(v,"price");
      if(vPrice===UNREADABLE||!vPrice||typeof vPrice!=="object")return fail("variants["+i+"].price","变体定价不可读");
      const highest=read(vPrice,"highest"),old=read(vPrice,"old");
      if(highest===UNREADABLE)return fail("variants["+i+"].price.highest","变体定价不可读");
      if(old===UNREADABLE)return fail("variants["+i+"].price.old","变体定价不可读");
      let priceStr,oldStr;
      try{priceStr=String(highest);oldStr=String(old)}catch(_e){return fail("variants["+i+"].price","变体定价不可读")}
      let primaryImage;
      if(vUrls&&vUrls.length){const prim=read(v,"primaryImage");
        if(prim===UNREADABLE)return fail("variants["+i+"].primaryImage","变体主图不可读");
        let primHttps=false;try{primHttps=Boolean(prim&&/^https:/.test(prim))}catch(_e){return fail("variants["+i+"].primaryImage","变体主图不可读")}
        primaryImage=primHttps?prim:vUrls[0]}
      else primaryImage=urls[0];
      const vAttrsRaw=read(v,"attributes");
      if(vAttrsRaw===UNREADABLE)return fail("variants["+i+"].attributes","变体属性不可读");
      const vAttrs=snapAttrs(vAttrsRaw,"variants["+i+"].attributes");if(vAttrs.error)return vAttrs.error;
      const vIds=new Set(vAttrs.value.map(a=>a.id));
      items.push({offer_id:offerId,name:titleRu,
        description_category_id:it.description_category_id,type_id:it.type_id,
        price:priceStr,old_price:oldStr,currency_code:"CNY",vat:"0",
        dimension_unit:"cm",weight_unit:"g",depth:it.package.length,width:it.package.width,
        height:it.package.height,weight:it.package.weight,
        images:vUrls&&vUrls.length?vUrls:urls,
        primary_image:primaryImage,
        attributes:[...topAttrs.value.filter(a=>!vIds.has(a.id)).map(a=>a.mapped),...vAttrs.value.map(a=>a.mapped)]})}
    return{dryRun:false,ok:true,store:p.store,items,
      video:it.video||null,videoNote:it.video?"视频属性 ID 须按类目核实，未擅自拼 complex_attributes":null}}
  const attrs=snapAttrs(it.attributes,"attributes");if(attrs.error)return attrs.error;
  return{dryRun:false,ok:true,store:p.store,items:[{offer_id:it.offer_id,name:it.name,
    description_category_id:it.description_category_id,type_id:it.type_id,
    price:String(it.price),old_price:String(it.old_price),currency_code:"CNY",vat:"0",
    dimension_unit:"cm",weight_unit:"g",depth:it.package.length,width:it.package.width,
    height:it.package.height,weight:it.package.weight,images:urls,primary_image:urls[0],attributes:attrs.value.map(a=>a.mapped)}],video:it.video||null,videoNote:it.video?"视频字段已保存；上游视频属性 ID 须按类目属性核实后填 attributes，未擅自拼 complex_attributes":null};
}
const oralSubmitInFlight=new Set();
let batchSubmitInFlight=false;
const IMPORT_SUBMIT_MAX_CONC=4;
let importSubmitInFlight=0;
const importSubmitWaiters=[];
function acquireImportSubmitSlot(){
  if(importSubmitInFlight<IMPORT_SUBMIT_MAX_CONC){
    importSubmitInFlight++;
    return Promise.resolve();
  }
  return new Promise(resolve=>importSubmitWaiters.push(resolve));
}
function releaseImportSubmitSlot(){
  if(importSubmitWaiters.length){
    const next=importSubmitWaiters.shift();
    next();
    return;
  }
  if(importSubmitInFlight>0)importSubmitInFlight--;
}
/* 默认 dry-run：confirm!==true 绝不调上游。confirm=true 才 import 并回 task_id 供轮询。 */
async function submitListing(item,opts){
  const built=buildOzonImportItems(item);
  if(!built.ok)return{...built,submitted:false};
  const o=opts===undefined||opts===null?{}:opts;
  const unreadable=name=>({ok:false,submitted:false,status:422,message:"提交选项 "+name+" 不可读，未提交"});
  const unknown=detail=>({ok:false,submitted:false,unknown:true,status:502,code:"submit_result_unknown",
    message:"提交结果未知请核对后再重试"+(detail?"："+detail:"")});
  const snap=v=>{try{return JSON.parse(JSON.stringify(v))}catch(_e){return null}};
  const safeMsg=v=>{try{return stripSecret(String(v||""))}catch(_e){return""}};
  const excMsg=e=>{try{const m=e===null||e===undefined?"":safeGet(e,"message");
    return safeMsg(m===UNREADABLE?"":(typeof m==="string"&&m?m:e))}catch(_e){return""}};
  const read=(obj,k)=>obj===null||obj===undefined?undefined:safeGet(obj,k);
  const confirmV=read(o,"confirm");
  if(confirmV===UNREADABLE)return unreadable("confirm");
  if(confirmV!==true)return{dryRun:true,ok:true,submitted:false,store:built.store,items:built.items,
    message:"dry-run 预览，未真提交；确认上架须 confirm=true"};
  /* 真提交二次门禁（2026-12-20 互查收紧）：评级≤80、已提交过（重复confirm）都不再调上游 */
  const cr=item&&item.listingDraft&&item.listingDraft.contentRating;
  const crNum=cr&&typeof cr==="object"&&!Array.isArray(cr)&&typeof cr.rating==="number"&&Number.isFinite(cr.rating)&&cr.rating>=0&&cr.rating<=100?cr.rating:NaN;
  if(!Number.isFinite(crNum))
    return{ok:false,submitted:false,code:"content_rating_gate",message:"内容评级缺失或类型无效（须为 0-100 数字且 >80），请重新生成预览，未调上游"};
  if(crNum<=80)
    return{ok:false,submitted:false,code:"content_rating_gate",message:"内容评级估算 "+crNum+" 分 ≤80，强制拦截提交（须 >80），未调上游"};
  const sub=cleanListingSubmission(item&&item.listingSubmission);
  if(sub&&sub.status==="submitted"){
    const allowResubmitV=read(o,"allowResubmit");
    if(allowResubmitV===UNREADABLE)return unreadable("allowResubmit");
    if(allowResubmitV!==true)
      return{ok:false,submitted:false,duplicate:true,code:"already_submitted",taskId:sub.taskId,
        message:"该商品已提交过（task_id="+(sub.taskId||"未知")+"），重复确认已拦截、未再调上游；确需重提须明确 allowResubmit"};
  }
  const fetchFnV=read(o,"fetchFn");
  if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=read(o,"configOverride");
  if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  let r;
  await acquireImportSubmitSlot();
  try{r=await lotmiRequest(built.store,"/v3/product/import",{items:built.items},fetchFnV,configOverrideV)}
  catch(e){return unknown(excMsg(e))}
  finally{releaseImportSubmitSlot()}
  const rOk=read(r,"ok");
  if(rOk===UNREADABLE)return unknown("上游响应不可读");
  if(!rOk){
    const st=read(r,"status"),cd=read(r,"code"),ms=read(r,"message");
    if(read(r,"unknown")===true)return unknown(safeMsg(ms===UNREADABLE?"":ms));
    return{ok:false,submitted:false,status:typeof st==="number"&&Number.isFinite(st)?st:null,
      code:typeof cd==="string"?cd:undefined,message:safeMsg(ms===UNREADABLE?"":ms)};
  }
  const rawData=read(r,"data");
  if(rawData===UNREADABLE)return unknown("上游响应 data 不可读");
  const data=rawData;
  const result=read(data,"result");
  if(result===UNREADABLE)return unknown("上游响应 result 不可读");
  const rawTaskId=read(result,"task_id");
  if(rawTaskId===UNREADABLE)return unknown("上游响应 task_id 不可读");
  const taskId=posSafeInt(rawTaskId);
  if(taskId===null)return{...unknown("上游未返回有效 task_id"),dryRun:false,store:built.store,taskId:null,data:snap(data)};
  invalidateOnlineProductsCache(built.store);
  invalidateContentRatingCache(built.store);
  return{ok:true,submitted:true,dryRun:false,store:built.store,taskId,data:snap(data),
    message:"已提交 import，task_id="+taskId+"，用轮询查结果"};
}
const POLL_LISTING_IMPORT_MAX_CONC=4;
let pollListingImportSlotsInFlight=0;
const pollListingImportWaiters=[];
function acquirePollListingImportSlot(){
  if(pollListingImportSlotsInFlight<POLL_LISTING_IMPORT_MAX_CONC){
    pollListingImportSlotsInFlight++;
    return Promise.resolve();
  }
  return new Promise(resolve=>pollListingImportWaiters.push(resolve));
}
function releasePollListingImportSlot(){
  if(pollListingImportWaiters.length){
    const next=pollListingImportWaiters.shift();
    next();
    return;
  }
  if(pollListingImportSlotsInFlight>0)pollListingImportSlotsInFlight--;
}
const POLL_LISTING_IMPORT_INFLIGHT_MAX=64;
const pollListingImportInflight=new Map();
async function pollListingImport(storeName,taskId,opts){
  const id=posSafeInt(taskId);
  if(id===null)return{ok:false,status:400,message:"taskId 须为正整数"};
  const o=opts===undefined||opts===null?{}:opts;
  const unreadable=name=>({ok:false,status:422,message:"轮询选项 "+name+" 不可读"});
  const normStore=storeName==="new"?"new":"old";
  const unknown=detail=>({ok:false,unknown:true,status:502,code:"poll_result_unknown",
    store:normStore,taskId:id,
    message:"轮询结果未知"+(detail?"："+detail:"")});
  const snap=v=>{try{return JSON.parse(JSON.stringify(v))}catch(_e){return null}};
  const safeMsg=v=>{try{return stripSecret(String(v||""))}catch(_e){return""}};
  const excMsg=e=>{try{const m=e===null||e===undefined?"":safeGet(e,"message");
    return safeMsg(m===UNREADABLE?"":(typeof m==="string"&&m?m:e))}catch(_e){return""}};
  const read=(obj,k)=>obj===null||obj===undefined?undefined:safeGet(obj,k);
  const fetchFnV=read(o,"fetchFn");
  if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=read(o,"configOverride");
  if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  const useCacheV=read(o,"useCache");
  if(useCacheV===UNREADABLE)return unreadable("useCache");
  const cacheScopeV=read(o,"cacheScope");
  if(cacheScopeV===UNREADABLE)return unreadable("cacheScope");
  const useDedupe=useCacheV!==false&&(!fetchFnV||useCacheV===true);
  const execPoll=async()=>{
    let r;
    await acquirePollListingImportSlot();
    try{r=await lotmiRequest(storeName,"/v1/product/import/info",{task_id:id},fetchFnV,configOverrideV)}
    catch(e){return unknown(excMsg(e))}
    finally{releasePollListingImportSlot()}
    const rOk=read(r,"ok");
    if(rOk===UNREADABLE)return unknown("上游响应不可读");
    if(!rOk){
      const st=read(r,"status"),cd=read(r,"code"),ms=read(r,"message");
      if(read(r,"unknown")===true)return unknown(safeMsg(ms===UNREADABLE?"":ms));
      return{ok:false,status:typeof st==="number"&&Number.isFinite(st)?st:null,
        code:typeof cd==="string"?cd:undefined,message:safeMsg(ms===UNREADABLE?"":ms)};
    }
    const rawData=read(r,"data");
    if(rawData===UNREADABLE)return unknown("上游响应 data 不可读");
    const data=rawData;
    const rawResult=read(data,"result");
    if(rawResult===UNREADABLE)return unknown("上游响应 result 不可读");
    const res=rawResult||{};
    const rawItems=read(res,"items");
    if(rawItems===UNREADABLE)return unknown("上游响应 items 不可读");
    let items;
    try{items=Array.isArray(rawItems)?rawItems:[]}catch(_e){return unknown("上游响应 items 不可读")}
    let length;
    try{length=items.length}catch(_e){return unknown("上游响应 items 不可读")}
    if(!Number.isInteger(length)||length<0)return unknown("上游响应 items 不可读");
    if(length>10000)return unknown("上游响应 items 条数超限（>10000）");
    let failedCount=0,unreadableCount=0;
    for(let i=0;i<length;i++){
      const entry=read(items,i);
      if(entry===UNREADABLE){failedCount++;unreadableCount++;continue}
      const errors=read(entry,"errors"),status=read(entry,"status"),updated=read(entry,"updated");
      if(errors===UNREADABLE||status===UNREADABLE||updated===UNREADABLE){failedCount++;unreadableCount++;continue}
      let hasErrors;
      try{hasErrors=Array.isArray(errors)&&errors.length>0}catch(_e){failedCount++;unreadableCount++;continue}
      if(hasErrors||status==="failed"||updated===false)failedCount++;
    }
    const resStatus=read(res,"status");
    return{ok:failedCount===0,partialFailure:failedCount>0&&failedCount<length,
      failedCount,unreadableCount,store:normStore,taskId:id,
      status:resStatus===UNREADABLE?null:(resStatus||null),items:snap(items)||[],data:snap(data)};
  };
  if(!useDedupe)return execPoll();
  let scopeRaw;try{scopeRaw=cacheScopeV===undefined||cacheScopeV===null?"":String(cacheScopeV)}catch(_e){return unreadable("cacheScope")}
  const scopeKey=safe(scopeRaw,40);
  const key=`${normStore}|${id}|${scopeKey}`;
  const existing=pollListingImportInflight.get(key);
  if(existing)return structuredClone(await existing);
  if(pollListingImportInflight.size>=POLL_LISTING_IMPORT_INFLIGHT_MAX)return execPoll();
  const run=execPoll();
  pollListingImportInflight.set(key,run);
  try{return structuredClone(await run)}
  finally{if(pollListingImportInflight.get(key)===run)pollListingImportInflight.delete(key)}
}
/* 批量/表格/定时/记录/配置模板：口头指令选品、无勾选；默认dry-run，confirm=true才真提交。
   定时任务创建时confirm=true才武装，到点由服务端执行并写上架记录；未武装永不提交。 */
function cleanListingTemplate_raw(raw,prev){
  let rawIsObj=false;
  try{rawIsObj=!!raw&&typeof raw==="object"&&!Array.isArray(raw);if(rawIsObj)Object.getPrototypeOf(raw)}catch(_e){return{error:"配置模板不可读"}}
  if(!rawIsObj)return{error:"配置模板须为对象"};
  const hasPrev=prev!==undefined&&prev!==null;
  if(hasPrev){
    let prevIsObj=false;
    try{prevIsObj=typeof prev==="object"&&!Array.isArray(prev);if(prevIsObj)Object.getPrototypeOf(prev)}catch(_e){return{error:"模板prev不可读"}}
    if(!prevIsObj)return{error:"模板prev须为对象"};
  }
  const pv=hasPrev?prev:{};
  const pick=key=>{
    const v=safeGet(raw,key);
    if(v===UNREADABLE)return{error:"模板字段 "+key+" 不可读"};
    if(v!==undefined)return{value:v};
    const old=safeGet(pv,key);
    if(old===UNREADABLE)return{error:"模板字段 "+key+" 不可读"};
    return{value:old};
  };
  const namePick=pick("name");if(namePick.error)return namePick;
  const nameRaw=namePick.value;
  if(nameRaw===undefined||nameRaw===null)return{error:"模板须有名称"};
  if(typeof nameRaw!=="string")return{error:"模板名称(name)须为字符串"};
  const name=safe(nameRaw,nameRaw.length+1);
  if(!name)return{error:"模板须有名称"};
  if(name.length>80)return{error:"模板文本字段 name 超过 80 字上限，请缩短后重试"};
  const storePick=pick("store");if(storePick.error)return storePick;
  const storeRaw=storePick.value;
  let store="";
  if(storeRaw===undefined||storeRaw===null){
    store="";
  }else if(typeof storeRaw==="string"){
    const s=storeRaw.trim();
    if(s&&!["old","new"].includes(s))return{error:"模板店铺须为 old/new"};
    store=s;
  }else{
    return{error:"模板店铺须为 old/new"};
  }
  const numId=(v,label)=>{
    if(v===undefined||v===null)return{t:""};
    if(typeof v==="number"){
      if(Number.isSafeInteger(v)&&v>0)return{t:String(v)};
      return{error:label+"须为正整数数字 ID"};
    }
    if(typeof v==="string"){
      const t=safe(v,100);
      if(!t)return{t:""};
      if(/^\d+$/.test(t)){
        const n=Number(t);
        if(Number.isSafeInteger(n)&&n>0)return{t};
      }
      return{error:label+"须为正整数数字 ID"};
    }
    return{error:label+"须为正整数数字 ID"};
  };
  const catPick=pick("categoryId");if(catPick.error)return catPick;
  const cat=numId(catPick.value,"类目 ID");if(cat.error)return cat;
  const typPick=pick("typeId");if(typPick.error)return typPick;
  const typ=numId(typPick.value,"类型 ID");if(typ.error)return typ;
  const whPick=pick("warehouseId");if(whPick.error)return whPick;
  const wh=numId(whPick.value,"仓库 ID");if(wh.error)return wh;
  const readObject=(key,typeError)=>{
    const p=pick(key);if(p.error)return p;
    const v=p.value;
    if(v===undefined||v===null)return{value:{}};
    if(typeof v!=="object")return{error:typeError};
    try{if(Array.isArray(v))return{error:typeError};Object.getPrototypeOf(v)}catch(_e){return{error:"模板字段 "+key+" 不可读"}}
    return{value:v};
  };
  const parseOptPrice=(v)=>{
    if(v===undefined||v===null)return{ok:true,v:null};
    let n;
    if(typeof v==="number"){
      n=v;
    }else if(typeof v==="string"){
      const t=v.trim();
      if(!t)return{ok:true,v:null};
      if(!/^\d+(\.\d+)?$/.test(t))return{ok:false};
      n=Number(t);
    }else{
      return{ok:false};
    }
    if(!Number.isFinite(n)||n<=0||n>=1e9)return{ok:false};
    const r=Math.round(n*100)/100;
    return r>0?{ok:true,v:r}:{ok:false};
  };
  const priceObj=readObject("price","模板价格(price)须为对象");if(priceObj.error)return priceObj;
  const price={};
  for(const k of["highest","card","old"]){
    const v=safeGet(priceObj.value,k);
    if(v===UNREADABLE)return{error:"模板价格字段 "+k+" 不可读"};
    const r=parseOptPrice(v);
    if(!r.ok)return{error:"模板价格字段 "+k+" 须为大于零的数字"};
    price[k]=r.v;
  }
  const parseOptNum=(v)=>{
    if(v===undefined||v===null)return{ok:true,v:null};
    if(typeof v==="number"){
      if(Number.isFinite(v))return{ok:true,v};
      return{ok:false};
    }
    if(typeof v==="string"){
      const t=v.trim();
      if(!t)return{ok:true,v:null};
      if(!/^-?\d+(\.\d+)?$/.test(t))return{ok:false};
      const n=Number(t);
      if(Number.isFinite(n))return{ok:true,v:n};
      return{ok:false};
    }
    return{ok:false};
  };
  const parseOptPosInt=(v)=>{
    if(v===undefined||v===null)return{ok:true,v:null};
    if(typeof v==="number"){
      if(Number.isSafeInteger(v)&&v>0)return{ok:true,v};
      return{ok:false};
    }
    if(typeof v==="string"){
      const t=v.trim();
      if(!t)return{ok:true,v:null};
      if(/^\d+$/.test(t)){
        const n=Number(t);
        if(Number.isSafeInteger(n)&&n>0)return{ok:true,v:n};
      }
      return{ok:false};
    }
    return{ok:false};
  };
  const packObj=readObject("package","模板包装尺寸(package)须为对象");if(packObj.error)return packObj;
  const pkg={};
  for(const k of["length","width","height","weight"]){
    const v=safeGet(packObj.value,k);
    if(v===UNREADABLE)return{error:"模板包装字段 "+k+" 不可读"};
    const r=parseOptNum(v);
    if(!r.ok||(r.v!==null&&r.v<=0))return{error:"模板包装字段 "+k+" 须为大于零的数字"};
    pkg[k]=r.v;
  }
  const stockPick=pick("stock");if(stockPick.error)return stockPick;
  const stockParsed=parseOptPosInt(stockPick.value);
  if(!stockParsed.ok)return{error:"模板库存须为大于零整数"};
  const profitPick=pick("profitRate");if(profitPick.error)return profitPick;
  const profitParsed=parseOptNum(profitPick.value);
  if(!profitParsed.ok||(profitParsed.v!==null&&(profitParsed.v<0||profitParsed.v>0.95)))return{error:"模板利润率(profitRate)须为 0–0.95 的数字"};
  const multPick=pick("priceMultiplier");if(multPick.error)return multPick;
  const multParsed=parseOptNum(multPick.value);
  if(!multParsed.ok||(multParsed.v!==null&&(multParsed.v<=0||multParsed.v>100)))return{error:"模板价格倍率(priceMultiplier)须为大于 0 且不超过 100 的数字"};
  const commPick=pick("commissionRate");if(commPick.error)return commPick;
  const commParsed=parseOptNum(commPick.value);
  if(!commParsed.ok||(commParsed.v!==null&&(commParsed.v<0||commParsed.v>0.9)))return{error:"模板佣金率(commissionRate)须为 0–0.9 的数字"};
  const attrPick=pick("attributes");if(attrPick.error)return attrPick;
  const attrMeta=cleanListingAttributesMeta(attrPick.value);
  if(attrMeta.invalid>0)return{error:"模板属性(attributes)含无效条目"};
  if(attrMeta.truncated)return{error:"模板属性(attributes)一次最多 80 条（本次 "+attrMeta.total+" 条），请精简属性"};
  const wmR=resolveBoolField(raw,pv,"watermarkEnabled","模板",true);
  if(wmR.error){
    if(wmR.error==="模板布尔字段 watermarkEnabled 须为布尔值")return{error:"模板水印开关(watermarkEnabled)须为布尔值"};
    return wmR;
  }
  const catName=resolveTextField(raw,pv,"categoryName","模板",120,{rejectOverlong:true});if(catName.error)return catName;
  const whName=resolveTextField(raw,pv,"warehouseName","模板",120,{rejectOverlong:true});if(whName.error)return whName;
  const descSuffix=resolveTextField(raw,pv,"descriptionSuffix","模板",1000,{rejectOverlong:true});if(descSuffix.error)return descSuffix;
  const offerPfx=resolveTextField(raw,pv,"offerPrefix","模板",40,{rejectOverlong:true});if(offerPfx.error)return offerPfx;
  const pi=resolvePrevAndId(raw,prev,"模板","tpl_");if(pi.error)return pi;
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"模板",now);if(ca.error)return ca;
  return{template:{id:pi.id,name,store,
    categoryId:cat.t,categoryName:catName.t,
    typeId:typ.t,warehouseId:wh.t,warehouseName:whName.t,
    price,stock:stockParsed.v,package:pkg,
    attributes:attrMeta.attributes,
    descriptionSuffix:descSuffix.t,
    profitRate:profitParsed.v,
    priceMultiplier:multParsed.v,
    commissionRate:commParsed.v,
    offerPrefix:offerPfx.t,
    watermarkEnabled:wmR.v,
    createdAt:ca.createdAt,updatedAt:now}}}
/* 模板/表格草稿逐字段快照（2026-12-23）：template/draft/row/item 任一 throwing getter/
   已撤销 Proxy 不再抛错；每字段只读一次防 TOCTOU；被采用字段不可读以 throwing getter
   哨兵进 cleanListingDraft 记专属 error fail-closed，未采用字段不读不误报；
   attributes/price/package/数组断别名不污染模板与原草稿。合并语义不变。 */
const DRAFT_KNOWN_FIELDS=["store","offerId","titleRu","categoryId","warehouseId","typeId","categoryName","warehouseName","descriptionSuffix","price","stock","package","images","requireEightImages","imageGate","imageApproved","cleanMasterSaved","descriptionRu","hashtags","variants","attributes","contentRating","requiredAttributes","missingRequired","video"];
function markUnreadable(o,k){Object.defineProperty(o,k,{enumerable:true,configurable:true,get(){throw new Error("unreadable")}})}
function setField(o,k,v){try{delete o[k]}catch(_e){}o[k]=v}
function snapOwn(o,known){
  const out={},unread=new Set();
  if(o===null||o===undefined)return{out,unread,ok:true};
  let keys;try{keys=Reflect.ownKeys(o)}catch(_e){return{out,unread,ok:false}}
  for(const k of keys){if(typeof k!=="string"||k==="__proto__"||k==="constructor"||k==="prototype")continue;
    let d;try{d=Object.getOwnPropertyDescriptor(o,k)}catch(_e){if(!known||known.includes(k)){unread.add(k);markUnreadable(out,k)}continue}
    if(!d||!d.enumerable)continue;
    const v=safeGet(o,k);
    if(v===UNREADABLE){if(!known||known.includes(k)){unread.add(k);markUnreadable(out,k)}continue}
    out[k]=v}
  return{out,unread,ok:true}}
function snapArrCopy(arr){
  let isA=false;try{isA=Array.isArray(arr)}catch(_e){return null}
  if(!isA)return undefined;
  let len;try{len=arr.length}catch(_e){return null}
  if(!Number.isInteger(len)||len<0)return null;
  const out=[];const n=Math.min(len,10000);
  for(let i=0;i<n;i++){let v;try{v=arr[i]}catch(_e){out.length=i+1;markUnreadable(out,i);continue}out.push(v)}
  if(len>10000)out.length=10001,markUnreadable(out,10000);
  return out}
function mapArrCopy(c,fn){const out=[];out.length=c.length;
  for(let i=0;i<c.length;i++){let v;try{v=c[i]}catch(_e){markUnreadable(out,i);continue}out[i]=fn(v,i)}return out}
function snapEntryCopy(e){
  if(!e||typeof e!=="object"||Array.isArray(e))return e;
  const r=snapOwn(e,null);if(!r.ok){const o={};markUnreadable(o,"id");return o}
  return r.out}
function snapDraftNested(d,unread){
  const subUnread={price:new Set(),package:new Set()};
  for(const [field,keys] of [["price",["highest","card","old"]],["package",["length","width","height","weight"]]]){
    if(unread.has(field))continue;
    const v=d[field];
    if(v&&typeof v==="object"&&!Array.isArray(v)){const r=snapOwn(v,keys);d[field]=r.out;subUnread[field]=r.unread;
      if(!r.ok){const o={};for(const k of keys){subUnread[field].add(k);markUnreadable(o,k)}d[field]=o}}
    else if(Array.isArray(v)){const c=snapArrCopy(v);if(c)d[field]=c}}
  for(const field of ["images","hashtags"]){
    if(unread.has(field))continue;
    const c=snapArrCopy(d[field]);if(c)d[field]=c;else if(c===null){unread.add(field);markUnreadable(d,field)}}
  for(const field of ["attributes","requiredAttributes","missingRequired"]){
    if(unread.has(field))continue;
    const c=snapArrCopy(d[field]);
    if(c)d[field]=mapArrCopy(c,e=>snapEntryCopy(e));
    else if(c===null){unread.add(field);markUnreadable(d,field)}}
  if(!unread.has("variants")){
    const c=snapArrCopy(d.variants);
    if(c)d.variants=mapArrCopy(c,v=>{if(!v||typeof v!=="object"||Array.isArray(v))return v;
      const r=snapOwn(v,null);if(!r.ok){const o={};markUnreadable(o,"offerId");return o}
      const o=r.out;
      if(o.price&&typeof o.price==="object"&&!Array.isArray(o.price))o.price=snapOwn(o.price,["highest","card","old"]).out;
      const ic=snapArrCopy(o.images);if(ic)o.images=ic;
      const ac=snapArrCopy(o.attributes);if(ac)o.attributes=mapArrCopy(ac,e=>snapEntryCopy(e));
      return o});
    else if(c===null){unread.add("variants");markUnreadable(d,"variants")}}
  for(const field of ["imageGate","contentRating"]){
    if(unread.has(field))continue;
    const v=d[field];
    if(v&&typeof v==="object"&&!Array.isArray(v)){const r=snapOwn(v,null);
      if(r.ok)d[field]=r.out;else{unread.add(field);markUnreadable(d,field)}}}
  return subUnread}
function applyTemplateToDraftInner(template,draft){
  const snap=snapOwn(draft,DRAFT_KNOWN_FIELDS);
  const d=snap.out,unread=snap.unread;
  if(!snap.ok){unread.add("store");markUnreadable(d,"store")}
  const subUnread=snapDraftNested(d,unread);
  if(!template)return{d,unread,subUnread};
  const tplGet=k=>safeGet(template,k);
  for(const k of["store","categoryId","categoryName","typeId","warehouseId","warehouseName","descriptionSuffix","stock"]){
    if(unread.has(k))continue;
    if(d[k])continue;
    const v=tplGet(k);
    if(v===UNREADABLE){unread.add(k);markUnreadable(d,k)}
    else if(v)d[k]=v}
  for(const [field,keys] of [["price",["highest","card","old"]],["package",["length","width","height","weight"]]]){
    const cur=(!unread.has(field)&&d[field]&&typeof d[field]==="object"&&!Array.isArray(d[field]))?d[field]:{};
    const draftFieldUnread=unread.has(field);
    const need=draftFieldUnread?[]:keys.filter(k=>!subUnread[field].has(k)&&(cur[k]===null||cur[k]===undefined||cur[k]===""));
    let merged={};
    if(!unread.has(field)&&need.length){
      const tv=tplGet(field);
      if(tv===UNREADABLE){for(const k of need){subUnread[field].add(k);markUnreadable(merged,k)}}
      else if(tv&&typeof tv==="object"){
        for(const k of need){const v=safeGet(tv,k);
          if(v===UNREADABLE){subUnread[field].add(k);markUnreadable(merged,k)}
          else if(v!==undefined)merged[k]=v}}}
    for(const k of Object.keys(cur)){
      if(subUnread[field].has(k))continue;
      const v=cur[k];if(v!==null&&v!==undefined&&v!=="")merged[k]=v}
    if(draftFieldUnread){subUnread[field].add(keys[0]);markUnreadable(merged,keys[0])}
    for(const k of subUnread[field])markUnreadable(merged,k);
    setField(d,field,merged);unread.delete(field)}
  if(!unread.has("attributes")){
    const cur=d.attributes;
    let curLen=0;try{curLen=cur&&cur.length?cur.length:0}catch(_e){curLen=0}
    if(!cur||!curLen){
      const tv=tplGet("attributes");
      if(tv===UNREADABLE){unread.add("attributes");markUnreadable(d,"attributes")}
      else if(tv){
        const c=snapArrCopy(tv);
        if(c)d.attributes=mapArrCopy(c,e=>snapEntryCopy(e));
        else if(c===null){unread.add("attributes");markUnreadable(d,"attributes")}
        else d.attributes=(tv&&typeof tv==="object")?snapOwn(tv,null).out:tv}}}
  return{d,unread,subUnread}}
function applyTemplateToDraft(template,draft){return applyTemplateToDraftInner(template,draft).d}
/* 批量选品/预览字段门禁（2026-12-23 Codex做补丁模式、小胖娃儿落盘）：
   body/item/row/template 任一 throwing getter/已撤销 Proxy 不再抛错拖垮合法件；
   逐字段单读、数组索引逐条容错（上限10000）；被采用字段不可读 fail-closed
   不误选/不误报ready、不降级到 instruction/关键词/低优先级匹配；
   未采用字段不读不误报（itemIds模式不读instruction/title、表格模式不读
   instruction、无有效templateId不读templates）。选择/匹配/截断/重复检测语义不变。 */
function batchClassify(v){
  if(!v||typeof v!=="object")return"bad";
  try{return Array.isArray(v)?"array":"obj"}catch(_e){return"unreadable"}}
function batchScanArr(a){
  let isA;try{isA=Array.isArray(a)}catch(_e){return null}
  if(!isA)return null;
  let len;try{len=a.length}catch(_e){return null}
  if(!Number.isInteger(len)||len<0)return null;
  const entries=[],n=Math.min(len,10000);
  for(let i=0;i<n;i++){try{entries.push({v:a[i],ok:true})}catch(_e){entries.push({ok:false})}}
  return{entries,length:len}}
function batchStr(v){
  if(typeof v==="string")return v;
  if(typeof v==="number"&&Number.isFinite(v))return String(v);
  if(typeof v==="boolean")return String(v);
  return null}
function batchItemList(items){
  const scan=batchScanArr(items);
  if(!scan)return{list:[],anyUnread:true};
  const list=[];let anyUnread=scan.length>10000;
  for(const e of scan.entries){
    if(!e.ok){anyUnread=true;continue}
    const c=batchClassify(e.v);
    if(c==="obj")list.push(e.v);
    else if(c==="unreadable")anyUnread=true}
  return{list,anyUnread}}
function batchDraftOfferId(it){
  const d=safeGet(it,"listingDraft");
  if(d===UNREADABLE)return{unreadable:true};
  if(batchClassify(d)!=="obj")return{value:undefined};
  const v=safeGet(d,"offerId");
  return v===UNREADABLE?{unreadable:true}:{value:v}}
function selectBatchItems(items,body){
  const b=batchClassify(body)==="obj"?body:{};
  const itemIdsV=safeGet(b,"itemIds");
  if(itemIdsV===UNREADABLE)return[];
  const{list,anyUnread}=batchItemList(items);
  let itemIdsIsArr=false;
  try{itemIdsIsArr=Array.isArray(itemIdsV)}catch(_e){return[]}
  const idsScan=batchScanArr(itemIdsV);
  if(itemIdsIsArr&&(!idsScan||idsScan.length>10000))return[];
  if(idsScan&&idsScan.length){
    const ids=new Set();
    for(const e of idsScan.entries){
      if(!e.ok)continue;
      const x=e.v;
      if(typeof x==="string"){const t=x.trim();if(t)ids.add(t)}
      else if(typeof x==="number"&&Number.isFinite(x))ids.add(String(x))}
    return list.filter(x=>{
      const id=safeGet(x,"id");
      if(id===UNREADABLE||id===null||id===undefined)return false;
      const s=batchStr(id);return s!==null&&ids.has(s)})}
  const instrV=safeGet(b,"instruction");
  if(instrV===UNREADABLE)return[];
  const text=safe(instrV,500);
  if(/全部|所有|全店|采集箱/.test(text))return list.slice();
  if(text){
    const hits=[];let indeterminate=anyUnread;
    for(const x of list){
      let hit=false;
      const id=safeGet(x,"id");
      if(id===UNREADABLE)indeterminate=true;
      else if(id!==null&&id!==undefined&&id!==""){
        const s=batchStr(id);if(s!==null&&text.includes(s))hit=true}
      if(!hit){
        const title=safeGet(x,"title");
        if(title===UNREADABLE)indeterminate=true;
        else{const s=batchStr(title);if(s&&text.includes(s))hit=true}}
      if(!hit){
        const o=batchDraftOfferId(x);
        if(o.unreadable)indeterminate=true;
        else{const s=batchStr(o.value);if(s&&text.includes(s))hit=true}}
      if(hit)hits.push(x)}
    if(hits.length)return hits;
    if(indeterminate)return[];
    const kw=text.replace(/上架|批量|表格|定时|口袋里的纽扣|Пуговка в кармашке|TimeLife Gear|新店|老店|提交|草稿/gi,"").trim();
    if(kw.length>=2)return list.filter(x=>{
      const t=batchStr(safeGet(x,"title")),sh=batchStr(safeGet(x,"shop"));
      return(t!==null&&t.includes(kw))||(sh!==null&&sh.includes(kw))});
  }
  return[]}

const TABLE_ALIASES={itemId:["itemid","item_id","商品id","id"],title:["title","商品标题","标题","中文标题"],store:["store","店铺"],
  offerId:["offerid","offer_id","货号","商品编号"],titleRu:["titleru","title_ru","俄文标题","俄语标题","俄文名称","名称","name","название"],
  categoryId:["categoryid","category_id","类目id","类目"],typeId:["typeid","type_id","类型id","类型"],warehouseId:["warehouseid","warehouse_id","仓库id","仓库"],
  highest:["highest","最高价","售价"],card:["card","卡价"],old:["old","划线价"],stock:["stock","库存"],
  length:["length","长"],width:["width","宽"],height:["height","高"],weight:["weight","重量","毛重"],images:["images","图片"]};
/* CSV/TSV 解析：引号内分隔符与换行不切字段（俄文标题常带逗号），"" 转义引号；
   空单元格保留占位不跳字段。分隔符按表头判定：制表符 > 分号 > 逗号。 */
function splitDelimited(text,delim){
  if(typeof text!=="string"){
    let isBuf=false;try{isBuf=typeof Buffer!=="undefined"&&Buffer.isBuffer(text)}catch(_e){return[]}
    if(isBuf){try{text=text.toString("utf8")}catch(_e){return[]}}
    else return[]}
  const d=(typeof delim==="string"&&delim.length===1)?delim:",";
  const rows=[];let row=[],cell="",quoted=false;
  const str=text.replace(/^\uFEFF/,"");
  for(let i=0;i<str.length;i++){const c=str[i];
    if(quoted){if(c==='"'){if(str[i+1]==='"'){cell+='"';i++}else quoted=false}else cell+=c;continue}
    if(c==='"'&&cell.trim()===""){quoted=true;cell="";continue}
    if(c===d){row.push(cell.trim());cell="";continue}
    if(c==="\n"||c==="\r"){if(c==="\r"&&str[i+1]==="\n")i++;row.push(cell.trim());cell="";
      if(row.some(x=>x!==""))rows.push(row);row=[];continue}
    cell+=c}
  row.push(cell.trim());if(row.some(x=>x!==""))rows.push(row);
  return rows}
function parseTableRows(text){
  let rawText;
  if(typeof text==="string")rawText=text;
  else if(text===null||text===undefined)rawText="";
  else if(typeof text==="number"||typeof text==="boolean"||typeof text==="bigint")rawText=String(text);
  else{try{rawText=String(text)}catch(_e){return{error:"表格内容不可读"}}}
  const raw=rawText.trim();if(!raw)return{error:"表格内容为空（粘贴 TSV/CSV，首行表头）"};
  const firstLine=raw.split(/\r?\n/)[0]||"";
  const delim=firstLine.includes("\t")?"\t":firstLine.includes(";")&&!firstLine.includes(",")?";":",";
  const grid=splitDelimited(raw,delim);
  if(grid.length<2)return{error:"表格须含表头和至少一行数据"};
  const head=grid[0].map(h=>h.toLowerCase().replace(/[\s_-]/g,""));
  const idx={},duplicateColumns=[];
  for(const[k,aliases]of Object.entries(TABLE_ALIASES)){
    const norm=aliases.map(a=>a.toLowerCase().replace(/[\s_-]/g,""));
    let first=-1;
    for(let i=0;i<head.length;i++){
      if(!norm.includes(head[i]))continue;
      if(first<0){first=i;idx[k]=i}
      else{const col=grid[0][i];if(col&&!duplicateColumns.includes(col))duplicateColumns.push(col)}}}
  if(!Object.keys(idx).length)return{error:"表头未识别：须含 商品ID/标题/offerId/俄文标题 等列"};
  const dataGrid=grid.slice(1);
  const totalRows=dataGrid.length;
  const truncated=totalRows>100;
  const omittedRows=Math.max(0,totalRows-100);
  const rows=[];
  let droppedRows=0;
  for(const c of dataGrid.slice(0,100)){const row={};
    for(const[k,i]of Object.entries(idx))if(c[i])row[k]=c[i];
    if(Object.keys(row).length)rows.push(row);
    else droppedRows++}
  if(!rows.length)return{error:"表格数据行为空"};
  return{rows,totalRows,truncated,omittedRows,droppedRows,duplicateColumns}}
function tableRowToDraft(row,template,item){
  let draftIn={};
  if(item&&typeof item==="object"){
    const lv=safeGet(item,"listingDraft");
    if(lv===UNREADABLE){draftIn={};markUnreadable(draftIn,"store")}
    else draftIn=lv||{}}
  const inner=applyTemplateToDraftInner(template,draftIn);
  const d=inner.d,unread=inner.unread,subUnread=inner.subUnread;
  const has=v=>v!==undefined&&v!==null&&v!=="";
  const rowOk=row&&typeof row==="object";
  const rv=k=>rowOk?safeGet(row,k):undefined;
  const rowStore=rv("store");
  if(rowStore===UNREADABLE){unread.add("store");markUnreadable(d,"store")}
  else{const mapped=rowStore==="new"||rowStore==="口袋里的纽扣"||rowStore==="Пуговка в кармашке"||rowStore==="新店"?"new":
    rowStore==="old"||rowStore==="TimeLife Gear"||rowStore==="老店"?"old":undefined;
    if(mapped&&!unread.has("store"))d.store=mapped;
    else if(mapped&&unread.has("store")){unread.delete("store");setField(d,"store",mapped)}}
  for(const k of["offerId","titleRu","categoryId","typeId","warehouseId"]){
    const v=rv(k);
    if(v===UNREADABLE){unread.add(k);markUnreadable(d,k)}
    else if(v){unread.delete(k);setField(d,k,v)}}
  const rowStock=rv("stock");
  if(rowStock===UNREADABLE){unread.add("stock");markUnreadable(d,"stock")}
  else if(has(rowStock)){unread.delete("stock");setField(d,"stock",rowStock)}
  if(unread.has("price")){const o={};subUnread.price.add("highest");markUnreadable(o,"highest");setField(d,"price",o);unread.delete("price")}
  else if(!d.price||typeof d.price!=="object"||Array.isArray(d.price))d.price={};
  if(unread.has("package")){const o={};subUnread.package.add("length");markUnreadable(o,"length");setField(d,"package",o);unread.delete("package")}
  else if(!d.package||typeof d.package!=="object"||Array.isArray(d.package))d.package={};
  const priceRow={highest:rv("highest"),card:rv("card"),old:rv("old")};
  for(const k of["highest","card","old"]){
    const v=priceRow[k];
    if(v===UNREADABLE){subUnread.price.add(k);markUnreadable(d.price,k)}
    else if(has(v)){subUnread.price.delete(k);setField(d.price,k,v)}}
  const pkgRow={length:rv("length"),width:rv("width"),height:rv("height"),weight:rv("weight")};
  for(const k of["length","width","height","weight"]){
    const v=pkgRow[k];
    if(v===UNREADABLE){subUnread.package.add(k);markUnreadable(d.package,k)}
    else if(has(v)){subUnread.package.delete(k);setField(d.package,k,v)}}
  const rowImages=rv("images");
  if(rowImages===UNREADABLE){unread.add("images");markUnreadable(d,"images")}
  else if(has(rowImages)){unread.delete("images");
    setField(d,"images",typeof rowImages==="string"?rowImages.split(/[|;；]/).map(x=>x.trim()).filter(Boolean):[])}
  const priceVal=k=>subUnread.price.has(k)?undefined:d.price[k];
  const rowHighest=has(priceRow.highest)&&priceRow.highest!==UNREADABLE?optPrice(priceRow.highest):null;
  if(rowHighest!==null){
    if(priceRow.card!==UNREADABLE&&!has(priceRow.card)){subUnread.price.delete("card");setField(d.price,"card",Math.round(rowHighest*0.88*100)/100)}
    if(priceRow.old!==UNREADABLE&&!has(priceRow.old)){subUnread.price.delete("old");setField(d.price,"old",rowHighest*2)}}
  const draftHighest=has(priceVal("highest"))?optPrice(priceVal("highest")):null;
  if(draftHighest!==null){
    if(!subUnread.price.has("card")&&!has(priceVal("card")))d.price.card=Math.round(draftHighest*0.88*100)/100;
    if(!subUnread.price.has("old")&&!has(priceVal("old")))d.price.old=draftHighest*2}
  return d}
function batchPreview(items,body,templates){
  const b=batchClassify(body)==="obj"?body:{};
  const tableTextV=safeGet(b,"tableText"),tableRowsV=safeGet(b,"tableRows");
  if(tableTextV===UNREADABLE||tableRowsV===UNREADABLE)
    return{ok:false,status:400,message:"批量预览请求不可读"};
  const templateIdV=safeGet(b,"templateId");
  if(templateIdV===UNREADABLE)return{ok:false,status:400,message:"批量预览请求不可读"};
  let tpl=null;
  if(typeof templateIdV==="string"&&templateIdV.trim()){
    const want=templateIdV.trim(),scan=batchScanArr(templates);
    if(!scan)return{ok:false,status:400,message:"配置模板不可读"};
    let seenUnread=scan.length>10000;
    for(const e of scan.entries){
      if(!e.ok){seenUnread=true;continue}
      const c=batchClassify(e.v);
      if(c==="unreadable"){seenUnread=true;continue}
      if(c!=="obj")continue;
      const id=safeGet(e.v,"id");
      if(id===UNREADABLE){seenUnread=true;continue}
      if(id===want){
        if(seenUnread)return{ok:false,status:400,message:"配置模板不可读"};
        tpl=e.v;break}}
    if(!tpl&&seenUnread)return{ok:false,status:400,message:"配置模板不可读"}}
  const{list:itemList}=batchItemList(items);
  let selected,tableRows=null,tableMeta=null;
  const snapItem=it=>{
    const r=snapOwn(it,null);
    if(r.ok)return r.out;
    const o={};
    for(const k of["id","title","shop"]){
      const v=safeGet(it,k);
      if(v===UNREADABLE)markUnreadable(o,k);else if(v!==undefined)o[k]=v}
    return o};
  if(tableTextV||tableRowsV){
    let tableRowsIsArr=false;
    try{tableRowsIsArr=Array.isArray(tableRowsV)}catch(_e){return{ok:false,status:400,message:"批量预览请求不可读"}}
    const rowsScan=batchScanArr(tableRowsV);
    if(tableRowsIsArr&&!rowsScan)return{ok:false,status:400,message:"批量预览请求不可读"};
    if(rowsScan&&rowsScan.length>10000)return{ok:false,status:400,message:"表格行超过10000，须分批"};
    let parsed;
    if(rowsScan)parsed={rows:rowsScan.entries.map(e=>e.ok?e.v:null),truncated:false,omittedRows:0,droppedRows:0,duplicateColumns:[]};
    else{
      let tt="";try{tt=typeof tableTextV==="string"?tableTextV:String(tableTextV||"")}catch(_e){tt=""}
      parsed=parseTableRows(tt)}
    if(parsed.error)return{ok:false,status:400,message:parsed.error};
    tableRows=parsed.rows;
    tableMeta={tableTruncated:!!parsed.truncated,tableOmittedRows:parsed.omittedRows||0,
      tableDroppedRows:parsed.droppedRows||0,tableDuplicateColumns:Array.isArray(parsed.duplicateColumns)?parsed.duplicateColumns:[]};
    const matchRow=row=>{
      if(batchClassify(row)!=="obj")return null;
      const rv={};
      for(const k of["itemId","title","offerId"]){
        rv[k]=safeGet(row,k);
        if(rv[k]===UNREADABLE)return null}
      for(const k of["itemId","title","offerId"]){
        if(k!=="itemId"&&!rv[k])continue;
        let seenUnread=false;
        for(const x of itemList){
          let cur;
          if(k==="offerId"){
            const o=batchDraftOfferId(x);
            if(o.unreadable){seenUnread=true;continue}
            cur=o.value}
          else{
            cur=safeGet(x,k==="itemId"?"id":"title");
            if(cur===UNREADABLE){seenUnread=true;continue}}
          if(cur===rv[k]){
            if(seenUnread)return null;
            return x}}
        if(seenUnread)return null}
      return null};
    selected=[];
    const seenItemIds=new Set();
    for(const row of tableRows){
      const it=matchRow(row);
      if(!it)continue;
      const itId=safeGet(it,"id");
      if(itId!==UNREADABLE&&itId!==null&&itId!==undefined&&itId!==""){
        const k=String(itId);
        if(seenItemIds.has(k))continue;
        seenItemIds.add(k)}
      const o=snapItem(it);
      o.listingDraft=cleanListingDraft(tableRowToDraft(row,tpl,it),it);
      o._tableRow=row;selected.push(o)}
    if(!selected.length)return{ok:false,status:422,message:"表格行未匹配到采集箱商品（按商品ID/标题/offerId 匹配）",tableRows}}
  else{
    selected=selectBatchItems(items,b);
    if(tpl)selected=selected.map(it=>{
      const o=snapItem(it);
      const dv=safeGet(it,"listingDraft");
      let draftIn;
      if(dv===UNREADABLE){draftIn={};markUnreadable(draftIn,"store")}
      else draftIn=dv;
      o.listingDraft=cleanListingDraft(applyTemplateToDraft(tpl,draftIn),it);
      return o})}
  if(!selected.length)return{ok:false,status:422,message:"口头指令未选中商品：说“全部”或商品标题/offerId，或粘贴表格"};
  selected=selected.map(it=>{
    const o=snapItem(it);
    const dv=safeGet(o,"listingDraft");
    if(batchClassify(dv)==="obj"){
      const r=snapOwn(dv,null);
      if(r.ok){snapDraftNested(r.out,r.unread);o.listingDraft=r.out}
      else{const d={};markUnreadable(d,"store");o.listingDraft=d}}
    return o});
  const selectedTotal=selected.length;
  const tableTruncated=!!(tableMeta&&tableMeta.tableTruncated);
  const tableOmittedRows=tableMeta?tableMeta.tableOmittedRows:0;
  const truncated=selectedTotal>100||tableTruncated;
  const omittedCount=Math.max(0,selectedTotal-100)+tableOmittedRows;
  const entries=selected.slice(0,100).map(it=>{
    const idV=safeGet(it,"id"),titleV=safeGet(it,"title"),draftV=safeGet(it,"listingDraft");
    const draftOk=batchClassify(draftV)==="obj";
    const storeV=draftOk?safeGet(draftV,"store"):undefined;
    const offerV=draftOk?safeGet(draftV,"offerId"):undefined;
    const variantsV=draftOk?safeGet(draftV,"variants"):undefined;
    let unreadField=null;
    if(idV===UNREADABLE)unreadField="id";
    else if(draftV===UNREADABLE)unreadField="listingDraft";
    else if(storeV===UNREADABLE)unreadField="store";
    else if(offerV===UNREADABLE)unreadField="offerId";
    else if(variantsV===UNREADABLE)unreadField="variants";
    const variantOfferIds=[];
    const vScan=batchScanArr(variantsV);
    if(vScan&&vScan.length>10000&&!unreadField)unreadField="variants";
    if(vScan)for(const e of vScan.entries){
      if(!e.ok){if(!unreadField)unreadField="variants";continue}
      if(batchClassify(e.v)!=="obj")continue;
      const ov=safeGet(e.v,"offerId");
      if(ov===UNREADABLE){if(!unreadField)unreadField="variants";continue}
      if(ov)variantOfferIds.push(ov)}
    let built;
    try{built=buildOzonImportItems(it)}
    catch(_e){built={ok:false,errors:[{field:"listingDraft",message:"草稿不可读"}]}}
    if(!built||typeof built!=="object")built={ok:false,errors:[{field:"listingDraft",message:"草稿不可读"}]};
    const builtOfferIds=[];
    if(built.ok){
      const iScan=batchScanArr(built.items);
      if(iScan)for(const e of iScan.entries){
        if(e.ok&&batchClassify(e.v)==="obj"){
          const ov=safeGet(e.v,"offer_id");
          if(ov&&ov!==UNREADABLE)builtOfferIds.push(ov)}}}
    const offerIds=[...builtOfferIds,offerV&&offerV!==UNREADABLE?offerV:null,...variantOfferIds].filter(Boolean);
    const errors=built.ok?[]:(Array.isArray(built.errors)?built.errors:[{field:"listingDraft",message:"草稿未就绪"}]);
    if(unreadField&&built.ok)errors.push({field:unreadField,message:"字段不可读"});
    return{itemId:idV===UNREADABLE?null:idV,title:safe(batchStr(titleV)||"",120),
      store:storeV&&storeV!==UNREADABLE?storeV:"",
      offerId:offerV&&offerV!==UNREADABLE?offerV:"",offerIds:[...new Set(offerIds)],
      ready:!!built.ok&&!unreadField,errors,
      importItem:built.ok&&!unreadField?(Array.isArray(built.items)?built.items[0]:null):null}});
  const boxByStore=new Map();
  if(Array.isArray(items))for(const it of items){
    if(!it||typeof it!=="object")continue;
    const itId=safeGet(it,"id");
    if(itId===UNREADABLE||!itId)continue;
    const d=safeGet(it,"listingDraft");
    if(!d||d===UNREADABLE||typeof d!=="object")continue;
    const st=safeGet(d,"store");
    const stKey=(typeof st==="string")?st.trim().toLowerCase():"";
    if(!boxByStore.has(stKey))boxByStore.set(stKey,new Map());
    const om=boxByStore.get(stKey);
    const addBox=(oid)=>{if(typeof oid==="string"){const k=oid.trim();if(k){if(!om.has(k))om.set(k,new Set());om.get(k).add(itId)}}};
    const oid=safeGet(d,"offerId");
    if(oid!==UNREADABLE)addBox(oid);
    const vs=safeGet(d,"variants");
    if(Array.isArray(vs))for(const v of vs){
      if(!v||typeof v!=="object")continue;
      const voidId=safeGet(v,"offerId");
      if(voidId!==UNREADABLE)addBox(voidId);
    }
  }
  const seenByStore=new Map();
  for(const e of entries){
    const st=typeof e.store==="string"?e.store.trim().toLowerCase():"";
    if(!seenByStore.has(st))seenByStore.set(st,new Set());
    const seen=seenByStore.get(st);
    const om=boxByStore.get(st);
    const dups=e.offerIds.filter(id=>{
      const k=typeof id==="string"?id.trim():"";
      if(!k)return false;
      if(seen.has(k))return true;
      const owners=om&&om.get(k);
      if(!owners)return false;
      for(const oid of owners)if(oid!==e.itemId)return true;
      return false;
    });
    for(const id of e.offerIds){const k=typeof id==="string"?id.trim():"";if(k)seen.add(k)}
    if(dups.length){
      e.ready=false;
      e.errors=[...(e.errors||[]),{field:"offerId",message:"同店铺存在重复 offer_id: "+dups.join(", ")}]}}
  const readyCount=entries.filter(e=>e.ready).length;
  let message;
  if(selectedTotal>100&&tableTruncated)
    message="批量预览：共 "+selectedTotal+" 件，仅预览前 100 件（漏 "+Math.max(0,selectedTotal-100)+" 件），且表格截断漏 "+tableOmittedRows+" 行，须分批；前100中 "+readyCount+"/"+entries.length+" 件可提交；未真提交，确认须 confirm=true";
  else if(tableTruncated)
    message="批量预览：表格截断漏 "+tableOmittedRows+" 行，须分批；已匹配 "+selectedTotal+" 件中 "+readyCount+"/"+entries.length+" 件可提交；未真提交，确认须 confirm=true";
  else if(truncated)
    message="批量预览：共 "+selectedTotal+" 件，仅预览前 100 件（漏 "+omittedCount+" 件，须分批）；前100中 "+readyCount+"/"+entries.length+" 件可提交；未真提交，确认须 confirm=true";
  else
    message="批量预览："+readyCount+"/"+entries.length+" 件可提交；未真提交，确认须 confirm=true";
  const res={ok:true,dryRun:true,submitted:false,total:entries.length,selectedTotal,truncated,omittedCount,
    ready:readyCount,entries,tableRows,message};
  if(tableMeta)Object.assign(res,tableMeta);
  return res}

async function submitListingBatch(items,body,opts){
  const o=opts===undefined||opts===null?{}:opts;
  const templatesV=safeGet(o,"templates");
  if(templatesV===UNREADABLE)return{ok:false,submitted:false,status:422,message:"批量提交选项 templates 不可读，整批未提交"};
  const prev=batchPreview(items,body,templatesV||[]);
  if(!prev.ok)return{...prev,submitted:false};
  const confirmV=safeGet(o,"confirm");
  if(confirmV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"批量提交选项 confirm 不可读，整批未提交"};
  if(confirmV!==true)return prev;
  let allowTruncatedV;
  if(prev.truncated){
    allowTruncatedV=safeGet(o,"allowTruncated");
    if(allowTruncatedV===UNREADABLE)return{ok:false,submitted:false,status:422,truncated:true,selectedTotal:prev.selectedTotal,omittedCount:prev.omittedCount,entries:prev.entries,message:"批量提交选项 allowTruncated 不可读，整批未提交"};
  }
  if(prev.truncated&&allowTruncatedV!==true)
    return{ok:false,submitted:false,status:422,truncated:true,selectedTotal:prev.selectedTotal,omittedCount:prev.omittedCount,entries:prev.entries,
      message:"共选中 "+prev.selectedTotal+" 件，仅支持单批最多 100 件（漏 "+prev.omittedCount+" 件），整批已拦截未提交；请分批提交，或明确 allowTruncated=true 仅提交前 100 件"};
  const ready=prev.entries.filter(e=>e.ready);
  if(!ready.length)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"没有可提交商品，先修草稿错误"};
  const normId=v=>v===null||v===undefined?"":String(v).trim();
  const itemById=new Map();
  if(Array.isArray(items))for(const it of items){
    if(!it||typeof it!=="object")continue;
    const itId=safeGet(it,"id");
    if(itId===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"商品 id 不可读，整批已拦截未提交"};
    const k=normId(itId);if(k){const arr=itemById.get(k);if(arr)arr.push(it);else itemById.set(k,[it])}
  }
  for(const e of ready){
    const matched=itemById.get(normId(e.itemId));
    if(!matched)continue;
    for(const it of matched){
      const subV=safeGet(it,"listingSubmission");
      if(subV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"商品提交状态不可读（"+(e.itemId||"")+"），整批已拦截未提交"};
      if(typeof subV==="string"){
        const subNorm=subV.trim().toLowerCase();
        if(subNorm==="submitted"||subNorm==="submitting")return{ok:false,submitted:false,status:422,entries:prev.entries,message:"商品已提交或提交中（"+(e.itemId||"")+"），整批已拦截未提交"};
      }
      if(subV&&typeof subV==="object"){
        const stV=safeGet(subV,"status");
        if(stV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"商品提交状态不可读（"+(e.itemId||"")+"），整批已拦截未提交"};
        const stNorm=typeof stV==="string"?stV.trim().toLowerCase():"";
        if(stNorm==="submitted"||stNorm==="submitting")return{ok:false,submitted:false,status:422,entries:prev.entries,message:"商品已提交或提交中（"+(e.itemId||"")+"），整批已拦截未提交"};
      }
    }
  }
  let allowPartialV;
  if(ready.length!==prev.entries.length){
    allowPartialV=safeGet(o,"allowPartial");
    if(allowPartialV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"批量提交选项 allowPartial 不可读，整批未提交"};
  }
  if(ready.length!==prev.entries.length&&allowPartialV!==true)
    return{ok:false,submitted:false,status:422,entries:prev.entries,
      message:"有 "+(prev.entries.length-ready.length)+" 件未就绪，整批未提交；修好或口头确认 allowPartial=true 只提交就绪件"};
  const fetchFnV=safeGet(o,"fetchFn");
  if(fetchFnV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"批量提交选项 fetchFn 不可读，整批未提交"};
  const configOverrideV=safeGet(o,"configOverride");
  if(configOverrideV===UNREADABLE)return{ok:false,submitted:false,status:422,entries:prev.entries,message:"批量提交选项 configOverride 不可读，整批未提交"};
  const byStore={};for(const e of ready)(byStore[e.store]=byStore[e.store]||[]).push(e);
  const results=await Promise.all(Object.entries(byStore).map(async([storeName,es])=>{
    let r=null,reqErr=null;
    await acquireImportSubmitSlot();
    try{r=await lotmiRequest(storeName,"/v3/product/import",{items:es.map(e=>e.importItem)},fetchFnV,configOverrideV)}
    catch(e){reqErr=e}
    finally{releaseImportSubmitSlot()}
    if(reqErr){
      invalidateOnlineProductsCache(storeName);
      invalidateContentRatingCache(storeName);
      let em="";try{em=typeof reqErr.message==="string"?reqErr.message:""}catch(_e){em=""}
      return{store:storeName,ok:false,unknown:true,taskId:null,itemIds:es.map(e=>e.itemId),
        offerIds:es.map(e=>e.offerId),message:"上游提交异常，结果未知请核对后再重试"+(em?"："+safe(em,200):"")};
    }
    const rOk=r&&typeof r==="object"?safeGet(r,"ok"):undefined;
    const rData=rOk===true?safeGet(r,"data"):undefined;
    const rResult=rData&&typeof rData==="object"?safeGet(rData,"result"):undefined;
    const rawTaskId=rResult&&typeof rResult==="object"?safeGet(rResult,"task_id"):undefined;
    const taskId=rOk===true&&rawTaskId!==UNREADABLE?posSafeInt(rawTaskId):null;
    const rMsg=rOk!==true&&r&&typeof r==="object"?safeGet(r,"message"):undefined;
    const rUnknown=r&&typeof r==="object"?safeGet(r,"unknown")===true:false;
    if(taskId!==null||(rOk===true&&rawTaskId===UNREADABLE)||rUnknown){invalidateOnlineProductsCache(storeName);invalidateContentRatingCache(storeName);}
    return{store:storeName,ok:taskId!==null,...((rOk===true&&rawTaskId===UNREADABLE)||rUnknown?{unknown:true}:{}),taskId,itemIds:es.map(e=>e.itemId),
      offerIds:es.map(e=>e.offerId),message:taskId!==null?"已提交 import task_id="+taskId:(rOk===true&&rawTaskId===UNREADABLE?"上游已响应但 task_id 不可读，结果未知请核对后再重试":((typeof rMsg==="string"&&rMsg)||"上游未返回有效 task_id"))};
  }));
  return{ok:results.every(r=>r.ok),dryRun:false,submitted:results.some(r=>r.ok),...(results.some(r=>r.unknown)?{unknown:true}:{}),
    total:prev.total,selectedTotal:prev.selectedTotal,truncated:prev.truncated,omittedCount:prev.omittedCount,ready:ready.length,entries:prev.entries,results,
    message:results.map(r=>r.store+": "+r.message).join("；")}}
const UNREADABLE=Symbol("unreadable");
function safeGet(o,k){try{return o[k]}catch(_e){return UNREADABLE}}
function resolvePrevAndId(raw,prev,label,prefix){
  const hasPrev=prev!==undefined&&prev!==null;
  if(hasPrev){
    let prevIsObj=false;
    try{prevIsObj=typeof prev==="object"&&!Array.isArray(prev);if(prevIsObj)Object.getPrototypeOf(prev)}catch(_e){return{error:label+"prev不可读"}}
    if(!prevIsObj)return{error:label+"prev须为对象"};
  }
  const pv=hasPrev?prev:{};
  const pvId=safeGet(pv,"id");
  if(pvId===UNREADABLE)return{error:label+"id不可读"};
  let prevId="";
  if(pvId===undefined||pvId===null){
    prevId="";
  }else if(typeof pvId==="string"){
    prevId=pvId.trim();
  }else{
    return{error:label+"id须为字符串"};
  }
  const rawIdVal=safeGet(raw,"id");
  if(rawIdVal===UNREADABLE)return{error:label+"字段 id 不可读"};
  if(rawIdVal!==undefined){
    if(typeof rawIdVal!=="string")return{error:label+"id须为字符串"};
    const rawId=rawIdVal.trim();
    if(!rawId)return{error:label+"id须为字符串"};
    if(!hasPrev)return{error:label+"id不存在，请去掉id新建或核对id"};
    if(rawId!==prevId)return{error:label+"id与原"+label+"不一致"};
  }
  return{hasPrev,pv,id:prevId||(prefix+crypto.randomBytes(6).toString("hex"))};
}
function resolveCreatedAt(pv,label,now){
  const pvCreatedAt=safeGet(pv,"createdAt");
  if(pvCreatedAt===UNREADABLE||pvCreatedAt===undefined||pvCreatedAt===null)return{createdAt:now};
  if(typeof pvCreatedAt==="string"){
    const t=pvCreatedAt.trim();
    if(!t)return{createdAt:now};
    const n=strictOrigUpdatedAt(t);
    if(!n)return{error:label+"createdAt须为合法日期字符串"};
    return{createdAt:n};
  }
  return{error:label+"createdAt须为合法日期字符串"};
}
function resolveTextField(raw,pv,key,label,max,opts){
  const rawV=safeGet(raw,key);
  if(rawV===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  const v=rawV===undefined?safeGet(pv,key):rawV;
  if(v===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  if(v===undefined||v===null)return{t:"",fromPrev:rawV===undefined};
  if(typeof v!=="string")return{error:label+"文本字段 "+key+" 须为字符串"};
  if(opts&&opts.rejectOverlong){
    const cleaned=safe(v,v.length+1);
    if(cleaned.length>max)return{error:label+"文本字段 "+key+" 超过 "+max+" 字上限，请缩短后重试"};
    return{t:cleaned,fromPrev:rawV===undefined};
  }
  return{t:safe(v,max),fromPrev:rawV===undefined};
}
function resolveRawOrPrev(raw,pv,key,label){
  const rv=safeGet(raw,key);
  if(rv===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  if(rv!==undefined)return{v:rv,fromPrev:false};
  const pvv=safeGet(pv,key);
  if(pvv===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  return{v:pvv,fromPrev:true};
}
function resolveBoolField(raw,pv,key,label,def){
  const rawV=safeGet(raw,key);
  if(rawV===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  const v=rawV===undefined?safeGet(pv,key):rawV;
  if(v===UNREADABLE)return{error:label+"字段 "+key+" 不可读"};
  if(v===undefined)return{v:def};
  if(typeof v==="boolean")return{v};
  return{error:label+"布尔字段 "+key+" 须为布尔值"};
}
function cleanListingSchedule_raw(raw,prev){
  let rawIsObj=false;
  try{rawIsObj=!!raw&&typeof raw==="object"&&!Array.isArray(raw);if(rawIsObj)Object.getPrototypeOf(raw)}catch(_e){rawIsObj=false}
  if(!rawIsObj)return{error:"定时上架须为对象"};
  const pi=resolvePrevAndId(raw,prev,"定时上架","sch_");if(pi.error)return pi;
  const pv=pi.pv;
  const runAtR=resolveTextField(raw,pv,"runAt","定时上架",64);if(runAtR.error)return runAtR;
  const runAt=runAtR.t;
  const runAtClean=strictOrigUpdatedAt(runAt,FUTURE_DATE_MAX_MS);if(!runAtClean)return{error:"定时时间 runAt 须为有效时间（如 2026-12-20T09:00:00+08:00）"};
  const instructionR=resolveTextField(raw,pv,"instruction","定时上架",500,{rejectOverlong:true});if(instructionR.error)return instructionR;
  const instruction=instructionR.t;
  const nameR=resolveTextField(raw,pv,"name","定时上架",80,{rejectOverlong:true});if(nameR.error)return nameR;
  const templateIdR=resolveTextField(raw,pv,"templateId","定时上架",80,{rejectOverlong:true});if(templateIdR.error)return templateIdR;
  const tableTextR=resolveTextField(raw,pv,"tableText","定时上架",20000,{rejectOverlong:true});if(tableTextR.error)return tableTextR;
  const tableText=tableTextR.t;
  const rawItemIdsRaw=safeGet(raw,"itemIds");
  if(rawItemIdsRaw===UNREADABLE)return{error:"定时上架字段 itemIds 不可读"};
  const rawItemIdsVal=rawItemIdsRaw===undefined?safeGet(pv,"itemIds"):rawItemIdsRaw;
  if(rawItemIdsVal===UNREADABLE)return{error:"定时上架字段 itemIds 不可读"};
  let rawItemIds=[];
  if(rawItemIdsVal===undefined||rawItemIdsVal===null){
    rawItemIds=[];
  }else if(Array.isArray(rawItemIdsVal)){
    rawItemIds=rawItemIdsVal;
  }else{
    return{error:"定时上架商品 itemIds 须为数组"};
  }
  let itemIdsLen;
  try{itemIdsLen=rawItemIds.length}catch(_e){return{error:"定时上架字段 itemIds 不可读"}}
  if(!Number.isInteger(itemIdsLen)||itemIdsLen<0)return{error:"定时上架字段 itemIds 不可读"};
  if(itemIdsLen>10000)return{error:"定时上架字段 itemIds 过多（最多 10000 条）"};
  const itemIds=[],seen=new Set();
  for(let ii=0;ii<itemIdsLen;ii++){
    let x;try{x=rawItemIds[ii]}catch(_e){return{error:"定时上架字段 itemIds 不可读"}}
    if(typeof x==="string"){
      const s=x.trim();
      if(s&&!seen.has(s)){seen.add(s);itemIds.push(s);}
    }else if(typeof x==="number"&&Number.isFinite(x)){
      const s=String(x);
      if(!seen.has(s)){seen.add(s);itemIds.push(s);}
    }else{
      return{error:"定时上架商品 itemIds 元素须为字符串"};
    }
  }
  if(itemIds.length>100)return{error:"定时上架一次最多 100 件（本次 "+itemIds.length+" 件），请拆成多个定时任务"};
  if(!instruction&&!itemIds.length&&!tableText)return{error:"定时上架须有口头指令、商品或表格"};
  const allowPartialR=resolveBoolField(raw,pv,"allowPartial","定时上架",false);if(allowPartialR.error)return allowPartialR;
  const armedR=resolveBoolField(raw,{},"confirm","定时上架",false);if(armedR.error)return armedR;
  const pvStatus=safeGet(pv,"status");
  if(pvStatus===UNREADABLE)return{error:"定时上架状态 status 不可读"};
  let status="pending";
  if(pvStatus===undefined||pvStatus===null){
    status="pending";
  }else if(typeof pvStatus==="string"){
    const st=pvStatus.trim();
    if(!st){status="pending";}
    else if(["pending","running","done","failed"].includes(st)){status=st;}
    else{return{error:"定时上架状态 status 不合法"};}
  }else{
    return{error:"定时上架状态 status 不合法"};
  }
  const pvLastRunAt=safeGet(pv,"lastRunAt");
  if(pvLastRunAt===UNREADABLE)return{error:"定时上架lastRunAt不可读"};
  let lastRunAt=null;
  if(pvLastRunAt===undefined||pvLastRunAt===null){
    lastRunAt=null;
  }else if(typeof pvLastRunAt==="string"){
    const lr=pvLastRunAt.trim();
    if(!lr){lastRunAt=null;}
    else{
      lastRunAt=strictOrigUpdatedAt(lr,FUTURE_DATE_MAX_MS);
      if(!lastRunAt)return{error:"定时上架lastRunAt须为合法日期字符串"};
    }
  }else{
    return{error:"定时上架lastRunAt须为合法日期字符串"};
  }
  let result=null;
  let pvResult=safeGet(pv,"result");if(pvResult===UNREADABLE)pvResult=undefined;
  if(pvResult===undefined||pvResult===null){
    result=null;
  }else if(isPlainObjSafe(pvResult)){
    result=cleanScheduleResult(pvResult);
  }else if(typeof pvResult==="object"){
    let isArr=false;try{isArr=Array.isArray(pvResult)}catch(_e){isArr=false}
    if(isArr)return{error:"定时上架result须为对象"};
    result=cleanScheduleResult(pvResult);
  }else{
    return{error:"定时上架result须为对象"};
  }
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"定时上架",now);if(ca.error)return ca;
  return{schedule:{id:pi.id,
    name:nameR.t||"定时上架",runAt:runAtClean,
    instruction,itemIds,templateId:templateIdR.t,
    tableText,
    allowPartial:allowPartialR.v,
    armed:armedR.v,status,
    createdAt:ca.createdAt,updatedAt:now,lastRunAt,result}}}
function posSafeInt(v){
  if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
  if(typeof v==="string"){const s=v.trim();if(!/^\d+$/.test(s))return null;const n=Number(s);return Number.isSafeInteger(n)&&n>0?n:null;}
  return null;
}
function nonNegSafeInt(v,allowStr){
  if(typeof v==="number")return Number.isSafeInteger(v)&&v>=0?v:null;
  if(allowStr&&typeof v==="string"){const s=v.trim();if(!/^\d+$/.test(s))return null;const n=Number(s);return Number.isSafeInteger(n)&&n>=0?n:null;}
  return null;
}
function cleanIdArray(arr,maxLen,limit){
  try{if(!Array.isArray(arr))return[]}catch(_e){return[]}
  const max=maxLen||80,lim=limit||100,out=[],seen=new Set();
  for(const x of safeArrayItems(arr)){if(typeof x!=="string")continue;const s=x.trim();if(s.length>=1&&s.length<=max&&/^[A-Za-z0-9._-]+$/.test(s)&&!seen.has(s)){seen.add(s);out.push(s);if(out.length>=lim)break;}}
  return out;
}
function cleanListingItemErrors(arr){
  try{if(!Array.isArray(arr))return[]}catch(_e){return[]}
  const out=[];
  for(const e of safeArrayItems(arr)){
    if(out.length>=20)break;
    try{if(!e||typeof e!=="object"||Array.isArray(e))continue;Object.getPrototypeOf(e)}catch(_e){continue}
    let fails=0;const g=k=>{try{return e[k]}catch(_e){fails++;return undefined}};
    const rawCode=g("code"),rawMsg=g("message"),rawAttr=g("attribute_id");
    if(fails===3)continue;
    const c=typeof rawCode==="string"?rawCode.trim():(typeof rawCode==="number"&&Number.isSafeInteger(rawCode)&&rawCode>=0?String(rawCode):"");
    out.push({
      code:/^[A-Za-z0-9._-]{1,80}$/.test(c)?c:"",
      message:typeof rawMsg==="string"?safe(rawMsg,500):"",
      attribute_id:posSafeInt(rawAttr)
    });
  }
  return out;
}
function cleanListingItems(arr){
  try{if(!Array.isArray(arr))return[]}catch(_e){return[]}
  const out=[];
  for(const x of safeArrayItems(arr)){
    if(out.length>=100)break;
    try{if(!x||typeof x!=="object"||Array.isArray(x))continue;Object.getPrototypeOf(x)}catch(_e){continue}
    let fails=0;const g=k=>{try{return x[k]}catch(_e){fails++;return undefined}};
    const rawSt=g("status"),rawOid=g("offer_id"),rawPid=g("product_id"),rawSku=g("sku"),rawUpd=g("updated"),rawErrs=g("errors");
    if(fails===6)continue;
    const ist=typeof rawSt==="string"?safe(rawSt,40):"";
    const oid=typeof rawOid==="string"?rawOid.trim():"";
    out.push({
      offer_id:/^[A-Za-z0-9._-]{1,80}$/.test(oid)?oid:"",
      product_id:posSafeInt(rawPid),
      sku:posSafeInt(rawSku),
      status:ist&&/^[a-z0-9_-]+$/i.test(ist)?ist:"",
      updated:typeof rawUpd==="boolean"?rawUpd:null,
      errors:cleanListingItemErrors(rawErrs)
    });
  }
  return out;
}
function safeFieldReader(obj){
  const st={fails:0,total:0};
  const g=k=>{st.total++;try{return obj[k]}catch(_e){st.fails++;return undefined}};
  return{g,allFailed:()=>st.total>0&&st.fails===st.total};
}
function isPlainObjSafe(v){try{if(!v||typeof v!=="object"||Array.isArray(v))return false;Object.getPrototypeOf(v);return true}catch(_e){return false}}
function indexItems(arr){
  let isArr=false;try{isArr=Array.isArray(arr)}catch(_e){return[]}
  if(!isArr)return[];
  let len;try{len=arr.length}catch(_e){return[]}
  if(!Number.isInteger(len)||len<0)return[];
  const out=[],n=Math.min(len,10000);
  for(let i=0;i<n;i++){try{out.push(arr[i])}catch(_e){continue}}
  return out;
}
function cleanObjEntries(arr,cap,fields,build){
  const out=[];
  for(const x of indexItems(arr)){
    if(out.length>=cap)break;
    if(!isPlainObjSafe(x))continue;
    try{Object.getPrototypeOf(x)}catch(_e){continue}
    const rd=safeFieldReader(x);const vals={};
    for(const k of fields)vals[k]=rd.g(k);
    if(rd.allFailed())continue;
    out.push(build(vals));
  }
  return out;
}
function cleanScheduleResult(raw){
  const r=isPlainObjSafe(raw)?raw:{};
  const rd=safeFieldReader(r);
  const rawResults=rd.g("results"),rawOk=rd.g("ok"),rawMsg=rd.g("message");
  const results=cleanObjEntries(rawResults,10,["store","ok","taskId","itemIds","offerIds","message"],v=>{
    const st=typeof v.store==="string"?v.store.trim():"";
    return{
      store:st==="old"||st==="new"?st:"",
      ok:typeof v.ok==="boolean"?v.ok:null,
      taskId:posSafeInt(v.taskId),
      itemIds:cleanIdArray(v.itemIds,80,100),
      offerIds:cleanIdArray(v.offerIds,80,100),
      message:typeof v.message==="string"?safe(v.message,500):""
    };
  });
  return{
    ok:typeof rawOk==="boolean"?rawOk:null,
    message:typeof rawMsg==="string"?safe(rawMsg,500):"",
    results
  };
}
function cleanListingSubmission_raw(raw){
  if(!isPlainObjSafe(raw))return null;
  const cleanDate=v=>{
    if(typeof v!=="string")return null;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v.trim());
    if(!m)return null;
    const y=+m[1],mo=+m[2],d=+m[3],h=+m[4],mi=+m[5],se=+m[6],ms=m[7]?+m[7].padEnd(3,"0"):0,oh=m[9]?+m[10]:0,om=m[9]?+m[11]:0;
    if(oh>23||om>59)return null;
    const loc=Date.UTC(y,mo-1,d,h,mi,se,ms),dt=new Date(loc);
    if(dt.getUTCFullYear()!==y||dt.getUTCMonth()+1!==mo||dt.getUTCDate()!==d||dt.getUTCHours()!==h||dt.getUTCMinutes()!==mi||dt.getUTCSeconds()!==se||dt.getUTCMilliseconds()!==ms)return null;
    const t=loc-(m[9]?((m[9]==="+"?1:-1)*(oh*60+om)*60000):0);
    return t>=1577836800000&&t<=Date.now()+300000?new Date(t).toISOString():null;
  };
  const cleanOffer=(v,star)=>{if(typeof v!=="string")return "";const t=v.trim();return /^[A-Za-z0-9._-]{1,80}$/.test(t)||(star&&t==="*")?t:"";};
  const cleanRate=v=>typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=100?v:null;
  const cleanStatus=v=>{const s=typeof v==="string"?safe(v,40):"";return s&&/^[a-z0-9_-]+$/i.test(s)?s:"";};
  const top=safeFieldReader(raw);
  const rawTaskId=top.g("taskId"),rawStore=top.g("store"),rawStatus=top.g("status"),
    rawSubmittedAt=top.g("submittedAt"),rawPolledAt=top.g("polledAt"),rawSubmittedBy=top.g("submittedBy"),
    rawItems=top.g("items"),rawVerification=top.g("verification"),rawPriceWatch=top.g("priceWatch");
  if(top.allFailed())return null;
  const storeTrim=typeof rawStore==="string"?rawStore.trim():"";
  const store=storeTrim==="old"||storeTrim==="new"?storeTrim:"";
  let verification=null;
  if(isPlainObjSafe(rawVerification)){
    const vr=safeFieldReader(rawVerification);
    const vOk=vr.g("ok"),vReady=vr.g("ready"),vUnverified=vr.g("unverified"),vPages=vr.g("pages"),
      vTruncated=vr.g("truncated"),vReason=vr.g("reason"),vVerified=vr.g("verified"),vMissing=vr.g("missing"),
      vRatingUnknown=vr.g("ratingUnknown"),vFailed=vr.g("failed"),vRatingBelow=vr.g("ratingBelow"),vCountMismatch=vr.g("countMismatch");
    if(!vr.allFailed()){
      const cleanStrArr=arr=>{const out=[];
        for(const x of indexItems(arr)){if(out.length>=100)break;const c=cleanOffer(x);if(c)out.push(c)}
        return out;};
      const pages=nonNegSafeInt(vPages,true);
      verification={
        ok:typeof vOk==="boolean"?vOk:null,
        ready:typeof vReady==="boolean"?vReady:null,
        unverified:typeof vUnverified==="boolean"?vUnverified:null,
        pages:pages!==null?pages:0,
        truncated:vTruncated===true,
        reason:typeof vReason==="string"?safe(vReason,500):"",
        verified:cleanObjEntries(vVerified,100,["offerId","productId","archived","rating","count","ratingUnknown"],x=>({
          offerId:cleanOffer(x.offerId),
          productId:posSafeInt(x.productId),
          archived:x.archived===true,
          rating:cleanRate(x.rating),
          count:nonNegSafeInt(x.count,false),
          ratingUnknown:x.ratingUnknown===true
        })),
        missing:cleanStrArr(vMissing),
        ratingUnknown:cleanStrArr(vRatingUnknown),
        failed:cleanObjEntries(vFailed,100,["offerId","productId","reason","status","errors"],x=>({
          offerId:cleanOffer(x.offerId),
          productId:posSafeInt(x.productId),
          reason:typeof x.reason==="string"?safe(x.reason,80):"",
          status:cleanStatus(x.status),
          errors:cleanListingItemErrors(x.errors)
        })),
        ratingBelow:cleanObjEntries(vRatingBelow,100,["offerId","productId","rating","threshold"],x=>({
          offerId:cleanOffer(x.offerId),
          productId:posSafeInt(x.productId),
          rating:cleanRate(x.rating),
          threshold:cleanRate(x.threshold)
        })),
        countMismatch:cleanObjEntries(vCountMismatch,100,["offerId","productId","actual","expected"],x=>({
          offerId:cleanOffer(x.offerId,true),
          productId:posSafeInt(x.productId),
          actual:nonNegSafeInt(x.actual,false),
          expected:nonNegSafeInt(x.expected,false)
        }))
      };
    }
  }
  let priceWatch=null;
  if(isPlainObjSafe(rawPriceWatch)){
    const pr=safeFieldReader(rawPriceWatch);
    const pOfferId=pr.g("offerId"),pStore=pr.g("store"),pPurchase=pr.g("purchasePrice"),pFreight=pr.g("freight"),
      pCommission=pr.g("commissionRate"),pMaxPrice=pr.g("maxPrice"),pStock=pr.g("stock"),
      pRegisteredAt=pr.g("registeredAt"),pComplete=pr.g("complete");
    if(!pr.allFailed()){
      const pwStore=typeof pStore==="string"?pStore.trim():"";
      const posNum=(v,max)=>typeof v==="number"&&Number.isFinite(v)&&v>0&&v<=max?v:null;
      const nonNegNum=(v,max)=>typeof v==="number"&&Number.isFinite(v)&&v>=0&&v<=max?(v===0?0:v):null;
      const pwOfferId=cleanOffer(pOfferId);
      const pwStoreClean=pwStore==="TimeLife Gear"||pwStore==="口袋里的纽扣"?pwStore:"";
      const purchasePrice=posNum(pPurchase,1e7);
      const freight=nonNegNum(pFreight,1e7);
      const commissionRate=nonNegNum(pCommission,0.9);
      const maxPrice=posNum(pMaxPrice,1e7);
      const pwStock=nonNegSafeInt(pStock,false);
      const pwMissing=[];
      if(!pwOfferId)pwMissing.push("offerId");
      if(!pwStoreClean)pwMissing.push("store");
      if(purchasePrice===null)pwMissing.push("purchasePrice");
      if(freight===null)pwMissing.push("freight");
      if(commissionRate===null)pwMissing.push("commissionRate");
      if(maxPrice===null)pwMissing.push("maxPrice");
      priceWatch={
        offerId:pwOfferId,
        store:pwStoreClean,
        purchasePrice,
        freight,
        commissionRate,
        maxPrice,
        stock:pwStock,
        registeredAt:cleanDate(pRegisteredAt),
        complete:pComplete===true&&pwMissing.length===0,
        missing:pwMissing,
        excludedZeroStock:pwStock===0
      };
    }
  }
  return{
    taskId:posSafeInt(rawTaskId),
    store,
    status:cleanStatus(rawStatus),
    submittedAt:cleanDate(rawSubmittedAt),
    polledAt:cleanDate(rawPolledAt),
    submittedBy:typeof rawSubmittedBy==="string"?safe(rawSubmittedBy,120):"",
    items:cleanListingItems(rawItems),
    verification,
    priceWatch
  };
}
function cleanAssetLifecycleForRead(lc){
  if(!lc||typeof lc!=="object"||Array.isArray(lc))return null;
  const validDate=v=>{
    if(typeof v!=="string")return null;
    const s=v.trim();
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(Z|([+-])(\d{2}):(\d{2}))$/.exec(s);
    if(!m)return null;
    const [Y,Mo,D,h,mi,se]=m.slice(1,7).map(Number);
    if(Mo<1||Mo>12||D<1||h>23||mi>59||se>59)return null;
    if(m[7]!=="Z"&&(Number(m[9])>23||Number(m[10])>59))return null;
    if(D>new Date(Date.UTC(Y,Mo,0)).getUTCDate())return null;
    const t=Date.parse(s);
    if(Number.isNaN(t)||t<Date.UTC(2020,0,1)||t>Date.now()+300000)return null;
    return new Date(t).toISOString();
  };
  const origUpdatedAt=validDate(lc.updatedAt);
  const origListingStatus=lc.listingStatus;
  const origListedAt=validDate(lc.listedAt);
  const oralAssets=[];
  let nonOralAssets;
  if(Array.isArray(lc.assets)){
    nonOralAssets=[];
    for(const e of lc.assets){
      if(e&&typeof e==="object"&&!Array.isArray(e)&&e.source==="oral-instruction"&&!e.driveFileId){
        if(e.status==="approved"){
          const cleanOral={status:"approved",source:"oral-instruction"};
          const u=typeof e.publicUrl==="string"?cleanHttpsUrl(e.publicUrl):"";
          if(u)cleanOral.publicUrl=u;
          oralAssets.push(cleanOral);
        }
      }else{
        nonOralAssets.push(e);
      }
    }
  }
  const evidenceOral=lc.evidenceSource==="oral-instruction"&&lc.evidenceStatus==="ready";
  const base={...lc};
  if(nonOralAssets!==undefined)base.assets=nonOralAssets;
  if(evidenceOral){
    base.evidenceStatus="pending";
    if(base.listingStatus==="listed")base.listingStatus="not_listed";
  }
  delete base.evidenceSource;
  delete base.originalsSource;
  if(base.listedAt!==undefined){const d=validDate(base.listedAt);if(d)base.listedAt=d;else delete base.listedAt;}
  if(base.archivedAt!==undefined){const d=validDate(base.archivedAt);if(d)base.archivedAt=d;else delete base.archivedAt;}
  if(base.updatedAt!==undefined){const d=validDate(base.updatedAt);if(d)base.updatedAt=d;else delete base.updatedAt;}
  const CLEANUP_ST=["none","pending","done","failed"];
  if(base.cleanup!==undefined){
    const c=base.cleanup;
    if(!c||typeof c!=="object"||Array.isArray(c)||!CLEANUP_ST.includes(c.status)){
      delete base.cleanup;
    }else{
      const df=typeof c.driveFolderId==="string"&&(c.driveFolderId===""||DRIVE_ID_RE.test(c.driveFolderId))?c.driveFolderId:"";
      base.cleanup={...c,driveFolderId:df,queuedAt:validDate(c.queuedAt),completedAt:validDate(c.completedAt)};
    }
  }
  if(base.evidenceCleanup!==undefined){
    const ec=base.evidenceCleanup;
    if(!ec||typeof ec!=="object"||Array.isArray(ec)||!CLEANUP_ST.includes(ec.status)){
      delete base.evidenceCleanup;
    }else{
      base.evidenceCleanup={storage:"yandex",path:typeof ec.path==="string"?safe(ec.path,200):"",status:ec.status,queuedAt:validDate(ec.queuedAt),completedAt:validDate(ec.completedAt)};
    }
  }
  const r=cleanAssetLifecycle(base,base);
  if(!r||r.error||!r.assetLifecycle)return null;
  const out=r.assetLifecycle;
  if(oralAssets.length){
    out.assets=[...out.assets,...oralAssets];
    out.originalsSource="oral-instruction";
  }
  if(evidenceOral){
    out.evidenceStatus="ready";
    if(out.evidence&&typeof out.evidence==="object")out.evidence={...out.evidence,status:"ready"};
    out.evidenceSource="oral-instruction";
    if(origListingStatus==="listed"){
      out.listingStatus="listed";
      if(origListedAt)out.listedAt=origListedAt;
    }
  }
  const hasApproved=out.assets.some(a=>a&&a.status==="approved");
  out.stage=out.archived?(out.cleanup.status==="done"?"archived_drive_cleaned":"archived_cleanup_"+out.cleanup.status)
    :out.listingStatus==="listed"?"listed":out.evidenceStatus==="ready"?"evidence_ready"
    :hasApproved?"approved":out.assets.length?"generated":"planning";
  if(origUpdatedAt)out.updatedAt=origUpdatedAt;
  return out;
}
const IMAGE_PLAN_SINGLE_COLOR_RULE_RE=/^单色上架（本次只上「([^」]{1,60})」）：全部图片（主图\/详情\/场景\/特写）都用([^，。]{1,60})，不混其他颜色规格图，采集图里其他颜色一律不用。$/;
const IMAGE_PLAN_MULTI_COLOR_RULE_RE=/^多色上架（本次颜色：[^）]{1,200}）：每规格专属主图，详情\/场景\/特写图按对应颜色生成，不得串色、不得混其他未上架颜色。$/;
function buildImagePlanPromptWithRules(plan,rules){
  const shots=(Array.isArray(plan.shots)?plan.shots:[]).filter(s=>s&&typeof s==="object"&&!Array.isArray(s)).map((s,i)=>(i+1)+". "+[s.kind,s.title,s.copyRu,s.note].filter(Boolean).join(" | ")).join("\n");
  return "【微光ERP默认生图规则·所有用户直接生效·不可关闭】\n"+
    rules.map((r,i)=>(i+1)+") "+r).join("\n")+
    (plan.designLanguage?"\n原商品设计语言（按原图读懂后填写）："+plan.designLanguage:"")+
    (plan.instruction?"\n口头指令（与默认规则冲突时以默认规则为准）："+plan.instruction:"")+
    (shots?"\n分镜：\n"+shots:"");
}
function isValidStoredImagePlanRules(rules){
  if(!Array.isArray(rules)||rules.length!==IMAGE_GENERATION_RULES.length)return false;
  for(let i=0;i<IMAGE_GENERATION_RULES.length;i++){
    if(i===3)continue;
    if(rules[i]!==IMAGE_GENERATION_RULES[i])return false;
  }
  const r3=rules[3];
  if(typeof r3!=="string")return false;
  if(r3===IMAGE_GENERATION_RULES[3])return true;
  const singleMatch=r3.match(IMAGE_PLAN_SINGLE_COLOR_RULE_RE);
  if(singleMatch&&singleMatch[1]===singleMatch[2])return true;
  if(IMAGE_PLAN_MULTI_COLOR_RULE_RE.test(r3))return true;
  return false;
}
function strictOrigUpdatedAt(v,maxFutureMs=300000){
  if(typeof v!=="string")return "";
  const s=v.trim();
  const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(Z|([+-])(\d{2}):(\d{2}))$/.exec(s);
  if(!m)return "";
  const [Y,Mo,D,h,mi,se]=m.slice(1,7).map(Number);
  if(Mo<1||Mo>12||D<1||h>23||mi>59||se>59)return "";
  if(m[7]!=="Z"&&(Number(m[9])>23||Number(m[10])>59))return "";
  if(D>new Date(Date.UTC(Y,Mo,0)).getUTCDate())return "";
  const t=Date.parse(s);
  if(Number.isNaN(t)||t<Date.UTC(2020,0,1)||t>Date.now()+maxFutureMs)return "";
  return new Date(t).toISOString();
}
function cleanImagePlanForRead(plan){
  if(!plan||typeof plan!=="object"||Array.isArray(plan))return null;
  const r=cleanImagePlan(plan,plan);
  if(!r||r.error||!r.imagePlan)return null;
  const out={...r.imagePlan};
  const rules=isValidStoredImagePlanRules(plan.rules)?[...plan.rules]:out.rules;
  out.rules=rules;
  out.prompt=buildImagePlanPromptWithRules(out,rules);
  const origUpdatedAt=strictOrigUpdatedAt(plan.updatedAt);
  if(origUpdatedAt)out.updatedAt=origUpdatedAt;
  return out;
}
function cleanSpecSelectionForRead(sel,item){
  if(!sel||typeof sel!=="object"||Array.isArray(sel))return null;
  if(!sel.axes||typeof sel.axes!=="object"||Array.isArray(sel.axes))return null;
  const source=sel.source==="chat"||sel.source==="manual"?sel.source:undefined;
  const instruction=typeof sel.instruction==="string"?(sel.instruction.trim()||undefined):undefined;
  const r=cleanSpecSelection(sel,item,source,instruction);
  if(!r||r.error||!r.selection)return null;
  const out={...r.selection};
  const origUpdatedAt=strictOrigUpdatedAt(sel.updatedAt);
  if(origUpdatedAt)out.updatedAt=origUpdatedAt;
  return out;
}
function cleanPricingCalcForRead(pricing){
  if(!pricing||typeof pricing!=="object"||Array.isArray(pricing))return null;
  const r=cleanPricing(pricing);
  return r&&!r.error&&r.calc?r.calc:null;
}
function publicInboxItem_raw(item){
  if(!item||typeof item!=="object"||Array.isArray(item))return item;
  const out={};
  let keys=[];try{keys=Object.keys(item)}catch(_e){return{}}
  const has=k=>{try{return Object.prototype.hasOwnProperty.call(item,k)}catch(_e){return false}};
  const special=new Set(["assetLifecycle","imagePlan","specSelection","pricingCalc","listingSubmission","video","pricing","listingDraft"]);
  for(const k of keys.slice(0,10000)){if(!special.has(k)){
    try{out[k]=item[k]}catch(_e){/* 单字段不可读省略，保留其余合法字段 */}}}
  if(typeof out.url==="string")out.url=cleanCollectedUrl(out.url);
  if(typeof out.canonicalUrl==="string")out.canonicalUrl=cleanCollectedUrl(out.canonicalUrl);
  const mapImgArr=arr=>{const r=[];for(let i=0;i<arr.length;i++){try{const e=arr[i];r.push(typeof e==="string"?stripUrlUserinfo(e):e)}catch(_e){r.push(null)}}return r};
  if(Array.isArray(out.images))out.images=mapImgArr(out.images);
  if(Array.isArray(out.detailImages))out.detailImages=mapImgArr(out.detailImages);
  if(Array.isArray(out.skus))out.skus=out.skus.map(s=>{
    try{
      if(!s||typeof s!=="object"||Array.isArray(s))return s;
      if(typeof s.image!=="string")return s;
      try{return{...s,image:stripUrlUserinfo(s.image)}}catch(_e){
        const o={};
        let ks=[];try{ks=Object.keys(s)}catch(_e2){return o}
        for(const k of ks){try{o[k]=s[k]}catch(_e2){}}
        if(typeof o.image==="string")o.image=stripUrlUserinfo(o.image);
        return o;
      }
    }catch(_e){return null}
  });
  if(has("listingSubmission")){try{out.listingSubmission=cleanListingSubmission(item.listingSubmission)}catch(_e){out.listingSubmission=null}}
  if(has("video")){
    try{
      const v=item.video;
      if(v&&typeof v==="object"&&!Array.isArray(v)){
        const r=cleanVideo(v);
        out.video=r&&!r.error?r.video:null;
      }else{
        out.video=null;
      }
    }catch{out.video=null;}
  }
  if(has("pricing")){
    try{
      const pr=item.pricing;
      if(pr&&typeof pr==="object"&&!Array.isArray(pr)){
        const r=cleanPricing(pr);
        out.pricing=r&&!r.error?r.pricing:null;
      }else{
        out.pricing=null;
      }
    }catch{out.pricing=null;}
  }
  if(has("pricingCalc")){
    try{out.pricingCalc=cleanPricingCalcForRead(out.pricing);}
    catch{out.pricingCalc=null;}
  }
  if(has("assetLifecycle")){
    try{out.assetLifecycle=cleanAssetLifecycleForRead(item.assetLifecycle);}
    catch{out.assetLifecycle=null;}
  }
  if(has("imagePlan")){
    try{out.imagePlan=cleanImagePlanForRead(item.imagePlan);}
    catch{out.imagePlan=null;}
  }
  if(has("specSelection")){
    try{out.specSelection=cleanSpecSelectionForRead(item.specSelection,item);}
    catch{out.specSelection=null;}
  }
  if(has("listingDraft")){
    let d;try{d=item.listingDraft}catch(_e){out.listingDraft=null;d=undefined}
    if(d!==undefined||out.listingDraft!==null){
    /* 读路径兜底：单条坏草稿清洗抛错只置 null，不拖垮整个 inbox/export 列表 */
    try{out.listingDraft=d&&typeof d==="object"&&!Array.isArray(d)?cleanListingDraft_raw(d,out):null;}
    catch{out.listingDraft=null;}
    }
  }
  return out;
}
function cleanListingRecord_raw(raw){
  if(!raw||typeof raw!=="object"||Array.isArray(raw))raw={};
  try{Object.getPrototypeOf(raw)}catch(_e){return null}
  let fails=0;const g=k=>{try{return raw[k]}catch(_e){fails++;return undefined}};
  const now=new Date().toISOString();
  const rawId=g("id"),rawTaskId=g("taskId"),rawCa=g("createdAt"),rawKind=g("kind"),rawStore=g("store"),
    rawStatus=g("status"),rawMsg=g("message"),rawSch=g("scheduleId"),rawItemIds=g("itemIds"),rawOfferIds=g("offerIds"),rawItems=g("items");
  if(fails===11)return null;
  const idTrim=typeof rawId==="string"?rawId.trim():"";
  const id=/^[A-Za-z0-9_-]{1,80}$/.test(idTrim)?idTrim:("rec_"+crypto.randomBytes(6).toString("hex"));
  const taskId=posSafeInt(rawTaskId);
  const caStr=typeof rawCa==="string"?rawCa.trim():"";
  const createdAt=strictOrigUpdatedAt(caStr)||now;
  const kindTrim=typeof rawKind==="string"?rawKind.trim():"";
  const kind=["submit","single","batch","oral","schedule","poll"].includes(kindTrim)?kindTrim:"submit";
  const storeTrim=typeof rawStore==="string"?rawStore.trim():"";
  const store=storeTrim==="old"||storeTrim==="new"?storeTrim:"";
  const stSafe=typeof rawStatus==="string"?safe(rawStatus,40):"";
  const status=stSafe&&/^[a-z0-9_-]+$/i.test(stSafe)?stSafe:"submitted";
  const message=typeof rawMsg==="string"?safe(rawMsg,500):"";
  const schTrim=typeof rawSch==="string"?rawSch.trim():"";
  const scheduleId=/^[A-Za-z0-9_-]{1,80}$/.test(schTrim)?schTrim:"";
  return{id,
    kind,store,taskId,
    itemIds:cleanIdArray(rawItemIds,80,100),
    offerIds:cleanIdArray(rawOfferIds,80,100),
    status,message,
    scheduleId,createdAt,updatedAt:now,
    items:cleanListingItems(rawItems)}}
function unshiftListingRecord(list,raw){const rec=cleanListingRecord(raw);if(rec&&Array.isArray(list))list.unshift(rec);return rec}
function isStrictB64(s,minB,maxB){
  if(typeof s!=="string"||!s||s.length%4!==0||s.length>Math.ceil(maxB/3)*4||!/^[A-Za-z0-9+/]+={0,2}$/.test(s))return false;
  const buf=Buffer.from(s,"base64");
  return buf.length>=minB&&buf.length<=maxB&&buf.toString("base64")===s;
}
function isObjSafe(v){try{return Boolean(v&&typeof v==="object"&&!Array.isArray(v))}catch(_e){return false}}
function cleanSecretEnc(rawEnc){
  if(!isObjSafe(rawEnc))return null;
  let proto;try{proto=Object.getPrototypeOf(rawEnc)}catch(_e){return null}
  if(proto!==Object.prototype&&proto!==null)return null;
  const get=k=>{try{return rawEnc[k]}catch(_e){return undefined}};
  const v=get("v"),alg=get("alg"),iv=get("iv"),tag=get("tag"),data=get("data");
  return v===1&&alg==="aes-256-gcm"&&isStrictB64(iv,12,12)&&isStrictB64(tag,16,16)&&isStrictB64(data,16,1536)
    ?{v:1,alg:"aes-256-gcm",iv,tag,data}:null;
}
function cleanAiSettings(raw){
  const def=()=>({provider:"deepseek",model:"deepseek-chat",apiKeyEnc:null,updatedAt:null,updatedBy:""});
  if(!isObjSafe(raw))return def();
  const get=k=>{try{return raw[k]}catch(_e){return undefined}};
  const prov=get("provider");
  if(prov!==undefined&&(typeof prov!=="string"||prov.trim()!=="deepseek"))return def();
  const rawModelVal=get("model");
  const rawModel=typeof rawModelVal==="string"?rawModelVal.trim():"";
  const model=/^[a-zA-Z0-9._:/-]{1,80}$/.test(rawModel)?rawModel:"deepseek-chat";
  const validEnc=cleanSecretEnc(get("apiKeyEnc"));
  if(!validEnc)return{provider:"deepseek",model,apiKeyEnc:null,updatedAt:null,updatedBy:""};
  const updatedAt=strictOrigUpdatedAt(get("updatedAt"))||null;
  return{provider:"deepseek",model,apiKeyEnc:validEnc,updatedAt,updatedBy:cleanInviteEmail(get("updatedBy"))||""};
}
function normalizeListingOps(raw){
  const o=isObjSafe(raw)?raw:{};
  const get=(obj,k)=>{try{return obj[k]}catch(_e){return undefined}};
  const rawOc=get(o,"offerNoConfigs"),rawAi=get(o,"aiSettings");
  const oc=isObjSafe(rawOc)?rawOc:{};
  const cleanOfferNoSlot=(slotRaw,storeName)=>{
    const def=()=>({...defaultOfferNoConfig(storeName),updatedAt:null});
    if(!isObjSafe(slotRaw))return def();
    const errFields=["prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone"];
    const cur={};
    for(const k of ["store",...errFields,"updatedAt"]){const v=get(slotRaw,k);if(v!==undefined)cur[k]=v;}
    for(let i=0;i<=errFields.length;i++){
      let r;try{r=cleanOfferNoConfig(cur,storeName)}catch(_e){return def()}
      if(r&&r.config)return r.config;
      if(!r||!errFields.includes(r.field)||cur[r.field]===undefined)return def();
      delete cur[r.field];
    }
    return def();
  };
  const cleanList=(arr,limit,cleanOne)=>{
    let isArr=false;try{isArr=Array.isArray(arr)}catch(_e){return[]}
    if(!isArr)return[];
    const out=[],seen=new Set();
    let len=0;try{len=arr.length}catch(_e){return[]}
    for(let i=0;i<len;i++){
      let x;try{x=arr[i]}catch(_e){continue}
      if(!isObjSafe(x))continue;
      let item;try{item=cleanOne(x)}catch(_e){continue}
      if(!item||seen.has(item.id))continue;
      let rawUa;try{rawUa=x.updatedAt}catch(_e){rawUa=undefined}
      const ua=strictOrigUpdatedAt(rawUa);
      if(ua)item.updatedAt=ua;
      seen.add(item.id);
      out.push(item);
      if(out.length>=limit)break;
    }
    return out;
  };
  return{templates:cleanList(get(o,"templates"),100,x=>cleanListingTemplate(x,x).template),
    schedules:cleanList(get(o,"schedules"),100,x=>cleanListingSchedule({...x,confirm:x.armed},x).schedule),
    records:cleanList(get(o,"records"),200,x=>cleanListingRecord(x)),
    offerNoConfigs:{old:cleanOfferNoSlot(get(oc,"old"),"old"),
      new:cleanOfferNoSlot(get(oc,"new"),"new")},
    watermarks:cleanList(get(o,"watermarks"),50,x=>cleanWatermark(x,x).watermark),
    descriptionSuffixes:cleanList(get(o,"descriptionSuffixes"),50,x=>cleanDescriptionSuffix(x,x).suffix),
    autoMessageTemplates:cleanList(get(o,"autoMessageTemplates"),50,x=>cleanAutoMessageTemplate(x,x).template),
    oglPackTasks:cleanList(get(o,"oglPackTasks"),100,x=>cleanOglPackTask(x,x).task),
    aiSettings:cleanAiSettings(rawAi)}}
const SCHEDULE_STALE_MS=30*60*1000;
const SCHEDULE_STALE_MSG="定时执行中断（进程重启或超时），提交结果未知，请核对后再重新武装，未自动重提";
const activeScheduleIds=new Set();
function isStaleRunningSchedule(sch,at){
  if(!sch||sch.status!=="running"||activeScheduleIds.has(sch.id))return false;
  if(!sch.lastRunAt)return true;
  const lastMs=Date.parse(sch.lastRunAt);
  if(!Number.isFinite(lastMs))return true;
  return at-lastMs>SCHEDULE_STALE_MS;
}
const SCHEDULE_SUBMIT_MAX_CONC=2;
let scheduleSubmitInFlight=0;
const scheduleSubmitWaiters=[];
function acquireScheduleSubmitSlot(){
  if(scheduleSubmitInFlight<SCHEDULE_SUBMIT_MAX_CONC){
    scheduleSubmitInFlight++;
    return Promise.resolve();
  }
  return new Promise(resolve=>scheduleSubmitWaiters.push(resolve));
}
function releaseScheduleSubmitSlot(){
  if(scheduleSubmitWaiters.length){
    const next=scheduleSubmitWaiters.shift();
    next();
    return;
  }
  if(scheduleSubmitInFlight>0)scheduleSubmitInFlight--;
}
async function processDueSchedules(now,deps){
  let at;
  if(!now){at=Date.now()}
  else{
    try{at=new Date(now).getTime()}catch(_e){at=NaN}
    if(!Number.isFinite(at))return{ok:false,ran:[],ops:null,message:"定时执行时间 now 不合法，未执行任何定时"};
  }
  const d=deps===undefined||deps===null?{}:deps;
  if(typeof d!=="object"&&typeof d!=="function")
    return{ok:false,ran:[],ops:null,message:"定时执行 deps 须为对象，未执行任何定时"};
  const depsOps=safeGet(d,"ops");
  if(depsOps===UNREADABLE)return{ok:false,ran:[],ops:null,message:"定时执行 deps.ops 不可读，未执行任何定时"};
  if(depsOps!==undefined&&depsOps!==null&&(typeof depsOps!=="object"||Array.isArray(depsOps)))
    return{ok:false,ran:[],ops:null,message:"定时执行 deps.ops 须为对象，未执行任何定时"};
  let snapFetchFn,snapConfigOverride,snapItems,hasSnapItems=false;
  const claimDue=async()=>{
    const ops=depsOps?normalizeListingOps(depsOps):normalizeListingOps(await store.getListingOps());
    const stale=ops.schedules.filter(sch=>isStaleRunningSchedule(sch,at));
    const due=ops.schedules.filter(sch=>sch.status==="pending"&&sch.armed&&Date.parse(sch.runAt)<=at);
    if(!stale.length&&!due.length)return{ops,stale,due,staleRan:[]};
    const fV=safeGet(d,"fetchFn");
    if(fV===UNREADABLE)return{ops,stale:[],due:[],staleRan:[],error:"定时执行 deps.fetchFn 不可读，未执行任何定时"};
    const cV=safeGet(d,"configOverride");
    if(cV===UNREADABLE)return{ops,stale:[],due:[],staleRan:[],error:"定时执行 deps.configOverride 不可读，未执行任何定时"};
    const iV=safeGet(d,"items");
    if(iV===UNREADABLE)return{ops,stale:[],due:[],staleRan:[],error:"定时执行 deps.items 不可读，未执行任何定时"};
    snapFetchFn=fV;snapConfigOverride=cV;
    if(iV!==undefined&&iV!==null){snapItems=iV;hasSnapItems=true}
    if(depsOps){
      try{
        depsOps.templates=ops.templates;depsOps.schedules=ops.schedules;depsOps.records=ops.records;
        depsOps.autoMessageTemplates=ops.autoMessageTemplates;depsOps.oglPackTasks=ops.oglPackTasks;
      }catch(_e){return{ops,stale:[],due:[],staleRan:[],error:"定时执行 deps.ops 不可写，未执行任何定时"}}
    }
    const staleRan=[];const staleRecords=[];
    for(const sch of stale){
      sch.status="failed";
      sch.result={ok:false,message:SCHEDULE_STALE_MSG,results:[]};
      sch.updatedAt=new Date().toISOString();
      unshiftListingRecord(staleRecords,{kind:"schedule",status:"failed",message:SCHEDULE_STALE_MSG,scheduleId:sch.id});
      staleRan.push({scheduleId:sch.id,status:"failed",message:SCHEDULE_STALE_MSG});
    }
    if(staleRecords.length)ops.records=[...staleRecords,...ops.records].slice(0,200);
    for(const sch of due){
      sch.status="running";sch.lastRunAt=new Date(at).toISOString();sch.updatedAt=new Date().toISOString();
    }
    if(depsOps&&!due.length){
      depsOps.schedules=ops.schedules;depsOps.records=ops.records;
    }
    if(!depsOps)await store.putListingOps(ops);
    for(const sch of due)activeScheduleIds.add(sch.id);
    return{ops,stale,due,staleRan};
  };
  let claimed;
  try{claimed=depsOps?await claimDue():await withAuthLock(claimDue)}
  catch(e){
    let em="";try{em=typeof e.message==="string"?e.message:""}catch(_e){em=""}
    return{ok:false,ran:[],ops:null,message:"定时领取失败，未提交任何定时"+(em?"："+safe(em,200):"")};
  }
  const{ops,stale,due,staleRan}=claimed;
  if(claimed.error)return{ok:false,ran:[],ops,message:claimed.error};
  if(!due.length)return{ok:true,ran:staleRan,ops};
  const ran=[...staleRan];const newRecords=[];
  try{
    let items=null,itemsErr=null;
    if(hasSnapItems)items=snapItems;
    else{try{items=await store.list()}catch(e){itemsErr=e}}
    const perSchRan=new Array(due.length);
    const perSchRecords=Array.from({length:due.length},()=>[]);
    const runOneSchedule=async(idx)=>{
      const sch=due[idx];
      const schRecords=perSchRecords[idx];
      let r;
      if(itemsErr){
        let em="";try{em=typeof itemsErr.message==="string"?itemsErr.message:""}catch(_e){em=""}
        r={ok:false,submitted:false,results:[],message:"读取采集箱失败，定时未提交"+(em?"："+safe(em,200):"")};
      }else{
        await acquireScheduleSubmitSlot();
        try{
          r=await submitListingBatch(items,sch,{confirm:true,allowPartial:sch.allowPartial===true,
            templates:ops.templates,fetchFn:snapFetchFn,configOverride:snapConfigOverride});
        }catch(e){
          let em="";try{em=typeof e.message==="string"?e.message:""}catch(_e){em=""}
          r={ok:false,submitted:false,results:[],message:"定时提交异常，结果未知请核对后再重试"+(em?"："+safe(em,200):"")};
        }finally{
          releaseScheduleSubmitSlot();
        }
      }
      const rOk=r&&typeof r==="object"?safeGet(r,"ok")===true:false;
      const rSubmitted=r&&typeof r==="object"?safeGet(r,"submitted")===true:false;
      const rMsgRaw=r&&typeof r==="object"?safeGet(r,"message"):undefined;
      const rMessage=typeof rMsgRaw==="string"?rMsgRaw:"";
      const rResultsRaw=r&&typeof r==="object"?safeGet(r,"results"):undefined;
      const rResults=Array.isArray(rResultsRaw)?rResultsRaw:[];
      sch.status=rSubmitted?"done":"failed";sch.result={ok:rOk,message:rMessage,results:rResults};
      sch.updatedAt=new Date().toISOString();
      for(const res of rResults){
        const g=k=>res&&typeof res==="object"?safeGet(res,k):undefined;
        const resOk=g("ok")===true;
        unshiftListingRecord(schRecords,{kind:"schedule",
          store:g("store")===UNREADABLE?undefined:g("store"),taskId:g("taskId")===UNREADABLE?null:g("taskId"),
          itemIds:g("itemIds")===UNREADABLE?[]:g("itemIds"),offerIds:g("offerIds")===UNREADABLE?[]:g("offerIds"),
          status:resOk?"submitted":"failed",message:g("message")===UNREADABLE?"":g("message"),scheduleId:sch.id});
      }
      if(!rResults.length)unshiftListingRecord(schRecords,{kind:"schedule",
        status:"failed",message:rMessage||"定时提交失败",scheduleId:sch.id});
      perSchRan[idx]={scheduleId:sch.id,status:sch.status,message:rMessage};
    };
    let nextIdx=0;
    const workerCount=Math.min(2,due.length);
    await Promise.all(Array.from({length:workerCount},async()=>{
      while(nextIdx<due.length){
        const idx=nextIdx++;
        await runOneSchedule(idx);
      }
    }));
    for(let i=0;i<due.length;i++)ran.push(perSchRan[i]);
    for(let i=due.length-1;i>=0;i--)newRecords.push(...perSchRecords[i]);
  }finally{
    for(const sch of due)activeScheduleIds.delete(sch.id);
  }
  if(depsOps){
    ops.records=[...newRecords,...ops.records].slice(0,200);
    try{
      depsOps.templates=ops.templates;depsOps.schedules=ops.schedules;depsOps.records=ops.records;
      depsOps.autoMessageTemplates=ops.autoMessageTemplates;depsOps.oglPackTasks=ops.oglPackTasks;
    }catch(_e){return{ok:false,ran,ops,message:"定时已执行但 deps.ops 写回失败，请核对提交结果"}}
    return{ok:true,ran,ops};
  }
  let finalOps;
  try{
    finalOps=await withAuthLock(async()=>{
      const latest=normalizeListingOps(await store.getListingOps());
      const byId=new Map([...stale,...due].map(s=>[s.id,s]));
      latest.schedules=latest.schedules.map(s=>byId.get(s.id)||s);
      latest.records=[...newRecords,...latest.records].slice(0,200);
      await store.putListingOps(latest);
      return latest;
    });
  }catch(e){
    let em="";try{em=typeof e.message==="string"?e.message:""}catch(_e){em=""}
    return{ok:false,ran,ops,message:"定时已执行但结果落盘失败，请核对提交结果"+(em?"："+safe(em,200):"")};
  }
  return{ok:true,ran,ops:finalOps}}

/* 库存写入：/v2/products/stocks（2026-12-09 TimeLife Gear 实证）。confirm!==true 只 dry-run，绝不写上游。 */
function parseStrictStockInt(v){
  if(typeof v==="number")return Number.isSafeInteger(v)?v:NaN;
  if(typeof v==="string"&&/^\d+$/.test(v)){const n=Number(v);return Number.isSafeInteger(n)?n:NaN;}
  return NaN;
}
function cleanStockUpdates_raw(raw){
  /* 条目字段门禁（2026-12-23 Codex做设计、小胖娃儿落盘）：被采用字段单读快照、未采用别名不读，
     不可读回专属 error 不误报数组形状、不跳过坏条目；合法语义/校验顺序/文案不变。 */
  let isArr;try{isArr=Array.isArray(raw)}catch(_e){return{error:"stocks 条目或数组不可读"}}
  if(!isArr)return{error:"stocks 须为 1-100 条数组"};
  let len;try{len=raw.length}catch(_e){return{error:"stocks 条目或数组不可读"}}
  if(!Number.isInteger(len))return{error:"stocks 条目或数组不可读"};
  if(len<1||len>100)return{error:"stocks 须为 1-100 条数组"};
  const out=[];
  const seen=new Set();
  for(let i=0;i<len;i++){
    let x;try{x=raw[i]}catch(_e){return{error:"stocks 条目或数组不可读"}}
    let xIsArr;try{xIsArr=Array.isArray(x)}catch(_e){return{error:"stocks 条目或数组不可读"}}
    if(!x||typeof x!=="object"||xIsArr)return{error:"stocks 每条须为对象"};
    const offerRaw=safeGet(x,"offer_id");if(offerRaw===UNREADABLE)return{error:"stocks 条目或数组不可读"};
    let offerId;
    if(typeof offerRaw==="string")offerId=offerRaw.trim();
    else{const alt=safeGet(x,"offerId");if(alt===UNREADABLE)return{error:"stocks 条目或数组不可读"};
      offerId=typeof alt==="string"?alt.trim():""}
    let rawPid=safeGet(x,"product_id");if(rawPid===UNREADABLE)return{error:"stocks 条目或数组不可读"};
    if(rawPid==null){rawPid=safeGet(x,"productId");if(rawPid===UNREADABLE)return{error:"stocks 条目或数组不可读"}}
    const hasPid=rawPid!=null&&rawPid!=="";
    const productId=hasPid?parseStrictStockInt(rawPid):null;
    let rawWh=safeGet(x,"warehouse_id");if(rawWh===UNREADABLE)return{error:"stocks 条目或数组不可读"};
    if(rawWh==null){rawWh=safeGet(x,"warehouseId");if(rawWh===UNREADABLE)return{error:"stocks 条目或数组不可读"}}
    const warehouseId=parseStrictStockInt(rawWh);
    const stockRaw=safeGet(x,"stock");if(stockRaw===UNREADABLE)return{error:"stocks 条目或数组不可读"};
    const stock=parseStrictStockInt(stockRaw);
    if(offerId&&hasPid)return{error:"stocks 每条不可同时传 offer_id 与 product_id"};
    if(!offerId&&!(Number.isSafeInteger(productId)&&productId>0))return{error:"stocks 每条须有 offer_id 或 product_id"};
    if(offerId.length>200)return{error:"offer_id 过长"};
    if(!Number.isSafeInteger(warehouseId)||warehouseId<=0)return{error:"warehouse_id 须为正整数"};
    if(!Number.isSafeInteger(stock)||stock<0||stock>1000000)return{error:"stock 须为 0-1000000 整数"};
    const key=(offerId?("o:"+offerId):("p:"+productId))+"#"+warehouseId;
    if(seen.has(key))return{error:"stocks 存在重复的 offer_id/product_id + warehouse_id"};
    seen.add(key);
    out.push({...(offerId?{offer_id:offerId}:{}),...(Number.isSafeInteger(productId)&&productId>0?{product_id:productId}:{}),stock,warehouse_id:warehouseId});
  }
  return{stocks:out};
}
function evaluateWriteResult(requestedItems,rawResult,opts){
  const requested=Array.isArray(requestedItems)?requestedItems.length:0;
  if(!Array.isArray(rawResult)){
    return{requested,updatedCount:0,failedCount:0,missingCount:requested,ambiguousCount:0,
      unverifiedCount:requested,extraCount:0,complete:false,partial:false,failedItems:[],
      allOk:false};
  }
  const withWarehouse=Boolean(opts&&opts.withWarehouse);
  const matched=new Array(requested).fill(false);
  let nextUnmatched=0;
  let updatedCount=0,failedCount=0,ambiguousCount=0,extraCount=0;
  const failedItems=[];
  const normId=v=>{if(typeof v==="string"){const t=v.trim();return t!==""?t:null;}return(typeof v==="number"&&Number.isFinite(v))?String(v):null;};
  for(const item of rawResult){
    const isObj=Boolean(item&&typeof item==="object"&&!Array.isArray(item));
    const offer=isObj?normId(item.offer_id!==undefined?item.offer_id:item.offerId):null;
    const product=isObj?normId(item.product_id!==undefined?item.product_id:item.productId):null;
    const warehouse=(isObj&&withWarehouse)?normId(item.warehouse_id!==undefined?item.warehouse_id:item.warehouseId):null;
    const present=v=>v!==undefined&&v!==null&&!(typeof v==="string"&&v.trim()==="");
    const dirty=isObj&&((present(item.offer_id!==undefined?item.offer_id:item.offerId)&&offer===null)||
      (present(item.product_id!==undefined?item.product_id:item.productId)&&product===null)||
      (withWarehouse&&present(item.warehouse_id!==undefined?item.warehouse_id:item.warehouseId)&&warehouse===null));
    if(dirty){extraCount++;continue;}
    const hasProductId=offer!==null||product!==null;
    let matchIdx=-1;
    if(hasProductId){
      const candidates=[];
      for(let i=0;i<requested;i++){
        if(matched[i])continue;
        const req=requestedItems[i]||{};
        const reqOffer=normId(req.offer_id);
        const reqProduct=normId(req.product_id);
        const reqWarehouse=withWarehouse?normId(req.warehouse_id):null;
        const anyMatch=(offer!==null&&reqOffer===offer)||(product!==null&&reqProduct===product);
        if(!anyMatch)continue;
        if(offer!==null&&reqOffer!==null&&reqOffer!==offer)continue;
        if(product!==null&&reqProduct!==null&&reqProduct!==product)continue;
        if(warehouse!==null&&reqWarehouse!==null&&reqWarehouse!==warehouse)continue;
        candidates.push(i);
      }
      if(candidates.length===1)matchIdx=candidates[0];
    }else if(warehouse===null){
      while(nextUnmatched<requested&&matched[nextUnmatched])nextUnmatched++;
      if(nextUnmatched<requested)matchIdx=nextUnmatched;
    }
    if(matchIdx===-1){
      extraCount++;
      continue;
    }
    matched[matchIdx]=true;
    const isNonEmptyError=v=>{
      if(v===undefined||v===null||v===false||v===0)return false;
      if(typeof v==="string")return v.trim()!=="";
      if(Array.isArray(v))return v.length>0;
      if(typeof v==="object")return Object.keys(v).length>0;
      return Boolean(v);
    };
    const hasErrors=isObj&&(isNonEmptyError(item.errors)||isNonEmptyError(item.error));
    if(isObj&&(item.updated===false||hasErrors)){
      failedCount++;
      failedItems.push(item);
    }else if(isObj&&item.updated===true&&!hasErrors){
      updatedCount++;
    }else{
      ambiguousCount++;
    }
  }
  const matchedCount=updatedCount+failedCount+ambiguousCount;
  const missingCount=requested-matchedCount;
  const unverifiedCount=missingCount+ambiguousCount;
  const complete=missingCount===0&&ambiguousCount===0;
  const allOk=updatedCount===requested&&failedCount===0&&unverifiedCount===0;
  const partial=updatedCount>0&&!allOk;
  return{requested,updatedCount,failedCount,missingCount,ambiguousCount,unverifiedCount,
    extraCount,complete,partial,failedItems,allOk};
}
function optsRead(o,k){return o===null||o===undefined?undefined:safeGet(o,k)}
function optsNum(v){try{return Number(v)}catch(_e){return UNREADABLE}}
/* 只读入口 opts 门禁（2026-12-23）：被采用字段单读快照、不可读 422 不调上游，未采用不读；
   透传用 lazy 快照（字段首次被下游采用时单读缓存，不可读抛错由下游 optsRead 捕获成其 422），
   杜绝 {...opts} 展开读全部自有字段与 stateful getter 多读。 */
function optsSnap(o,fields){const v={};for(const k of fields){const x=optsRead(o,k);
  if(x===UNREADABLE)return{bad:k};v[k]=x}return{v}}
function optsLazy(o,fields){const cache=Object.create(null),out={};
  for(const k of fields)Object.defineProperty(out,k,{enumerable:true,get(){
    if(!(k in cache))cache[k]=optsRead(o,k);
    if(cache[k]===UNREADABLE)throw new Error("选项 "+k+" 不可读");return cache[k]}});
  return out}
function optsBad(label,k,extra){return{ok:false,status:422,code:"invalid_options",
  message:label+"选项 "+k+" 不可读",...(extra||{})}}
/* limit 单次转换：boolean/数组保 clampLimit 既有默认语义，其余只 Number 一次防 stateful valueOf 二读 */
function optsLim(v){try{if(typeof v==="boolean"||Array.isArray(v))return v}catch(_e){return UNREADABLE}
  return optsNum(v)}
function writeUnknown(label,detail){return{ok:false,status:502,code:"write_result_unknown",dryRun:false,submitted:false,unknown:true,
  message:label+"写入结果未知请直读核实后再重试"+(detail?"："+detail:"")}}
const PRICE_STOCK_WRITE_MAX_CONC=4;
let priceStockWriteInFlight=0;
const priceStockWriteWaiters=[];
function acquirePriceStockWriteSlot(){
  if(priceStockWriteInFlight<PRICE_STOCK_WRITE_MAX_CONC){
    priceStockWriteInFlight++;
    return Promise.resolve();
  }
  return new Promise(resolve=>priceStockWriteWaiters.push(resolve));
}
function releasePriceStockWriteSlot(){
  if(priceStockWriteWaiters.length){
    const next=priceStockWriteWaiters.shift();
    next();
    return;
  }
  if(priceStockWriteInFlight>0)priceStockWriteInFlight--;
}
async function updateStocks(storeName,raw,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",submitted:false,message:"store 必须为 old 或 new"};
  const c=cleanStockUpdates(raw);
  if(c.error)return{ok:false,status:400,submitted:false,message:c.error};
  const name=storeName,o=opts===null||opts===undefined?{}:opts;
  const unreadable=n=>({ok:false,status:422,submitted:false,message:"库存写入选项 "+n+" 不可读，未写库存"});
  const confirmV=optsRead(o,"confirm");if(confirmV===UNREADABLE)return unreadable("confirm");
  if(confirmV!==true)return{ok:true,dryRun:true,submitted:false,store:name,stocks:c.stocks,
    message:"dry-run 预览，未写库存；确认写入须 confirm=true"};
  const fetchFnV=optsRead(o,"fetchFn");if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=optsRead(o,"configOverride");if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  let r;
  await acquirePriceStockWriteSlot();
  try{
    r=await lotmiRequest(name,"/v2/products/stocks",{stocks:c.stocks},fetchFnV,configOverrideV);
  }finally{
    releasePriceStockWriteSlot();
  }
  if(!r.ok)return r.unknown?{...writeUnknown("库存",stripSecret(String(r.message||""))),store:name,stocks:c.stocks}
    :{ok:false,submitted:false,status:r.status,code:r.code,message:stripSecret(String(r.message||""))};
  const rawRes=r.data&&typeof r.data==="object"?safeGet(r.data,"result"):undefined;
  if(rawRes===UNREADABLE)return{...writeUnknown("库存","上游响应 result 不可读"),store:name,stocks:c.stocks};
  const res=Array.isArray(rawRes)?rawRes:[];
  const ev=evaluateWriteResult(c.stocks,rawRes,{withWarehouse:true});
  const stats={requested:ev.requested,updatedCount:ev.updatedCount,failedCount:ev.failedCount,
    missingCount:ev.missingCount,unverifiedCount:ev.unverifiedCount,extraCount:ev.extraCount,
    complete:ev.complete,partial:ev.partial,failedItems:ev.failedItems};
  if(!ev.allOk){
    invalidateOnlineProductsCache(name);
    const tail=ev.unverifiedCount>0?"（上游未逐条确认，需直读核实）":"";
    return{ok:false,status:502,code:"write_result_incomplete",dryRun:false,submitted:true,
      store:name,stocks:c.stocks,...stats,result:res,data:r.data,
      message:`库存写入未完全确认：成功 ${ev.updatedCount} 条，失败 ${ev.failedCount} 条，未核实 ${ev.unverifiedCount} 条${tail}`};
  }
  invalidateOnlineProductsCache(name);
  return{ok:true,dryRun:false,submitted:true,store:name,stocks:c.stocks,...stats,result:res,data:r.data,
    message:"库存已写入 "+c.stocks.length+" 条"};
}
/* 线上商品维护只读列表：/v3/product/list 归一化，不写任何字段。 */

/* normalize 条目懒单读快照（2026-12-23 Codex做设计、小胖娃儿落盘）：容器/条目只声明
   原逻辑会访问的字段，首次访问才 safeGet 原对象一次并缓存——单读、别名未采用不读、
   stateful getter 不再前后不一致；被采用字段不可读回 undefined 走原有默认值/回落链，
   不再任一条目坏字段整表回空。嵌套对象/数组同样懒包装；数组 length 单读校验、逐索引
   容错、只保留展示上限内条目并以占位保 total/truncated 语义。任一不可读标
   inputUnreadable 且 truncated 置 true（数据不完整可观察，不冒充全量）；合法稳定输入
   输出与基线等价。 */
function normIsObj(v){try{return !!v&&typeof v==="object"&&!Array.isArray(v)}catch(_e){return null}}
function normLazy(src,spec,st){
  const out={};
  for(const k of Object.keys(spec)){
    let done=false,val;
    Object.defineProperty(out,k,{enumerable:true,get(){
      if(!done){done=true;const raw=safeGet(src,k);
        if(raw===UNREADABLE){st.bad=true;val=undefined}
        else{const t=spec[k];try{val=t?t(raw,st):raw}catch(_e){st.bad=true;val=undefined}}}
      return val}});
  }
  return out;
}
function normWrap(spec){return (v,st)=>{const o=normIsObj(v);if(o===null){st.bad=true;return{}}return o?normLazy(v,spec,st):v}}
function normArr(entrySpec,keep,mode){return (v,st)=>{
  let isArr;try{isArr=Array.isArray(v)}catch(_e){st.bad=true;return undefined}
  if(!isArr)return v;
  const len=safeGet(v,"length");
  if(len===UNREADABLE||!Number.isInteger(len)||len<0){st.bad=true;return undefined}
  const scan=Math.min(len,100000);if(len>scan)st.bad=true;
  const out=[];let objCount=0;
  for(let i=0;i<scan;i++){
    let e=safeGet(v,String(i));
    if(e===UNREADABLE){st.bad=true;e={}}
    if(mode==="filtered"){
      const o=normIsObj(e);
      if(o===null){st.bad=true;objCount++;if(out.length<keep)out.push({});continue}
      if(!o)continue;
      objCount++;if(out.length<keep)out.push(normLazy(e,entrySpec,st));
    }else if(i<keep){
      if(!entrySpec)out.push(e);
      else{const o=normIsObj(e);
        if(o===null){st.bad=true;out.push({})}
        else out.push(o?normLazy(e,entrySpec,st):e)}
    }
  }
  if(mode==="filtered"){while(out.length<objCount)out.push({});return out}
  while(out.length<scan)out.push({});
  return out;
}}
function normData(data,spec,st){
  if(!data||typeof data!=="object")return data;
  const o=normIsObj(data);
  if(o===null){st.bad=true;return{}}
  if(!o)return data;
  return normLazy(data,spec,st);
}
function normFinish(out,st){
  if(st.bad){out.inputUnreadable=true;if("truncated"in out)out.truncated=true}
  return out;
}
const normMoney=normWrap({amount:null,currency:null});
const normGuardNum=v=>typeof v==="symbol"?undefined:v;
const normGuardStr=(v,st)=>{if(v==null)return v;try{return String(v)}catch(_e){st.bad=true;return undefined}};

function normalizeOnlineProducts_raw(data){
  const _st={bad:false};
  const _prodArr=normArr({product_id:null,offer_id:null,archived:null,sku:null,has_fbs_stocks:null,has_fbo_stocks:null,name:null,primary_image:null,images:normArr(null,20,"raw"),price:null,old_price:null,currency_code:null},10000);
  data=normData(data,{result:normWrap({items:_prodArr,total:null,last_id:null}),items:_prodArr,data:_prodArr,total:null,last_id:null},_st);
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:{};
  const res=(topObj.result&&typeof topObj.result==="object"&&!Array.isArray(topObj.result))?topObj.result:{};
  let rawList=null,shapeUnknown=false;
  if(Array.isArray(data)){
    rawList=data;
  }else if(data&&typeof data==="object"){
    if(data.result!==undefined){
      if(Array.isArray(data.result))rawList=data.result;
      else if(data.result&&typeof data.result==="object"){
        if(data.result.items!==undefined){
          if(Array.isArray(data.result.items))rawList=data.result.items;
          else shapeUnknown=true;
        }else if(data.items!==undefined){
          if(Array.isArray(data.items))rawList=data.items;
          else shapeUnknown=true;
        }else if(data.data!==undefined){
          if(Array.isArray(data.data))rawList=data.data;
          else shapeUnknown=true;
        }else shapeUnknown=true;
      }else shapeUnknown=true;
    }else if(data.items!==undefined){
      if(Array.isArray(data.items))rawList=data.items;
      else shapeUnknown=true;
    }else if(data.data!==undefined){
      if(Array.isArray(data.data))rawList=data.data;
      else shapeUnknown=true;
    }else shapeUnknown=true;
  }else shapeUnknown=true;
  const arr=rawList||[];
  const items=arr.filter(x=>x&&typeof x==="object"&&!Array.isArray(x));
  const hasBadItems=!shapeUnknown&&items.length<arr.length;
  if(hasBadItems)shapeUnknown=true;
  const parseLastId=v=>{
    if(v===undefined||v===null||v===0)return{provided:false,valid:true,val:""};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s)return{provided:false,valid:true,val:""};
      return s.length<=200?{provided:true,valid:true,val:s}:{provided:true,valid:false,val:""};
    }
    if(typeof v==="number"&&Number.isSafeInteger(v)&&v>0)return{provided:true,valid:true,val:String(v)};
    return{provided:true,valid:false,val:""};
  };
  const rLid=parseLastId(res.last_id);
  const tLid=parseLastId(topObj.last_id);
  let lastId="",lastIdUnknown=false;
  if(!rLid.valid||!tLid.valid){
    lastIdUnknown=true;
  }else if(rLid.provided&&tLid.provided){
    if(rLid.val===tLid.val)lastId=rLid.val;
    else lastIdUnknown=true;
  }else if(rLid.provided){
    lastId=rLid.val;
  }else if(tLid.provided){
    lastId=tLid.val;
  }
  const parseTotal=v=>{
    if(v===undefined||v===null)return{provided:false,valid:true,val:null};
    if(typeof v==="number")return(Number.isSafeInteger(v)&&v>=0&&v<=1e9)?{provided:true,valid:true,val:v}:{provided:true,valid:false,val:null};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s)return{provided:false,valid:true,val:null};
      if(!/^\d+$/.test(s))return{provided:true,valid:false,val:null};
      const n=Number(s);
      return(Number.isSafeInteger(n)&&n>=0&&n<=1e9)?{provided:true,valid:true,val:n}:{provided:true,valid:false,val:null};
    }
    return{provided:true,valid:false,val:null};
  };
  const rTot=parseTotal(res.total);
  const tTot=parseTotal(topObj.total);
  let parsedTotal=null,totalInvalid=false;
  if(!rTot.valid||!tTot.valid){
    totalInvalid=true;
  }else if(rTot.provided&&tTot.provided){
    if(rTot.val===tTot.val)parsedTotal=rTot.val;
    else totalInvalid=true;
  }else if(rTot.provided){
    parsedTotal=rTot.val;
  }else if(tTot.provided){
    parsedTotal=tTot.val;
  }
  const lastIdOut=rawList===null?"":lastId;
  const total=(rawList===null||(hasBadItems&&items.length===0))?null:(parsedTotal!==null?parsedTotal:items.length);
  const sliced=items.slice(0,100);
  const truncated=shapeUnknown||items.length>100||(total!==null&&(total>sliced.length||total<items.length))||lastIdUnknown||totalInvalid;
  const parseBoolFlag=(v,unknownVal)=>{
    if(v===true||v===1)return true;
    if(v===false||v===0||v===undefined||v===null)return false;
    if(typeof v==="string"){
      const s=v.trim().toLowerCase();
      if(s==="true"||s==="1"||s==="yes")return true;
      if(s==="false"||s==="0"||s==="no")return false;
      return unknownVal;
    }
    return unknownVal;
  };
  const parsePrice=v=>{
    if(typeof v==="number")return(Number.isFinite(v)&&v>0&&v<1e9)?String(v):null;
    if(typeof v==="string"){
      const s=v.trim();
      if(!/^\d+(\.\d+)?$/.test(s))return null;
      const n=Number(s);
      return(Number.isFinite(n)&&n>0&&n<1e9)?s:null;
    }
    return null;
  };
  return normFinish({total,lastId:lastIdOut,shapeUnknown,truncated,
    items:sliced.map(x=>{const img=[x.primary_image,...(Array.isArray(x.images)?x.images:[])]
        .find(v=>typeof v==="string"&&/^https:\/\/[^\s"'<>]{1,2000}$/.test(v.trim()));
      return{productId:posSafeInt(x.product_id),
      offerId:typeof x.offer_id==="string"?safe(x.offer_id,200):"",
      name:typeof x.name==="string"?safe(x.name,300):"",
      primaryImage:img?img.trim():"",price:parsePrice(x.price),
      currency:typeof x.currency_code==="string"?safe(x.currency_code,16).toUpperCase():"",
      archived:parseBoolFlag(x.archived,true),sku:posSafeInt(x.sku),
      hasFbsStocks:parseBoolFlag(x.has_fbs_stocks,false),hasFboStocks:parseBoolFlag(x.has_fbo_stocks,false)}})},_st);
}

/* 订单只读：/v4/posting/fbs/list，postings 在顶层。归一化时不带买家姓名/地址等个人信息。 */
function _ordStr(v,max=120){return typeof v==="string"?safe(v,max):""}
function _ordId(v){return(typeof v==="string"&&v.trim())?safe(v,120):(typeof v==="number"&&Number.isFinite(v)?v:null)}
/* 返回 null=缺失/非法，0=明确0 */
function _ordQty(v){if(typeof v==="number")return Number.isFinite(v)&&v>=0&&v<=1e9&&Math.floor(v)===v?v:null;if(typeof v==="string"){const t=v.trim();if(!/^\d+(\.\d+)?$/.test(t))return null;const n=Number(t);return Number.isFinite(n)&&n>=0&&n<=1e9&&Math.floor(n)===n?n:null}return null}
function _ordPrice(v){if(typeof v==="number")return Number.isFinite(v)&&v>=0&&v<1e9?String(v):null;if(typeof v==="string"){const t=v.trim();if(!/^\d+(\.\d+)?$/.test(t))return null;const n=Number(t);return Number.isFinite(n)&&n>=0&&n<1e9?safe(t,40):null}return null}
const FUTURE_DATE_MAX_MS=1830*86400000; /* 未来到期/排期字段上限≈5年，挡 2999 脏值 */
function _ordDate(v,future){return strictOrigUpdatedAt(v,future?FUTURE_DATE_MAX_MS:300000)||null}
function _normHasNext(...vals){
  const seen=vals.filter(v=>v!==undefined&&v!==null);
  if(!seen.length)return{hasNext:false,unknown:false};
  if(seen.some(v=>typeof v!=="boolean"))return{hasNext:false,unknown:true};
  const first=seen[0];
  if(seen.some(v=>v!==first))return{hasNext:false,unknown:true};
  return{hasNext:first,unknown:false};
}
function normalizeOrders_raw(data){
  const _st={bad:false};
  const _ordEntry={posting_number:null,order_id:null,status:null,substatus:null,in_process_at:null,shipment_date:null,analytics_data:normWrap({delivery_date_end:null}),delivering_date:null,financial_data:normWrap({products:normArr({price:null,currency_code:null,quantity:null},20,"filtered")}),products:normArr({offer_id:null,sku:null,name:null,quantity:null,price:null,currency_code:null},20,"filtered")};
  const _ordArr=normArr(_ordEntry,100,"raw");
  data=normData(data,{postings:_ordArr,items:_ordArr,data:_ordArr,result:(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return{}}return a?_ordArr(v,st):normWrap({postings:_ordArr,items:_ordArr,has_next:null})(v,st)},has_next:null,cursor:null},_st);
  const isObj=v=>Boolean(v&&typeof v==="object"&&!Array.isArray(v));
  let rawList=null,shapeUnknown=false;
  if(!isObj(data)){
    shapeUnknown=true;
  }else if(data.postings!==undefined){
    if(Array.isArray(data.postings))rawList=data.postings;
    else shapeUnknown=true;
  }else if(isObj(data.result)){
    if(data.result.postings!==undefined){
      if(Array.isArray(data.result.postings))rawList=data.result.postings;
      else shapeUnknown=true;
    }else if(data.result.items!==undefined){
      if(Array.isArray(data.result.items))rawList=data.result.items;
      else shapeUnknown=true;
    }else if(data.items!==undefined){
      if(Array.isArray(data.items))rawList=data.items;
      else shapeUnknown=true;
    }else if(data.data!==undefined){
      if(Array.isArray(data.data))rawList=data.data;
      else shapeUnknown=true;
    }else{
      shapeUnknown=true;
    }
  }else if(data.result!==undefined){
    if(Array.isArray(data.result))rawList=data.result;
    else shapeUnknown=true;
  }else if(data.items!==undefined){
    if(Array.isArray(data.items))rawList=data.items;
    else shapeUnknown=true;
  }else if(data.data!==undefined){
    if(Array.isArray(data.data))rawList=data.data;
    else shapeUnknown=true;
  }else{
    shapeUnknown=true;
  }
  if(rawList===null){
    return normFinish({total:null,hasNext:false,cursor:"",truncated:true,shapeUnknown:true,items:[]},_st);
  }
  const list=rawList.filter(isObj);
  if(list.length<rawList.length)shapeUnknown=true;
  const total=(rawList.length>0&&list.length===0)?null:list.length;
  const hn=_normHasNext(data&&data.has_next,data&&isObj(data.result)?data.result.has_next:undefined);
  return normFinish({total,hasNext:hn.hasNext,cursor:_ordStr(data&&data.cursor,500),truncated:shapeUnknown||list.length>100||hn.unknown,shapeUnknown,
    items:list.slice(0,100).map(x=>({postingNumber:_ordStr(x.posting_number,120),orderId:_ordId(x.order_id),
      status:_ordStr(x.status,60),substatus:_ordStr(x.substatus,60),
      inProcessAt:_ordDate(x.in_process_at),shipmentDate:_ordDate(x.shipment_date,true),
      deliveringDate:_ordDate(x.analytics_data&&typeof x.analytics_data==="object"?x.analytics_data.delivery_date_end:null,true)||_ordDate(x.delivering_date,true),
      products:(Array.isArray(x.products)?x.products:[]).filter(pr=>pr&&typeof pr==="object"&&!Array.isArray(pr)).slice(0,20).map(pr=>({
        offerId:_ordStr(pr.offer_id,120),sku:_ordId(pr.sku),name:_ordStr(pr.name,200),
        quantity:_ordQty(pr.quantity),price:_ordPrice(pr.price),currency:_ordStr(pr.currency_code,16).toUpperCase()})),
      ...(()=>{const fd=x.financial_data&&typeof x.financial_data==="object"?x.financial_data:{};
        const fp=(Array.isArray(fd.products)?fd.products:[]).filter(pr=>pr&&typeof pr==="object");
        const src=fp.length?fp:(Array.isArray(x.products)?x.products:[]);
        let amt=null,cur=null,mixed=false;for(const pr of src){const q=_ordQty(pr.quantity);if(q===null)return{amount:null,amountCurrency:""};
          if(q===0){if(amt===null)amt=0;continue}
          const p=_ordPrice(pr.price);if(p===null)return{amount:null,amountCurrency:""};
          amt=(amt||0)+Number(p)*q;const c=_ordStr(pr.currency_code,16).toUpperCase();if(cur===null)cur=c;else if(c!==cur)mixed=true}
        if(mixed||amt===null||!Number.isFinite(amt)||amt>=1e9)return{amount:null,amountCurrency:""};
        return{amount:Math.round(amt*100)/100,amountCurrency:cur||""}})()}))},_st);
}
/* 退货只读：/v2/returns/rfbs/list（实证可用；/v1/returns/list 两店为空不覆盖）。
   归一化不带买家个人信息，只留单号/状态/原因/商品。 */
function normalizeReturns_raw(data){
  const _st={bad:false};
  const _retEntry={product:normWrap({offer_id:null,sku:null,name:null}),state:normWrap({state:null}),return_id:null,id:null,posting_number:null,status:null,return_reason_name:null,reason:null,created_at:null,creation_date:null,offer_id:null,sku:null,name:null};
  const _retArr=normArr(_retEntry,100,"raw");
  data=normData(data,{result:(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return{}}return a?_retArr(v,st):normWrap({returns:_retArr,has_next:null})(v,st)},returns:_retArr,has_next:null},_st);
  const isObj=v=>Boolean(v&&typeof v==="object"&&!Array.isArray(v));
  let rawList=null,shapeUnknown=false;
  if(!isObj(data)){
    shapeUnknown=true;
  }else if(Array.isArray(data.result)){
    rawList=data.result;
  }else if(isObj(data.result)){
    if(Array.isArray(data.result.returns))rawList=data.result.returns;
    else if(data.result.returns!==undefined)shapeUnknown=true;
    else if(Array.isArray(data.returns))rawList=data.returns;
    else shapeUnknown=true;
  }else if(Array.isArray(data.returns)){
    rawList=data.returns;
  }else{
    shapeUnknown=true;
  }
  const srcList=rawList||[];
  let unknownEntries=0,duplicateEntries=0;
  const seenIds=new Set(),deduped=[];
  for(const x of srcList){
    if(!isObj(x)){unknownEntries++;continue}
    const pr=isObj(x.product)?x.product:{};
    const st=x.state&&typeof x.state==="object"?x.state.state:"";
    const item={returnId:_ordId(x.return_id!=null?x.return_id:x.id),postingNumber:_ordStr(x.posting_number,120),
      status:_ordStr(x.status||st,60),reason:_ordStr(x.return_reason_name||x.reason,200),
      createdAt:_ordDate(x.created_at)||_ordDate(x.creation_date),
      product:{offerId:_ordStr(pr.offer_id||x.offer_id,120),sku:_ordId(pr.sku!=null?pr.sku:x.sku),name:_ordStr(pr.name||x.name,200)}};
    if(item.returnId!==null){
      if(seenIds.has(item.returnId)){duplicateEntries++;continue}
      seenIds.add(item.returnId);
    }
    deduped.push(item);
  }
  const resHasNext=(isObj(data)&&isObj(data.result))?data.result.has_next:undefined;
  const hn=_normHasNext(resHasNext,data&&data.has_next);
  return normFinish({total:deduped.length,hasNext:hn.hasNext,
    truncated:shapeUnknown||unknownEntries>0||duplicateEntries>0||deduped.length>100||hn.unknown,
    shapeUnknown,unknownEntries,duplicateEntries,
    items:deduped.slice(0,100)},_st);
}
const ORDERS_RETURNS_PRICES_MAX_CONC=4;
let ordersReturnsPricesInFlightCount=0;
const ordersReturnsPricesWaiters=[];
function acquireOrdersReturnsPricesSlot(){
  if(ordersReturnsPricesInFlightCount<ORDERS_RETURNS_PRICES_MAX_CONC){
    ordersReturnsPricesInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>ordersReturnsPricesWaiters.push(resolve));
}
function releaseOrdersReturnsPricesSlot(){
  if(ordersReturnsPricesWaiters.length){
    const next=ordersReturnsPricesWaiters.shift();
    next();
    return;
  }
  if(ordersReturnsPricesInFlightCount>0)ordersReturnsPricesInFlightCount--;
}
/* 订单全量只读分页拉取：按 cursor 翻页（每页最多 100），去重 postingNumber，
   防死循环（hasNext=false 停；空/重复 cursor 或达到页数上限即停并标 truncated），任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllOrders(storeName,opts){
  const name=storeName==="new"?"new":"old",o=opts===null||opts===undefined?{}:opts;
  const unreadable=n=>({ok:false,status:422,message:"订单拉取选项 "+n+" 不可读",pages:0,total:0});
  const limitV=optsRead(o,"limit");if(limitV===UNREADABLE)return unreadable("limit");
  const limitN=optsNum(limitV);if(limitN===UNREADABLE)return unreadable("limit");
  const limit=Math.min(100,Math.max(1,Math.floor(limitN)||100));
  const maxPagesV=optsRead(o,"maxPages");if(maxPagesV===UNREADABLE)return unreadable("maxPages");
  const maxPagesN=optsNum(maxPagesV);if(maxPagesN===UNREADABLE)return unreadable("maxPages");
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const dirV=optsRead(o,"dir");if(dirV===UNREADABLE)return unreadable("dir");
  const dir=dirV==="ASC"?"ASC":"DESC";
  const sinceV=optsRead(o,"since");if(sinceV===UNREADABLE)return unreadable("since");
  const toV=optsRead(o,"to");if(toV===UNREADABLE)return unreadable("to");
  const statusV=optsRead(o,"status");if(statusV===UNREADABLE)return unreadable("status");
  let since=sinceV,to=toV,statusRaw=statusV,filterIsObj=false,baseFilter={};
  if(!since||!to||!statusRaw){
    const filterV=optsRead(o,"filter");if(filterV===UNREADABLE)return unreadable("filter");
    try{filterIsObj=!!filterV&&typeof filterV==="object"&&!Array.isArray(filterV)}catch(_e){return unreadable("filter")}
    baseFilter=filterIsObj?filterV:{};
    if(!since&&filterIsObj){const v=optsRead(baseFilter,"since");if(v===UNREADABLE)return unreadable("filter.since");since=v}
    if(!to&&filterIsObj){const v=optsRead(baseFilter,"to");if(v===UNREADABLE)return unreadable("filter.to");to=v}
    if(!statusRaw&&filterIsObj){const v=optsRead(baseFilter,"status");if(v===UNREADABLE)return unreadable("filter.status");statusRaw=v}
  }
  const hasSince=!!since,hasTo=!!to;
  let days=30;
  if(!since){
    const daysV=optsRead(o,"days");if(daysV===UNREADABLE)return unreadable("days");
    const daysN=optsNum(daysV);if(daysN===UNREADABLE)return unreadable("days");
    days=Math.min(90,Math.max(1,Math.floor(daysN)||30));
    since=new Date(Date.now()-days*86400000).toISOString();
  }
  to=to||new Date().toISOString();
  const status=safe(statusRaw||"",60);
  const filter={since,to};
  if(status)filter.status=status;
  const fetchFnV=optsRead(o,"fetchFn");if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=optsRead(o,"configOverride");if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  const useCacheV=optsRead(o,"useCache");if(useCacheV===UNREADABLE)return unreadable("useCache");
  const cacheScopeV=optsRead(o,"cacheScope");if(cacheScopeV===UNREADABLE)return unreadable("cacheScope");
  const nowV=optsRead(o,"now");if(nowV===UNREADABLE)return unreadable("now");
  const nowN=optsNum(nowV);if(nowN===UNREADABLE)return unreadable("now");
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=useCacheV!==false&&(!fetchFnV||useCacheV===true);
  const scope=useCache&&cacheScopeV?safe(cacheScopeV,40):"";
  const timeBucket=v=>{const ms=Date.parse(v);return Number.isFinite(ms)?String(Math.floor(ms/60000)):"x"+safe(v,40);};
  const winKey=hasSince&&hasTo?("s"+timeBucket(since)+":t"+timeBucket(to)):hasSince?("s"+timeBucket(since)+":now"+Math.floor(now/60000)):hasTo?("d"+days+":t"+timeBucket(to)):("d"+days);
  const key=useCache?(name+":"+limit+":"+maxPages+":"+dir+":"+status+":"+winKey+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=ordersCache[key];
    if(entry&&now-entry.at<ORDERS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(ordersInflight[key])return ordersInflight[key];
  }
  const run=(async()=>{
  let cursor="",pages=0,truncated=false,shapeUnknown=false;
  const seenCursors=new Set(),seenKeys=new Set(),items=[];
  while(pages<maxPages){
    const body={dir,filter,limit,with:{analytics_data:true,financial_data:true}};
    if(cursor)body.cursor=cursor;
    await acquireOrdersReturnsPricesSlot();
    let r;
    try{
      r=await lotmiRequest(name,"/v4/posting/fbs/list",body,fetchFnV,configOverrideV);
    }finally{
      releaseOrdersReturnsPricesSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizeOrders(r.data);
    if(n.shapeUnknown||n.inputUnreadable){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      const key=x.postingNumber?"pn:"+x.postingNumber:null;
      if(key){if(seenKeys.has(key))continue;seenKeys.add(key);}
      items.push(x);}
    if(!n.hasNext)break;
    const nextCursor=n.cursor||"";
    if(!nextCursor||n.items.length===0||nextCursor===cursor||seenCursors.has(nextCursor)){truncated=true;break;}
    seenCursors.add(nextCursor);
    cursor=nextCursor;
    if(pages>=maxPages){truncated=true;break;}
  }
  const total=(shapeUnknown&&items.length===0)?null:items.length;
  const result={ok:true,total,items,pages,truncated,shapeUnknown,hasNext:false,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(ordersCache)){
      if(now-ordersCache[k].at>=ORDERS_CACHE_TTL_MS)delete ordersCache[k];
    }
    if(!ordersCache[key]){
      const keys=Object.keys(ordersCache);
      if(keys.length>=64)delete ordersCache[keys[0]];
    }
    ordersCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    ordersInflight[key]=run;
    run.finally(()=>{if(ordersInflight[key]===run)delete ordersInflight[key];});
  }
  return run;
}
/* 退货全量只读分页拉取：按 last_id 翻页（每页最多 100，last_id 取本页最后一条 returnId 数字），
   去重 returnId，防死循环（hasNext=false 停；空/重复/非数字 last_id 或达到页数上限即停并标 truncated），任一页失败返回 ok:false。 */
async function fetchAllReturns(storeName,opts){
  const name=storeName==="new"?"new":"old",o=opts===null||opts===undefined?{}:opts;
  const unreadable=n=>({ok:false,status:422,message:"退货拉取选项 "+n+" 不可读",pages:0,total:0});
  const limitV=optsRead(o,"limit");if(limitV===UNREADABLE)return unreadable("limit");
  const limitN=optsNum(limitV);if(limitN===UNREADABLE)return unreadable("limit");
  const limit=Math.min(100,Math.max(1,Math.floor(limitN)||100));
  const maxPagesV=optsRead(o,"maxPages");if(maxPagesV===UNREADABLE)return unreadable("maxPages");
  const maxPagesN=optsNum(maxPagesV);if(maxPagesN===UNREADABLE)return unreadable("maxPages");
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const fetchFnV=optsRead(o,"fetchFn");if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=optsRead(o,"configOverride");if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  const useCacheV=optsRead(o,"useCache");if(useCacheV===UNREADABLE)return unreadable("useCache");
  const cacheScopeV=optsRead(o,"cacheScope");if(cacheScopeV===UNREADABLE)return unreadable("cacheScope");
  const nowV=optsRead(o,"now");if(nowV===UNREADABLE)return unreadable("now");
  const nowN=optsNum(nowV);if(nowN===UNREADABLE)return unreadable("now");
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=useCacheV!==false&&(!fetchFnV||useCacheV===true);
  const scope=useCache&&cacheScopeV?safe(cacheScopeV,40):"";
  const key=useCache?(name+":"+limit+":"+maxPages+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=returnsCache[key];
    if(entry&&now-entry.at<RETURNS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(returnsInflight[key])return returnsInflight[key];
  }
  const run=(async()=>{
  let lastId=null,pages=0,truncated=false,shapeUnknown=false;
  const seenLastIds=new Set(),seenKeys=new Set(),items=[];
  while(pages<maxPages){
    const body={limit};
    if(lastId!==null)body.last_id=lastId;
    await acquireOrdersReturnsPricesSlot();
    let r;
    try{
      r=await lotmiRequest(name,"/v2/returns/rfbs/list",body,fetchFnV,configOverrideV);
    }finally{
      releaseOrdersReturnsPricesSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizeReturns(r.data);
    if(n.shapeUnknown||n.inputUnreadable||n.unknownEntries>0){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      const key=x.returnId!=null?"r:"+String(x.returnId):null;
      if(key){if(seenKeys.has(key))continue;seenKeys.add(key);}
      items.push(x);}
    if(!n.hasNext)break;
    const lastItem=n.items.length?n.items[n.items.length-1]:null;
    const rawLastId=lastItem?lastItem.returnId:null;
    const rawStr=rawLastId!=null?String(rawLastId).trim():"";
    const nextLastId=/^\d+$/.test(rawStr)?Number(rawStr):NaN;
    if(!Number.isSafeInteger(nextLastId)||nextLastId<=0||nextLastId===lastId||seenLastIds.has(nextLastId)){truncated=true;break;}
    seenLastIds.add(nextLastId);
    lastId=nextLastId;
    if(pages>=maxPages){truncated=true;break;}
  }
  const total=(shapeUnknown&&items.length===0)?null:items.length;
  const result={ok:true,total,items,pages,truncated,shapeUnknown,hasNext:false,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(returnsCache)){
      if(now-returnsCache[k].at>=RETURNS_CACHE_TTL_MS)delete returnsCache[k];
    }
    if(!returnsCache[key]){
      const keys=Object.keys(returnsCache);
      if(keys.length>=64)delete returnsCache[keys[0]];
    }
    returnsCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    returnsInflight[key]=run;
    run.finally(()=>{if(returnsInflight[key]===run)delete returnsInflight[key];});
  }
  return run;
}
/* 价格维护：读 /v5/product/info/prices；写 /v1/product/import/prices，
   confirm!==true 只 dry-run，确认才写（与库存同一门禁）。 */
function normalizePrices_raw(data){
  const _st={bad:false};
  const _priceArr=normArr({price:normWrap({price:null,old_price:null,min_price:null,currency_code:null,marketing_price:null,auto_action_enabled:null}),product_id:null,offer_id:null},10000);
  data=normData(data,{result:normWrap({items:_priceArr,cursor:null}),items:_priceArr,data:_priceArr,cursor:null},_st);
  const res=(data&&typeof data.result==="object"&&!Array.isArray(data.result)&&data.result)||{};
  let rawList=null,shapeUnknown=false;
  if(Array.isArray(data)){
    rawList=data;
  }else if(data&&typeof data==="object"){
    if(data.result!==undefined){
      if(Array.isArray(data.result))rawList=data.result;
      else if(data.result&&typeof data.result==="object"){
        if(data.result.items!==undefined){
          if(Array.isArray(data.result.items))rawList=data.result.items;
          else shapeUnknown=true;
        }else if(data.items!==undefined){
          if(Array.isArray(data.items))rawList=data.items;
          else shapeUnknown=true;
        }else if(data.data!==undefined){
          if(Array.isArray(data.data))rawList=data.data;
          else shapeUnknown=true;
        }else shapeUnknown=true;
      }else shapeUnknown=true;
    }else if(data.items!==undefined){
      if(Array.isArray(data.items))rawList=data.items;
      else shapeUnknown=true;
    }else if(data.data!==undefined){
      if(Array.isArray(data.data))rawList=data.data;
      else shapeUnknown=true;
    }else shapeUnknown=true;
  }else shapeUnknown=true;
  const arr=rawList||[];
  const list=arr.filter(x=>x&&typeof x==="object"&&!Array.isArray(x));
  const hasBadItems=!shapeUnknown&&list.length<arr.length;
  if(hasBadItems)shapeUnknown=true;
  const total=shapeUnknown?(list.length>0?list.length:null):list.length;
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:{};
  const parseCursor=v=>{
    if(v===undefined||v===null||v===0)return{provided:false,valid:true,val:""};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s)return{provided:false,valid:true,val:""};
      return s.length<=500?{provided:true,valid:true,val:s}:{provided:true,valid:false,val:""};
    }
    if(typeof v==="number"&&Number.isSafeInteger(v)&&v>0)return{provided:true,valid:true,val:String(v)};
    return{provided:true,valid:false,val:""};
  };
  const rCur=parseCursor(res.cursor);
  const tCur=parseCursor(topObj.cursor);
  let cursor="",cursorUnknown=false;
  if(!rCur.valid||!tCur.valid){
    cursorUnknown=true;
  }else if(rCur.provided&&tCur.provided){
    if(rCur.val===tCur.val)cursor=rCur.val;
    else cursorUnknown=true;
  }else if(rCur.provided){
    cursor=rCur.val;
  }else if(tCur.provided){
    cursor=tCur.val;
  }
  const priceStr=v=>{if(typeof v==="number")return(Number.isFinite(v)&&v>=0&&v<1e9)?String(v):null;
    if(typeof v!=="string")return null;const t=v.trim();return(/^\d+(\.\d+)?$/.test(t)&&Number.isFinite(Number(t))&&Number(t)<1e9)?t:null;};
  return normFinish({total,cursor,shapeUnknown,truncated:shapeUnknown||list.length>100||cursorUnknown,
    items:list.slice(0,100).map(x=>{const pr=(x.price&&typeof x.price==="object"&&!Array.isArray(x.price))?x.price:{};
      return{productId:posSafeInt(x.product_id),offerId:(typeof x.offer_id==="string"&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(x.offer_id.trim()))?x.offer_id.trim():"",
        price:priceStr(pr.price),oldPrice:priceStr(pr.old_price),
        minPrice:priceStr(pr.min_price),currency:(typeof pr.currency_code==="string"&&/^[A-Za-z]{3}$/.test(pr.currency_code.trim()))?pr.currency_code.trim().toUpperCase():"",
        marketingPrice:priceStr(pr.marketing_price),
        autoActionEnabled:typeof pr.auto_action_enabled==="boolean"?pr.auto_action_enabled:(typeof pr.auto_action_enabled==="string"&&/^(ENABLED|DISABLED)$/.test(pr.auto_action_enabled.trim().toUpperCase()))?pr.auto_action_enabled.trim().toUpperCase():null}})},_st);
}
/* 线上价格全量只读分页拉取：按 cursor 翻页（每页最多 100），去重 productId/offerId，
   防死循环（空/重复 cursor 或达到页数上限即停并标 truncated），任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllPrices(storeName,opts){
  const name=storeName==="new"?"new":"old",o=opts===null||opts===undefined?{}:opts;
  const unreadable=n=>({ok:false,status:422,message:"价格拉取选项 "+n+" 不可读",pages:0,total:0});
  const limitV=optsRead(o,"limit");if(limitV===UNREADABLE)return unreadable("limit");
  const limitN=optsNum(limitV);if(limitN===UNREADABLE)return unreadable("limit");
  const limit=Math.min(100,Math.max(1,Math.floor(limitN)||100));
  const maxPagesV=optsRead(o,"maxPages");if(maxPagesV===UNREADABLE)return unreadable("maxPages");
  const maxPagesN=optsNum(maxPagesV);if(maxPagesN===UNREADABLE)return unreadable("maxPages");
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const visV=optsRead(o,"visibility");if(visV===UNREADABLE)return unreadable("visibility");
  const offerIdsV=optsRead(o,"offer_id");if(offerIdsV===UNREADABLE)return unreadable("offer_id");
  const productIdsV=optsRead(o,"product_id");if(productIdsV===UNREADABLE)return unreadable("product_id");
  let vis=visV,rawOfferIds=offerIdsV,rawProductIds=productIdsV,filterIsObj=false,baseFilter={};
  if(!vis||rawOfferIds===undefined||rawProductIds===undefined){
    const filterV=optsRead(o,"filter");if(filterV===UNREADABLE)return unreadable("filter");
    try{filterIsObj=!!filterV&&typeof filterV==="object"&&!Array.isArray(filterV)}catch(_e){return unreadable("filter")}
    baseFilter=filterIsObj?filterV:{};
    if(!vis&&filterIsObj){const v=optsRead(baseFilter,"visibility");if(v===UNREADABLE)return unreadable("filter.visibility");vis=v}
    if(rawOfferIds===undefined&&filterIsObj){const v=optsRead(baseFilter,"offer_id");if(v===UNREADABLE)return unreadable("filter.offer_id");rawOfferIds=v}
    if(rawProductIds===undefined&&filterIsObj){const v=optsRead(baseFilter,"product_id");if(v===UNREADABLE)return unreadable("filter.product_id");rawProductIds=v}
  }
  const filter={visibility:(typeof vis==="string"&&vis)?vis:"ALL"};
  const copyIds=(v,n)=>{let isArr;try{isArr=Array.isArray(v)}catch(_e){return UNREADABLE}
    if(!isArr)return null;try{return v.length?v.slice():null}catch(_e){return UNREADABLE}};
  const offerIdsCopy=copyIds(rawOfferIds);if(offerIdsCopy===UNREADABLE)return unreadable("offer_id");
  if(offerIdsCopy)filter.offer_id=offerIdsCopy;
  const productIdsCopy=copyIds(rawProductIds);if(productIdsCopy===UNREADABLE)return unreadable("product_id");
  if(productIdsCopy)filter.product_id=productIdsCopy;
  const fetchFnV=optsRead(o,"fetchFn");if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
  const configOverrideV=optsRead(o,"configOverride");if(configOverrideV===UNREADABLE)return unreadable("configOverride");
  const useCacheV=optsRead(o,"useCache");if(useCacheV===UNREADABLE)return unreadable("useCache");
  const cacheScopeV=optsRead(o,"cacheScope");if(cacheScopeV===UNREADABLE)return unreadable("cacheScope");
  const nowV=optsRead(o,"now");if(nowV===UNREADABLE)return unreadable("now");
  const nowN=optsNum(nowV);if(nowN===UNREADABLE)return unreadable("now");
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=useCacheV!==false&&(!fetchFnV||useCacheV===true);
  const scope=useCache&&cacheScopeV?safe(cacheScopeV,40):"";
  const visKey=v=>{try{return v==null?"":sha(typeof v==="string"?v:String(v))}catch(_e){return""}};
  const idListKey=arr=>{if(!arr)return"";try{return sha(JSON.stringify(arr.map(v=>{try{return typeof v==="string"?v:String(v)}catch(_e){return""}})))}catch(_e){return""}};
  const key=useCache?(name+":"+limit+":"+maxPages+":"+visKey(filter.visibility)+":"+idListKey(offerIdsCopy)+":"+idListKey(productIdsCopy)+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=pricesCache[key];
    if(entry&&now-entry.at<PRICES_CACHE_TTL_MS)return{...entry.data,cached:true};
    const inflight=pricesInflight[key];
    if(inflight&&inflight.gen===pricesCacheGen)return inflight.run;
  }
  const runGen=pricesCacheGen;
  const run=(async()=>{
  let cursor="",pages=0,upstreamTotal=null,truncated=false,shapeUnknown=false;
  const seenCursors=new Set(),seenKeys=new Set(),items=[];
  while(pages<maxPages){
    await acquireOrdersReturnsPricesSlot();
    let r;
    try{
      r=await lotmiRequest(name,"/v5/product/info/prices",
        {limit,cursor,filter},fetchFnV,configOverrideV);
    }finally{
      releaseOrdersReturnsPricesSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const readProp=(obj,k)=>{try{return obj[k]}catch(_e){return UNREADABLE}};
    const rawResV=(r.data&&typeof r.data==="object")?readProp(r.data,"result"):null;
    if(rawResV===UNREADABLE)truncated=true;
    const rawRes=(rawResV&&rawResV!==UNREADABLE&&typeof rawResV==="object"&&!Array.isArray(rawResV))?rawResV:null;
    const rTotRaw=rawRes?readProp(rawRes,"total"):undefined;
    const tTotRaw=(r.data&&typeof r.data==="object"&&!Array.isArray(r.data))?readProp(r.data,"total"):undefined;
    const parseTotal=v=>{
      if(v===UNREADABLE)return{provided:true,valid:false,val:null};
      if(v===undefined||v===null)return{provided:false,valid:true,val:null};
      if(typeof v==="number")return(Number.isSafeInteger(v)&&v>=0&&v<=1e9)?{provided:true,valid:true,val:v}:{provided:true,valid:false,val:null};
      if(typeof v==="string"){
        const s=v.trim();
        if(!s)return{provided:false,valid:true,val:null};
        if(!/^\d+$/.test(s))return{provided:true,valid:false,val:null};
        const n=Number(s);
        return(Number.isSafeInteger(n)&&n>=0&&n<=1e9)?{provided:true,valid:true,val:n}:{provided:true,valid:false,val:null};
      }
      return{provided:true,valid:false,val:null};
    };
    const rTot=parseTotal(rTotRaw);
    const tTot=parseTotal(tTotRaw);
    if(!rTot.valid||!tTot.valid){
      truncated=true;
    }else if(rTot.provided&&tTot.provided){
      if(rTot.val===tTot.val)upstreamTotal=rTot.val;
      else truncated=true;
    }else if(rTot.provided){
      upstreamTotal=rTot.val;
    }else if(tTot.provided){
      upstreamTotal=tTot.val;
    }
    const n=normalizePrices(r.data);
    if(n.shapeUnknown||n.inputUnreadable){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      const key=x.productId!=null?"p:"+x.productId:(x.offerId?"o:"+x.offerId:null);
      if(key){if(seenKeys.has(key))continue;seenKeys.add(key);}
      items.push(x);}
    const nextCursor=n.cursor||"";
    if(!nextCursor)break;
    if(n.items.length===0){truncated=true;break;}
    if(nextCursor===cursor||seenCursors.has(nextCursor)){truncated=true;break;}
    seenCursors.add(nextCursor);
    cursor=nextCursor;
    if(pages>=maxPages){truncated=true;break;}
  }
  if(upstreamTotal!==null&&items.length!==upstreamTotal)truncated=true;
  const total=upstreamTotal!==null?upstreamTotal:(shapeUnknown&&items.length===0?null:items.length);
  const result={ok:true,total,items,pages,truncated,shapeUnknown,cursor:"",generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown&&runGen===pricesCacheGen){
    for(const k of Object.keys(pricesCache)){
      if(now-pricesCache[k].at>=PRICES_CACHE_TTL_MS)delete pricesCache[k];
    }
    if(!pricesCache[key]){
      const keys=Object.keys(pricesCache);
      if(keys.length>=64)delete pricesCache[keys[0]];
    }
    pricesCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    const inflightEntry={gen:runGen,run};
    pricesInflight[key]=inflightEntry;
    run.finally(()=>{if(pricesInflight[key]===inflightEntry)delete pricesInflight[key];});
  }
  return run;
}
function priceToCents(v){
  const n=optPrice(v);
  return n===null?null:Math.round(n*100);
}
function cleanPriceUpdates_raw(raw){
  /* 条目字段门禁（2026-12-23 Codex做设计、小胖娃儿落盘）：被采用字段单读快照、未采用别名不读，
     不可读回专属 error 不误报数组形状、不跳过坏条目；合法语义/校验顺序/文案不变。 */
  let isArr;try{isArr=Array.isArray(raw)}catch(_e){return{error:"prices 条目或数组不可读"}}
  if(!isArr)return{error:"prices 须为 1-100 条数组"};
  let len;try{len=raw.length}catch(_e){return{error:"prices 条目或数组不可读"}}
  if(!Number.isInteger(len))return{error:"prices 条目或数组不可读"};
  if(len<1||len>100)return{error:"prices 须为 1-100 条数组"};
  const out=[],seenOfferIds=new Set(),seenProductIds=new Set();
  const isBlankPid=v=>v===undefined||v===null||(typeof v==="string"&&!v.trim());
  const parsePid=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){
      const s=v.trim();
      if(!/^\d+$/.test(s))return null;
      const n=Number(s);
      return Number.isSafeInteger(n)&&n>0?n:null;
    }
    return null;
  };
  for(let i=0;i<len;i++){
    let x;try{x=raw[i]}catch(_e){return{error:"prices 条目或数组不可读"}}
    let xIsArr;try{xIsArr=Array.isArray(x)}catch(_e){return{error:"prices 条目或数组不可读"}}
    if(!x||typeof x!=="object"||xIsArr)return{error:"prices 每条须为对象"};
    const offerRaw=safeGet(x,"offer_id");if(offerRaw===UNREADABLE)return{error:"prices 条目或数组不可读"};
    let offerId;
    if(typeof offerRaw==="string")offerId=offerRaw.trim();
    else{const alt=safeGet(x,"offerId");if(alt===UNREADABLE)return{error:"prices 条目或数组不可读"};
      offerId=typeof alt==="string"?alt.trim():""}
    let rawPid=safeGet(x,"product_id");if(rawPid===UNREADABLE)return{error:"prices 条目或数组不可读"};
    if(isBlankPid(rawPid)){const alt=safeGet(x,"productId");if(alt===UNREADABLE)return{error:"prices 条目或数组不可读"};
      rawPid=isBlankPid(alt)?null:alt}
    let productId=null;
    if(rawPid!==null){
      productId=parsePid(rawPid);
      if(productId===null)return{error:"product_id 须为正整数"};
    }
    const hasProductId=productId!==null;
    const priceRaw=safeGet(x,"price");if(priceRaw===UNREADABLE)return{error:"prices 条目或数组不可读"};
    const price=optPrice(priceRaw);
    let oldRaw=safeGet(x,"old_price");if(oldRaw===UNREADABLE)return{error:"prices 条目或数组不可读"};
    if(oldRaw==null){oldRaw=safeGet(x,"oldPrice");if(oldRaw===UNREADABLE)return{error:"prices 条目或数组不可读"}}
    const oldPrice=oldRaw!=null?optPrice(oldRaw):null;
    let minRaw=safeGet(x,"min_price");if(minRaw===UNREADABLE)return{error:"prices 条目或数组不可读"};
    if(minRaw==null){minRaw=safeGet(x,"minPrice");if(minRaw===UNREADABLE)return{error:"prices 条目或数组不可读"}}
    const minPrice=minRaw!=null?optPrice(minRaw):null;
    if(!offerId&&!hasProductId)return{error:"prices 每条须有 offer_id 或 product_id"};
    if(offerId.length>200)return{error:"offer_id 过长"};
    if(offerId){
      if(seenOfferIds.has(offerId))return{error:"prices 存在重复 offer_id: "+offerId};
      seenOfferIds.add(offerId);
    }
    if(hasProductId){
      if(seenProductIds.has(productId))return{error:"prices 存在重复 product_id: "+productId};
      seenProductIds.add(productId);
    }
    if(price===null)return{error:"price 须为大于 0 的数字"};
    if(oldRaw!=null&&oldPrice===null)return{error:"old_price 须为大于 0 的数字"};
    if(oldPrice!==null&&oldPrice<price)return{error:"划线价 old_price 不能低于最高价 price"};
    if(minRaw!=null&&minPrice===null)return{error:"min_price 须为大于 0 的数字"};
    if(minPrice!==null&&minPrice>price)return{error:"最低价 min_price 不能高于最高价 price"};
    out.push({...(offerId?{offer_id:offerId}:{}),...(hasProductId?{product_id:productId}:{}),
      price:String(price),...(oldPrice!==null?{old_price:String(oldPrice)}:{}),
      ...(minPrice!==null?{min_price:String(minPrice)}:{}),currency_code:"CNY"});
  }
  return{prices:out};
}
/* 防回写语义（小胖娃儿2026-12-20验收收紧）：expectedCurrent=调用方拟写前直读到的
   线上价快照；写入前服务端再新鲜直读 actualCurrent 比对快照。快照≠实际说明期间
   平台/他人已改价（如弹性提升压价），拿过期认知写价会回写覆盖，须拦截。
   拟写新价与快照不同是正常改价，绝不算冲突。 */
function strictPid(x){
  if(typeof x==="number")return Number.isSafeInteger(x)&&x>0?x:null;
  if(typeof x==="string"){const t=x.trim();if(!/^\d+$/.test(t))return null;const n=Number(t);return Number.isSafeInteger(n)&&n>0?n:null;}
  return null;
}
function detectPriceWritebackConflicts(expectedCurrent,actualCurrent){
  if(expectedCurrent===undefined||expectedCurrent===null)return[];
  let expIsArr,actIsArr;
  try{expIsArr=Array.isArray(expectedCurrent)}catch(_e){return[{reason:"invalid_snapshot",message:"expectedCurrent 不可读，拦截防回写"}]}
  if(!expIsArr)return[{reason:"invalid_snapshot",message:"expectedCurrent 须为数组"}];
  try{actIsArr=Array.isArray(actualCurrent)}catch(_e){return[{reason:"invalid_snapshot",message:"actualCurrent 不可读，拦截防回写"}]}
  if(!actIsArr)return[{reason:"invalid_snapshot",message:"actualCurrent 须为数组"}];
  const readF=(o,k)=>{try{return o[k]}catch(_e){return UNREADABLE}};
  const oidOf=o=>{const v=readF(o,"offer_id");if(v===UNREADABLE)return UNREADABLE;
    const cand=v||readF(o,"offerId");if(cand===UNREADABLE)return UNREADABLE;
    return typeof cand==="string"?cand.trim():""};
  const pidOf=o=>{const v=readF(o,"product_id");if(v===UNREADABLE)return UNREADABLE;
    const cand=v!=null?v:readF(o,"productId");if(cand===UNREADABLE)return UNREADABLE;
    return strictPid(cand)};
  const scan=(arr)=>{let len;try{len=arr.length}catch(_e){return{entries:[],bad:true}}
    if(!Number.isInteger(len)||len<0)return{entries:[],bad:true};
    const entries=[];let bad=len>10000;
    for(let i=0;i<Math.min(len,10000);i++){try{entries.push(arr[i])}catch(_e){bad=true;entries.push(UNREADABLE)}}
    return{entries,bad}};
  const actScan=scan(actualCurrent),expScan=scan(expectedCurrent);
  let badActual=actScan.bad;
  const byOffer=new Map(),byProduct=new Map(),dupOffers=new Set(),dupProducts=new Set();
  for(const a of actScan.entries){
    if(a===UNREADABLE){badActual=true;continue}
    let aIsArr=false;try{aIsArr=Array.isArray(a)}catch(_e){badActual=true;continue}
    if(!a||typeof a!=="object"||aIsArr)continue;
    const oid=oidOf(a),pid=pidOf(a);
    if(oid===UNREADABLE||pid===UNREADABLE){badActual=true;continue}
    if(oid){if(byOffer.has(oid))dupOffers.add(oid);else byOffer.set(oid,a);}
    if(pid!==null){if(byProduct.has(pid))dupProducts.add(pid);else byProduct.set(pid,a);}
  }
  const conflicts=[],seenSnapOffers=new Set(),seenSnapProducts=new Set();
  if(expScan.bad)conflicts.push({reason:"invalid_snapshot",message:"快照不可读或条目过多，拦截防回写"});
  if(badActual)conflicts.push({reason:"invalid_snapshot",message:"新鲜直读含不可读条目，无法确认唯一性，拦截防回写"});
  for(const snap of expScan.entries){
    if(snap===UNREADABLE){conflicts.push({reason:"invalid_snapshot",message:"快照条目不可读"});continue}
    let snapIsArr=false;try{snapIsArr=Array.isArray(snap)}catch(_e){conflicts.push({reason:"invalid_snapshot",message:"快照条目不可读"});continue}
    if(!snap||typeof snap!=="object"||snapIsArr){
      conflicts.push({reason:"invalid_snapshot",message:"快照条目须为对象"});continue;}
    const oid=oidOf(snap),pid=pidOf(snap);
    if(oid===UNREADABLE||pid===UNREADABLE){
      conflicts.push({reason:"invalid_snapshot",message:"快照条目商品标识不可读"});continue}
    const hasPid=pid!==null;
    const key=oid?{offer_id:oid}:{product_id:pid};
    if(!oid&&!hasPid){
      conflicts.push({reason:"invalid_snapshot",message:"快照条目须有 offer_id 或 product_id"});continue;}
    if((oid&&seenSnapOffers.has(oid))||(hasPid&&seenSnapProducts.has(pid))){
      conflicts.push({...key,reason:"invalid_snapshot",message:"快照存在重复商品条目"});continue;}
    if(oid)seenSnapOffers.add(oid);
    if(hasPid)seenSnapProducts.add(pid);
    const stale=readF(snap,"stale");
    if(stale===UNREADABLE){conflicts.push({...key,reason:"invalid_snapshot",message:"快照过期标记不可读"});continue}
    let expired=false;
    if(stale!==true){const ex=readF(snap,"expired");
      if(ex===UNREADABLE){conflicts.push({...key,reason:"invalid_snapshot",message:"快照过期标记不可读"});continue}
      expired=ex===true}
    if(stale===true||expired){
      conflicts.push({...key,reason:"invalid_snapshot",message:"快照已过期"});continue;}
    let expRaw=readF(snap,"expiresAt");
    if(expRaw===undefined)expRaw=readF(snap,"expires_at");
    if(expRaw===undefined)expRaw=readF(snap,"expiredAt");
    if(expRaw===undefined)expRaw=readF(snap,"expired_at");
    if(expRaw===UNREADABLE){conflicts.push({...key,reason:"invalid_snapshot",message:"快照过期时间不可读"});continue}
    if(expRaw!==undefined&&expRaw!==null){
      const nowMs=Date.now();
      const expMs=typeof expRaw==="number"?((Number.isSafeInteger(expRaw)&&expRaw>=Date.UTC(2020,0,1)&&expRaw<=nowMs+FUTURE_DATE_MAX_MS)?expRaw:NaN):Date.parse(strictOrigUpdatedAt(expRaw,FUTURE_DATE_MAX_MS));
      if(!Number.isFinite(expMs)||expMs<=nowMs){
        conflicts.push({...key,reason:"invalid_snapshot",message:"快照已过期或过期时间无效"});continue;}
    }
    if((oid&&dupOffers.has(oid))||(hasPid&&dupProducts.has(pid))){
      conflicts.push({...key,reason:"invalid_snapshot",message:"新鲜直读存在重复商品条目"});continue;}
    const byO=oid?byOffer.get(oid):null,byP=hasPid?byProduct.get(pid):null;
    if(byO&&byP&&byO!==byP){
      conflicts.push({...key,reason:"invalid_snapshot",message:"快照 offer_id 与 product_id 指向不同商品"});continue;}
    const actual=byO||byP||null;
    if(!actual){conflicts.push({...key,reason:"missing_snapshot",message:"新鲜直读缺少该商品，无法确认线上当前价"});continue;}
    const diffs=[];
    const strOf=v=>{try{return String(v)}catch(_e){return"[不可读]"}};
    for(const field of["price","old_price","min_price"]){
      let snapVal=readF(snap,field);
      if(snapVal!==UNREADABLE&&field!=="price"&&snapVal==null)
        snapVal=readF(snap,field==="old_price"?"oldPrice":"minPrice");
      if(snapVal===UNREADABLE){diffs.push({field,reason:"invalid_snapshot",expected:"[不可读]"});continue}
      if(snapVal==null){
        if(field==="price")diffs.push({field,reason:"invalid_snapshot",expected:null});
        continue;
      }
      let actVal=readF(actual,field);
      if(actVal!==UNREADABLE&&field!=="price"&&actVal==null)
        actVal=readF(actual,field==="old_price"?"oldPrice":"minPrice");
      if(actVal===UNREADABLE){diffs.push({field,reason:"invalid_snapshot",actual:"[不可读]"});continue}
      const sc=priceToCents(snapVal),ac=priceToCents(actVal);
      if(sc===null){diffs.push({field,reason:"invalid_snapshot",expected:strOf(snapVal)});continue;}
      if(ac===null){diffs.push({field,reason:"invalid_snapshot",actual:actVal==null?null:strOf(actVal)});continue;}
      if(sc!==ac)diffs.push({field,expected:String(optPrice(snapVal)),actual:String(optPrice(actVal))});
    }
    if(diffs.length)conflicts.push({...key,reason:diffs.some(d=>d.reason)?"invalid_snapshot":"price_mismatch",diffs,
      message:"快照与新鲜直读不一致，线上价已被改动，拦截防回写"});
  }
  return conflicts;
}
async function updatePrices(storeName,raw,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",submitted:false,message:"store 必须为 old 或 new"};
  const c=cleanPriceUpdates(raw);
  if(c.error)return{ok:false,status:400,submitted:false,message:c.error};
  const name=storeName,o=opts===null||opts===undefined?{}:opts;
  const unreadable=n=>({ok:false,status:422,submitted:false,message:"价格写入选项 "+n+" 不可读，未改价"});
  const confirmV=optsRead(o,"confirm");if(confirmV===UNREADABLE)return unreadable("confirm");
  const expectedV=optsRead(o,"expectedCurrent");if(expectedV===UNREADABLE)return unreadable("expectedCurrent");
  const hasSnapshot=expectedV!==undefined&&expectedV!==null;
  let conflicts=[],fetchFnV,configOverrideV,fetchRead=false;
  const readFetch=()=>{if(fetchRead)return null;fetchRead=true;
    fetchFnV=optsRead(o,"fetchFn");if(fetchFnV===UNREADABLE)return unreadable("fetchFn");
    configOverrideV=optsRead(o,"configOverride");if(configOverrideV===UNREADABLE)return unreadable("configOverride");
    return null};
  if(hasSnapshot){
    let expectedIsArr;try{expectedIsArr=Array.isArray(expectedV)}catch(_e){return unreadable("expectedCurrent")}
    if(!expectedIsArr)
      conflicts=detectPriceWritebackConflicts(expectedV,[]);
    else{
      const bad=readFetch();if(bad)return bad;
      const offerIds=c.prices.map(x=>x.offer_id).filter(Boolean);
      const productIds=c.prices.map(x=>x.product_id).filter(Boolean);
      const filter={visibility:"ALL"};
      if(offerIds.length)filter.offer_id=offerIds;
      if(productIds.length)filter.product_id=productIds;
      const cur=await fetchAllPrices(name,{limit:100,filter,useCache:false,fetchFn:fetchFnV,configOverride:configOverrideV}); // 防回写新鲜直读
      if(!cur.ok)return{ok:false,submitted:false,status:cur.status||502,code:cur.code,
        message:"防回写新鲜直读失败，未改价："+stripSecret(String(cur.message||""))};
      if(cur.truncated)return{ok:false,submitted:false,status:502,code:"price_read_truncated",
        pages:cur.pages,truncated:true,
        message:"防回写新鲜直读被截断（无法确认全量线上当前价），未改价"};
      const actual=cur.items;
      try{
        const covered=new Set(expectedV.map(x=>x&&typeof x==="object"
          ?((oo=>typeof oo==="string"&&oo.trim()?oo.trim():(pp=>pp===null?"":String(pp))(strictPid(x.product_id!=null?x.product_id:x.productId)))(x.offer_id||x.offerId)):""));
        for(const x of c.prices){
          const k=String(x.offer_id||x.product_id||"");
          if(!covered.has(k))conflicts.push({...(x.offer_id?{offer_id:x.offer_id}:{product_id:x.product_id}),
            reason:"missing_snapshot",message:"快照缺少该商品，无法确认线上当前价"});
        }
        conflicts=conflicts.concat(detectPriceWritebackConflicts(expectedV,actual));
      }catch(_e){conflicts=[{reason:"invalid_snapshot",message:"快照不可读，无法确认线上当前价"}]}
    }
  }
  if(confirmV!==true){
    return{ok:true,dryRun:true,submitted:false,store:name,prices:c.prices,
      ...(hasSnapshot?{conflicts}:{}),
      message:conflicts.length?"dry-run 检测到价格回写冲突，未改价":"dry-run 预览，未改价；确认写入须 confirm=true"};
  }
  if(conflicts.length){
    return{ok:false,status:409,submitted:false,store:name,conflicts,
      message:"存在价格回写冲突，已拦截写入"};
  }
  const bad=readFetch();if(bad)return bad;
  let r;
  await acquirePriceStockWriteSlot();
  try{
    r=await lotmiRequest(name,"/v1/product/import/prices",{prices:c.prices},fetchFnV,configOverrideV);
  }finally{
    releasePriceStockWriteSlot();
  }
  if(!r.ok)return r.unknown?{...writeUnknown("价格",stripSecret(String(r.message||""))),store:name,prices:c.prices}
    :{ok:false,submitted:false,status:r.status,code:r.code,message:stripSecret(String(r.message||""))};
  const rawRes=r.data&&typeof r.data==="object"?safeGet(r.data,"result"):undefined;
  if(rawRes===UNREADABLE)return{...writeUnknown("价格","上游响应 result 不可读"),store:name,prices:c.prices};
  const ev=evaluateWriteResult(c.prices,rawRes,{withWarehouse:false});
  const stats={requested:ev.requested,updatedCount:ev.updatedCount,failedCount:ev.failedCount,
    missingCount:ev.missingCount,unverifiedCount:ev.unverifiedCount,extraCount:ev.extraCount,
    complete:ev.complete,partial:ev.partial,failedItems:ev.failedItems};
  if(!ev.allOk){
    invalidatePricesCache(name);
    invalidateOnlineProductsCache(name);
    const tail=ev.unverifiedCount>0?"（上游未逐条确认，需直读核实）":"";
    return{ok:false,status:502,code:"write_result_incomplete",dryRun:false,submitted:true,
      store:name,prices:c.prices,...stats,data:r.data,
      message:`价格写入未完全确认：成功 ${ev.updatedCount} 条，失败 ${ev.failedCount} 条，未核实 ${ev.unverifiedCount} 条${tail}`};
  }
  invalidatePricesCache(name);
  invalidateOnlineProductsCache(name);
  return{ok:true,dryRun:false,submitted:true,store:name,prices:c.prices,...stats,data:r.data,
    message:"价格已写入 "+c.prices.length+" 条"};
}
/* 时区日期：服务器在 Render 为 UTC，业务日期一律按 Asia/Shanghai（货号/日报/市场），
   不用服务器本地时区，避免凌晨 0-8 点日期错一天、序号不重排。 */
function zonedYmd(date,timeZone){
  const tz=(timeZone===undefined||timeZone===null||timeZone==="")?"Asia/Shanghai":timeZone;
  if(typeof tz!=="string"||!validTimeZone(tz))return"";
  let d=null;
  try{
    if(date===undefined)d=new Date();
    else if(date instanceof Date)d=date;
    else if(typeof date==="number"&&Number.isFinite(date))d=new Date(date);
    else if(typeof date==="string"&&date.trim())d=new Date(date);
  }catch(_e){return""}
  if(!d||!Number.isFinite(d.getTime()))return"";
  try{
    const parts=new Intl.DateTimeFormat("en-CA",{timeZone:tz,
      year:"numeric",month:"2-digit",day:"2-digit"}).formatToParts(d);
    const m={};for(const x of parts)m[x.type]=x.value;
    if(!/^\d{4}$/.test(m.year||"")||!/^\d{2}$/.test(m.month||"")||!/^\d{2}$/.test(m.day||""))return"";
    return m.year+"-"+m.month+"-"+m.day;
  }catch(_e){return""}}
function shiftYmd(ymd,deltaDays){
  if(typeof ymd!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(ymd))return"";
  if(typeof deltaDays==="string"&&/^[+-]?\d+$/.test(deltaDays.trim()))deltaDays=Number(deltaDays.trim());
  if(!Number.isSafeInteger(deltaDays))return"";
  const y=+ymd.slice(0,4),mo=+ymd.slice(5,7),da=+ymd.slice(8,10);
  const base=new Date(Date.UTC(y,mo-1,da));
  if(base.getUTCFullYear()!==y||base.getUTCMonth()!==mo-1||base.getUTCDate()!==da)return"";
  const t=base.getTime()+deltaDays*86400000;
  if(!Number.isFinite(t))return"";
  const out=new Date(t);
  if(!Number.isFinite(out.getTime()))return"";
  const oy=out.getUTCFullYear();
  if(oy<0||oy>9999)return"";
  return out.toISOString().slice(0,10);}
function validTimeZone(tz){try{new Intl.DateTimeFormat("en",{timeZone:tz});return true}catch(_e){return false}}
/* 市场数据入口：/v1/analytics/data（订购/金额/签收按天；hits_view 已弃用会 400）。上游限流凶（60 秒内重复 429），
   服务端按店缓存 60 秒，缓存命中不打上游。 */
const marketCache={},marketInflight={};
const MARKET_CACHE_TTL_MS=60000;
function pruneMarketCache(now,keepKey){
  for(const k of Object.keys(marketCache)){
    const e=marketCache[k];
    if(k!==keepKey&&e&&Number.isFinite(e.at)&&now-e.at>=MARKET_CACHE_TTL_MS&&!(e.nextRetryAt>now))delete marketCache[k];
  }
  if(!marketCache[keepKey]){
    const keys=Object.keys(marketCache);
    if(keys.length>=64)delete marketCache[keys[0]];
  }
}
const categoryTreeCache={},categoryTreeInflight={};
const CATEGORY_TREE_TTL_MS=600000;
const overviewCache={},overviewInflight={};
const OVERVIEW_CACHE_TTL_MS=30000;
const storeHealthCache={},storeHealthInflight={};
const STORE_HEALTH_CACHE_TTL_MS=30000;
const dailyProfitCache={},dailyProfitInflight={};
const DAILY_PROFIT_CACHE_TTL_MS=30000;
const accrualTypesCache={},accrualTypesInflight={};
const ACCRUAL_TYPES_CACHE_TTL_MS=600000;
const promotionProductsCache={},promotionProductsInflight={};
const PROMOTION_PRODUCTS_CACHE_TTL_MS=30000;
const discountTasksCache={},discountTasksInflight={};
const DISCOUNT_TASKS_CACHE_TTL_MS=30000;
const ordersCache={},ordersInflight={};
const ORDERS_CACHE_TTL_MS=30000;
const pricesCache={},pricesInflight={};
const PRICES_CACHE_TTL_MS=30000;
let pricesCacheGen=0;
function invalidatePricesCache(storeName){
  try{
    pricesCacheGen++;
    if(storeName==="old"||storeName==="new"){
      const prefix=storeName+":";
      for(const k of Object.keys(pricesCache))if(k.startsWith(prefix))delete pricesCache[k];
      return;
    }
    for(const k of Object.keys(pricesCache))delete pricesCache[k];
  }catch(_e){}
}
const returnsCache={},returnsInflight={};
const RETURNS_CACHE_TTL_MS=30000;
const onlineProductsCache={},onlineProductsInflight={};
const ONLINE_PRODUCTS_CACHE_TTL_MS=30000;
let onlineProductsCacheGen=0;
function invalidateOnlineProductsCache(storeName){
  try{
    onlineProductsCacheGen++;
    if(storeName==="old"||storeName==="new"){
      const prefix=storeName+":";
      for(const k of Object.keys(onlineProductsCache))if(k.startsWith(prefix))delete onlineProductsCache[k];
      return;
    }
    for(const k of Object.keys(onlineProductsCache))delete onlineProductsCache[k];
  }catch(_e){}
}
const contentRatingCache={},contentRatingInflight={};
const CONTENT_RATING_CACHE_TTL_MS=30000;
let contentRatingCacheGen=0;
function invalidateContentRatingCache(storeName){
  try{
    contentRatingCacheGen++;
    if(storeName==="old"||storeName==="new"){
      const prefix=storeName+":";
      for(const k of Object.keys(contentRatingCache))if(k.startsWith(prefix))delete contentRatingCache[k];
      return;
    }
    for(const k of Object.keys(contentRatingCache))delete contentRatingCache[k];
  }catch(_e){}
}
const chatsCache={},chatsInflight={};
const CHATS_CACHE_TTL_MS=30000;
const chatHistoryCache={},chatHistoryInflight={};
const CHAT_HISTORY_CACHE_TTL_MS=30000;
const promotionsCache={},promotionsInflight={};
const PROMOTIONS_CACHE_TTL_MS=30000;
const dictionaryValuesCache={},dictionaryValuesInflight={};
const DICTIONARY_VALUES_CACHE_TTL_MS=600000;
const categoryAttributesCache={},categoryAttributesInflight={};
const CATEGORY_ATTRIBUTES_CACHE_TTL_MS=600000;
const categoryAttributeValuesCache={},categoryAttributeValuesInflight={};
const CATEGORY_ATTRIBUTE_VALUES_CACHE_TTL_MS=600000;
const warehousesCache={},warehousesInflight={};
const WAREHOUSES_CACHE_TTL_MS=600000;
function cleanMarketMetrics(arr){
  if(!Array.isArray(arr))return[];
  return arr.slice(0,3).map((v,i)=>{
    let n;
    if(typeof v==="number")n=v;
    else if(typeof v==="string"){
      const s=v.trim();
      if(!/^\d+(\.\d+)?$/.test(s))return null;
      n=Number(s);
    }else return null;
    if(!Number.isFinite(n)||n<0)return null;
    if(i===1)return n<1e12?n:null;
    return Number.isInteger(n)&&n<=1e9?n:null;
  });
}
function normalizeMarket_raw(data){
  const _st={bad:false};
  const _metrics=normArr(null,3,"raw");
  const _rowSpec={dimensions:normArr({id:null,name:null},10,"raw"),metrics:_metrics};
  const _rowArr=normArr(_rowSpec,10000,"raw");
  const _resSpec=(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return undefined}
    return a?_rowArr(v,st):normWrap({data:_rowArr,items:_rowArr,totals:_metrics})(v,st)};
  data=normData(data,{result:_resSpec,data:_rowArr,items:_rowArr,totals:_metrics},_st);
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:null;
  const resObj=(topObj&&topObj.result&&typeof topObj.result==="object"&&!Array.isArray(topObj.result))?topObj.result:null;
  let rawList=null,shapeUnknown=false;
  if(Array.isArray(data)){
    rawList=data;
  }else if(topObj){
    if(topObj.result!==undefined){
      if(Array.isArray(topObj.result))rawList=topObj.result;
      else if(resObj){
        if(resObj.data!==undefined){
          if(Array.isArray(resObj.data))rawList=resObj.data;
          else shapeUnknown=true;
        }else if(resObj.items!==undefined){
          if(Array.isArray(resObj.items))rawList=resObj.items;
          else shapeUnknown=true;
        }else if(topObj.data!==undefined){
          if(Array.isArray(topObj.data))rawList=topObj.data;
          else shapeUnknown=true;
        }else if(topObj.items!==undefined){
          if(Array.isArray(topObj.items))rawList=topObj.items;
          else shapeUnknown=true;
        }else shapeUnknown=true;
      }else shapeUnknown=true;
    }else if(topObj.data!==undefined){
      if(Array.isArray(topObj.data))rawList=topObj.data;
      else shapeUnknown=true;
    }else if(topObj.items!==undefined){
      if(Array.isArray(topObj.items))rawList=topObj.items;
      else shapeUnknown=true;
    }else shapeUnknown=true;
  }else shapeUnknown=true;
  const arr=rawList||[];
  const list=arr.filter(x=>x&&typeof x==="object"&&!Array.isArray(x));
  if(list.length<arr.length)shapeUnknown=true;
  let rawTotals;
  if(resObj&&resObj.totals!==undefined)rawTotals=resObj.totals;
  else if(topObj&&topObj.totals!==undefined)rawTotals=topObj.totals;
  let totals;
  if(!Array.isArray(rawTotals)){
    totals=[null,null,null];
    shapeUnknown=true;
  }else{
    totals=cleanMarketMetrics(rawTotals);
    if(rawTotals.length<3)shapeUnknown=true;
    while(totals.length<3)totals.push(null);
    if(totals.some(v=>v===null))shapeUnknown=true;
  }
  const rows=list.slice(0,100).map(row=>{
    let dimensions=[];
    if(!Array.isArray(row.dimensions)){
      shapeUnknown=true;
    }else{
      if(row.dimensions.length>10)shapeUnknown=true;
      dimensions=row.dimensions.slice(0,10).map(d=>{
        if(!d||typeof d!=="object"||Array.isArray(d)){
          shapeUnknown=true;
          return{id:"",name:""};
        }
        let id="";
        if(typeof d.id==="string"){
          const t=d.id.trim();
          if(!t||t.length>120)shapeUnknown=true;
          id=safe(t,120);
        }else if(typeof d.id==="number"&&Number.isSafeInteger(d.id)){
          id=String(d.id);
        }else{
          shapeUnknown=true;
        }
        let name="";
        if(d.name!==undefined){
          if(typeof d.name!=="string"||!d.name.trim()||d.name.trim().length>120)shapeUnknown=true;
          name=safe(d.name,120);
        }
        return{id,name};
      });
    }
    let metrics;
    if(!Array.isArray(row.metrics)){
      metrics=[null,null,null];
      shapeUnknown=true;
    }else{
      metrics=cleanMarketMetrics(row.metrics);
      if(row.metrics.length<3)shapeUnknown=true;
      while(metrics.length<3)metrics.push(null);
      if(metrics.some(v=>v===null))shapeUnknown=true;
    }
    return{dimensions,metrics};
  });
  if(_st.bad)shapeUnknown=true;
  return normFinish({rows,totals,truncated:Boolean(list.length>100||shapeUnknown||_st.bad),shapeUnknown:Boolean(shapeUnknown)},_st);
}
const MARKET_ACCRUAL_ONLINE_MAX_CONC=4;
let marketAccrualOnlineInFlight=0;
const marketAccrualOnlineWaiters=[];
function acquireMarketAccrualOnlineSlot(){
  if(marketAccrualOnlineInFlight<MARKET_ACCRUAL_ONLINE_MAX_CONC){
    marketAccrualOnlineInFlight++;
    return Promise.resolve();
  }
  return new Promise(resolve=>marketAccrualOnlineWaiters.push(resolve));
}
function releaseMarketAccrualOnlineSlot(){
  if(marketAccrualOnlineWaiters.length){
    const next=marketAccrualOnlineWaiters.shift();
    next();
    return;
  }
  if(marketAccrualOnlineInFlight>0)marketAccrualOnlineInFlight--;
}
async function fetchMarket(storeName,days,opts){
  if(storeName!=="old"&&storeName!=="new")
    return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const name=storeName,o=opts===null||opts===undefined?{}:opts;
  const snap=optsSnap(o,["fetchFn","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("市场数据",snap.bad,{store:name});
  const rawDays=(days===null||days===undefined||days==="")?NaN:Number(days);
  const d=Number.isFinite(rawDays)&&rawDays>0?Math.min(30,Math.max(1,Math.trunc(rawDays))):7;
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const key=name+":"+d+(snap.v.cacheScope?":"+safe(snap.v.cacheScope,40):"");
  const nowN=optsNum(snap.v.now);if(nowN===UNREADABLE)return optsBad("市场数据","now",{store:name});
  const now=nowN||Date.now();
  const entry=useCache?marketCache[key]:null;
  if(entry&&entry.value&&now-entry.at<MARKET_CACHE_TTL_MS)
    return{ok:true,store:name,days:d,cached:true,stale:false,...structuredClone(entry.value)};
  if(entry&&entry.nextRetryAt&&now<entry.nextRetryAt){
    const retryAfterSeconds=Math.max(1,Math.ceil((entry.nextRetryAt-now)/1000));
    if(entry.value)return{ok:true,store:name,days:d,cached:true,stale:true,retryAfterSeconds,
      message:"上游限流退避中，显示上次缓存",...structuredClone(entry.value)};
    return{ok:false,status:429,code:"market_rate_limited",store:name,days:d,retryAfterSeconds,
      message:"市场数据上游限流，约 "+retryAfterSeconds+" 秒后可重试"}};
  if(useCache&&marketInflight[key])return marketInflight[key];
  const cfgV=optsRead(o,"configOverride");
  if(cfgV===UNREADABLE)return optsBad("市场数据","configOverride",{store:name});
  const run=(async()=>{
    const toYmd=zonedYmd(new Date(now),"Europe/Moscow");
    const fromYmd=shiftYmd(toYmd,-(d-1));
    let r;
    await acquireMarketAccrualOnlineSlot();
    try{
      r=await lotmiRequest(name,"/v1/analytics/data",
        {date_from:fromYmd,date_to:toYmd,metrics:["ordered_units","revenue","delivered_units"],
         dimension:["day"],limit:100,offset:0},snap.v.fetchFn,cfgV);
    }finally{
      releaseMarketAccrualOnlineSlot();
    }
    if(!r.ok){
      if(useCache&&(r.status===429||r.status>=500)){
        pruneMarketCache(now,key);
        const prev=marketCache[key]||{};
        const failures=(prev.failures||0)+1;
        const backoffMs=r.retryAfterSeconds?Math.min(900000,r.retryAfterSeconds*1000)
          :Math.min(900000,60000*Math.pow(2,failures-1));
        marketCache[key]={...prev,failures,nextRetryAt:now+backoffMs};
        if(prev.value)return{ok:true,store:name,days:d,cached:true,stale:true,
          retryAfterSeconds:Math.ceil(backoffMs/1000),
          message:"上游暂时不可用，显示上次缓存",...structuredClone(prev.value)};
        return{ok:false,status:r.status,code:r.status===429?"market_rate_limited":r.code,
          message:r.message,store:name,days:d,retryAfterSeconds:Math.ceil(backoffMs/1000)};}
      return{ok:false,status:r.status,code:r.code,message:r.message,store:name,days:d};}
    const value=normalizeMarket(r.data);
    if(useCache&&!value.shapeUnknown){
      pruneMarketCache(now,key);
      marketCache[key]={at:now,value:structuredClone(value),failures:0,nextRetryAt:0};
    }
    return{ok:true,store:name,days:d,cached:false,stale:false,
      metrics:["ordered_units","revenue","delivered_units"],...value};})();
  if(useCache){marketInflight[key]=run;
    run.finally(()=>{if(marketInflight[key]===run)delete marketInflight[key]});}
  return run;}
/* 选品数据只读入口：Lotmi Seller API 只有本店 analytics 与类目树，
   无全站热销榜/类目销量竞争/关键词搜索量。无数据源如实标注 unavailable，不编销量。 */
function resolveCategoryTreeRoots(data){
  let bad=false;
  const read=(o,k)=>{try{return o[k]}catch(_e){bad=true;return UNREADABLE}};
  const isArr=(v)=>{try{return Array.isArray(v)}catch(_e){bad=true;return false}};
  if(isArr(data))return{found:true,roots:data,bad};
  if(!data||typeof data!=="object")return{found:false,roots:[],bad};
  const res=read(data,"result");
  if(res!==UNREADABLE){
    if(isArr(res))return{found:true,roots:res,bad};
    if(res&&typeof res==="object"){
      const rItems=read(res,"items");
      if(rItems!==UNREADABLE&&isArr(rItems))return{found:true,roots:rItems,bad};
      const rChildren=read(res,"children");
      if(rChildren!==UNREADABLE&&isArr(rChildren))return{found:true,roots:rChildren,bad}}}
  const dItems=read(data,"items");
  if(dItems!==UNREADABLE&&isArr(dItems))return{found:true,roots:dItems,bad};
  const dChildren=read(data,"children");
  if(dChildren!==UNREADABLE&&isArr(dChildren))return{found:true,roots:dChildren,bad};
  return{found:false,roots:[],bad}}
function countCategoryTree(data){
  const resolved=resolveCategoryTreeRoots(data);
  let bad=resolved.bad;
  if(!resolved.found){
    const out={topLevel:null,nodes:null,leaves:null,truncated:true,shapeUnknown:true};
    if(bad)out.inputUnreadable=true;
    return out}
  const roots=resolved.roots;
  let nodes=0,leaves=0,trunc=false;const stack=[];
  let rlen=0;try{rlen=roots.length}catch(_e){bad=true}
  if(!Number.isInteger(rlen)||rlen<0){bad=true;rlen=0}
  if(rlen>200000){trunc=true}
  for(let i=Math.min(rlen,200000)-1;i>=0;i--){try{stack.push(roots[i])}catch(_e){bad=true}}
  while(stack.length&&nodes<200000){const n=stack.pop();nodes++;
    let kids=[];
    if(n&&typeof n==="object"){let ch;try{ch=n.children}catch(_e){bad=true}
      let isArr=false;try{isArr=Array.isArray(ch)}catch(_e){bad=true}
      if(isArr)kids=ch}
    let klen=0;try{klen=kids.length}catch(_e){bad=true}
    if(!Number.isInteger(klen)||klen<0){bad=true;klen=0}
    if(klen>200000){trunc=true}
    if(!klen)leaves++;
    else for(let i=Math.min(klen,200000)-1;i>=0;i--){try{stack.push(kids[i])}catch(_e){bad=true}}}
  const out={topLevel:rlen,nodes,leaves,truncated:nodes>=200000||trunc,shapeUnknown:false};
  if(bad)out.inputUnreadable=true;
  return out}
/* 类目树展平搜索：Ozon 树中间节点带 description_category_id/category_name，
   叶子带 type_id/type_name。属性接口须 categoryId+typeId 成对，选叶子自动带两者。 */
function flattenCategoryTree(data,query,limit){
  const resolved=resolveCategoryTreeRoots(data);
  let bad=resolved.bad,shapeUnknown=!resolved.found;
  const roots=resolved.roots;
  const q=safe(query,120).toLowerCase();
  let max=50;
  if(typeof limit==="number"){
    if(Number.isFinite(limit)&&limit>0)max=Math.min(100,Math.max(1,Math.trunc(limit)||50));
  }else if(typeof limit==="string"){
    const t=limit.trim();
    if(/^\d+$/.test(t)){const n=Number(t);if(Number.isSafeInteger(n)&&n>0)max=Math.min(100,Math.max(1,n))}
  }
  const out=[];let scanned=0,truncatedReason=shapeUnknown?"shape_unknown":null;
  const mark=(reason)=>{if(!truncatedReason)truncatedReason=reason};
  const parsePosId=(v)=>{let vIsArr=false;try{vIsArr=Array.isArray(v)}catch(_e){bad=true;return null}
    if(typeof v==="boolean"||vIsArr||(v&&typeof v==="object"))return null;
    const s=typeof v==="number"?(Number.isSafeInteger(v)&&v>0?String(v):null):
      (typeof v==="string"&&/^\d+$/.test(v)&&Number.isSafeInteger(Number(v))&&Number(v)>0?v:null);
    return s};
  const readF=(o,k)=>{try{return o[k]}catch(_e){bad=true;return UNREADABLE}};
  const walk=(nodes,path,catId,catName,depth)=>{
    let list=[];let isArr=false;try{isArr=Array.isArray(nodes)}catch(_e){bad=true}
    if(isArr)list=nodes;
    let llen=0;try{llen=list.length}catch(_e){bad=true}
    if(!Number.isInteger(llen)||llen<0){bad=true;llen=0}
    if(!llen)return;
    if(out.length>=max){mark("limit");return}
    if(scanned>=200000){mark("scanned");return}
    if(depth>32){mark("depth");return}
    for(let idx=0;idx<llen;idx++){
      if(out.length>=max){mark("limit");return}
      if(scanned>=200000){mark("scanned");return}
      scanned++;
      let n;try{n=list[idx]}catch(_e){bad=true;continue}
      let nIsArr=false;try{nIsArr=Array.isArray(n)}catch(_e){bad=true;continue}
      if(!n||typeof n!=="object"||nIsArr){shapeUnknown=true;mark("shape_unknown");continue}
      let nameRaw=readF(n,"category_name");
      if(nameRaw!==UNREADABLE&&!nameRaw)nameRaw=readF(n,"type_name");
      if(nameRaw!==UNREADABLE&&!nameRaw)nameRaw=readF(n,"name");
      const name=nameRaw===UNREADABLE?"":safe(nameRaw,160);
      const catRaw=readF(n,"description_category_id");
      const parsedCat=catRaw===UNREADABLE?null:parsePosId(catRaw);
      const myCat=parsedCat!==null?parsedCat:catId;
      const myCatName=parsedCat!==null&&name?name:catName;
      const myPath=name?[...path,name]:path;
      const chRaw=readF(n,"children");
      let kids=[];
      if(chRaw!==UNREADABLE&&chRaw!==undefined&&chRaw!==null){
        let kArr=false;try{kArr=Array.isArray(chRaw)}catch(_e){bad=true}
        if(kArr)kids=chRaw;
        else{shapeUnknown=true;mark("shape_unknown")}}
      const tidRaw=readF(n,"type_id");
      const tid=tidRaw===UNREADABLE?null:parsePosId(tidRaw);
      if(tid!==null&&nameRaw!==UNREADABLE){
        if(!myCat){shapeUnknown=true;mark("shape_unknown")}
        else{
          const entry={categoryId:myCat,categoryName:myCatName||"",typeId:tid,
            typeName:name,path:safe(myPath.join(" / "),500)};
          if(!q||entry.path.toLowerCase().includes(q)||entry.categoryId===q||entry.typeId===q)out.push(entry)}}
      let klen=0;try{klen=kids.length}catch(_e){bad=true}
      if(klen>0)walk(kids,myPath,myCat,myCatName,depth+1)}};
  if(resolved.found)walk(roots,[],"","",0);
  if(bad)mark("unreadable");
  const truncated=Boolean(truncatedReason);
  const message=!resolved.found
    ?"类目树响应形状未知，无法确认是否搜到，请重试或改用类目/类型 ID 再搜"
    :(bad
    ?(out.length?"类目树含不可读节点，结果可能不全，请缩小关键词或改用类目/类型 ID 再搜":"类目树不可读，无法确认是否搜到，请重试或改用类目/类型 ID 再搜")
    :(shapeUnknown
    ?(out.length?"类目树含未知结构节点，结果可能不全，请缩小关键词或改用类目/类型 ID 再搜":"类目树响应形状未知，无法确认是否搜到，请重试或改用类目/类型 ID 再搜")
    :(truncated
    ?(out.length?"结果已截断，可能不全，请缩小关键词或改用类目/类型 ID 再搜":"类目树扫描截断未搜完，请缩小关键词或改用类目/类型 ID 再搜")
    :(out.length?"选一条类目，categoryId 与 typeId 自动成对填入草稿":"类目树里没搜到，换俄文关键词或类目/类型 ID 再搜"))));
  const res={ok:(!bad&&!shapeUnknown)||out.length>0,total:out.length,entries:out,truncated,truncatedReason,scanned,limit:max,shapeUnknown,message};
  if(bad)res.inputUnreadable=true;
  return res}
function cloneCategoryData(data){
  try{return structuredClone(data);}catch(_e){return data;}
}
const META_READ_MAX_CONCURRENCY=6;
let metaReadActive=0;
const metaReadQueue=[];
async function withMetaReadSlot(fn){
  if(metaReadActive>=META_READ_MAX_CONCURRENCY||metaReadQueue.length>0){
    await new Promise(resolve=>metaReadQueue.push(resolve));
  }else{
    metaReadActive++;
  }
  try{return await fn();}
  finally{
    if(metaReadQueue.length){const next=metaReadQueue.shift();next();}
    else{metaReadActive--;}
  }
}
async function fetchCategoryTree(name,snap,errLabel){
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad(errLabel||"类目搜索","now",{store:name});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+(scope?":"+scope:"")):"";
  const entry=useCache?categoryTreeCache[key]:null;
  if(entry&&now-entry.at<CATEGORY_TREE_TTL_MS){
    return{ok:true,status:200,store:name,cached:true,generatedAt:entry.generatedAt||new Date(entry.at).toISOString(),data:entry.data};
  }
  if(useCache&&categoryTreeInflight[key])return categoryTreeInflight[key];
  const run=(async()=>{
    const r=await withMetaReadSlot(()=>lotmiRequest(name,"/v1/description-category/tree",{language:"RU"},snap.v.fetchFn,snap.v.configOverride));
    const generatedAt=new Date(now).toISOString();
    if(!r.ok){
      return{ok:false,status:r.status,store:name,cached:false,generatedAt,code:r.code,message:r.message,
        ...(r.upstreamMessage!==undefined?{upstreamMessage:r.upstreamMessage}:{}),
        ...(r.upstreamCode!==undefined?{upstreamCode:r.upstreamCode}:{}),
        ...(r.diag!==undefined?{diag:r.diag}:{})};
    }
    const shapeUnknown=!resolveCategoryTreeRoots(r.data).found;
    const dataOut=shapeUnknown?r.data:cloneCategoryData(r.data);
    if(!shapeUnknown&&useCache){
      for(const k of Object.keys(categoryTreeCache)){
        if(now-categoryTreeCache[k].at>=CATEGORY_TREE_TTL_MS)delete categoryTreeCache[k];
      }
      if(!categoryTreeCache[key]){
        const keys=Object.keys(categoryTreeCache);
        if(keys.length>=64)delete categoryTreeCache[keys[0]];
      }
      categoryTreeCache[key]={at:now,generatedAt,data:cloneCategoryData(dataOut)};
    }
    return{ok:true,status:r.status||200,store:name,cached:false,generatedAt,data:dataOut,...(shapeUnknown?{shapeUnknown:true}:{})};
  })();
  if(useCache){
    categoryTreeInflight[key]=run;
    run.finally(()=>{if(categoryTreeInflight[key]===run)delete categoryTreeInflight[key]});
  }
  return run;
}
async function fetchCategories(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("类目树",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("类目树","now",{store:storeName});
  const r=await fetchCategoryTree(storeName,snap,"类目树");
  return r&&r.data!==undefined?{...r,data:cloneCategoryData(r.data)}:r;
}
async function fetchCategorySearch(storeName,query,limit,opts){
  if(storeName!=="old"&&storeName!=="new")
    return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const name=storeName,snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("类目搜索",snap.bad,{store:name});
  const r=await fetchCategoryTree(name,snap,"类目搜索");
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:name};
  return{store:name,readOnly:true,...flattenCategoryTree(r.data,query,limit)}}
/* typeId 缺失按 categoryId 反查类目树补 typeId（叶子成对）；categoryId 实为 typeId 时也纠正成对。
   同类目多叶子时用品类词 hint 匹配 typeName/path，仍多义不乱选返回 null。 */
async function resolveCategoryType(storeName,categoryId,typeId,hint,opts){
  const safeStr=v=>{try{return String(v||"")}catch(_e){return null}};
  const cat=safeStr(categoryId),typ=safeStr(typeId);
  if(cat===null||typ===null)return null;
  if(cat&&typ&&Number(typ)>0)return{categoryId:cat,typeId:typ};
  const q=cat||typ;if(!q)return null;
  const r=await fetchCategorySearch(storeName,q,100,optsLazy(opts,["fetchFn","configOverride","useCache","cacheScope","now"]));
  if(!r.ok||!r.entries||!r.entries.length)return null;
  if(r.inputUnreadable||(r.truncated&&(r.truncatedReason==="scanned"||r.truncatedReason==="depth"||r.truncatedReason==="unreadable")))return null;
  let pool=r.entries.filter(e=>e.categoryId===q||e.typeId===q);
  if(!pool.length)pool=r.entries;
  if(pool.length>1&&hint){const hs=safeStr(hint);const h=hs===null?"":hs.toLowerCase();
    const m=pool.filter(e=>(e.typeName||"").toLowerCase()===h||e.path.toLowerCase().includes(h));
    if(m.length)pool=m}
  if(pool.length!==1)return null;
  const e=pool[0];return{categoryId:e.categoryId,typeId:e.typeId,categoryName:e.path}}
async function fetchSelectionData(storeName,days,keyword,opts){
  if(storeName!=="old"&&storeName!=="new")
    return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const name=storeName;
  const lazy=optsLazy(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  const snap=optsSnap(lazy,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("选品数据",snap.bad,{store:name});
  const rawDays=(days===null||days===undefined||days===""||typeof days==="boolean")?NaN:Number(days);
  const d=Number.isFinite(rawDays)&&rawDays>0?Math.min(30,Math.max(1,Math.trunc(rawDays))):7;
  const kw=typeof keyword==="string"?safe(keyword,120):"";
  const [market,cats]=await Promise.all([
    overviewSection(()=>fetchMarket(name,d,lazy)),
    overviewSection(async()=>{const r=await fetchCategoryTree(name,snap,"选品数据");
      if(!r.ok)return{ok:false,code:r.code,message:r.message};
      return{ok:true,...countCategoryTree(r.data)}})]);
  let ordered=null,revenue=null,delivered=null,totalsReadable=true,mTrunc=false,mUnreadable=false;
  if(market.ok){
    try{
      mTrunc=market.truncated===true||market.shapeUnknown===true;
      mUnreadable=market.inputUnreadable===true;
      const t=Array.isArray(market.totals)?market.totals:[];
      const numOrNull=v=>(typeof v==="number"&&Number.isFinite(v))?v:null;
      ordered=numOrNull(t[0]);revenue=numOrNull(t[1]);delivered=numOrNull(t[2]);
    }catch(_e){totalsReadable=false;mUnreadable=true;ordered=null;revenue=null;delivered=null}
  }
  const dataTruncated=mTrunc||mUnreadable||!totalsReadable||ordered===null||revenue===null||delivered===null;
  return{ok:true,store:name,days:d,readOnly:true,generatedAt:new Date().toISOString(),
    hotProducts:{available:false,source:null,code:"no_data_source",
      message:"无数据源：Lotmi Seller API 无全站热销榜，企鹅选品数据源未接入微光，不显示销量/排名"},
    categoryAnalysis:{available:false,source:"lotmi_category_tree_only",code:"no_market_sales_source",
      message:"类目树可读，但无类目销量/竞争/价格带数据源，不做市场类目分析",
      taxonomy:cats.ok?{ok:true,topLevel:cats.topLevel,nodes:cats.nodes,leaves:cats.leaves,
        truncated:Boolean(cats.truncated),shapeUnknown:Boolean(cats.shapeUnknown)}:{ok:false,code:cats.code,message:cats.message}},
    keywords:{available:false,source:null,code:"no_data_source",keyword:kw||null,
      message:"无数据源：未接关键词搜索量/竞争数据"+(kw?"，不编「"+kw+"」的搜索量":"")},
    dataAnalysis:market.ok?{available:true,scope:"own_store_only",
      source:"lotmi_analytics_data",cached:Boolean(market.cached),stale:Boolean(market.stale),
      totals:{views:null,orderedUnits:ordered,revenue,deliveredUnits:delivered},
      orderedPerView:null,
      revenuePerOrderedUnit:ordered!==null&&ordered>0&&revenue!==null?Math.round(revenue/ordered*100)/100:null,
      truncated:dataTruncated,
      rows:market.rows||[],
      message:"仅本店订购/金额/签收（展示指标已弃用），不是全站市场数据"}
      :{available:false,scope:"own_store_only",source:"lotmi_analytics_data",
        code:market.code,message:market.message||"本店数据分析加载失败"}}}
function creditRecords(auth){
  const clean=cleanAuthContainer(auth);
  const invites=Object.values(clean.inviteCodes)
    .sort((a,b)=>String(b&&b.createdAt).localeCompare(String(a&&a.createdAt)))
    .filter(c=>c&&typeof c==="object").map(c=>({...publicInvite(c),createdBy:cleanInviteEmail(c.createdBy)}));
  const summary={total:invites.length,active:0,used:0,expired:0,revoked:0};
  for(const c of invites)if(summary[c.status]!=null)summary[c.status]++;
  return{ok:true,readOnly:true,
    inviteCodes:{available:true,purpose:"registration_only",summary,records:invites,
      message:"邀请码是注册验证码，一次性使用，不是充值码、不能兑换额度"},
    accounts:{total:Object.keys(clean.accounts).length},
    credit:{available:false,source:null,balance:null,records:[],code:"no_billing_source",
      message:"无数据源：微光未接计费/企鹅币额度系统，不显示余额、不编额度记录"}}}
/* 促销活动只读：GET /v1/actions + POST /v2/actions/products。只看不报名/不退出/不改价。 */
function cleanPromoStr(v,max){return typeof v==="string"?safe(v,max):""}
function cleanPromoInt(v){
  if(typeof v==="number")return Number.isSafeInteger(v)&&v>=0&&v<=1e9?v:null;
  if(typeof v==="string"){
    const s=v.trim();
    if(/^\d+$/.test(s)){const n=Number(s);return Number.isSafeInteger(n)&&n<=1e9?n:null}
  }
  return null;
}
function cleanPromoId(v){
  if(typeof v==="number")return Number.isInteger(v)&&v>0?v:null;
  if(typeof v==="string"){const s=v.trim();if(/^\d{1,15}$/.test(s)){const n=Number(s);return Number.isInteger(n)&&n>0?n:null}return s?safe(s,64):null}
  return null;
}
function cleanPromoDate(v){
  return strictOrigUpdatedAt(v,FUTURE_DATE_MAX_MS)||null;
}
function moneyText(v){
  if(v==null||typeof v==="boolean"||Array.isArray(v))return null;
  const raw=typeof v==="object"?v.amount:v;
  if(typeof raw==="boolean"||Array.isArray(raw)||(raw!=null&&typeof raw==="object"))return null;
  if(typeof raw==="number")return Number.isFinite(raw)&&raw>=0&&raw<1e9?String(raw):null;
  if(typeof raw!=="string")return null;
  const t=raw.trim();
  return /^\d+(\.\d+)?$/.test(t)&&Number(t)<1e9?t:null;
}
function normalizePromotions_raw(data){
  const _st={bad:false};
  const _promoArr=normArr({id:null,action_id:null,title:null,name:null,action_type:null,type:null,date_start:null,start_date:null,date_end:null,end_date:null,discount_type:null,discount_value:normMoney,participating_products_count:normGuardNum,potential_products_count:normGuardNum},1000,"filtered");
  let _dataIsArr=false;try{_dataIsArr=Array.isArray(data)}catch(_e){_st.bad=true}
  data=_dataIsArr?_promoArr(data,_st):normData(data,{result:normWrap({items:_promoArr,actions:_promoArr}),actions:_promoArr,items:_promoArr},_st);
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:null;
  const resObj=(topObj&&topObj.result&&typeof topObj.result==="object"&&!Array.isArray(topObj.result))?topObj.result:null;
  const raw=(topObj&&Array.isArray(topObj.result))?topObj.result
    :(topObj&&Array.isArray(topObj.actions))?topObj.actions
    :(resObj&&Array.isArray(resObj.items))?resObj.items
    :(resObj&&Array.isArray(resObj.actions))?resObj.actions
    :(topObj&&Array.isArray(topObj.items))?topObj.items
    :(Array.isArray(data)?data:null);
  if(!raw||_st.bad){
    return normFinish({total:null,truncated:true,shapeUnknown:true,items:[]},_st);
  }
  const parsePromoActionId=v=>{
    if(typeof v==="number")return(Number.isSafeInteger(v)&&v>0)?v:null;
    if(typeof v==="string"){
      const s=v.trim();
      if(!/^\d{1,15}$/.test(s))return null;
      const n=Number(s);
      return(Number.isSafeInteger(n)&&n>0)?n:null;
    }
    return null;
  };
  let hasBadEntry=false;
  const list=[];
  for(const x of raw){
    if(!x||typeof x!=="object"||Array.isArray(x)){hasBadEntry=true;continue}
    const actionId=parsePromoActionId(x.id!=null?x.id:x.action_id);
    if(actionId===null){hasBadEntry=true;continue}
    list.push({x,actionId});
  }
  if(raw.length>0&&list.length===0){
    return normFinish({total:null,truncated:true,shapeUnknown:true,items:[]},_st);
  }
  const items=list.slice(0,1000).map(({x,actionId})=>({actionId,
    title:cleanPromoStr(x.title!=null?x.title:x.name,200),actionType:cleanPromoStr(x.action_type!=null?x.action_type:x.type,80),
    dateStart:cleanPromoDate(x.date_start)||cleanPromoDate(x.start_date),dateEnd:cleanPromoDate(x.date_end)||cleanPromoDate(x.end_date),
    discountType:cleanPromoStr(x.discount_type,80),discountValue:moneyText(x.discount_value),
    participatingProductsCount:cleanPromoInt(x.participating_products_count),
    potentialProductsCount:cleanPromoInt(x.potential_products_count)}));
  const shapeUnknown=hasBadEntry;
  return normFinish({total:list.length,truncated:list.length>items.length||shapeUnknown,shapeUnknown,items},_st)}
function normalizePromotionProducts_raw(data){
  const _st={bad:false};
  const _ppArr=normArr({id:null,product_id:null,offer_id:null,sku:null,price:normMoney,action_price:normMoney,max_action_price:normMoney,min_action_price:normMoney,currency_code:null},10000);
  data=normData(data,{result:normWrap({products:_ppArr,items:_ppArr,last_id:null}),products:_ppArr,items:_ppArr,data:_ppArr,last_id:null},_st);
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:null;
  const resObj=(topObj&&topObj.result&&typeof topObj.result==="object"&&!Array.isArray(topObj.result))?topObj.result:null;
  let rawList=null,shapeUnknown=false;
  if(Array.isArray(data)){
    rawList=data;
  }else if(data&&typeof data==="object"){
    if(data.result!==undefined){
      if(Array.isArray(data.result))rawList=data.result;
      else if(data.result&&typeof data.result==="object"){
        if(data.result.products!==undefined){
          if(Array.isArray(data.result.products))rawList=data.result.products;
          else shapeUnknown=true;
        }else if(data.result.items!==undefined){
          if(Array.isArray(data.result.items))rawList=data.result.items;
          else shapeUnknown=true;
        }else if(data.products!==undefined){
          if(Array.isArray(data.products))rawList=data.products;
          else shapeUnknown=true;
        }else if(data.items!==undefined){
          if(Array.isArray(data.items))rawList=data.items;
          else shapeUnknown=true;
        }else if(data.data!==undefined){
          if(Array.isArray(data.data))rawList=data.data;
          else shapeUnknown=true;
        }else shapeUnknown=true;
      }else shapeUnknown=true;
    }else if(data.products!==undefined){
      if(Array.isArray(data.products))rawList=data.products;
      else shapeUnknown=true;
    }else if(data.items!==undefined){
      if(Array.isArray(data.items))rawList=data.items;
      else shapeUnknown=true;
    }else if(data.data!==undefined){
      if(Array.isArray(data.data))rawList=data.data;
      else shapeUnknown=true;
    }else shapeUnknown=true;
  }else shapeUnknown=true;
  const arr=rawList||[];
  const list=arr.filter(x=>x&&typeof x==="object"&&!Array.isArray(x));
  if(!shapeUnknown&&list.length<arr.length)shapeUnknown=true;
  const parseLastId=v=>{
    if(v===undefined||v===null||v===0)return{provided:false,valid:true,val:""};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s)return{provided:false,valid:true,val:""};
      return s.length<=200?{provided:true,valid:true,val:s}:{provided:true,valid:false,val:""};
    }
    if(typeof v==="number"&&Number.isSafeInteger(v)&&v>0)return{provided:true,valid:true,val:String(v)};
    return{provided:true,valid:false,val:""};
  };
  const rLid=parseLastId(resObj?resObj.last_id:undefined);
  const tLid=parseLastId(topObj?topObj.last_id:undefined);
  let lastId="",lastIdUnknown=false;
  if(!rLid.valid||!tLid.valid){
    lastIdUnknown=true;
  }else if(rLid.provided&&tLid.provided){
    if(rLid.val===tLid.val)lastId=rLid.val;
    else lastIdUnknown=true;
  }else if(rLid.provided){
    lastId=rLid.val;
  }else if(tLid.provided){
    lastId=tLid.val;
  }
  const lastIdOut=rawList===null?"":lastId;
  const totalOut=(rawList===null||(arr.length>0&&list.length===0))?null:list.length;
  const truncated=list.length>100||lastIdUnknown||shapeUnknown;
  return normFinish({total:totalOut,lastId:lastIdOut,truncated,shapeUnknown,
    items:list.slice(0,100).map(x=>({productId:cleanPromoId(x.id!=null?x.id:x.product_id),offerId:cleanPromoStr(x.offer_id,200),sku:cleanPromoId(x.sku),
      price:moneyText(x.price),actionPrice:moneyText(x.action_price),maxActionPrice:moneyText(x.max_action_price),
      minActionPrice:moneyText(x.min_action_price),currency:cleanPromoStr((x.price&&typeof x.price==="object"&&x.price.currency)||x.currency_code,16)}))},_st)}
const PROMOTIONS_DISCOUNT_MAX_CONC=4;
let promotionsDiscountInFlightCount=0;
const promotionsDiscountWaiters=[];
function acquirePromotionsDiscountSlot(){
  if(promotionsDiscountInFlightCount<PROMOTIONS_DISCOUNT_MAX_CONC){
    promotionsDiscountInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>promotionsDiscountWaiters.push(resolve));
}
function releasePromotionsDiscountSlot(){
  if(promotionsDiscountWaiters.length){
    const next=promotionsDiscountWaiters.shift();
    next();
    return;
  }
  if(promotionsDiscountInFlightCount>0)promotionsDiscountInFlightCount--;
}
async function fetchPromotions(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("促销活动",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("促销活动","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(storeName+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=promotionsCache[key];
    if(entry&&now-entry.at<PROMOTIONS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(promotionsInflight[key])return promotionsInflight[key];
  }
  const run=(async()=>{
    await acquirePromotionsDiscountSlot();
    let r;
    try{
      r=await lotmiRequest(storeName,"/v1/actions",{},snap.v.fetchFn,snap.v.configOverride,"GET");
    }finally{
      releasePromotionsDiscountSlot();
    }
    if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:storeName,cached:false,generatedAt:new Date(now).toISOString()};
    const result={ok:true,store:storeName,readOnly:true,...normalizePromotions(r.data),generatedAt:new Date(now).toISOString()};
    if(useCache&&result.ok===true&&!result.truncated&&!result.shapeUnknown){
      for(const k of Object.keys(promotionsCache)){
        if(now-promotionsCache[k].at>=PROMOTIONS_CACHE_TTL_MS)delete promotionsCache[k];
      }
      if(!promotionsCache[key]){
        const keys=Object.keys(promotionsCache);
        if(keys.length>=64)delete promotionsCache[keys[0]];
      }
      promotionsCache[key]={at:now,data:result};
    }
    return{...result,cached:false};
  })();
  if(useCache){
    promotionsInflight[key]=run;
    run.finally(()=>{if(promotionsInflight[key]===run)delete promotionsInflight[key];});
  }
  return run;
}
async function fetchPromotionProducts(storeName,actionId,limit,lastId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const id=(typeof actionId==="number"||(typeof actionId==="string"&&/^\d{1,15}$/.test(actionId.trim())))?Number(actionId):NaN;
  if(!Number.isInteger(id)||id<=0)return{ok:false,status:400,message:"actionId 须为正整数"};
  const limRaw=(typeof limit==="number"||(typeof limit==="string"&&limit.trim()!==""))?Math.floor(Number(limit)):NaN;
  const lim=Number.isFinite(limRaw)?Math.min(100,Math.max(1,limRaw)):50;
  const snap=optsSnap(opts,["fetchFn","configOverride"]);
  if(snap.bad)return optsBad("促销商品",snap.bad,{store:storeName,actionId:id});
  await acquirePromotionsDiscountSlot();
  let r;
  try{
    r=await lotmiRequest(storeName,"/v2/actions/products",
      {action_id:id,limit:lim,last_id:cleanPromoStr(lastId,200)},
      snap.v.fetchFn,snap.v.configOverride);
  }finally{
    releasePromotionsDiscountSlot();
  }
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:storeName,actionId:id};
  return{ok:true,store:storeName,actionId:id,readOnly:true,...normalizePromotionProducts(r.data)}}
/* 促销活动商品全量只读分页拉取：按 last_id 翻页（每页最多 100），去重 productId/offerId，
   防死循环（空/重复 last_id 或达到页数上限即停并标 truncated），任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllPromotionProducts(storeName,actionId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const id=(typeof actionId==="number"||(typeof actionId==="string"&&/^\d{1,15}$/.test(actionId.trim())))?Number(actionId):NaN;
  if(!Number.isInteger(id)||id<=0)return{ok:false,status:400,message:"actionId 须为正整数"};
  const snap=optsSnap(opts,["limit","maxPages","fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("促销商品",snap.bad,{store:storeName,actionId:id,pages:0,total:0});
  const limitN=optsNum(snap.v.limit);if(limitN===UNREADABLE)return optsBad("促销商品","limit",{store:storeName,actionId:id,pages:0,total:0});
  const maxPagesN=optsNum(snap.v.maxPages);if(maxPagesN===UNREADABLE)return optsBad("促销商品","maxPages",{store:storeName,actionId:id,pages:0,total:0});
  const nowN=optsNum(snap.v.now);if(nowN===UNREADABLE)return optsBad("促销商品","now",{store:storeName,actionId:id,pages:0,total:0});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const limit=Math.min(100,Math.max(1,Math.floor(limitN)||100));
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(storeName+":"+id+":"+limit+":"+maxPages+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=promotionProductsCache[key];
    if(entry&&now-entry.at<PROMOTION_PRODUCTS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(promotionProductsInflight[key])return promotionProductsInflight[key];
  }
  const run=(async()=>{
  let lastId="",pages=0,truncated=false,shapeUnknown=false;
  const seenLastIds=new Set(),seenKeys=new Set(),items=[];
  while(pages<maxPages){
    await acquirePromotionsDiscountSlot();
    let r;
    try{
      r=await lotmiRequest(storeName,"/v2/actions/products",
        {action_id:id,limit,last_id:lastId},snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releasePromotionsDiscountSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,store:storeName,actionId:id,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizePromotionProducts(r.data);
    if(n.shapeUnknown||n.inputUnreadable){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      const key=x.productId!=null?"p:"+x.productId:(x.offerId?"o:"+x.offerId:null);
      if(key){if(seenKeys.has(key))continue;seenKeys.add(key);}
      items.push(x);}
    const nextLastId=n.lastId||"";
    if(!nextLastId)break;
    if(n.items.length===0){truncated=true;break;}
    if(nextLastId===lastId||seenLastIds.has(nextLastId)){truncated=true;break;}
    seenLastIds.add(nextLastId);
    lastId=nextLastId;
    if(pages>=maxPages){truncated=true;break;}
  }
  const total=shapeUnknown&&items.length===0?null:items.length;
  const result={ok:true,store:storeName,actionId:id,readOnly:true,total,items,pages,truncated,shapeUnknown,lastId:"",generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(promotionProductsCache)){
      if(now-promotionProductsCache[k].at>=PROMOTION_PRODUCTS_CACHE_TTL_MS)delete promotionProductsCache[k];
    }
    if(!promotionProductsCache[key]){
      const keys=Object.keys(promotionProductsCache);
      if(keys.length>=64)delete promotionProductsCache[keys[0]];
    }
    promotionProductsCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    promotionProductsInflight[key]=run;
    run.finally(()=>{if(promotionProductsInflight[key]===run)delete promotionProductsInflight[key]});
  }
  return run;
}
/* 广告入口：Performance API 与 Seller API 是两套凭证。未单独授权前只报未配置，
   不拿 Lotmi Seller 密钥冒充广告密钥、不编造花费。写操作后续一律 confirm=true。 */
function adsEntryStatus(storeName){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 只能是 old 或 new"};
  return{ok:true,store:storeName,readOnly:true,
  configured:false,status:"performance_api_not_configured",
  message:"广告需单独授权 Performance API（client_id 形如 xxx@advertising.performance.ozon.ru + client_secret），与店铺 Seller API 不是同一套；未授权前不显示花费、不建计划",
  entry:{campaigns:"只读计划列表（待授权）",statistics:"只读花费/点击/订单（待授权）",
    writePolicy:"建计划/改预算/改出价/启停一律 dry-run 预览、确认才写"}}}

/* 货号配置：默认守两店既有编号规则（TimeLife Gear hooy1ann-YYYYMMDD-NN、口袋里的纽扣 G.ice.YYMMDD.NN，
   过 0 点序号从 01 重排由 lastDate 判断）；可改前缀/日期格式/分隔符/序号位数。
   allocate 预览不消费，confirm=true 才推进 nextSeq 并落库，防重复发号。 */
function defaultOfferNoConfig(storeName){
  return storeName==="new"
    ?{store:"new",prefix:"G.ice",dateFormat:"YYMMDD",separator:".",seqDigits:2,nextSeq:1,lastDate:"",timezone:"Asia/Shanghai"}
    :{store:"old",prefix:"hooy1ann",dateFormat:"YYYYMMDD",separator:"-",seqDigits:2,nextSeq:1,lastDate:"",timezone:"Asia/Shanghai"}}
function isValidYmd(s){
  if(typeof s!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(s))return false;
  const y=Number(s.slice(0,4)),m=Number(s.slice(5,7)),d=Number(s.slice(8,10));
  if(m<1||m>12||d<1||d>31)return false;
  const dt=new Date(Date.UTC(y,m-1,d));
  return dt.getUTCFullYear()===y&&dt.getUTCMonth()===m-1&&dt.getUTCDate()===d}
function cleanOfferNoConfig_raw(raw,storeName,prev){
  if(!raw||typeof raw!=="object"||Array.isArray(raw))return{error:"货号配置须为对象"};
  const name=storeName==="new"?"new":"old";
  if(raw.store!==undefined&&raw.store!==name)return{error:"货号配置店铺与目标店铺不一致"};
  if(prev!==undefined&&prev!==null&&(typeof prev!=="object"||Array.isArray(prev)))return{error:"货号配置prev须为对象"};
  const pv=prev||defaultOfferNoConfig(name);
  const rawPrefix=raw.prefix===undefined?pv.prefix:raw.prefix;
  if(typeof rawPrefix!=="string")return{error:"货号前缀须为字母/数字开头，可含 . _ -",field:"prefix"};
  const prefix=rawPrefix.trim();
  if(prefix.length>40)return{error:"货号前缀过长（最多40字）",field:"prefix"};
  if(!/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(prefix))return{error:"货号前缀须为字母/数字开头，可含 . _ -",field:"prefix"};
  const dateFormat=raw.dateFormat===undefined?pv.dateFormat:safe(raw.dateFormat,10);
  if(!["YYYYMMDD","YYMMDD","none"].includes(dateFormat))return{error:"日期格式须为 YYYYMMDD/YYMMDD/none",field:"dateFormat"};
  const separator=raw.separator===undefined?pv.separator:safe(raw.separator,3);
  if(!/^[-._]?$/.test(separator))return{error:"分隔符只许 - . _ 或空",field:"separator"};
  const parsePosInt=(v,min,max)=>{
    if(typeof v==="number")return Number.isInteger(v)&&v>=min&&v<=max?v:null;
    if(typeof v==="string"){const t=v.trim();if(/^\d+$/.test(t)){const n=Number(t);if(Number.isInteger(n)&&n>=min&&n<=max)return n}}
    return null};
  const seqDigits=parsePosInt(raw.seqDigits===undefined?pv.seqDigits:raw.seqDigits,1,6);
  if(seqDigits===null)return{error:"序号位数须为 1-6 整数",field:"seqDigits"};
  const nextSeq=parsePosInt(raw.nextSeq===undefined?pv.nextSeq:raw.nextSeq,1,999999);
  if(nextSeq===null)return{error:"下一序号须为 1-999999 整数",field:"nextSeq"};
  const rawLastDate=raw.lastDate===undefined?pv.lastDate:raw.lastDate;
  let lastDate="";
  if(rawLastDate!==null){
    if(typeof rawLastDate!=="string")return{error:"lastDate 须为 YYYY-MM-DD",field:"lastDate"};
    lastDate=rawLastDate.trim();
    if(lastDate&&!isValidYmd(lastDate))return{error:"lastDate 须为 YYYY-MM-DD",field:"lastDate"}}
  const timezone=safe(raw.timezone===undefined?(pv.timezone||"Asia/Shanghai"):raw.timezone,60);
  if(!validTimeZone(timezone))return{error:"timezone 须为有效 IANA 时区（如 Asia/Shanghai）",field:"timezone"};
  const parseDateStr=v=>strictOrigUpdatedAt(v)||null;
  return{config:{store:name,prefix,dateFormat,separator,seqDigits,nextSeq,lastDate,timezone,
    updatedAt:parseDateStr(raw.updatedAt)||parseDateStr(pv.updatedAt)||null}}}
function offerCfgSnap(cfg){
  if(!pureObj(cfg))return null;
  const out={};
  for(const k of["store","prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone","updatedAt"]){
    const v=safeGet(cfg,k);if(v===UNREADABLE)return null;out[k]=v}
  if(typeof out.prefix!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,39}$/.test(out.prefix))return null;
  if(out.lastDate!==undefined&&out.lastDate!==null&&out.lastDate!==""){
    if(typeof out.lastDate!=="string"||!isValidYmd(out.lastDate))return null}
  if(!["YYYYMMDD","YYMMDD","none"].includes(out.dateFormat))return null;
  if(typeof out.separator!=="string"||!/^[-._]?$/.test(out.separator))return null;
  const digits=typeof out.seqDigits==="string"&&/^\d+$/.test(out.seqDigits.trim())?Number(out.seqDigits.trim()):out.seqDigits;
  if(!Number.isInteger(digits)||digits<1||digits>6)return null;
  out.seqDigits=digits;
  const tz=out.timezone||"Asia/Shanghai";
  if(typeof tz!=="string"||!validTimeZone(tz))return null;
  return out}
function offerDatePart(cfg,date){
  let d,isDate=false;
  try{isDate=date instanceof Date}catch(_e){return null}
  if(!date)d=new Date();
  else if(isDate)d=date;
  else if(typeof date==="number"&&Number.isFinite(date))d=new Date(date);
  else if(typeof date==="string"&&date.trim())d=new Date(date);
  else return null;
  try{if(!Number.isFinite(d.getTime()))return null}catch(_e){return null}
  const ymd=zonedYmd(d,cfg.timezone||"Asia/Shanghai");
  if(!ymd)return null;
  const part=cfg.dateFormat==="none"?"":cfg.dateFormat==="YYMMDD"
    ?ymd.slice(2,4)+ymd.slice(5,7)+ymd.slice(8,10)
    :ymd.replace(/-/g,"");
  return{ymd,part}}
function generateOfferId(cfg,date,seq){
  const snap=offerCfgSnap(cfg);if(!snap)return null;
  const seqN=typeof seq==="string"&&/^\d+$/.test(seq.trim())?Number(seq.trim()):seq;
  if(!Number.isSafeInteger(seqN)||seqN<1)return null;
  const dp=offerDatePart(snap,date);if(!dp)return null;
  const seqPart=String(seqN).padStart(snap.seqDigits,"0");
  return[snap.prefix,dp.part,seqPart].filter(x=>x!=="").join(snap.separator)}
function allocateOfferIds(cfg,count,date,confirm){
  /* 回显门禁（2026-12-23 Antigravity做设计、小胖娃儿落盘）：config/nextConfig 不回显 raw cfg
     （撤销 Proxy/throwing getter 会让下游 JSON 序列化/落盘抛错）；用安全快照，读不到回 {}。
     调用方错误时也可能把 config 写回存储，快照保原内容防清空。 */
  let snapCache;
  /* extra 嵌套深拷贝（Codex互查）：只保留 JSON 纯数据，嵌套不可读键省略/数组元回 null，
     深度上限 10、节点上限 10000、环省略，防浅拷贝回显仍抛。 */
  const safeDeep=(v,depth,seen,budget)=>{
    if(v===null||typeof v==="string"||typeof v==="boolean")return v;
    if(typeof v==="number")return Number.isFinite(v)?v:null;
    if(typeof v!=="object"||depth>10||budget.n<=0)return UNREADABLE;
    if(seen.has(v))return UNREADABLE;seen.add(v);budget.n--;
    let isArr;try{isArr=Array.isArray(v)}catch(_e){return UNREADABLE}
    if(isArr){let len;try{len=v.length}catch(_e){return UNREADABLE}
      if(!Number.isInteger(len)||len<0||len>10000)return UNREADABLE;
      const out=[];for(let i=0;i<len;i++){const e=safeGet(v,i);
        const d=e===UNREADABLE?UNREADABLE:safeDeep(e,depth+1,seen,budget);
        out.push(d===UNREADABLE?null:d)}
      return out}
    let keys;try{keys=Reflect.ownKeys(v)}catch(_e){return UNREADABLE}
    const out={};
    for(const k of keys){if(typeof k!=="string"||k==="__proto__"||k==="constructor"||k==="prototype")continue;
      let desc;try{desc=Object.getOwnPropertyDescriptor(v,k)}catch(_e){continue}
      if(!desc||!desc.enumerable)continue;
      const e=safeGet(v,k);if(e===UNREADABLE)continue;
      const d=safeDeep(e,depth+1,seen,budget);if(d===UNREADABLE)continue;
      Object.defineProperty(out,k,{value:d,writable:true,enumerable:true,configurable:true})}
    return out};
  const safeEcho=()=>{const snap=snapCache!==undefined?snapCache:offerCfgSnap(cfg);if(!snap)return{};
    let keys;try{keys=Reflect.ownKeys(cfg)}catch(_e){return{...snap}}
    const extra={};
    for(const k of keys){if(typeof k!=="string")continue;
      if(["store","prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone","updatedAt"].includes(k))continue;
      let desc;try{desc=Object.getOwnPropertyDescriptor(cfg,k)}catch(_e){return{...snap}}
      if(!desc||!desc.enumerable)continue;
      const v=safeGet(cfg,k);if(v===UNREADABLE)return{...snap};
      const d=safeDeep(v,0,new Set(),{n:10000});if(d===UNREADABLE)continue;
      Object.defineProperty(extra,k,{value:d,writable:true,enumerable:true,configurable:true})}
    const out={...extra,...snap};
    for(const k of["store","prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone","updatedAt"])
      if(out[k]===undefined)delete out[k];
    return out};
  let n=1;
  if(count!==undefined){
    let parsed=null;
    if(typeof count==="number"){
      if(Number.isInteger(count)&&count>=1&&count<=100)parsed=count;
    }else if(typeof count==="string"){
      const t=count.trim();
      if(/^\d+$/.test(t)){
        const num=Number(t);
        if(Number.isInteger(num)&&num>=1&&num<=100)parsed=num;
      }
    }
    if(parsed===null){
      const err="分配数量须为 1-100 整数";const echo=safeEcho();
      return{error:err,offerIds:[],consumed:false,config:echo,nextConfig:echo,message:err};
    }
    n=parsed;
  }
  const fail=msg=>{const echo=safeEcho();
    return{error:msg,offerIds:[],consumed:false,config:echo,nextConfig:echo,message:msg}};
  const snap=offerCfgSnap(cfg);snapCache=snap;if(!snap)return fail("货号配置不可读，未分配");
  const nextSeq=typeof snap.nextSeq==="string"&&/^\d+$/.test(snap.nextSeq.trim())?Number(snap.nextSeq.trim()):snap.nextSeq;
  if(!Number.isInteger(nextSeq)||nextSeq<1||nextSeq>999999)return fail("货号配置下一序号无效，未分配");
  const rawLastDate=snap.lastDate;
  if(rawLastDate!==null&&rawLastDate!==undefined&&
     (typeof rawLastDate!=="string"||(rawLastDate&&!/^\d{4}-\d{2}-\d{2}$/.test(rawLastDate))))
    return fail("货号配置 lastDate 无效，未分配");
  if(rawLastDate){
    const[ly,lm,ld]=rawLastDate.split("-").map(Number);
    const dt=new Date(Date.UTC(ly,lm-1,ld));
    if(dt.getUTCFullYear()!==ly||dt.getUTCMonth()!==lm-1||dt.getUTCDate()!==ld)
      return fail("货号配置 lastDate 无效，未分配");
  }
  snap.lastDate=rawLastDate||"";
  /* 额外字段安全复制：不可读整体不分配，不静默丢失合法数据 */
  let keys;try{keys=Reflect.ownKeys(cfg)}catch(_e){return fail("货号配置不可读，未分配")}
  const extra={};
  for(const k of keys){if(typeof k!=="string")continue;
    if(["store","prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone","updatedAt"].includes(k))continue;
    let desc;try{desc=Object.getOwnPropertyDescriptor(cfg,k)}catch(_e){return fail("货号配置不可读，未分配")}
    if(!desc||!desc.enumerable)continue;
    const v=safeGet(cfg,k);if(v===UNREADABLE)return fail("货号配置不可读，未分配");
    const d=safeDeep(v,0,new Set(),{n:10000});
    if(d===UNREADABLE)return fail("货号配置不可读，未分配");
    Object.defineProperty(extra,k,{value:d,writable:true,enumerable:true,configurable:true})}
  const dp=offerDatePart(snap,date);if(!dp)return fail("货号日期无效，未分配");
  if(snap.dateFormat!=="none"&&snap.lastDate&&snap.lastDate>dp.ymd)
    return fail("货号配置 lastDate 无效，未分配");
  const start=(snap.dateFormat!=="none"&&snap.lastDate&&snap.lastDate!==dp.ymd)?1:nextSeq;
  const offerIds=[];
  for(let i=0;i<n;i++){const id=generateOfferId(snap,date,start+i);
    if(!id)return fail("货号生成失败，未分配");offerIds.push(id)}
  const next={...extra,...snap,nextSeq:start+n,lastDate:snap.dateFormat==="none"?rawLastDate:dp.ymd,
    updatedAt:new Date().toISOString()};
  const confirmed=confirm===true;
  const previewCfg={...extra,...snap};
  for(const k of["store","prefix","dateFormat","separator","seqDigits","nextSeq","lastDate","timezone","updatedAt"])
    if(previewCfg[k]===undefined)delete previewCfg[k];
  return{offerIds,consumed:confirmed,config:confirmed?next:previewCfg,nextConfig:next,
    message:confirmed?"已分配 "+n+" 个货号并推进序号":"预览货号，未消费序号；确认分配须 confirm=true"}}
/* 水印管理：只存模板参数（文字/透明度/角度/位置），打水印仍在生图流水线执行；
   默认值对齐既有双层水印可见层（斜铺 -28°、不透明度 0.12）。 */
function cleanWatermark_raw(raw,prev){
  {let _ok=false;try{_ok=!!raw&&typeof raw==="object"&&!Array.isArray(raw)}catch(_e){return{error:"水印模板不可读"}}if(!_ok)return{error:"水印模板须为对象"}}
  const pi=resolvePrevAndId(raw,prev,"水印模板","wm_");if(pi.error)return pi;
  const pv=pi.pv;
  const nameR=resolveTextField(raw,pv,"name","水印模板",80,{rejectOverlong:true});if(nameR.error)return nameR;
  const name=nameR.t;
  if(!name)return{error:"水印模板须有名称"};
  const textR=resolveTextField(raw,pv,"text","水印模板",200,{rejectOverlong:true});if(textR.error)return textR;
  const text=textR.t;
  if(!text)return{error:"水印文字不能为空"};
  const storeR=resolveTextField(raw,pv,"store","水印模板",10);if(storeR.error)return storeR;
  const store=storeR.fromPrev?(storeR.t||"all"):storeR.t;
  if(!["old","new","all"].includes(store))return{error:"水印店铺须为 old/new/all"};
  const parseDec=v=>{
    if(typeof v==="number")return Number.isFinite(v)?v:NaN;
    if(typeof v==="string"){const s=v.trim();if(/^-?\d+(\.\d+)?$/.test(s)){const n=Number(s);if(Number.isFinite(n))return n}}
    return NaN};
  const parseIntStrict=v=>{
    if(typeof v==="number")return Number.isInteger(v)?v:NaN;
    if(typeof v==="string"){const s=v.trim();if(/^\d+$/.test(s)){const n=Number(s);if(Number.isInteger(n))return n}}
    return NaN};
  const _op=resolveRawOrPrev(raw,pv,"opacity","水印模板");if(_op.error)return _op;
  const opacity=parseDec(_op.fromPrev&&_op.v==null?0.12:_op.v);
  if(!Number.isFinite(opacity)||opacity<0||opacity>1)return{error:"不透明度须为 0-1"};
  const _an=resolveRawOrPrev(raw,pv,"angle","水印模板");if(_an.error)return _an;
  const angle=parseDec(_an.fromPrev&&_an.v==null?-28:_an.v);
  if(!Number.isFinite(angle)||angle<-180||angle>180)return{error:"角度须为 -180 到 180"};
  const positionR=resolveTextField(raw,pv,"position","水印模板",20);if(positionR.error)return positionR;
  const position=positionR.fromPrev?(positionR.t||"tile"):positionR.t;
  if(!["tile","center","top-left","top-right","bottom-left","bottom-right"].includes(position))
    return{error:"水印位置不合法"};
  const _fs=resolveRawOrPrev(raw,pv,"fontSize","水印模板");if(_fs.error)return _fs;
  const fontSize=parseIntStrict(_fs.fromPrev&&_fs.v==null?28:_fs.v);
  if(!Number.isInteger(fontSize)||fontSize<8||fontSize>200)return{error:"字号须为 8-200 整数"};
  const colorR=resolveTextField(raw,pv,"color","水印模板",20);if(colorR.error)return colorR;
  const color=colorR.fromPrev?(colorR.t||"#ffffff"):colorR.t;
  if(!/^#[0-9a-fA-F]{6}$/.test(color))return{error:"颜色须为 #RRGGBB"};
  const enabledR=resolveBoolField(raw,pv,"enabled","水印模板",true);if(enabledR.error)return enabledR;
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"水印模板",now);if(ca.error)return ca;
  return{watermark:{id:pi.id,name,text,store,
    opacity:Math.round(opacity*1000)/1000,angle,position,fontSize,color,
    enabled:enabledR.v,
    createdAt:ca.createdAt,updatedAt:now}}}
/* 简介后缀：上架时拼到俄文简介末尾的模板；apply 幂等，已含后缀不重复拼。 */
function cleanDescriptionSuffix_raw(raw,prev){
  {let _ok=false;try{_ok=!!raw&&typeof raw==="object"&&!Array.isArray(raw)}catch(_e){return{error:"简介后缀不可读"}}if(!_ok)return{error:"简介后缀须为对象"}}
  const pi=resolvePrevAndId(raw,prev,"简介后缀","sfx_");if(pi.error)return pi;
  const pv=pi.pv;
  const nameR=resolveTextField(raw,pv,"name","简介后缀",80,{rejectOverlong:true});if(nameR.error)return nameR;
  const name=nameR.t;
  if(!name)return{error:"简介后缀须有名称"};
  const contentR=resolveTextField(raw,pv,"content","简介后缀",2000,{rejectOverlong:true});if(contentR.error)return contentR;
  const content=contentR.t;
  if(!content)return{error:"简介后缀内容不能为空"};
  const storeR=resolveTextField(raw,pv,"store","简介后缀",10);if(storeR.error)return storeR;
  const store=storeR.fromPrev?(storeR.t||"all"):storeR.t;
  if(!["old","new","all"].includes(store))return{error:"后缀店铺须为 old/new/all"};
  const enabledR=resolveBoolField(raw,pv,"enabled","简介后缀",true);if(enabledR.error)return enabledR;
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"简介后缀",now);if(ca.error)return ca;
  return{suffix:{id:pi.id,name,content,store,
    enabled:enabledR.v,
    createdAt:ca.createdAt,updatedAt:now}}}
function cleanSuffixText(v){
  return typeof v==="string"?v.replace(/\u0000/g,"").replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g,"").trim():"";
}
function appendDescriptionSuffix(description,suffix){
  if(typeof description!=="string")return "";
  const desc=cleanSuffixText(description);
  let rawContent;
  try{
    if(!suffix||typeof suffix!=="object"||Array.isArray(suffix))return desc;
    rawContent=suffix.content;
  }catch(_e){return desc}
  if(typeof rawContent!=="string")return desc;
  const content=cleanSuffixText(rawContent);
  if(!content)return desc;
  if(!desc)return content;
  if(desc===content)return desc;
  if(desc.endsWith(content)){
    const prev=desc[desc.length-content.length-1];
    if(!/[\p{L}\p{N}_]/u.test(prev))return desc;
  }
  return desc+"\n\n"+content}
/* 客服只读：/v3/chat/list + /v3/chat/history（本地连接器实证；v1/v2 已删）。
   只看不回复、不标已读、不开新聊天；归一化不带买家姓名。 */
function clampLimit(v,def=50){
  if(typeof v==="boolean"||Array.isArray(v))return def;
  const n=Number(v);
  return Number.isFinite(n)&&n>0?Math.min(100,Math.max(1,Math.floor(n))):def}
function msgId(v){if(typeof v==="number")return(Number.isSafeInteger(v)&&v>0)?v:null;if(typeof v==="string"){const t=v.trim();return(t&&t.length<=200&&/^\S+$/.test(t))?t:null}return null}
function normalizeChats_raw(data){
  const _st={bad:false};
  const _chatArr=normArr({chat:normWrap({chat_id:null,chat_type:null,chat_status:null,status:null,created_at:null}),unread_count:null,chat_id:null,chat_type:null,chat_status:null,status:null,created_at:null,last_message_id:null},10000,"raw");
  const _resSpec=(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return undefined}
    return a?_chatArr(v,st):normWrap({chats:_chatArr,items:_chatArr,cursor:null})(v,st)};
  data=normData(data,{result:_resSpec,chats:_chatArr,items:_chatArr,data:_chatArr,cursor:null},_st);
  const topObj=(data&&typeof data==="object"&&!Array.isArray(data))?data:null;
  const resObj=(topObj&&topObj.result&&typeof topObj.result==="object"&&!Array.isArray(topObj.result))?topObj.result:null;
  let rawList=null,shapeUnknown=false;
  if(Array.isArray(data)){
    rawList=data;
  }else if(topObj){
    if(topObj.result!==undefined){
      if(Array.isArray(topObj.result))rawList=topObj.result;
      else if(resObj){
        if(resObj.chats!==undefined){
          if(Array.isArray(resObj.chats))rawList=resObj.chats;
          else shapeUnknown=true;
        }else if(resObj.items!==undefined){
          if(Array.isArray(resObj.items))rawList=resObj.items;
          else shapeUnknown=true;
        }else if(topObj.chats!==undefined){
          if(Array.isArray(topObj.chats))rawList=topObj.chats;
          else shapeUnknown=true;
        }else if(topObj.items!==undefined){
          if(Array.isArray(topObj.items))rawList=topObj.items;
          else shapeUnknown=true;
        }else if(topObj.data!==undefined){
          if(Array.isArray(topObj.data))rawList=topObj.data;
          else shapeUnknown=true;
        }else shapeUnknown=true;
      }else shapeUnknown=true;
    }else if(topObj.chats!==undefined){
      if(Array.isArray(topObj.chats))rawList=topObj.chats;
      else shapeUnknown=true;
    }else if(topObj.items!==undefined){
      if(Array.isArray(topObj.items))rawList=topObj.items;
      else shapeUnknown=true;
    }else if(topObj.data!==undefined){
      if(Array.isArray(topObj.data))rawList=topObj.data;
      else shapeUnknown=true;
    }else shapeUnknown=true;
  }else shapeUnknown=true;
  const arr=rawList||[];
  const list=arr.filter(x=>x&&typeof x==="object"&&!Array.isArray(x));
  if(!shapeUnknown&&list.length<arr.length)shapeUnknown=true;
  if(_st.bad)shapeUnknown=true;
  let unknownUnread=0;
  const items=list.slice(0,100).map(x=>{
    const row=x;
    const c=row.chat&&typeof row.chat==="object"&&!Array.isArray(row.chat)?row.chat:row;
    const rawUc=row.unread_count;
    let unreadCount=null;
    if(typeof rawUc==="number"){
      if(Number.isSafeInteger(rawUc)&&rawUc>=0&&rawUc<=1e9)unreadCount=rawUc;
    }else if(typeof rawUc==="string"){
      const t=rawUc.trim();
      if(/^\d+$/.test(t)){const n=Number(t);if(Number.isSafeInteger(n)&&n>=0&&n<=1e9)unreadCount=n;}
    }
    if(unreadCount===null)unknownUnread++;
    const cid=msgId(c.chat_id)??msgId(row.chat_id);
    const ca=typeof c.created_at==="string"?c.created_at.trim():"";
    return{
      chatId:cid==null?"":String(cid),chatType:safe(c.chat_type||"",80),status:safe(c.chat_status||c.status||"",80),
      createdAt:strictOrigUpdatedAt(ca)||null,unreadCount,
      lastMessageId:msgId(row.last_message_id)}});
  const parseCursor=v=>{
    if(v==null)return{present:false,bad:false,finished:false,value:""};
    if(typeof v!=="string"||v.length>500)return{present:true,bad:true,finished:false,value:""};
    const raw=safe(v,500);
    const origFin=v.trim().toLowerCase()==="finished";
    const cleanFin=raw.trim().toLowerCase()==="finished";
    const bad=(v.length>0&&!raw)||(!origFin&&cleanFin);
    const finished=origFin||cleanFin;
    return{present:true,bad,finished,value:finished?"":raw};
  };
  const c1=parseCursor(resObj?resObj.cursor:undefined);
  const c2=parseCursor(topObj?topObj.cursor:undefined);
  let hasBadCursor=false,cursor="";
  if(c1.present&&c2.present){
    if(c1.bad||c2.bad||c1.finished!==c2.finished||(!c1.finished&&c1.value.trim()!==c2.value.trim())){hasBadCursor=true;cursor="";}
    else{cursor=c1.finished?"":c1.value;}
  }else if(c1.present||c2.present){
    const c=c1.present?c1:c2;
    hasBadCursor=c.bad;cursor=c.bad||c.finished?"":c.value;
  }
  const cursorOut=rawList===null?"":cursor;
  const totalOut=(rawList===null||(arr.length>0&&list.length===0))?null:list.length;
  const truncated=list.length>100||hasBadCursor||unknownUnread>0||shapeUnknown;
  return normFinish({total:totalOut,cursor:cursorOut,truncated,shapeUnknown,
    unknownUnread,
    unreadChats:items.filter(x=>x.unreadCount!==null&&x.unreadCount>0).length,
    items},_st)}
/* 单页上限 100（全量拉取由 fetchAllChatHistory 按 from_message_id 逐页合并，单页 limit≤100 时 slice 不截断）。 */
function normalizeChatHistory_raw(data){
  const _st={bad:false};
  const _textData=(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return undefined}
    return a?normArr({text:null},1000,"raw")(v,st):normWrap({text:null})(v,st)};
  const _msgArr=normArr({text:null,data:_textData,message_id:null,id:null,created_at:null,user:normWrap({type:null}),author_type:null},100,"raw");
  const _resSpec=(v,st)=>{let a;try{a=Array.isArray(v)}catch(_e){st.bad=true;return undefined}
    return a?_msgArr(v,st):normWrap({messages:_msgArr,items:_msgArr,has_next:null})(v,st)};
  data=normData(data,{result:_resSpec,messages:_msgArr,items:_msgArr,data:_msgArr,has_next:null},_st);
  const dObj=data&&typeof data==="object"&&!Array.isArray(data)?data:null;
  const res=dObj&&dObj.result;
  const resObj=res&&typeof res==="object"&&!Array.isArray(res)?res:null;
  const rawList=Array.isArray(res)?res
    :(resObj&&Array.isArray(resObj.messages))?resObj.messages
    :(resObj&&Array.isArray(resObj.items))?resObj.items
    :(dObj&&Array.isArray(dObj.messages))?dObj.messages
    :(dObj&&Array.isArray(dObj.items))?dObj.items
    :(dObj&&Array.isArray(dObj.data))?dObj.data
    :null;
  if(!rawList){
    return normFinish({total:null,hasNext:false,truncated:true,shapeUnknown:true,items:[]},_st);
  }
  const textOf=m=>{if(typeof m.text==="string")return m.text;
    if(typeof m.data==="string")return m.data;
    if(Array.isArray(m.data))return m.data.map(d=>typeof d==="string"?d:(d&&typeof d==="object"&&typeof d.text==="string"?d.text:"")).filter(Boolean).join(" ");
    return (m.data&&typeof m.data==="object"&&typeof m.data.text==="string")?m.data.text:""};
  const hn=_normHasNext(resObj?resObj.has_next:undefined,dObj?dObj.has_next:undefined);
  const sliced=rawList.slice(0,100);
  const validRows=[];
  let badCount=0;
  for(const m of sliced){
    if(m&&typeof m==="object"&&!Array.isArray(m))validRows.push(m);
    else badCount++;
  }
  const hasBad=badCount>0;
  const shapeUnknown=hasBad||_st.bad;
  const allInvalid=rawList.length>0&&validRows.length===0;
  const total=allInvalid?null:(hasBad?rawList.length-badCount:rawList.length);
  return normFinish({total,hasNext:hn.hasNext,truncated:rawList.length>100||hn.unknown||shapeUnknown,shapeUnknown,
    items:validRows.map(row=>({
      messageId:msgId(row.message_id)??msgId(row.id),
      createdAt:strictOrigUpdatedAt(row.created_at)||null,
      authorType:[row.user&&typeof row.user==="object"&&!Array.isArray(row.user)?row.user.type:null,row.author_type].map(v=>typeof v==="string"?v.trim():"").find(v=>/^[A-Za-z][A-Za-z0-9_-]{0,79}$/.test(v))||"",
      text:safe(textOf(row),1000)}))},_st)}
const CHATS_LIST_MAX_CONC=4;
let chatsListInFlightCount=0;
const chatsListWaiters=[];
function acquireChatsListSlot(){
  if(chatsListInFlightCount<CHATS_LIST_MAX_CONC){
    chatsListInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>chatsListWaiters.push(resolve));
}
function releaseChatsListSlot(){
  if(chatsListWaiters.length){
    const next=chatsListWaiters.shift();
    next();
    return;
  }
  if(chatsListInFlightCount>0)chatsListInFlightCount--;
}

async function fetchChats(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const name=storeName,snap=optsSnap(opts,["limit","chatStatus","unreadOnly","cursor","fetchFn","configOverride"]);
  if(snap.bad)return optsBad("客服会话",snap.bad,{store:name});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("客服会话","limit",{store:name});
  if(snap.v.cursor!=null&&(typeof snap.v.cursor!=="string"||snap.v.cursor.length>500))return optsBad("客服会话","cursor",{store:name});
  const cursorV=typeof snap.v.cursor==="string"&&snap.v.cursor.length>0?safe(snap.v.cursor,500):"";
  if(typeof snap.v.cursor==="string"&&snap.v.cursor.length>0&&(!cursorV||cursorV.trim().toLowerCase()==="finished"))return optsBad("客服会话","cursor",{store:name});
  const body={limit:clampLimit(limV,100),
    filter:{chat_status:({All:"ALL",Opened:"OPENED",Closed:"CLOSED",ALL:"ALL",OPENED:"OPENED",CLOSED:"CLOSED"})[snap.v.chatStatus]||"ALL"}};
  if(snap.v.unreadOnly===true)body.filter.unread_only=true;
  if(cursorV)body.cursor=cursorV;
  await acquireChatsListSlot();
  let r,fallback=false;
  try{
    r=await lotmiRequest(name,"/v3/chat/list",body,snap.v.fetchFn,snap.v.configOverride);
  }finally{
    releaseChatsListSlot();
  }
  if(!r.ok&&r.status===400&&body.filter.unread_only===true){
    const retryBody={...body,filter:{...body.filter}};delete retryBody.filter.unread_only;
    await acquireChatsListSlot();
    try{
      r=await lotmiRequest(name,"/v3/chat/list",retryBody,snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseChatsListSlot();
    }
    fallback=true;
  }
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:name,
    ...(r.upstreamMessage?{upstreamMessage:r.upstreamMessage}:{}),
    ...(r.upstreamCode?{upstreamCode:r.upstreamCode}:{}),
    ...(r.diag?{diag:r.diag}:{})};
  const n=normalizeChats(r.data);
  if(fallback){n.items=n.items.filter(x=>x.unreadCount>0);if(n.total!==null)n.total=n.items.length;n.unreadChats=n.items.length;}
  return{ok:true,store:name,readOnly:true,...n,...(fallback?{unreadOnlyFallback:true}:{})}}

const LOTMI_SELF_CHECK_CACHE_TTL_MS=30000;
const LOTMI_SELF_CHECK_CACHE_MAX=64;
const selfCheckCache={},selfCheckInflight={};
let selfCheckCacheGen=0;
function invalidateLotmiSelfCheckCache(storeName){
  try{
    selfCheckCacheGen++;
    if(storeName==="old"||storeName==="new"){
      const prefix=storeName+":";
      for(const k of Object.keys(selfCheckCache))if(k===storeName||k.startsWith(prefix))delete selfCheckCache[k];
      for(const k of Object.keys(selfCheckInflight))if(k===storeName||k.startsWith(prefix))delete selfCheckInflight[k];
      return;
    }
    for(const k of Object.keys(selfCheckCache))delete selfCheckCache[k];
    for(const k of Object.keys(selfCheckInflight))delete selfCheckInflight[k];
  }catch(_e){}
}

const SELF_CHECK_MAX_CONC=4;
let selfCheckInFlightCount=0;
const selfCheckWaiters=[];
function acquireSelfCheckSlot(){
  if(selfCheckInFlightCount<SELF_CHECK_MAX_CONC){
    selfCheckInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>selfCheckWaiters.push(resolve));
}
function releaseSelfCheckSlot(){
  if(selfCheckWaiters.length){
    const next=selfCheckWaiters.shift();
    next();
    return;
  }
  if(selfCheckInFlightCount>0)selfCheckInFlightCount--;
}

async function fetchLotmiSelfCheck(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const name=storeName,snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("凭证自检",snap.bad,{store:name});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("凭证自检","now",{store:name});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=selfCheckCache[key];
    if(entry&&now-entry.at<LOTMI_SELF_CHECK_CACHE_TTL_MS)return structuredClone({...entry.data,cached:true});
    if(selfCheckInflight[key])return structuredClone(await selfCheckInflight[key]);
  }
  const gen=selfCheckCacheGen;
  const run=(async()=>{
  const specs=[
    {name:"roles",path:"/v1/roles",body:{}},
    {name:"products",path:"/v3/product/list",body:{filter:{visibility:"ALL"},limit:1}},
    {name:"chats",path:"/v3/chat/list",body:{limit:1,filter:{chat_status:"ALL"}}}
  ];
  const checks=[];
  let roles=[],expiresAt=null,rateLimited=false,rolesRecognized=false,expiresUnknown=false,rolesTruncated=false;
  let ovKey=snap.v.configOverride?optsRead(snap.v.configOverride,"apiKey"):"";
  let ovCid=snap.v.configOverride?optsRead(snap.v.configOverride,"clientId"):"";
  if(!snap.v.configOverride){try{const realCfg=await lotmiConfig(name);ovKey=realCfg.apiKey||"";ovCid=realCfg.clientId||""}catch(_e){}}
  const cleanText=v=>{let o=stripSecret(v);if(typeof ovKey==="string"&&ovKey.length>=8)o=o.split(ovKey).join("[redacted]");if(typeof ovCid==="string"&&ovCid.length>4)o=o.split(ovCid).join("[redacted]");return o};
  for(const sp of specs){
    if(rateLimited){
      checks.push({name:sp.name,ok:false,skipped:true,status:null,code:"rate_limited_skipped"});
      continue;
    }
    await acquireSelfCheckSlot();
    let r;
    try{
      r=await lotmiRequest(name,sp.path,sp.body,snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseSelfCheckSlot();
    }
    const entry={name:sp.name,ok:Boolean(r.ok),status:r.status??(r.ok?200:502)};
    let entryShapeUnknown=false;
    if(!r.ok){
      if(r.code)entry.code=r.code;
      if(r.upstreamMessage)entry.upstreamMessage=safe(cleanText(r.upstreamMessage),300);
      if(r.diag)entry.diag=r.diag;
      if(r.status===429)rateLimited=true;
    }else if(sp.name==="roles"){
      try{
        const resObj=(r.data&&typeof r.data==="object"&&!Array.isArray(r.data))
          ?((r.data.result&&typeof r.data.result==="object"&&!Array.isArray(r.data.result))?r.data.result:r.data):{};
        const rawExp=resObj.expires_at??resObj.expiresAt;
        if(rawExp!==null&&rawExp!==undefined&&!(typeof rawExp==="string"&&!rawExp.trim())){
          const parsedExp=strictOrigUpdatedAt(rawExp,FUTURE_DATE_MAX_MS);
          if(parsedExp)expiresAt=safe(cleanText(parsedExp),80)||null;
          else expiresUnknown=true;
        }
        let rawRoles=null;
        if(Array.isArray(resObj.roles))rawRoles=resObj.roles;
        else if(resObj.roles&&typeof resObj.roles==="object")rawRoles=Object.keys(resObj.roles);
        else if(Array.isArray(r.data))rawRoles=r.data;
        else if(r.data&&Array.isArray(r.data.data))rawRoles=r.data.data;
        if(rawRoles)rolesRecognized=true;
        const seen=new Set();
        const pushRole=v=>{
          if(typeof v!=="string")return;
          const cleaned=safe(cleanText(v.trim()),80);
          if(!cleaned||seen.has(cleaned))return;
          seen.add(cleaned);
          if(roles.length<50)roles.push(cleaned);
          else rolesTruncated=true;
        };
        for(const item of rawRoles||[]){
          if(typeof item==="string")pushRole(item);
          else if(item&&typeof item==="object"&&!Array.isArray(item)){
            pushRole(typeof item.name==="string"?item.name:(typeof item.role==="string"?item.role:(typeof item.title==="string"?item.title:"")));
            if(Array.isArray(item.methods))for(const m of item.methods)pushRole(typeof m==="string"?m:(m&&typeof m==="object"&&typeof m.name==="string"?m.name:""));
          }
        }
        if(!rolesRecognized||(rawRoles.length>0&&roles.length===0))entryShapeUnknown=true;
      }catch(_e){entryShapeUnknown=true}
    }else if(sp.name==="products"||sp.name==="chats"){
      try{
        const d=r.data,k=sp.name==="products"?"items":"chats";
        const okShape=Boolean(d&&typeof d==="object"&&!Array.isArray(d)&&(
          Array.isArray(d.result)||(d.result&&typeof d.result==="object"&&!Array.isArray(d.result)&&Array.isArray(d.result[k]))||Array.isArray(d[k])
        ));
        if(!okShape)entryShapeUnknown=true;
      }catch(_e){entryShapeUnknown=true}
    }
    if(entryShapeUnknown){
      entry.ok=false;
      entry.shapeUnknown=true;
      entry.upstreamMessage=entry.upstreamMessage?`${entry.upstreamMessage}；响应形状未知`:"响应形状未知";
    }
    checks.push(entry);
  }
  const out={ok:checks.every(c=>c.ok),shapeUnknown:checks.some(c=>c.shapeUnknown===true),store:name,checks,roles,rolesRecognized,rolesTruncated,expiresAt,expiresUnknown,generatedAt:new Date(now).toISOString(),cached:false};
  if(useCache&&out.ok&&!out.shapeUnknown&&gen===selfCheckCacheGen){
    const keys=Object.keys(selfCheckCache);
    for(const k of keys)if(now-selfCheckCache[k].at>=LOTMI_SELF_CHECK_CACHE_TTL_MS)delete selfCheckCache[k];
    const rem=Object.keys(selfCheckCache);
    if(rem.length>=LOTMI_SELF_CHECK_CACHE_MAX)delete selfCheckCache[rem[0]];
    selfCheckCache[key]={at:now,data:structuredClone(out)};
  }
  return out;
  })();
  if(useCache){
    selfCheckInflight[key]=run;
    try{return structuredClone(await run);}finally{if(selfCheckInflight[key]===run)delete selfCheckInflight[key];}
  }
  return structuredClone(await run);
}

/* 全量拉取客服会话：/v3/chat/list 按 cursor 翻页合并，按 chatId 去重并全量重算 unreadChats；
   防死循环（空/重复 cursor 或达到页数上限即停并标 truncated），任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllChats(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const snap=optsSnap(opts,["limit","maxPages","chatStatus","unreadOnly","fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("客服会话",snap.bad,{store:storeName,pages:0,total:0});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("客服会话","limit",{store:storeName,pages:0,total:0});
  const maxPagesN=optsNum(snap.v.maxPages);
  if(maxPagesN===UNREADABLE)return optsBad("客服会话","maxPages",{store:storeName,pages:0,total:0});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("客服会话","now",{store:storeName,pages:0,total:0});
  const limit=clampLimit(limV,100);
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const chatStatus=({All:"ALL",Opened:"OPENED",Closed:"CLOSED",ALL:"ALL",OPENED:"OPENED",CLOSED:"CLOSED"})[snap.v.chatStatus]||"ALL";
  const unreadOnly=snap.v.unreadOnly===true;
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(storeName+":"+limit+":"+maxPages+":"+chatStatus+":"+unreadOnly+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=chatsCache[key];
    if(entry&&now-entry.at<CHATS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(chatsInflight[key])return chatsInflight[key];
  }
  const run=(async()=>{
  let cursor="",pages=0,truncated=false,shapeUnknown=false,fallback=false,unknownDroppedUnnamed=0;
  const seenCursors=new Set(),seenIds=new Set(),droppedUnknownIds=new Set(),items=[];
  while(pages<maxPages){
    const body={limit,filter:{chat_status:chatStatus}};
    if(unreadOnly&&!fallback)body.filter.unread_only=true;
    if(cursor)body.cursor=cursor;
    await acquireChatsListSlot();
    let r;
    try{
      r=await lotmiRequest(storeName,"/v3/chat/list",body,snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseChatsListSlot();
    }
    if(!r.ok&&r.status===400&&body.filter.unread_only===true){
      const retryBody={...body,filter:{...body.filter}};delete retryBody.filter.unread_only;
      await acquireChatsListSlot();
      try{
        r=await lotmiRequest(storeName,"/v3/chat/list",retryBody,snap.v.fetchFn,snap.v.configOverride);
      }finally{
        releaseChatsListSlot();
      }
      fallback=true;
      if(r.ok){
        for(let i=items.length-1;i>=0;i--)if(!(items[i].unreadCount>0)){
          if(items[i].unreadCount===null){
            if(items[i].chatId)droppedUnknownIds.add(items[i].chatId);
            else unknownDroppedUnnamed+=1;
          }
          items.splice(i,1);
        }
        seenIds.clear();for(const x of items)if(x.chatId)seenIds.add(x.chatId);
      }
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,store:storeName,pages,total:0,
      ...(r.upstreamMessage?{upstreamMessage:r.upstreamMessage}:{}),
      ...(r.upstreamCode?{upstreamCode:r.upstreamCode}:{}),
      ...(r.diag?{diag:r.diag}:{}),
      cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizeChats(r.data);
    if(n.truncated)truncated=true;
    if(n.shapeUnknown)shapeUnknown=true;
    for(const x of n.items){
      if(fallback&&!(x.unreadCount>0)){
        if(x.unreadCount===null){
          if(x.chatId){if(!seenIds.has(x.chatId))droppedUnknownIds.add(x.chatId);}
          else unknownDroppedUnnamed+=1;
        }
        continue;
      }
      if(x.chatId){if(seenIds.has(x.chatId))continue;seenIds.add(x.chatId);}
      items.push(x);}
    const nextCursor=n.cursor||"";
    if(!nextCursor)break;
    if(n.items.length===0){truncated=true;break;}
    if(nextCursor===cursor||seenCursors.has(nextCursor)){truncated=true;break;}
    seenCursors.add(nextCursor);
    cursor=nextCursor;
    if(pages>=maxPages){truncated=true;break;}
  }
  const unreadChats=items.filter(x=>x.unreadCount>0).length;
  const unknownUnread=items.filter(x=>x.unreadCount===null).length+droppedUnknownIds.size+unknownDroppedUnnamed;
  const result={ok:true,store:storeName,readOnly:true,total:items.length,unreadChats,unknownUnread,items,pages,truncated,shapeUnknown,cursor:"",...(fallback?{unreadOnlyFallback:true}:{}),generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(chatsCache)){
      if(now-chatsCache[k].at>=CHATS_CACHE_TTL_MS)delete chatsCache[k];
    }
    if(!chatsCache[key]){
      const keys=Object.keys(chatsCache);
      if(keys.length>=64)delete chatsCache[keys[0]];
    }
    chatsCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    chatsInflight[key]=run;
    run.finally(()=>{if(chatsInflight[key]===run)delete chatsInflight[key];});
  }
  return run;
}

const CHAT_HISTORY_MAX_CONC=4;
let chatHistoryInFlightCount=0;
const chatHistoryWaiters=[];
function acquireChatHistorySlot(){
  if(chatHistoryInFlightCount<CHAT_HISTORY_MAX_CONC){
    chatHistoryInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>chatHistoryWaiters.push(resolve));
}
function releaseChatHistorySlot(){
  if(chatHistoryWaiters.length){
    const next=chatHistoryWaiters.shift();
    next();
    return;
  }
  if(chatHistoryInFlightCount>0)chatHistoryInFlightCount--;
}

async function fetchChatHistory(storeName,chatId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  if(typeof chatId!=="string")return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 须为字符串"};
  const id=safe(chatId,200);if(!id)return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 不能为空"};
  if(/[\/\\?#]|\.\./.test(id))return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 含非法字符"};
  const name=storeName,snap=optsSnap(opts,["limit","fetchFn","configOverride"]);
  if(snap.bad)return optsBad("客服历史",snap.bad,{store:name,chatId:id});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("客服历史","limit",{store:name,chatId:id});
  await acquireChatHistorySlot();
  let r;
  try{
    r=await lotmiRequest(name,"/v3/chat/history",
      {chat_id:id,limit:clampLimit(limV,50),direction:"BACKWARD"},
      snap.v.fetchFn,snap.v.configOverride);
  }finally{
    releaseChatHistorySlot();
  }
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:name,chatId:id};
  return{ok:true,store:name,chatId:id,readOnly:true,...normalizeChatHistory(r.data)}}
/* 全量拉取客服会话历史：/v3/chat/history 按 from_message_id 游标向后翻页合并（每页最多 100），
   按 messageId 去重；防死循环（空页、游标无进展/重复或达到页数上限即停并标 truncated），
   任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllChatHistory(storeName,chatId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  if(typeof chatId!=="string")return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 须为字符串"};
  const id=safe(chatId,200);if(!id)return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 不能为空"};
  if(/[\/\\?#]|\.\./.test(id))return{ok:false,status:400,code:"invalid_chat_id",message:"chatId 含非法字符"};
  const snap=optsSnap(opts,["limit","maxPages","fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("客服历史",snap.bad,{store:storeName,chatId:id,pages:0,total:0});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("客服历史","limit",{store:storeName,chatId:id,pages:0,total:0});
  const maxPagesN=optsNum(snap.v.maxPages);
  if(maxPagesN===UNREADABLE)return optsBad("客服历史","maxPages",{store:storeName,chatId:id,pages:0,total:0});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("客服历史","now",{store:storeName,chatId:id,pages:0,total:0});
  const limit=clampLimit(limV,100);
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(storeName+":"+id.length+":"+id+":"+limit+":"+maxPages+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=chatHistoryCache[key];
    if(entry&&now-entry.at<CHAT_HISTORY_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(chatHistoryInflight[key])return chatHistoryInflight[key];
  }
  const run=(async()=>{
  let fromMessageId=null,pages=0,truncated=false,shapeUnknown=false;
  const seenCursors=new Set(),seenIds=new Set(),items=[];
  while(pages<maxPages){
    const body={chat_id:id,limit,direction:"BACKWARD"};
    if(fromMessageId!=null)body.from_message_id=fromMessageId;
    await acquireChatHistorySlot();
    let r;
    try{
      r=await lotmiRequest(storeName,"/v3/chat/history",body,snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseChatHistorySlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,store:storeName,chatId:id,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizeChatHistory(r.data);
    if(n.shapeUnknown||n.inputUnreadable){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      if(x.messageId!=null){const key=String(x.messageId);if(seenIds.has(key))continue;seenIds.add(key);}
      items.push(x);}
    if(!n.hasNext)break;
    if(n.items.length===0){truncated=true;break;}
    let nextCursor=null;
    for(let i=n.items.length-1;i>=0;i--){
      if(n.items[i].messageId!=null&&String(n.items[i].messageId)!==""){nextCursor=n.items[i].messageId;break;}}
    if(nextCursor==null){truncated=true;break;}
    const cursorKey=String(nextCursor);
    if((fromMessageId!=null&&cursorKey===String(fromMessageId))||seenCursors.has(cursorKey)){truncated=true;break;}
    seenCursors.add(cursorKey);
    fromMessageId=nextCursor;
    if(pages>=maxPages){truncated=true;break;}
  }
  const total=shapeUnknown&&items.length===0?null:items.length;
  const result={ok:true,store:storeName,chatId:id,readOnly:true,total,items,pages,truncated,shapeUnknown,hasNext:truncated,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(chatHistoryCache)){
      if(now-chatHistoryCache[k].at>=CHAT_HISTORY_CACHE_TTL_MS)delete chatHistoryCache[k];
    }
    if(!chatHistoryCache[key]){
      const keys=Object.keys(chatHistoryCache);
      if(keys.length>=64)delete chatHistoryCache[keys[0]];
    }
    chatHistoryCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    chatHistoryInflight[key]=run;
    run.finally(()=>{if(chatHistoryInflight[key]===run)delete chatHistoryInflight[key];});
  }
  return run;
}
/* 买家议价只读：POST /v2/actions/discounts-task/list（v1 已弃用）。
   只看申请，不同意/不拒绝；审批须口头确认后单独走写接口。 */
function safeMoneyText(v){
  if(v==null||typeof v==="boolean"||Array.isArray(v))return null;
  const raw=typeof v==="object"?v.amount:v;
  if(typeof raw==="boolean"||Array.isArray(raw)||(raw!=null&&typeof raw==="object"))return null;
  if(typeof raw==="number")return Number.isFinite(raw)&&raw>=0&&raw<1e9?String(raw):null;
  if(typeof raw!=="string")return null;
  const t=raw.trim();
  return /^\d+(\.\d+)?$/.test(t)&&Number(t)<1e9?t:null}
/* 单页上限 100（全量拉取由 fetchAllDiscountTasks 按 last_id 逐页合并，单页 limit≤100 时 slice 不截断）。 */
function normalizeDiscountTasks_raw(data){
  const _st={bad:false};
  const _taskArr=normArr({id:null,task_id:null,status:null,product_id:null,sku:null,offer_id:null,name:null,product_name:null,price:normMoney,requested_price:normMoney,discount_price:normMoney,quantity:null,requested_quantity:null,currency_code:null,created_at:null,expired_at:null,expires_at:null},100,"raw");
  let list=null;
  if(Array.isArray(data)){
    list=_taskArr(data,_st);
  }else{
    data=normData(data,{result:normWrap({tasks:_taskArr,items:_taskArr,last_id:null,lastId:null}),tasks:_taskArr,items:_taskArr,data:_taskArr,last_id:null,lastId:null},_st);
    const resObj=data&&data.result&&typeof data.result==="object"&&!Array.isArray(data.result)?data.result:null;
    const topObj=data&&typeof data==="object"&&!Array.isArray(data)?data:null;
    if(resObj&&Array.isArray(resObj.tasks))list=resObj.tasks;
    else if(resObj&&Array.isArray(resObj.items))list=resObj.items;
    else if(topObj&&Array.isArray(topObj.result))list=_taskArr(topObj.result,_st);
    else if(topObj&&Array.isArray(topObj.tasks))list=topObj.tasks;
    else if(topObj&&Array.isArray(topObj.items))list=topObj.items;
    else if(topObj&&Array.isArray(topObj.data))list=topObj.data;
  }
  if(!Array.isArray(list)){
    return normFinish({total:null,items:[],lastId:"",hasNext:false,truncated:true,shapeUnknown:true},_st);
  }
  let hasBadEntry=false;
  const items=[];
  for(const x of list.slice(0,100)){
    if(!x||typeof x!=="object"||Array.isArray(x)){hasBadEntry=true;continue;}
    const row=x;
    const dt=(v,future)=>strictOrigUpdatedAt(v,future?FUTURE_DATE_MAX_MS:300000)||null;
    items.push({taskId:msgId(row.id)??msgId(row.task_id),status:(v=>typeof v==="string"&&["NEW","SEEN","APPROVED","PARTLY_APPROVED","DECLINED","AUTO_DECLINED"].includes(v.trim().toUpperCase())?v.trim().toUpperCase():"")(row.status),
      productId:posSafeInt(row.product_id),sku:posSafeInt(row.sku),offerId:(v=>typeof v==="string"&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$/.test(v.trim())?v.trim():"")(row.offer_id),
      name:(v=>typeof v==="string"?safe(v,200):"")(row.name)||(v=>typeof v==="string"?safe(v,200):"")(row.product_name),
      price:safeMoneyText(row.price),requestedPrice:safeMoneyText(row.requested_price)??safeMoneyText(row.discount_price),
      quantity:posSafeInt(row.quantity)??posSafeInt(row.requested_quantity),
      currency:(cc=>cc(row.currency_code)||cc(row.price&&typeof row.price==="object"&&!Array.isArray(row.price)?row.price.currency:""))(v=>typeof v==="string"&&/^[A-Za-z]{3}$/.test(v.trim())?v.trim().toUpperCase():""),
      createdAt:dt(row.created_at),
      expiresAt:dt(row.expired_at,true)??dt(row.expires_at,true)});
  }
  const allInvalid=list.length>0&&items.length===0;
  const shapeUnknown=Boolean(hasBadEntry||allInvalid||_st.bad);
  const parseLastId=v=>{
    if(v===undefined||v===null||v===0)return{provided:false,valid:true,val:""};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s||s==="0")return{provided:false,valid:true,val:""};
      return s.length<=200&&/^\d+$/.test(s)&&Number(s)>0?{provided:true,valid:true,val:s}:{provided:true,valid:false,val:""};
    }
    if(typeof v==="number"&&Number.isSafeInteger(v)&&v>0)return{provided:true,valid:true,val:String(v)};
    return{provided:true,valid:false,val:""};
  };
  const resObj=data&&data.result&&typeof data.result==="object"&&!Array.isArray(data.result)?data.result:null;
  const topObj=data&&typeof data==="object"&&!Array.isArray(data)?data:null;
  const lids=[resObj?resObj.last_id:undefined,resObj?resObj.lastId:undefined,topObj?topObj.last_id:undefined,topObj?topObj.lastId:undefined].map(parseLastId);
  let lastId="",lastIdUnknown=false;
  if(lids.some(x=>!x.valid)){
    lastIdUnknown=true;
  }else{
    const prov=lids.filter(x=>x.provided);
    if(prov.length>0){
      if(prov.every(x=>x.val===prov[0].val))lastId=prov[0].val;
      else lastIdUnknown=true;
    }
  }
  const lt=items.length>0?items[items.length-1].taskId:null;
  if(!lastIdUnknown&&!lastId&&lt!=null&&String(lt)!=="0"){
    lastId=String(lt);
  }
  const total=allInvalid?null:(hasBadEntry?items.length:list.length);
  const truncated=list.length>100||lastIdUnknown||(items.length===0&&Boolean(lastId))||shapeUnknown;
  return normFinish({total,items,lastId,hasNext:Boolean(lastId&&items.length>0),truncated,shapeUnknown},_st)}
async function fetchDiscountTasks(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const name=storeName,snap=optsSnap(opts,["status","limit","lastId","fetchFn","configOverride"]);
  if(snap.bad)return optsBad("议价申请",snap.bad,{store:name});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("议价申请","limit",{store:name});
  const status=["NEW","SEEN","APPROVED","PARTLY_APPROVED","DECLINED","AUTO_DECLINED"]
    .includes(snap.v.status)?snap.v.status:"NEW";
  const body={status,limit:clampLimit(limV,50)};
  if(snap.v.lastId)body.last_id=safe(snap.v.lastId,200);
  await acquirePromotionsDiscountSlot();
  let r;
  try{
    r=await lotmiRequest(name,"/v2/actions/discounts-task/list",body,snap.v.fetchFn,snap.v.configOverride);
  }finally{
    releasePromotionsDiscountSlot();
  }
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,store:name};
  return{ok:true,store:name,status,readOnly:true,...normalizeDiscountTasks(r.data)}}
/* 全量拉取买家议价申请：/v2/actions/discounts-task/list 按 last_id 翻页合并（每页最多 100），
   按 taskId 去重；防死循环（空/重复 last_id、空页或达到页数上限即停并标 truncated），
   任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllDiscountTasks(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const snap=optsSnap(opts,["status","limit","maxPages","fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("议价申请",snap.bad,{store:storeName,pages:0,total:0});
  const limV=optsLim(snap.v.limit);if(limV===UNREADABLE)return optsBad("议价申请","limit",{store:storeName,pages:0,total:0});
  const maxPagesN=optsNum(snap.v.maxPages);
  if(maxPagesN===UNREADABLE)return optsBad("议价申请","maxPages",{store:storeName,pages:0,total:0});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("议价申请","now",{store:storeName,pages:0,total:0});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const status=["NEW","SEEN","APPROVED","PARTLY_APPROVED","DECLINED","AUTO_DECLINED"]
    .includes(snap.v.status)?snap.v.status:"NEW";
  const limit=clampLimit(limV,100);
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(storeName+":"+status+":"+limit+":"+maxPages+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=discountTasksCache[key];
    if(entry&&now-entry.at<DISCOUNT_TASKS_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(discountTasksInflight[key])return discountTasksInflight[key];
  }
  const run=(async()=>{
  let lastId="",pages=0,truncated=false,shapeUnknown=false;
  const seenLastIds=new Set(),seenIds=new Set(),items=[];
  while(pages<maxPages){
    const body={status,limit};
    if(lastId)body.last_id=lastId;
    await acquirePromotionsDiscountSlot();
    let r;
    try{
      r=await lotmiRequest(storeName,"/v2/actions/discounts-task/list",body,snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releasePromotionsDiscountSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,store:storeName,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const n=normalizeDiscountTasks(r.data);
    if(n.shapeUnknown||n.inputUnreadable){shapeUnknown=true;truncated=true;}
    if(n.truncated)truncated=true;
    for(const x of n.items){
      if(x.taskId!=null){const key=String(x.taskId);if(seenIds.has(key))continue;seenIds.add(key);}
      items.push(x);}
    const nextLastId=n.lastId||"";
    if(!nextLastId||n.items.length===0||n.items.length<limit)break;
    if(nextLastId===lastId||seenLastIds.has(nextLastId)){truncated=true;break;}
    seenLastIds.add(nextLastId);
    lastId=nextLastId;
    if(pages>=maxPages){truncated=true;break;}
  }
  const total=shapeUnknown&&items.length===0?null:items.length;
  const result={ok:true,store:storeName,status,readOnly:true,total,items,pages,truncated,shapeUnknown,hasNext:truncated,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(discountTasksCache)){
      if(now-discountTasksCache[k].at>=DISCOUNT_TASKS_CACHE_TTL_MS)delete discountTasksCache[k];
    }
    if(!discountTasksCache[key]){
      const keys=Object.keys(discountTasksCache);
      if(keys.length>=64)delete discountTasksCache[keys[0]];
    }
    discountTasksCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    discountTasksInflight[key]=run;
    run.finally(()=>{if(discountTasksInflight[key]===run)delete discountTasksInflight[key]});
  }
  return run;
}
/* 每日利润日报：财务应计 /v1/finance/accrual/by-day 按天汇总（一次一天、last_id 分页）。
   口径明示：这是平台应计净额（收入-佣金-物流-服务费等），不含采购成本，
   不是最终纯利润；采购成本在平台外，须另行扣减，绝不冒充。 */
function moneyNum(v){
  if(typeof v==="bigint")return v>-1000000000n&&v<1000000000n?Number(v):null;
  if(typeof v==="number")return Number.isFinite(v)&&Math.abs(v)<1e9?v:null;
  if(typeof v==="string"){const t=v.trim();
    if(!/^-?\d+(\.\d+)?$/.test(t))return null;
    const n=Number(t);return Number.isFinite(n)&&Math.abs(n)<1e9?n:null}
  return null}
function moneyAmount(v){
  if(v===null||v===undefined||typeof v==="boolean")return null;
  if(typeof v==="object"){
    let isArr;try{isArr=Array.isArray(v)}catch(_e){return null}
    if(isArr)return null;
    const raw=safeGet(v,"amount");
    if(raw===UNREADABLE)return null;
    return moneyNum(raw)}
  return moneyNum(v)}
function moneyCurrency(v){
  if(!v||typeof v!=="object")return"";
  let isArr;try{isArr=Array.isArray(v)}catch(_e){return""}
  if(isArr)return"";
  const cur=safeGet(v,"currency");
  if(cur===UNREADABLE||typeof cur!=="string")return"";
  const s=cur.trim().toUpperCase();
  return /^[A-Z]{3}$/.test(s)?s:""}
function accrualServices(acc){
  let accIsArr;try{accIsArr=Array.isArray(acc)}catch(_e){return[]}
  if(!acc||typeof acc!=="object"||accIsArr)return[];
  const out=[];
  const objField=(o,k)=>{let v;try{v=o?o[k]:undefined}catch(_e){return null}
    if(!v||typeof v!=="object")return null;
    try{if(Array.isArray(v))return null}catch(_e){return null}return v};
  const arrField=(o,k)=>{let v;try{v=o?o[k]:undefined}catch(_e){return[]}
    try{return Array.isArray(v)?v:[]}catch(_e){return[]}};
  const pushSvc=sv=>{try{if(sv&&typeof sv==="object"&&!Array.isArray(sv))out.push(sv)}catch(_e){}};
  const posting=objField(acc,"posting");
  for(const pr of safeArrayItems(arrField(posting,"products"))){
    const delivery=objField(pr,"delivery");
    for(const sv of safeArrayItems(arrField(delivery,"services")))pushSvc(sv);}
  const itemFees=objField(acc,"item_fees");
  for(const e of safeArrayItems(arrField(itemFees,"fees"))){
    for(const f of safeArrayItems(arrField(e,"fees")))pushSvc(f);}
  return out;}
function normalizeAccrualDay(date,accruals,typeNames){
  if(typeof date!=="string"||!date)return{date:"",accruals:0,unknownAmounts:0,byCurrency:{}};
  const byCurrency={};let list;try{list=Array.isArray(accruals)?accruals:[]}catch(_e){list=[]}
  let validCount=0,unknownAmounts=0;
  const bucket=cur=>byCurrency[cur]||(byCurrency[cur]={currency:cur,income:0,expenses:0,net:0,
    count:0,byCategory:{},byService:{},returns:0});
  for(const acc of safeArrayItems(list)){
    let accIsArr;try{accIsArr=Array.isArray(acc)}catch(_e){validCount++;unknownAmounts++;continue}
    if(!acc||typeof acc!=="object"||accIsArr){validCount++;unknownAmounts++;continue}
    let totalAmt;try{totalAmt=acc.total_amount}catch(_e){validCount++;unknownAmounts++;continue}
    validCount++;
    const amt=moneyAmount(totalAmt);
    if(amt===null){unknownAmounts++;continue}
    const cur=moneyCurrency(totalAmt);
    if(!cur){unknownAmounts++;continue}
    const b=bucket(cur);
    b.count++;b.net=Math.round((b.net+amt)*100)/100;
    if(amt>=0)b.income=Math.round((b.income+amt)*100)/100;
    else b.expenses=Math.round((b.expenses+amt)*100)/100;
    let rawCat;try{rawCat=acc.accrued_category}catch(_e){rawCat=undefined}
    const cat=(typeof rawCat==="string"&&safe(rawCat,64))||"UNKNOWN";
    b.byCategory[cat]=Math.round(((b.byCategory[cat]||0)+amt)*100)/100;
    for(const sv of accrualServices(acc)){
      let tid,accrued;try{tid=sv.type_id}catch(_e){continue}
      if(!Number.isInteger(tid))continue;
      try{accrued=sv.accrued}catch(_e){continue}
      const sa=moneyAmount(accrued);
      if(sa===null){unknownAmounts++;continue}
      const sc=moneyCurrency(accrued);
      if(!sc||sc!==cur){unknownAmounts++;continue}
      let tn;try{tn=typeNames?typeNames[tid]:undefined}catch(_e){tn=undefined}
      const label=(typeof tn==="string"&&tn)||typeof tn==="number"||typeof tn==="boolean"
        ?tid+" — "+tn:String(tid);
      b.byService[label]=Math.round(((b.byService[label]||0)+sa)*100)/100;
      if(tid===45||tid===59)b.returns=Math.round((b.returns+sa)*100)/100;}}
  return{date,accruals:validCount,unknownAmounts,byCurrency:Object.values(byCurrency)}}
async function fetchAccrualTypes(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("应计类型",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("应计类型","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?[storeName].concat(scope?[scope]:[]).join(":"):"";
  if(useCache){
    const entry=accrualTypesCache[key];
    if(entry&&now-entry.at<ACCRUAL_TYPES_CACHE_TTL_MS){
      return{ok:true,status:200,store:storeName,cached:true,generatedAt:entry.generatedAt,typeNames:{...entry.typeNames},shapeUnknown:false};
    }
    if(accrualTypesInflight[key]){
      return accrualTypesInflight[key].then(res=>res&&res.typeNames?{...res,typeNames:{...res.typeNames}}:res);
    }
  }
  const run=(async()=>{
    let tr;
    await acquireMarketAccrualOnlineSlot();
    try{
      tr=await lotmiRequest(storeName,"/v1/finance/accrual/types",{},snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseMarketAccrualOnlineSlot();
    }
    const generatedAt=new Date(now).toISOString();
    if(!tr.ok){
      return{ok:false,status:tr.status,store:storeName,cached:false,generatedAt,
        code:tr.code,message:tr.message,
        ...(tr.upstreamMessage!==undefined?{upstreamMessage:tr.upstreamMessage}:{}),
        ...(tr.upstreamCode!==undefined?{upstreamCode:tr.upstreamCode}:{}),
        ...(tr.diag!==undefined?{diag:tr.diag}:{}),
        typeNames:{},shapeUnknown:true};
    }
    const typeNames={};
    let shapeUnknown=false;
    let typeList=null;
    try{
      const td=tr.data;
      if(td&&typeof td==="object"){
        if(td.accrual_types!==undefined){if(Array.isArray(td.accrual_types))typeList=td.accrual_types;}
        else if(Array.isArray(td)){typeList=td;}
        else if(td.result!==undefined){
          if(td.result&&typeof td.result==="object"){
            if(Array.isArray(td.result))typeList=td.result;
            else if(td.result.accrual_types!==undefined){if(Array.isArray(td.result.accrual_types))typeList=td.result.accrual_types;}
            else if(td.result.items!==undefined){if(Array.isArray(td.result.items))typeList=td.result.items;}
            else if(td.items!==undefined&&Array.isArray(td.items))typeList=td.items;
          }
        }else if(td.items!==undefined&&Array.isArray(td.items))typeList=td.items;
      }
      if(!Array.isArray(typeList)){shapeUnknown=true;}
      else{
        for(const e of typeList){
          try{
            if(!e||typeof e!=="object"||Array.isArray(e)){shapeUnknown=true;continue;}
            if(!Number.isInteger(e.id)){shapeUnknown=true;continue;}
            const descLabel=typeof e.description==="string"?safe(e.description,120):"";
            const label=descLabel||(typeof e.name==="string"?safe(e.name,120):"");
            if(!label){shapeUnknown=true;continue;}
            if(Object.prototype.hasOwnProperty.call(typeNames,e.id)){
              if(typeNames[e.id]!==label)shapeUnknown=true;
            }else{
              typeNames[e.id]=label;
            }
          }catch(_e){shapeUnknown=true;}
        }
      }
    }catch(_e){shapeUnknown=true;}
    if(!shapeUnknown&&useCache){
      for(const k of Object.keys(accrualTypesCache)){
        if(now-accrualTypesCache[k].at>=ACCRUAL_TYPES_CACHE_TTL_MS)delete accrualTypesCache[k];
      }
      if(!accrualTypesCache[key]){
        const keys=Object.keys(accrualTypesCache);
        if(keys.length>=64)delete accrualTypesCache[keys[0]];
      }
      accrualTypesCache[key]={at:now,generatedAt,typeNames:{...typeNames}};
    }
    return{ok:true,status:tr.status||200,store:storeName,cached:false,generatedAt,typeNames:{...typeNames},shapeUnknown};
  })();
  if(useCache){
    accrualTypesInflight[key]=run;
    run.finally(()=>{if(accrualTypesInflight[key]===run)delete accrualTypesInflight[key];});
  }
  return run;
}
async function fetchDailyProfit(storeName,days,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 须为 old 或 new"};
  const name=storeName,snap=optsSnap(opts,["now","fetchFn","configOverride","useCache","cacheScope"]);
  if(snap.bad)return optsBad("利润日报",snap.bad,{store:name});
  const nowN=optsNum(snap.v.now);if(nowN===UNREADABLE)return optsBad("利润日报","now",{store:name});
  const rawDays=(days===null||days===undefined||days===""||typeof days==="boolean")?NaN:Number(days);
  const d=(!Number.isFinite(rawDays)||rawDays<=0)?7:Math.min(31,Math.max(1,Math.trunc(rawDays)));
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const today=zonedYmd(new Date(now),"Asia/Shanghai");
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+":"+d+":"+today+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=dailyProfitCache[key];
    if(entry&&now-entry.at<DAILY_PROFIT_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(dailyProfitInflight[key])return dailyProfitInflight[key];
  }
  const run=(async()=>{
  const dates=[];for(let i=d-1;i>=0;i--)dates.push(shiftYmd(today,-i));
  const typesPromise=fetchAccrualTypes(name,{fetchFn:snap.v.fetchFn,configOverride:snap.v.configOverride,useCache:snap.v.useCache,cacheScope:snap.v.cacheScope,now:snap.v.now}).catch(()=>({ok:false,shapeUnknown:true,typeNames:{}}));
  const parseLastId=v=>{
    if(v===undefined||v===null||v===0)return{provided:false,valid:true,val:""};
    if(typeof v==="string"){
      const s=v.trim();
      if(!s)return{provided:false,valid:true,val:""};
      return s.length<=200?{provided:true,valid:true,val:s}:{provided:true,valid:false,val:""};
    }
    if(typeof v==="number"&&Number.isSafeInteger(v)&&v>0)return{provided:true,valid:true,val:String(v)};
    return{provided:true,valid:false,val:""};
  };
  const dayItems=[],rows=[],errors=[],truncatedDates=[];
  let dayShapeUnknown=false;
  for(const date of dates){ // 顺序逐天，避免并发打爆上游限流
    const accruals=[],seenCursors=new Set();let lastId="",failed=null,dayTruncated=false;
    for(let page=0;page<50;page++){
      const body={date};if(lastId)body.last_id=lastId;
      let r;
      await acquireMarketAccrualOnlineSlot();
      try{
        r=await lotmiRequest(name,"/v1/finance/accrual/by-day",body,snap.v.fetchFn,snap.v.configOverride);
      }finally{
        releaseMarketAccrualOnlineSlot();
      }
      if(!r.ok){failed=r;break}
      let batch=null,nextLid=null,cursorConflict=false;
      try{
        const d=r.data;
        if(!d||typeof d!=="object"||Array.isArray(d)){dayTruncated=true;dayShapeUnknown=true;break;}
        if(d.accruals!==undefined){if(Array.isArray(d.accruals))batch=d.accruals;}
        else if(d.result!==undefined){
          if(d.result&&typeof d.result==="object"){
            if(Array.isArray(d.result))batch=d.result;
            else if(d.result.accruals!==undefined){if(Array.isArray(d.result.accruals))batch=d.result.accruals;}
            else if(d.result.items!==undefined){if(Array.isArray(d.result.items))batch=d.result.items;}
            else if(d.items!==undefined&&Array.isArray(d.items))batch=d.items;
          }
        }else if(d.items!==undefined&&Array.isArray(d.items))batch=d.items;
        if(!Array.isArray(batch)){dayTruncated=true;dayShapeUnknown=true;break;}
        const topLid=parseLastId(d.last_id);
        const resLid=(d.result&&typeof d.result==="object"&&!Array.isArray(d.result))?parseLastId(d.result.last_id):{provided:false,valid:true,val:""};
        if(topLid.provided&&resLid.provided&&topLid.valid&&resLid.valid&&topLid.val!==resLid.val)cursorConflict=true;
        nextLid=!topLid.valid?topLid:(!resLid.valid?resLid:(topLid.provided?topLid:resLid));
      }catch(_e){dayTruncated=true;dayShapeUnknown=true;break;}
      const next=nextLid.valid?nextLid.val:"";
      if(next&&next===lastId){dayTruncated=true;break;} // 游标无进展：本页为重复页，丢弃防金额重复累计
      accruals.push(...batch);
      if(cursorConflict||!nextLid.valid){dayTruncated=true;break;}
      if(!nextLid.provided)break;
      if(!batch.length){dayTruncated=true;break;}
      if(seenCursors.has(next)){dayTruncated=true;break;}
      seenCursors.add(next);
      lastId=next;
      if(page===49)dayTruncated=true;}
    if(failed){const safeMsg=safe(String(failed.message||"").replace(/(Bearer\s+|Api-Key[:\s=]+|Client-Id[:\s=]+|token[:\s=]+)[^\s,;]+/gi,"$1***"),200);
      errors.push({date,status:failed.status,code:failed.code,message:safeMsg,
      retryAfterSeconds:failed.retryAfterSeconds||null});
      if(failed.status===429)break; // 限流即停，不硬冲剩余天数
      continue;}
    dayItems.push({date,accruals,dayTruncated});}
  const tr=await typesPromise;
  const typeNames=tr.typeNames||{};
  const typesShapeUnknown=!tr.ok||Boolean(tr.shapeUnknown);
  for(const item of dayItems){
    const row=normalizeAccrualDay(item.date,item.accruals,typeNames);
    row.truncated=item.dayTruncated||row.unknownAmounts>0;
    if(row.truncated)truncatedDates.push(item.date);
    rows.push(row);}
  const totals={};
  for(const row of rows)for(const b of row.byCurrency){
    const t=totals[b.currency]||(totals[b.currency]={currency:b.currency,income:0,expenses:0,net:0,count:0,returns:0});
    t.income=Math.round((t.income+b.income)*100)/100;
    t.expenses=Math.round((t.expenses+b.expenses)*100)/100;
    t.net=Math.round((t.net+b.net)*100)/100;t.count+=b.count;
    t.returns=Math.round((t.returns+b.returns)*100)/100;}
  const shapeUnknown=typesShapeUnknown||dayShapeUnknown;
  const truncated=truncatedDates.length>0||shapeUnknown;
  const result={ok:errors.length===0||rows.length>0,store:name,days:d,readOnly:true,
    source:"/v1/finance/accrual/by-day",timezone:"Asia/Shanghai",
    profitNote:"平台应计净额（收入与平台费用），不含采购成本，不是最终纯利润",
    shapeUnknown,
    truncated,truncatedDates,
    rows,totals:Object.values(totals),errors,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&errors.length===0&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(dailyProfitCache)){
      if(now-dailyProfitCache[k].at>=DAILY_PROFIT_CACHE_TTL_MS)delete dailyProfitCache[k];
    }
    if(!dailyProfitCache[key]){
      const keys=Object.keys(dailyProfitCache);
      if(keys.length>=64)delete dailyProfitCache[keys[0]];
    }
    dailyProfitCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    dailyProfitInflight[key]=run;
    run.finally(()=>{if(dailyProfitInflight[key]===run)delete dailyProfitInflight[key]});
  }
  return run;}
/* 自动消息模板：只存模板+触发条件+变量预览。未接发送前绝不自动发买家消息；
   真发送须口头确认并走客服写接口（当前客服只读）。 */
const AUTO_MSG_TRIGGERS=["order_created","order_shipped","order_delivered","return_created","manual"];
const AUTO_MSG_VARS=["postingNumber","storeName","productName","offerId","deliveryDate"];
const AUTO_MSG_VAR_RE=/\{\{([^{}]*)\}\}/g;
function findUnpairedAutoMsgBrace(text){
  const stripped=text.replace(AUTO_MSG_VAR_RE,"");
  const idx=stripped.search(/\{\{|\}\}/);
  return idx===-1?"":stripped.slice(idx).trim().slice(0,40);
}
function cleanAutoMessageTemplate_raw(raw,prev){
  {let _ok=false;try{_ok=!!raw&&typeof raw==="object"&&!Array.isArray(raw)}catch(_e){return{error:"自动消息模板不可读"}}if(!_ok)return{error:"自动消息模板须为对象"}}
  const pi=resolvePrevAndId(raw,prev,"自动消息模板","msg_");if(pi.error)return pi;
  const pv=pi.pv;
  const nameR=resolveTextField(raw,pv,"name","自动消息模板",80,{rejectOverlong:true});if(nameR.error)return nameR;
  const name=nameR.t;
  if(!name)return{error:"自动消息模板须有名称"};
  const storeR=resolveTextField(raw,pv,"store","自动消息模板",10);if(storeR.error)return storeR;
  const store=storeR.fromPrev?(storeR.t||"all"):storeR.t.toLowerCase();
  if(!["old","new","all"].includes(store))return{error:"模板店铺须为 old/new/all"};
  const triggerR=resolveTextField(raw,pv,"trigger","自动消息模板",40);if(triggerR.error)return triggerR;
  const trigger=triggerR.fromPrev?(triggerR.t||"manual"):triggerR.t.toLowerCase();
  if(!AUTO_MSG_TRIGGERS.includes(trigger))return{error:"触发条件须为 "+AUTO_MSG_TRIGGERS.join("/")};
  const contentR=resolveTextField(raw,pv,"content","自动消息模板",2000,{rejectOverlong:true});if(contentR.error)return contentR;
  const content=contentR.t;
  if(!content)return{error:"模板内容不能为空（建议俄文）"};
  const bad=[...content.matchAll(AUTO_MSG_VAR_RE)].map(m=>m[1].trim()).filter(v=>!AUTO_MSG_VARS.includes(v));
  if(bad.length)return{error:"未知变量 {{"+bad[0]+"}}，可用："+AUTO_MSG_VARS.join("、")};
  if(findUnpairedAutoMsgBrace(content))return{error:"模板占位符未闭合或存在多余的 {{ / }}"};
  const _dl=resolveRawOrPrev(raw,pv,"delayMinutes","自动消息模板");if(_dl.error)return _dl;
  const rawDelay=_dl.v;
  let delayMinutes=0;
  if(rawDelay!==undefined){
    if(typeof rawDelay==="number")delayMinutes=rawDelay;
    else if(typeof rawDelay==="string"&&/^\d+$/.test(rawDelay.trim()))delayMinutes=Number(rawDelay.trim());
    else delayMinutes=NaN;
  }
  if(!Number.isInteger(delayMinutes)||delayMinutes<0||delayMinutes>10080)
    return{error:"延迟分钟须为 0-10080 整数"};
  const enabledR=resolveBoolField(raw,pv,"enabled","自动消息模板",false);if(enabledR.error)return enabledR;
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"自动消息模板",now);if(ca.error)return ca;
  return{template:{id:pi.id,name,store,trigger,
    content,delayMinutes,enabled:enabledR.v,
    sendPolicy:"preview_only",createdAt:ca.createdAt,updatedAt:now}}}
function renderAutoMessage(template,vars){
  const msg="仅预览，未发送；真发送须口头确认";
  let tplOk=false;try{tplOk=!!template&&typeof template==="object"&&!Array.isArray(template)}catch(_e){tplOk=false}
  let rawContent;if(tplOk){try{rawContent=template.content}catch(_e){tplOk=false}}
  if(!tplOk||typeof rawContent!=="string"||!rawContent.trim()){
    return{text:"",missing:[],invalidVars:[],truncatedVars:[],contentUnknown:true,sent:false,message:msg}}
  let varsIsArr;try{varsIsArr=Array.isArray(vars)}catch(_e){varsIsArr=true}
  const vmap=(vars&&typeof vars==="object"&&!varsIsArr)?vars:{};
  const missing=[],invalidVars=[],truncatedVars=[];
  const varCache=Object.create(null);
  const text=rawContent.replace(AUTO_MSG_VAR_RE,(m,rawKey)=>{
    const k=rawKey.trim();
    if(k in varCache){
      const c=varCache[k];
      if(c.missing){missing.push(k);if(c.invalid)invalidVars.push(k);return m}
      if(c.truncated)truncatedVars.push(k);
      return c.out}
    if(!AUTO_MSG_VARS.includes(k)){
      varCache[k]={missing:true,invalid:true};missing.push(k);invalidVars.push(k);return m}
    let v;try{v=vmap[k]}catch(_e){
      varCache[k]={missing:true,invalid:true};missing.push(k);invalidVars.push(k);return m}
    if(v==null){varCache[k]={missing:true,invalid:false};missing.push(k);return m}
    let vs,truncated=false;
    if(typeof v==="string"){
      const trimmed=v.trim();
      if(!trimmed){varCache[k]={missing:true,invalid:true};missing.push(k);invalidVars.push(k);return m}
      truncated=trimmed.length>300;
      vs=v}
    else if(typeof v==="number"&&Number.isFinite(v)){vs=String(v)}
    else{varCache[k]={missing:true,invalid:true};missing.push(k);invalidVars.push(k);return m}
    const out=safe(vs,300);
    if(truncated)truncatedVars.push(k);
    varCache[k]={missing:false,truncated,out};
    return out});
  const unpaired=findUnpairedAutoMsgBrace(rawContent);
  if(unpaired){missing.push(unpaired);invalidVars.push(unpaired)}
  return{text,missing:[...new Set(missing)],invalidVars:[...new Set(invalidVars)],
    truncatedVars:[...new Set(truncatedVars)],contentUnknown:false,sent:false,message:msg}}
/* OGL 组包入口：本地组包任务（订单号分组/仓库/状态），未核实 OGL 组包写接口前
   不冒充已提交物流；状态推进只改本地任务，提交须后续接口核实+口头确认。 */
function cleanOglPackTask_raw(raw,prev){
  {let _ok=false;try{_ok=!!raw&&typeof raw==="object"&&!Array.isArray(raw)}catch(_e){return{error:"组包任务不可读"}}if(!_ok)return{error:"组包任务须为对象"}}
  const pi=resolvePrevAndId(raw,prev,"组包任务","ogl_");if(pi.error)return pi;
  const pv=pi.pv;
  if(pi.hasPrev&&raw!==prev){
    const prevStatus=safeGet(pv,"status");
    if(prevStatus===UNREADABLE)return{error:"组包任务字段 status 不可读"};
    if(typeof prevStatus==="string"&&["done","cancelled"].includes(prevStatus.trim().toLowerCase()))
      return{error:"已完成或已取消的组包任务不可再编辑"};
  }
  const storeR=resolveTextField(raw,pv,"store","组包任务",10);if(storeR.error)return storeR;
  const store=storeR.fromPrev?(storeR.t||"old"):storeR.t;
  if(!["old","new"].includes(store))return{error:"组包店铺须为 old/new"};
  const listR=resolveRawOrPrev(raw,pv,"postingNumbers","组包任务");if(listR.error)return listR;
  const rawList=listR.v;
  let isArray=false;
  try{isArray=Array.isArray(rawList)}catch(_e){return{error:"组包任务字段 postingNumbers 不可读"}}
  if(rawList!==undefined&&rawList!==null&&!isArray&&typeof rawList!=="string")
    return{error:"订单号须为数组或字符串"};
  let list;
  if(isArray){
    try{
      if(rawList.some(x=>typeof x!=="string"))
        return{error:"组包任务订单号 postingNumbers 元素须为字符串"};
      list=rawList.map(x=>safe(x,x.length+1)).filter(Boolean);
    }catch(_e){return{error:"组包任务字段 postingNumbers 不可读"}}
  }else{
    list=String(rawList||"").split(/[\s,，;；]+/).map(x=>safe(x,x.length+1)).filter(Boolean);
  }
  if(list.some(x=>x.length>80))return{error:"组包任务订单号 postingNumbers 单条最多 80 字符"};
  const postingNumbers=[...new Set(list)];
  if(!postingNumbers.length)return{error:"组包任务须至少一个订单号 postingNumber"};
  if(postingNumbers.length>100)return{error:"单组包任务最多 100 单"};
  const whIdR=resolveTextField(raw,pv,"warehouseId","组包任务",40,{rejectOverlong:true});if(whIdR.error)return whIdR;
  const warehouseId=whIdR.t;
  if(warehouseId&&!/^\d+$/.test(warehouseId))return{error:"仓库 ID 须为数字"};
  const statusR=resolveTextField(raw,pv,"status","组包任务",20);if(statusR.error)return statusR;
  const status=statusR.fromPrev?(statusR.t||"draft"):statusR.t;
  if(!["draft","ready","done","cancelled"].includes(status))
    return{error:"组包状态须为 draft/ready/done/cancelled"};
  const whNameR=resolveTextField(raw,pv,"warehouseName","组包任务",120,{rejectOverlong:true});if(whNameR.error)return whNameR;
  const noteR=resolveTextField(raw,pv,"note","组包任务",500,{rejectOverlong:true});if(noteR.error)return noteR;
  const now=new Date().toISOString();
  const ca=resolveCreatedAt(pv,"组包任务",now);if(ca.error)return ca;
  return{task:{id:pi.id,store,postingNumbers,
    duplicatesRemoved:list.length-postingNumbers.length,
    warehouseId,warehouseName:whNameR.t,
    status,note:noteR.t,
    submitPolicy:"local_only",createdAt:ca.createdAt,updatedAt:now}}}
function oglPackEntryStatus(){return{ok:true,entry:"OGL组包",submitPolicy:"local_only",
  message:"本地组包任务入口已通；OGL 组包写接口未核实前不提交物流、不改订单状态"}}
/* 经营总览：聚合线上商品/近N天订单/退货/市场数据，单项失败只标该项，不整页挂。
   金额按币种分别合计，不混币种相加。 */
async function overviewSection(fn){try{return await fn()}catch(e){
  return{ok:false,message:safe(e&&e.message,200)||"加载失败"}}}
/* 线上商品全量只读分页拉取：按 last_id 翻页（每页最多 100），去重 productId/offerId，
   防死循环（空/重复 last_id 或达到页数上限即停并标 truncated），任一页失败返回 ok:false 不冒充全量。 */
async function fetchAllOnlineProducts(storeName,opts){
  const name=storeName==="new"?"new":"old";
  const snap=optsSnap(opts,["visibility","limit","maxPages","fetchFn","configOverride","enrich","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("线上商品",snap.bad,{pages:0,total:0});
  const limitN=optsNum(snap.v.limit);if(limitN===UNREADABLE)return optsBad("线上商品","limit",{pages:0,total:0});
  const maxPagesN=optsNum(snap.v.maxPages);if(maxPagesN===UNREADABLE)return optsBad("线上商品","maxPages",{pages:0,total:0});
  const nowN=optsNum(snap.v.now);if(nowN===UNREADABLE)return optsBad("线上商品","now",{pages:0,total:0});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const visibility=["ALL","VISIBLE","INVISIBLE","EMPTY_STOCK","ARCHIVED"].includes(snap.v.visibility)?snap.v.visibility:"ALL";
  const limit=Math.min(100,Math.max(1,Math.floor(limitN)||100));
  const maxPages=Math.min(50,Math.max(1,Math.floor(maxPagesN)||20));
  const enrich=snap.v.enrich===true;
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+":"+visibility+":"+limit+":"+maxPages+":"+enrich+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=onlineProductsCache[key];
    if(entry&&now-entry.at<ONLINE_PRODUCTS_CACHE_TTL_MS)return{...entry.data,cached:true};
    const inflight=onlineProductsInflight[key];
    if(inflight&&inflight.gen===onlineProductsCacheGen)return inflight.run;
  }
  const runGen=onlineProductsCacheGen;
  const run=(async()=>{
  let lastId="",pages=0,upstreamTotal=null,truncated=false,shapeUnknown=false;
  const seenLastIds=new Set(),seenKeys=new Set(),items=[];
  while(pages<maxPages){
    let r;
    await acquireMarketAccrualOnlineSlot();
    try{
      r=await lotmiRequest(name,"/v3/product/list",
        {filter:{visibility},last_id:lastId,limit},snap.v.fetchFn,snap.v.configOverride);
    }finally{
      releaseMarketAccrualOnlineSlot();
    }
    if(!r.ok)return{ok:false,status:r.status||502,code:r.code,message:r.message,pages,total:0,cached:false,generatedAt:new Date(now).toISOString()};
    pages+=1;
    const rawRes=(r.data&&typeof r.data.result==="object"&&!Array.isArray(r.data.result))?r.data.result:null;
    if(rawRes&&typeof rawRes.total==="number"&&Number.isFinite(rawRes.total)&&rawRes.total>=0){
      upstreamTotal=Math.floor(rawRes.total);}
    const n=normalizeOnlineProducts(r.data);
    const rawItemsCount=rawRes&&Array.isArray(rawRes.items)?rawRes.items.filter(x=>x&&typeof x==="object"&&!Array.isArray(x)).length:0;
    if(n.inputUnreadable||n.shapeUnknown){shapeUnknown=true;truncated=true;}
    if(n.truncated&&(rawItemsCount>n.items.length||upstreamTotal===null))truncated=true;
    for(const x of n.items){
      const key=x.productId!=null?"p:"+x.productId:(x.offerId?"o:"+x.offerId:null);
      if(key){if(seenKeys.has(key))continue;seenKeys.add(key);}
      items.push(x);}
    const nextLastId=n.lastId||"";
    if(!nextLastId||n.items.length===0)break;
    if(nextLastId===lastId||seenLastIds.has(nextLastId)){truncated=true;break;}
    seenLastIds.add(nextLastId);
    lastId=nextLastId;
    if(pages>=maxPages){truncated=true;break;}
  }
  if(upstreamTotal!==null&&items.length<upstreamTotal)truncated=true;
  const total=upstreamTotal!==null?upstreamTotal:((shapeUnknown&&items.length===0)?null:items.length);
  let enrichNote="";
  if(enrich&&items.length){
    /* 图名价补齐（真机修复）：批量 /v3/product/info/list 取名称/主图/价，每批≤100；
       失败只降级标注、不挂列表、不编造。价格口径人民币（currency_code 为空按人民币）。 */
    const byOffer=new Map(),byPid=new Map();
    for(const x of items){if(x.offerId)byOffer.set(x.offerId,x);if(x.productId!=null)byPid.set(x.productId,x)}
    const batches=[];
    for(let i=0;i<items.length;i+=100){
      const offerIds=items.slice(i,i+100).map(x=>x.offerId).filter(Boolean);
      if(!offerIds.length)continue;
      batches.push(offerIds);
    }
    const ENRICH_CONCURRENCY=4;
    const results=new Array(batches.length);
    let nextBatch=0;
    const runEnrichWorker=async()=>{
      while(nextBatch<batches.length){
        const idx=nextBatch++;
        try{
          await acquireMarketAccrualOnlineSlot();
          try{
            results[idx]=await lotmiRequest(name,"/v3/product/info/list",
              {offer_id:batches[idx],product_id:[],sku:[]},snap.v.fetchFn,snap.v.configOverride);
          }finally{
            releaseMarketAccrualOnlineSlot();
          }
        }catch(e){
          results[idx]={ok:false,message:(e&&e.message)||"上游错误"};
        }
      }
    };
    await Promise.all(Array.from({length:Math.min(ENRICH_CONCURRENCY,batches.length)},runEnrichWorker));
    for(const r of results){
      if(!r||!r.ok){enrichNote="图名价补齐失败："+upstreamErrorZh((r&&r.message)||"上游错误")+"（列表本身完整）";break}
      const list=(r.data&&Array.isArray(r.data.items))?r.data.items:[];
      for(const it of list){if(!it||typeof it!=="object")continue;
        const tgt=byOffer.get(it.offer_id)||byPid.get(it.id)||byPid.get(it.product_id);
        if(!tgt)continue;
        if(!tgt.name&&typeof it.name==="string")tgt.name=safe(it.name,300);
        const img=[it.primary_image,...(Array.isArray(it.images)?it.images:[])]
          .find(v=>typeof v==="string"&&/^https:\/\/[^\s"'<>]{1,2000}$/.test(v.trim()));
        if(!tgt.primaryImage&&img)tgt.primaryImage=img.trim();
        const pr=it.price&&typeof it.price==="object"?it.price.price:it.price;
        if(!tgt.price&&(typeof pr==="number"||typeof pr==="string")&&Number.isFinite(Number(pr))&&Number(pr)>0&&Number(pr)<1e9)tgt.price=String(pr);
        if(!tgt.currency&&typeof it.currency_code==="string")tgt.currency=safe(it.currency_code,16).toUpperCase();
      }
    }
  }
  const result={ok:true,total,items,pages,truncated,shapeUnknown,...(enrichNote?{enrichNote}:{}),generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown&&!enrichNote&&runGen===onlineProductsCacheGen){
    for(const k of Object.keys(onlineProductsCache)){
      if(now-onlineProductsCache[k].at>=ONLINE_PRODUCTS_CACHE_TTL_MS)delete onlineProductsCache[k];
    }
    if(!onlineProductsCache[key]){
      const keys=Object.keys(onlineProductsCache);
      if(keys.length>=64)delete onlineProductsCache[keys[0]];
    }
    onlineProductsCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    const inflightEntry={gen:runGen,run};
    onlineProductsInflight[key]=inflightEntry;
    run.finally(()=>{if(onlineProductsInflight[key]===inflightEntry)delete onlineProductsInflight[key];});
  }
  return run;
}
/* 组装 /api/v1/lotmi/products 全量分页响应：成功附兼容旧形状 data.result（items 为归一化字段），失败返回 ok:false 带 status/code/message/pages 不冒充全量 */
function formatLotmiProductsResponse(rawStore,r){
  if(rawStore&&typeof rawStore==="object"){try{Object.getPrototypeOf(rawStore)}catch(_e){rawStore=""}}
  const unreadable={status:502,body:{ok:false,store:rawStore,status:502,code:"unreadable_response",message:"上游响应不可读",pages:0}};
  if(!r||typeof r!=="object"){
    const status=(r&&r.status)||502;
    return{status,body:{ok:false,store:rawStore,status,code:r&&r.code,message:r&&r.message,pages:(r&&r.pages)||0}};
  }
  const readF=k=>{try{return r[k]}catch(_e){return UNREADABLE}};
  const ok=readF("ok");if(ok===UNREADABLE)return unreadable;
  if(!ok){
    const statusRaw=readF("status"),code=readF("code"),message=readF("message"),pagesRaw=readF("pages");
    if(statusRaw===UNREADABLE||code===UNREADABLE||message===UNREADABLE||pagesRaw===UNREADABLE)return unreadable;
    const status=statusRaw||502;
    return{status,body:{ok:false,store:rawStore,status,code,message,pages:pagesRaw||0}};
  }
  const total=readF("total"),items=readF("items"),pages=readF("pages"),truncated=readF("truncated");
  if(total===UNREADABLE||items===UNREADABLE||pages===UNREADABLE||truncated===UNREADABLE)return unreadable;
  return{status:200,body:{ok:true,store:rawStore,readOnly:true,total,items,pages,truncated,lastId:"",data:{result:{items,total,last_id:""}}}};
}
async function fetchOverview(storeName,days,opts){
  const name=storeName==="new"?"new":"old";
  const d=Math.min(30,Math.max(1,Number(days)||7));
  const lazy=optsLazy(opts,["visibility","limit","maxPages","dir","status","filter",
    "useCache","cacheScope","now","fetchFn","configOverride"]);
  const snap=optsSnap(opts,["visibility","limit","maxPages","dir","status","filter",
    "useCache","cacheScope","now","fetchFn"]);
  const nowN=snap.bad?UNREADABLE:optsNum(snap.v.now);
  const hasShape=!snap.bad&&["visibility","limit","maxPages","dir","status","filter"]
    .some(k=>snap.v[k]!==undefined);
  const useCache=!snap.bad&&nowN!==UNREADABLE&&!hasShape
    &&snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const now=(nowN!==UNREADABLE&&Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+":"+d+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=overviewCache[key];
    if(entry&&now-entry.at<OVERVIEW_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(overviewInflight[key])return overviewInflight[key];
  }
  const run=(async()=>{
    const to=new Date(),from=new Date(Date.now()-d*86400000);
    const [products,orders,returns,market]=await Promise.all([
      overviewSection(async()=>{const r=await fetchAllOnlineProducts(name,lazy);
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,truncated:true,shapeUnknown:false};
        return{ok:true,total:r.total,sampled:r.items.length,
          archivedSampled:r.items.filter(x=>x.archived).length,
          pages:r.pages,truncated:r.truncated,shapeUnknown:Boolean(r.shapeUnknown)}}),
      overviewSection(async()=>{const r=await fetchAllOrders(name,
        Object.assign(Object.create(lazy),{since:from.toISOString(),to:to.toISOString()}));
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,truncated:true,shapeUnknown:false};
        const byStatus=Object.create(null),amounts={};let unknownAmounts=0;
        for(const o of r.items){const rawSt=typeof o.status==="string"?o.status.trim().toLowerCase():"";const st=(rawSt==="canceled"?"cancelled":rawSt)||"unknown";byStatus[st]=(byStatus[st]||0)+1;
          if(st==="cancelled"||st==="returned")continue;
          for(const pr of o.products){
            if(pr.quantity===0)continue;
            const cur=typeof pr.currency==="string"?pr.currency.trim().toUpperCase():"";
            if(pr.quantity==null||pr.price==null||!/^[A-Z]{3}$/.test(cur)){unknownAmounts++;continue}
            amounts[cur]=Math.round(((amounts[cur]||0)+pr.price*pr.quantity)*100)/100}}
        return{ok:true,total:r.total,hasNext:r.hasNext,pages:r.pages,truncated:Boolean(r.truncated||unknownAmounts>0),shapeUnknown:Boolean(r.shapeUnknown),unknownAmounts,byStatus,amountsByCurrency:amounts}}),
      overviewSection(async()=>{const r=await fetchAllReturns(name,lazy);
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,truncated:true,shapeUnknown:false};
        return{ok:true,total:r.total,hasNext:r.hasNext,pages:r.pages,truncated:r.truncated,shapeUnknown:Boolean(r.shapeUnknown)}}),
      overviewSection(()=>fetchMarket(name,d,lazy))]);
    const failedSections=[["products",products],["orders",orders],["returns",returns],["market",market]]
      .filter(([,v])=>v.ok!==true).map(([k])=>k);
    const truncated=Boolean(failedSections.length>0||products.truncated||products.shapeUnknown||orders.truncated||orders.shapeUnknown||returns.truncated||returns.shapeUnknown||(market.ok&&(market.truncated||market.shapeUnknown)));
    const result={ok:true,store:name,days:d,readOnly:true,truncated,failedSections,generatedAt:new Date().toISOString(),
      products,orders,returns,
      market:market.ok?{ok:true,cached:Boolean(market.cached),totals:market.totals,
        truncated:Boolean(market.truncated),shapeUnknown:Boolean(market.shapeUnknown),
        metrics:market.metrics||["ordered_units","revenue","delivered_units"]}
        :{ok:false,code:market.code,message:market.message,truncated:true,shapeUnknown:false}};
    if(useCache&&failedSections.length===0){
      for(const k of Object.keys(overviewCache)){
        if(now-overviewCache[k].at>=OVERVIEW_CACHE_TTL_MS)delete overviewCache[k];
      }
      if(!overviewCache[key]){
        const keys=Object.keys(overviewCache);
        if(keys.length>=64)delete overviewCache[keys[0]];
      }
      overviewCache[key]={at:now,data:result};
    }
    return{...result,cached:false};
  })();
  if(useCache){
    overviewInflight[key]=run;
    run.finally(()=>{if(overviewInflight[key]===run)delete overviewInflight[key]});
  }
  return run;
}
/* 店铺健康：微光自算分（非平台官方），扣分项逐条列明，可复核。
   查授权/仓库/商品/逾期发货/退货/未读客服，单项失败扣分并标注。 */
async function fetchStoreHealth(storeName,opts){
  const name=storeName==="new"?"new":"old";
  const lazy=optsLazy(opts,["visibility","limit","maxPages","dir","status","filter",
    "chatStatus","fetchFn","configOverride"]);
  const authSnap=optsSnap(opts,["authorized"]);
  if(authSnap.bad)return optsBad("店铺健康",authSnap.bad,{store:name});
  let authorized=authSnap.v.authorized;
  if(authorized===undefined){const cfgSnap=optsSnap(lazy,["configOverride"]);
    if(cfgSnap.bad)return optsBad("店铺健康",cfgSnap.bad,{store:name});
    const cfg=cfgSnap.v.configOverride||await lotmiConfig(name);
    authorized=Boolean(cfg.configured)}
  else authorized=Boolean(authorized);
  const whSnap=optsSnap(lazy,["fetchFn","configOverride"]);
  if(whSnap.bad)return optsBad("店铺健康",whSnap.bad,{store:name});
  const snap=optsSnap(opts,["visibility","limit","maxPages","dir","status","filter",
    "chatStatus","useCache","cacheScope","now"]);
  const nowN=snap.bad?UNREADABLE:optsNum(snap.v.now);
  const hasShape=!snap.bad&&["visibility","limit","maxPages","dir","status","filter","chatStatus"]
    .some(k=>snap.v[k]!==undefined);
  const useCache=!snap.bad&&nowN!==UNREADABLE&&!hasShape
    &&snap.v.useCache!==false&&(!whSnap.v.fetchFn||snap.v.useCache===true);
  const now=(nowN!==UNREADABLE&&Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?(name+":"+(authorized?1:0)+(scope?":"+scope:"")):"";
  if(useCache){
    const entry=storeHealthCache[key];
    if(entry&&now-entry.at<STORE_HEALTH_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(storeHealthInflight[key])return storeHealthInflight[key];
  }
  const run=(async()=>{
    const risks=[];let score=100;
    const deduct=(pts,msg)=>{score-=pts;risks.push({points:pts,message:msg})};
    if(!authorized)deduct(60,"店铺未授权或密钥不可用");
    const [warehouses,products,orders,returns,chats]=await Promise.all([
      overviewSection(async()=>{const r=await fetchWarehouses(name,{
        fetchFn:whSnap.v.fetchFn,configOverride:whSnap.v.configOverride,
        useCache:snap.v.useCache,cacheScope:snap.v.cacheScope,now:snap.v.now});
        if(!r.ok)return{ok:false,code:r.code,message:r.message};
        const unk={ok:true,total:null,active:null,disabled:null,unknownStatus:0,items:[],truncated:true,unknown:true};
        let list=null;
        try{
          const d=r.data;
          if(d&&typeof d==="object"&&!Array.isArray(d)){
            const res=d.result;
            if(Array.isArray(res))list=res;
            else if(res&&typeof res==="object"&&!Array.isArray(res)){
              if(Array.isArray(res.warehouses))list=res.warehouses;
              else if(Array.isArray(res.items))list=res.items;
            }
            if(!list){
              if(Array.isArray(d.warehouses))list=d.warehouses;
              else if(Array.isArray(d.items))list=d.items;
            }
          }
        }catch(_e){return unk}
        if(!list)return unk;
        let dropped=false;const objs=[];
        for(const w of list){if(w&&typeof w==="object"&&!Array.isArray(w))objs.push(w);else dropped=true}
        let active=0,disabled=0,unknownStatus=0;const items=[];
        const rg=(o,k)=>{try{return o[k]}catch(_e){return undefined}};
        for(let i=0;i<objs.length;i++){
          const w=objs[i];
          const rawSt=rg(w,"status");
          const st=typeof rawSt==="string"?rawSt.trim().toLowerCase():"";
          if(st==="created")active++;
          else if(st)disabled++;
          else unknownStatus++;
          if(i<20){
            const rawId=rg(w,"warehouse_id");
            let wid=null;
            if(typeof rawId==="string"){const t=rawId.trim();if(t&&t.length<=200)wid=t}
            else if(typeof rawId==="number"&&Number.isSafeInteger(rawId)&&rawId>0)wid=rawId;
            items.push({warehouseId:wid,name:safe(rg(w,"name"),120),status:st});
          }
        }
        return{ok:true,total:objs.length,active,disabled,unknownStatus,items,
          truncated:dropped||unknownStatus>0||objs.length>20}}),
      overviewSection(async()=>{const r=await fetchAllOnlineProducts(name,lazy);
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,truncated:true,shapeUnknown:false};
        return{ok:true,total:r.total,sampled:r.items.length,
          archivedSampled:r.items.filter(x=>x.archived).length,
          noStockFlagSampled:r.items.filter(x=>!x.archived&&!x.hasFbsStocks&&!x.hasFboStocks).length,
          pages:r.pages,truncated:r.truncated,shapeUnknown:Boolean(r.shapeUnknown)}}),
      overviewSection(async()=>{const to=new Date(),from=new Date(Date.now()-30*86400000);
        const r=await fetchAllOrders(name,
          Object.assign(Object.create(lazy),{since:from.toISOString(),to:to.toISOString()}));
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,shapeUnknown:false};
        const orderNow=Date.now();
        const pending=r.items.filter(o=>/awaiting|in_process|posting/i.test(o.status));
        const overdue=pending.filter(o=>o.shipmentDate&&Date.parse(o.shipmentDate)<orderNow);
        return{ok:true,total:r.total,pending:pending.length,overdue:overdue.length,
          overduePostings:overdue.slice(0,20).map(o=>o.postingNumber),
          pages:r.pages,truncated:r.truncated,shapeUnknown:Boolean(r.shapeUnknown)}}),
      overviewSection(async()=>{const r=await fetchAllReturns(name,lazy);
        if(!r.ok)return{ok:false,code:r.code,message:r.message,pages:r.pages,truncated:true,shapeUnknown:false};
        return{ok:true,total:r.total,pages:r.pages,truncated:r.truncated,shapeUnknown:Boolean(r.shapeUnknown)}}),
      overviewSection(()=>fetchAllChats(name,Object.assign(Object.create(lazy),{unreadOnly:true})))]);
    const sections={warehouses,products,orders,returns,chats};
    for(const[k,v]of Object.entries(sections))
      if(!v.ok)deduct(10,({warehouses:"仓库",products:"线上商品",orders:"订单",returns:"退货",chats:"客服会话"}[k]||k)+" 查询失败："+upstreamErrorZh(v.message||v.code||"未知"));
    if(warehouses.ok&&warehouses.unknown)risks.push({points:0,message:"仓库列表形状未知，仓库统计可能不全（未额外扣分）"});
    else if(warehouses.ok){
      if(warehouses.unknownStatus>0)risks.push({points:0,message:"有 "+warehouses.unknownStatus+" 个仓库状态未知，仓库统计可能不全（未额外扣分）"});
      if(warehouses.active===0&&(warehouses.total===0||warehouses.unknownStatus===0))deduct(15,"无可用仓库（可用状态为 0）");
      if(warehouses.disabled>0)deduct(5,"有 "+warehouses.disabled+" 个仓库非可用状态");
    }
    if(products.ok&&products.shapeUnknown)risks.push({points:0,message:"商品列表形状未知，商品统计可能不全（未额外扣分）"});
    else if(products.ok){
      if(products.total===0)deduct(10,"线上商品为 0");
      if(products.truncated)risks.push({points:0,message:"商品分页被截断（已拉 "+products.pages+" 页），商品统计可能不全（未额外扣分）"});
    }
    if(orders.ok&&orders.overdue>0)deduct(Math.min(30,orders.overdue*10),
      "有 "+orders.overdue+" 单已过发货截止未发出");
    if(orders.ok&&orders.shapeUnknown)risks.push({points:0,message:"订单列表形状未知（已拉 "+orders.pages+" 页），总数与逾期统计可能不全（未额外扣分）"});
    else if(orders.ok&&orders.truncated)risks.push({points:0,message:"订单分页被截断（已拉 "+orders.pages+" 页），总数与逾期统计可能不全（未额外扣分）"});
    if(returns.ok&&returns.total>0)deduct(5,"有 "+returns.total+" 条退货记录待留意");
    if(returns.ok&&returns.shapeUnknown)risks.push({points:0,message:"退货列表形状未知（已拉 "+returns.pages+" 页），退货统计可能不全（未额外扣分）"});
    else if(returns.ok&&returns.truncated)risks.push({points:0,message:"退货分页被截断（已拉 "+returns.pages+" 页），退货统计可能不全（未额外扣分）"});
    if(chats.ok&&chats.unreadChats>0)deduct(5,"有 "+chats.unreadChats+" 个未读客服会话");
    if(chats.ok&&chats.shapeUnknown)risks.push({points:0,message:"客服会话列表形状未知（已拉 "+chats.pages+" 页），未读统计可能不全（未额外扣分）"});
    else if(chats.ok&&chats.truncated)risks.push({points:0,message:"客服会话分页被截断（已拉 "+chats.pages+" 页），未读统计可能不全（未额外扣分）"});
    const failedSections=["warehouses","products","orders","returns","chats"].filter(k=>sections[k].ok!==true);
    const truncated=Boolean(failedSections.length>0||(warehouses.ok&&(warehouses.truncated||warehouses.unknown))||(products.ok&&(products.truncated||products.shapeUnknown))||(orders.ok&&(orders.truncated||orders.shapeUnknown))||(returns.ok&&(returns.shapeUnknown||returns.truncated))||(chats.ok&&(chats.truncated||chats.shapeUnknown)));
    score=Math.max(0,score);
    const result={ok:true,store:name,readOnly:true,authorized,score,
      level:score>=90?"健康":score>=70?"留意":score>=40?"风险":"严重",
      scoreNote:"微光自算分（非平台官方），扣分项见 risks",
      truncated,failedSections,risks,sections,generatedAt:new Date().toISOString()};
    if(useCache&&failedSections.length===0){
      for(const k of Object.keys(storeHealthCache)){
        if(now-storeHealthCache[k].at>=STORE_HEALTH_CACHE_TTL_MS)delete storeHealthCache[k];
      }
      if(!storeHealthCache[key]){
        const keys=Object.keys(storeHealthCache);
        if(keys.length>=64)delete storeHealthCache[keys[0]];
      }
      storeHealthCache[key]={at:now,data:result};
    }
    return{...result,cached:false};
  })();
  if(useCache){
    storeHealthInflight[key]=run;
    run.finally(()=>{if(storeHealthInflight[key]===run)delete storeHealthInflight[key]});
  }
  return run;
}
function refreshListingDraft(cur,patch,hasDraft){
  /* 逐字段安全读（2026-12-23）：patch/cur throwing getter/撤销 Proxy 不抛错、不 spread；
     被采用字段不可读以哨兵对象进 cleanListingDraft 记专属 error，绝不产假 ready。 */
  const p=patch&&typeof patch==="object"?patch:{};
  const c=cur&&typeof cur==="object"?cur:{};
  const has=(o,k)=>{try{return Object.prototype.hasOwnProperty.call(o,k)}catch(_e){return true}};
  const get=(o,k)=>safeGet(o,k);
  const draftV=hasDraft?get(p,"listingDraft"):get(c,"listingDraft");
  const trigger=hasDraft||has(p,"pricing")||has(p,"assetLifecycle")||has(p,"specSelection");
  if(!trigger)return p;
  if(draftV!==UNREADABLE&&!draftV)return p;
  const ctx={};
  for(const k of["assetLifecycle","pricing","video","skus","specSelection","skuCount","specs"]){
    const pv=has(p,k)?get(p,k):undefined;
    const v=pv!==undefined?pv:get(c,k);
    if(v===UNREADABLE)Object.defineProperty(ctx,k,{enumerable:true,get(){throw new Error("unreadable")}});
    else if(v!==undefined)ctx[k]=v;
  }
  let raw=draftV;
  if(draftV===UNREADABLE){raw={};Object.defineProperty(raw,"store",{enumerable:true,get(){throw new Error("unreadable")}})}
  const cleaned=cleanListingDraft(raw,ctx);
  try{p.listingDraft=cleaned;if(safeGet(p,"listingDraft")===cleaned)return p}catch(_e){}
  try{Object.defineProperty(p,"listingDraft",{value:cleaned,writable:true,enumerable:true,configurable:true});
    if(safeGet(p,"listingDraft")===cleaned)return p}catch(_e){}
  const out={};let keys=[];try{keys=Reflect.ownKeys(p)}catch(_e){}
  for(const k of keys){if(typeof k!=="string"||k==="listingDraft")continue;
    try{const d=Object.getOwnPropertyDescriptor(p,k);if(d&&d.enumerable)out[k]=p[k]}catch(_e){}}
  out.listingDraft=cleaned;return out;
}
/* 上架草稿口头指令：用户口头选店/类目/仓库（如“口袋里的纽扣 类目<真实类目ID> <类目名> 仓库1020005039648100 广州捷达”），
   助手解析后经 PATCH listingInstruction 落库；不做勾选选择 UI。 */
function cleanInstructionText(text,emptyError){
  if(typeof text!=="string")return{error:emptyError};
  const raw=safe(text,text.length+1);
  if(!raw)return{error:emptyError};
  if(raw.length>10000)return{error:"口头指令过长（最多10000字），请精简后重试"};
  return{raw};
}
function parseListingInstruction(text){
  const cleaned=cleanInstructionText(text,"口头指令不能为空");
  if(cleaned.error)return{error:cleaned.error};
  const raw=cleaned.raw;
  const patch={};
  if(/口袋里的纽扣|Пуговка в кармашке|新店/.test(raw))patch.store="new";else if(/TimeLife Gear|老店/i.test(raw))patch.store="old";
  const nameAfter=(idx)=>{const rest=raw.slice(idx).replace(/^[\s:：,，、]+/,"");
    const m=rest.match(/^[^\s,，;；、]+/);if(!m)return"";
    let n=m[0].replace(/(类目|类型|仓库|口袋里的纽扣|Пуговка|TimeLife|新店|老店).*$/i,"").trim();
    return /^\d+$/.test(n)?"":safe(n,120)};
  let m=raw.match(/类目\s*(?:ID|id)?\s*[:：]?\s*(\d+)/);
  if(m){if(m[1].length>20)return{error:"类目ID过长（最多20位）"};patch.categoryId=m[1];const n=nameAfter(m.index+m[0].length);if(n)patch.categoryName=n}
  m=raw.match(/(?:类型|type)\s*(?:ID|id)?\s*[:：]?\s*(\d+)/i);
  if(m){if(m[1].length>20)return{error:"类型ID过长（最多20位）"};patch.typeId=m[1]}
  m=raw.match(/仓库\s*(?:ID|id)?\s*[:：]?\s*(\d+)/);
  if(m){if(m[1].length>20)return{error:"仓库ID过长（最多20位）"};patch.warehouseId=m[1];const n=nameAfter(m.index+m[0].length);if(n)patch.warehouseName=n}
  if(!Object.keys(patch).length)return{error:"未解析到店铺/类目/仓库，请按“口袋里的纽扣 类目ID 仓库ID”或“TimeLife Gear 类目ID 仓库ID”口头说明"};
  return{patch};
}
/* 规格筛选：不做手动勾选，用户口头指令（如“只上架藏青色和灰色的110、120、150尺码”）
   由助手解析后经 PATCH specInstruction 落库，上架阶段只取 selectedSkus 命中的组合。 */
const splitSpecParts=v=>{const s=typeof v==="string"?v:(typeof v==="number"&&Number.isFinite(v)?String(v):"");return s?s.split(/\s*\/\s*/).map(x=>safe(x,80)).filter(Boolean):[]};
/* 原商品排列：颜色一行、尺码一行。价格/库存/展开售罄等页面杂项不是规格值，一律过滤；
   轴名归一（颜色分类→颜色，适合身高/尺寸→尺码），尺码按数值升序，颜色保持原顺序。 */
const SPEC_JUNK=/^(?:[¥￥]\s*[\d.]+|[\d.]+\s*元|库存\s*\d+\s*件?|\d+\s*件|已售罄|售罄|展开.*|收起.*|颜色分类|颜色|尺码|尺寸|适合身高|身高|规格组合|规格|请选择.*|价格|库存|\.\.\.|…)$/;
const isSizeVal=v=>/^\d{2,3}(?:\.\d+)?\s*(?:cm|码)$/i.test(v)||/^\d{2,3}(?:\.\d+)?$/.test(v)||/^(?:XS|S|M|L|XL|XXL|XXXL|\d+XL)$/i.test(v);
const canonAxis=a=>{a=safe(a,40);if(/颜色/.test(a))return"颜色";if(/适合身高|身高|尺码|尺寸/.test(a))return"尺码";return a||"规格"};
function skuAxisValuesFrom(nameRaw,valueRaw){
  const names=splitSpecParts(nameRaw).map(canonAxis),values=splitSpecParts(valueRaw),out={};
  const put=(axis,v)=>{v=safe(v,80);if(!v||SPEC_JUNK.test(v))return;
    if(axis==="颜色"&&isSizeVal(v))axis="尺码";
    else if(axis==="尺码"&&!isSizeVal(v)&&/色$/.test(v))axis="颜色";
    if(!(axis in out))out[axis]=v};
  if(values.length===1&&/\s/.test(values[0])&&names.length<=1){
    values[0].split(/\s+/).forEach(t=>put(isSizeVal(t)?"尺码":(names[0]||"颜色"),t));
  }else values.forEach((v,i)=>put(names[i]||names[0]||(isSizeVal(v)?"尺码":"规格"),v));
  return out}
function skuAxisValues(sku){
  if(!sku||(typeof sku!=="object"&&typeof sku!=="function"))return{};
  const nameRaw=safeGet(sku,"specName"),valueRaw=safeGet(sku,"specValue");
  if(nameRaw===UNREADABLE||valueRaw===UNREADABLE)return{};
  return skuAxisValuesFrom(nameRaw,valueRaw)}
/* 规格快照（2026-12-23 Codex 做设计、Antigravity 互查）：被采用字段单读、未采用不读；
   skus/条目字段/specs 不可读或超限带 bad 状态 fail-closed，不与真实无规格混淆，
   不静默跳过坏条目产不完整轴（防误选规格上架）。合法归轴语义不变。 */
function specSnapshot(item){
  const empty={axes:{},order:[],bad:false,skus:null,skuVals:[]};
  if(!item||typeof item!=="object")return empty;
  let itemIsArr;try{itemIsArr=Array.isArray(item)}catch(_e){return{...empty,bad:true}}
  const axes={};
  const add=(axis,value)=>{if(!axes[axis])axes[axis]=[];if(!axes[axis].includes(value))axes[axis].push(value)};
  const skusRaw=safeGet(item,"skus");
  if(skusRaw===UNREADABLE)return{...empty,bad:true};
  let skus=null,skuVals=[];
  let skusIsArr=false;
  if(skusRaw!==null&&skusRaw!==undefined){
    try{skusIsArr=Array.isArray(skusRaw)}catch(_e){return{...empty,bad:true}}}
  if(skusIsArr){
    const snap=pureArr(skusRaw,10000);
    if(snap.bad||snap.truncated)return{...empty,bad:true};
    skus=snap.items;
    for(const sku of skus){
      if(!sku||(typeof sku!=="object"&&typeof sku!=="function")){skuVals.push({});continue}
      const nameRaw=safeGet(sku,"specName"),valueRaw=safeGet(sku,"specValue");
      if(nameRaw===UNREADABLE||valueRaw===UNREADABLE)return{...empty,bad:true};
      const vals=skuAxisValuesFrom(nameRaw,valueRaw);
      skuVals.push(vals);
      Object.keys(vals).forEach(a=>add(a,vals[a]))}}
  if(!Object.keys(axes).length){
    const specsRaw=safeGet(item,"specs");
    if(specsRaw===UNREADABLE)return{...empty,bad:true};
    if(typeof specsRaw==="string"&&specsRaw){
      const text=specsRaw.replace(/(颜色分类|适合身高|颜色|尺码|尺寸|身高)[:：]/g," $1 ");
      let cur=null;
      text.split(/[\s|；;,，、]+/).forEach(tok=>{tok=tok.replace(/\.\.\.$|…$/,"");if(!tok)return;
        if(/^(颜色分类|颜色)$/.test(tok)){cur="颜色";return}
        if(/^(适合身高|尺码|尺寸|身高)$/.test(tok)){cur="尺码";return}
        if(SPEC_JUNK.test(tok))return;
        if(isSizeVal(tok)){add("尺码",tok);return}
        // 颜色值绝不进尺码轴：DOM 嵌套文本常在尺码段重复列颜色（84 SKU 事故），以色结尾或已是颜色值一律归颜色
        if(/色$/.test(tok)||(axes["颜色"]&&axes["颜色"].includes(tok))){add("颜色",tok);return}
        if(cur)add(cur,tok)});
      if(!Object.keys(axes).length)text.split(/\s*\|\s*/).forEach(seg=>
        splitSpecParts(seg).forEach(v=>{if(!SPEC_JUNK.test(v))add(isSizeVal(v)?"尺码":(/色$/.test(v)?"颜色":"规格"),v)}))}}
  if(axes["尺码"])axes["尺码"].sort((a,b)=>(parseFloat(a)||0)-(parseFloat(b)||0)||a.localeCompare(b));
  const order=Object.keys(axes).sort((a,b)=>{
    const rank=x=>x==="颜色"?0:x==="尺码"?1:2;return rank(a)-rank(b)});
  return{axes,order,bad:false,skus,skuVals}}
function specAxesOf(item){
  const snap=specSnapshot(item);
  if(snap.bad)return{axes:{},order:[]};
  return{axes:snap.axes,order:snap.order}}
/* 与前端采集箱 specInfo/skuBadge 同口径：规格轴组合数 → skus 明细数 → skuCount 计数。
   采集可能只回计数/规格文本而无明细，此时返回已知数量而非 0。 */
function skuCountOf(item){
  if(!item||typeof item!=="object")return 0;
  let isArr;try{isArr=Array.isArray(item)}catch(_e){return 0}
  if(isArr)return 0;
  const snap=specSnapshot(item);
  if(snap.bad)return 0;
  if(snap.order.length)return snap.order.reduce((n,a)=>n*snap.axes[a].length,1);
  if(snap.skus&&snap.skus.length)return snap.skus.length;
  const v=safeGet(item,"skuCount");
  if(v===UNREADABLE)return 0;
  const n=typeof v==="number"?(Number.isSafeInteger(v)?v:0):(typeof v==="string"&&/^\d+$/.test(v.trim())?Number(v.trim()):0);
  return n>0?Math.min(n,10000):0}
function selectedSkus(item,selection){
  if(!item||typeof item!=="object")return[];
  const skusRaw=safeGet(item,"skus");
  if(skusRaw===UNREADABLE)return[];
  let skusIsArr;try{skusIsArr=Array.isArray(skusRaw)}catch(_e){return[]}
  if(!skusIsArr)return[];
  const snap=pureArr(skusRaw,10000);
  if(snap.bad||snap.truncated||!snap.items.length)return[];
  const skus=snap.items;
  let sel;
  if(selection!==undefined)sel=selection;
  else{sel=safeGet(item,"specSelection");if(sel===UNREADABLE)return[]}
  if(sel===null||sel===undefined)return skus.slice();
  if(typeof sel!=="object")return[];
  let selIsArr;try{selIsArr=Array.isArray(sel)}catch(_e){return[]}
  if(selIsArr)return[];
  let hasAxes;try{hasAxes="axes" in sel}catch(_e){return[]}
  const axesRaw=safeGet(sel,"axes");
  if(axesRaw===UNREADABLE)return[];
  if(!hasAxes||axesRaw===undefined)return skus.slice();
  if(!axesRaw||typeof axesRaw!=="object")return[];
  let axesIsArr;try{axesIsArr=Array.isArray(axesRaw)}catch(_e){return[]}
  if(axesIsArr)return[];
  let keys;try{keys=Object.keys(axesRaw)}catch(_e){return[]}
  if(keys.length>10000)return[];
  const axisVals={};
  for(const axis of keys){
    const valsRaw=safeGet(axesRaw,axis);
    if(valsRaw===UNREADABLE)return[];
    let valsIsArr;try{valsIsArr=Array.isArray(valsRaw)}catch(_e){return[]}
    if(!valsIsArr)return[];
    const vsnap=pureArr(valsRaw,10000);
    if(vsnap.bad||vsnap.truncated)return[];
    axisVals[axis]=vsnap.items.filter(x=>typeof x==="string")}
  const out=[];
  for(const sku of skus){
    let vals={};
    if(sku&&(typeof sku==="object"||typeof sku==="function")){
      const nameRaw=safeGet(sku,"specName"),valueRaw=safeGet(sku,"specValue");
      if(nameRaw===UNREADABLE||valueRaw===UNREADABLE)return[];
      vals=skuAxisValuesFrom(nameRaw,valueRaw)}
    if(keys.every(axis=>!vals[axis]||axisVals[axis].includes(vals[axis])))out.push(sku)}
  return out}
function cleanSpecSelectionInner(raw,snap,source,instruction){
  const avail=snap.axes,order=snap.order;
  if(!raw||typeof raw!=="object")return{error:"规格筛选格式无效"};
  let rawIsArr;try{rawIsArr=Array.isArray(raw)}catch(_e){return{error:"规格筛选不可读"}}
  if(rawIsArr)return{error:"规格筛选格式无效"};
  let hasAxes;try{hasAxes=Object.prototype.hasOwnProperty.call(raw,"axes")}catch(_e){return{error:"规格筛选不可读"}}
  let input=raw;
  if(hasAxes){
    const axesRaw=safeGet(raw,"axes");
    if(axesRaw===UNREADABLE)return{error:"规格筛选不可读"};
    if(!axesRaw||typeof axesRaw!=="object")return{error:"规格筛选格式无效"};
    let axesIsArr;try{axesIsArr=Array.isArray(axesRaw)}catch(_e){return{error:"规格筛选不可读"}}
    if(axesIsArr)return{error:"规格筛选格式无效"};
    input=axesRaw}
  const axes={};
  for(const axis of order){
    const wanted=safeGet(input,axis);
    if(wanted===UNREADABLE)return{error:"规格筛选不可读"};
    if(wanted===undefined){axes[axis]=avail[axis].slice();continue}
    let wantedIsArr;try{wantedIsArr=Array.isArray(wanted)}catch(_e){return{error:"规格筛选不可读"}}
    if(!wantedIsArr)return{error:"规格筛选格式无效"};
    const wsnap=pureArr(wanted,10000);
    if(wsnap.bad||wsnap.truncated)return{error:"规格筛选不可读"};
    const vals=[...new Set(wsnap.items.map(v=>safe(typeof v==="number"?String(v):v,80)).filter(v=>avail[axis].includes(v)))];
    if(!vals.length)return{error:"「"+axis+"」至少勾选一项"};
    axes[axis]=avail[axis].filter(v=>vals.includes(v))}
  const hasSkus=Boolean(snap.skus&&snap.skus.length);
  const matched=hasSkus?snap.skuVals.filter(vals=>order.every(axis=>!vals[axis]||axes[axis].includes(vals[axis]))).length
    :order.reduce((n,a)=>n*axes[a].length,1);
  if(!matched)return{error:"所选规格没有对应 SKU，请重新勾选"};
  const total=hasSkus?snap.skus.length:order.reduce((n,a)=>n*avail[a].length,1);
  const sel={axes,matchedSkuCount:matched,totalSkuCount:total,source:source==="chat"?"chat":"manual",updatedAt:new Date().toISOString()};
  if(typeof instruction==="string"){
    const instr=safe(instruction,instruction.length+1);
    if(instr.length>10000)return{error:"口头指令过长（最多10000字），请精简后重试"};
    if(instr)sel.instruction=instr;
  }
  return{selection:sel}}
function cleanSpecSelection(raw,item,source,instruction){
  const snap=specSnapshot(item);
  if(snap.bad)return{error:"规格筛选不可读"};
  if(!snap.order.length)return{error:"该商品暂无可筛选规格，请重新采集多规格商品"};
  return cleanSpecSelectionInner(raw,snap,source,instruction)}
function parseSpecInstruction(text,item){
  const cleaned=cleanInstructionText(text,"请提供规格指令");
  if(cleaned.error)return{error:cleaned.error};
  const raw=cleaned.raw;
  const snap=specSnapshot(item);
  if(snap.bad)return{error:"规格筛选不可读"};
  const avail=snap.axes,order=snap.order;
  if(!order.length)return{error:"该商品暂无可筛选规格"};
  /* 价格短语里的数字是价格不是尺码：「价格上150，卡130」不得选出150/130码 */
  const specRaw=raw.replace(/(?:最高价|价格上|价格|划线价|卡价|售价|卖价|卡)\s*[¥￥]?\s*\d+(?:\.\d+)?/g," ");
  const input={};let hit=false;
  for(const axis of order){const vals=avail[axis].filter(v=>{
      const num=v.match(/^(\d+(?:\.\d+)?)\s*(?:cm|码)?$/i);
      if(num)return new RegExp("(^|[^0-9])"+num[1].replace(".","\\.")+"(?![0-9])").test(specRaw);
      if(specRaw.includes(v))return true;
      const core=v.replace(/（[^）]*）|\([^)]*\)/g,"").replace(/\s+/g,"").trim();
      if(core.length>=3&&specRaw.replace(/\s+/g,"").includes(core))return true;
      const short=v.replace(/色$/,"");return short.length>=2&&specRaw.includes(short)});
    if(vals.length){input[axis]=vals;hit=true}}
  if(!hit)return{error:"指令里没找到该商品的颜色或尺码，请核对规格名称"};
  return cleanSpecSelectionInner(input,snap,"chat",raw)}
function specSelectionSummary(sel){
  if(!sel||typeof sel!=="object")return"全部规格";
  let selIsArr;try{selIsArr=Array.isArray(sel)}catch(_e){return"规格筛选无效"}
  if(selIsArr)return"全部规格";
  const axesRaw=safeGet(sel,"axes");
  if(axesRaw===UNREADABLE)return"规格筛选无效";
  if(axesRaw===undefined)return"全部规格";
  if(!axesRaw||typeof axesRaw!=="object")return"规格筛选无效";
  let axesIsArr;try{axesIsArr=Array.isArray(axesRaw)}catch(_e){return"规格筛选无效"}
  if(axesIsArr)return"规格筛选无效";
  let keys;try{keys=Object.keys(axesRaw)}catch(_e){return"规格筛选无效"}
  if(!keys.length||keys.length>10000)return"规格筛选无效";
  const parts=[];
  for(const axis of keys){
    const valsRaw=safeGet(axesRaw,axis);
    if(valsRaw===UNREADABLE)return"规格筛选无效";
    let valsIsArr;try{valsIsArr=Array.isArray(valsRaw)}catch(_e){return"规格筛选无效"}
    if(!valsIsArr)return"规格筛选无效";
    const vsnap=pureArr(valsRaw,10000);
    if(vsnap.bad||vsnap.truncated||!vsnap.items.length)return"规格筛选无效";
    if(!vsnap.items.every(v=>typeof v==="string"&&v.trim().length>0))return"规格筛选无效";
    parts.push(vsnap.items.join("、"))}
  const n=safeGet(sel,"matchedSkuCount");
  if(n===UNREADABLE||!Number.isSafeInteger(n)||n<0)return"规格筛选无效";
  return parts.join(" × ")+"（"+n+" 个 SKU）"}
const editedFieldsOf=it=>Array.isArray(it.editedFields)?it.editedFields:(it.userEdited?["title","price"]:[]);
const hasStructuredVal=v=>Array.isArray(v)?v.length>0:(v!==null&&v!==undefined&&v!=="");
function mergeDuplicate(cur,item){const locked=new Set(editedFieldsOf(cur));let updated=false;
  for(const f of["title","price","shop","images","specs","url"])if(!locked.has(f)&&!(!hasStructuredVal(item[f])&&hasStructuredVal(cur[f]))&&JSON.stringify(cur[f])!==JSON.stringify(item[f])){cur[f]=item[f];updated=true}
  /* 结构化明细（skus/attributes/detailImages 等）是采集事实、不是用户编辑字段：
     重复采集必须用新明细补全/更新旧件（旧件可能只有 skuCount 无明细），
     不受 editedFields 锁定；草稿/定价/生图策划/资产生命周期等用户数据不在合并字段内、原样保留。 */
  for(const f of["skus","skuCount","attributes","detailImages","minPrice","maxPrice","priceRange"]){
    if(f==="minPrice"||f==="maxPrice"||f==="priceRange"){if(locked.has("price")&&hasStructuredVal(cur[f]))continue;}
    if(!hasStructuredVal(item[f])&&hasStructuredVal(cur[f]))continue;
    if(JSON.stringify(cur[f])!==JSON.stringify(item[f])){cur[f]=item[f];updated=true}}
  if(updated){cur.updatedAt=new Date().toISOString();if(item.collectedAt)cur.collectedAt=item.collectedAt;
    /* 明细变了，旧的规格筛选计数与草稿校验结论随之失效：按新明细重算，
       否则草稿会一直报“规格明细未采集”假拦截。筛选轴在新明细里对不上时保留原筛选、由草稿如实报不一致。 */
    if(cur.specSelection&&cur.specSelection.axes){const r=cleanSpecSelection(cur.specSelection.axes,cur,cur.specSelection.source,cur.specSelection.instruction);if(!r.error)cur.specSelection=r.selection}
    if(cur.listingDraft)cur.listingDraft=cleanListingDraft(cur.listingDraft,cur)}
  return updated}
function isHostDomain(host,domain){return host===domain||host.endsWith("."+domain)}
function normNumId(v){if(!v||!/^\d+$/.test(v))return"";return v.replace(/^0+/,"")}
function detectPlatform(url){try{const h=new URL(url).hostname.toLowerCase();
  if(isHostDomain(h,"1688.com"))return"1688";if(isHostDomain(h,"yangkeduo.com"))return"pdd";
  if(h==="detail.tmall.com")return"tmall";if(h==="item.taobao.com")return"taobao"}catch(_e){}return"other"}
function normalizeUrl(raw){const str=safe(raw,2048);try{const u=new URL(str);const proto=u.protocol.toLowerCase();
  if(proto!=="http:"&&proto!=="https:")return str;
  const host=u.hostname.toLowerCase(),plain=!u.username&&!u.password&&!u.port;
  if(plain){
    const m=u.pathname.match(/\/offer\/(\d+)\.html/i),oid=m?normNumId(m[1]):"";
    if(isHostDomain(host,"1688.com")&&oid)return"https://detail.1688.com/offer/"+oid+".html";
    const gs=u.searchParams.getAll("goods_id"),gid=gs.length===1?normNumId(gs[0]):"";
    if(isHostDomain(host,"yangkeduo.com")&&gid)return"https://mobile.yangkeduo.com/goods.html?goods_id="+gid;
    const ids=u.searchParams.getAll("id"),tid=ids.length===1?normNumId(ids[0]):"";
    if((host==="item.taobao.com"||host==="detail.tmall.com")&&tid)return"https://"+host+"/item.htm?id="+tid;
  }
  u.hash="";const keep=[];u.searchParams.forEach((v,k)=>{if(!/^(utm_|spm|scm|pvid|tracelog|bxsign|ali_trackid|clickid|_t|timestamp|skuId)/i.test(k)&&!isSensitiveParamName(k))keep.push([k,v])});
  keep.sort();const q=keep.map(x=>encodeURIComponent(x[0])+"="+encodeURIComponent(x[1])).join("&");
  return"https://"+host+(u.port?":"+u.port:"")+u.pathname.replace(/\/+$/,"")+(q?"?"+q:"");}catch(_e){return str}}
function dedupeKey(url){const s=safe(url,2048),c=normalizeUrl(url);try{const orig=new URL(s);
  if(orig.username||orig.password)return"url:"+c;
  const u=new URL(c),proto=u.protocol.toLowerCase();
  if((proto==="http:"||proto==="https:")&&!u.username&&!u.password&&!u.port){
    const h=u.hostname.toLowerCase(),m=u.pathname.match(/\/offer\/(\d+)\.html/i),oid=m?normNumId(m[1]):"";
    if(isHostDomain(h,"1688.com")&&oid)return"1688:"+oid;
    const gs=u.searchParams.getAll("goods_id"),gid=gs.length===1?normNumId(gs[0]):"";
    if(isHostDomain(h,"yangkeduo.com")&&gid)return"pdd:"+gid;
    const ids=u.searchParams.getAll("id"),tid=ids.length===1?normNumId(ids[0]):"";
    if(h==="item.taobao.com"&&tid)return"taobao:"+tid;if(h==="detail.tmall.com"&&tid)return"tmall:"+tid;
  }}catch(_e){}
  return"url:"+c}
function sanitize(raw){try{if(!raw||typeof raw!=="object"||Array.isArray(raw))return{error:"请求体必须为 JSON 对象"};Object.getPrototypeOf(raw)}catch(_e){return{error:"请求体必须为 JSON 对象"}}
  const g=k=>{try{return raw[k]}catch(_e){return undefined}};
  const urlRes=cleanStr(g("url"),2048,"url");if(urlRes.error)return{error:urlRes.error};const url=urlRes.val;
  const titleRes=cleanStr(g("title"),300,"title");if(titleRes.error)return{error:titleRes.error};const title=titleRes.val;
  if(!/^https?:\/\//i.test(url))return{error:"缺少有效的商品链接 url"};if(!title)return{error:"缺少商品标题 title"};
  let price=null;const rawPrice=g("price");if(rawPrice!==null&&rawPrice!==undefined&&rawPrice!==""){const n=parsePrice(rawPrice);
    if(!Number.isFinite(n)||n>=1e9)return{error:"价格字段 price 无效"};price=n>0?Math.round(n*100)/100:null;if(price!==null&&price>=1e9)return{error:"价格字段 price 无效"};if(price!==null&&price<=0)price=null;}
  let images=[],detailImages=[],skus=[],attributes=[];
  try{const r=cleanUrlList(g("images"),30,"images[]");if(r.error)return{error:r.error};images=r.list}catch(_e){}
  try{const r=cleanUrlList(g("detailImages"),40,"detailImages[]");if(r.error)return{error:r.error};detailImages=r.list}catch(_e){}
  try{const r=cleanSkus(g("skus"));if(r.error)return{error:r.error};skus=r.list}catch(_e){}
  const rawSkuCount=optInt(g("skuCount"),10000),
    skuCount=skus.length>0?skus.length:(rawSkuCount&&rawSkuCount>0?rawSkuCount:null);
  try{const r=cleanAttributes(g("attributes"));if(r.error)return{error:r.error};attributes=r.list}catch(_e){}
  let minPrice=optPrice(g("minPrice")),maxPrice=optPrice(g("maxPrice"));
  if(skus.length>0&&(minPrice===null||maxPrice===null)){
    const sp=skus.map(s=>s.price).filter(p=>typeof p==="number");
    if(sp.length){if(minPrice===null)minPrice=Math.min(...sp);if(maxPrice===null)maxPrice=Math.max(...sp)}}
  if(minPrice!==null&&maxPrice!==null&&minPrice>maxPrice){const t=minPrice;minPrice=maxPrice;maxPrice=t}
  if(price===null&&minPrice!==null)price=minPrice;
  const prRes=cleanStr(g("priceRange"),64,"priceRange");if(prRes.error)return{error:prRes.error};
  let priceRange=prRes.val;
  if(priceRange&&!/^\d+(?:\.\d+)?(?:\s*[-~–]\s*\d+(?:\.\d+)?)?$/.test(priceRange.replace(/[¥￥,\s]/g,"")))priceRange="";
  if(!priceRange&&minPrice!==null&&maxPrice!==null)priceRange=minPrice===maxPrice?String(minPrice):(minPrice+"-"+maxPrice);
  const shopRes=cleanStr(g("shop"),120,"shop");if(shopRes.error)return{error:shopRes.error};
  const noteRes=cleanStr(g("note"),500,"note");if(noteRes.error)return{error:noteRes.error};
  const specsRes=cleanStr(g("specs"),1500,"specs");if(specsRes.error)return{error:specsRes.error};
  const rawCat=g("collectedAt");
  if(rawCat!==undefined&&rawCat!==null&&typeof rawCat!=="string")return{error:"采集时间 collectedAt 须为 ISO 时间字符串"};
  const catRes=cleanStr(rawCat,64,"collectedAt");if(catRes.error)return{error:catRes.error};
  let collectedAt="";
  if(catRes.val){
    collectedAt=strictOrigUpdatedAt(catRes.val);
    if(!collectedAt)return{error:"采集时间 collectedAt 格式或范围无效，须为有效 ISO 时间（如 2026-12-25T15:00:00.000Z）"};
  }
  const canonicalUrl=normalizeUrl(url),now=new Date().toISOString();
  return{item:{id:"gl_"+crypto.randomBytes(6).toString("hex"),dedupeKey:dedupeKey(url),
    platform:detectPlatform(canonicalUrl),
    title,url:cleanCollectedUrl(url),canonicalUrl,price,minPrice,maxPrice,priceRange,shop:shopRes.val,note:noteRes.val,
    images,detailImages,skus,skuCount,attributes,specs:specsRes.val,
    collectedAt:collectedAt||now,receivedAt:now,status:"inbox"}}}

/* ---------- 阶段3 定价测算（2026-12-17 三方求证定版） ----------
   分档基数=最高价折卢布(¥1≈₽10.4)对 1500/7000₽；电子服务费=clamp(货值最高价×2%,15₽,200₽)；
   收单=1.9%×买家实付(卡价)；佣金=max(最高价×佣金率−折扣额,最高价×佣金率×1%,₽1)，折扣额=最高价−卡价。
   到手=卡价−电子服务费−收单−佣金；纯利润=到手−采购价−运费；纯利润率=纯利润÷到手；不含2027增值税/广告/type122中介费(基数未明)。
   卡价默认=最高价×88%(参加促销/助推假设，cardRatio 可调)；划线价=2×最高价。 */
const FX_RUB=10.4;
const FREIGHT_TIERS=[ // [档位,P,Q,货值上限₽,重量上限g]，货值=最高价×FX
  ["Extra Small",2.9,24.7,1500,500],["Budget",22.25,16.4,1500,Infinity],
  ["Small",15.48,24.2,7000,2000],["Big",34.82,16.4,7000,Infinity],
  ["Premium Small",21.28,24.2,Infinity,5000],["Premium Big",59.97,22.2,Infinity,Infinity]];
const r2=n=>Math.round(n*100)/100;
function pricingNum(v){const n=parsePrice(v);return Number.isFinite(n)?n:null}
function freightTier(maxPrice,weightG,lenCm,widCm,heiCm){
  const mp=pricingNum(maxPrice),wg=pricingNum(weightG);
  if(mp===null||wg===null)return{error:"运费测算最高价/毛重须为有效数字"};
  const dim=v=>(v===null||v===undefined||v==="")?null:pricingNum(v);
  const len=dim(lenCm),wid=dim(widCm),hei=dim(heiCm);
  if((lenCm!==null&&lenCm!==undefined&&lenCm!==""&&len===null)||
     (widCm!==null&&widCm!==undefined&&widCm!==""&&wid===null)||
     (heiCm!==null&&heiCm!==undefined&&heiCm!==""&&hei===null))
    return{error:"运费测算包装长宽高须为有效数字"};
  const valueRub=mp*FX_RUB;
  const band=valueRub<=1500?0:valueRub<=7000?1:2;
  const heavy=wg>(band===0?500:band===1?2000:5000);
  const t=FREIGHT_TIERS[band*2+(heavy?1:0)];
  // 体积重只在 Big/Premium Big 算(÷12 cm→g)，计费重取大
  let billG=wg,volG=null;
  if(heavy&&band>0&&len>0&&wid>0&&hei>0){volG=len*wid*hei/12;billG=Math.max(wg,volG)}
  return{tier:t[0],valueRub:r2(valueRub),billWeightG:Math.round(billG),volWeightG:volG===null?null:Math.round(volG),
    freightP:t[1],freightQ:t[2],freight:r2(t[1]+t[2]*billG/1000)}}
const ELASTIC_PRICE_BASIS="售价=弹性后卡价，最高价由系统反推";
function elasticHighestForCard(targetCard,cardRatio=0.88){
  const tc=parsePrice(targetCard);
  if(!Number.isFinite(tc)||tc<0.01||tc>1e7)return{error:"目标售价（弹性后卡价）须为大于 0 的数字"};
  const crRaw=(cardRatio===undefined||cardRatio===null||cardRatio==="")?0.88:parsePrice(cardRatio);
  if(!Number.isFinite(crRaw)||crRaw<0.1||crRaw>1)return{error:"卡价比 cardRatio 须为 0.1–1（默认 0.88）"};
  const maxPrice=Math.ceil((tc/crRaw)*100-1e-9)/100;
  const cardPrice=r2(maxPrice*crRaw);
  return{
    targetCard:tc,
    maxPrice,
    highestPrice:maxPrice,
    cardPrice,
    salePrice:cardPrice,
    elasticCardPrice:cardPrice,
    cardRatio:crRaw,
    listPrice:r2(maxPrice*2),
    priceBasis:ELASTIC_PRICE_BASIS
  };
}
function pricingSnap(p){
  if(!pureObj(p))return null;
  const raw={};
  for(const k of["cardRatio","weightG","lenCm","widCm","heiCm","commissionRate","purchasePrice"]){
    const v=safeGet(p,k);if(v===UNREADABLE)return null;raw[k]=v}
  const cardRatio=(raw.cardRatio===null||raw.cardRatio===undefined)?0.88:pricingNum(raw.cardRatio);
  const weightG=pricingNum(raw.weightG),commissionRate=pricingNum(raw.commissionRate),
    purchasePrice=pricingNum(raw.purchasePrice);
  if(cardRatio===null||weightG===null||commissionRate===null||purchasePrice===null)return null;
  const dim=v=>(v===null||v===undefined||v==="")?null:pricingNum(v);
  const lenCm=dim(raw.lenCm),widCm=dim(raw.widCm),heiCm=dim(raw.heiCm);
  if((raw.lenCm!==null&&raw.lenCm!==undefined&&raw.lenCm!==""&&lenCm===null)||
     (raw.widCm!==null&&raw.widCm!==undefined&&raw.widCm!==""&&widCm===null)||
     (raw.heiCm!==null&&raw.heiCm!==undefined&&raw.heiCm!==""&&heiCm===null))return null;
  return{cardRatio,weightG,lenCm,widCm,heiCm,commissionRate,purchasePrice}}
function calcAtMax(p,maxPrice){
  const snap=pricingSnap(p),mp=pricingNum(maxPrice);
  if(!snap||mp===null)return{error:"定价测算输入不可读或须为有效数字"};
  const{cardRatio,weightG,lenCm,widCm,heiCm,commissionRate,purchasePrice}=snap;
  const cardPrice=mp*cardRatio,discount=mp-cardPrice;
  const fr=freightTier(mp,weightG,lenCm,widCm,heiCm);
  if(fr.error)return fr;
  const eServiceRub=Math.min(200,Math.max(15,mp*FX_RUB*0.02));
  const eService=eServiceRub/FX_RUB,acquiring=cardPrice*0.019;
  const commission=Math.max(mp*commissionRate-discount,mp*commissionRate*0.01,1/FX_RUB);
  const proceeds=cardPrice-eService-acquiring-commission;
  const profit=proceeds-purchasePrice-fr.freight;
  const vat2027=cardPrice*22/122;
  const proceedsAfterVat=proceeds-vat2027;
  const profitAfterVat=profit-vat2027;
  if(![cardPrice,commission,proceeds,profit,profitAfterVat].every(Number.isFinite))
    return{error:"定价测算结果无效"};
  const cardPriceR2=r2(cardPrice);
  return{maxPrice:r2(mp),cardPrice:cardPriceR2,salePrice:cardPriceR2,elasticCardPrice:cardPriceR2,listPrice:r2(mp*2),
    tier:fr.tier,valueRub:fr.valueRub,billWeightG:fr.billWeightG,volWeightG:fr.volWeightG,
    freight:fr.freight,freightP:fr.freightP,freightQ:fr.freightQ,
    eService:r2(eService),eServiceRub:r2(eServiceRub),eServiceRawRub:r2(mp*FX_RUB*0.02),
    acquiring:r2(acquiring),commission:r2(commission),
    discount:r2(discount),commissionGross:r2(mp*commissionRate),
    commissionFloor:r2(Math.max(mp*commissionRate*0.01,1/FX_RUB)),
    proceeds:r2(proceeds),
    profit:r2(profit),profitRate:proceeds>0?Math.round(profit/proceeds*10000)/10000:null,
    vat2027:r2(vat2027),proceedsAfterVat:r2(proceedsAfterVat),profitAfterVat:r2(profitAfterVat),
    profitRateAfterVat:proceedsAfterVat>0?Math.round(profitAfterVat/proceedsAfterVat*10000)/10000:null,
    fxRub:FX_RUB,priceBasis:ELASTIC_PRICE_BASIS,basis:"到手=卡价−电子服务费−收单−佣金，纯利润=到手−采购价−运费，利润率÷到手；含2027增值税字段：vat2027=卡价×22/122，税后到手=到手−vat2027，税后纯利润=纯利润−vat2027，税后利润率=税后纯利润÷税后到手；不含广告、type122中介费"}}
function calcPricingByRate(p,targetRate,rateKey){
  const snap=pricingSnap(p),tr=pricingNum(targetRate);
  if(!snap||tr===null||!["profitRate","profitRateAfterVat"].includes(rateKey))
    return{error:"定价测算输入不可读或须为有效数字"};
  const b1=Math.floor(1500/FX_RUB*100)/100,b2=Math.floor(7000/FX_RUB*100)/100;
  const segs=[[0.01,b1],[r2(b1+0.01),b2],[r2(b2+0.01),1e6]];
  for(const [segLo,segHi] of segs){
    const hiRes=calcAtMax(snap,segHi);
    if(hiRes.error)return hiRes;
    if(hiRes[rateKey]===null||hiRes[rateKey]<tr)continue;
    let lo=segLo,hi=segHi,failed=null;
    for(let i=0;i<60;i++){const mid=(lo+hi)/2,mr=calcAtMax(snap,mid);
      if(mr.error){failed=mr;break}
      if(mr[rateKey]!==null&&mr[rateKey]>=tr)hi=mid;else lo=mid}
    if(failed)return failed;
    let cand=Math.min(segHi,Math.ceil(hi*100)/100);
    let res=calcAtMax(snap,cand);
    if(res.error)return res;
    if((res[rateKey]===null||res[rateKey]<tr)&&cand+0.01<=segHi)res=calcAtMax(snap,r2(cand+0.01));
    if(res.error)return res;
    if(res[rateKey]!==null&&res[rateKey]>=tr)return res}
  return{error:"目标利润率过高，最高价 ¥1,000,000 内达不到，请降低目标或核对采购价/佣金率"}}
function calcPricing(p){ // p 已清洗；mode=card 按目标卡价(弹性后售价)，mode=rate 按目标纯利润率反推最高价(按货值分档分段二分，取满足目标的最小价)
  if(!pureObj(p))return{error:"定价测算输入不可读或须为有效数字"};
  const mode=safeGet(p,"mode");if(mode===UNREADABLE)return{error:"定价测算输入不可读"};
  const snap=pricingSnap(p);if(!snap)return{error:"定价测算输入不可读或须为有效数字"};
  if(mode==="card"){
    let tcRaw=safeGet(p,"targetCard");
    if(tcRaw===UNREADABLE)return{error:"定价测算输入不可读"};
    if(tcRaw===null||tcRaw===undefined){tcRaw=safeGet(p,"salePrice");
      if(tcRaw===UNREADABLE)return{error:"定价测算输入不可读"}}
    if(tcRaw===null||tcRaw===undefined){tcRaw=safeGet(p,"elasticCardPrice");
      if(tcRaw===UNREADABLE)return{error:"定价测算输入不可读"}}
    const tc=pricingNum(tcRaw);
    if(tc===null||snap.cardRatio===0)return{error:"目标卡价须为有效数字"};
    return calcAtMax(snap,tc/snap.cardRatio);
  }
  const trRaw=safeGet(p,"targetRate");
  if(trRaw===UNREADABLE)return{error:"定价测算输入不可读"};
  return calcPricingByRate(snap,trRaw,"profitRate")}
function calcPricingTiers(p){
  const snap=pricingSnap(p);
  if(!snap){const e={error:"定价测算输入不可读或须为有效数字"};return{now25:e,vat20:{...e}}}
  return{now25:calcPricingByRate(snap,0.25,"profitRate"),vat20:calcPricingByRate(snap,0.20,"profitRateAfterVat")}}
/* 新品定价口径（2026-12-24 用户定）：扣2027增值税净利润 ¥20–30，默认取中值 ¥25 反推最高价。
   分段二分同 calcPricingByRate，目标字段 profitAfterVat（金额，非利润率）。 */
function calcPricingByProfitAfterVat(p,targetProfit=25){
  const snap=pricingSnap(p),tp=pricingNum(targetProfit);
  if(!snap||tp===null||tp<0)return{error:"定价测算输入不可读或目标净利润须为非负数字"};
  const b1=Math.floor(1500/FX_RUB*100)/100,b2=Math.floor(7000/FX_RUB*100)/100;
  const segs=[[0.01,b1],[r2(b1+0.01),b2],[r2(b2+0.01),1e6]];
  for(const [segLo,segHi] of segs){
    const hiRes=calcAtMax(snap,segHi);
    if(hiRes.error)return hiRes;
    if(hiRes.profitAfterVat<tp)continue;
    let lo=segLo,hi=segHi,failed=null;
    for(let i=0;i<60;i++){const mid=(lo+hi)/2,mr=calcAtMax(snap,mid);
      if(mr.error){failed=mr;break}
      if(mr.profitAfterVat>=tp)hi=mid;else lo=mid}
    if(failed)return failed;
    let cand=Math.min(segHi,Math.ceil(hi*100)/100);
    let res=calcAtMax(snap,cand);
    if(res.error)return res;
    if(res.profitAfterVat<tp&&cand+0.01<=segHi)res=calcAtMax(snap,r2(cand+0.01));
    if(res.error)return res;
    if(res.profitAfterVat>=tp)return res}
  return{error:"目标净利润过高，最高价 ¥1,000,000 内达不到，请核对采购价/毛重/佣金率"}}
function cleanPricing_raw(raw){
  /* 字段单读门禁（2026-12-23 Antigravity做设计、小胖娃儿落盘）：按原校验顺序逐字段
     safeGet 单读快照，前字段无效不读后字段、别名只在落选时读；被采用字段不可读回
     专属 error fail-closed 不产假定价、不误报「必须为对象」；合法语义/文案不变。 */
  let rawIsArr;try{rawIsArr=Array.isArray(raw)}catch(_e){return{error:"定价测算 pricing 字段不可读"}}
  if(!raw||typeof raw!=="object"||rawIsArr)return{error:"定价测算 pricing 必须为对象"};
  const num=(v,min,max)=>{const n=parsePrice(v);return Number.isFinite(n)&&n>=min&&n<=max?n:null};
  const unreadable={error:"定价测算 pricing 字段不可读"};
  const rawPurchase=safeGet(raw,"purchasePrice");if(rawPurchase===UNREADABLE)return unreadable;
  const purchasePrice=num(rawPurchase,0.01,1e7);
  if(purchasePrice===null)return{error:"采购价须为大于 0 的数字"};
  const rawWeight=safeGet(raw,"weightG");if(rawWeight===UNREADABLE)return unreadable;
  const weightG=num(rawWeight,1,200000);
  if(weightG===null)return{error:"毛重(g)须为 1–200000 的数字"};
  const hasDim=v=>v!==null&&v!==undefined&&v!=="";
  const dims={};
  for(const k of["lenCm","widCm","heiCm"]){
    const v=safeGet(raw,k);if(v===UNREADABLE)return unreadable;
    dims[k]=!hasDim(v)?null:num(v,0.1,1000);
    if(hasDim(v)&&dims[k]===null)return{error:"包装长宽高(cm)须为大于 0 的数字"};
  }
  const lenCm=dims.lenCm,widCm=dims.widCm,heiCm=dims.heiCm;
  const rawCommission=safeGet(raw,"commissionRate");if(rawCommission===UNREADABLE)return unreadable;
  const commissionRate=num(rawCommission,0,0.9);
  if(commissionRate===null)return{error:"佣金率须填 0–90%（小数，如 0.205），上架后按直读回填"};
  const rawCardRatio=safeGet(raw,"cardRatio");if(rawCardRatio===UNREADABLE)return unreadable;
  const cardRatio=rawCardRatio===undefined||rawCardRatio===""?0.88:num(rawCardRatio,0.1,1);
  if(cardRatio===null)return{error:"卡价比须为 10%–100%（默认 88%）"};
  const rawMode=safeGet(raw,"mode");if(rawMode===UNREADABLE)return unreadable;
  const mode=rawMode==="rate"?"rate":"card";
  let rawTargetCard=safeGet(raw,"targetCard");if(rawTargetCard===UNREADABLE)return unreadable;
  if(rawTargetCard===undefined||rawTargetCard===""){
    rawTargetCard=safeGet(raw,"salePrice");if(rawTargetCard===UNREADABLE)return unreadable;
    if(rawTargetCard===undefined||rawTargetCard===""){
      rawTargetCard=safeGet(raw,"elasticCardPrice");if(rawTargetCard===UNREADABLE)return unreadable;
    }
  }
  const targetCard=mode==="card"?num(rawTargetCard,0.01,1e7):(rawTargetCard?num(rawTargetCard,0.01,1e7):null);
  if(mode==="card"&&targetCard===null)return{error:"目标卡价须为大于 0 的数字"};
  const rawTargetRate=safeGet(raw,"targetRate");if(rawTargetRate===UNREADABLE)return unreadable;
  const targetRate=mode==="rate"?num(rawTargetRate,0,0.95):(rawTargetRate!==undefined&&rawTargetRate!==""?num(rawTargetRate,0,0.95):null);
  if(mode==="rate"&&targetRate===null)return{error:"目标纯利润率须填 0–95%（小数，如 0.25）"};
  const pricing={purchasePrice:r2(purchasePrice),weightG:Math.ceil(weightG),lenCm,widCm,heiCm,
    commissionRate,cardRatio,mode,targetCard,targetRate};
  const calc=calcPricing(pricing);
  if(calc.error)return{error:calc.error};
  return{pricing,calc}}


/* ---------- 口头上架主流程（照搬企鹅：采集后口头说上架什么，直接补齐预览确认） ----------
   规则模板生成俄文标题/标签/简介；ERP 内 AI 设置配了 DeepSeek 密钥才走 AI 改写，
   未配置/失败回落规则生成。材质成分只取采集标题/属性里明写的，未知留空并列缺项，绝不编造。 */
const STORE_ZH={old:"TimeLife Gear",new:"口袋里的纽扣"};
const STORE_WAREHOUSE={old:{id:"1020005036708540",name:"仓捷达OGL上门"},
  new:{id:"1020005039648100",name:"广州捷达OGL仓"}};
const RU_COLORS={"白色":"белый","宝蓝色":"синий","深蓝":"тёмно-синий","浅蓝":"голубой","黑色":"чёрный",
  "粉色":"розовый","粉红色":"розовый","枣红色":"бордовый","酒红色":"бордовый","红色":"красный",
  "深灰色":"тёмно-серый","浅灰色":"светло-серый","灰色":"серый","杏色":"абрикосовый","米白":"молочный",
  "绿色":"зелёный","草绿":"зелёный","紫色":"фиолетовый","黄色":"жёлтый","藏青":"тёмно-синий","卡其":"бежевый",
  "白黑":"белый с чёрным","黑白":"чёрный с белым","白粉":"белый с розовым","粉白":"розовый с белым",
  "蓝白":"синий с белым","红白":"красный с белым","黄黑":"жёлтый с чёрным","黑黄":"чёрный с жёлтым",
  "银金":"серебристый с золотистым","金银":"золотистый с серебристым","浪漫粉":"розовый",
  "清新绿":"зелёный","香芋紫":"фиолетовый"};
const RU_CATEGORY=[["显微镜","Микроскоп"],["金属探测仪","Металлоискатель"],["金属探测器","Металлоискатель"],
  ["金属探测","Металлоискатель"],["水晶种植","Набор для выращивания кристаллов"],
  ["火箭投影仪","Проектор звёздного неба"],["投影手电筒","Фонарь-проектор"],["投影仪","Проектор"],
  ["磁力方块","Магнитный конструктор"],["磁力积木","Магнитный конструктор"],
  ["DIY小屋","Конструктор домик"],["diy小屋","Конструктор домик"],["小屋模型","Конструктор домик"],
  ["小木屋","Конструктор домик"],["微缩模型","Конструктор домик"],["实验套装","Набор для опытов"],
  ["磁力片","Магнитный конструктор"],["调色盘","Палитра"],["调色盒","Палитра"],["水彩颜料","Краски акварельные"],["丙烯颜料","Краски акриловые"],["颜料","Краски"],["画笔","Кисти для рисования"],["画板","Мольберт"],["开衫","Кардиган"],["连衣裙","Платье"],
  ["睡衣","Пижама"],["睡袍","Халат"],["套装","Костюм"],["卫衣","Толстовка"],["外套","Куртка"],
  ["衬衫","Рубашка"],["毛衣","Свитер"],["针织衫","Джемпер"],["裤子","Брюки"],["短裤","Шорты"],
  ["裙子","Юбка"],["玩具","Игрушка"],["娃娃","Кукла"],["鞋","Обувь"],["帽子","Шапка"],["包","Сумка"]];
const RU_MATERIAL=[["胡桃木","дерево ореха"],["原木","дерево"],["木质","дерево"],["ABS材质","АБС-пластик"],["纯棉","хлопок"],["全棉","хлопок"],["棉","хлопок"],["针织","вязаный"],
  ["毛圈","махровый"],["羊毛","шерсть"],
  ["亚麻","лён"],["牛仔","джинсовый"],["雪纺","шифон"],["丝绸","шёлк"]];
const RU_AUDIENCE=[["女童","для девочки"],["男童","для мальчика"],["亲子","детский"],["儿童","детский"],
  ["宝宝","для малыша"],["女","женский"],["男","мужской"]];
function ruFromDict(text,dict){for(const[k,v]of dict)if(text.includes(k))return v;return""}
const RU_CRAFT=[["绣花","с цветочной вышивкой"],["刺绣","с вышивкой"],["蕾丝","с кружевом"],
  ["针织","вязаный"],["毛圈","махровый"],["手工","ручной работы"],["印花","с принтом"],["条纹","в полоску"]];
const RU_MATERIAL_ADJ={"хлопок":"хлопковый","шерсть":"шерстяной","лён":"льняной",
  "шифон":"шифоновый","шёлк":"шёлковый","кружево":"кружевной","махровый":"махровый","джинсовый":"джинсовый"};
/* 实物原则：绣花/刺绣/蕾丝/印花/条纹/手工等装饰工艺词，只在采集属性（工艺/图案/装饰/款式/设计/细节）
   明确写明、或有图片证据标记（craftEvidence/imageEvidence）时才进标题/标签/简介；
   仅采集标题含「手工绣花」而属性/图片无证据时不写 с вышивкой，默认按纯色款。针织/毛圈为结构面料词不受此限。 */
const DECOR_CRAFT=RU_CRAFT.filter(([k])=>!["针织","毛圈"].includes(k));
/* 文案/标题纯函数入参门禁（2026-12-23 Codex做设计、小胖娃儿落盘）：
   已撤销 Proxy/throwing getter/throwing toString 不再抛错；被采用字段单读快照、
   未采用不读，缺失/合法非字符串与不可读区分；不可读 fail-closed 不编造
   工艺/材质已知性，inputUnreadable 传播到 validate* 拦截。合法语义不变。 */
function factsSnap(f,strFields,boolFields){
  const out={},unread=new Set();
  const isObj=f!==null&&(typeof f==="object"||typeof f==="function");
  for(const k of strFields){if(!isObj){out[k]="";continue}
    const v=safeGet(f,k);
    if(v===UNREADABLE){unread.add(k);out[k]=""}else out[k]=typeof v==="string"?v:""}
  for(const k of boolFields){if(!isObj){out[k]=false;continue}
    const v=safeGet(f,k);
    if(v===UNREADABLE){unread.add(k);out[k]=false}else out[k]=Boolean(v)}
  return{s:out,unread}}
function scalarText(v){return typeof v==="string"?v:(typeof v==="number"&&Number.isFinite(v)&&v?String(v):"")}
function craftEvidenceText(attrs,evidence){
  const attr=attrs
    .filter(a=>/工艺|图案|装饰|款式|设计|细节|元素/.test(a.name))
    .map(a=>a.name+" "+a.value).join(" ");
  return attr+" "+evidence.filter(x=>typeof x==="string").join(" ")}
function itemFacts(item){
  let unread=false,it=null;
  if(item&&typeof item==="object"){
    let isA=false;try{isA=Array.isArray(item)}catch(_e){unread=true}
    if(!isA&&!unread)it=item}
  const titleV=it?safeGet(it,"title"):undefined;
  if(titleV===UNREADABLE)unread=true;
  const title=typeof titleV==="string"?titleV:"";
  const attrs=[];const attrsV=it?safeGet(it,"attributes"):undefined;
  if(attrsV===UNREADABLE)unread=true;
  else if(attrsV!==undefined&&attrsV!==null){
    let isA=false;try{isA=Array.isArray(attrsV)}catch(_e){unread=true}
    if(isA){
      let len;try{len=attrsV.length}catch(_e){unread=true}
      if(!Number.isInteger(len)||len<0)unread=true;
      else{
        if(len>10000)unread=true;
        const n=Math.min(len,10000);
        for(let i=0;i<n;i++){
          let a;try{a=attrsV[i]}catch(_e){unread=true;continue}
          if(!a||typeof a!=="object")continue;
          let aIsA=false;try{aIsA=Array.isArray(a)}catch(_e){unread=true;continue}
          if(aIsA)continue;
          const nv=safeGet(a,"name"),vv=safeGet(a,"value");
          if(nv===UNREADABLE||vv===UNREADABLE){unread=true;continue}
          if(typeof nv==="string"&&typeof vv==="string")attrs.push({name:nv,value:vv})}}}}
  const evidence=[];
  for(const k of["craftEvidence","imageEvidence","imageCraft"]){
    const v=it?safeGet(it,k):undefined;
    if(v===UNREADABLE)unread=true;else evidence.push(v)}
  const attrText=attrs.map(a=>a.name+" "+a.value).join(" ");
  /* 变体规格文本也是实物证据（手提盒/彩盒装/200颗等只写在规格里，标题没有） */
  let skuText="";
  const skusV=it?safeGet(it,"skus"):undefined;
  if(skusV===UNREADABLE)unread=true;
  else if(Array.isArray(skusV)){
    const parts=[];
    for(const sku of skusV.slice(0,200)){
      if(!sku||typeof sku!=="object"||Array.isArray(sku))continue;
      for(const k of["specValue","规格","款式","name"]){
        const v=safeGet(sku,k);
        if(v===UNREADABLE){unread=true;continue}
        if(typeof v==="string")parts.push(v)}}
    skuText=parts.join(" ")}
  const all=title+" "+attrText+" "+skuText;
  const materialAttr=attrs.find(a=>/材质|成分|面料/.test(a.name));
  const decorCraft=ruFromDict(craftEvidenceText(attrs,evidence),DECOR_CRAFT);
  const craft=decorCraft||ruFromDict(all,RU_CRAFT.filter(([k])=>["针织","毛圈"].includes(k)));
  const dimM=all.match(/(\d+(?:[.,]\d+)?\s*[×xX*]\s*\d+(?:[.,]\d+)?(?:\s*[×xX*]\s*\d+(?:[.,]\d+)?)?)\s*(см|cm|мм|mm)?/);
  const out={title,category:/火箭/.test(all)&&/投影/.test(all)?"Проектор звёздного неба":ruFromDict(all,RU_CATEGORY),
    audience:ruFromDict(all,RU_AUDIENCE),
    material:materialAttr?ruFromDict(materialAttr.value,RU_MATERIAL):ruFromDict(title,RU_MATERIAL),
    materialKnown:!unread&&Boolean(materialAttr||RU_MATERIAL.some(([k])=>title.includes(k))),
    pureCotton:/纯棉|全棉|100%\s*棉|棉\s*100%/.test(all),
    craft,craftKnown:!unread&&Boolean(decorCraft),knit:/针织|毛衣/.test(all),buttons:/纽扣|开衫/.test(all),
    dimension:dimM?dimM[1].replace(/\s*[xX*]\s*/g,"×").replace(/\s+/g,"")+(dimM[2]?" "+dimM[2].replace("cm","см").replace("mm","мм"):" см"):"",
    kids:/女童|男童|儿童|宝宝|童装|女孩|男孩|亲子/.test(all),
    season:/春秋/.test(all)?"демисезонный":/春/.test(all)?"весенний":/秋/.test(all)?"осенний":/冬/.test(all)?"зимний":/夏/.test(all)?"летний":"",
    selling:craft?"повседневный":"удобный повседневный",
    spring:/春|весн/i.test(all),gender:/女童|女孩|女/.test(all)?"Женский":/男童|男孩|男/.test(all)?"Мужской":"",
    teachingGift:!unread&&/显微镜|金属探测|水晶种植|投影仪|投影手电|磁力方块|磁力片|磁力积木|diy小屋|小屋模型|小木屋|微缩模型|实验套装|科学实验|益智玩具|教学玩具/i.test(all)
      &&!/T恤|短袖|连衣裙|开衫|卫衣|睡衣|睡袍|衬衫|毛衣|外套|夹克|裤子|短裤|裙子|鞋|帽子|皮带|手机壳|包包/.test(all),
    giftPackaging:!unread&&/礼盒|礼品盒|礼物包装|手提盒|подарочн/i.test(all),
    portable:!unread&&/便携|портатив/i.test(all)};
  if(unread)out.inputUnreadable=true;
  return out}
/* 企鹅标题/标签命名逻辑（15款样本提炼，见 custom-skills/penguin-title-tags）：
   标题=[品类+人群]+[工艺/款式]+[颜色]，逗号属性串+[材质/卖点]+[季节/场景]+[рост X см 结尾]；
   童装85-112字符、首字母大写其余小写、只用逗号连字符、颜色紧跟品类工艺、尺码最末单码、无品牌无emoji、×不丢失。
   标签4-8个全小写下划线：[品类_人群]+[属性_品类]+[品类_材质/颜色/工艺]+[上位类目/场景]，禁截断禁连写。 */
function penguinSpec(f,size){
  const snap=factsSnap(f,["dimension"],["kids"]).s;
  const sz=scalarText(size).trim();
  if(sz&&/[×xX*]/.test(sz))return"размер "+sz.replace(/\s*[xX*]\s*/g,"×").replace(/cm$/i," см");
  const num=sz.match(/\d+(?:[.,]\d+)?/);
  if(num&&snap.kids)return"рост "+num[0]+" см";
  if(sz)return"размер "+sz.replace(/cm$/i," см");
  if(snap.dimension)return"размер "+snap.dimension;
  return""}
function penguinTitle(f,colorRu,size,specRu){
  let snap=factsSnap(f,["category","audience","material","craft","season","dimension"],
    ["materialKnown","pureCotton","buttons","spring","kids","knit","inputUnreadable",
     "teachingGift","giftPackaging","portable"]).s;
  if(snap.inputUnreadable)snap={category:"",audience:"",material:"",craft:"",season:"",
    dimension:"",materialKnown:false,pureCotton:false,buttons:false,spring:false,kids:false,knit:false,
    teachingGift:false,giftPackaging:false,portable:false};
  if(snap.teachingGift&&snap.category){
    /* 教学礼物标题：品类+人群+(便携)+颜色，逗号串只用教学/赠礼话术，禁服装填充词；
       赠礼字样仅礼盒证据时写«в подарочной упаковке»，无证据不写（防误解另送赠品） */
    const head=[snap.category,snap.audience,snap.portable?"портативный":"",scalarText(colorRu)]
      .filter(Boolean).join(" ");
    const specSeg=scalarText(specRu).trim().toLowerCase();
    const pads=["обучающий подарок","для опытов и исследований","для юных исследователей"];
    /* 规格段（200 деталей/24 картинок）与赠礼字样是实物区分段，必保留；填充段按长度增删 */
    let segs=[...(specSeg?[specSeg]:[]),
      ...(snap.giftPackaging?["в подарочной упаковке"]:[])];
    const buildT=()=>{const t=[head,...segs].join(", ").toLowerCase();
      return t.charAt(0).toUpperCase()+t.slice(1)};
    const minLen=snap.kids?85:45,maxLen=snap.kids?112:160;
    for(const pad of pads){if(buildT().length>=minLen)break;
      if(!segs.includes(pad))segs.splice(specSeg?1:0,0,pad)}
    while(buildT().length>maxLen&&segs.length> (specSeg?1:0)+(snap.giftPackaging?1:0)){
      const idx=segs.findIndex(x=>pads.includes(x));
      if(idx<0)break;segs.splice(idx,1)}
    return buildT().slice(0,300)}
  const craftAdj=snap.knit?"вязаный":(snap.craft&&!snap.craft.startsWith("с ")?snap.craft:"");
  const head=[snap.category||"Товар",snap.audience,craftAdj,scalarText(colorRu)].filter(Boolean).join(" ");
  const materialSeg=snap.materialKnown&&snap.material?(snap.pureCotton?"100% хлопок":snap.material):"";
  const craftSeg=[snap.craft&&snap.craft.startsWith("с ")?snap.craft:"",snap.buttons?"на пуговицах":""].filter(Boolean).join(" ");
  const seasonSeg=snap.spring?"весна 2027":snap.season;
  const spec=penguinSpec(snap,size);
  let segs=[materialSeg,craftSeg,seasonSeg].filter(Boolean);
  const build=()=>{const t=[head,...segs,spec].filter(Boolean).join(", ").toLowerCase();
    return t.charAt(0).toUpperCase()+t.slice(1)};
  if(/^(Палитра|Краски|Кисти|Мольберт)/.test(snap.category)){for(const pad of["для акварели и гуаши","для рисования и творчества","товары для художников"]){if(build().length>=45)break;if(!segs.includes(pad))segs.push(pad)}}
  if(snap.kids){for(const pad of["повседневный","на каждый день","мягкий и удобный","удобный крой"]){
    if(build().length>=85)break;if(!segs.includes(pad))segs.push(pad)}
    /* 超长先删填充/季节段，有证据的工艺段保留 */
    for(const drop of["удобный крой","мягкий и удобный","на каждый день","повседневный",seasonSeg,materialSeg]){
      if(build().length<=112)break;if(drop&&segs.includes(drop))segs=segs.filter(x=>x!==drop)}}
  return build().slice(0,300)}
function penguinHashtags(f){
  let snap=factsSnap(f,["category","audience","material","craft"],
    ["knit","kids","buttons","spring","inputUnreadable","teachingGift","portable"]).s;
  if(snap.inputUnreadable)snap={category:"",audience:"",material:"",craft:"",
    knit:false,kids:false,buttons:false,spring:false,teachingGift:false,portable:false};
  if(snap.teachingGift&&snap.category){
    const rootT=snap.category.toLowerCase().replace(/\s+/g,"_");
    return cleanHashtags([rootT+"_детский",rootT+"_для_детей","обучающий_подарок",
      "подарок_ребёнку","набор_для_опытов","юный_исследователь",
      snap.portable?rootT+"_портативный":"",rootT+"_обучающий"].filter(Boolean))}
  if(/^(Палитра|Краски|Кисти|Мольберт)/.test(snap.category)){const r=snap.category.toLowerCase().replace(/\s+/g,"_");
    return cleanHashtags([r+"_для_рисования","товары_для_художников","товары_для_творчества",r+"_для_акварели","рисование_и_творчество"])}
  const root=(snap.category||"товар").toLowerCase().replace(/\s+/g,"_");
  const aud=snap.audience==="для девочки"?"для_девочки":snap.audience==="для мальчика"?"для_мальчика":
    snap.audience==="для малыша"?"для_малыша":snap.audience==="женский"?"женский":
    snap.audience==="мужской"?"мужской":"";
  const audTag=snap.audience==="для девочки"?root+"_для_девочки":snap.audience==="для мальчика"?root+"_для_мальчика":
    snap.audience==="для малыша"?root+"_для_малыша":snap.audience==="женский"?"женский_"+root:
    snap.audience==="мужской"?"мужской_"+root:"";
  const matAdj=RU_MATERIAL_ADJ[snap.material]||"";
  const craftAdj=snap.knit?"вязаный":(snap.craft&&!snap.craft.startsWith("с ")?snap.craft:"");
  const upper=/девочк/.test(snap.audience)?"одежда_для_девочек":/мальчик/.test(snap.audience)?
    "одежда_для_мальчиков":snap.kids?"детская_одежда":snap.audience==="женский"?"женская_одежда":
    snap.audience==="мужской"?"мужская_одежда":"повседневный_стиль";
  const list=[
    audTag||(snap.kids?"детский_"+root:""),
    (craftAdj||matAdj)?(craftAdj||matAdj)+"_"+root:(snap.kids?"детский_"+root:root+"_повседневный"),
    snap.craft&&snap.craft.startsWith("с ")?root+"_"+snap.craft.replace(/\s+/g,"_"):
      matAdj?matAdj+"_"+root:root+"_повседневный",
    upper,
    snap.kids?"детский_"+root:audTag,
    matAdj?matAdj+"_"+root:"",
    snap.buttons?root+"_на_пуговицах":"",
    snap.spring?"весна_2027":"повседневный_стиль",
    root+"_на_каждый_день",
    "модный_"+root];
  return cleanHashtags(list.filter(Boolean))}
function validatePenguinTitle(title,f,colorRu,size){
  const snapR=factsSnap(f,["category","audience","dimension"],["kids","craftKnown","inputUnreadable"]);
  const snap=snapR.s;
  const titleOk=typeof title==="string"||title===null||title===undefined||
    (typeof title==="number"&&!title)||title===false;
  const colorOk=typeof colorRu==="string"||colorRu===null||colorRu===undefined||colorRu==="";
  const sizeOk=typeof size==="string"||typeof size==="number"||size===null||size===undefined;
  if(snapR.unread.size||snap.inputUnreadable||!titleOk||!colorOk||!sizeOk)
    return["标题输入不可读"];
  const errs=[],t=typeof title==="string"?title:"";
  if(snap.kids&&(t.length<85||t.length>112))errs.push("童装标题须85-112字符，现"+t.length);
  if(!snap.kids&&(t.length<45||t.length>160))errs.push("标题长度须45-160字符，现"+t.length);
  if(!/^[А-ЯЁ]/.test(t)||/[А-ЯЁ]/.test(t.slice(1)))errs.push("首字母大写其余小写");
  if(/[A-Za-z\u4e00-\u9fff]/.test(t)||/(?:бренд|артикул|арт\.|модель\s*№)/i.test(t))
    errs.push("标题不得含品牌、拉丁/中文或参数品名");
  if(/[!?;:"«»()\[\]{}|/\\*]/.test(t)||/\d\s*[хxX]\s*\d/.test(t)||/\p{Extended_Pictographic}/u.test(t))
    errs.push("只用逗号连字符、无emoji、尺寸乘号须用×");
  if(!t.includes(","))errs.push("须逗号属性串");
  const head=t.split(",")[0].toLowerCase();
  if(snap.category&&!head.startsWith(snap.category.toLowerCase()))errs.push("标题须品类开头");
  if(snap.audience&&!head.includes(snap.audience))errs.push("标题须带人群");
  if(colorRu&&!head.endsWith(colorRu.toLowerCase()))errs.push("颜色须紧跟品类工艺在逗号前末尾");
  const spec=f?penguinSpec(snap,size):"";
  if(spec&&!t.toLowerCase().endsWith(spec))errs.push("尺码规格须最末："+spec);
  if(((t.match(/рост\s+\d/gi)||[]).length+(t.match(/размер\s+\d/gi)||[]).length)>1)errs.push("尺码只写单码");
  if(f&&!snap.craftKnown&&DECOR_CRAFT_RE.test(t))
    errs.push("实物原则：绣花/图案/工艺无属性或图片证据，不得进标题");
  return errs}
function validatePenguinHashtags(tags,f){
  const snapR=factsSnap(f,["audience"],["craftKnown","kids","inputUnreadable"]);
  const snap=snapR.s,errs=[];
  let isA=false;try{isA=Array.isArray(tags)}catch(_e){return["标签输入不可读"]}
  const list=[];let len=0,tagsUnread=false;
  if(isA){
    try{len=tags.length}catch(_e){tagsUnread=true}
    if(!Number.isInteger(len)||len<0)tagsUnread=true;
    else if(len>10000)tagsUnread=true;
    else for(let i=0;i<len;i++){
      let t;try{t=tags[i]}catch(_e){tagsUnread=true;continue}
      list.push(t)}}
  if(snapR.unread.size||snap.inputUnreadable||tagsUnread)errs.push("标签输入不可读");
  const strTags=list.filter(t=>typeof t==="string");
  if(f&&!snap.craftKnown&&strTags.some(t=>DECOR_CRAFT_RE.test(t)))
    errs.push("实物原则：绣花/图案/工艺无属性或图片证据，不得进标签");
  if(len<4||len>8)errs.push("标签须4-8个，现"+len);
  for(const t of list){
    if(typeof t!=="string"||!/^#[а-яё0-9]+(_[а-яё0-9]+)+$/.test(t)||t.length-1>30)
      errs.push("标签须全小写下划线连词且单条≤30字符："+
        (typeof t==="string"||typeof t==="number"||typeof t==="boolean"?t:"[非字符串]"))}
  if(f&&(snap.audience||snap.kids)&&!strTags.some(t=>/(?:девоч|мальч|детск|малыш|женск|мужск)/.test(t)))
    errs.push("标签须必带人群词");
  return errs}
function cleanHashtags_raw(list){
  const items=typeof list==="string"?list.split(/[\s,;]+/).filter(Boolean):Array.isArray(list)?safeArrayItems(list):[];
  const out=[];for(const raw of items){
    let t=safe(raw,60).toLowerCase().replace(/^#+/,"").replace(/[\s-]+/g,"_").replace(/[^а-яё0-9_]/g,"")
      .replace(/^_+|_+$/g,"").replace(/_+/g,"_");
    if(!/[а-яё]/.test(t)||!/^[а-яё0-9]+(_[а-яё0-9]+)+$/.test(t)||t.length>30)continue; /* 禁截断词：超30整条丢弃不切 */
    t="#"+t;
    if(!out.includes(t))out.push(t);if(out.length>=8)break}
  return out}
function generateListingCopy_raw(item,selSkus,opts){
  opts=opts&&typeof opts==="object"&&!Array.isArray(opts)?opts:{};const f=itemFacts(item),missing=[];
  if(f.inputUnreadable)return{ok:false,code:"invalid_options",titleRu:"",hashtags:[],
    descriptionRu:"",variants:[{color:"",size:"",titleRu:"",purchasePrice:null,stock:null}],
    facts:f,missing:["文案生成输入不可读"],source:"rule"};
  if(!f.category)missing.push("品类词未识别（标题里没找到已知品类），俄文标题待人工补");
  if(!f.materialKnown)missing.push("材质成分采集未明写，未编造，简介/属性留空待拿样确认");
  const variants=(Array.isArray(selSkus)&&selSkus.length?selSkus:[null]).map(raw=>{
    const sku=raw&&typeof raw==="object"&&!Array.isArray(raw)?raw:null;
    const vals=sku?skuAxisValues(sku):{};
    const fb=k=>{if(!sku)return"";const v=safeGet(sku,k);
      return v===UNREADABLE||typeof v!=="string"?"":v.trim()};
    const colorCn=vals["颜色"]||fb("颜色")||fb("color"),size=vals["尺码"]||fb("尺码")||fb("size");
    const colorRu=ruColorOf(colorCn);
    const specCn=vals["规格"]||vals["款式"]||fb("规格")||fb("款式")||fb("specValue");
    const specRu=teachingSpecRu(specCn);
    return{color:colorCn,size,spec:specCn,specRu,titleRu:penguinTitle(f,colorRu,size,specRu),
      purchasePrice:sku?optPrice(sku.price):null,
      stock:null /* 变体库存默认100，不用采集源库存，口头指定才覆盖 */}});
  const hashtags=penguinHashtags(f);
  const descriptionSuffix=opts.descriptionSuffix;
  const base=[f.category||"Товар",f.audience].filter(Boolean).join(" ");
  if(f.teachingGift&&f.category){
    const colorList=[...new Set(variants.map(v=>ruColorOf(v.color)).filter(Boolean))];
    let desc=[base+(f.portable?" портативный":"")+
        " поможет ребёнку внимательнее рассматривать окружающий мир и задавать вопросы о том, как всё устроено.",
      "Подойдёт для первых опытов и школьных проектов дома и в школе.",
      colorList.length?"Цвет: "+colorList.join(", ")+".":"",
      f.giftPackaging?"Модель в подарочной упаковке — готовый обучающий подарок ребёнку на день рождения, Новый год или другой праздник.":
        "Это обучающий подарок для юных любителей науки и творчества.",
      "Перед первым использованием взрослому стоит показать ребёнку, как аккуратно обращаться с изделием.",
      "Доставка из Китая, срок около 30 дней."].filter(Boolean).join(" ");
    if(descriptionSuffix)desc=appendDescriptionSuffix(desc,{content:descriptionSuffix});
    if(!f.craftKnown)desc=stripCraftDescription(desc);
    if(variants.length>1&&new Set(variants.map(v=>v.titleRu)).size<variants.length)
      missing.push("多变体标题未区分（规格/款式名未俄化或颜色未识别），确认前补变体区分段，不机译款式名");
    return{titleRu:variants[0].titleRu,hashtags,descriptionRu:desc,variants,facts:f,missing,source:"rule"}}
  let descriptionRu=[base+".",
    variants.some(v=>v.color)?"Цвета: "+[...new Set(variants.map(v=>ruColorOf(v.color)).filter(Boolean))].join(", ")+".":"",
    variants.some(v=>v.size)?"Размеры: "+[...new Set(variants.map(v=>v.size).filter(Boolean))].join(", ")+".":"",
    f.materialKnown&&f.material?"Материал: "+(f.pureCotton?"100% хлопок":f.material)+".":"",
    "Доставка из Китая, срок около 30 дней."].filter(Boolean).join(" ").replace(/\s*:\s*\.\s*/g," ");
  if(descriptionSuffix)descriptionRu=appendDescriptionSuffix(descriptionRu,{content:descriptionSuffix});
  if(!f.craftKnown)descriptionRu=stripCraftDescription(descriptionRu);
  return{titleRu:variants[0].titleRu,hashtags,descriptionRu,variants,facts:f,missing,source:"rule"}}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function generateListingCopy(item,selSkus,opts){try{return generateListingCopy_raw(item,selSkus,opts)}catch(_e){
  try{const r=generateListingCopy_raw(item,selSkus,{});r.missing.push("文案选项不可读，简介后缀未采用");return r}catch(_e2){
  return{ok:false,code:"invalid_options",titleRu:"",hashtags:[],descriptionRu:"",
    variants:[{color:"",size:"",titleRu:"",purchasePrice:null,stock:null}],facts:{},
    missing:["文案生成输入不可读"],source:"rule"}}}}
/* 教学变体规格俄化：只译有实物证据的计数规格（颗/图案/人仔/颗装），款式名不机译不编造 */
function teachingSpecRu(specCn){
  const t=typeof specCn==="string"?specCn:"";if(!t)return"";
  const parts=[];
  const grab=(re,unit)=>{const mm=t.match(re);if(mm)parts.push(mm[1]+" "+unit)};
  grab(/(\d+)\s*颗(?!装)/,"деталей");grab(/(\d+)\s*图案/,"картинок");grab(/(\d+)\s*人仔/,"фигурок");
  if(!parts.length)grab(/(\d+)\s*颗装/,"шт. в наборе");
  return parts.join(", ")}
function ruColorOf(colorCn){
  if(!colorCn)return"";
  if(Object.prototype.hasOwnProperty.call(RU_COLORS,colorCn))return RU_COLORS[colorCn];
  const hit=ruFromDict(colorCn,Object.entries(RU_COLORS).sort((a,b)=>b[0].length-a[0].length));
  if(hit)return hit;
  /* 营销色名尾字（浪漫粉/清新绿类未收录变体）：尾字是颜色字才映射，不猜 */
  const tail={"粉":"розовый","绿":"зелёный","紫":"фиолетовый","黄":"жёлтый","蓝":"синий",
    "红":"красный","灰":"серый","橙":"оранжевый"}[colorCn.slice(-1)];
  return tail||""}
/* 实物原则简介：无工艺证据时按换行与句末标点切句，去掉含绣花/蕾丝/印花/条纹/手工等装饰词的句子（含 вышитый 等变格），保留换行段落 */
const DECOR_CRAFT_RE=/(?:выши[вть]|кружев|принт|полоск|полосат|ажурн|пайет|страз|аппликац|ручн(?:ой|ая|ую|ые)\s*(?:[_\s]+(?:работ|выши[вть]))?|ручной[_\s]работы)/iu;
function stripCraftDescription(text){
  const raw=typeof text==="string"?text:
    ((typeof text==="number"||typeof text==="boolean")&&text?String(text):"");
  return raw.split(/\r?\n/).map(line=>line.split(/(?<=[.!?。！？])\s*/)
    .map(s=>s.trim()).filter(s=>s&&!DECOR_CRAFT_RE.test(s)).join(" ").replace(/\s+/g," ").trim())
    .filter(Boolean).join("\n").trim()}
function parseOralListInstruction(text,items){
  const cleaned=cleanInstructionText(text,"口头指令不能为空，如“上架最新采集的开衫到口袋里的纽扣，只上白色粉色110到140”");
  if(cleaned.error)return{error:cleaned.error};
  const raw=cleaned.raw;
  /* 口头带图片 https URL：采纳为各变体主图（第一张）；证据/原图口头确认：门禁通过并记录来源 */
  const imageUrls=[...new Set((raw.match(/https:\/\/[^\s，,。；;」』"']+/g)||[])
    .map(u=>u.replace(/[)）]+$/,"")).filter(u=>u.length<=2000))].slice(0,10);
  const evidenceReady=/证据(已|已经)?(就绪|做好|齐全|完成|备好)|evidence\s*ready/i.test(raw);
  const originalsApproved=/原图(已|已经)?(批准|通过|批了|确认|就绪)|已批准原图|批图(已)?通过/i.test(raw);
  const purchaseConfirmed=/采购价(?:格)?(?:已|已经)?确认|采购价(?:格)?是对的|价格是对的/.test(raw);
  /* 包装借用/佣金假设明示接受（只对当次预览有效，值变须重新口头确认） */
  const negatedBefore=kw=>new RegExp("(?:不要|别|未|没|不|是否)[^，。；]{0,8}"+kw).test(raw)||
    new RegExp(kw+"[^，。；]{0,8}(?:吗|？|\\?)").test(raw);
  const packageAccepted=/包装(?:借用|假设|尺寸)?(?:已|已经)?(?:确认|接受|认可)/.test(raw)&&!negatedBefore("包装");
  const commissionAccepted=/佣金(?:率)?(?:假设)?(?:已|已经)?(?:确认|接受|认可)/.test(raw)&&!negatedBefore("佣金");
  const setMerge=/合并(成)?套装|套装(合并|上架)|合并一卡/.test(raw);
  const out={raw,store:/口袋里的纽扣|Пуговка|新店/.test(raw)?"new":/TimeLife|老店/i.test(raw)?"old":"",
    latest:/最新|刚采集|刚采的|最后采集/.test(raw),setMerge,keyword:"",overrides:{},
    imageUrls,evidenceReady,originalsApproved,purchaseConfirmed,packageAccepted,commissionAccepted,
    gateSource:(evidenceReady||originalsApproved||purchaseConfirmed)?"oral-instruction":""};
  const li=parseListingInstruction(raw);if(!li.error)Object.assign(out.overrides,li.patch);
  if(out.overrides.store)out.store=out.overrides.store;
  let m=raw.match(/(?:卡价|卡|售价|卖价)\s*[¥￥]?\s*(\d+(?:\.\d+)?)/);if(m)out.overrides.targetCard=Number(m[1]);
  m=raw.match(/(?:最高价|价格上|价格)\s*[¥￥]?\s*(\d+(?:\.\d+)?)/);if(m)out.overrides.highest=Number(m[1]);
  m=raw.match(/利润率\s*(\d+(?:\.\d+)?)\s*%/);if(m)out.overrides.profitRate=Number(m[1])/100;
  if(/含\s*2027\s*(?:增值)?税|含税\s*20%|含增值税/.test(raw))out.overrides.priceTier="vat20";
  else if(/现在\s*25%|不含税/.test(raw))out.overrides.priceTier="now25";
  m=raw.match(/每件(?:纯?净利润|利润)?(?:不低于|不少于|至少赚?|>=|≥)\s*[¥￥]?\s*(\d+(?:\.\d+)?)/);
  if(m)out.overrides.minProfitPerItem=Number(m[1]);
  m=raw.match(/(\d+(?:\.\d+)?)\s*倍/);if(m)out.overrides.priceMultiplier=Number(m[1]);
  m=raw.match(/库存\s*(\d+)/);if(m)out.overrides.stock=Number(m[1]);
  m=raw.match(/模板\s*[「『"]?([^\s」』"，,]+)/);if(m)out.templateName=m[1];
  let kw=raw.replace(/https:\/\/[^\s，,。；;」』"']+/g," ")
    .replace(/证据(已|已经)?(就绪|做好|齐全|完成|备好)|原图(已|已经)?(批准|通过|批了|确认|就绪)|已批准原图|批图(已)?通过|采购价(?:格)?(?:已|已经)?确认|采购价(?:格)?是对的|价格是对的|包装(?:借用|假设|尺寸)?(?:已|已经)?(?:确认|接受|认可)|佣金(?:率)?(?:假设)?(?:已|已经)?(?:确认|接受|认可)|主图|图片/g," ")
    .replace(/含\s*2027\s*(?:增值)?税|含税\s*20%|含增值税|现在\s*25%|不含税|每件(?:纯?净利润|利润)?(?:不低于|不少于|至少赚?|>=|≥)\s*[¥￥]?\s*\d+(?:\.\d+)?/g," ")
    .replace(/合并(成)?套装|套装(合并|上架)|合并一卡/g," ")
    .replace(/上架|上到|发到|到|最新采集的?|刚采集的?|采集的?|口袋里的纽扣|Пуговка в кармашке|TimeLife Gear|新店|老店|只上|只上架|全部|所有规格|规格|颜色|尺码|库存\s*\d+|卡价\s*[¥￥]?\s*\d+(?:\.\d+)?|卡\s*[¥￥]?\s*\d+(?:\.\d+)?|售价\s*[¥￥]?\s*\d+(?:\.\d+)?|最高价\s*[¥￥]?\s*\d+(?:\.\d+)?|价格上\s*[¥￥]?\s*\d+(?:\.\d+)?|价格\s*[¥￥]?\s*\d+(?:\.\d+)?|利润率\s*\d+(?:\.\d+)?\s*%|\d+(?:\.\d+)?\s*倍|仓库\s*(?:ID)?\s*\d+|类目\s*(?:ID)?\s*\d+|类型\s*(?:ID)?\s*\d+|模板\s*[^\s，,]+/gi," ")
    .replace(/[，,、。；;：:「」『』"']/g," ").replace(/\s+/g," ").trim();
  // 去掉颜色/尺码词，剩下的当标题关键词
  for(const c of Object.keys(RU_COLORS))kw=kw.split(c).join(" ");
  kw=kw.replace(/\b\d{2,3}\s*(?:cm|码)?\b/gi," ").replace(/\s+/g," ").trim();
  out.keyword=kw;
  const itemsSnap=pureArr(items,10000);
  const list=itemsSnap.notArray?[]:itemsSnap.items;
  const rawLen=list.length+itemsSnap.bad;
  let item=null,candidates=[];
  const validId=v=>(typeof v==="string"&&v)||(typeof v==="number"&&Number.isFinite(v))?v:"";
  if(!itemsSnap.truncated&&out.latest&&list.length){
    const dated=[];
    for(const it of list){
      if(!pureObj(it))continue;
      let dv=safeGet(it,"collectedAt");
      if(dv===UNREADABLE)continue;
      if(!dv){dv=safeGet(it,"receivedAt");if(dv===UNREADABLE)continue}
      const ds=pureStr(dv);
      if(dv&&ds===null)continue;
      dated.push({it,ds:ds||""})}
    dated.sort((a,b)=>b.ds.localeCompare(a.ds));
    if(dated.length)item=dated[0].it;
  }else if(!itemsSnap.truncated&&kw){
    const toks=kw.split(/\s+/).filter(t=>t.length>=2);
    const scored=[];
    for(const it of list){
      if(!pureObj(it))continue;
      const tv=safeGet(it,"title");
      if(tv===UNREADABLE)continue;
      const title=pureStr(tv);
      if(tv&&title===null)continue;
      const score=toks.filter(t=>(title||"").includes(t)).length;
      if(score>0)scored.push({it,title:title||"",score})}
    scored.sort((a,b)=>b.score-a.score);
    if(scored.length&&(!scored[1]||scored[0].score>scored[1].score))item=scored[0].it;
    else if(scored.length)candidates=scored.slice(0,5).map(x=>{
      const idv=safeGet(x.it,"id");
      return{id:idv===UNREADABLE?"":validId(idv),title:x.title}});
  }
  if(!item&&rawLen===1&&list.length===1&&pureObj(list[0]))item=list[0];
  let itemId="";
  if(item){const idv=safeGet(item,"id");itemId=idv===UNREADABLE?"":validId(idv)}
  return{...out,itemId,candidates}}
/* ERP 默认规则（用户 2026-12-19 定）：所有用户使用直接生效，不做个人开关、不需配置，
   任何口头指令/模板/个人设置都不能关闭或覆盖。生图策划提示词、预览 notes、弹窗文案统一引用。 */
const IMAGE_GENERATION_RULES=[
 "实物与特写参考：生图前必须先读懂原商品图，这是最基本根据；原商品是啥样，生成图就用那种，不随意想象、不画蛇添足。刺绣/图案/工艺/结构等细节卖点，先从原商品图裁出特写参考图（必要时拼成合成参考图）并作为生图参考传入，完全按特写样式生成；数量、位置、样式、颜色、针法/材质在提示词里写死（如绣花几朵、左右各几朵、几瓣、线圈还是平绣），生成后逐项数、逐项核，不符重做。无实物证据不添加（纯色款不加绣花）；标题/标签/简介同此，无证据工艺词不写。",
 "卖点特写详情图：刺绣等细节卖点，详情图单独有一张特写展示（放大该细节、纹理针法清晰、配柔和俄文小字），不只在主图/场景图里带过；特写同样按原商品特写参考生成、同色不串色。",
 "Logo 与徽章贴入：Logo 用店铺原图（透明底）后期贴入，不让 AI 重绘、不生成文字版 Logo；生成图先出无 Logo 无徽章的干净原图并保留底稿，再贴入——徽章右上角、店铺 Logo 右下角；贴前先批一张样张再批量。徽章按类目（2026-12-23 定）：只有服装类用2027春季新款徽章«НОВИНКА 2027 ВЕСНА»，教学礼物类（显微镜/实验/玩具等）用«ЛУЧШИЙ ОБУЧАЮЩИЙ ПОДАРОК 2027»，其他类目未定不乱贴、问用户。",
 "单色上架：只上架一个颜色时，全部图片（主图/详情/场景/特写）都用这个颜色，不混其他颜色规格图；多颜色时每规格专属主图、详情图不得串色。",
 "场景与模特：多用场景图生成；模特图尽可能贴近生活（放学路、窗边看书、幼儿园、早餐等日常抓拍），姿势每张不同，不要生硬摆拍。",
 "内容评级强制 >80：所有上架商品评分必须 80 分以上，预览估算 ≤80 拦截提交并补分，上架后直读核分。",
 "多变体合并：同商品多变体自动带同合并键（属性 8292 Название модели 同值）并成一卡；每变体专属主图、规格标注区分、不串色。",
 "赠礼字样同步：礼盒装标题与主图标注同用«в подарочной упаковке»；无额外赠品证据禁用«в подарок»防误解另送赠品。",
 "跨境证书与检测参数图：原商品跨境证书区逐份核，覆盖型号含本款且PASS才可详情图加检测参数图（标准/机构/报告号照原文）并在简介列参数；无证书或型号不含，文案不写检测结论、不写EAC、不写成分无毒。规格名与规格图实物对不上必须停下等用户选款确认，不擅自提交。上架后弹性候选滞后巡查出现即加入守卡价；ERP提交价翻倍须API调回并直读验证。"];
/* 导出纯函数入参门禁（2026-12-23 Antigravity claude-sonnet-5-5-low 做设计、小胖娃儿落盘）：
   撤销 Proxy/throwing getter/throwing toString/valueOf 不抛错；被采用字段单读、未采用不读；
   不可读 fail-closed 不编造（颜色未知不误判单色、合并键不可读不与他人同键、字典不误命中、
   属性值不可读回空待补）。合法语义不变。 */
function pureStr(v){return typeof v==="string"?v:(typeof v==="number"&&Number.isFinite(v))||typeof v==="boolean"?String(v):null}
function pureField(o,k){if(o===null||o===undefined)return undefined;let own;try{own=Object.prototype.hasOwnProperty.call(o,k)}catch(_e){return UNREADABLE}return own?safeGet(o,k):undefined}
function pureArr(a,cap){
  let isArr;try{isArr=Array.isArray(a)}catch(_e){return{items:[],bad:1,truncated:false,notArray:false}}
  if(!isArr)return{items:[],bad:0,truncated:false,notArray:true};
  const len=safeGet(a,"length");
  if(len===UNREADABLE||!Number.isInteger(len)||len<0)return{items:[],bad:1,truncated:false,notArray:false};
  const n=Math.min(len,cap),items=[];let bad=0;
  for(let i=0;i<n;i++){const v=safeGet(a,i);if(v===UNREADABLE){bad++;continue}items.push(v)}
  return{items,bad,truncated:len>cap,notArray:false}}
function imageRulesForColors(colors){
  const snap=pureArr(colors,10000);
  const list=[...new Set(snap.items.filter(c=>typeof c==="string"||typeof c==="number").map(c=>String(c).trim()).filter(Boolean))];
  const rules=[...IMAGE_GENERATION_RULES];
  /* 颜色集不可读/截断：未知不误判单色或多色，保留默认规则 */
  if(snap.bad||snap.truncated)return rules;
  if(list.length===1)rules[3]="单色上架（本次只上「"+list[0]+"」）：全部图片（主图/详情/场景/特写）都用"+list[0]+"，不混其他颜色规格图，采集图里其他颜色一律不用。";
  else if(list.length>1)rules[3]="多色上架（本次颜色："+list.join("、")+"）：每规格专属主图，详情/场景/特写图按对应颜色生成，不得串色、不得混其他未上架颜色。";
  return rules}
function buildImagePlanPrompt(plan,colors){
  let planOk=false;try{planOk=!!plan&&typeof plan==="object"&&!Array.isArray(plan)}catch(_e){planOk=false}
  const shotsRaw=planOk?pureField(plan,"shots"):undefined;
  const snap=shotsRaw===UNREADABLE?{items:[]}:pureArr(shotsRaw,10000);
  const shotLines=[];
  for(const sh of snap.items){
    let ok=false;try{ok=!!sh&&typeof sh==="object"&&!Array.isArray(sh)}catch(_e){ok=false}
    if(!ok)continue;
    const parts=[];
    for(const k of["kind","title","copyRu","note"]){
      const v=pureField(sh,k);if(v===UNREADABLE||!v)continue;
      const t=pureStr(v);if(t)parts.push(t)}
    shotLines.push((shotLines.length+1)+". "+parts.join(" | "))}
  const shots=shotLines.join("\n");
  const dl=planOk?pureField(plan,"designLanguage"):undefined;
  const ins=planOk?pureField(plan,"instruction"):undefined;
  const dlT=dl===UNREADABLE||!dl?null:pureStr(dl),insT=ins===UNREADABLE||!ins?null:pureStr(ins);
  return "【微光ERP默认生图规则·所有用户直接生效·不可关闭】\n"+
    imageRulesForColors(colors).map((r,i)=>(i+1)+") "+r).join("\n")+
    (dlT?"\n原商品设计语言（按原图读懂后填写）："+dlT:"")+
    (insT?"\n口头指令（与默认规则冲突时以默认规则为准）："+insT:"")+
    (shots?"\n分镜：\n"+shots:"")}
/* 合并键：属性 8292「Название модели」同值变体并成一卡（实测已合并开衫
   G.ice.261216.01 含 8292=GIRLS-COTTON-CARDIGAN-795912748663、model count=12；
   黑款四变体缺 8292 时 count 各=1，补同值后 count=4）。按采集源生成稳定键：
   优先源链接 offer 数字 ID，同源分批上架自动并卡；无源 ID 用采集件 id。 */
const MERGE_MODEL_ATTR_ID=8292;
function mergeModelKey(item){
  if(!item)return "GLIMMER-MODEL";
  const urlRaw=pureField(item,"url");
  if(urlRaw===UNREADABLE)return null;
  let url=pureStr(urlRaw);
  if(urlRaw&&url===null)return null;
  url=url||"";
  if(!urlRaw){
    const srcRaw=pureField(item,"sourceUrl");
    if(srcRaw===UNREADABLE)return null;
    url=pureStr(srcRaw);
    if(srcRaw&&url===null)return null;
    url=url||""}
  const m=url.match(/offer\/(\d{6,})/)||url.match(/(\d{9,})/);
  if(m)return "GLIMMER-"+m[1];
  const idRaw=pureField(item,"id");
  if(idRaw===UNREADABLE)return null;
  const idT=pureStr(idRaw);if(idRaw&&idT===null)return null;
  const id=(idT||"").replace(/[^A-Za-z0-9_-]+/g,"-").replace(/^-+|-+$/g,"");
  return "GLIMMER-"+(id||"MODEL").toUpperCase()}
function desiredAttrValue(name,copy,vals){
  const nameT=pureStr(name);if(nameT===null)return "";
  name=nameT;
  /* 懒读缓存：仅命中分支才读对应字段，未采用不读；不可读回空待补不编造 */
  const cache=new Map();
  const get=(o,k)=>{const key=(o===copy?"c":o===vals?"v":"f")+":"+k;
    if(!cache.has(key))cache.set(key,pureField(o,k));return cache.get(key)};
  const facts=()=>{const f=get(copy,"facts");return f===UNREADABLE?null:f};
  const fact=k=>{const f=facts();if(f===null||f===undefined)return UNREADABLE;return get(f,k)};
  const valStr=k=>{const v=get(vals,k);if(v===UNREADABLE)return null;return pureStr(v)||""};
  const copyStr=k=>{const v=get(copy,k);return v===UNREADABLE?"":(pureStr(v)||"")};
  if(/бренд|品牌/i.test(name))return "Нет бренда";
  if(/^(название|名称)$/i.test(name.trim()))return copyStr("titleRu");
  if(/包装尺寸|размер упаковки/i.test(name))return copyStr("packageDims");
  if(/尺寸，毫米|размер.*мм/i.test(name))return copyStr("packageDimsMm");
  if(/元件数量|количество деталей/i.test(name)){
    const sp=valStr("规格")||valStr("款式");if(sp===null)return "";
    const mm=sp.match(/(\d+)\s*颗(?!装)/);return mm?mm[1]:""}
  if(/实验数量|количество экспериментов/i.test(name)){
    const sp=valStr("规格")||valStr("款式");if(sp===null)return "";
    const mm=sp.match(/(\d+)\s*图案/);return mm?mm[1]:""}
  if(/название цвета|颜色名称/i.test(name)){
    const c=valStr("颜色");if(c===null||!c)return "";
    const ru=ruColorOf(c);
    return ru?ru.charAt(0).toUpperCase()+ru.slice(1):""}
  if(/целевая аудитория|目标受众/i.test(name)){
    const k=fact("kids");return k===UNREADABLE?"":k?"Дети":""}
  if(/вес с упаковкой|含包装重量/i.test(name)){
    const w=get(copy,"packageWeightG");
    return typeof w==="number"&&Number.isFinite(w)&&w>0&&w<=100000?String(Math.round(w)):""}
  if(/название модели|型号名称/i.test(name))return copyStr("modelName");
  if(/обложка|视频封面/i.test(name))return copyStr("videoCoverUrl");
  if(/видео.*ссылка|视频.*链接/i.test(name))return copyStr("videoUrl");
  if(/видео.*заголовок|视频.*标题/i.test(name))return copyStr("videoUrl")?copyStr("titleRu"):"";
  if(/json|富内容/i.test(name))return copyStr("richContentJson");
  if(/размер производителя|производителя.*размер/i.test(name)){
    const z=valStr("尺码");return z===null?"":z.replace(/\s*cm$/i,"").trim()}
  /* 11650 заводских упаковок/23249 товара в УЕИ：每 SKU 一件一包为定义值，
     不因标题含套装留空（2026-12-23 live 21 款均填 1）；其余数量仍走证据门禁 */
  if(/заводских упаковок|товара в уеи|原厂包装数量|统一计量单位/i.test(name))return "1";
  if(/количество|кол-?во|штук в упаковке|包装数量|商品数量/i.test(name)){
    const t=fact("title");if(t===UNREADABLE)return "";
    return /套装|件套|多入|组合装|\d+\s*件|\d+\s*个装/.test(pureStr(t)||"")?"":"1"}
  if(/страна|происхожд|изготов|原产国/i.test(name)){
    const t=fact("title");if(t===UNREADABLE)return "";
    return /进口|日本制|韩国制|德国制|美国制/.test(pureStr(t)||"")?"":"Китай"}
  if(/состав/i.test(name)){
    const mk=fact("materialKnown");if(mk===UNREADABLE||!mk)return "";
    const pc=fact("pureCotton");if(pc===UNREADABLE)return "";
    if(pc)return "Хлопок 100%";
    const mat=fact("material");return mat===UNREADABLE?"":(pureStr(mat)||"")}
  if(/цвет|商品颜色/i.test(name)){
    const c=valStr("颜色");if(c===null)return "";
    return ruColorOf(c)}
  if(/российский размер/i.test(name)){
    const z=valStr("尺码");if(z===null)return "";
    const raw=z.trim(),h=Number((raw.match(/\d{2,3}/)||[])[0]);
    const ru=ruKidsSize(h);return ru?ru+"/"+h:raw.replace(/cm$/i," см").trim()}
  if(/размер/i.test(name)){
    const z=valStr("尺码");return z===null?"":z.replace(/cm$/i," см").trim()}
  if(/пол/i.test(name)){const g=fact("gender");return g===UNREADABLE?"":(pureStr(g)||"")}
  if(/материал/i.test(name)){
    const mk=fact("materialKnown");if(mk===UNREADABLE||!mk)return "";
    const mat=fact("material");return mat===UNREADABLE?"":(pureStr(mat)||"")}
  if(/сезон/i.test(name)){
    const sp=fact("spring");if(sp===UNREADABLE)return "";
    if(sp)return "Весна";
    const se=fact("season");if(se===UNREADABLE)return "";
    return se==="осенний"?"Осень":se==="зимний"?"Зима":se==="летний"?"Лето":""}
  if(/тип|^类型$/i.test(name)){const c=fact("category");return c===UNREADABLE?"":(pureStr(c)||"")}
  if(/аннотац|описание/i.test(name)){
    const d=get(copy,"descriptionRu");return d===UNREADABLE?"":(pureStr(d)||"")}
  if(/хештег|тег/i.test(name)){
    const tags=get(copy,"hashtags");if(tags===UNREADABLE)return "";
    const snap=pureArr(tags,10000);if(snap.notArray||snap.bad||snap.truncated)return "";
    const parts=[];for(const t of snap.items){const x=pureStr(t);if(x===null)return "";parts.push(x)}
    return parts.join(" ")}
  return ""}
const normDictVal=v=>{const t=pureStr(v);return(t===null?"":t).toLowerCase().replace(/ё/g,"е")
  .replace(/[^a-zа-я0-9\u4e00-\u9fff]+/gi," ").trim()};
const dictList=values=>{
  const snap=pureArr(values,10000);if(snap.bad||snap.truncated)return null;const out=[];
  for(const v of snap.items){
    if(!v||(typeof v!=="object"&&typeof v!=="function"))continue;
    let idRaw=pureField(v,"id");
    if(idRaw===UNREADABLE)return null;
    if(idRaw===null||idRaw===undefined){idRaw=pureField(v,"dictionary_value_id");
      if(idRaw===UNREADABLE)return null;
      if(idRaw===null||idRaw===undefined){idRaw=pureField(v,"dictionaryValueId");
        if(idRaw===UNREADABLE)return null}}
    let id=NaN;
    if(typeof idRaw==="number"){if(Number.isSafeInteger(idRaw)&&idRaw>0)id=idRaw}
    else if(typeof idRaw==="string"){const t=idRaw.trim();
      if(/^\d+$/.test(t)){const n=Number(t);if(Number.isSafeInteger(n)&&n>0)id=n}}
    if(!Number.isSafeInteger(id)||id<=0)continue;
    let valRaw=pureField(v,"value");if(valRaw===UNREADABLE)return null;
    if(!valRaw){valRaw=pureField(v,"name");if(valRaw===UNREADABLE)return null}
    const value=safe(valRaw,200);if(!value)continue;
    out.push({id,value})}
  return out};
/* 童装俄码按身高映射：字典实际值形如 28/110（110cm→28），每 +6cm 俄码 +2 */
function ruKidsSize(height){
  const h=typeof height==="number"?height:
    typeof height==="string"&&/^\s*\d+(?:\.\d+)?\s*$/.test(height)?Number(height):NaN;
  if(!Number.isFinite(h)||h<70||h>180)return null;
  return 28+Math.round((h-110)/6)*2}
function parseSizeDesired(desired){
  const nums=((pureStr(desired)||"").match(/\d+(?:[.,]\d+)?/g)||[]).map(x=>Number(x.replace(",",".")));
  if(!nums.length)return{ru:null,height:null};
  const height=nums.find(n=>n>=70&&n<=190)||null;
  const ru=nums.find(n=>n>=14&&n<=60)||(height?ruKidsSize(height):null);
  return{ru,height}}
const BRANDLESS_PHRASES=["нет бренда","без бренда","бренда нет","бренд отсутствует",
  "отсутствует бренд","без торговой марки","нет торговой марки","торговая марка отсутствует",
  "no brand","unbranded","brandless","no name","noname",
  "无品牌","没有品牌","未标品牌","品牌缺失"];
const BRANDLESS_EXACT=["нет","отсутствует","не указан","не указано","без марки",...BRANDLESS_PHRASES];
function isBrandless(v){const raw=(pureStr(v)||"").trim(),n=normDictVal(raw);
  if(raw==="-"||raw==="—")return true;
  return BRANDLESS_EXACT.includes(n)||BRANDLESS_PHRASES.some(p=>n.includes(p))}
/* 已知无品牌字典值兜底：现有女童开衫上架 payload 属性31=126745801「Нет бренда」
   （attrs-template 2026-12-16 erp_attr_resolve 核实）。字典分页搜不到时才用，不拿真品牌冒充。 */
const KNOWN_BRANDLESS={31:{id:126745801,value:"Нет бренда"}};
function brandlessScore(v){const n=normDictVal(v.value);
  if(BRANDLESS_PHRASES.includes(n))return 100;
  if(BRANDLESS_PHRASES.some(p=>n.includes(p)))return 90;
  if(BRANDLESS_EXACT.includes(n)||(pureStr(v&&v.value)||"").trim()==="-")return 80;
  return 0}
function sizeScore(v,ru,height,isRuSize){
  const vv=pureStr(v&&v.value)||"";
  const nums=(vv.match(/\d+(?:[.,]\d+)?/g)||[]).map(x=>Number(x.replace(",",".")));
  if(!nums.length)return 0;
  const heights=nums.filter(n=>n>=70&&n<=190),rus=nums.filter(n=>n>=14&&n<=60);
  if(height&&heights.includes(height))
    return 92+(ru&&rus.includes(ru)?5:0)-(nums.length>2?2:0);
  /* Российский размер 字典候选为纯数字身高码（110/116/122/128/134/140）：
     选最接近且不小于身高的（110→110、120→122、130→134、140→140，已上架开衫映射核实）；
     小于身高不冒充，差距>8 视为无对应码。仅限 Российский размер，不套制造商尺码。 */
  if(isRuSize&&height&&nums.length===1&&heights.length===1&&/^\d+$/.test(vv.trim())){
    const gap=heights[0]-height;
    if(gap>0&&gap<=8)return 90-gap}
  if(height&&heights.length>=2){const lo=Math.min(...heights),hi=Math.max(...heights);
    if(height>=lo&&height<=hi)
      return 86-Math.min(10,(hi-lo)/2)+(height===hi?4:height===lo?1:0)+(ru&&rus.includes(ru)?3:0)}
  if(height&&heights.length===1&&Math.abs(heights[0]-height)<=3&&/см|cm/i.test(vv))
    return 84-Math.abs(heights[0]-height);
  if(ru&&rus.includes(ru)&&!heights.length)return height?84:90;
  return 0}
function matchDictionaryValue(values,desired,attrName){
  const desiredT=pureStr(desired);if(desiredT===null)return null;desired=desiredT;
  const attrT=attrName===null||attrName===undefined?"":pureStr(attrName);
  if(attrT===null)return null;attrName=attrT;
  const d=normDictVal(desired);if(!d&&!isBrandless(desired))return null;
  const list=dictList(values);if(!list)return null;
  /* 品牌：搜 Нет бренда/Без бренда/无品牌等变体 + contains，选不到不拿真品牌冒充 */
  if(isBrandless(desired)){
    const scored=list.map(v=>({v,s:brandlessScore(v)})).filter(x=>x.s>0)
      .sort((a,b)=>b.s-a.s||a.v.value.length-b.v.value.length);
    return scored.length?scored[0].v:null}
  /* Российский размер：按身高数值/区间匹配字典实际值（28/110、104-110 см、纯俄码 28） */
  const isRuSize=/российский размер/i.test(attrName);
  const looksSize=isRuSize||/размер/i.test(attrName)||
    /^\d{2}\s*\/\s*\d{2,3}$/.test(desired.trim())||
    /^\d{2,3}\s*(см|cm)$/i.test(desired.trim());
  if(looksSize){const{ru,height}=parseSizeDesired(desired);
    if(ru||height){const scored=list.map(v=>({v,s:sizeScore(v,ru,height,isRuSize)}))
        .filter(x=>x.s>=80).sort((a,b)=>b.s-a.s||a.v.value.length-b.v.value.length);
      if(scored.length)return scored[0].v;
      if(isRuSize)return null}}
  return list.find(v=>normDictVal(v.value)===d)||
    list.find(v=>{const n=normDictVal(v.value);return n&&(d.includes(n)||n.includes(d))})||
    list.find(v=>{const n=normDictVal(v.value);return n.length>=4&&d.length>=4&&n.slice(0,4)===d.slice(0,4)})||null}
/* 匹配不到时列字典候选：尺码按身高/俄码距离排序，品牌先列含 бренд/марка/品牌 的 */
function dictionaryCandidates(values,desired,attrName,limit){
  const desiredT=pureStr(desired);if(desiredT===null)return[];desired=desiredT;
  const attrT=attrName===null||attrName===undefined?"":pureStr(attrName);
  if(attrT===null)return[];attrName=attrT;
  const limN=typeof limit==="number"?limit:
    typeof limit==="string"&&/^\d+$/.test(limit.trim())?Number(limit.trim()):NaN;
  const list=dictList(values);if(!list)return[];
  const lim=Number.isFinite(limN)&&limN>0?Math.min(Math.floor(limN),10000):12;
  if(isBrandless(desired)){
    const rel=list.filter(v=>/бренд|марка|brand|品牌/i.test(v.value));
    return[...rel,...list.filter(v=>!rel.includes(v))].slice(0,lim).map(v=>v.value)}
  if(/размер/i.test(attrName)||/^\d{2}\s*\/\s*\d{2,3}$/.test(desired.trim())){
    const{ru,height}=parseSizeDesired(desired);
    const dist=v=>{const nums=((pureStr(v&&v.value)||"").match(/\d+(?:[.,]\d+)?/g)||[])
        .map(x=>Number(x.replace(",",".")));
      if(!nums.length)return 1e9;
      const hs=nums.filter(n=>n>=70&&n<=190),rs=nums.filter(n=>n>=14&&n<=60);
      let best=1e9;
      if(height&&hs.length)best=Math.min(best,...hs.map(h=>Math.abs(h-height)));
      if(ru&&rs.length)best=Math.min(best,...rs.map(r=>Math.abs(r-ru)*3));
      return best};
    return[...list].sort((a,b)=>dist(a)-dist(b)||a.value.length-b.value.length)
      .slice(0,lim).map(v=>v.value)}
  return list.slice(0,lim).map(v=>v.value)}
async function fetchDictionaryValues(storeName,categoryId,typeId,attributeId,opts){
  const out=[];let last=0,pages=0,truncated=false,shapeUnknown=false;
  const parsePosInt=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){const t=v.trim();if(!/^\d+$/.test(t))return null;
      const n=Number(t);return Number.isSafeInteger(n)&&n>0?n:null}
    return null};
  const catId=parsePosInt(categoryId);
  if(catId===null)return{...optsBad("字典拉取","categoryId"),message:"字典拉取参数 categoryId 无效",values:out,pages,truncated:true};
  const typeIdN=(typeId===undefined||typeId===null||typeId===0||(typeof typeId==="string"&&(typeId.trim()===""||typeId.trim()==="0")))?0:parsePosInt(typeId);
  if(typeIdN===null)return{...optsBad("字典拉取","typeId"),message:"字典拉取参数 typeId 无效",values:out,pages,truncated:true};
  const attrId=parsePosInt(attributeId);
  if(attrId===null)return{...optsBad("字典拉取","attributeId"),message:"字典拉取参数 attributeId 无效",values:out,pages,truncated:true};
  const snap=optsSnap(opts,["maxPages","matchDesiredList","fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return{...optsBad("字典拉取",snap.bad),values:out,pages,truncated:true};
  const maxPagesN=optsNum(snap.v.maxPages);
  if(maxPagesN===UNREADABLE)return{...optsBad("字典拉取","maxPages"),values:out,pages,truncated:true};
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return{...optsBad("字典拉取","now"),values:out,pages,truncated:true};
  const maxPages=Math.max(1,Math.min(60,maxPagesN||5));
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  let wantRaw=snap.v.matchDesiredList;
  if(wantRaw!==undefined&&wantRaw!==null){
    if(!Array.isArray(wantRaw))return{...optsBad("字典拉取","matchDesiredList"),values:out,pages,truncated:true}}
  else{const md=optsRead(opts,"matchDesired");
    if(md===UNREADABLE)return{...optsBad("字典拉取","matchDesired"),values:out,pages,truncated:true};
    wantRaw=md?[md]:[]}
  const want=wantRaw.filter(Boolean);
  let attrName;
  if(want.length){attrName=optsRead(opts,"attrName");
    if(attrName===UNREADABLE)return{...optsBad("字典拉取","attrName"),values:out,pages,truncated:true}}
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const storeKey=typeof storeName==="string"?("s:"+sha(storeName)):("x:"+typeof storeName+":"+sha(String(storeName)));
  const wantKey=want.length?sha(JSON.stringify(want.map(w=>String(w)))):"";
  const attrNameKey=(want.length&&attrName!==undefined&&attrName!==null)?sha(String(attrName)):"";
  const key=useCache?[storeKey,catId,typeIdN,attrId,maxPages,wantKey,attrNameKey,scope].join(":"):"";
  if(useCache){
    const entry=dictionaryValuesCache[key];
    if(entry&&now-entry.at<DICTIONARY_VALUES_CACHE_TTL_MS)return{...entry.data,cached:true};
    if(dictionaryValuesInflight[key])return dictionaryValuesInflight[key];
  }
  const run=(async()=>{
  for(let page=0;page<maxPages;page++){
    const r=await withMetaReadSlot(()=>lotmiRequest(storeName,"/v1/description-category/attribute/values",
      {description_category_id:catId,type_id:typeIdN,attribute_id:attrId,
       limit:100,last_value_id:last,language:"RU"},snap.v.fetchFn,snap.v.configOverride));
    if(!r.ok)return{ok:false,message:r.message||r.code||"字典拉取失败",values:out,pages,truncated:true,cached:false,generatedAt:new Date(now).toISOString()};
    pages++;
    const d=r.data;
    let vals=null;
    if(d&&(typeof d==="object"||typeof d==="function")){
      const res=pureField(d,"result");
      if(res!==UNREADABLE){
        if(Array.isArray(res))vals=res;
        else if(res&&(typeof res==="object"||typeof res==="function")){
          const rv=pureField(res,"values");
          if(Array.isArray(rv))vals=rv;
          else{const ri=pureField(res,"items");if(Array.isArray(ri))vals=ri}}
        if(!vals){
          const dv=pureField(d,"values");
          if(Array.isArray(dv))vals=dv;
          else{const di=pureField(d,"items");if(Array.isArray(di))vals=di}}}}
    if(!Array.isArray(vals))return{ok:false,shapeUnknown:true,message:"字典拉取响应形状未知",values:out,pages,truncated:true,cached:false,generatedAt:new Date(now).toISOString()};
    if(!vals.length)break;
    const valid=[];
    for(const item of vals){const parsed=dictList([item]);if(parsed&&parsed.length===1)valid.push(item)}
    if(!valid.length)return{ok:false,shapeUnknown:true,message:"字典拉取响应形状未知",values:out,pages,truncated:true,cached:false,generatedAt:new Date(now).toISOString()};
    if(valid.length<vals.length){shapeUnknown=true;truncated=true}
    out.push(...valid);
    /* 品牌等大字典：逐页搜目标变体，命中即停，不必拉满 */
    if(want.length&&want.every(w=>matchDictionaryValue(out,w,attrName)))break;
    if(vals.length<100)break;
    const lastItem=valid[valid.length-1];
    const lastIdRaw=pureField(lastItem,"id");
    const lastIdAlt=lastIdRaw===undefined||lastIdRaw===null?pureField(lastItem,"dictionary_value_id"):lastIdRaw;
    const lastId=parsePosInt(lastIdAlt);
    if(lastId===null||lastId<=last){truncated=true;break;}
    if(page+1>=maxPages){truncated=true;break;}
    last=lastId}
  const result={ok:true,values:out,pages,truncated,shapeUnknown,generatedAt:new Date(now).toISOString()};
  if(useCache&&result.ok===true&&!truncated&&!shapeUnknown){
    for(const k of Object.keys(dictionaryValuesCache)){
      if(now-dictionaryValuesCache[k].at>=DICTIONARY_VALUES_CACHE_TTL_MS)delete dictionaryValuesCache[k];
    }
    if(!dictionaryValuesCache[key]){
      const keys=Object.keys(dictionaryValuesCache);
      if(keys.length>=64)delete dictionaryValuesCache[keys[0]];
    }
    dictionaryValuesCache[key]={at:now,data:result};
  }
  return{...result,cached:false};
  })();
  if(useCache){
    dictionaryValuesInflight[key]=run;
    run.finally(()=>{if(dictionaryValuesInflight[key]===run)delete dictionaryValuesInflight[key];});
  }
  return run;}
async function fetchCategoryAttributes(storeName,categoryId,typeId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const parsePosInt=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){const t=v.trim();if(!/^\d+$/.test(t))return null;
      const n=Number(t);return Number.isSafeInteger(n)&&n>0?n:null}
    return null};
  const catId=parsePosInt(categoryId),tId=parsePosInt(typeId);
  if(catId===null||tId===null)return{ok:false,status:400,message:"categoryId/typeId 须为正整数"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("类目属性",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("类目属性","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?[storeName,catId,tId].concat(scope?[scope]:[]).join(":"):"";
  if(useCache){
    const entry=categoryAttributesCache[key];
    if(entry&&now-entry.at<CATEGORY_ATTRIBUTES_CACHE_TTL_MS){
      return{ok:true,status:200,store:storeName,categoryId:catId,typeId:tId,cached:true,generatedAt:entry.generatedAt,data:structuredClone(entry.data)};
    }
    if(categoryAttributesInflight[key]){
      return categoryAttributesInflight[key].then(res=>res&&res.data!==undefined?{...res,data:structuredClone(res.data)}:res);
    }
  }
  const run=(async()=>{
    const r=await withMetaReadSlot(()=>lotmiRequest(storeName,"/v1/description-category/attribute",
      {description_category_id:catId,type_id:tId,language:"RU"},snap.v.fetchFn,snap.v.configOverride));
    const generatedAt=new Date(now).toISOString();
    if(!r.ok){
      return{ok:false,status:r.status,store:storeName,categoryId:catId,typeId:tId,cached:false,generatedAt,
        code:r.code,message:r.message,
        ...(r.upstreamMessage!==undefined?{upstreamMessage:r.upstreamMessage}:{}),
        ...(r.upstreamCode!==undefined?{upstreamCode:r.upstreamCode}:{}),
        ...(r.diag!==undefined?{diag:r.diag}:{})};
    }
    const shapeUnknown=!Array.isArray(r.data&&r.data.result);
    if(!shapeUnknown&&useCache){
      for(const k of Object.keys(categoryAttributesCache)){
        if(now-categoryAttributesCache[k].at>=CATEGORY_ATTRIBUTES_CACHE_TTL_MS)delete categoryAttributesCache[k];
      }
      if(!categoryAttributesCache[key]){
        const keys=Object.keys(categoryAttributesCache);
        if(keys.length>=64)delete categoryAttributesCache[keys[0]];
      }
      categoryAttributesCache[key]={at:now,generatedAt,data:structuredClone(r.data)};
    }
    return{ok:true,status:r.status||200,store:storeName,categoryId:catId,typeId:tId,cached:false,generatedAt,
      data:structuredClone(r.data),...(shapeUnknown?{shapeUnknown:true}:{})};
  })();
  if(useCache){
    categoryAttributesInflight[key]=run;
    run.finally(()=>{if(categoryAttributesInflight[key]===run)delete categoryAttributesInflight[key];});
  }
  return run;}
function isKnownAttributeValuesShape(d){
  try{
    if(!d||typeof d!=="object"||Array.isArray(d))return false;
    const res=d.result;
    if(Array.isArray(res))return true;
    if(res&&typeof res==="object"&&!Array.isArray(res)){
      if(Array.isArray(res.values)||Array.isArray(res.items))return true;
    }
    return Array.isArray(d.values)||Array.isArray(d.items);
  }catch(_e){return false}
}
async function fetchCategoryAttributeValues(storeName,categoryId,typeId,attributeId,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const parsePosInt=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){const t=v.trim();if(!/^\d+$/.test(t))return null;
      const n=Number(t);return Number.isSafeInteger(n)&&n>0?n:null}
    return null};
  const catId=parsePosInt(categoryId),tId=parsePosInt(typeId),attrId=parsePosInt(attributeId);
  if(catId===null||tId===null||attrId===null)return{ok:false,status:400,message:"categoryId/typeId/attributeId 须为正整数"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now","limit","lastValueId"]);
  if(snap.bad)return optsBad("字典值",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("字典值","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  let lim=50;
  if(snap.v.limit!==undefined&&snap.v.limit!==null){
    let rawLim;
    if(typeof snap.v.limit==="number")rawLim=snap.v.limit;
    else if(typeof snap.v.limit==="string"&&snap.v.limit.trim()!=="")rawLim=Number(snap.v.limit);
    else return{ok:false,status:400,message:"limit 须为有限数"};
    if(!Number.isFinite(rawLim))return{ok:false,status:400,message:"limit 须为有限数"};
    lim=Math.min(100,Math.max(1,Math.trunc(rawLim)||50));
  }
  let lastVal=0;
  if(snap.v.lastValueId!==undefined&&snap.v.lastValueId!==null&&snap.v.lastValueId!==""){
    if(typeof snap.v.lastValueId==="number"){
      if(!Number.isSafeInteger(snap.v.lastValueId)||snap.v.lastValueId<0)return{ok:false,status:400,message:"lastValueId 须为非负整数"};
      lastVal=snap.v.lastValueId;
    }else if(typeof snap.v.lastValueId==="string"){
      const t=snap.v.lastValueId.trim();
      if(!/^\d+$/.test(t)||!Number.isSafeInteger(Number(t)))return{ok:false,status:400,message:"lastValueId 须为非负整数"};
      lastVal=Number(t);
    }else return{ok:false,status:400,message:"lastValueId 须为非负整数"};
  }
  const cloneVal=v=>{try{return structuredClone(v)}catch(_e){return v}};
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?[storeName,catId,tId,attrId,lim,lastVal].concat(scope?[scope]:[]).join(":"):"";
  if(useCache){
    const entry=categoryAttributeValuesCache[key];
    if(entry&&now-entry.at<CATEGORY_ATTRIBUTE_VALUES_CACHE_TTL_MS){
      return{ok:true,status:200,store:storeName,categoryId:catId,typeId:tId,attributeId:attrId,limit:lim,lastValueId:lastVal,cached:true,generatedAt:entry.generatedAt,data:cloneVal(entry.data)};
    }
    if(categoryAttributeValuesInflight[key]){
      return categoryAttributeValuesInflight[key].then(res=>res&&res.data!==undefined?{...res,data:cloneVal(res.data)}:res);
    }
  }
  const run=(async()=>{
    const r=await withMetaReadSlot(()=>lotmiRequest(storeName,"/v1/description-category/attribute/values",
      {description_category_id:catId,type_id:tId,attribute_id:attrId,limit:lim,last_value_id:lastVal,language:"RU"},snap.v.fetchFn,snap.v.configOverride));
    const generatedAt=new Date(now).toISOString();
    if(!r.ok){
      return{ok:false,status:r.status,store:storeName,categoryId:catId,typeId:tId,attributeId:attrId,limit:lim,lastValueId:lastVal,cached:false,generatedAt,
        code:r.code,message:r.message,
        ...(r.upstreamMessage!==undefined?{upstreamMessage:r.upstreamMessage}:{}),
        ...(r.upstreamCode!==undefined?{upstreamCode:r.upstreamCode}:{}),
        ...(r.diag!==undefined?{diag:r.diag}:{})};
    }
    const shapeUnknown=!isKnownAttributeValuesShape(r.data);
    if(!shapeUnknown&&useCache){
      for(const k of Object.keys(categoryAttributeValuesCache)){
        if(now-categoryAttributeValuesCache[k].at>=CATEGORY_ATTRIBUTE_VALUES_CACHE_TTL_MS)delete categoryAttributeValuesCache[k];
      }
      if(!categoryAttributeValuesCache[key]){
        const keys=Object.keys(categoryAttributeValuesCache);
        if(keys.length>=64)delete categoryAttributeValuesCache[keys[0]];
      }
      categoryAttributeValuesCache[key]={at:now,generatedAt,data:cloneVal(r.data)};
    }
    return{ok:true,status:r.status||200,store:storeName,categoryId:catId,typeId:tId,attributeId:attrId,limit:lim,lastValueId:lastVal,cached:false,generatedAt,
      data:cloneVal(r.data),...(shapeUnknown?{shapeUnknown:true}:{})};
  })();
  if(useCache){
    categoryAttributeValuesInflight[key]=run;
    run.finally(()=>{if(categoryAttributeValuesInflight[key]===run)delete categoryAttributeValuesInflight[key];});
  }
  return run;}
function isKnownWarehousesShape(d){
  try{
    if(!d||typeof d!=="object"||Array.isArray(d))return false;
    const res=d.result;
    if(Array.isArray(res))return true;
    if(res&&typeof res==="object"&&!Array.isArray(res)){
      if(Array.isArray(res.warehouses)||Array.isArray(res.items))return true;
    }
    return Array.isArray(d.warehouses)||Array.isArray(d.items);
  }catch(_e){return false}
}
async function fetchWarehouses(storeName,opts){
  if(storeName!=="old"&&storeName!=="new")return{ok:false,status:400,code:"invalid_store",message:"store 必须为 old 或 new"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("仓库列表",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("仓库列表","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const key=useCache?[storeName].concat(scope?[scope]:[]).join(":"):"";
  if(useCache){
    const entry=warehousesCache[key];
    if(entry&&now-entry.at<WAREHOUSES_CACHE_TTL_MS){
      return{ok:true,status:200,store:storeName,cached:true,generatedAt:entry.generatedAt,data:structuredClone(entry.data)};
    }
    if(warehousesInflight[key]){
      return warehousesInflight[key].then(res=>res&&res.data!==undefined?{...res,data:structuredClone(res.data)}:res);
    }
  }
  const run=(async()=>{
    const r=await withMetaReadSlot(()=>lotmiRequest(storeName,"/v2/warehouse/list",{},snap.v.fetchFn,snap.v.configOverride));
    const generatedAt=new Date(now).toISOString();
    if(!r.ok){
      return{ok:false,status:r.status,store:storeName,cached:false,generatedAt,
        code:r.code,message:r.message,
        ...(r.upstreamMessage!==undefined?{upstreamMessage:r.upstreamMessage}:{}),
        ...(r.upstreamCode!==undefined?{upstreamCode:r.upstreamCode}:{}),
        ...(r.diag!==undefined?{diag:r.diag}:{})};
    }
    const shapeUnknown=!isKnownWarehousesShape(r.data);
    let dataOut=r.data;
    if(!shapeUnknown){
      dataOut=structuredClone(r.data);
      if(useCache){
        for(const k of Object.keys(warehousesCache)){
          if(now-warehousesCache[k].at>=WAREHOUSES_CACHE_TTL_MS)delete warehousesCache[k];
        }
        if(!warehousesCache[key]){
          const keys=Object.keys(warehousesCache);
          if(keys.length>=64)delete warehousesCache[keys[0]];
        }
        warehousesCache[key]={at:now,generatedAt,data:structuredClone(dataOut)};
      }
    }
    return{ok:true,status:r.status||200,store:storeName,cached:false,generatedAt,
      data:dataOut,...(shapeUnknown?{shapeUnknown:true}:{})};
  })();
  if(useCache){
    warehousesInflight[key]=run;
    run.finally(()=>{if(warehousesInflight[key]===run)delete warehousesInflight[key];});
  }
  return run;}
function mapRequiredAttributes(schema,item,copy,selSkus){
  const snap=pureArr(schema,10000);
  let vals0={};
  const firstSku=selSkus?pureField(selSkus,0):undefined;
  if(firstSku&&firstSku!==UNREADABLE){
    try{vals0=skuAxisValues(firstSku)||{}}catch(_e){vals0={}}}
  const attrs=[],missing=[];
  if(snap.bad||snap.truncated)
    missing.push({id:null,name:"",message:"必填属性 schema 项不可读，未编造，待补"});
  for(const a of snap.items){
    if(!a||(typeof a!=="object"&&typeof a!=="function"))continue;
    const req1=pureField(a,"is_required");
    if(req1===UNREADABLE){missing.push({id:null,name:"",message:"必填属性 schema 项不可读，未编造，待补"});continue}
    let required=req1;
    if(!required){const req2=pureField(a,"required");
      if(req2===UNREADABLE){missing.push({id:null,name:"",message:"必填属性 schema 项不可读，未编造，待补"});continue}
      required=req2}
    if(!required)continue;
    const idRaw=pureField(a,"id"),nameRaw=pureField(a,"name");
    if(idRaw===UNREADABLE||nameRaw===UNREADABLE){
      missing.push({id:null,name:"",message:"必填属性 schema 项不可读，未编造，待补"});continue}
    const id=(typeof idRaw==="number"||typeof idRaw==="string"||typeof idRaw==="boolean")?Number(idRaw):NaN;
    const name=safe(nameRaw,120);if(!Number.isInteger(id)||id<=0)continue;
    const value=desiredAttrValue(name,copy,vals0);
    if(value){const dictRaw=pureField(a,"dictionary_id");
      if(dictRaw===UNREADABLE)missing.push({id,name,message:"必填属性「"+name+"」字典标记不可读，未编造，待补"});
      else attrs.push({id,name,value,...(dictRaw?{dictionaryPending:true,dictionaryId:dictRaw}:{})})}
    else missing.push({id,name,message:"必填属性「"+name+"」无法从采集推断，未编造，待补"})}
  return{attributes:attrs.map(({dictionaryPending,dictionaryId,...a})=>a),missing,
    dictionaryPending:attrs.filter(a=>a.dictionaryPending)
      .map(a=>({id:a.id,name:a.name,value:a.value,dictionaryId:a.dictionaryId}))}}
function publicAiSettings(ops){
  let rawAi=null;try{rawAi=ops&&typeof ops==="object"&&!Array.isArray(ops)?ops.aiSettings:null}catch(_e){}
  const ai=cleanAiSettings(rawAi);const dec=ai.apiKeyEnc?decryptSecretResult(ai.apiKeyEnc):{ok:false};
  return{provider:"deepseek",model:ai.model,configured:Boolean(ai.apiKeyEnc&&dec.ok),
    updatedAt:ai.updatedAt||null,updatedBy:ai.updatedBy||null,
    message:ai.apiKeyEnc&&dec.ok?"DeepSeek 已配置（密钥加密存储，不回显）":
      ai.apiKeyEnc?"已保存密钥解密失败，请重新填写":"未配置，口头上架用规则模板生成"}}
const DEEPSEEK_INFLIGHT_MAX=64;
const deepseekInflight=new Map();
const DEEPSEEK_MAX_CONC=2;
let deepseekInFlightCount=0;
const deepseekWaiters=[];
function acquireDeepseekSlot(){
  if(deepseekInFlightCount<DEEPSEEK_MAX_CONC){
    deepseekInFlightCount++;
    return Promise.resolve();
  }
  return new Promise(resolve=>deepseekWaiters.push(resolve));
}
function releaseDeepseekSlot(){
  if(deepseekWaiters.length){
    const next=deepseekWaiters.shift();
    next();
    return;
  }
  if(deepseekInFlightCount>0)deepseekInFlightCount--;
}
async function deepseekCopy(item,copy,ops,fetchFn,opts){
  let useCache,cacheScope="";
  if(opts!==undefined&&opts!==null){
    if(typeof opts!=="object")throw new Error("opts 参数无效");
    useCache=opts.useCache;
    if(opts.cacheScope!==undefined&&opts.cacheScope!==null){
      cacheScope=safe(String(opts.cacheScope),40);
    }
  }
  const shouldDedupe=useCache!==false&&(!fetchFn||useCache===true);
  let rawAi=null;try{rawAi=ops&&typeof ops==="object"&&!Array.isArray(ops)?ops.aiSettings:null}catch(_e){}
  const ai=cleanAiSettings(rawAi);if(!ai.apiKeyEnc)return null;
  const dec=decryptSecretResult(ai.apiKeyEnc);if(!dec.ok)return null;
  const fn=fetchFn||globalThis.fetch;
  const model=ai.model||"deepseek-chat";
  const prompt="你是 Ozon 俄文上架文案。只根据给定事实改写，禁止编造材质成分/尺寸/功能。"+
    "ERP默认规则（所有用户直接生效、不可关闭）：先读懂原商品图，细节卖点按原图特写核实后写，数量/样式写死、不画蛇添足；刺绣等卖点详情图单独特写、Logo原图贴入不重绘（徽章右上、Logo右下）；单色上架文案只写该颜色、多生活场景；评级须>80、多变体同合并键并卡。"+
    "实物原则：绣花/刺绣/蕾丝/印花/条纹/手工等装饰工艺词，只在采集属性明确写明或有图片证据时才进标题/标签/简介；仅采集标题含手工绣花而无证据时按纯色款，不写 с вышивкой。"+
    "徽章按类目：只有服装类春季新款徽章，教学礼物类教学礼物徽章。礼盒装标题赠礼字样用«в подарочной упаковке»与图片标注同步，无额外赠品证据禁用«в подарок»。跨境证书未逐份核实覆盖本款型号前，文案不写检测结论/EN71/ASTM/EAC、不写成分无毒。"+
    "标题公式：[品类+人群]+[工艺/款式]+[颜色]，逗号属性串+[材质/卖点如100% хлопок]+[季节/场景如весна 2027]+[рост X см结尾]；"+
    "童装85-112字符，首字母大写其余小写，只用逗号连字符，颜色紧跟品类工艺，尺码最末只写单码，无品牌无emoji，尺寸乘号用×。"+
    "标签公式4-8个全小写下划线：[品类_人群]+[属性_品类]+[品类_材质/颜色/工艺]+[上位类目/场景]，人群词必带，禁截断词禁无下划线连写，单条≤30字符。"+
    "输出 JSON：{\"titleRu\":\"标题\",\"hashtags\":[\"#标签\"],\"descriptionRu\":\"俄文简介\"}。事实："+JSON.stringify({
      title:item.title,attributes:item.attributes||[],ruleTitle:copy.titleRu,
      ruleHashtags:copy.hashtags,ruleDescription:copy.descriptionRu});
  const execute=async()=>{
    await acquireDeepseekSlot();
    let r,parsed;
    try{
      r=await fn("https://api.deepseek.com/chat/completions",{method:"POST",
        headers:{"Content-Type":"application/json","Authorization":"Bearer "+dec.value},
        body:JSON.stringify({model,temperature:0.3,
          messages:[{role:"user",content:prompt}],response_format:{type:"json_object"}}),
        signal:AbortSignal.timeout(30000),redirect:"manual"});
      parsed=await readUpstreamJson(r,DEEPSEEK_RESPONSE_MAX_BYTES);
    }finally{
      releaseDeepseekSlot();
    }
    if(!r.ok)throw new Error("DeepSeek 返回 "+r.status);
    if(parsed.tooLarge)throw new Error("DeepSeek 返回体过大");
    const data=parsed.ok?parsed.data:null;
    const text=data&&data.choices&&data.choices[0]&&data.choices[0].message&&data.choices[0].message.content;
    const j=JSON.parse(text||"{}");
    if(!j||typeof j!=="object"||Array.isArray(j))throw new Error("DeepSeek 返回非 JSON 对象");
    const rawTitle=typeof j.titleRu==="string"?j.titleRu.trim():"";
    if(rawTitle.length>300)throw new Error("DeepSeek 标题超长："+rawTitle.length);
    const titleRu=safe(rawTitle,300);
    let descriptionRu=safe(j.descriptionRu,5000);
    if(!copy.facts.craftKnown)descriptionRu=stripCraftDescription(descriptionRu);
    const hashtags=cleanHashtags(j.hashtags);
    const v0=copy.variants[0]||{},color0=ruColorOf(v0.color);
    const errs=[...validatePenguinTitle(titleRu,copy.facts,color0,v0.size),
      ...validatePenguinHashtags(hashtags,copy.facts)];
    if(!copy.facts.craftKnown&&DECOR_CRAFT_RE.test(descriptionRu))
      errs.push("实物原则：绣花/图案/工艺无证据，不得进简介");
    if(/[A-Za-z\u4e00-\u9fff]/.test(descriptionRu)&&/(?:бренд|brand|nike|adidas|zara|артикул)/i.test(descriptionRu))
      errs.push("简介不得含品牌或货号参数");
    if(errs.length||!/[Ѐ-ӿ]/.test(descriptionRu))
      throw new Error("DeepSeek 生成未通过企鹅公式校验："+errs.join("；"));
    return{titleRu,hashtags,descriptionRu};
  };
  if(!shouldDedupe)return execute();
  const key=crypto.createHash("sha256").update(prompt+"\0"+model+"\0"+dec.value).digest("hex")+":"+cacheScope;
  let run=deepseekInflight.get(key);
  if(!run){
    if(deepseekInflight.size>=DEEPSEEK_INFLIGHT_MAX)return execute();
    run=execute().finally(()=>{if(deepseekInflight.get(key)===run)deepseekInflight.delete(key);});
    deepseekInflight.set(key,run);
  }
  const res=await run;
  return structuredClone(res);}

/* 内容评级强制门禁（用户 2026-12-19 定）：所有上架商品评级须 >80。
   估算按平台三组权重（2026-12-19 黑色开衫直读核实）：媒体45%（图1-2=10/3-4=30/5-7=50/8+=60，视频+40封顶100）、
   文本25%（简介100-500字=100，>500字=50+Rich50）、其他属性30%（填充15-50%=25/50-70%=50/≥70%=100）。
   预览估算 ≤80 列缺项拦截提交并给补分项；>80 才可确认。上架后用 fetchContentRating 直读核分。 */
function estimateContentRating_raw(input){
  input=input||{};
  const sint=v=>{const n=typeof v==="number"?v:typeof v==="string"&&/^\d+$/.test(v.trim())?Number(v.trim()):NaN;return Number.isSafeInteger(n)&&n>=0?n:0};
  const imageCount=sint(input.imageCount);
  const hasVideo=input.hasVideo===true;
  const hasRich=input.hasRich===true;
  const mediaImg=imageCount>=8?60:imageCount>=5?50:imageCount>=3?30:imageCount>=1?10:0;
  const media=Math.min(100,mediaImg+(hasVideo?40:0));
  const rawDesc=typeof input.descriptionRu==="string"?input.descriptionRu:"";
  const annLen=rawDesc.length;
  const cleanDesc=rawDesc
    .replace(/[\u200B-\u200F\uFEFF\u00AD\u2060]/g,"")
    .replace(/<[^>]*>/g," ")
    .replace(/&(?:nbsp|amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);/gi," ");
  const cyrCount=(cleanDesc.match(/[А-Яа-яЁё]/g)||[]).length;
  const letterCount=(cleanDesc.match(/\p{L}/gu)||[]).length;
  const wordCount=new Set(cleanDesc.toLowerCase().match(/[а-яё]{2,}/g)||[]).size;
  const descQuality=cyrCount>=50&&letterCount>0&&(cyrCount/letterCount)>=0.5&&wordCount>=10;
  const descScore=descQuality?(annLen>500?50:annLen>100?100:0):0;
  const text=Math.min(100,descScore+(hasRich?50:0));
  const total=sint(input.attributeTotal);
  const filled=Math.min(sint(input.attributeFilled),total);
  const fillRate=total?filled/total:0;
  const other=fillRate>=0.7?100:fillRate>=0.5?50:fillRate>=0.15?25:0;
  const rating=Math.round((media*0.45+text*0.25+other*0.30)*10)/10;
  const improve=[];
  if(!hasVideo)improve.push("挂视频/视频封面（媒体+40，折合总分+18）");
  if(imageCount<8)improve.push("图片补到8张以上（现"+imageCount+"张，媒体图分"+mediaImg+"→60）");
  if(annLen<=100)improve.push("简介写到100-500字（现"+annLen+"字，文本组满分）");
  else if(!descQuality)improve.push("简介须为真实俄文（西里尔字母与不同词不足，灌水/非俄文不计文本分）");
  else if(annLen>500&&!hasRich)improve.push("简介超500字须补Rich内容，或缩到100-500字（文本组满分）");
  if(fillRate<0.7)improve.push("其他属性填充率提到70%以上（现"+Math.round(fillRate*100)+"% "+filled+"/"+total+"，其他组"+other+"→100）；至少50%得50分");
  if(!(Array.isArray(input.hashtags)&&input.hashtags.some(t=>typeof t==="string"&&t.trim().length>0)))improve.push("补#Хештеги标签属性23171（计入其他属性填充）");
  return{rating,pass:rating>80,threshold:80,
    groups:{media:{rating:media,weight:45,imageCount,hasVideo},
      text:{rating:text,weight:25,annotationLength:annLen,hasRich,quality:descQuality},
      otherAttributes:{rating:other,weight:30,filled,total,fillRate:Math.round(fillRate*1000)/1000}},
    improve}}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function estimateContentRating(input){try{return estimateContentRating_raw(input)}catch(_e){
  const r=estimateContentRating_raw({});r.inputUnreadable=true;r.pass=false;r.improve.unshift("评级估算输入不可读");return r}}
async function fetchContentRating(storeName,skus,opts){
  const parseSku=v=>{
    if(typeof v==="number")return Number.isSafeInteger(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(!/^\d+$/.test(s))return null;const n=Number(s);return Number.isSafeInteger(n)&&n>0?n:null}
    return null;
  };
  const parseDec=(v,min,max)=>{
    let n;
    if(typeof v==="number")n=v;
    else if(typeof v==="string"){const s=v.trim();if(!/^\d+(\.\d+)?$/.test(s))return null;n=Number(s)}
    else return null;
    return Number.isFinite(n)&&n>=min&&n<=max?n:null;
  };
  const rawList=Array.isArray(skus)?skus:[skus];
  const listSet=new Set();
  for(let i=0;i<rawList.length;i++){try{const s=parseSku(rawList[i]);if(s!==null)listSet.add(s)}catch(_e){}}
  const list=[...listSet];
  if(!list.length)return{ok:false,message:"评级直读须传 SKU"};
  const snap=optsSnap(opts,["fetchFn","configOverride","useCache","cacheScope","now"]);
  if(snap.bad)return optsBad("评级直读",snap.bad,{store:storeName});
  const nowN=optsNum(snap.v.now);
  if(nowN===UNREADABLE)return optsBad("评级直读","now",{store:storeName});
  const now=(Number.isFinite(nowN)&&nowN>0)?nowN:Date.now();
  const useCache=snap.v.useCache!==false&&(!snap.v.fetchFn||snap.v.useCache===true);
  const scope=useCache&&snap.v.cacheScope?safe(snap.v.cacheScope,40):"";
  const sortedSkus=[...list].sort((a,b)=>a-b).join(",");
  const key=useCache?[String(storeName),sortedSkus].concat(scope?[scope]:[]).join(":"):"";
  const formatOut=(res)=>{
    if(!res||!res.ok)return structuredClone(res);
    const bySku=new Map();
    if(Array.isArray(res.products))for(const p of res.products)bySku.set(p.sku,p);
    const missingSet=new Set(Array.isArray(res.missingSkus)?res.missingSkus:[]);
    const products=[],missingSkus=[];
    for(const sku of list){
      if(bySku.has(sku))products.push(structuredClone(bySku.get(sku)));
      else if(missingSet.has(sku))missingSkus.push(sku);
    }
    return{...res,products,missingSkus};
  };
  if(useCache){
    const entry=contentRatingCache[key];
    if(entry&&now-entry.at<CONTENT_RATING_CACHE_TTL_MS){
      return{...formatOut(entry.data),cached:true,generatedAt:entry.generatedAt};
    }
    const inflight=contentRatingInflight[key];
    if(inflight&&inflight.gen===contentRatingCacheGen){
      return inflight.run.then(res=>formatOut(res));
    }
  }
  const runGen=contentRatingCacheGen;
  const run=(async()=>{
  const r=await withMetaReadSlot(()=>lotmiRequest(storeName,"/v1/product/rating-by-sku",{skus:list},snap.v.fetchFn,snap.v.configOverride));
  const generatedAt=new Date(now).toISOString();
  if(!r.ok)return{ok:false,status:r.status,code:r.code,message:r.message,cached:false,generatedAt};
  const requested=list.length;
  let arr=null,shapeUnknown=false;
  try{
    const d=r.data;
    if(d&&typeof d==="object"){
      if(Array.isArray(d.products))arr=d.products;
      else if(d.result&&typeof d.result==="object"&&Array.isArray(d.result.products))arr=d.result.products;
    }
  }catch(_e){arr=null}
  if(!arr){
    shapeUnknown=true;
    return{ok:true,store:storeName,requested,products:[],missingSkus:[...list],shapeUnknown:true,
      complete:false,allPass:false,message:"评级核实不完整：上游响应形状未知，未核实不视为通过",cached:false,generatedAt};
  }
  const requestedSet=new Set(list);
  const bySku=new Map();
  for(let i=0;i<arr.length;i++){
    let p;
    try{p=arr[i]}catch(_e){continue}
    if(!p||typeof p!=="object"||Array.isArray(p))continue;
    let sku=null;
    try{sku=parseSku(p.sku)}catch(_e){sku=null}
    if(sku===null||!requestedSet.has(sku))continue;
    let ratingNum=null;
    try{ratingNum=parseDec(p.rating,0,100)}catch(_e){ratingNum=null}
    const rowRatingUnknown=ratingNum===null;
    const rowPass=!rowRatingUnknown&&ratingNum>80;
    let groups=[],groupsUnknown=false;
    try{
      const rawG=p.groups;
      if(rawG!==undefined){
        if(!Array.isArray(rawG)){groupsUnknown=true}
        else{
          for(let j=0;j<rawG.length;j++){
            let g;
            try{g=rawG[j]}catch(_e){groupsUnknown=true;continue}
            if(!g||typeof g!=="object"||Array.isArray(g)){groupsUnknown=true;continue}
            let key=null,gr=null,gw=null;
            try{if(typeof g.key==="string"){const kt=g.key.trim();if(kt&&kt.length<=80)key=kt}}catch(_e){key=null}
            try{gr=parseDec(g.rating,0,100)}catch(_e){gr=null}
            try{gw=parseDec(g.weight,0,100)}catch(_e){gw=null}
            if(key===null||gr===null||gw===null)groupsUnknown=true;
            groups.push({key,rating:gr,weight:gw});
          }
        }
      }
    }catch(_e){groups=[];groupsUnknown=true}
    const prev=bySku.get(sku);
    if(!prev){
      bySku.set(sku,{sku,rating:rowRatingUnknown?null:ratingNum,pass:rowPass,ratingUnknown:rowRatingUnknown,groups,groupsUnknown});
    }else{
      const combinedUnknown=prev.ratingUnknown||rowRatingUnknown;
      const combinedRating=combinedUnknown?null:Math.min(prev.rating,ratingNum);
      const combinedPass=prev.pass&&rowPass&&!combinedUnknown;
      const combinedGroupsUnknown=prev.groupsUnknown||groupsUnknown;
      const combinedGroups=groups.length?groups:prev.groups;
      bySku.set(sku,{sku,rating:combinedRating,pass:combinedPass,ratingUnknown:combinedUnknown,groups:combinedGroups,groupsUnknown:combinedGroupsUnknown});
    }
  }
  const products=[],missingSkus=[];
  for(const sku of list){if(bySku.has(sku))products.push(bySku.get(sku));else missingSkus.push(sku)}
  const hasUnknown=products.some(p=>p.ratingUnknown||p.groupsUnknown);
  const complete=missingSkus.length===0&&!hasUnknown;
  const allPass=complete&&products.every(p=>p.pass);
  const message=missingSkus.length>0
    ?"评级核实不完整：上游未返回 SKU "+missingSkus.join(",")+"（缺 "+missingSkus.length+"/"+requested+"），未核实不视为通过"
    :hasUnknown
      ?"评级核实不完整：上游评级或分组字段未知，未核实不视为通过"
      :(allPass?"评级全部 >80":"评级未达 >80，须补视频/属性/图片/简介后复核");
  const out={ok:true,store:storeName,requested,products,missingSkus,shapeUnknown,complete,allPass,message,cached:false,generatedAt};
  if(useCache&&out.ok&&out.complete&&!out.shapeUnknown&&runGen===contentRatingCacheGen){
    for(const k of Object.keys(contentRatingCache)){
      if(now-contentRatingCache[k].at>=CONTENT_RATING_CACHE_TTL_MS)delete contentRatingCache[k];
    }
    if(!contentRatingCache[key]){
      const keys=Object.keys(contentRatingCache);
      if(keys.length>=64)delete contentRatingCache[keys[0]];
    }
    contentRatingCache[key]={at:now,generatedAt,data:structuredClone(out)};
  }
  return out;
  })();
  if(useCache){
    contentRatingInflight[key]={gen:runGen,run};
    run.finally(()=>{if(contentRatingInflight[key]&&contentRatingInflight[key].run===run)delete contentRatingInflight[key];});
  }
  return run;}

/* P0-2 服务端一条链（照企鹅无感）：采集/口头指令即自动跑规格筛选→定价双档→标题标签策划，
   结果落 autoChain + pricing，缺项如实列 missing 不编造；包装/佣金假设明示。 */
function parseSkuWeights(text,item){
  const out=new Map();if(typeof text!=="string"||!item||!Array.isArray(item.skus))return out;
  const clauses=text.split(/[;；\n]+/);
  for(const clause of clauses){
    const wm=[...clause.matchAll(/(\d+(?:\.\d+)?)\s*(kg|千克|g|克)/gi)];
    if(!wm.length)continue;
    for(const sku of item.skus){
      const v=String((sku&&sku.specValue)||"");if(!v)continue;
      const core=v.replace(/（[^）]*）|\([^)]*\)/g,"").replace(/\s+/g,"");
      const idx=clause.replace(/\s+/g,"").indexOf(core);
      if(idx<0)continue;
      // 取离规格名最近的重量
      let best=null,bd=1e9;const flat=clause.replace(/\s+/g,"");
      for(const m of wm){const mi=flat.indexOf(m[0].replace(/\s+/g,""));const d=Math.abs(mi-idx);if(d<bd){bd=d;best=m}}
      if(!best)continue;
      let g=parseFloat(best[1]);if(/kg|千克/i.test(best[2]))g*=1000;
      if(g>=1&&g<=200000)out.set(v,Math.ceil(g));
    }
  }
  return out}
function applySkuWeights(item,texts){
  if(!item||!Array.isArray(item.skus))return{item,assignments:[]};
  const map=new Map();
  for(const t of texts||[]){for(const [k,v] of parseSkuWeights(t,item))map.set(k,v)}
  if(!map.size)return{item,assignments:[]};
  const assignments=[];const skus=item.skus.map(sku=>{
    const v=String((sku&&sku.specValue)||"");
    if(map.has(v)){assignments.push({specValue:v,weightG:map.get(v)});return{...sku,weightG:map.get(v),weightSource:"instruction"}}
    return sku});
  return{item:{...item,skus},assignments}}
function autoCollectChain(rawItem,instruction){
  const missing=[],notes=[];
  const wApplied=applySkuWeights(rawItem,[instruction,rawItem&&rawItem.note]);
  const item=wApplied.item;const weightAssignments=wApplied.assignments;
  if(weightAssignments.length)notes.push("毛重已写入规格字段："+weightAssignments.map(a=>a.specValue+" "+a.weightG+"g").join("；"));
  let specSelection=(item&&item.specSelection)||null;
  if(typeof instruction==="string"&&/只保留|只留|只上|只上架|规格/.test(instruction)){
    const r=parseSpecInstruction(instruction,item);
    if(r.error)missing.push("规格筛选失败："+r.error);else specSelection=r.selection}
  const selSkus=selectedSkus(item,specSelection);
  const copy=generateListingCopy(item,selSkus,{});
  missing.push(...(copy.missing||[]));
  const commissionRate=(item&&item.pricing&&item.pricing.commissionRate)!=null?item.pricing.commissionRate:0.20;
  if(!(item&&item.pricing&&item.pricing.commissionRate!=null))missing.push("佣金率按 20% 假设测算，上架后直读真实佣金复核");
  /* 定价口径：逐规格实测毛重（sku.weightG）+扣2027税净利润¥25（¥20–30中值）反推；
     无实测毛重不借用300g、不编价，如实列缺项。尺寸有则带，无则空（轻小件不算体积重）。 */
  const targetProfitAfterVat=25;
  const pricingVariants=selSkus.map((sku,i)=>{
    const specValue=(sku&&sku.specValue)||("规格"+(i+1));
    const purchase=pricingNum(sku&&sku.price)??pricingNum(copy.variants[i]&&copy.variants[i].purchasePrice)??pricingNum(item&&item.price);
    const weightG=pricingNum(sku&&sku.weightG);
    if(!purchase){missing.push("规格「"+specValue+"」采购价缺失，无法定价");return{specValue,purchasePrice:null,weightG,error:"采购价缺失"}}
    if(weightG===null||weightG<1){missing.push("规格「"+specValue+"」实测毛重缺失，未用借用300g定价，请补毛重(g)");return{specValue,purchasePrice:purchase,weightG:null,error:"实测毛重缺失"}}
    const tierInput={purchasePrice:purchase,weightG:Math.ceil(weightG),
      lenCm:pricingNum(sku.lenCm),widCm:pricingNum(sku.widCm),heiCm:pricingNum(sku.heiCm),
      commissionRate,cardRatio:0.88};
    const calc=calcPricingByProfitAfterVat(tierInput,targetProfitAfterVat);
    if(calc.error){missing.push("规格「"+specValue+"」定价失败："+calc.error);return{specValue,purchasePrice:purchase,weightG:tierInput.weightG,error:calc.error}}
    return{specValue,purchasePrice:purchase,weightG:tierInput.weightG,weightSource:"measured",
      lenCm:tierInput.lenCm,widCm:tierInput.widCm,heiCm:tierInput.heiCm,
      maxPrice:calc.maxPrice,cardPrice:calc.cardPrice,listPrice:calc.listPrice,
      freight:calc.freight,tier:calc.tier,commission:calc.commission,eService:calc.eService,
      acquiring:calc.acquiring,vat2027:calc.vat2027,profitAfterVat:calc.profitAfterVat,
      profitRateAfterVat:calc.profitRateAfterVat,pricingInput:tierInput,calc}});
  const priced=pricingVariants.filter(v=>!v.error);
  let pricing=null,pricingCalc=null,pricingTiers=null;
  if(priced.length){
    pricing={...priced[0].pricingInput,mode:"profitAfterVat",targetProfitAfterVat};
    pricingCalc=priced[0].calc;
    pricingTiers={vatProfit25:{maxPrice:pricingCalc.maxPrice,cardPrice:pricingCalc.cardPrice,
      listPrice:pricingCalc.listPrice,profitAfterVat:pricingCalc.profitAfterVat,
      profitRateAfterVat:pricingCalc.profitRateAfterVat,targetProfitAfterVat}};}
  const priceTxt=priced.length?priced.map(v=>"「"+v.specValue+"」卡价 ¥"+v.cardPrice+" 最高价 ¥"+v.maxPrice+" 税后净 ¥"+v.profitAfterVat).join("；"):"定价未生成（缺实测毛重/采购价）";
  const summary="一条链：规格 "+selSkus.length+" 个 SKU · "+priceTxt+(copy.titleRu?" · 标题已生成":" · 标题未生成");
  return{specSelection,selectedSkuCount:selSkus.length,pricing,pricingCalc,pricingTiers,pricingVariants,targetProfitAfterVat,weightAssignments,skus:item.skus,
    copy:{titleRu:copy.titleRu||"",hashtags:copy.hashtags||[],descriptionRu:copy.descriptionRu||"",variants:copy.variants||[],source:copy.source||"rule"},
    missing,notes,summary,ranAt:new Date().toISOString()}}
async function buildOralListing(item,parsed,ops,opts){
  /* opts 门禁（2026-12-23）：门控字段入口单读快照不可读 422 不调上游；
     fetchFn/configOverride 仅被采用时单读缓存（开关全关不读），杜绝 {...opts} 展开与整传 */
  const oSnap=optsSnap(opts,["templateId","useAi","fetchCategory","fetchAttributes","fetchDictionary"]);
  const badPreview=k=>{const m="口头上架预览选项 "+k+" 不可读";
    return{ok:false,status:422,code:"invalid_options",ready:false,itemId:(item&&item.id)||null,
      missing:[m],notes:[],draft:null,assetLifecyclePatch:null,specSelection:null,pricing:null,message:m}};
  if(oSnap.bad)return badPreview(oSnap.bad);
  const rawOpts=opts;opts=oSnap.v;const missing=[],notes=[];
  let fetchFnCache,configCache;
  const adoptedFetchFn=()=>{if(fetchFnCache===undefined)fetchFnCache=optsRead(rawOpts,"fetchFn");return fetchFnCache};
  const adoptedConfig=()=>{if(configCache===undefined)configCache=optsRead(rawOpts,"configOverride");return configCache};
  const templates=(ops&&ops.templates)||[];
  const tpl=(opts.templateId&&findPrevByBodyId(templates,opts.templateId))||
    (parsed.templateName&&templates.find(t=>t.name.includes(parsed.templateName)))||
    templates.find(t=>t.store===(parsed.store||t.store))||null;
  const storeName=parsed.store||(tpl&&tpl.store)||(item.listingDraft&&item.listingDraft.store)||"new";
  /* 未说清店铺不静默落默认店（2026-12-20 互查收紧）：预览可看、ready=false，须口头说清 TimeLife Gear / 口袋里的纽扣 */
  const storeUnclear=!parsed.store&&!(tpl&&tpl.store)&&!(item.listingDraft&&item.listingDraft.store);
  if(storeUnclear)missing.push("口头指令未说清店铺（TimeLife Gear / 口袋里的纽扣），未静默落默认店，请说清店铺再确认");
  // 变体筛选：口头颜色/尺码
  let specSelection=item.specSelection||null;
  const specR=parseSpecInstruction(parsed.raw,item);
  if(!specR.error)specSelection=specR.selection;
  const selSkus=selectedSkus(item,specSelection);
  const copy=generateListingCopy(item,selSkus,{descriptionSuffix:(tpl&&tpl.descriptionSuffix)||""});
  missing.push(...copy.missing);
  // 类目快照：AI 不改 copy.facts，启动前先判定两段是否要跑，要跑的段并发启动再按原顺序应用
  let categoryId=parsed.overrides.categoryId||(tpl&&tpl.categoryId)||(item.listingDraft&&item.listingDraft.categoryId)||"";
  let typeId=parsed.overrides.typeId||(tpl&&tpl.typeId)||(item.listingDraft&&item.listingDraft.typeId)||"";
  let categoryName=(tpl&&tpl.categoryName)||(item.listingDraft&&item.listingDraft.categoryName)||"";
  const factCategory=copy.facts.category;
  const needAi=opts.useAi!==false;
  const needCat=(!categoryId||!typeId)&&opts.fetchCategory!==false&&(categoryId||typeId||factCategory);
  const needAttrPrefetch=Boolean(categoryId&&typeId&&opts.fetchAttributes!==false);
  let preFetchFn,catConfig,attrPrefetchConfig;
  if(needAi||needCat||needAttrPrefetch){
    preFetchFn=adoptedFetchFn();if(preFetchFn===UNREADABLE)return badPreview("fetchFn")}
  if(needCat){
    catConfig=adoptedConfig();if(catConfig===UNREADABLE)return badPreview("configOverride")}
  if(needAttrPrefetch){
    attrPrefetchConfig=adoptedConfig();if(attrPrefetchConfig===UNREADABLE)return badPreview("configOverride")}
  const aiPromise=needAi?(async()=>{
    try{return{ok:true,ai:await deepseekCopy(item,copy,ops,preFetchFn)}}
    catch(e){return{ok:false,message:safe(e.message,120)}}
  })():null;
  const catPromise=needCat?(async()=>{
    try{
      if(categoryId||typeId){ /* 已有类目只缺 typeId：按 categoryId 反查补齐，不换类目 */
        const e=await resolveCategoryType(storeName,categoryId,typeId,factCategory,{fetchFn:preFetchFn,configOverride:catConfig});
        return{ok:true,kind:"resolve",entry:e}}
      const r=await fetchCategorySearch(storeName,factCategory,5,
        {fetchFn:preFetchFn,configOverride:catConfig});
      return{ok:true,kind:"search",r}}
    catch(e){return{ok:false,message:safe(e.message,120)}}
  })():null;
  const attrPromise=needAttrPrefetch?(async()=>{
    try{return{ok:true,r:await fetchCategoryAttributes(storeName,categoryId,typeId,{fetchFn:preFetchFn,configOverride:attrPrefetchConfig})}}
    catch(e){return{ok:false,message:safe(e.message,120)}}
  })():null;
  const [aiRes,catRes,attrRes]=await Promise.all([aiPromise,catPromise,attrPromise]);
  let aiUsed=false,aiNote="";
  if(aiRes){
    if(!aiRes.ok)aiNote="DeepSeek 生成失败已回落规则模板："+aiRes.message;
    else try{const ai=aiRes.ai;
      if(ai){const colorValues=[...new Set(Object.values(RU_COLORS))].sort((a,b)=>b.length-a.length);
        const aiVariants=copy.variants.map((v,idx)=>{const colorRu=ruColorOf(v.color);
          let t=ai.titleRu;
          const commaIdx=t.indexOf(",");
          const headPart=commaIdx>=0?t.slice(0,commaIdx):t,tailPart=commaIdx>=0?t.slice(commaIdx):"";
          let newHead=headPart;
          let replacedColor=false;
          for(const c of colorValues){
            const re=new RegExp("(^|\\s)"+c+"(?=\\s|$)","i");
            if(re.test(newHead)){newHead=newHead.replace(re,colorRu?"$1"+colorRu:"").replace(/\s+/g," ").trim();replacedColor=true;break}}
          if(!replacedColor&&colorRu&&idx>0)newHead=(newHead+" "+colorRu).replace(/\s+/g," ").trim();
          t=newHead+tailPart;
          const spec=penguinSpec(copy.facts,v.size);
          if(spec){
            if(/,\s*(?:рост|размер)\s+[^,]+$/i.test(t))t=t.replace(/,\s*(?:рост|размер)\s+[^,]+$/i,", "+spec);
            else t=t+", "+spec}
          t=t.toLowerCase();t=t.charAt(0).toUpperCase()+t.slice(1);
          return{...v,titleRu:t}});
        const bad=aiVariants.some(v=>validatePenguinTitle(v.titleRu,copy.facts,ruColorOf(v.color),v.size).length);
        if(bad)throw new Error("DeepSeek 逐变体标题未通过企鹅公式校验");
        copy.hashtags=ai.hashtags;copy.descriptionRu=ai.descriptionRu;copy.variants=aiVariants;
        copy.titleRu=copy.variants[0].titleRu;
        aiUsed=true;copy.source="deepseek"}}
    catch(e){aiNote="DeepSeek 生成失败已回落规则模板："+safe(e.message,120)}}
  // 类目：指令/模板/草稿优先，否则按俄文品类词搜类目树叶子
  if(catRes){
    if(!catRes.ok)missing.push("类目自动匹配失败："+catRes.message);
    else if(catRes.kind==="resolve"){
      const e=catRes.entry;
      if(e){categoryId=e.categoryId;typeId=e.typeId;if(e.categoryName)categoryName=e.categoryName;
        notes.push("typeId 已按类目 "+categoryId+" 反查类目树补齐："+typeId)}
      else missing.push("类目 "+(categoryId||typeId)+" 反查类目树未能唯一补 typeId，请口头补类型ID")}
    else if(catRes.kind==="search"){
      const r=catRes.r;
      const e=r.ok&&r.entries&&r.entries[0];
      if(e){categoryId=e.categoryId;typeId=e.typeId;categoryName=e.path}
      else missing.push("类目未自动匹配："+(r.message||"类目树无结果")+"，请口头补类目ID/类型ID")}}
  if(!categoryId||!typeId)missing.push("类目/类型未定，确认前须补 categoryId+typeId");
  /* 属性富填充上下文：包装重量取模板/草稿实测或借用值（借用另有拦截明示）、
     型号取源链接派生合并键、视频取采集视频、Rich 用首张 https 图+标题拼 raShowcase
     （结构照真实已上架 payload 核实）；无事实不注入、对应属性不填不编造 */
  const pkgEarly=(tpl&&tpl.package&&tpl.package.weight)?tpl.package:
    (item.listingDraft&&item.listingDraft.package&&item.listingDraft.package.weight)?item.listingDraft.package:null;
  if(pkgEarly){copy.packageWeightG=pkgEarly.weight;
    if(pkgEarly.length&&pkgEarly.width&&pkgEarly.height){
      copy.packageDims=pkgEarly.length+"x"+pkgEarly.width+"x"+pkgEarly.height;
      copy.packageDimsMm=Math.round(pkgEarly.length*10)+"x"+Math.round(pkgEarly.width*10)+"x"+Math.round(pkgEarly.height*10)}}
  const modelKeyEarly=mergeModelKey(item);if(modelKeyEarly)copy.modelName=modelKeyEarly;
  if(item.video&&/^https:/.test(item.video.url||""))copy.videoUrl=item.video.url;
  if(item.video&&/^https:/.test(item.video.coverUrl||""))copy.videoCoverUrl=item.video.coverUrl;
  const richImg=[...(parsed.imageUrls||[]),...(item.images||[])]
    .find(u=>/^https:/.test(u||""));
  if(richImg&&copy.titleRu)copy.richContentJson=JSON.stringify({version:0.3,content:[
    {widgetName:"raShowcase",type:"billboard",blocks:[
      {img:{src:richImg,srcMobile:richImg,position:"width_full",positionMobile:"width_full"},
       title:{content:[copy.titleRu],size:"size7"},
       text:{content:[copy.descriptionRu||copy.titleRu],size:"size5"}}]}]});
  // 类目属性：必填严格口径不变 + 可选富填充（评级其他属性组，2026-12-23 教学礼物干跑）
  let attributes=[],requiredAttributes=[],missingRequired=[],variantAttributes=copy.variants.map(()=>[]),categoryAttrTotal=0;
  const categoryAttrIds=new Set();let attrFetchState="not-fetched";
  if(categoryId&&typeId&&opts.fetchAttributes!==false){
    let r,attrFetchFn=preFetchFn,attrConfig=attrPrefetchConfig;
    if(attrRes){
      if(!attrRes.ok){attrFetchState="fetch-failed";missing.push("类目属性拉取失败："+attrRes.message)}
      else r=attrRes.r;
    }else{
      attrFetchFn=adoptedFetchFn();if(attrFetchFn===UNREADABLE)return badPreview("fetchFn");
      attrConfig=adoptedConfig();if(attrConfig===UNREADABLE)return badPreview("configOverride");
      try{r=await fetchCategoryAttributes(storeName,categoryId,typeId,{fetchFn:attrFetchFn,configOverride:attrConfig})}
      catch(e){attrFetchState="fetch-failed";missing.push("类目属性拉取失败："+safe(e.message,120))}
    }
    if(r){
      if(r.ok){const allAttrs=Array.isArray(r.data&&r.data.result)?r.data.result:[];
        /* 评级分母校准（2026-12-23 live 直读 7 款分组反推）：平台 other_attributes
           分母不含系统/媒体/文本组属性——类型8229、视频21841/21837/22273/21845、
           PDF8789/8790、HS22232、相似合并22390；分子不含简介4191/Rich11254。
           验证：显微镜13/16=81%→100、火箭11/15=73%→100、DIY17/26=65%→50，
           与 live 分组逐款吻合；全量 schema 分母会系统性低估（干跑 59.5 vs live 85-100） */
        const RATING_SYSTEM_ATTR_IDS=new Set([8229,21841,21837,22273,21845,8789,8790,22232,22390]);
        for(const a of allAttrs){const aid=Number(a&&a.id);
          if(Number.isInteger(aid)&&aid>0&&!RATING_SYSTEM_ATTR_IDS.has(aid))categoryAttrIds.add(aid)}
        categoryAttrTotal=categoryAttrIds.size;
        attrFetchState=categoryAttrTotal?"ok":"empty-schema";
        const schema=allAttrs.filter(a=>a&&(a.is_required||a.required));
        requiredAttributes=schema.map(a=>({id:Number(a.id),name:safe(a.name,120),
          dictionary:Boolean(a.dictionary_id)}));
        const seenAttrIds=new Set();let optionalFilled=0,optionalSkipped=0,optionalDictCalls=0;
        const attrPlan=[];
        let dictActive=0;const dictWaiters=[];
        const acquireDict=()=>dictActive<6?(dictActive++,Promise.resolve()):new Promise(r=>dictWaiters.push(r));
        const releaseDict=()=>{if(dictWaiters.length){dictWaiters.shift()()}else{dictActive=Math.max(0,dictActive-1)}};
        for(const a of allAttrs){
          if(!a||typeof a!=="object")continue;
          const id=Number(a.id),name=safe(a.name,120);
          if(!Number.isInteger(id)||id<=0||seenAttrIds.has(id))continue;
          seenAttrIds.add(id);
          const isReq=Boolean(a.is_required||a.required);
          const perVariant=/цвет|размер|颜色|尺码/i.test(name);
          const desiredList=copy.variants.map((v,i)=>{const ax=selSkus[i]?skuAxisValues(selSkus[i]):{};
            if(!ax["颜色"]&&v.color)ax["颜色"]=v.color;
            if(!ax["尺码"]&&v.size)ax["尺码"]=v.size;
            return desiredAttrValue(name,copy,ax)});
          if(!desiredList.some(Boolean)){
            attrPlan.push({kind:"empty",id,name,isReq});
            continue}
          if(a.dictionary_id&&opts.fetchDictionary!==false&&
             (isReq||optionalDictCalls<6)){
            if(!isReq)optionalDictCalls++;
            const promise=(async()=>{
              await acquireDict();
              try{
                return await fetchDictionaryValues(storeName,categoryId,typeId,id,
                  {fetchFn:attrFetchFn,configOverride:attrConfig,attrName:name,matchDesiredList:[...new Set(desiredList.filter(Boolean))],
                   maxPages:/бренд/i.test(name)?60:/российский размер/i.test(name)?10:5});
              }finally{releaseDict()}
            })().catch(err=>({ok:false,message:safe(err&&err.message?err.message:String(err||"未知"),120),values:[]}));
            attrPlan.push({kind:"dict",id,name,isReq,perVariant,desiredList,promise});
          }else if(a.dictionary_id){
            attrPlan.push({kind:"dictSkipped",id,name,isReq});
          }else if(perVariant){
            attrPlan.push({kind:"perVariant",id,name,isReq,desiredList});
          }else{attrPlan.push({kind:"plain",id,name,isReq,desiredList})}
        }
        for(const p of attrPlan){
          const{id,name,isReq}=p;
          if(p.kind==="empty"){
            if(isReq)missingRequired.push({id,name,
              message:"必填属性「"+name+"」无法从采集推断，未编造，待补"});
            else optionalSkipped++;
            continue}
          if(p.kind==="dict"){
            const dv=await p.promise;
            if(!dv.ok){
              if(isReq)missingRequired.push({id,name,
                message:"必填字典属性「"+name+"」字典拉取失败："+dv.message});
              else optionalSkipped++;
              continue}
            const unmatched=[];
            p.desiredList.forEach((desired,i)=>{
              let m=desired?matchDictionaryValue(dv.values,desired,name):null;
              if(!m&&id===8229&&Number(typeId)>0){
                const byId=(dv.values||[]).find(v=>Number(v&&(v.id??v.dictionary_value_id))===Number(typeId));
                if(byId){m={id:Number(typeId),value:safe(byId.value||byId.name,200)||desired||String(typeId)};
                  if(i===0)notes.push("类型字典按 dictionary id=typeId="+typeId+" 选值（desired「"+desired+"」未匹配字典文本）")}}
              if(!m&&desired&&isBrandless(desired)&&KNOWN_BRANDLESS[id]){
                m=KNOWN_BRANDLESS[id];
                if(i===0)notes.push("品牌字典分页未搜到无品牌，用已知无品牌字典值兜底：属性"+id+"="+m.id+"「"+m.value+"」（现有开衫上架 payload 核实）")}
              if(!m){if(desired&&!unmatched.includes(desired))unmatched.push(desired);return}
              const rec={id,name,value:m.value,dictionaryValueId:m.id};
              if(p.perVariant)variantAttributes[i].push(rec);
              else if(i===0)attributes.push(rec)});
            if(unmatched.length){
              if(isReq){const cands=dictionaryCandidates(dv.values,unmatched[0],name);
                missingRequired.push({id,name,
                message:"必填字典属性「"+name+"」按采集值「"+unmatched.join("/")+
                  "」在字典里选不到，待人工选"+
                  (cands.length?"；字典候选："+cands.join("、"):"；字典无候选")})}
              else optionalSkipped++};
            if(!isReq&&p.desiredList.some(Boolean)&&unmatched.length<p.desiredList.filter(Boolean).length)
              optionalFilled++;
          }else if(p.kind==="dictSkipped"){
            if(isReq)missingRequired.push({id,name,message:"必填字典属性「"+name+"」未拉字典，待选字典值"});
            else optionalSkipped++;
          }else if(p.kind==="perVariant"){
            p.desiredList.forEach((desired,i)=>{if(desired)variantAttributes[i].push({id,name,value:desired})});
            if(!isReq)optionalFilled++;
          }else{attributes.push({id,name,value:p.desiredList[0]});if(!isReq)optionalFilled++}
        }
        if(optionalFilled||optionalSkipped)
          notes.push("可选属性富填充：已填 "+optionalFilled+" 项、跳过 "+optionalSkipped+
            " 项（无证据/字典选不到不编造，不进必填缺项）");}
      else{attrFetchState="fetch-failed";missing.push("类目属性拉取失败："+(r.message||r.code||"未知"))}}
  }
  /* 多变体自动同合并键 8292：8292 多为非必填、不在必填 schema 里，
     不补则每变体独立成卡（model count=1）。已填则保留原值不覆盖。 */
  if(copy.variants.length>1&&!attributes.some(a=>Number(a.id)===MERGE_MODEL_ATTR_ID)&&
     !variantAttributes.some(list=>list.some(a=>Number(a.id)===MERGE_MODEL_ATTR_ID))){
    const key=mergeModelKey(item);
    if(key){attributes.push({id:MERGE_MODEL_ATTR_ID,name:"Название модели",value:key});
      notes.push("多变体合并键：属性 8292 Название модели="+key+"（"+copy.variants.length+" 变体同值并成一卡）")}
    else missing.push("合并键来源不可读，未写属性 8292，避免与他人同键误合并，待核采集源链接")}
  // 定价：定版公式，默认保 25% 纯利润；倍率/卡价覆盖优先
  const purchase=Math.max(...copy.variants.map(v=>v.purchasePrice||0),item.price||0,0)||null;
  const pkg=(tpl&&tpl.package&&tpl.package.weight)?tpl.package:
    (item.listingDraft&&item.listingDraft.package&&item.listingDraft.package.weight)?item.listingDraft.package:
    {length:30,width:25,height:4,weight:300};
  const pkgBorrowed=!(tpl&&tpl.package&&tpl.package.weight)&&
    !(item.listingDraft&&item.listingDraft.package&&item.listingDraft.package.weight);
  const packageBlocked=pkgBorrowed&&parsed.packageAccepted!==true;
  if(pkgBorrowed)missing.push("包装借用同类假设值 30×25×4cm/300g，未实测"+(packageBlocked?"，口头明示「包装借用确认」接受或补实测值后才可确认":"，已口头接受借用值（只对本次预览有效）"));
  const commissionRate=(tpl&&tpl.commissionRate!=null)?tpl.commissionRate:
    (item.pricing&&item.pricing.commissionRate)!=null?item.pricing.commissionRate:0.20;
  const commissionAssumed=!(tpl&&tpl.commissionRate!=null)&&!(item.pricing&&item.pricing.commissionRate!=null);
  const commissionBlocked=commissionAssumed&&parsed.commissionAccepted!==true;
  if(commissionAssumed)
    missing.push("佣金率按 20% 假设测算，上架后直读真实佣金复核"+(commissionBlocked?"，口头明示「佣金假设确认」接受后才可确认":"，已口头接受假设（只对本次预览有效）"));
  let pricing=null,calc=null,pricingTiers=null,selectedPriceTier=parsed.overrides.priceTier==="vat20"?"vat20":"now25";
  const minProfitPerItem=parsed.overrides.minProfitPerItem!=null?parsed.overrides.minProfitPerItem:null;
  let minProfitBlocked=false,profitRateBlocked=false;
  if(purchase){
    const profitRate=parsed.overrides.profitRate!=null?parsed.overrides.profitRate:0.25;
    const mult=parsed.overrides.priceMultiplier!=null?parsed.overrides.priceMultiplier:null;
    if(tpl&&(tpl.priceMultiplier!=null||tpl.profitRate!=null))
      notes.push("预设定价倍率/利润率不覆盖定版：默认按 25% 纯利润反推，口头指定卡价/利润率才覆盖");
    const tierInput={purchasePrice:purchase,weightG:pkg.weight,lenCm:pkg.length,widCm:pkg.width,heiCm:pkg.height,commissionRate,cardRatio:0.88};
    const rawTiers=calcPricingTiers(tierInput);
    const fmtTier=t=>t&&!t.error?{maxPrice:t.maxPrice,cardPrice:t.cardPrice,salePrice:t.salePrice,elasticCardPrice:t.elasticCardPrice,listPrice:t.listPrice,profit:t.profit,profitRate:t.profitRate,vat2027:t.vat2027,profitAfterVat:t.profitAfterVat,profitRateAfterVat:t.profitRateAfterVat,priceBasis:t.priceBasis}:{error:(t&&t.error)||"无法计算"};
    pricingTiers={now25:fmtTier(rawTiers.now25),vat20:fmtTier(rawTiers.vat20)};
    const targetCard=parsed.overrides.targetCard||(mult?Math.round(purchase*mult*100)/100:null);
    /* 口头价格覆盖优先于自动定价：最高价+卡价都给定时按两者原值（划线=2×最高价） */
    const priceOverride=parsed.overrides.highest&&parsed.overrides.targetCard&&
      parsed.overrides.targetCard<=parsed.overrides.highest;
    if(parsed.overrides.highest&&parsed.overrides.targetCard&&!priceOverride)
      missing.push("口头卡价高于最高价，请核对价格");
    const useVat20=!priceOverride&&!parsed.overrides.highest&&!targetCard&&selectedPriceTier==="vat20";
    if(useVat20&&rawTiers.vat20&&rawTiers.vat20.error)
      missing.push("含2027税20%档定价失败："+rawTiers.vat20.error);
    const r=cleanPricing({purchasePrice:purchase,weightG:pkg.weight,lenCm:pkg.length,widCm:pkg.width,
      heiCm:pkg.height,commissionRate,
      cardRatio:priceOverride?parsed.overrides.targetCard/parsed.overrides.highest:0.88,
      ...(priceOverride?{mode:"card",targetCard:parsed.overrides.targetCard}
        :parsed.overrides.highest?{mode:"card",targetCard:parsed.overrides.highest*0.88}
        :targetCard?{mode:"card",targetCard}
        :(useVat20&&rawTiers.vat20&&!rawTiers.vat20.error)?{mode:"card",targetCard:rawTiers.vat20.maxPrice*0.88}
        :{mode:"rate",targetRate:profitRate})});
    if(priceOverride)notes.push("定价按口头覆盖：最高价 ¥"+parsed.overrides.highest+
      " · 卡价 ¥"+parsed.overrides.targetCard+" · 划线价 ¥"+(parsed.overrides.highest*2));
    if(r.error)missing.push("定价失败："+r.error);else{pricing=r.pricing;calc=r.calc;
      if(!priceOverride)notes.push("定价：售价(弹性后卡价) ¥"+calc.salePrice+"，最高价系统反推 ¥"+calc.maxPrice+"（划线价 ¥"+calc.listPrice+"）");
      if(calc.profitRate!=null&&calc.profitRate<0.25-1e-9){profitRateBlocked=true;
        missing.push("口头指定价纯利润率 "+Math.round(calc.profitRate*1000)/10+"% 低于 25% 底线，拦截确认（恰好25%不拦）")}
      if(minProfitPerItem!=null&&calc.profit<minProfitPerItem){
        minProfitBlocked=true;
        missing.push("每件净利润 ¥"+calc.profit+" 低于底线 ¥"+minProfitPerItem+"，确认前复核")}}
    const n25=pricingTiers.now25,v20=pricingTiers.vat20;
    const fmtTierNote=t=>t.error?"不可达("+t.error+")":
      "售价(弹性后卡价) ¥"+t.cardPrice+"，最高价系统反推 ¥"+t.maxPrice+"/纯利润 ¥"+t.profit+"/税后率 "+(t.profitRateAfterVat!=null?(t.profitRateAfterVat*100).toFixed(1)+"%":"—");
    notes.push("双档定价：现在25%档 "+fmtTierNote(n25)+
      "；含2027税20%档 "+fmtTierNote(v20)+
      "；所选档："+(selectedPriceTier==="vat20"?"含2027税20%(vat20)":"现在25%(now25)"));
  }else missing.push("采购价缺失，无法按定版公式定价");
  // 货号：预览不消费，确认提交后推进序号
  const offerDefault=defaultOfferNoConfig(storeName);
  const offerStored=(ops&&ops.offerNoConfigs&&ops.offerNoConfigs[storeName])||{};
  const offerCfg={...offerDefault,
    nextSeq:offerStored.prefix===offerDefault.prefix&&Number.isInteger(offerStored.nextSeq)?offerStored.nextSeq:1,
    lastDate:offerStored.prefix===offerDefault.prefix?(offerStored.lastDate||""):""};
  if((tpl&&tpl.offerPrefix&&tpl.offerPrefix!==offerDefault.prefix)||
     (offerStored.prefix&&offerStored.prefix!==offerDefault.prefix))
    notes.push("货号前缀已按店铺规则强制 "+offerDefault.prefix+"，忽略预设/旧配置前缀");
  const alloc=allocateOfferIds(offerCfg,copy.variants.length,null,false);
  const stock=parsed.overrides.stock||100;
  if(tpl&&tpl.stock&&tpl.stock!==100&&!parsed.overrides.stock)
    notes.push("库存默认 100，忽略预设库存 "+tpl.stock+"；口头说库存数才覆盖");
  const warehouseId=parsed.overrides.warehouseId||(tpl&&tpl.warehouseId)||STORE_WAREHOUSE[storeName].id;
  const warehouseName=parsed.overrides.warehouseName||(tpl&&tpl.warehouseName)||STORE_WAREHOUSE[storeName].name;
  const skuImages=(selSkus||[]).map(x=>x&&x.image).filter(u=>/^https:/.test(u||""));
  const oralImages=(parsed.imageUrls||[]).filter(u=>/^https:/.test(u||""));
  const images=[...new Set([...oralImages,...(item.images||[]),...skuImages,...(item.detailImages||[])]
    .filter(u=>/^https:/.test(u||"")))].slice(0,10);
  const primaryImage=oralImages[0]||images[0]||"";
  if(!images.length)missing.push("采集图无 https 图片，无法上架");
  else if(oralImages.length)notes.push("主图用口头指令图片 URL（各变体共用）："+primaryImage);
  else notes.push("主图用采集图第一张，各变体共用采集图兜底，无专属图不拦截");
  /* ERP 默认规则明示（所有用户直接生效、无开关）：实物特写/卖点特写/Logo贴入/单色/场景/评级/合并 */
  const imageRules=imageRulesForColors(copy.variants.map(v=>v.color));
  for(const r of imageRules)notes.push("默认规则："+r);
  /* 门禁：口头确认证据就绪/原图已批准则通过并记录来源 oral-instruction；
     否则沿用采集件 assetLifecycle。gatePatch 供预览接口持久化，提交时不再被拦。 */
  const oralEvidence=parsed.evidenceReady===true,oralOriginals=parsed.originalsApproved===true;
  const lc0=item.assetLifecycle||{};
  const evidenceReady=oralEvidence||lc0.evidenceStatus==="ready";
  const originalsApproved=oralOriginals||
    (lc0.assets||[]).some(a=>a.status==="approved");
  const purchaseConfirmed=parsed.purchaseConfirmed===true;
  const gates={evidence:{ready:evidenceReady,
      source:oralEvidence?"oral-instruction":lc0.evidenceStatus==="ready"?"item":""},
    originals:{approved:originalsApproved,
      source:oralOriginals?"oral-instruction":
        (lc0.assets||[]).some(a=>a.status==="approved")?"item":""},
    purchase:{confirmed:purchaseConfirmed,
      source:purchaseConfirmed?"oral-instruction":""}};
  if(oralEvidence)notes.push("证据门禁：口头确认已就绪（来源 oral-instruction）");
  if(oralOriginals)notes.push("原图门禁：口头确认已批准（来源 oral-instruction）");
  if(!purchaseConfirmed)missing.push("采购价未经确认（逐组件拆解后口头确认采购价再提交）");
  else notes.push("采购价门禁：口头确认采购价（来源 oral-instruction）");
  const assetLifecyclePatch=(oralEvidence||oralOriginals)?{
    ...lc0,
    ...(oralEvidence?{evidenceStatus:"ready",evidenceSource:"oral-instruction"}:{}),
    ...(oralOriginals?{assets:[...(lc0.assets||[]),
      {status:"approved",source:"oral-instruction",
       ...(oralImages[0]?{publicUrl:oralImages[0]}:{})}],
      originalsSource:"oral-instruction"}:{})}:null;
  const variants=copy.variants.map((v,i)=>({offerId:alloc.offerIds[i],titleRu:v.titleRu,
    color:v.color,size:v.size,spec:v.spec||"",stock,
    price:calc?{highest:calc.maxPrice,card:calc.cardPrice,old:calc.listPrice}:{highest:null,card:null,old:null},
    images,primaryImage,attributes:variantAttributes[i]||[]}));
  // 预览字典属性明细：必填逐项名+值+缺项标记，含逐变体属性
  const missById=new Map(missingRequired.map(m=>[Number(m.id),m]));
  const attrDetailMap=new Map();
  const addDetail=(a,scope)=>{
    const id=Number(a.id),cur=attrDetailMap.get(id)||{id,name:safe(a.name,120),values:[],scope,dictionaryValueIds:[]};
    if(a.value&&!cur.values.includes(String(a.value)))cur.values.push(String(a.value));
    if(a.dictionaryValueId&&!cur.dictionaryValueIds.includes(a.dictionaryValueId))cur.dictionaryValueIds.push(a.dictionaryValueId);
    if(scope==="variant")cur.scope="variant";
    attrDetailMap.set(id,cur)};
  for(const a of attributes)addDetail(a,"global");
  variantAttributes.forEach(list=>list.forEach(a=>addDetail(a,"variant")));
  for(const r of requiredAttributes)if(!attrDetailMap.has(Number(r.id)))
    attrDetailMap.set(Number(r.id),{id:Number(r.id),name:r.name,values:[],scope:/цвет|размер/i.test(r.name)?"variant":"global",dictionaryValueIds:[]});
  const attributeDetails=[...attrDetailMap.values()].map(d=>{const m=missById.get(d.id);
    return{id:d.id,name:d.name,value:d.values.join(" / "),values:d.values,scope:d.scope,
      dictionaryValueIds:d.dictionaryValueIds,required:requiredAttributes.some(r=>Number(r.id)===d.id),
      missing:Boolean(m)||!d.values.length,message:m?m.message:(!d.values.length?"必填属性未填，待补":"")}});
  /* 9024 Код продавца=货号本身（定义值，live 款均填）；schema 有此项才填 */
  if(categoryAttrIds.has(9024)&&alloc.offerIds[0]&&!attributes.some(a=>Number(a.id)===9024))
    attributes.push({id:9024,name:"Код продавца",value:alloc.offerIds[0]});
  /* 简介/标签落属性 4191/23171，否则提交后文本组与填充率拿不到分 */
  if(copy.descriptionRu&&!attributes.some(a=>Number(a.id)===4191))
    attributes.push({id:4191,name:"Аннотация",value:copy.descriptionRu});
  if((copy.hashtags||[]).length&&!attributes.some(a=>Number(a.id)===23171))
    attributes.push({id:23171,name:"#Хештеги",value:copy.hashtags.join(" ")});
  const hasVal=a=>a&&(a.dictionaryValueId!=null&&a.dictionaryValueId!==""||
    (a.value!=null&&String(a.value).trim()!==""));
  const filledAttrIds=new Set([...attributes.filter(hasVal).map(a=>Number(a.id)),
    ...variantAttributes.flatMap(list=>list.filter(hasVal).map(a=>Number(a.id)))]);
  /* 分子只数 schema 内已填 ID，schema 外/重复 ID 不抬高填充率；总数未知时不误报通过 */
  const filledInSchema=categoryAttrTotal?[...filledAttrIds].filter(id=>categoryAttrIds.has(id)&&id!==4191&&id!==11254).length:0;
  if(!categoryAttrTotal)missing.push("类目属性总数未核（"+({ "not-fetched":"类目未定或未拉取属性","fetch-failed":"属性拉取失败","empty-schema":"类目属性schema为空"}[attrFetchState]||attrFetchState)+"），评级其他属性组无法评估，不视为通过");
  const contentRating=estimateContentRating({imageCount:images.length,
    hasVideo:Boolean(item.video&&(item.video.url||item.video.coverUrl)),
    descriptionRu:copy.descriptionRu,hashtags:copy.hashtags,
    hasRich:attributes.some(a=>Number(a.id)===11254),
    attributeFilled:filledInSchema,attributeTotal:categoryAttrTotal});
  if(!contentRating.pass)
    missing.push("内容评级估算 "+contentRating.rating+" 分 ≤80，强制拦截提交（所有上架商品评级须 >80）。补分项："+contentRating.improve.join("；"));
  else notes.push("内容评级估算 "+contentRating.rating+" 分 >80，可确认；上架后直读评级核分");
  const draftRaw={store:storeName,offerId:alloc.offerIds[0],titleRu:copy.titleRu,
    descriptionRu:copy.descriptionRu,hashtags:copy.hashtags,variants,
    categoryId:String(categoryId||""),categoryName,typeId:String(typeId||""),
    warehouseId:String(warehouseId),warehouseName,
    price:calc?{highest:calc.maxPrice,card:calc.cardPrice,old:calc.listPrice}:{},
    stock,package:pkg,attributes,requiredAttributes,missingRequired,images,contentRating};
  const draftItem={...item,specSelection,pricing:pricing||item.pricing,
    ...(assetLifecyclePatch?{assetLifecycle:assetLifecyclePatch}:{})};
  const draft=cleanListingDraft(draftRaw,draftItem);
  for(const e of draft.errors)missing.push(e.field+"："+e.message);
  /* ready 单一来源：blockers 为空才 ready（2026-12-23 互查收紧，防两处公式漂移） */
  const blockers=[];
  if(draft.status!=="ready_to_submit")blockers.push("草稿未就绪（见missing/draft.errors）");
  if(missingRequired.length)blockers.push("类目必填属性缺 "+missingRequired.length+" 项");
  if(!contentRating.pass)blockers.push("内容评级估算 "+contentRating.rating+" 分 ≤80");
  if(storeUnclear)blockers.push("店铺未说清");
  if(!purchaseConfirmed)blockers.push("采购价未经确认");
  if(minProfitBlocked)blockers.push("每件净利润低于口头底线");
  if(profitRateBlocked)blockers.push("纯利润率低于25%底线");
  if(packageBlocked)blockers.push("包装借用假设值未经口头接受");
  if(commissionBlocked)blockers.push("佣金20%假设未经口头接受");
  return{ok:true,itemId:item.id,itemTitle:item.title,store:storeName,storeNameZh:STORE_ZH[storeName],
    instruction:parsed.raw,keyword:parsed.keyword,template:tpl?{id:tpl.id,name:tpl.name}:null,
    watermarkEnabled:tpl?tpl.watermarkEnabled!==false:true,
    specSelection,selectedSkuCount:selSkus.length,
    copy:{titleRu:copy.titleRu,hashtags:copy.hashtags,descriptionRu:copy.descriptionRu,source:copy.source},
    aiUsed,aiNote,category:{categoryId:String(categoryId||""),typeId:String(typeId||""),categoryName},
    warehouse:{warehouseId:String(warehouseId),warehouseName},
    pricing,calc,pricingTiers,priceTier:selectedPriceTier,package:pkg,packageBorrowed:pkgBorrowed,images,primaryImage,
    oralImages,gates,assetLifecyclePatch,notes,imageRules,
    imagePlanPrompt:buildImagePlanPrompt(item.imagePlan||{},copy.variants.map(v=>v.color)),
    attributes,attributeDetails,requiredAttributes,missingRequired,variants:draft.variants,draft,
    contentRating,blockers,ready:blockers.length===0,
    missing:[...new Set(missing)],
    message:(draft.status==="ready_to_submit"&&contentRating.pass)?"预览已生成，评级估算 "+contentRating.rating+" 分 >80，确认后真提交":"预览已生成，缺项补齐前不能真提交（评级估算 "+contentRating.rating+" 分，须 >80）"}}


/* 阶段4 生图策划：只存策划（分镜/文案/状态），生图 API 后接，不假装已生成。
   口头指令经 PATCH imagePlan / imagePlanInstruction 落库，无勾选。 */
const IMAGE_PLAN_STATUS=["draft","approved","done"];
function cleanImagePlan_raw(raw,prev){
  let rawIsArr=false;
  try{rawIsArr=Array.isArray(raw)}catch(_e){return{error:"生图策划 imagePlan 不可读"}}
  if(!raw||typeof raw!=="object"||rawIsArr)return{error:"生图策划 imagePlan 必须为对象"};
  /* prev 非对象按无 prev（既有语义，可完整 raw 修复保存）；prev 已撤销 Proxy 时保留引用，
     仅当某字段被采用自 prev 才经 safeGet 报字段不可读，raw 全覆盖不读 prev */
  let pv={};
  if(prev&&typeof prev==="object"){try{pv=Array.isArray(prev)?{}:prev}catch(_e){pv=prev}}
  const statusR=resolveRawOrPrev(raw,pv,"status","生图策划");if(statusR.error)return statusR;
  const status=statusR.fromPrev?(statusR.v||"draft"):safe(statusR.v,20);
  if(!IMAGE_PLAN_STATUS.includes(status))return{error:"生图策划状态须为 draft/approved/done"};
  const shotsR=resolveRawOrPrev(raw,pv,"shots","生图策划");if(shotsR.error)return shotsR;
  let shotsSrc=[];
  if(shotsR.v!==undefined){
    let shotsIsArr=false;
    try{shotsIsArr=Array.isArray(shotsR.v)}catch(_e){return{error:"生图策划字段 shots 不可读"}}
    if(!shotsIsArr){if(!shotsR.fromPrev)return{error:"分镜 shots 须为数组"}}
    else shotsSrc=shotsR.v}
  const shots=[];
  const shotsLen=safeGet(shotsSrc,"length");
  if(shotsLen===UNREADABLE||typeof shotsLen!=="number")return{error:"生图策划字段 shots 不可读"};
  for(let i=0;i<Math.min(shotsLen,10000)&&shots.length<12;i++){
    const e=safeGet(shotsSrc,i);
    if(e===UNREADABLE)return{error:"生图策划字段 shots 不可读"};
    if(!e||typeof e!=="object")continue;
    let eIsArr=false;try{eIsArr=Array.isArray(e)}catch(_e2){return{error:"生图策划字段 shots 不可读"}}
    if(eIsArr)continue;
    const shot={};
    for(const [k,max] of [["kind",40],["title",120],["copyRu",200],["note",300]]){
      const v=safeGet(e,k);
      if(v===UNREADABLE)return{error:"分镜 shots 第"+(i+1)+"条字段 "+k+" 不可读"};
      shot[k]=safe(v,max)}
    if(shot.kind||shot.title||shot.copyRu||shot.note)shots.push(shot)}
  const designR=resolveRawOrPrev(raw,pv,"designLanguage","生图策划");if(designR.error)return designR;
  const designLanguage=safe(designR.v,1000);
  const instructionR=resolveRawOrPrev(raw,pv,"instruction","生图策划");if(instructionR.error)return instructionR;
  const instruction=safe(instructionR.v,500);
  if(status!=="draft"&&!shots.length)return{error:"先写分镜再标记已批图/已完成"};
  /* 默认规则强制注入：raw.rules/raw.prompt 一律忽略，所有用户直接生效、不做开关不需配置 */
  const colorsV=safeGet(raw,"colors");
  if(colorsV===UNREADABLE)return{error:"生图策划字段 colors 不可读"};
  let colorsSrc=null;
  try{if(Array.isArray(colorsV))colorsSrc=colorsV}catch(_e){return{error:"生图策划字段 colors 不可读"}}
  if(!colorsSrc){
    const selV=safeGet(raw,"selectedColors");
    if(selV===UNREADABLE)return{error:"生图策划字段 selectedColors 不可读"};
    try{if(Array.isArray(selV))colorsSrc=selV}catch(_e){return{error:"生图策划字段 selectedColors 不可读"}}}
  const colors=[];
  if(colorsSrc){
    const colorsLen=safeGet(colorsSrc,"length");
    if(colorsLen===UNREADABLE||typeof colorsLen!=="number")return{error:"生图策划字段 colors 不可读"};
    for(let i=0;i<Math.min(colorsLen,10000)&&colors.length<100;i++){
      const c=safeGet(colorsSrc,i);
      if(c===UNREADABLE)return{error:"生图策划字段 colors 不可读"};
      colors.push(c)}}
  const plan={status,designLanguage,instruction,shots};
  return{imagePlan:{...plan,rules:imageRulesForColors(colors),
    prompt:buildImagePlanPrompt(plan,colors),updatedAt:new Date().toISOString()}}}

/* 阶段4 资产生命周期（2026-12-18用户定，22:40修正）：桌面GPT为主/Gemini为辅生图；
   干净原图只存Google网盘并保留到商品归档，ERP只存Drive ID与状态，不存二进制/本地长期文件，
   处理临时文件上传校验后删除。证据一直存Yandex /evidence-sku/<SKU>/，ERP只存路径/状态/文件名，
   不设Google网盘证据文件夹。归档清理队列只删Drive原图；Yandex证据按既有归档规则单独清理。
   注意：ERP尚未接入自己的Google OAuth，Drive清理队列只是待执行记录；助手连接器的网盘授权
   不能嵌入/共享给ERP服务端，正式自动删除须ERP以自己的OAuth客户端授权（建议drive.file范围）。 */
const DRIVE_ID=/^[A-Za-z0-9_-]{10,128}$/;
const ASSET_STATUS=["generated","approved","rejected"];
const DESKTOP_PROVIDERS=["desktop-gpt","desktop-gemini"];
function cleanDriveId(v,label){
  if(v===undefined||v===null)return{id:""};
  if(typeof v!=="string")return{error:label+"须为Google网盘ID（字母数字_-，10-128位），不接受本地路径或图片数据"};
  const id=v.trim();
  if(!id)return{id:""};
  if(!DRIVE_ID.test(id))return{error:label+"须为Google网盘ID（字母数字_-，10-128位），不接受本地路径或图片数据"};
  return{id}}
function cleanAssetLifecycle_raw(raw,prev){
  let rawIsArr=false;
  try{rawIsArr=Array.isArray(raw)}catch(_e){return{error:"资产生命周期 assetLifecycle 不可读"}}
  if(!raw||typeof raw!=="object"||rawIsArr)return{error:"资产生命周期 assetLifecycle 必须为对象"};
  let rawKeys=[];
  try{rawKeys=Object.keys(raw)}catch(_e){return{error:"资产生命周期 assetLifecycle 不可读"}}
  for(const k of rawKeys)if(/data|base64|binary|blob|localPath/i.test(k))
    return{error:"ERP不存图片二进制/本地路径，只存Google网盘ID"};
  /* prev 非对象按无 prev（可完整 raw 修复保存）；prev 已撤销 Proxy 保留引用，
     仅被采用字段经 safeGet 报专属不可读，raw 覆盖不读 prev 同名字段 */
  let pv={};
  if(prev&&typeof prev==="object"){try{pv=Array.isArray(prev)?{}:prev}catch(_e){pv=prev}}
  const label="资产生命周期";
  const folderR=resolveRawOrPrev(raw,pv,"driveFolderId",label);if(folderR.error)return folderR;
  const folder=cleanDriveId(folderR.v,"网盘文件夹ID");
  if(folder.error)return folder;
  const assetsR=resolveRawOrPrev(raw,pv,"assets",label);if(assetsR.error)return assetsR;
  let assetsSrc=[];
  if(assetsR.v!==undefined){
    let assetsIsArr=false;
    try{assetsIsArr=Array.isArray(assetsR.v)}catch(_e){return{error:"资产生命周期字段 assets 不可读"}}
    if(!assetsIsArr){if(!assetsR.fromPrev)return{error:"assets须为数组"}}
    else assetsSrc=assetsR.v}
  const assetsLen=safeGet(assetsSrc,"length");
  if(assetsLen===UNREADABLE||typeof assetsLen!=="number")return{error:"资产生命周期字段 assets 不可读"};
  if(assetsLen>60)return{error:"资产数量最多 60 条，请勿超限"};
  const assets=[];const seenIds=new Set();
  for(let i=0;i<Math.min(assetsLen,10000)&&assets.length<60;i++){
    const e=safeGet(assetsSrc,i);
    if(e===UNREADABLE)return{error:"资产生命周期字段 assets 不可读"};
    if(!e||typeof e!=="object")continue;
    let eIsArr=false;try{eIsArr=Array.isArray(e)}catch(_e2){return{error:"资产 assets 第"+(i+1)+"条不可读"}}
    if(eIsArr)continue;
    let eKeys=[];
    try{eKeys=Object.keys(e)}catch(_e2){return{error:"资产 assets 第"+(i+1)+"条不可读"}}
    if(eKeys.some(k=>/data|base64|binary|blob|localPath/i.test(k)))return{error:"ERP不存图片二进制/本地路径，只存Google网盘ID"};
    const ef=k=>{const v=safeGet(e,k);return v};
    const driveFileIdV=ef("driveFileId");if(driveFileIdV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 driveFileId 不可读"};
    const f=cleanDriveId(driveFileIdV,"资产文件ID");if(f.error||!f.id)return{error:f.error||"每项资产须有网盘文件ID"};
    if(seenIds.has(f.id))return{error:"资产文件ID重复："+f.id};
    seenIds.add(f.id);
    const statusV=ef("status");if(statusV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 status 不可读"};
    const st=statusV===undefined?"generated":safe(statusV,20);
    if(!ASSET_STATUS.includes(st))return{error:"资产状态须为 generated/approved/rejected"};
    const providerV=ef("provider");if(providerV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 provider 不可读"};
    const provider=providerV===undefined?"desktop-gpt":safe(providerV,30);
    if(!DESKTOP_PROVIDERS.includes(provider))return{error:"生图来源须为 desktop-gpt（主）或 desktop-gemini（辅）"};
    const publicUrlV=ef("publicUrl");if(publicUrlV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 publicUrl 不可读"};
    const publicUrl=publicUrlV===undefined?"":cleanHttpsUrl(publicUrlV);
    if(publicUrlV&&!publicUrl)return{error:"资产公开链接须为 https 链接"};
    const sharingV=ef("sharingConfirmed");if(sharingV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 sharingConfirmed 不可读"};
    const sharingConfirmed=sharingV===true;
    const sourceRefV=ef("sourceRef");if(sourceRefV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 sourceRef 不可读"};
    const sourceRef=safe(sourceRefV,300);
    const promptVersionV=ef("promptVersion");if(promptVersionV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 promptVersion 不可读"};
    const promptVersion=safe(promptVersionV,40);
    const masterV=ef("masterDriveFileId");if(masterV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 masterDriveFileId 不可读"};
    const master=cleanDriveId(masterV,"干净底稿网盘ID");
    if(master.error)return master;
    if(master.id&&master.id===f.id)return{error:"干净底稿网盘ID（masterDriveFileId）不能与成品文件ID（driveFileId）相同"};
    const overlayV=ef("overlay");if(overlayV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 overlay 不可读"};
    let ovRaw={};
    if(overlayV&&typeof overlayV==="object"){try{ovRaw=Array.isArray(overlayV)?{}:overlayV}catch(_e2){return{error:"资产 assets 第"+(i+1)+"条字段 overlay 不可读"}}}
    const overlay={};
    for(const k of ["badge","logo","watermark"]){const v=safeGet(ovRaw,k);
      if(v===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 overlay."+k+" 不可读"};overlay[k]=v===true}
    for(const k of ["badgeText","badgePosition","logoSource","logoPosition","verificationMode"]){const v=safeGet(ovRaw,k);
      if(v===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 overlay."+k+" 不可读"};
      overlay[k]=typeof v==="string"?v.trim().slice(0,80):""}
    {const v=safeGet(ovRaw,"watermarkLayers");
     if(v===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 overlay.watermarkLayers 不可读"};
     overlay.watermarkLayers=Array.isArray(v)?[...new Set(v.filter(x=>typeof x==="string").map(x=>x.trim()).filter(Boolean))].slice(0,10):[]}
    const qcV=ef("qc");if(qcV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc 不可读"};
    let qcRaw={};
    if(qcV&&typeof qcV==="object"){try{qcRaw=Array.isArray(qcV)?{}:qcV}catch(_e2){return{error:"资产 assets 第"+(i+1)+"条字段 qc 不可读"}}}
    const qcGet=k=>safeGet(qcRaw,k);
    const cleanMotif=(v,lab)=>{
      if(v===undefined||v===null||v==="")return{val:null};
      if(typeof v!=="number"&&(typeof v!=="string"||!v.trim()))return{error:lab+"须为 0-999 的整数"};
      const n=Number(v);
      if(!Number.isInteger(n)||n<0||n>999)return{error:lab+"须为 0-999 的整数"};
      return{val:n}};
    const expV=qcGet("motifCountExpected");if(expV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc.motifCountExpected 不可读"};
    const expM=cleanMotif(expV,"期望元素数量");if(expM.error)return expM;
    const actV=qcGet("motifCountActual");if(actV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc.motifCountActual 不可读"};
    const actM=cleanMotif(actV,"实际元素数量");if(actM.error)return actM;
    const fidV=qcGet("fidelityChecked");if(fidV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc.fidelityChecked 不可读"};
    const colV=qcGet("colorChecked");if(colV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc.colorChecked 不可读"};
    const notesV=qcGet("notes");if(notesV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 qc.notes 不可读"};
    const qc={fidelityChecked:fidV===true,motifCountExpected:expM.val,
      motifCountActual:actM.val,colorChecked:colV===true,notes:safe(notesV,300)};
    if(st==="approved"){
      if(!qc.fidelityChecked||!qc.colorChecked)
        return{error:"资产验收通过（approved）须先完成实物还原核对（qc.fidelityChecked）与颜色核对（qc.colorChecked）"};
      if((qc.motifCountExpected!==null||qc.motifCountActual!==null)&&qc.motifCountActual!==qc.motifCountExpected)
        return{error:"资产验收通过（approved）须实物元素数量一致（期望"+(qc.motifCountExpected===null?"未填":qc.motifCountExpected)+"，实际"+(qc.motifCountActual===null?"未填":qc.motifCountActual)+"）"};
      if((overlay.badge||overlay.logo||overlay.watermark)&&!master.id)
        return{error:"贴徽章/Logo/水印的资产验收通过前须保留干净底稿（masterDriveFileId 不能为空）"}}
    const nameV=ef("name");if(nameV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 name 不可读"};
    const shotKindV=ef("shotKind");if(shotKindV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 shotKind 不可读"};
    const versionV=ef("version");if(versionV===UNREADABLE)return{error:"资产 assets 第"+(i+1)+"条字段 version 不可读"};
    const versionNum=(typeof versionV==="number"||typeof versionV==="string")?parseInt(versionV,10):NaN;
    assets.push({driveFileId:f.id,name:safe(nameV,160).replace(/[\\/]/g,"-"),shotKind:safe(shotKindV,40),
      status:st,provider,version:Math.max(1,Math.min(99,versionNum||1)),
      publicUrl:publicUrl||"",candidatePublicUrl:drivePublicUrl(f.id),sharingConfirmed,
      publicStatus:publicUrl&&sharingConfirmed?"confirmed":publicUrl?"unconfirmed":"private",
      sourceRef,promptVersion,masterDriveFileId:master.id,overlay,qc})}
  const evidenceDriveFolderIdV=safeGet(raw,"evidenceDriveFolderId");
  if(evidenceDriveFolderIdV===UNREADABLE)return{error:"资产生命周期字段 evidenceDriveFolderId 不可读"};
  if(evidenceDriveFolderIdV!==undefined)
    return{error:"证据文件一直存Yandex /evidence-sku/<SKU>/，不接受Google网盘证据文件夹"};
  const rawEvidenceSkuV=safeGet(raw,"evidenceSku");
  if(rawEvidenceSkuV===UNREADABLE)return{error:"资产生命周期字段 evidenceSku 不可读"};
  const rawEvidenceFilesV=safeGet(raw,"evidenceFiles");
  if(rawEvidenceFilesV===UNREADABLE)return{error:"资产生命周期字段 evidenceFiles 不可读"};
  let pvEvidenceCache=null;
  const getPvEvidence=()=>{
    if(pvEvidenceCache!==null)return pvEvidenceCache;
    const evV=safeGet(pv,"evidence");
    if(evV===UNREADABLE)return{error:"资产生命周期字段 evidence 不可读"};
    let pe={};
    if(evV&&typeof evV==="object"){try{pe=Array.isArray(evV)?{}:evV}catch(_e){return{error:"资产生命周期字段 evidence 不可读"}}}
    pvEvidenceCache={v:pe};
    return pvEvidenceCache};
  let evidenceSkuRaw=rawEvidenceSkuV;
  if(evidenceSkuRaw===undefined){
    const peR=getPvEvidence();if(peR.error)return peR;const pe=peR.v;
    const peSku=safeGet(pe,"sku");
    if(peSku===UNREADABLE)return{error:"资产生命周期字段 evidence.sku 不可读"};
    if(peSku){evidenceSkuRaw=peSku}
    else{const pvSku=safeGet(pv,"evidenceSku");
      if(pvSku===UNREADABLE)return{error:"资产生命周期字段 evidenceSku 不可读"};
      evidenceSkuRaw=pvSku||""}}
  let evidenceSku="";
  if(evidenceSkuRaw!==undefined&&evidenceSkuRaw!==null){
    if(typeof evidenceSkuRaw!=="string")
      return{error:"证据SKU只能含字母数字 . _ -，用于Yandex路径 /evidence-sku/<SKU>/"};
    evidenceSku=evidenceSkuRaw.trim();
    if(evidenceSku&&!/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(evidenceSku))
      return{error:"证据SKU只能含字母数字 . _ -，用于Yandex路径 /evidence-sku/<SKU>/"};
  }
  const evidencePath=evidenceSku?"/evidence-sku/"+evidenceSku+"/":"";
  let evidenceFilesSrc=[];let evidenceFilesFromPrev=false;
  if(rawEvidenceFilesV!==undefined){
    let isArr=false;try{isArr=Array.isArray(rawEvidenceFilesV)}catch(_e){return{error:"资产生命周期字段 evidenceFiles 不可读"}}
    if(!isArr)return{error:"evidenceFiles须为数组"};
    evidenceFilesSrc=rawEvidenceFilesV;
  }else{
    evidenceFilesFromPrev=true;
    const peR=getPvEvidence();if(peR.error)return peR;const pe=peR.v;
    const peFiles=safeGet(pe,"files");
    if(peFiles===UNREADABLE)return{error:"资产生命周期字段 evidence.files 不可读"};
    let peFilesIsArr=false;
    try{peFilesIsArr=Array.isArray(peFiles)}catch(_e){return{error:"资产生命周期字段 evidence.files 不可读"}}
    if(peFilesIsArr)evidenceFilesSrc=peFiles;
    else{const pvFiles=safeGet(pv,"evidenceFiles");
      if(pvFiles===UNREADABLE)return{error:"资产生命周期字段 evidenceFiles 不可读"};
      let pvFilesIsArr=false;
      try{pvFilesIsArr=Array.isArray(pvFiles)}catch(_e){return{error:"资产生命周期字段 evidenceFiles 不可读"}}
      if(pvFilesIsArr)evidenceFilesSrc=pvFiles}}
  const evidenceFilesLen=safeGet(evidenceFilesSrc,"length");
  if(evidenceFilesLen===UNREADABLE||typeof evidenceFilesLen!=="number")return{error:"资产生命周期字段 evidenceFiles 不可读"};
  const evidenceFiles=[];
  for(let i=0;i<Math.min(evidenceFilesLen,10000)&&evidenceFiles.length<60;i++){
    const e=safeGet(evidenceFilesSrc,i);
    if(e===UNREADABLE)return{error:"资产生命周期字段 evidenceFiles 不可读"};
    if(!e||typeof e!=="object")continue;
    let eIsArr=false;try{eIsArr=Array.isArray(e)}catch(_e2){return{error:"证据文件 evidenceFiles 第"+(i+1)+"条不可读"}}
    if(eIsArr)continue;
    {let eKeys=[];
     try{eKeys=Object.keys(e)}catch(_e2){return{error:"证据文件 evidenceFiles 第"+(i+1)+"条不可读"}}
     if(eKeys.some(k=>/data|base64|binary|blob|localPath|driveFileId/i.test(k)))
       return{error:"证据存Yandex，ERP只存文件名/类型，不存二进制、本地路径或Google网盘ID"}}
    const kindV=safeGet(e,"kind");if(kindV===UNREADABLE)return{error:"证据文件 evidenceFiles 第"+(i+1)+"条字段 kind 不可读"};
    const nameV=safeGet(e,"name");if(nameV===UNREADABLE)return{error:"证据文件 evidenceFiles 第"+(i+1)+"条字段 name 不可读"};
    const kind=safe(kindV,40),name=safe(nameV,160).replace(/[\\/]/g,"-");
    if(kind||name)evidenceFiles.push({kind,name,path:evidencePath&&name?evidencePath+name:""})}
  const evidenceStatusR=resolveRawOrPrev(raw,pv,"evidenceStatus",label);if(evidenceStatusR.error)return evidenceStatusR;
  const evidenceStatus=evidenceStatusR.fromPrev?(evidenceStatusR.v||"pending"):safe(evidenceStatusR.v,20);
  if(!["pending","ready"].includes(evidenceStatus))return{error:"证据状态须为 pending/ready"};
  const approved=assets.filter(a=>a.status==="approved").length;
  if(evidenceStatus==="ready"&&(!approved||!evidencePath||!evidenceFiles.length))
    return{error:"证据就绪须先有验收通过的Google网盘原图，以及Yandex /evidence-sku/<SKU>/ 下的证据文件"};
  const listingStatusR=resolveRawOrPrev(raw,pv,"listingStatus",label);if(listingStatusR.error)return listingStatusR;
  const listingStatus=listingStatusR.fromPrev?(listingStatusR.v||"not_listed"):safe(listingStatusR.v,20);
  if(!["not_listed","listed"].includes(listingStatus))return{error:"上架状态须为 not_listed/listed"};
  if(listingStatus==="listed"&&evidenceStatus!=="ready")
    return{error:"上架前须先完成证据文件（证据未就绪不能标记已上架）"};
  const archivedR=resolveRawOrPrev(raw,pv,"archived",label);if(archivedR.error)return archivedR;
  const archived=archivedR.v===true;
  const now=new Date().toISOString();
  const cleanupStatusV=safeGet(raw,"cleanupStatus");
  const evidenceCleanupStatusV=safeGet(raw,"evidenceCleanupStatus");
  const cleanCleanupSub=(key,skipStatus)=>{
    const v=safeGet(pv,key);
    if(v===UNREADABLE)return{error:"资产生命周期字段 "+key+" 不可读"};
    let sub={};
    if(v&&typeof v==="object"){try{sub=Array.isArray(v)?{}:v}catch(_e){return{error:"资产生命周期字段 "+key+" 不可读"}}}
    const get=k=>safeGet(sub,k);
    let status="none";
    if(!skipStatus){const statusV=get("status");if(statusV===UNREADABLE)return{error:"资产生命周期字段 "+key+".status 不可读"};
      status=["none","pending","done","failed"].includes(statusV)?statusV:"none"}
    const queuedV=get("queuedAt");if(queuedV===UNREADABLE)return{error:"资产生命周期字段 "+key+".queuedAt 不可读"};
    const completedV=get("completedAt");if(completedV===UNREADABLE)return{error:"资产生命周期字段 "+key+".completedAt 不可读"};
    return{sub,status,queuedAt:strictOrigUpdatedAt(queuedV)||null,completedAt:strictOrigUpdatedAt(completedV)||null}};
  const cleanupBase=cleanCleanupSub("cleanup",cleanupStatusV!==undefined&&cleanupStatusV!==UNREADABLE);if(cleanupBase.error)return cleanupBase;
  let cleanupDriveFolderId="";
  {const v=safeGet(cleanupBase.sub,"driveFolderId");
   if(v===UNREADABLE)return{error:"资产生命周期字段 cleanup.driveFolderId 不可读"};
   const cd=cleanDriveId(v,"网盘文件夹ID");cleanupDriveFolderId=cd.error?"":cd.id}
  let cleanupFileIds=[];
  {const v=safeGet(cleanupBase.sub,"fileIds");
   if(v===UNREADABLE)return{error:"资产生命周期字段 cleanup.fileIds 不可读"};
   let isArr=false;try{isArr=Array.isArray(v)}catch(_e){return{error:"资产生命周期字段 cleanup.fileIds 不可读"}}
   if(isArr){const len=safeGet(v,"length");
     if(len===UNREADABLE||typeof len!=="number")return{error:"资产生命周期字段 cleanup.fileIds 不可读"};
     for(let i=0;i<Math.min(len,10000)&&cleanupFileIds.length<60;i++){
       const id=safeGet(v,i);
       if(id===UNREADABLE)return{error:"资产生命周期字段 cleanup.fileIds 不可读"};
       if(typeof id==="string"&&assets.some(a=>a.driveFileId===id)&&!cleanupFileIds.includes(id))cleanupFileIds.push(id)}}}
  let cleanup={scope:"google-drive-originals",status:cleanupBase.status,driveFolderId:cleanupDriveFolderId,
    fileIds:cleanupFileIds,queuedAt:cleanupBase.queuedAt,completedAt:cleanupBase.completedAt};
  const evidenceCleanupBase=cleanCleanupSub("evidenceCleanup",evidenceCleanupStatusV!==undefined&&evidenceCleanupStatusV!==UNREADABLE);if(evidenceCleanupBase.error)return evidenceCleanupBase;
  let evidenceCleanupPath=evidencePath;
  {const v=safeGet(evidenceCleanupBase.sub,"path");
   if(v===UNREADABLE)return{error:"资产生命周期字段 evidenceCleanup.path 不可读"};
   if(typeof v==="string"&&v)evidenceCleanupPath=safe(v,200)}
  let evidenceCleanup={storage:"yandex",path:evidenceCleanupPath,status:evidenceCleanupBase.status,
    queuedAt:evidenceCleanupBase.queuedAt,completedAt:evidenceCleanupBase.completedAt};
  if(cleanupStatusV===UNREADABLE)return{error:"资产生命周期字段 cleanupStatus 不可读"};
  if(cleanupStatusV!==undefined){
    const cs=safe(cleanupStatusV,20);
    if(!["pending","done","failed"].includes(cs))return{error:"Drive原图清理状态须为 pending/done/failed"};
    if(!archived)return{error:"未归档不能清理Google网盘原图（原图保留到归档）"};
    cleanup={...cleanup,status:cs,completedAt:cs==="done"?now:cleanup.completedAt||null}}
  if(evidenceCleanupStatusV===UNREADABLE)return{error:"资产生命周期字段 evidenceCleanupStatus 不可读"};
  if(evidenceCleanupStatusV!==undefined){
    const cs=safe(evidenceCleanupStatusV,20);
    if(!["pending","done","failed"].includes(cs))return{error:"Yandex证据清理状态须为 pending/done/failed"};
    if(!archived)return{error:"未归档不能清理Yandex证据"};
    evidenceCleanup={...evidenceCleanup,storage:"yandex",path:evidencePath,status:cs,
      completedAt:cs==="done"?now:evidenceCleanup.completedAt||null}}
  if(archived&&cleanup.status==="none"){
    const fileIds=[...new Set(assets.map(a=>a.driveFileId))];
    cleanup={scope:"google-drive-originals",status:(folder.id||fileIds.length)?"pending":"done",
      driveFolderId:folder.id,fileIds,queuedAt:now,
      completedAt:(folder.id||fileIds.length)?null:now}}
  if(archived&&evidenceCleanup.status==="none")
    evidenceCleanup={storage:"yandex",path:evidencePath,
      status:(evidencePath||evidenceFiles.length)?"pending":"done",queuedAt:now,
      completedAt:(evidencePath||evidenceFiles.length)?null:now};
  const stage=archived?(cleanup.status==="done"?"archived_drive_cleaned":"archived_cleanup_"+cleanup.status)
    :listingStatus==="listed"?"listed":evidenceStatus==="ready"?"evidence_ready"
    :approved?"approved":assets.length?"generated":"planning";
  let listedAt=null,archivedAt=null;
  if(listingStatus==="listed"){const v=safeGet(pv,"listedAt");
    if(v===UNREADABLE)return{error:"资产生命周期字段 listedAt 不可读"};
    listedAt=strictOrigUpdatedAt(v)||now}
  if(archived){const v=safeGet(pv,"archivedAt");
    if(v===UNREADABLE)return{error:"资产生命周期字段 archivedAt 不可读"};
    archivedAt=strictOrigUpdatedAt(v)||now}
  return{assetLifecycle:{originalsStorage:"google-drive",evidenceStorage:"yandex",
    localLongTermStorage:false,tempProcessing:{deleteAfterUploadVerify:true,retainLocalCopies:false},
    generation:{primary:"desktop-gpt",fallback:"desktop-gemini"},
    driveFolderId:folder.id,assets,
    evidence:{storage:"yandex",sku:evidenceSku,path:evidencePath,status:evidenceStatus,files:evidenceFiles},
    evidenceStatus,evidenceSku,evidencePath,evidenceFiles,
    listingStatus,listedAt,
    archived,archivedAt,cleanup,evidenceCleanup,stage,updatedAt:now}}}
/* ---------- 存储层 ---------- */
/* 旧 account 迁移门禁：仅规范小写邮箱 username + 合法 salt/hash 才迁移为超管；
   email 恒等于 username（脏/异邮箱不让迁移账号变无效），只白名单字段、extra 一律丢弃，
   createdAt 过严格日期清洗、脏值省略；坏 salt/hash 不迁移占位（首注册引导不被堵死） */
function migrateLegacyAccount(old){
  try{
    if(!old||typeof old!=="object"||Array.isArray(old))return null;
    const username=old.username;
    if(!username||cleanInviteEmail(username)!==username)return null;
    const salt=old.salt,hash=old.hash;
    if(typeof salt!=="string"||!/^[0-9a-f]{32}$/.test(salt)||typeof hash!=="string"||!/^[0-9a-f]{128}$/.test(hash))return null;
    const acct={username,email:username,role:"superadmin",salt,hash};
    const createdAt=strictOrigUpdatedAt(old.createdAt);if(createdAt)acct.createdAt=createdAt;
    return acct}catch(_e){return null}}
function cleanFileState_raw(raw){
  const out={account:null,sessions:{},items:[],deletedKeys:[]};
  if(!raw||typeof raw!=="object"||Array.isArray(raw))return out;
  const get=k=>{try{return raw[k]}catch(_e){return undefined}};
  const account=get("account");
  if(account&&typeof account==="object"&&!Array.isArray(account))out.account=account;
  const auth=get("auth");if(auth!==undefined&&auth!==null)out.auth=cleanAuthContainer(auth);
  out.sessions=cleanSessionsContainer(get("sessions"));
  out.items=cleanItemsContainer(get("items"));
  out.deletedKeys=cleanDeletedKeysContainer(get("deletedKeys"));
  const lotmiStores=get("lotmiStores");if(lotmiStores!==undefined)out.lotmiStores=cleanLotmiStoresContainer(lotmiStores);
  const listingOps=get("listingOps");if(listingOps!==undefined)out.listingOps=normalizeListingOps(listingOps);
  return out}
class FileStore{constructor(){this.file=path.join(DATA_DIR,"state.json");this.state=cleanFileState(null);this.corruptUnquarantined=false;
    let raw;try{raw=fs.readFileSync(this.file,"utf8")}catch(e){if(e&&e.code==="ENOENT")return;this._quarantine("read_error");return}
    let parsed;try{parsed=JSON.parse(raw)}catch(_e){this._quarantine("parse_error");return}
    if(!parsed||typeof parsed!=="object"||Array.isArray(parsed)){this._quarantine("non_object_root");return}
    this.state=cleanFileState(parsed)}
  _quarantine(reason){
    const dir=path.dirname(this.file),base=path.basename(this.file)+".corrupt-"+Date.now();
    let q=path.join(dir,base),n=0;while(fs.existsSync(q))q=path.join(dir,base+"-"+(++n));
    try{fs.renameSync(this.file,q);try{fs.chmodSync(q,0o600)}catch(_e){}
      console.error("[glimmer-store] quarantined corrupt state file:",path.basename(q),"reason=",reason)}
    catch(_e){this.corruptUnquarantined=true;console.error("[glimmer-store] failed to quarantine corrupt state file; save disabled reason=",reason)}}
  save(){if(this.corruptUnquarantined)throw new Error("state_file_corrupt_unquarantined");
    fs.mkdirSync(DATA_DIR,{recursive:true});const t=this.file+".tmp";fs.writeFileSync(t,JSON.stringify(this.state,null,2),{mode:0o600});fs.renameSync(t,this.file);}
  async getAuth(){if(this.state.auth!==undefined&&this.state.auth!==null)return cleanAuthContainer(this.state.auth);
    const auth={accounts:{},inviteCodes:{}};
    const migrated=migrateLegacyAccount(this.state.account);
    if(migrated)auth.accounts[migrated.username]=migrated;
    return auth}
  async putAuth(auth){this.state.auth=cleanAuthContainer(auth);delete this.state.account;this.save();invalidateAuthInfoCache()}
  async getLotmiStores(){return cleanLotmiStoresContainer(this.state.lotmiStores)}
  async putLotmiStores(v){this.state.lotmiStores=cleanLotmiStoresContainer(v);this.save();invalidateLotmiConfigCache()}
  async getListingOps(){return normalizeListingOps(this.state.listingOps)}
  async putListingOps(v){this.state.listingOps=normalizeListingOps(v);this.save()}
  async getSessions(){return cleanSessionsContainer(this.state.sessions)}
  async putSessions(v){this.state.sessions=cleanSessionsContainer(v);this.save();invalidateAuthInfoCache()}
  async list(){this.state.items=cleanItemsContainer(this.state.items);return this.state.items.slice()}
  async get(id){if(typeof id!=="string"||!id)return null;this.state.items=cleanItemsContainer(this.state.items);return this.state.items.find(i=>i.id===id)||null}
  async count(){this.state.items=cleanItemsContainer(this.state.items);return this.state.items.length}
  async listDeleted(){this.state.deletedKeys=cleanDeletedKeysContainer(this.state.deletedKeys);return this.state.deletedKeys.slice()}
  async countDeleted(){this.state.deletedKeys=cleanDeletedKeysContainer(this.state.deletedKeys);return this.state.deletedKeys.length}
  async add(item){this.state.items=cleanItemsContainer(this.state.items);this.state.deletedKeys=cleanDeletedKeysContainer(this.state.deletedKeys);
    const ex=this.state.items.find(i=>i.dedupeKey===item.dedupeKey);
    if(ex){const updated=mergeDuplicate(ex,item);if(updated)this.save();
      return{duplicate:true,updated,item:ex,total:this.state.items.length}}
    this.state.deletedKeys=this.state.deletedKeys.filter(k=>k!==item.dedupeKey);
    this.state.items.unshift(item);this.save();return{duplicate:false,item,total:this.state.items.length}}
  async patch(id,p){this.state.items=cleanItemsContainer(this.state.items);const it=this.state.items.find(i=>i.id===id);if(!it)return null;
    it.editedFields=[...new Set([...editedFieldsOf(it),...Object.keys(p)])];
    Object.assign(it,p,{userEdited:true,updatedAt:new Date().toISOString()});this.save();return it}
  async remove(id,onDeleted){this.state.items=cleanItemsContainer(this.state.items);this.state.deletedKeys=cleanDeletedKeysContainer(this.state.deletedKeys);
    const ix=this.state.items.findIndex(i=>i.id===id);if(ix<0)return null;const[it]=this.state.items.splice(ix,1);
    if(typeof onDeleted==="function")try{onDeleted()}catch(_e){}
    this.state.deletedKeys=cleanDeletedKeysContainer([...this.state.deletedKeys,it.dedupeKey]);this.save();return it}}
function stripSecret(s,conn){
  let m;try{m=String(s||"")}catch(_e){return"[redacted]"}
  if(conn&&typeof conn!=="string")return"[redacted]";
  const connText=conn||"";
  if(connText){m=m.split(connText).join("[redacted]");
  try{const u=new URL(connText);for(const raw of [u.password,u.username]){if(!raw)continue;const vs=new Set([raw]);try{vs.add(decodeURIComponent(raw))}catch(_e){}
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
function neonRows(r){return Array.isArray(r)?r:[]}
function neonItem(r){const row=neonRows(r)[0];try{return cleanItemsContainer([row&&typeof row==="object"?row.data:null])[0]||null}catch(_e){return null}}
function neonTotal(r){const row=neonRows(r)[0];try{const n=row&&typeof row==="object"?row.n:null;return Number.isSafeInteger(n)&&n>=0?n:0}catch(_e){return 0}}
/* glimmer_state 行 v 形状门禁：行须普通对象、v 须字符串才 JSON.parse，数组/toString 强转不冒充；
   无行/空行 present=false（getAuth 可回退旧 account），脏行 present=true 回默认不回退、不抛错 */
function neonStateValue(r){try{const row=neonRows(r)[0];if(row===undefined||row===null)return{present:false};
  if(typeof row!=="object"||Array.isArray(row)||typeof row.v!=="string")return{present:true};
  return{present:true,value:JSON.parse(row.v)}}catch(_e){return{present:true}}}
function parseDbTimeoutMs(opts){
  let rawOpts;try{rawOpts=opts&&typeof opts==="object"?opts.timeoutMs:undefined}catch(_e){}
  let rawEnv;try{rawEnv=process.env.GLIMMER_DB_TIMEOUT_MS}catch(_e){}
  for(const v of[rawOpts,rawEnv]){
    let n=NaN;
    if(typeof v==="number")n=v;
    else if(typeof v==="string"&&/^\s*\d+(?:\.\d+)?\s*$/.test(v))n=Number(v);
    if(Number.isFinite(n)&&n>0)return Math.min(30000,Math.max(50,n));
  }
  return 15000;
}
const NEON_RESPONSE_MAX_BYTES=16777216;
const DEEPSEEK_RESPONSE_MAX_BYTES=1048576;
function isNeonTimeoutErr(err){try{const n=err&&typeof err==="object"?err.name:"";return n==="TimeoutError"||n==="AbortError"}catch(_e){return false}}
function logDbError(line){
  for(const logLine of dbErrorLogLimiter.push(line))console.error(logLine);
}
function throwNeonTimeout(store,err){
  store.lastError={status:"timeout",code:"db_timeout"};
  logDbError(`[glimmer-db] status=timeout code=db_timeout message=${stripSecret((err&&err.message)||"db_timeout",store.conn)}`);
  throw new Error("db_timeout");
}
class NeonStore{constructor(url,opts){this.lastError=null;this.ready=null;this._itemLock=Promise.resolve();this.timeoutMs=parseDbTimeoutMs(opts);try{const cleaned=cleanConn(url);const u=new URL(cleaned);if(!/^postgres(?:ql)?:$/i.test(u.protocol))throw 0;
    const host=u.hostname.replace(/-pooler(?=\.)/i,"")+(u.port?":"+u.port:"");this.endpoint=pickEndpoint(process.env.NEON_HTTP_ENDPOINT,host);
    this.altEndpoint=pickEndpoint(process.env.NEON_HTTP_ENDPOINT,u.hostname+(u.port?":"+u.port:""));this.conn=cleaned;}
    catch(_e){this.endpoint="";this.altEndpoint="";this.conn="";this.lastError={code:"invalid_db_url"};console.error("[glimmer-db] invalid DATABASE_URL format")}}
  async sql(query,params,_retried){if(!this.endpoint){this.lastError={code:"invalid_db_url"};throw new Error("db_invalid_url")}
    let signal;try{if(typeof AbortSignal!=="undefined"&&typeof AbortSignal.timeout==="function"){const ms=typeof this.timeoutMs==="number"&&Number.isFinite(this.timeoutMs)&&this.timeoutMs>0?Math.min(30000,Math.max(50,this.timeoutMs)):15000;signal=AbortSignal.timeout(ms)}}catch(_e){signal=undefined}
    let r;try{r=await fetch(this.endpoint,{method:"POST",headers:{"Content-Type":"application/json","Neon-Connection-String":this.conn},
      body:JSON.stringify({query,params:params||[]}),signal,redirect:"manual"});}catch(err){if(isNeonTimeoutErr(err))throwNeonTimeout(this,err);
      let ec=safeCode(err&&err.code);if(ec&&stripSecret(ec,this.conn)!==ec)ec="";ec=ec||"network_error";this.lastError={status:"network_error",code:ec};
      logDbError(`[glimmer-db] status=network_error code=${ec} message=${stripSecret(err&&err.message||"fetch_failed",this.conn)}`);throw new Error("db_network_error")}
    const parsed=await readUpstreamJson(r,NEON_RESPONSE_MAX_BYTES);
    if(!parsed.ok&&signal&&signal.aborted)throwNeonTimeout(this,signal.reason);
    if(r.ok&&parsed.tooLarge){this.lastError={status:r.status,code:"db_response_too_large"};
      logDbError(`[glimmer-db] status=${r.status} code=db_response_too_large message=${stripSecret("response_too_large",this.conn)}`);
      throw new Error("db_response_too_large")}
    const j=parsed.ok&&parsed.data&&typeof parsed.data==="object"?parsed.data:{};
    if(!r.ok){if(r.status===400&&!_retried&&this.altEndpoint&&this.altEndpoint!==this.endpoint){const t=this.endpoint;this.endpoint=this.altEndpoint;this.altEndpoint=t;
        logDbError("[glimmer-db] status=400 retry alternate endpoint");return this.sql(query,params,true)}
      let code=safeCode(j&&j.code);if(code&&stripSecret(code,this.conn)!==code)code="";this.lastError=code?{status:r.status,code}:{status:r.status};const msg=stripSecret((j&&j.message)||(j&&j.error)||r.statusText||"http_error",this.conn);
      logDbError(`[glimmer-db] status=${r.status} code=${code||"-"} message=${msg}`);throw new Error("db_error_"+r.status)}
    this.lastError=null;return j&&Array.isArray(j.rows)?j.rows:[]}
  init(){let branded=false;try{branded=!!this.ready&&this.ready._glimmerInit===true}catch(_e){}
    if(!branded){const p=Promise.all([
      Promise.resolve().then(()=>this.sql("CREATE TABLE IF NOT EXISTS glimmer_state(k TEXT PRIMARY KEY,v TEXT)")),
      Promise.resolve().then(()=>this.sql("CREATE TABLE IF NOT EXISTS glimmer_items(id TEXT PRIMARY KEY,dedupe_key TEXT UNIQUE,data JSONB,created_at TIMESTAMPTZ DEFAULT now())")),
      Promise.resolve().then(()=>this.sql("CREATE TABLE IF NOT EXISTS glimmer_deleted(dedupe_key TEXT PRIMARY KEY,deleted_at TIMESTAMPTZ DEFAULT now())"))
    ]).then(()=>{});p._glimmerInit=true;this.ready=p;p.catch(()=>{if(this.ready===p)this.ready=null})}
    return this.ready}
  async getAuth(){await this.init();const s=neonStateValue(await this.sql("SELECT v FROM glimmer_state WHERE k='auth'"));
    if(s.present)return cleanAuthContainer(s.value);
    const o=neonStateValue(await this.sql("SELECT v FROM glimmer_state WHERE k='account'"));const auth={accounts:{},inviteCodes:{}};const a=o.value;
    const migrated=migrateLegacyAccount(a);
    if(migrated)auth.accounts[migrated.username]=migrated;
    return auth}
  async putAuth(auth){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('auth',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(cleanAuthContainer(auth))]);invalidateAuthInfoCache()}
  async getLotmiStores(){await this.init();return cleanLotmiStoresContainer(neonStateValue(await this.sql("SELECT v FROM glimmer_state WHERE k='lotmi_stores'")).value)}
  async putLotmiStores(v){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('lotmi_stores',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(cleanLotmiStoresContainer(v))]);invalidateLotmiConfigCache()}
  async getListingOps(){await this.init();return normalizeListingOps(neonStateValue(await this.sql("SELECT v FROM glimmer_state WHERE k='listing_ops'")).value)}
  async putListingOps(v){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('listing_ops',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(normalizeListingOps(v))])}
  async getSessions(){await this.init();return cleanSessionsContainer(neonStateValue(await this.sql("SELECT v FROM glimmer_state WHERE k='sessions'")).value)}
  async putSessions(v){await this.init();await this.sql("INSERT INTO glimmer_state(k,v) VALUES('sessions',$1) ON CONFLICT(k) DO UPDATE SET v=$1",[JSON.stringify(cleanSessionsContainer(v))]);invalidateAuthInfoCache()}
  async list(){await this.init();const r=await this.sql("SELECT data FROM glimmer_items ORDER BY created_at DESC,id DESC LIMIT 1000");
    return cleanItemsContainer(Array.isArray(r)?r.map(x=>{try{return x&&typeof x==="object"?x.data:null}catch(_e){return null}}):[])}
  async get(id){if(typeof id!=="string"||!id)return null;await this.init();return neonItem(await this.sql("SELECT data FROM glimmer_items WHERE id=$1",[id]))}
  async count(){await this.init();return neonTotal(await this.sql("SELECT count(*)::int AS n FROM glimmer_items"))}
  async listDeleted(){await this.init();const r=await this.sql("SELECT dedupe_key FROM glimmer_deleted ORDER BY deleted_at DESC LIMIT 1000");
    return cleanDeletedKeysContainer(Array.isArray(r)?r.map(x=>{try{return x&&typeof x==="object"?x.dedupe_key:null}catch(_e){return null}}):[])}
  async countDeleted(){await this.init();return neonTotal(await this.sql("SELECT count(*)::int AS n FROM glimmer_deleted"))}
  withItemLock(fn){const run=this._itemLock.then(fn,fn);this._itemLock=run.then(()=>{},()=>{});return run}
  async add(item){await this.init();return this.withItemLock(async()=>{const ex=await this.sql("SELECT data FROM glimmer_items WHERE dedupe_key=$1",[item.dedupeKey]);
    if(neonRows(ex)[0]){const cur=neonItem(ex);
      const startSql=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      if(!cur){
        const updP=startSql(()=>this.sql("UPDATE glimmer_items SET data=$2 WHERE dedupe_key=$1",[item.dedupeKey,JSON.stringify(item)]));
        const countP=startSql(()=>this.sql("SELECT count(*)::int AS n FROM glimmer_items"));
        updP.catch(()=>{});countP.catch(()=>{});
        await updP;const c=await countP;
        return{duplicate:true,updated:true,item,total:neonTotal(c)}}
      const updated=mergeDuplicate(cur,item);
      if(updated){
        const updP=startSql(()=>this.sql("UPDATE glimmer_items SET data=$2 WHERE dedupe_key=$1",[item.dedupeKey,JSON.stringify(cur)]));
        const countP=startSql(()=>this.sql("SELECT count(*)::int AS n FROM glimmer_items"));
        updP.catch(()=>{});countP.catch(()=>{});
        await updP;const c=await countP;
        return{duplicate:true,updated,item:cur,total:neonTotal(c)}}
      const c=await this.sql("SELECT count(*)::int AS n FROM glimmer_items");return{duplicate:true,updated,item:cur,total:neonTotal(c)}}
    const ins=await this.sql("INSERT INTO glimmer_items(id,dedupe_key,data) VALUES($1,$2,$3) ON CONFLICT(dedupe_key) DO NOTHING RETURNING id",[item.id,item.dedupeKey,JSON.stringify(item)]);
    if(!neonRows(ins)[0]){
      const startSql=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const countP=startSql(()=>this.sql("SELECT count(*)::int AS n FROM glimmer_items"));
      const againP=startSql(()=>this.sql("SELECT data FROM glimmer_items WHERE dedupe_key=$1",[item.dedupeKey]));
      countP.catch(()=>{});againP.catch(()=>{});
      const c=await countP;
      const again=await againP;
      if(neonRows(again)[0]){const cur2=neonItem(again);
        if(!cur2){await this.sql("UPDATE glimmer_items SET data=$2 WHERE dedupe_key=$1",[item.dedupeKey,JSON.stringify(item)]);
          return{duplicate:true,updated:true,item,total:neonTotal(c)}}
        const upd2=mergeDuplicate(cur2,item);
        if(upd2)await this.sql("UPDATE glimmer_items SET data=$2 WHERE dedupe_key=$1",[item.dedupeKey,JSON.stringify(cur2)]);
        return{duplicate:true,updated:upd2,item:cur2,total:neonTotal(c)}}
      return{duplicate:true,updated:false,item,total:neonTotal(c)}}
    const startSql=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
    const countP=startSql(()=>this.sql("SELECT count(*)::int AS n FROM glimmer_items"));
    const delP=startSql(()=>this.sql("DELETE FROM glimmer_deleted WHERE dedupe_key=$1",[item.dedupeKey]));
    countP.catch(()=>{});delP.catch(()=>{});
    const c=await countP;
    await delP;
    return{duplicate:false,item,total:neonTotal(c)}})}
  async patch(id,p){await this.init();return this.withItemLock(async()=>{const r=await this.sql("SELECT data FROM glimmer_items WHERE id=$1",[id]);
    const it=neonItem(r);if(!it)return null;
    const pp=p&&typeof p==="object"&&!Array.isArray(p)?p:{};
    it.editedFields=[...new Set([...editedFieldsOf(it),...Object.keys(pp)])];
    Object.assign(it,pp,{userEdited:true,updatedAt:new Date().toISOString()});
    const upd=await this.sql("UPDATE glimmer_items SET data=$2 WHERE id=$1 RETURNING id",[id,JSON.stringify(it)]);
    if(!neonRows(upd)[0])return null;
    return it})}
  async remove(id,onDeleted){await this.init();return this.withItemLock(async()=>{const r=await this.sql("DELETE FROM glimmer_items WHERE id=$1 RETURNING data,dedupe_key",[id]);
    const row=neonRows(r)[0];if(!row)return null;
    if(typeof onDeleted==="function")try{onDeleted()}catch(_e){}
    const it=neonItem(r);let key="";try{key=row&&typeof row==="object"&&typeof row.dedupe_key==="string"&&row.dedupe_key?row.dedupe_key:(it?it.dedupeKey:"")}catch(_e){key=it?it.dedupeKey:""}
    if(key)await this.sql("INSERT INTO glimmer_deleted(dedupe_key) VALUES($1) ON CONFLICT(dedupe_key) DO NOTHING",[key]);
    return it||{id,dedupeKey:key}})}}
if(!DB_URL&&(process.env.RENDER||process.env.RENDER_SERVICE_ID||process.env.RENDER_EXTERNAL_URL||process.env.REQUIRE_DB==="1"||process.env.REQUIRE_DB==="true")){console.error("[glimmer-erp] 云端必须配置 DATABASE_URL，拒绝以临时文件存储启动（防休眠丢数据）");process.exit(1)}
const store=DB_URL?new NeonStore(DB_URL):new FileStore();
const storageMode=DB_URL?"neon-postgres":"file";

/* ---------- HTTP ---------- */
function safeProp(obj,key){try{return obj&&typeof obj==="object"?obj[key]:undefined}catch(_e){return undefined}}
function clientIpForRateLimit(req,trustProxy){
  const sock=safeProp(req,"socket");
  const rawRemote=safeProp(sock,"remoteAddress");
  const remote=typeof rawRemote==="string"?rawRemote.trim():"";
  if(!trustProxy)return remote;
  const headers=safeProp(req,"headers");
  const rawXff=safeProp(headers,"x-forwarded-for");
  const xff=typeof rawXff==="string"?rawXff:(Array.isArray(rawXff)?rawXff.join(","):"");
  if(!xff)return remote;
  const parts=xff.split(",").map(s=>s.trim()).filter(Boolean);
  if(!parts.length)return remote;
  const last=parts[parts.length-1];
  if(last.length>=1&&last.length<=64&&/^[0-9A-Fa-f:.]+$/.test(last)&&/\d/.test(last))return last;
  return remote;
}
function trustProxyEnabled(env){
  const tp=safeProp(env,"TRUST_PROXY");
  if(tp==="1"||tp==="true")return true;
  if(tp==="0"||tp==="false")return false;
  for(const k of ["RENDER","RENDER_EXTERNAL_URL","RENDER_SERVICE_ID"]){
    const v=safeProp(env,k);
    if(typeof v==="string"&&v.length>0)return true;
  }
  return false;
}
function createFailLimiter(opts){
  const posInt=(v,d)=>Number.isSafeInteger(v)&&v>0?v:d;
  const maxFails=posInt(safeProp(opts,"maxFails"),30);
  const windowMs=posInt(safeProp(opts,"windowMs"),600000);
  const maxKeys=posInt(safeProp(opts,"maxKeys"),10000);
  const map=new Map();
  const normKey=ip=>typeof ip==="string"?ip.trim().slice(0,128):"";
  const normNow=nowMs=>Number.isFinite(nowMs)?nowMs:Date.now();
  const prune=(arr,now)=>arr.filter(t=>now-t<windowMs);
  function rateLimited(ip,nowMs){
    const k=normKey(ip),now=normNow(nowMs);
    const cur=map.get(k);
    if(!cur)return false;
    const kept=prune(cur,now);
    if(!kept.length){map.delete(k);return false}
    if(kept.length!==cur.length)map.set(k,kept);
    return kept.length>=maxFails;
  }
  function noteFail(ip,nowMs){
    const k=normKey(ip),now=normNow(nowMs);
    const cur=map.get(k);
    if(cur){
      const kept=prune(cur,now);
      if(kept.length<maxFails)kept.push(now);
      map.delete(k);
      map.set(k,kept);
      return;
    }
    if(map.size>=maxKeys){
      for(const [ek,earr] of map.entries()){
        const ekept=prune(earr,now);
        if(!ekept.length)map.delete(ek);
        else if(ekept.length!==earr.length)map.set(ek,ekept);
      }
      while(map.size>=maxKeys){
        const oldest=map.keys().next().value;
        map.delete(oldest);
      }
    }
    map.set(k,[now]);
  }
  function retryAfterSeconds(ip,nowMs){
    const k=normKey(ip),now=normNow(nowMs);
    const cur=map.get(k);
    if(!cur)return 0;
    const kept=prune(cur,now);
    if(!kept.length){map.delete(k);return 0}
    if(kept.length!==cur.length)map.set(k,kept);
    if(kept.length<maxFails)return 0;
    const maxSec=Math.max(1,Math.ceil(windowMs/1000));
    const earliest=Math.min(...kept);
    const sec=Math.ceil((earliest+windowMs-now)/1000);
    return Math.min(maxSec,Math.max(1,sec));
  }
  return{rateLimited,noteFail,retryAfterSeconds,size:()=>map.size};
}
const failLimiter=createFailLimiter();
function rateLimited(ip){return failLimiter.rateLimited(ip)}
function noteFail(ip){return failLimiter.noteFail(ip)}
const API_JSON_GZIP_MIN_BYTES=8192;
function encodeApiJsonBody(bodyString,acceptGzip){
  const buf=Buffer.isBuffer(bodyString)?bodyString:Buffer.from(String(bodyString),"utf8");
  if(acceptGzip&&buf.length>=API_JSON_GZIP_MIN_BYTES){
    try{const gz=zlib.gzipSync(buf,{level:6});if(gz.length<buf.length)return{body:gz,gzipped:true}}catch(_e){}
  }
  return{body:buf,gzipped:false};
}
const PERMISSIONS_POLICY="camera=(), microphone=(), geolocation=(), payment=(), usb=(), bluetooth=(), serial=(), hid=(), midi=(), display-capture=(), screen-wake-lock=(), accelerometer=(), gyroscope=(), magnetometer=()";
const CROSS_ORIGIN_OPENER_POLICY="same-origin",CROSS_ORIGIN_RESOURCE_POLICY="same-origin";
const STRICT_TRANSPORT_SECURITY="max-age=31536000";
const ORIGIN_AGENT_CLUSTER="?1",X_DNS_PREFETCH_CONTROL="off",X_DOWNLOAD_OPTIONS="noopen",X_PERMITTED_CROSS_DOMAIN_POLICIES="none";
const LOGIN_THEME_COLOR_LIGHT="#fbfbfd",LOGIN_THEME_COLOR_DARK="#000000";
function isSecureRequest(req){
  try{
    if(!req||typeof req!=="object")return false;
    const h=req.headers;
    if(h&&typeof h==="object"){
      const raw=h["x-forwarded-proto"];
      if(typeof raw==="string"){
        const first=raw.split(",")[0].trim().toLowerCase();
        if(first==="https")return true;
      }
    }
    return Boolean(req.socket&&req.socket.encrypted===true);
  }catch(_e){return false}
}
function send(res,code,obj,extraHeaders){
  const b=JSON.stringify(obj);
  let acceptGzip=false;try{acceptGzip=Boolean(res&&res._glimmerAcceptGzip)}catch(_e){}
  let isSecure=false;try{isSecure=Boolean(res&&res._glimmerSecure)}catch(_e){}
  const{body,gzipped}=encodeApiJsonBody(b,acceptGzip);
  const headers={"Content-Type":"application/json; charset=utf-8","Content-Length":body.length,"Cache-Control":"no-store","Vary":"Accept-Encoding","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; sandbox","Permissions-Policy":PERMISSIONS_POLICY,"Cross-Origin-Opener-Policy":CROSS_ORIGIN_OPENER_POLICY,"Cross-Origin-Resource-Policy":CROSS_ORIGIN_RESOURCE_POLICY,"Origin-Agent-Cluster":ORIGIN_AGENT_CLUSTER,"X-DNS-Prefetch-Control":X_DNS_PREFETCH_CONTROL,"X-Download-Options":X_DOWNLOAD_OPTIONS,"X-Permitted-Cross-Domain-Policies":X_PERMITTED_CROSS_DOMAIN_POLICIES,...(gzipped?{"Content-Encoding":"gzip"}:{}),...(isSecure?{"Strict-Transport-Security":STRICT_TRANSPORT_SECURITY}:{})};
  if(extraHeaders&&typeof extraHeaders==="object"){
    const raw=safeProp(extraHeaders,"Retry-After");
    if(raw!==undefined&&raw!==null){
      const s=typeof raw==="number"?(Number.isSafeInteger(raw)?String(raw):""):(typeof raw==="string"?raw.trim():"");
      if(/^\d+$/.test(s)){
        const n=Number(s);
        if(Number.isSafeInteger(n)&&n>=1&&n<=600)headers["Retry-After"]=String(n);
      }
    }
  }
  if(code===429&&!headers["Retry-After"]){
    let ra;try{ra=obj&&typeof obj==="object"&&Object.prototype.hasOwnProperty.call(obj,"retryAfterSeconds")?obj.retryAfterSeconds:undefined}catch(_e){ra=undefined}
    if(typeof ra==="number"&&Number.isSafeInteger(ra)&&ra>=1&&ra<=86400)headers["Retry-After"]=String(ra);
  }
  res.writeHead(code,headers);
  res.end(body);
}
/* 黑盒：未登录/未知路径统一无结构响应，不暴露接口存在与否、字段与数据 */
function deny(res,code){return send(res,code||404,{ok:false})}
function resolveHealthCacheMs(opts){
  const parseMs=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>=0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>=0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseMs(opts.ttlMs)}catch(_e){raw=null}
  if(raw===null){try{raw=parseMs(process.env.GLIMMER_HEALTH_CACHE_MS)}catch(_e){raw=null}}
  if(raw===null)return 5000;
  return Math.min(30000,Math.max(0,Math.round(raw)));
}
function createHealthChecker(checkFn,opts){
  let hasCache=false,cachedOk=false,cachedAt=0,inflight=null;
  const readNow=()=>{
    try{
      if(opts&&typeof opts.now==="function"){
        const n=opts.now();
        if(typeof n==="number"&&Number.isFinite(n))return n;
      }
    }catch(_e){}
    return Date.now();
  };
  return async function checkHealth(){
    if(typeof checkFn!=="function")return false;
    const ttlMs=resolveHealthCacheMs(opts);
    const now=readNow();
    if(hasCache&&ttlMs>0&&(now-cachedAt)<ttlMs)return cachedOk;
    if(inflight)return inflight;
    inflight=(async()=>{
      let ok=false;
      try{await checkFn();ok=true}catch(_e){ok=false}
      cachedOk=ok;
      cachedAt=readNow();
      hasCache=true;
      return ok;
    })().finally(()=>{inflight=null});
    return inflight;
  };
}
const healthChecker=createHealthChecker(()=>store.getAuth());
function resolveBodyTimeoutMs(opts){
  const parseMs=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseMs(opts.timeoutMs)}catch(_e){raw=null}
  if(raw===null){try{raw=parseMs(process.env.GLIMMER_BODY_TIMEOUT_MS)}catch(_e){raw=null}}
  if(raw===null)return 15000;
  return Math.min(60000,Math.max(50,Math.round(raw)));
}
function readBody(req,opts){
  return new Promise((resolve,reject)=>{
    let settled=false,n=0,timer=null;
    const c=[];
    const safeResume=()=>{try{if(req&&typeof req.resume==="function")req.resume()}catch(_e){}};
    const off=(ev,fn)=>{try{if(req&&typeof req.off==="function")req.off(ev,fn);else if(req&&typeof req.removeListener==="function")req.removeListener(ev,fn)}catch(_e){}};
    const cleanup=()=>{
      if(timer){clearTimeout(timer);timer=null}
      off("data",onData);off("end",onEnd);off("error",onErr);off("aborted",onAbort);off("close",onAbort);
    };
    const fail=(err,resume)=>{
      if(settled)return;
      settled=true;
      cleanup();
      if(resume)safeResume();
      reject(err);
    };
    const ok=val=>{
      if(settled)return;
      settled=true;
      cleanup();
      resolve(val);
    };
    let declared=null;
    try{
      const h=req&&req.headers;
      if(h&&typeof h==="object"){
        let cl=h["content-length"];
        if(Array.isArray(cl))cl=cl[0];
        if(typeof cl==="number"&&Number.isFinite(cl)&&cl>=0)declared=cl;
        else if(typeof cl==="string"&&/^\s*\d+\s*$/.test(cl))declared=Number(cl.trim());
      }
    }catch(_e){declared=null}
    if(declared!==null&&declared>MAX_BODY){
      settled=true;
      safeResume();
      const e=new Error("too_large");e.code=413;
      reject(e);
      return;
    }
    const timeoutMs=resolveBodyTimeoutMs(opts);
    const onData=d=>{
      if(settled)return;
      n+=d.length;
      if(n>MAX_BODY){const e=new Error("too_large");e.code=413;fail(e,true)}
      else c.push(d);
    };
    const onEnd=()=>{
      if(settled)return;
      try{ok(JSON.parse(Buffer.concat(c).toString("utf8")||"{}"))}
      catch(_e){const e=new Error("bad");e.code=400;fail(e,false)}
    };
    const onErr=err=>fail(err,true);
    const onAbort=()=>{const e=new Error("aborted");e.code=400;fail(e,true)};
    req.on("data",onData);
    req.on("end",onEnd);
    req.on("error",onErr);
    req.on("aborted",onAbort);
    req.on("close",onAbort);
    timer=setTimeout(()=>{const e=new Error("body_timeout");e.code=408;fail(e,true)},timeoutMs);
    if(timer&&typeof timer.unref==="function")timer.unref();
  });
}
function bearer(req){const a=req.headers.authorization||"";const m=String(a).match(/^Bearer\s+(.+)$/i);return m?m[1].trim():""}
function cookieVal(req,name){const c=String(req.headers.cookie||"");for(const part of c.split(";")){const i=part.indexOf("=");if(i>0&&part.slice(0,i).trim()===name){try{return decodeURIComponent(part.slice(i+1).trim())}catch(_e){return part.slice(i+1).trim()}}}return""}
const SESSION_TOKEN_RE=/^[0-9a-f]{64}$/;
function isValidSessionTokenShape(t){return typeof t==="string"&&SESSION_TOKEN_RE.test(t)}
function presentedSessionTokens(req){
  const headers=(req&&req.headers&&typeof req.headers==="object")?req.headers:{};
  const seen=new Set(),out=[];
  const add=v=>{if(!isValidSessionTokenShape(v)||seen.has(v))return;seen.add(v);out.push(v)};
  const a=headers.authorization||"";
  const m=typeof a==="string"?a.match(/^Bearer\s+(.+)$/i):null;
  if(m&&out.length<20)add(m[1].trim());
  const c=typeof headers.cookie==="string"?headers.cookie:"";
  for(const part of c.split(";")){
    if(out.length>=20)break;
    const i=part.indexOf("=");
    if(i>0&&part.slice(0,i).trim()==="glimmer_session"){
      const raw=part.slice(i+1).trim();
      let val=raw;
      try{val=decodeURIComponent(raw)}catch(_e){}
      add(val);
    }
  }
  return out;
}
const SESSION_MS=180*24*3600*1000;
const SESSION_MAX_PER_USER=20,SESSION_MAX_TOTAL=1000;
function capSessionsMap(map,protectKey){
  if(!map||typeof map!=="object"||Array.isArray(map))return{};
  const entries=Object.entries(map),kept=new Set(),userCounts=new Map();
  let total=0;
  if(typeof protectKey==="string"&&Object.prototype.hasOwnProperty.call(map,protectKey)){
    const pv=map[protectKey],pu=pv&&pv.username;
    kept.add(protectKey);userCounts.set(pu,1);total=1}
  const ranked=entries.map(([k,v],idx)=>({k,v,idx,exp:v&&Number.isFinite(v.exp)?v.exp:-Infinity}))
    .sort((a,b)=>(b.exp-a.exp)||(b.idx-a.idx));
  for(const item of ranked){
    if(total>=SESSION_MAX_TOTAL)break;
    if(kept.has(item.k))continue;
    const u=item.v&&item.v.username,cnt=userCounts.get(u)||0;
    if(cnt>=SESSION_MAX_PER_USER)continue;
    kept.add(item.k);userCounts.set(u,cnt+1);total++}
  const res={};
  for(const[k,v]of entries){if(kept.has(k))res[k]=v}
  return res}
async function issueSession(username,role){
  if(!username||cleanInviteEmail(username)!==username)throw new Error("invalid_session_username");
  return withAuthLock(async()=>{
    const token=crypto.randomBytes(32).toString("hex");const now=Date.now(),sessions=cleanSessionsContainer(await store.getSessions(),now);
    const tokenHash=sha(token);sessions[tokenHash]={username,role:role==="superadmin"?"superadmin":"user",exp:now+SESSION_MS};
    await store.putSessions(capSessionsMap(sessions,tokenHash));
    return{token,expiresAt:new Date(now+SESSION_MS).toISOString()};
  });
}
function cleanAuthSession_raw(sess,acct,nowMs=Date.now()){
  if(!sess||typeof sess!=="object"||Array.isArray(sess)||!acct||typeof acct!=="object"||Array.isArray(acct))return null;
  const username=sess.username;if(!username||cleanInviteEmail(username)!==username||acct.username!==username)return null;
  const exp=sess.exp;if(!Number.isSafeInteger(exp)||exp<=nowMs||exp>nowMs+SESSION_MS+300000)return null;
  let email=username;if(acct.email!==undefined&&acct.email!==null&&acct.email!==""){if(cleanInviteEmail(acct.email)!==username)return null;email=username}
  return{username,email,role:acct.role==="superadmin"?"superadmin":"user"}}
const AUTH_INFO_TTL_MS=5000;
let authInfoCacheGen=0;
let authInfoSessionsCache=null;
let authInfoSessionsInflight=null;
let authInfoAuthCache=null;
let authInfoAuthInflight=null;
function invalidateAuthInfoCache(){
  try{
    authInfoCacheGen++;
    authInfoSessionsCache=null;
    authInfoSessionsInflight=null;
    authInfoAuthCache=null;
    authInfoAuthInflight=null;
  }catch(_e){}
}
async function getAuthInfoSessions(){
  const now=Date.now();
  if(authInfoSessionsCache&&now<authInfoSessionsCache.expiresAt)return authInfoSessionsCache.value;
  if(authInfoSessionsInflight)return authInfoSessionsInflight;
  const gen=authInfoCacheGen;
  const p=(async()=>{
    const value=cleanSessionsContainer(await store.getSessions());
    if(gen===authInfoCacheGen)authInfoSessionsCache={value,expiresAt:Date.now()+AUTH_INFO_TTL_MS};
    return value;
  })();
  authInfoSessionsInflight=p;
  try{return await p}finally{if(authInfoSessionsInflight===p)authInfoSessionsInflight=null}
}
async function getAuthInfoAuth(){
  const now=Date.now();
  if(authInfoAuthCache&&now<authInfoAuthCache.expiresAt)return authInfoAuthCache.value;
  if(authInfoAuthInflight)return authInfoAuthInflight;
  const gen=authInfoCacheGen;
  const p=(async()=>{
    const value=cleanAuthContainer(await store.getAuth());
    if(gen===authInfoCacheGen)authInfoAuthCache={value,expiresAt:Date.now()+AUTH_INFO_TTL_MS};
    return value;
  })();
  authInfoAuthInflight=p;
  try{return await p}finally{if(authInfoAuthInflight===p)authInfoAuthInflight=null}
}
async function authInfo(req){const bt=bearer(req),ct=cookieVal(req,"glimmer_session");const t=bt||ct;if(!isValidSessionTokenShape(t))return null;
  const sessionsP=getAuthInfoSessions().catch(()=>null);
  const authP=getAuthInfoAuth().catch(()=>null);
  const [sessions,auth]=await Promise.all([sessionsP,authP]);
  if(!sessions||!auth)return null;
  const sess=sessions[sha(t)],now=Date.now();
  if(!cleanAuthSession(sess,{username:sess&&sess.username},now))return null;
  const acct=auth.accounts[sess.username];if(!isValidAccount(acct,sess.username))return null;
  const clean=cleanAuthSession(sess,acct,now);if(!clean)return null;
  return{username:clean.username,email:clean.email,role:clean.role,via:bt?"bearer":"cookie",token:t}}
async function authed(req){return Boolean(await authInfo(req))}
function hashPassword(pw){const salt=crypto.randomBytes(16).toString("hex");
  return{salt,hash:crypto.scryptSync(pw,salt,64).toString("hex")}}
function hashPasswordAsync(pw){const salt=crypto.randomBytes(16).toString("hex");
  return new Promise((resolve,reject)=>crypto.scrypt(pw,salt,64,(err,h)=>err?reject(err):resolve({salt,hash:h.toString("hex")})))}
const EMAIL_RE=/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
function verifyRegCode(code){if(!REG_CODE||typeof code!=="string"||!code)return false;
  return crypto.timingSafeEqual(Buffer.from(sha(code),"hex"),Buffer.from(sha(REG_CODE),"hex"))}
const canonCode=c=>String(c||"").toUpperCase().replace(/[^A-Z0-9]/g,"");
function newInviteCode(){const alphabet="ABCDEFGHJKMNPQRSTUVWXYZ23456789";const bytes=crypto.randomBytes(12);
  let raw="";for(const b of bytes)raw+=alphabet[b%alphabet.length];
  return"GLM-"+raw.slice(0,4)+"-"+raw.slice(4,8)+"-"+raw.slice(8,12)}
let authQueue=Promise.resolve();
function withAuthLock(fn){const run=authQueue.then(fn,fn);authQueue=run.catch(()=>{});return run}
function publicAccount_raw(a){
  /* 逐字段单读容错（2026-12-23）：单字段不可读不丢合法字段；email 不可读/非法才读
     username 回落，role 不可读回 user 不冒充 superadmin，createdAt 不可读回 null。 */
  const src=a&&typeof a==="object"?a:{};
  const emailRaw=safeGet(src,"email");
  let email=emailRaw===UNREADABLE?null:cleanInviteEmail(emailRaw);
  if(!email){const userRaw=safeGet(src,"username");email=userRaw===UNREADABLE?null:cleanInviteEmail(userRaw)}
  const roleRaw=safeGet(src,"role");
  const createdRaw=safeGet(src,"createdAt");
  return{email,role:roleRaw==="superadmin"?"superadmin":"user",
    createdAt:createdRaw===UNREADABLE?null:(strictOrigUpdatedAt(createdRaw)||null)}}
function cleanInviteEmail(v){if(typeof v!=="string")return null;const s=v.trim().toLowerCase();return s&&s.length<=254&&EMAIL_RE.test(s)?s:null}
function cleanInviteId(v){if(typeof v!=="string")return null;const s=v.trim();return/^[A-Za-z0-9_-]{1,80}$/.test(s)?s:null}
function publicInvite_raw(c){
  /* 逐字段单读快照（2026-12-23）：单字段不可读不整件回 null、不丢合法字段；不可读按
     脏 truthy 存在性 fail-closed（revokedAt 不可读→revoked、usedBy 不可读→used，防码
     复活），expiresAt 不可读按缺失→expired；status 与回显字段同源快照不矛盾。 */
  let cIsArr;try{cIsArr=Array.isArray(c)}catch(_e){return null}
  if(!c||typeof c!=="object"||cIsArr)return null;
  const snap={};
  for(const k of["id","createdAt","expiresAt","usedBy","usedAt","revokedAt"]){
    const v=safeGet(c,k);
    snap[k]=v===UNREADABLE?((k==="revokedAt"||k==="usedBy"||k==="usedAt")?true:undefined):v;
  }
  c=snap;
  const now=Date.now(),expClean=strictOrigUpdatedAt(c&&c.expiresAt,FUTURE_DATE_MAX_MS),exp=expClean?Date.parse(expClean):NaN;
  return{id:cleanInviteId(c&&c.id),createdAt:strictOrigUpdatedAt(c.createdAt)||null,expiresAt:expClean||null,usedBy:cleanInviteEmail(c&&c.usedBy),usedAt:strictOrigUpdatedAt(c.usedAt)||null,
  revokedAt:strictOrigUpdatedAt(c.revokedAt)||null,status:c.revokedAt?"revoked":(c.usedBy||c.usedAt)?"used":!(exp>now)?"expired":"active"}}
function cleanSessionsContainer_raw(raw,nowMs=Date.now()){
  if(!raw||typeof raw!=="object"||Array.isArray(raw))return{};
  const out={};let keys;try{keys=Object.keys(raw)}catch(_e){return{}}
  for(const k of keys){if(!/^[0-9a-f]{64}$/.test(k))continue;
    try{const v=raw[k],c=cleanAuthSession(v,{username:v&&v.username},nowMs);
      if(c)out[k]={username:c.username,role:v.role==="superadmin"?"superadmin":"user",exp:v.exp}}catch(_e){}}
  return capSessionsMap(out)}
function cleanAuthContainer_raw(raw){
  const plain=v=>{if(!v||typeof v!=="object"||Array.isArray(v))return false;
    const p=Object.getPrototypeOf(v);return p===Object.prototype||p===null};
  const get=(o,k)=>{try{return o[k]}catch(_e){return undefined}};
  const has=(o,k)=>{try{return Object.prototype.hasOwnProperty.call(o,k)}catch(_e){return false}};
  if(!plain(raw))return{accounts:{},inviteCodes:{}};
  const srcA=get(raw,"accounts"),srcI=get(raw,"inviteCodes"),accounts={},inviteCodes={};
  if(plain(srcA))for(const k of Object.keys(srcA)){
    if(cleanInviteEmail(k)!==k)continue;
    const a=get(srcA,k);if(!plain(a)){accounts[k]=null;continue}
    const email=get(a,"email"),out={username:get(a,"username")===k?k:"invalid",
      email:email===undefined||email===null||email===""?email:(cleanInviteEmail(email)===k?k:"invalid"),
      role:get(a,"role")==="superadmin"?"superadmin":"user",
      salt:typeof get(a,"salt")==="string"&&/^[0-9a-f]{32}$/.test(get(a,"salt"))?get(a,"salt"):"invalid",
      hash:typeof get(a,"hash")==="string"&&/^[0-9a-f]{128}$/.test(get(a,"hash"))?get(a,"hash"):"invalid"};
    const createdAt=strictOrigUpdatedAt(get(a,"createdAt"));if(createdAt)out.createdAt=createdAt;
    accounts[k]=out}
  const seenHashes=new Set();
  if(plain(srcI))for(const k of Object.keys(srcI)){
    if(cleanInviteId(k)!==k||k==="__proto__"||k==="constructor"||k==="prototype")continue;
    const c=get(srcI,k);if(!plain(c)){inviteCodes[k]=null;continue}
    const out={id:k};
    if(typeof get(c,"hash")==="string"&&/^[0-9a-f]{64}$/.test(get(c,"hash")))out.hash=get(c,"hash");
    if(has(c,"createdAt"))out.createdAt=strictOrigUpdatedAt(get(c,"createdAt"))||null;
    if(has(c,"expiresAt"))out.expiresAt=strictOrigUpdatedAt(get(c,"expiresAt"),FUTURE_DATE_MAX_MS)||null;
    if(has(c,"usedBy")){const v=get(c,"usedBy");out.usedBy=cleanInviteEmail(v)||(v?"invalid":null)}
    if(has(c,"usedAt")){const v=get(c,"usedAt");out.usedAt=strictOrigUpdatedAt(v)||null;if(v&&!out.usedBy)out.usedBy="invalid"}
    if(has(c,"revokedAt")){const v=get(c,"revokedAt");out.revokedAt=strictOrigUpdatedAt(v)||(v?"invalid":null)}
    if(has(c,"createdBy"))out.createdBy=cleanInviteEmail(get(c,"createdBy"));
    if(out.hash){if(seenHashes.has(out.hash)){if(!out.usedBy&&!out.revokedAt)out.revokedAt="invalid"}else seenHashes.add(out.hash)}
    inviteCodes[k]=out}
  return{accounts,inviteCodes}}
function isValidDedupeKey(k){
  return typeof k==="string"&&k.length>0&&k.length<=4096&&k.trim()===k&&!/[\u0000-\u001f\u007f]/.test(k)}
function cleanItemsContainer_raw(raw){
  if(!Array.isArray(raw))return[];
  const out=[],seenIds=new Set(),seenKeys=new Set(),len=raw.length;
  for(let i=0;i<len;i++){try{const it=raw[i];
    if(!it||typeof it!=="object"||Array.isArray(it))continue;
    const proto=Object.getPrototypeOf(it);if(proto!==Object.prototype&&proto!==null)continue;
    const id=it.id,dk=it.dedupeKey;
    if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,80}$/.test(id))continue;
    if(!isValidDedupeKey(dk)||seenIds.has(id)||seenKeys.has(dk))continue;
    seenIds.add(id);seenKeys.add(dk);out.push(it)}catch(_e){}}
  return out}
function cleanDeletedKeysContainer_raw(raw){
  if(!Array.isArray(raw))return[];
  const out=[],seen=new Set(),len=raw.length;
  for(let i=0;i<len;i++){try{const k=raw[i];
    if(isValidDedupeKey(k)&&!seen.has(k)){seen.add(k);out.push(k)}}catch(_e){}}
  return out}
function isValidAccount(acct,key){
  let acctIsArr;try{acctIsArr=Array.isArray(acct)}catch(_e){return false}
  if(!acct||typeof acct!=="object"||acctIsArr)return false;
  if(typeof key!=="string"||!key||cleanInviteEmail(key)!==key)return false;
  let username,email,salt,hash;
  try{username=acct.username}catch(_e){return false}
  if(username!==key)return false;
  try{email=acct.email}catch(_e){return false}
  if(email!==undefined&&email!==null&&email!==""&&cleanInviteEmail(email)!==key)return false;
  try{salt=acct.salt}catch(_e){return false}
  if(typeof salt!=="string"||!/^[0-9a-f]{32}$/.test(salt))return false;
  try{hash=acct.hash}catch(_e){return false}
  return typeof hash==="string"&&/^[0-9a-f]{128}$/.test(hash)}
function verifyPassword(pw,acct){
  if(typeof pw!=="string")return false;
  let valid=false,salt="",hash="";
  try{
    if(acct&&typeof acct==="object"&&!Array.isArray(acct)){
      const s=acct.salt,h=acct.hash;
      if(typeof s==="string"&&/^[0-9a-f]{32}$/.test(s)&&typeof h==="string"&&/^[0-9a-f]{128}$/.test(h)){
        valid=true;salt=s;hash=h;
      }
    }
  }catch(_e){valid=false}
  const useSalt=valid?salt:"00000000000000000000000000000000";
  const useHash=valid?hash:"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
  try{const h=crypto.scryptSync(pw,useSalt,64);
    const eq=crypto.timingSafeEqual(h,Buffer.from(useHash,"hex"));
    return valid&&eq}catch(_e){return false}}
async function verifyPasswordAsync(pw,acct){
  if(typeof pw!=="string")return false;
  let valid=false,salt="",hash="";
  try{
    if(acct&&typeof acct==="object"&&!Array.isArray(acct)){
      const s=acct.salt,h=acct.hash;
      if(typeof s==="string"&&/^[0-9a-f]{32}$/.test(s)&&typeof h==="string"&&/^[0-9a-f]{128}$/.test(h)){
        valid=true;salt=s;hash=h;
      }
    }
  }catch(_e){valid=false}
  const useSalt=valid?salt:"00000000000000000000000000000000";
  const useHash=valid?hash:"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
  return new Promise(resolve=>{
    crypto.scrypt(pw,useSalt,64,(err,h)=>{
      if(err)return resolve(false);
      try{resolve(valid&&crypto.timingSafeEqual(h,Buffer.from(useHash,"hex")))}catch(_e){resolve(false)}
    });
  })}
function sessionCookie(req,token,maxAge){let secure=isSecureRequest(req);if(!secure){try{const origin=req&&typeof req==="object"&&req.headers&&typeof req.headers==="object"?req.headers.origin:null;if(typeof origin==="string"&&/^https:/i.test(origin))secure=true}catch(_e){}}
  return"glimmer_session="+encodeURIComponent(token)+"; HttpOnly; SameSite=Lax; Path=/; Max-Age="+maxAge+(secure?"; Secure":"")}
const HTML=fs.readFileSync(path.join(__dirname,"workbench.html"),"utf8");
const HTML_BUF=Buffer.from(HTML,"utf8");
let HTML_GZIP=null;try{HTML_GZIP=zlib.gzipSync(HTML_BUF,{level:6})}catch(_e){HTML_GZIP=null}
const FAVICON_LIGHT="<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#FAF6EF\"/><g transform=\"translate(-11.2,-11.2) scale(2.7)\"><defs><linearGradient id=\"sL\" x1=\"4\" y1=\"6\" x2=\"18\" y2=\"26\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0%\" stop-color=\"#92400E\"/><stop offset=\"100%\" stop-color=\"#D97706\"/></linearGradient><linearGradient id=\"gL\" x1=\"12\" y1=\"6\" x2=\"28\" y2=\"26\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0%\" stop-color=\"#F59E0B\" stop-opacity=\"0.9\"/><stop offset=\"100%\" stop-color=\"#FBBF24\" stop-opacity=\"0.45\"/></linearGradient></defs><path d=\"M5 8.5C5 7.1 6.1 6 7.5 6H14.5L19.5 26H11.5C10.3 26 9.3 25.2 9.1 24L5 8.5Z\" fill=\"url(#sL)\"/><path d=\"M13.5 10.5C13.8 9.1 15 8 16.4 8H24.5C25.9 8 27 9.1 27 10.5L22.5 24C22.2 25.2 21.1 26 19.9 26H11.5L13.5 10.5Z\" fill=\"url(#gL)\"/><path d=\"M14.5 6L19.5 26\" stroke=\"#FFFFFF\" stroke-width=\"1.2\" stroke-opacity=\"0.8\"/></g></svg>";
const FAVICON_DARK="<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\"><rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#16130F\"/><g transform=\"translate(-11.2,-11.2) scale(2.7)\"><defs><linearGradient id=\"sD\" x1=\"4\" y1=\"6\" x2=\"18\" y2=\"26\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0%\" stop-color=\"#D97706\"/><stop offset=\"100%\" stop-color=\"#F59E0B\"/></linearGradient><linearGradient id=\"gD\" x1=\"12\" y1=\"6\" x2=\"28\" y2=\"26\" gradientUnits=\"userSpaceOnUse\"><stop offset=\"0%\" stop-color=\"#FBBF24\" stop-opacity=\"0.9\"/><stop offset=\"100%\" stop-color=\"#FDE68A\" stop-opacity=\"0.45\"/></linearGradient></defs><path d=\"M5 8.5C5 7.1 6.1 6 7.5 6H14.5L19.5 26H11.5C10.3 26 9.3 25.2 9.1 24L5 8.5Z\" fill=\"url(#sD)\"/><path d=\"M13.5 10.5C13.8 9.1 15 8 16.4 8H24.5C25.9 8 27 9.1 27 10.5L22.5 24C22.2 25.2 21.1 26 19.9 26H11.5L13.5 10.5Z\" fill=\"url(#gD)\"/><path d=\"M14.5 6L19.5 26\" stroke=\"#FFFBEB\" stroke-width=\"1.2\" stroke-opacity=\"0.8\"/></g></svg>";
const TOUCH_ICON_PNG=Buffer.from("iVBORw0KGgoAAAANSUhEUgAAALQAAAC0CAYAAAA9zQYyAAAEaElEQVR4nO3csYpkRRiG4erFXXAQdMFwwcCLMDb1CowEMTHxakzMTPcKTI29CAPBUFgFGWEHWQOZpbfndE+fPnW6Tn31POEEPRW8+0/9NcPuyka8vn31pvUZuNyzm+e71mcopZRmhxBwtlaBX/WbinhM14x79W8kYvatHfdqHy5kTlkr7OofKmTmqB32k5ofJmbmqt1MlX8dQqaGGtN68YQWM7XUaGlR0GKmtqVNXTTihcw1XHIFmT2hxcy1XNLarKDFzLXNbe7soMVMK3Paq/oODa2dFbTpTGvnNvho0GJmK85p8WTQYmZrHmvSHZooR4M2ndmqU21OBi1mtu5Yo64cRHkQtOlML6ZaNaGJ8k7QpjO9OWzWhCaKoInyNmjXDXq1364JTRRBE+VJKa4b9O++YROaKIImiqCJsnN/Jsl7rQ9wiR+++KT1ESZ99/Nfvxx+7e6fPz9rcZZRuXIQRdBE6TLob3/6rfURJn3/+YcPrhdP3//owTWE9XQZNBwjaKIImiiCJoqgidJt0F46mNLlbwp7dPfyxa+tz3CJp1/+/mnrM8zR7YSGKYImiqAr++arf7u8Wkzp7bpRSudBb3UxvP3xg48Pv3bz9d9/tDjLaLoOGg4JmiiCJoqgK7IQtidoonQftJcO9nUfNOwTNFEEXYmFcBsETZSIoC2G3IsIGu4JmiiCrsBCuB2CJoqgiRITtJcOSgkKGkoR9GIWwm0RNFEETZSooC2GRAUNgl7AQrg9giaKoIkiaKLEBe2lY2xxQV+LhXCbBE0UQRNF0ESJDNpiOK7IoNdmIdwuQRNF0EQRNFEETZTYoNd66Vi6EG7ppSNtISwlOGjGJGiiCJoogiZKdNC1F8NavyHcwmKYuBCWEh404xE0UQRNFEETRdBn8iejfYgP2h/7jyU+aMYiaKIImiiCPoOFsB9DBG0xHMcQQTMOQRNF0EQR9CMshH0RNFGGCdpLxxiGCZoxCJoogj7BQtgfQRNlqKAthvmGCpp8giaKoI+wEPZJ0EQRNFGGC9pLR7bhgiaboCdYCPslaKIImihDBm0xzDVk0OQS9AELYd8ETRRBE0XQRBk2aC8dmYYNeoqFsH+CJoqgiSJoogwdtMUwz9BB77MQZhA0UQRNFEETRdBE2b2+ffWm9SFau3v5YpML4dTLxtQLyL6RF8JSTGjCCJoou1JKce0gwbOb5zsTmiiCJoqgifKklP/vHq0PAkvcN2xCE0XQRHkbtGsHvdpv14QmiqCJ8k7Qrh305rBZE5ooD4I2penFVKsmNFEmgzal2bpjjR6d0KJmq0616cpBlJNBm9JszWNNPjqhRc1WnNPiWVcOUdPauQ26QxPl7KBNaVqZ096sCS1qrm1uc7OvHKLmWi5pbVGc/j8P1rBkaC5aCk1ralva1OJXDlFTS42WqsboCsIlag7Fqu/QpjVz1W5mtQBNa05Za/itPlGFzb61f4pf9Yog7jFd8yra7M4r7myt9qnNLHEC79tWHgT+AwEUjgLdvJTvAAAAAElFTkSuQmCC","base64");
function iconEtagFor(body){try{return'"'+crypto.createHash("sha256").update(body).digest("hex").slice(0,16)+'"'}catch{return""}}
const FAVICON_LIGHT_ETAG=iconEtagFor(FAVICON_LIGHT);
const FAVICON_DARK_ETAG=iconEtagFor(FAVICON_DARK);
const TOUCH_ICON_ETAG=iconEtagFor(TOUCH_ICON_PNG);
const ROBOTS_TXT="User-agent: *\nDisallow: /\n";
const ROBOTS_TXT_ETAG=iconEtagFor(ROBOTS_TXT);
function ifNoneMatchHits(headerVal,etag){
  try{
    if(!etag||typeof headerVal!=="string"||!headerVal||headerVal.length>8192)return false;
    const trimmed=headerVal.trim();
    if(!trimmed)return false;
    if(trimmed==="*")return true;
    const norm=s=>s.startsWith("W/")?s.slice(2).trim():s;
    const target=norm(etag);
    for(const part of trimmed.split(",")){
      const tok=part.trim();
      if(!tok)continue;
      if(tok==="*"||norm(tok)===target)return true;
    }
    return false;
  }catch{return false}
}
const LOGIN_HTML=`<!doctype html>
<html lang="zh-CN">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover, interactive-widget=resizes-content" />
    <meta name="color-scheme" content="light dark" />
    <meta name="theme-color" id="themeColor" content="${LOGIN_THEME_COLOR_LIGHT}" />
    <meta name="robots" content="noindex,nofollow" />
    <meta name="format-detection" content="telephone=no" />
    <meta name="mobile-web-app-capable" content="yes" />
    <meta name="apple-mobile-web-app-capable" content="yes" />
    <meta name="apple-mobile-web-app-title" content="微光Glimmer" />
    <link id="favicon-light" rel="icon" type="image/svg+xml" sizes="any" media="(prefers-color-scheme: light)" href="/favicon-light.svg" />
    <link id="favicon-dark" rel="icon" type="image/svg+xml" sizes="any" media="(prefers-color-scheme: dark)" href="/favicon-dark.svg" /><link rel="icon" href="/favicon.ico" sizes="any" /><link rel="apple-touch-icon" href="/apple-touch-icon.png" />
    <title>微光Glimmer-ERP</title>
    <script>
      // 夜版规则：系统深色，或本地时间 19:00–次日 07:00。首帧前定版，避免闪白。
      (function () {
        var h = new Date().getHours();
        var night = h >= 19 || h < 7;
        var sysDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
        var dark = sysDark || night;
        document.documentElement.dataset.theme = dark ? "dark" : "light";
        var fl = document.getElementById("favicon-light"), fd = document.getElementById("favicon-dark");
        if (fl && fd) { fl.media = dark ? "not all" : "(prefers-color-scheme: light)"; fd.media = dark ? "all" : "(prefers-color-scheme: dark)"; }
        var tc = document.getElementById("themeColor");
        if (tc) tc.content = dark ? "${LOGIN_THEME_COLOR_DARK}" : "${LOGIN_THEME_COLOR_LIGHT}";
      })();
    </script>
    <style>
      * { box-sizing: border-box; margin: 0; padding: 0; }

      :root {
        --ease-out: cubic-bezier(0.23, 1, 0.32, 1);
        --bg: #fbfbfd;
        --ink: #1d1d1f;
        --ink-2: #6e6e73;
        --ink-3: #86868b;
        --field-bg: #ffffff;
        --hairline: #d2d2d7;
        --hairline-strong: #b9b9bf;
        --btn-bg: #1d1d1f;
        --btn-ink: #ffffff;
        --badge-bg: #101012;
        --badge-border: transparent;
        --amber: #d97706;
        --amber-ring: rgba(217, 119, 6, 0.22);
        /* 动态背景色场（Gemini 桌面端式流光）：昼版柔和粉彩 */
        --a-blue: rgba(66, 133, 244, 0.50);
        --a-violet: rgba(155, 114, 203, 0.48);
        --a-rose: rgba(236, 106, 154, 0.42);
        --a-amber: rgba(245, 158, 11, 0.40);
        --a-teal: rgba(52, 199, 186, 0.34);
        --aurora-opacity: 0.85;
        --veil: rgba(251, 251, 253, 0.58);
        --error: #d70015;
        color-scheme: light;
      }
      html[data-theme="dark"] {
        --bg: #000000;
        --ink: #f5f5f7;
        --ink-2: #a1a1a6;
        --ink-3: #86868b;
        --field-bg: #1c1c1e;
        --hairline: #38383a;
        --hairline-strong: #48484a;
        --btn-bg: #f5f5f7;
        --btn-ink: #000000;
        --badge-bg: #1c1c1e;
        --badge-border: rgba(255, 255, 255, 0.14);
        --amber: #f59e0b;
        --amber-ring: rgba(245, 158, 11, 0.28);
        /* 夜版：深空底上的流光，饱和更高、透明度更低 */
        --a-blue: rgba(59, 110, 246, 0.42);
        --a-violet: rgba(139, 92, 246, 0.40);
        --a-rose: rgba(219, 39, 119, 0.30);
        --a-amber: rgba(245, 158, 11, 0.28);
        --a-teal: rgba(20, 184, 166, 0.24);
        --aurora-opacity: 0.9;
        --veil: rgba(0, 0, 0, 0.52);
        --error: #ff6961;
        color-scheme: dark;
      }

      html, body { height: 100%; -webkit-tap-highlight-color: transparent; -webkit-text-size-adjust: 100%; text-size-adjust: 100%; overscroll-behavior: none; }
      html { scrollbar-gutter: stable; }
      button, input, label { touch-action: manipulation; }
      body {
        font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC",
          "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
        background: var(--bg);
        color: var(--ink);
        transition: background-color 600ms var(--ease-out), color 600ms var(--ease-out);
        -webkit-font-smoothing: antialiased;
        -moz-osx-font-smoothing: grayscale;
        text-rendering: optimizeLegibility;
        padding-bottom: max(env(safe-area-inset-bottom, 0px), var(--bottom-padding, 0px));
      }

      /* 动态背景：Gemini 桌面端式流光。几团大色场缓慢漂移、交叠，
         底层一层锥形渐变极慢旋转让色彩持续流动；只动 transform，走 GPU。
         中心覆一层同底色的柔雾，边缘流光、中央安静，表单始终可读。 */
      .aurora {
        position: fixed;
        inset: 0;
        overflow: hidden;
        pointer-events: none;
        opacity: var(--aurora-opacity);
        transition: opacity 600ms var(--ease-out);
      }
      .aurora-inner {
        position: absolute;
        inset: -6%;
        transform: translate3d(var(--px, 0px), var(--py, 0px), 0);
        will-change: transform;
      }
      .aurora-inner::before {
        content: "";
        position: absolute;
        inset: -30%;
        background: conic-gradient(from 210deg at 50% 42%,
          var(--a-blue), var(--a-violet), var(--a-rose),
          var(--a-amber), var(--a-teal), var(--a-blue));
        filter: blur(90px) saturate(1.15);
        opacity: 0.55;
        animation: aurora-spin 70s linear infinite;
        will-change: transform;
      }
      .blob {
        position: absolute;
        border-radius: 50%;
        filter: blur(64px) saturate(1.2);
        transition: background-color 600ms var(--ease-out);
        will-change: transform;
      }
      .b1 {
        width: 58vmax; height: 58vmax; left: -14vmax; top: -22vmax;
        background: radial-gradient(circle at 38% 38%, var(--a-blue), transparent 68%);
        animation: drift-a 24s ease-in-out infinite alternate;
      }
      .b2 {
        width: 52vmax; height: 52vmax; right: -16vmax; top: -14vmax;
        background: radial-gradient(circle at 62% 40%, var(--a-violet), transparent 68%);
        animation: drift-b 28s ease-in-out infinite alternate;
      }
      .b3 {
        width: 48vmax; height: 48vmax; right: -8vmax; bottom: -24vmax;
        background: radial-gradient(circle at 55% 55%, var(--a-rose), transparent 68%);
        animation: drift-c 26s ease-in-out infinite alternate;
      }
      .b4 {
        width: 44vmax; height: 44vmax; left: -10vmax; bottom: -20vmax;
        background: radial-gradient(circle at 45% 55%, var(--a-amber), transparent 68%);
        animation: drift-d 30s ease-in-out infinite alternate;
      }
      .b5 {
        width: 36vmax; height: 36vmax; left: 34%; top: 52%;
        background: radial-gradient(circle at 50% 50%, var(--a-teal), transparent 68%);
        opacity: 0.8;
        animation: drift-e 22s ease-in-out infinite alternate;
      }
      @keyframes aurora-spin { to { transform: rotate(360deg); } }
      @keyframes drift-a {
        from { transform: translate3d(0, 0, 0) scale(1); }
        to   { transform: translate3d(11vmax, 7vmax, 0) scale(1.14); }
      }
      @keyframes drift-b {
        from { transform: translate3d(0, 0, 0) scale(1.1); }
        to   { transform: translate3d(-10vmax, 9vmax, 0) scale(0.94); }
      }
      @keyframes drift-c {
        from { transform: translate3d(0, 0, 0) scale(0.95); }
        to   { transform: translate3d(-9vmax, -8vmax, 0) scale(1.16); }
      }
      @keyframes drift-d {
        from { transform: translate3d(0, 0, 0) scale(1.12); }
        to   { transform: translate3d(10vmax, -7vmax, 0) scale(0.96); }
      }
      @keyframes drift-e {
        from { transform: translate3d(-4vmax, 2vmax, 0) scale(1); }
        to   { transform: translate3d(5vmax, -5vmax, 0) scale(1.22); }
      }
      /* 中央柔雾：压住流光保可读，四周放开 */
      .veil {
        position: fixed;
        inset: 0;
        pointer-events: none;
        background: radial-gradient(ellipse 62% 58% at 50% 46%,
          var(--veil) 0%, transparent 72%);
        transition: background-color 600ms var(--ease-out);
      }

      main {
        position: relative;
        z-index: 1;
        min-height: 100vh; min-height: 100dvh;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        padding: max(48px, env(safe-area-inset-top)) max(24px, env(safe-area-inset-right)) max(48px, env(safe-area-inset-bottom)) max(24px, env(safe-area-inset-left));
      }

      .panel { width: 100%; max-width: 360px; }

      /* 入场：只动 transform / opacity，强 ease-out，逐项错开 */
      .rise { opacity: 0; transform: translateY(10px); animation: rise 560ms var(--ease-out) forwards; }
      .d1 { animation-delay: 50ms; }
      .d2 { animation-delay: 100ms; }
      .d3 { animation-delay: 150ms; }
      .d4 { animation-delay: 200ms; }
      .d5 { animation-delay: 250ms; }
      @keyframes rise { to { opacity: 1; transform: translateY(0); } }

      .head { text-align: center; margin-bottom: 36px; }
      .badge {
        width: 56px; height: 56px;
        margin: 0 auto 20px;
        border-radius: 15px;
        background: var(--badge-bg);
        border: 1px solid var(--badge-border);
        display: grid; place-items: center;
        box-shadow: 0 10px 28px rgba(0, 0, 0, 0.16);
      }
      .badge svg { width: 38px; height: 38px; display: block; }
      h1 {
        font-size: 28px; line-height: 1.2; font-weight: 600;
        letter-spacing: -0.02em;
      }
      .sub { margin-top: 8px; font-size: 14px; line-height: 1.5; color: var(--ink-2); }

      form { display: flex; flex-direction: column; gap: 16px; }
      .field label {
        display: block; font-size: 13px; font-weight: 500;
        color: var(--ink-2); margin-bottom: 7px;
      }
      .control { position: relative; }
      input {
        width: 100%; height: 50px;
        padding: 0 16px;
        font: inherit; font-size: 16px; color: var(--ink);
        background: var(--field-bg);
        border: 1px solid var(--hairline);
        border-radius: 12px;
        outline: none;
        appearance: none;
        -webkit-appearance: none;
        caret-color: var(--amber);
      }
      ::selection { background: var(--amber-ring); }
      input::placeholder { color: var(--ink-3); opacity: 1; }
      input:focus {
        border-color: var(--amber);
        box-shadow: 0 0 0 4px var(--amber-ring);
      }
      input:-webkit-autofill, input:-webkit-autofill:hover { -webkit-text-fill-color: var(--ink); box-shadow: 0 0 0 1000px var(--field-bg) inset; caret-color: var(--amber); transition: background-color 9999s ease-out 0s; }
      input:-webkit-autofill:focus { -webkit-text-fill-color: var(--ink); border-color: var(--amber); box-shadow: 0 0 0 1000px var(--field-bg) inset, 0 0 0 4px var(--amber-ring); caret-color: var(--amber); }
      input:autofill, input:autofill:hover { color: var(--ink); box-shadow: 0 0 0 1000px var(--field-bg) inset; caret-color: var(--amber); transition: background-color 9999s ease-out 0s; }
      input:autofill:focus { color: var(--ink); border-color: var(--amber); box-shadow: 0 0 0 1000px var(--field-bg) inset, 0 0 0 4px var(--amber-ring); caret-color: var(--amber); }
      input[aria-invalid="true"] { border-color: var(--error); }
      input[aria-invalid="true"]:focus { border-color: var(--error); box-shadow: 0 0 0 4px var(--amber-ring); }
      input:user-invalid { border-color: var(--error); }
      input:user-invalid:focus { border-color: var(--error); box-shadow: 0 0 0 4px var(--amber-ring); }
      input:read-only { color: var(--ink-2); cursor: not-allowed; caret-color: transparent; }
      input::-ms-reveal, input::-ms-clear { display: none; }
      #password { padding-right: 52px; }

      .eye {
        position: absolute; right: 4px; top: 50%;
        transform: translateY(-50%);
        width: 44px; height: 44px;
        display: grid; place-items: center;
        background: none; border: none; border-radius: 10px;
        color: var(--ink-3); cursor: pointer;
        transition: transform 160ms var(--ease-out), opacity 160ms var(--ease-out);
      }
      .eye:active { transform: translateY(-50%) scale(0.97); }
      .eye:disabled { opacity: 0.38; cursor: not-allowed; }
      .eye svg { width: 20px; height: 20px; display: block; }
      .eye .icon-off { display: none; }
      .eye[aria-pressed="true"] .icon-on { display: none; }
      .eye[aria-pressed="true"] .icon-off { display: block; }

      .hint { margin-top: 7px; font-size: 12.5px; line-height: 1.5; color: var(--ink-3); }
      .caps-hint { color: var(--amber); }

      .error {
        min-height: 20px;
        margin: -6px 0;
        font-size: 13px; line-height: 1.5; color: var(--error);
        opacity: 0; transform: translateY(-2px);
        transition: opacity 200ms var(--ease-out), transform 200ms var(--ease-out);
      }
      .error.show { opacity: 1; transform: translateY(0); }
      
      .actions { display: flex; flex-direction: column; gap: 12px; margin-top: 4px; }
      .btn {
        height: 50px; width: 100%;
        font: inherit; font-size: 16px; font-weight: 600;
        border-radius: 12px; cursor: pointer;
        transition: transform 160ms var(--ease-out), opacity 160ms var(--ease-out);
      }
      .btn:active { transform: scale(0.97); }
      .btn:disabled { opacity: 0.38; cursor: not-allowed; transform: none; }
      .btn:focus-visible, .eye:focus-visible { outline: 2px solid var(--amber); outline-offset: 2px; }
      .btn-primary { background: var(--btn-bg); color: var(--btn-ink); border: 1px solid var(--btn-bg); }
      .btn-outline { background: transparent; color: var(--ink); border: 1px solid var(--hairline-strong); font-weight: 500; }

      @media (hover: hover) and (pointer: fine) {
        .btn-primary:hover { opacity: 0.88; }
        .btn-outline:hover { opacity: 0.72; }
        .eye:hover { opacity: 0.72; }
        .btn:disabled:hover, .eye:disabled:hover { opacity: 0.38; }
        
        
      }

      .foot {
        margin-top: 32px; text-align: center;
        font-size: 12.5px; color: var(--ink-3);
      }

      .shake { animation: shake 360ms var(--ease-out); }
      @keyframes shake {
        0%, 100% { transform: translateX(0); }
        25% { transform: translateX(-6px); }
        55% { transform: translateX(5px); }
        80% { transform: translateX(-3px); }
      }

      @media (prefers-reduced-motion: reduce) {
        .aurora-inner, .aurora-inner::before, .blob { animation: none; }
        .aurora-inner { transform: none; }
        .rise { animation: none; opacity: 1; transform: none; }
        .shake { animation: none; }
        .btn, .eye, .error { transition: opacity 120ms linear; }
        .btn:active { transform: none; }
        .eye:active { transform: translateY(-50%); }
        .error { transform: none; }
      }
      .noscript-note { background: var(--field-bg); color: var(--ink); border: 1px solid var(--hairline); border-radius: 12px; padding: 12px 14px; margin-bottom: 16px; font-size: 13px; line-height: 1.5; }
      @media (forced-colors: active) { input:focus { outline: 2px solid Highlight; outline-offset: 1px; box-shadow: none; } .btn:focus-visible, .eye:focus-visible { outline-color: Highlight; } input { caret-color: auto; } ::selection { background: Highlight; color: HighlightText; } }
      @media (prefers-reduced-transparency: reduce) { .aurora { display: none; } .veil { display: none; } }
      @media (prefers-contrast: more) { :root { --ink-2: #48484a; --ink-3: #48484a; --hairline: #8e8e93; --hairline-strong: #6e6e73; } html[data-theme="dark"] { --ink-2: #d1d1d6; --ink-3: #d1d1d6; --hairline: #98989d; --hairline-strong: #aeaeb2; } }
      @media print { .aurora, .veil { display: none !important; } :root, html[data-theme="dark"] { --bg: #ffffff; --ink: #000; --ink-2: #333333; --ink-3: #555555; --field-bg: #ffffff; --hairline: #999999; --hairline-strong: #666666; --btn-bg: #ffffff; --btn-ink: #000000; --badge-bg: #ffffff; --badge-border: #999999; --error: #000000; } html, body { background: #ffffff !important; color: #000000 !important; } main { min-height: auto; padding: 24px; } .rise { opacity: 1; transform: none; animation: none; } .badge, input, .btn { box-shadow: none !important; } }
    </style>
  </head>
  <body>
    <div class="aurora" aria-hidden="true">
      <div class="aurora-inner" id="aurora-inner">
        <span class="blob b1"></span>
        <span class="blob b2"></span>
        <span class="blob b3"></span>
        <span class="blob b4"></span>
        <span class="blob b5"></span>
      </div>
    </div>
    <div class="veil" aria-hidden="true"></div>

    <main>
      <div class="panel">
        <div class="head rise">
          <div class="badge" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg">
              <defs>
                <linearGradient id="g1" x1="4" y1="6" x2="18" y2="26" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stop-color="#D97706"/>
                  <stop offset="100%" stop-color="#F59E0B"/>
                </linearGradient>
                <linearGradient id="g2" x1="12" y1="6" x2="28" y2="26" gradientUnits="userSpaceOnUse">
                  <stop offset="0%" stop-color="#FBBF24" stop-opacity="0.85"/>
                  <stop offset="100%" stop-color="#FDE68A" stop-opacity="0.35"/>
                </linearGradient>
              </defs>
              <path d="M5 8.5C5 7.1 6.1 6 7.5 6H14.5L19.5 26H11.5C10.3 26 9.3 25.2 9.1 24L5 8.5Z" fill="url(#g1)"/>
              <path d="M13.5 10.5C13.8 9.1 15 8 16.4 8H24.5C25.9 8 27 9.1 27 10.5L22.5 24C22.2 25.2 21.1 26 19.9 26H11.5L13.5 10.5Z" fill="url(#g2)"/>
              <path d="M14.5 6L19.5 26" stroke="#FFFBEB" stroke-width="1.2" stroke-opacity="0.75"/>
            </svg>
          </div>
          <h1>微光Glimmer-ERP</h1>
          <p class="sub">使用邮箱登录，或凭验证码注册新账号。</p>
        </div>

        <noscript><div class="noscript-note" role="alert">微光Glimmer-ERP需要启用JavaScript才能登录和使用，请在浏览器设置中允许JavaScript后刷新。</div></noscript>

        <form id="form" novalidate aria-busy="false">
          <div class="field rise d1">
            <label for="email">邮箱</label>
            <div class="control">
              <input id="email" name="email" type="email" autocomplete="email" required maxlength="254"
                     inputmode="email" autocapitalize="off" autocorrect="off" spellcheck="false"
                     enterkeyhint="next" placeholder="name@example.com" />
            </div>
          </div>

          <div class="field rise d2">
            <label for="password">密码</label>
            <div class="control">
              <input id="password" name="password" type="password"
                     autocomplete="current-password" required enterkeyhint="go" minlength="8" maxlength="128" aria-describedby="password-hint" placeholder="输入密码" />
              <button class="eye" id="eye" type="button" aria-pressed="false" aria-label="显示密码" aria-controls="password">
                <svg class="icon-on" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/>
                  <circle cx="12" cy="12" r="3.2"/>
                </svg>
                <svg class="icon-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                  <path d="M4 4l16 16"/>
                  <path d="M9.9 6.2A9.6 9.6 0 0 1 12 6c6 0 9.5 6 9.5 6a17.6 17.6 0 0 1-2.7 3.3M6.1 8A16.9 16.9 0 0 0 2.5 12S6 18 12 18c1.2 0 2.3-.2 3.3-.6"/>
                  <path d="M9.9 9.9a3.2 3.2 0 0 0 4.2 4.2"/>
                </svg>
              </button>
            </div>
            <p class="hint" id="password-hint">密码至少 8 位。</p>
            <p class="hint caps-hint" id="caps-hint" role="status" hidden>大写锁定已开启，密码区分大小写。</p>
          </div>

          <div class="field rise d3">
            <label for="code">注册验证码</label>
            <div class="control">
              <input id="code" name="code" type="text" autocomplete="off"
                     autocapitalize="off" autocorrect="off" spellcheck="false"
                     enterkeyhint="go" placeholder="注册时填写" aria-describedby="code-hint" />
            </div>
            <p class="hint" id="code-hint">仅注册新账号时需要。</p>
          </div>

          <p class="error" id="error" role="alert" aria-live="polite"></p>

          <div class="actions rise d4">
            <button class="btn btn-primary" id="login" type="submit">登录</button>
            <button class="btn btn-outline" id="register" type="button">凭验证码注册</button>
          </div>
        </form>

        <p class="foot rise d5">仅限受邀账号使用</p>
      </div>
    </main>

    

    <script>
      (function () {
        var root = document.documentElement;
        var mq = window.matchMedia("(prefers-color-scheme: dark)");
        function apply() {
          var h = new Date().getHours();
          var dark = mq.matches || h >= 19 || h < 7;
          root.dataset.theme = dark ? "dark" : "light";
          var fl=document.getElementById("favicon-light"),fd=document.getElementById("favicon-dark");
          if(fl&&fd){fl.media=dark?"not all":"(prefers-color-scheme: light)";fd.media=dark?"all":"(prefers-color-scheme: dark)";}
          var tc=document.getElementById("themeColor");if(tc)tc.content=dark?"${LOGIN_THEME_COLOR_DARK}":"${LOGIN_THEME_COLOR_LIGHT}";
        }
        apply();
        if (mq.addEventListener) mq.addEventListener("change", apply);
        setInterval(apply, 60000);
        var form = document.getElementById("form");
        var email = document.getElementById("email");
        var password = document.getElementById("password");
        var code = document.getElementById("code");
        var error = document.getElementById("error");
        var panel = document.querySelector(".panel");
        var loginBtn = document.getElementById("login");
        var registerBtn = document.getElementById("register");
        function fail(input, msg) {
          [email, password, code].forEach(function (i) { i.removeAttribute("aria-invalid"); i.removeAttribute("aria-errormessage"); });
          if (input) { input.setAttribute("aria-invalid", "true"); input.setAttribute("aria-errormessage", "error"); }
          error.textContent = msg; error.classList.add("show");
          panel.classList.remove("shake"); void panel.offsetWidth; panel.classList.add("shake");
          if (input) input.focus();
        }
        [email, password, code].forEach(function (i) {
          i.addEventListener("input", function () {
            i.removeAttribute("aria-invalid"); i.removeAttribute("aria-errormessage"); error.classList.remove("show"); error.textContent = "";
          });
        });
        function checkBase() {
          if (!email.value.trim()) { fail(email, "请填写邮箱。"); return false; }
          if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.value.trim())) { fail(email, "邮箱格式不正确。"); return false; }
          if (email.value.trim().length > 254) { fail(email, "邮箱不能超过 254 位。"); return false; }
          if (!password.value) { fail(password, "请填写密码。"); return false; }
          if (password.value.length < 8) { fail(password, "密码至少 8 位。"); return false; }
          if (password.value.length > 128) { fail(password, "密码不能超过 128 位。"); return false; }
          return true;
        }
        function go(kind) {
          if (form.getAttribute("aria-busy") === "true") return;
          if (!checkBase()) return;
          if (kind === "register" && !code.value.trim()) { fail(code, "请填写注册验证码。"); return; }
          if (navigator.onLine === false) { fail(null, "当前离线，请检查网络连接后重试"); return; }
          var activeBtn = document.activeElement === registerBtn ? registerBtn : document.activeElement === loginBtn ? loginBtn : null;
          loginBtn.disabled = true; registerBtn.disabled = true; eye.disabled = true; email.readOnly = true; password.readOnly = true; code.readOnly = true; form.setAttribute("aria-busy", "true");
          error.classList.remove("show"); error.textContent = "";
          var AC = window.AbortController;
          var ctrl = typeof AC === "function" ? new AC() : null;
          var timedOut = false;
          var timer = ctrl ? setTimeout(function () { timedOut = true; ctrl.abort(); }, 60000) : null;
          function done() { if (timer !== null) { clearTimeout(timer); timer = null; } }
          var body = { email: email.value.trim().toLowerCase(), password: password.value };
          if (kind === "register") body.code = code.value.trim();
          fetch("/api/v1/auth/" + kind, { method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json" }, signal: ctrl ? ctrl.signal : undefined, body: JSON.stringify(body) })
            .then(function (r) { return r.json().catch(function(){return{}}).then(function(j){return {ok: r.ok && j.ok, status: r.status, retry: j.retryAfterSeconds};}); })
            .then(function (res) {
              done();
              if (res.ok) { location.reload(); return; }
              loginBtn.disabled = false; registerBtn.disabled = false; eye.disabled = false; email.readOnly = false; password.readOnly = false; code.readOnly = false; form.setAttribute("aria-busy", "false");
              fail(null, res.status === 429 ? ("请求太频繁，请" + (Number.isInteger(res.retry) && res.retry >= 1 && res.retry <= 600 ? res.retry + " 秒后再试" : "稍后再试")) : res.status >= 500 ? "服务暂时不可用，稍后再试" : res.status === 403 ? "请求被拒绝，请刷新页面后重试" : kind === "register" ? "注册失败，请核对邮箱、密码与验证码" : "邮箱或密码不正确");
              if (activeBtn) activeBtn.focus();
            })
            .catch(function () {
              done();
              loginBtn.disabled = false; registerBtn.disabled = false; eye.disabled = false; email.readOnly = false; password.readOnly = false; code.readOnly = false; form.setAttribute("aria-busy", "false");
              fail(null, timedOut ? (kind === "register" ? "请求超时，结果未知，请先试登录" : "请求超时，稍后再试") : "连不上服务，稍后再试");
              if (activeBtn) activeBtn.focus();
            });
        }
        form.addEventListener("submit", function (e) { e.preventDefault(); go("login"); });
        registerBtn.addEventListener("click", function () { go("register"); });
        code.addEventListener("keydown", function (e) { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); go("register"); } });
        email.addEventListener("keydown", function (e) { if (e.key === "Enter" && !e.isComposing) { e.preventDefault(); password.focus(); } });
        var eye = document.getElementById("eye");
        eye.addEventListener("click", function () {
          var selStart = password.selectionStart, selEnd = password.selectionEnd, selDir = password.selectionDirection;
          var show = password.type === "password";
          password.type = show ? "text" : "password";
          eye.setAttribute("aria-pressed", String(show));
          eye.setAttribute("aria-label", show ? "隐藏密码" : "显示密码");
          password.focus();
          if (selStart !== null && selEnd !== null) { try { password.setSelectionRange(selStart, selEnd, selDir || "none"); } catch (e) {} }
        });
        window.addEventListener("pageshow", function (e) {
          if (!e.persisted) return;
          loginBtn.disabled = false; registerBtn.disabled = false; eye.disabled = false; email.readOnly = false; password.readOnly = false; code.readOnly = false; form.setAttribute("aria-busy", "false");
          password.type = "password";
          eye.setAttribute("aria-pressed", "false");
          eye.setAttribute("aria-label", "显示密码");
          apply();
        });
        document.addEventListener("visibilitychange", function () { if (!document.hidden) return; password.type = "password"; eye.setAttribute("aria-pressed", "false"); eye.setAttribute("aria-label", "显示密码"); });
        window.addEventListener("blur", function () { password.type = "password"; eye.setAttribute("aria-pressed", "false"); eye.setAttribute("aria-label", "显示密码"); });
        var capsHint = document.getElementById("caps-hint");
        function capsCheck(e) { if (capsHint && e.getModifierState) capsHint.hidden = !e.getModifierState("CapsLock"); }
        password.addEventListener("keydown", capsCheck);
        password.addEventListener("keyup", capsCheck);
        password.addEventListener("blur", function () { if (capsHint) capsHint.hidden = true; });
        var auroraInner = document.getElementById("aurora-inner");
        var finePointer = window.matchMedia("(hover: hover) and (pointer: fine)");
        var reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
        if (auroraInner && finePointer.matches && !reduceMotion.matches) {
          var tx = 0, ty = 0, cx = 0, cy = 0, raf = null;
          function tick() {
            cx += (tx - cx) * 0.045; cy += (ty - cy) * 0.045;
            auroraInner.style.setProperty("--px", cx.toFixed(2) + "px");
            auroraInner.style.setProperty("--py", cy.toFixed(2) + "px");
            raf = (Math.abs(tx - cx) > 0.05 || Math.abs(ty - cy) > 0.05) ? requestAnimationFrame(tick) : null;
          }
          window.addEventListener("pointermove", function (e) {
            tx = (e.clientX / window.innerWidth - 0.5) * -22;
            ty = (e.clientY / window.innerHeight - 0.5) * -16;
            if (!raf) raf = requestAnimationFrame(tick);
          }, { passive: true });
        }
      })();
    </script>
  </body>
</html>
`;
const LOGIN_HTML_BUF=Buffer.from(LOGIN_HTML,"utf8");
let LOGIN_HTML_GZIP=null;try{LOGIN_HTML_GZIP=zlib.gzipSync(LOGIN_HTML_BUF,{level:6})}catch(_e){LOGIN_HTML_GZIP=null}
function acceptsGzip(req){
  try{
    if(!req||typeof req!=="object")return false;
    const headers=req.headers;
    if(!headers||typeof headers!=="object")return false;
    const raw=headers["accept-encoding"];
    const header=Array.isArray(raw)?raw.join(","):(typeof raw==="string"?raw:"");
    if(!header||!header.trim())return false;
    let gzipQ=null,starQ=null;
    for(const item of header.split(",")){
      const parts=item.split(";").map(s=>s.trim()).filter(Boolean);
      if(!parts.length)continue;
      const coding=parts[0].toLowerCase();
      if(coding!=="gzip"&&coding!=="*")continue;
      let q=1;
      for(const param of parts.slice(1)){
        const m=/^q\s*=\s*(.*)$/i.exec(param);
        if(!m)continue;
        const qStr=m[1].trim();
        q=/^(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$/.test(qStr)?Number(qStr):NaN;
      }
      if(coding==="gzip")gzipQ=q;
      else starQ=q;
    }
    if(gzipQ!==null)return Number.isFinite(gzipQ)&&gzipQ>0;
    if(starQ!==null)return Number.isFinite(starQ)&&starQ>0;
    return false;
  }catch(_e){return false}
}

/* Lotmi API 店铺授权：超管在 ERP 网页填写，服务端 AES-256-GCM 加密落库；
   前端只显已授权状态，永不回显 Api-Key。主密钥为独立环境变量
   GLIMMER_ENCRYPTION_KEY（32 字节 base64 或 64 位 hex，Render/VPS 单独设置），
   不硬编码、不由 DATABASE_URL/注册码派生；未设置时拒绝保存并明确报错。 */
const LOTMI_BASE="https://api-seller.ozon.ru";
function lotmiMasterKey(){const raw=String(process.env.GLIMMER_ENCRYPTION_KEY||"").trim();
  if(!raw)return null;
  if(/^[0-9a-fA-F]{64}$/.test(raw))return Buffer.from(raw,"hex");
  try{const b=Buffer.from(raw,"base64");return b.length===32?b:null}catch(_e){return null}}
function encryptionKeyError(){const e=new Error("encryption_key_not_configured");e.code="encryption_key_not_configured";return e}
function encryptSecret(plain){const key=lotmiMasterKey();if(!key)throw encryptionKeyError();
  if(typeof plain!=="string"){const e=new Error("invalid_secret_plain");e.code="invalid_secret_plain";throw e}
  const iv=crypto.randomBytes(12);
  const c=crypto.createCipheriv("aes-256-gcm",key,iv);
  const enc=Buffer.concat([c.update(plain,"utf8"),c.final()]);
  return{v:1,alg:"aes-256-gcm",iv:iv.toString("base64"),tag:c.getAuthTag().toString("base64"),data:enc.toString("base64")}}
function decryptSecretResult(rec){
  const fail={ok:false,code:"lotmi_decrypt_failed",value:""};
  if(!rec)return fail;
  const read=k=>{try{return rec[k]}catch(_e){return UNREADABLE}};
  const alg=read("alg");if(alg!=="aes-256-gcm")return fail;
  const iv=read("iv");if(iv===UNREADABLE||!iv)return fail;
  const tag=read("tag");if(tag===UNREADABLE||!tag)return fail;
  const data=read("data");if(data===UNREADABLE||!data)return fail;
  const key=lotmiMasterKey();if(!key)return{ok:false,code:"encryption_key_not_configured",value:""};
  try{const d=crypto.createDecipheriv("aes-256-gcm",key,Buffer.from(iv,"base64"));
    d.setAuthTag(Buffer.from(tag,"base64"));
    const value=Buffer.concat([d.update(Buffer.from(data,"base64")),d.final()]).toString("utf8");
    return value.length>=16?{ok:true,code:"ok",value}:fail}
  catch(_e){return fail}}
function decryptSecret(rec){return decryptSecretResult(rec).value}
function normalizeLotmiClientId(id){return String(id||"").replace(/^0+/,"")||"0"}
function cleanLotmiStoreEntry(rec){
  if(!isObjSafe(rec))return null;
  let proto;try{proto=Object.getPrototypeOf(rec)}catch(_e){return null}
  if(proto!==Object.prototype&&proto!==null)return null;
  const get=k=>{try{return rec[k]}catch(_e){return undefined}};
  const rawCid=get("clientId");
  const clientId=typeof rawCid==="string"?rawCid.trim():"";
  if(!/^\d{3,32}$/.test(clientId)||normalizeLotmiClientId(clientId)==="0")return null;
  const rawEnc=get("apiKeyEnc");
  // 密文存在但形状损坏：保留哨兵报解密失败，不误报未授权（Codex互查）；无密文才整条丢弃
  const apiKeyEnc=rawEnc==="invalid"?"invalid":(cleanSecretEnc(rawEnc)||(rawEnc?"invalid":null));
  if(!apiKeyEnc)return null;
  const out={clientId,apiKeyEnc};
  if(get("duplicateClientId")===true)out.duplicateClientId=true;
  const updatedAt=strictOrigUpdatedAt(get("updatedAt"));
  if(updatedAt)out.updatedAt=updatedAt;
  const updatedBy=cleanInviteEmail(get("updatedBy"));
  if(updatedBy)out.updatedBy=updatedBy;
  return out}
function cleanLotmiStoresContainer(raw){
  if(!isObjSafe(raw))return{};
  let proto;try{proto=Object.getPrototypeOf(raw)}catch(_e){return{}}
  if(proto!==Object.prototype&&proto!==null)return{};
  const out={};
  for(const k of ["old","new"]){
    let has=false;try{has=Object.prototype.hasOwnProperty.call(raw,k)}catch(_e){has=false}
    if(!has)continue;
    let entryRaw;try{entryRaw=raw[k]}catch(_e){continue}
    const clean=cleanLotmiStoreEntry(entryRaw);
    if(clean)out[k]=clean;
  }
  if(out.old&&out.new&&normalizeLotmiClientId(out.old.clientId)===normalizeLotmiClientId(out.new.clientId)){
    out.old.duplicateClientId=true;
    out.new.duplicateClientId=true;
  }else{
    if(out.old)delete out.old.duplicateClientId;
    if(out.new)delete out.new.duplicateClientId;
  }
  return out}
function cleanLotmiCredential_raw(body,existingStores){
  if(!body||typeof body!=="object"||Array.isArray(body))return{error:"请求体格式不正确"};
  const storeName=body.store==="new"?"new":body.store==="old"?"old":"";
  const clientId=typeof body.clientId==="string"?body.clientId.trim():"";
  const apiKey=typeof body.apiKey==="string"?body.apiKey.trim():"";
  if(!storeName)return{error:"店铺须为 old 或 new"};
  if(!/^\d{3,32}$/.test(clientId))return{error:"Client-Id 须为数字"};
  const normCid=normalizeLotmiClientId(clientId);
  if(normCid==="0")return{error:"Client-Id 不能为 0"};
  if(apiKey.length<16||apiKey.length>512||/\s/.test(apiKey))return{error:"Api-Key 格式不正确"};
  const otherStore=storeName==="old"?"new":"old";
  let stores={};try{stores=cleanLotmiStoresContainer(existingStores)}catch(_e){stores={}}
  if(stores[otherStore]&&normalizeLotmiClientId(stores[otherStore].clientId)===normCid){
    return{error:"两家店不能使用相同的 Client-Id，请核对后重新填写"};
  }
  return{store:storeName,clientId,apiKey}}
function apiKeyFingerprint(v){return typeof v==="string"&&v?crypto.createHash("sha256").update(v,"utf8").digest("hex").slice(0,8):null}
function publicLotmiStore(storeName,rec){
  const clean=cleanLotmiStoreEntry(rec);
  const hasRec=Boolean(clean);
  const isDup=hasRec&&clean.duplicateClientId===true;
  const dec=!hasRec?{ok:false,code:"lotmi_not_configured"}:isDup?{ok:false,code:"lotmi_duplicate_client_id"}:clean.apiKeyEnc==="invalid"?{ok:false,code:"lotmi_decrypt_failed"}:decryptSecretResult(clean.apiKeyEnc);
  const configured=hasRec&&!isDup&&dec.ok;
  const status=configured?"configured":hasRec?dec.code:"not_configured";
  return{store:typeof storeName==="string"?storeName:"",configured,authorized:configured,status,
    errorCode:configured?null:status,
    message:configured?"已授权":status==="lotmi_duplicate_client_id"?"两家店 Client-Id 相同，存在串店风险，请核对后重新填写"
      :status==="encryption_key_not_configured"?"服务端独立主密钥未设置（GLIMMER_ENCRYPTION_KEY）"
      :status==="lotmi_decrypt_failed"?"已保存密钥解密失败，请重新填写授权":"未授权",
    clientIdMasked:hasRec&&clean.clientId.length>4?("••"+clean.clientId.slice(-4)):null,
    apiKeyLen:configured?dec.value.length:null,
    apiKeyFp:configured?apiKeyFingerprint(dec.value):null,
    updatedAt:hasRec?(clean.updatedAt||null):null,
    updatedBy:hasRec?(clean.updatedBy||null):null}}
const LOTMI_CONFIG_TTL_MS=5000;
const LOTMI_CONFIG_CACHE_MAX=64;
const lotmiConfigCache=new Map();
const lotmiConfigInflight=new Map();
let lotmiConfigCacheGen=0;
function invalidateLotmiConfigCache(storeName){
  try{
    lotmiConfigCacheGen++;
    invalidateLotmiSelfCheckCache(storeName);
    if(storeName==="old"||storeName==="new"){
      const prefix=storeName+"\0";
      for(const k of lotmiConfigCache.keys())if(k.startsWith(prefix))lotmiConfigCache.delete(k);
      for(const k of lotmiConfigInflight.keys())if(k.startsWith(prefix))lotmiConfigInflight.delete(k);
      return;
    }
    lotmiConfigCache.clear();
    lotmiConfigInflight.clear();
  }catch(_e){}
}
function cloneLotmiConfig(v){
  return{store:v.store,clientId:v.clientId,apiKey:v.apiKey,updatedAt:v.updatedAt,configured:v.configured,code:v.code};
}
async function readLotmiConfigUncached(name){
  let raw;
  try{raw=await store.getLotmiStores()}catch(_e){
    return{ok:false,value:{store:name,clientId:"",apiKey:"",updatedAt:null,configured:false,code:"lotmi_not_configured"}};
  }
  const stores=cleanLotmiStoresContainer(raw);
  const clean=Object.prototype.hasOwnProperty.call(stores,name)?cleanLotmiStoreEntry(stores[name]):null;
  const hasRec=Boolean(clean);
  const isDup=hasRec&&clean.duplicateClientId===true;
  const clientId=hasRec?clean.clientId:"";
  const dec=!hasRec?{ok:false,code:"lotmi_not_configured",value:""}:isDup?{ok:false,code:"lotmi_duplicate_client_id",value:""}:clean.apiKeyEnc==="invalid"?{ok:false,code:"lotmi_decrypt_failed",value:""}:decryptSecretResult(clean.apiKeyEnc);
  return{ok:true,value:{store:name,clientId,apiKey:dec.value,updatedAt:hasRec?(clean.updatedAt||null):null,configured:hasRec&&!isDup&&dec.ok,code:hasRec&&!isDup&&dec.ok?"ok":dec.code}};
}
async function lotmiConfig(storeName,opts){
  const name=storeName==="new"?"new":"old";
  let useCache=true,scope="",now=Date.now();
  if(opts!==undefined&&opts!==null){
    const snap=optsSnap(opts,["useCache","cacheScope","now"]);
    if(snap.bad)return{store:name,clientId:"",apiKey:"",updatedAt:null,configured:false,code:"invalid_options"};
    useCache=snap.v.useCache!==false;
    if(snap.v.now!==undefined){
      const nowN=optsNum(snap.v.now);
      if(nowN===UNREADABLE||!Number.isFinite(nowN))return{store:name,clientId:"",apiKey:"",updatedAt:null,configured:false,code:"invalid_options"};
      now=nowN;
    }
    scope=safe(snap.v.cacheScope,40);
  }
  if(!useCache){
    const r=await readLotmiConfigUncached(name);
    return cloneLotmiConfig(r.value);
  }
  const key=name+"\0"+scope;
  const hit=lotmiConfigCache.get(key);
  if(hit&&now<hit.expiresAt)return cloneLotmiConfig(hit.value);
  const inflight=lotmiConfigInflight.get(key);
  if(inflight){
    const r=await inflight;
    return cloneLotmiConfig(r.value);
  }
  const gen=lotmiConfigCacheGen;
  const p=readLotmiConfigUncached(name).then((r)=>{
    if(r.ok&&gen===lotmiConfigCacheGen){
      for(const[k,v]of lotmiConfigCache.entries())if(now>=v.expiresAt)lotmiConfigCache.delete(k);
      if(lotmiConfigCache.size>=LOTMI_CONFIG_CACHE_MAX){
        const oldest=lotmiConfigCache.keys().next().value;
        if(oldest!==undefined)lotmiConfigCache.delete(oldest);
      }
      lotmiConfigCache.set(key,{value:r.value,expiresAt:now+LOTMI_CONFIG_TTL_MS});
    }
    return r;
  });
  lotmiConfigInflight.set(key,p);
  try{
    const r=await p;
    return cloneLotmiConfig(r.value);
  }finally{
    if(lotmiConfigInflight.get(key)===p)lotmiConfigInflight.delete(key);
  }
}
function normalizeUpstreamStatus(status){
  let n=NaN;
  if(typeof status==="number")n=status;
  else if(typeof status==="string"&&/^\s*\d+\s*$/.test(status))n=Number(status.trim());
  return Number.isInteger(n)&&n>=100&&n<=599?n:0;
}
function redactUpstreamSecrets(s){
  return s
    .replace(/(api[-_]?key|client[-_]?id|token|secret|password|passwd|authorization|bearer)(\s*[:=]\s*|\s+)([^\s,;]+)/gi,"$1$2[redacted]")
    .replace(/(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])/g,"[redacted]");
}
function cleanUpstreamZh(s){
  return redactUpstreamSecrets(s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,"").replace(/\s+/g," ").trim()).slice(0,240);
}
/* 上游英文错误中文化（真机修复）：英文 message 不直显用户，映射常见错误，未知英文中文兜底。 */
function upstreamErrorZh(msg,status){
  const st=normalizeUpstreamStatus(status);
  const raw=typeof msg==="string"?msg:(typeof msg==="number"&&Number.isFinite(msg)?String(msg):"");
  const t=redactUpstreamSecrets(raw.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g,"").replace(/\s+/g," ").trim());
  if(!t)return st?("平台返回错误（状态码 "+st+"）"):"平台返回错误";
  if(/[\u4e00-\u9fff]/.test(t))return cleanUpstreamZh(t);
  const l=t.toLowerCase();
  const rules=[
    [/rate.?limit|too many requests|429/,"请求太频繁被平台限流，请稍后再试"],
    [/unauthorized|invalid.*(api.?key|client|token)|authentication/,"店铺授权无效，请在店铺授权中核对 Client-Id 与 Api-Key"],
    [/forbidden|permission|access denied|not allowed/,"平台拒绝访问（权限不足或该功能未开通）"],
    [/not found|does not exist|no such/,"平台未找到对应数据"],
    [/timeout|timed out|deadline/,"平台响应超时，请稍后再试"],
    [/network|connection|econn|socket|fetch failed/,"网络连接失败，请稍后再试"],
    [/validation|invalid|bad request|required|must be/,"请求参数不合平台要求，请核对后重试"],
    [/internal|server error|unavailable|maintenance/,"平台服务暂时不可用，请稍后再试"],
    [/duplicate|already exists/,"平台提示数据重复"],
    [/chat.*(closed|not.*open)|closed.*chat/,"该客服会话已关闭"],
    [/premium|subscription|tariff/,"该功能需要平台付费套餐"]];
  for(const[re,zh]of rules)if(re.test(l))return zh+(st?"（状态码 "+st+"）":"");
  return "平台返回错误"+(st?"（状态码 "+st+"）":"")+"，请稍后再试";
}
const LOTMI_RESPONSE_MAX_BYTES=16777216;
async function readUpstreamJson(r,maxBytes=LOTMI_RESPONSE_MAX_BYTES){
  const bodyV=safeGet(r,"body");
  if(bodyV===UNREADABLE)return{ok:false,data:null};
  const getReaderV=bodyV&&(typeof bodyV==="object"||typeof bodyV==="function")?safeGet(bodyV,"getReader"):undefined;
  if(typeof getReaderV==="function"){
    let reader;
    try{reader=getReaderV.call(bodyV)}catch(_e){return{ok:false,data:null}}
    if(!reader||(typeof reader!=="object"&&typeof reader!=="function"))return{ok:false,data:null};
    const cancelReader=async()=>{try{const c=safeGet(reader,"cancel");if(typeof c==="function")await c.call(reader)}catch(_e){}};
    const readFn=safeGet(reader,"read");
    if(typeof readFn!=="function"){await cancelReader();return{ok:false,data:null}}
    const chunks=[];let total=0;
    while(true){
      let step,doneV,val;
      try{
        step=await readFn.call(reader);
        if(!step||(typeof step!=="object"&&typeof step!=="function")){await cancelReader();return{ok:false,data:null}}
        doneV=step.done;
        if(doneV)break;
        val=step.value;
      }catch(_e){await cancelReader();return{ok:false,data:null}}
      let buf;
      if(Buffer.isBuffer(val))buf=val;
      else if(val instanceof Uint8Array)buf=Buffer.from(val.buffer,val.byteOffset,val.byteLength);
      else if(val instanceof ArrayBuffer)buf=Buffer.from(val);
      else if(typeof val==="string")buf=Buffer.from(val,"utf8");
      else{await cancelReader();return{ok:false,data:null}}
      total+=buf.length;
      if(total>maxBytes){await cancelReader();return{ok:false,data:null,tooLarge:true}}
      chunks.push(buf);
    }
    if(total===0)return{ok:false,data:null};
    try{return{ok:true,data:JSON.parse(Buffer.concat(chunks,total).toString("utf8"))}}
    catch(_e){return{ok:false,data:null}}
  }
  try{
    const headersV=safeGet(r,"headers");
    const getFn=headersV&&(typeof headersV==="object"||typeof headersV==="function")?safeGet(headersV,"get"):undefined;
    if(typeof getFn==="function"){
      const cl=getFn.call(headersV,"content-length");
      if(cl!==null&&cl!==undefined&&String(cl).trim()!==""){
        const n=Number(String(cl).trim());
        if(Number.isFinite(n)&&n>maxBytes)return{ok:false,data:null,tooLarge:true};
      }
    }
  }catch(_e){}
  const jsonV=safeGet(r,"json");
  if(jsonV===UNREADABLE||typeof jsonV!=="function")return{ok:false,data:null};
  try{return{ok:true,data:await jsonV.call(r)}}catch(_e){return{ok:false,data:null}}
}
async function lotmiRequest(storeName,apiPath,body,fetchFn,configOverride,method){
  const excMsg=e=>{try{const m=e===null||e===undefined?"":safeGet(e,"message");
    return stripSecret(String(m===UNREADABLE?"":(typeof m==="string"&&m?m:e)))}catch(_e){return""}};
  const preSend=(status,code,message)=>({ok:false,status,code,phase:"pre-send",message});
  const unknownRes=detail=>({ok:false,status:502,code:"lotmi_request_unknown",unknown:true,phase:"sent",
    message:"Lotmi 接口请求结果未知"+(detail?"："+upstreamErrorZh(detail):"")});
  let cfg=configOverride;
  if(!cfg){try{cfg=await lotmiConfig(storeName)}catch(_e){
    return preSend(503,"lotmi_config_unreadable","店铺授权配置不可读")}}
  const configuredV=optsRead(cfg,"configured");
  if(configuredV===UNREADABLE)return preSend(422,"lotmi_config_unreadable","店铺授权配置 configured 不可读");
  if(!configuredV){
    const codeV=optsRead(cfg,"code");
    if(codeV===UNREADABLE)return preSend(422,"lotmi_config_unreadable","店铺授权配置 code 不可读");
    const code=typeof codeV==="string"&&codeV?codeV:"lotmi_not_configured";
    return preSend(503,code,code==="encryption_key_not_configured"?"服务端独立主密钥未设置（GLIMMER_ENCRYPTION_KEY）"
      :code==="lotmi_decrypt_failed"?"已保存密钥解密失败，请在店铺授权中重新填写":"该店铺尚未在 ERP 店铺授权中填写 Lotmi API")}
  const clientIdV=optsRead(cfg,"clientId");
  if(clientIdV===UNREADABLE)return preSend(422,"lotmi_config_unreadable","店铺授权配置 clientId 不可读");
  const apiKeyV=optsRead(cfg,"apiKey");
  if(apiKeyV===UNREADABLE)return preSend(422,"lotmi_config_unreadable","店铺授权配置 apiKey 不可读");
  const headerVal=v=>typeof v==="string"?v:(typeof v==="number"&&Number.isFinite(v)?String(v):"");
  const fn=fetchFn===undefined||fetchFn===null?globalThis.fetch:fetchFn;
  if(typeof fn!=="function")return preSend(422,"lotmi_fetch_unreadable","fetchFn 不可读或不是函数");
  const m=method==="GET"?"GET":"POST";
  let bodyStr;
  if(m!=="GET"){try{bodyStr=JSON.stringify(body||{})}catch(_e){
    return preSend(422,"lotmi_body_unreadable","请求体不可序列化，未发送")}}
  let signal;try{signal=AbortSignal.timeout(20000)}catch(_e){signal=undefined}
  let r;
  try{r=await fn(LOTMI_BASE+apiPath,{method:m,redirect:"manual",
    headers:{"Client-Id":headerVal(clientIdV),"Api-Key":headerVal(apiKeyV),"Content-Type":"application/json"},
    ...(m==="GET"?{}:{body:bodyStr}),...(signal?{signal}:{})})}
  catch(e){return unknownRes(excMsg(e))}
  if(!r||(typeof r!=="object"&&typeof r!=="function"))return unknownRes("上游响应不可读");
  const okV=safeGet(r,"ok"),statusV=safeGet(r,"status");
  if(okV===UNREADABLE||statusV===UNREADABLE)return unknownRes("上游响应不可读");
  if(typeof okV!=="boolean")return unknownRes("上游响应 ok 不可读");
  const statusNum=typeof statusV==="number"&&Number.isFinite(statusV)?Math.floor(statusV):null;
  if(!okV&&statusNum===null)return unknownRes("上游响应 status 不可读");
  const bodyRes=await readUpstreamJson(r);
  const data=bodyRes.ok?bodyRes.data:null;
  if(okV&&!bodyRes.ok)return unknownRes("上游响应体不可读");
  if(!okV){let retryAfterSeconds=null;
    try{const headersV=safeGet(r,"headers");
      const getFn=headersV&&typeof headersV==="object"?safeGet(headersV,"get"):undefined;
      const h=typeof getFn==="function"?getFn.call(headersV,"retry-after"):null;
      if(h){const n=Number(h);retryAfterSeconds=Number.isFinite(n)?Math.max(0,Math.ceil(n))
        :Math.max(0,Math.ceil((Date.parse(h)-Date.now())/1000))}}catch(_e){}
    let upstreamMessage="",upstreamCode;
    try{upstreamMessage=safe(data&&(data.message||data.error||data.details),300)}catch(_e){upstreamMessage=""}
    try{if(data&&data.code!=null)upstreamCode=safe(String(data.code),80)}catch(_e){}
    const diagKey=headerVal(apiKeyV),diagClientId=headerVal(clientIdV);
    /* 上游回显真凭证精确剥离（agy互查）：正则挡不住裸密钥/"api key <密钥>"/完整Client-Id回显，
       转发upstreamMessage与中文原文message前先按精确值剥，长度门槛防误伤正常文本 */
    const stripExact=v=>{let o=v;if(diagKey.length>=8)o=o.split(diagKey).join("[redacted]");
      if(diagClientId.length>4)o=o.split(diagClientId).join("[redacted]");return o};
    upstreamMessage=stripExact(upstreamMessage);
    if(upstreamCode)upstreamCode=stripExact(upstreamCode);
    const isChatPath=/^\/v3\/chat\//.test(String(apiPath||""));
    const chatAuth=(statusNum===400||statusNum===401||statusNum===403)&&isChatPath&&/invalid.*(api.?key|client)|unauthorized|authentication/i.test(upstreamMessage);
    const updatedAtV=optsRead(cfg,"updatedAt");
    const diag={store:storeName==="old"||storeName==="new"?storeName:null,
      clientIdLast4:diagClientId.length>4?diagClientId.slice(-4):null,
      apiKeyLen:diagKey.length,apiKeyFp:apiKeyFingerprint(diagKey),
      updatedAt:updatedAtV!==UNREADABLE&&typeof updatedAtV==="string"&&updatedAtV.length<=64?updatedAtV:null,
      apiPath:typeof apiPath==="string"?apiPath:null};
    return{ok:false,status:statusNum===401||statusNum===403?502:statusNum,
      code:chatAuth?"lotmi_chat_auth_or_role":"lotmi_upstream_error",phase:"response",
      message:chatAuth?("客服接口鉴权失败（"+statusNum+"）：请核对该店 Client-Id，确认 ERP 保存的 Api-Key 与已验证可用的密钥为同一把；必要时在 ERP 店铺授权中重新填写后重试。若仍失败，请联系平台核实该店客服接口的实际可用状态。")
        :"Lotmi 接口返回 "+statusNum+"："+upstreamErrorZh(upstreamMessage,statusNum),
      ...(isChatPath?{diag}:{}),
      ...(upstreamCode?{upstreamCode}:{}),
      ...(upstreamMessage?{upstreamMessage:stripSecret(upstreamMessage).replace(/(api\s*[-_]?\s*key|bearer|authorization)(\s*[:=]\s*|\s+)[A-Za-z0-9._\-]{8,}/gi,"$1 [redacted]").slice(0,200)}:{}),
      ...(retryAfterSeconds?{retryAfterSeconds}:{})};}
  return{ok:true,status:200,data};
}
function resolveHeadersTimeoutMs(opts){
  const parseMs=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseMs(opts.timeoutMs)}catch(_e){raw=null}
  if(raw===null){try{raw=parseMs(process.env.GLIMMER_HEADERS_TIMEOUT_MS)}catch(_e){raw=null}}
  if(raw===null)return 15000;
  return Math.min(60000,Math.max(1000,Math.round(raw)));
}
function resolveMaxConnections(opts){
  const parseCount=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseCount(opts.maxConnections)}catch(_e){raw=null}
  if(raw===null){try{raw=parseCount(process.env.GLIMMER_MAX_CONNECTIONS)}catch(_e){raw=null}}
  if(raw===null)return 256;
  return Math.min(4096,Math.max(16,Math.round(raw)));
}
function resolveMaxRequestsPerSocket(opts){
  const parseCount=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseCount(opts.maxRequestsPerSocket)}catch(_e){raw=null}
  if(raw===null){try{raw=parseCount(process.env.GLIMMER_MAX_REQUESTS_PER_SOCKET)}catch(_e){raw=null}}
  if(raw===null)return 1000;
  return Math.min(100000,Math.max(16,Math.round(raw)));
}
const _headersTimeoutMs=resolveHeadersTimeoutMs();
const server=http.createServer({connectionsCheckingInterval:Math.max(500,Math.min(Math.floor(_headersTimeoutMs/2),30000))},async(req,res)=>{try{
  try{res._glimmerAcceptGzip=acceptsGzip(req)}catch(_e){res._glimmerAcceptGzip=false}
  try{res._glimmerSecure=isSecureRequest(req)}catch(_e){res._glimmerSecure=false}
  const u=new URL(req.url||"/","http://x"),p=u.pathname.replace(/\/+$/,"")||"/";
  const ip=clientIpForRateLimit(req,trustProxyEnabled(process.env));
  res.on("finish",()=>{try{const lines=accessLogLimiter.push(formatAccessLog(req.method,p,res.statusCode));for(let i=0;i<lines.length;i++)console.log(lines[i])}catch(_e){}});
  const pageHeaders={"Content-Type":"text/html; charset=utf-8","Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","X-Robots-Tag":"noindex, nofollow","Permissions-Policy":PERMISSIONS_POLICY,"Cross-Origin-Opener-Policy":CROSS_ORIGIN_OPENER_POLICY,"Cross-Origin-Resource-Policy":CROSS_ORIGIN_RESOURCE_POLICY,"Origin-Agent-Cluster":ORIGIN_AGENT_CLUSTER,"X-DNS-Prefetch-Control":X_DNS_PREFETCH_CONTROL,"X-Download-Options":X_DOWNLOAD_OPTIONS,"X-Permitted-Cross-Domain-Policies":X_PERMITTED_CROSS_DOMAIN_POLICIES,...(res._glimmerSecure?{"Strict-Transport-Security":STRICT_TRANSPORT_SECURITY}:{}),
    "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' https: http: data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"};
  const isHead=req.method==="HEAD",isPublicGet=req.method==="GET"||isHead;
  if(isPublicGet&&(p==="/"||p==="/index.html")){const info=await authInfo(req);
    const idBuf=info?HTML_BUF:LOGIN_HTML_BUF,gzBuf=info?HTML_GZIP:LOGIN_HTML_GZIP;
    const useGzip=Boolean(gzBuf)&&acceptsGzip(req);
    const body=useGzip?gzBuf:idBuf;
    const headers={...pageHeaders,"Content-Length":String(body.length),"Vary":"Accept-Encoding",...(useGzip?{"Content-Encoding":"gzip"}:{})};
    res.writeHead(200,headers);return res.end(isHead?undefined:body)}
  if(isPublicGet&&p==="/apple-touch-icon.png"){
    if(ifNoneMatchHits(req.headers["if-none-match"],TOUCH_ICON_ETAG)){
      res.writeHead(304,{"ETag":TOUCH_ICON_ETAG,"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff"});
      return res.end()}
    res.writeHead(200,{"Content-Type":"image/png","Content-Length":String(TOUCH_ICON_PNG.length),"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff","ETag":TOUCH_ICON_ETAG});
    return res.end(isHead?undefined:TOUCH_ICON_PNG)}
  if(isPublicGet&&(p==="/favicon.svg"||p==="/favicon-light.svg"||p==="/favicon-dark.svg"||p==="/favicon.ico")){
    const isDark=p==="/favicon-dark.svg";
    const body=isDark?FAVICON_DARK:FAVICON_LIGHT,etag=isDark?FAVICON_DARK_ETAG:FAVICON_LIGHT_ETAG;
    if(ifNoneMatchHits(req.headers["if-none-match"],etag)){
      res.writeHead(304,{"ETag":etag,"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff"});
      return res.end()}
    res.writeHead(200,{"Content-Type":"image/svg+xml","Content-Length":String(Buffer.byteLength(body)),"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff","ETag":etag});
    return res.end(isHead?undefined:body)}
  if(isPublicGet&&p==="/robots.txt"){
    if(ifNoneMatchHits(req.headers["if-none-match"],ROBOTS_TXT_ETAG)){
      res.writeHead(304,{"ETag":ROBOTS_TXT_ETAG,"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff"});
      return res.end()}
    res.writeHead(200,{"Content-Type":"text/plain; charset=utf-8","Content-Length":String(Buffer.byteLength(ROBOTS_TXT)),"Cache-Control":"public, max-age=86400","X-Content-Type-Options":"nosniff","ETag":ROBOTS_TXT_ETAG});
    return res.end(isHead?undefined:ROBOTS_TXT)}
  if(isPublicGet&&p==="/health"){const ok=await healthChecker();const code=ok?200:503,b=JSON.stringify({ok});
    res.writeHead(code,{"Content-Type":"application/json; charset=utf-8","Content-Length":Buffer.byteLength(b),"Cache-Control":"no-store","X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Content-Security-Policy":"default-src 'none'; sandbox","Permissions-Policy":PERMISSIONS_POLICY,"Cross-Origin-Opener-Policy":CROSS_ORIGIN_OPENER_POLICY,"Cross-Origin-Resource-Policy":CROSS_ORIGIN_RESOURCE_POLICY,"Origin-Agent-Cluster":ORIGIN_AGENT_CLUSTER,"X-DNS-Prefetch-Control":X_DNS_PREFETCH_CONTROL,"X-Download-Options":X_DOWNLOAD_OPTIONS,"X-Permitted-Cross-Domain-Policies":X_PERMITTED_CROSS_DOMAIN_POLICIES,...(res._glimmerSecure?{"Strict-Transport-Security":STRICT_TRANSPORT_SECURITY}:{})});
    return res.end(isHead?undefined:b)}
  if(!p.startsWith("/api/v1/"))return deny(res);
  if(rateLimited(ip)){
    let ra=60;
    try{const v=failLimiter.retryAfterSeconds(ip);if(Number.isSafeInteger(v)&&v>=1&&v<=600)ra=v}catch(_e){}
    return send(res,429,{ok:false,message:"稍后再试",retryAfterSeconds:ra},{"Retry-After":String(ra)});
  }
  if(req.method==="POST"&&(p==="/api/v1/auth/register"||p==="/api/v1/auth/login")){
    if(authCsrfBlocked(req))return deny(res,403);
    const isLogin=p.endsWith("/login");
    const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
    const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
    const authP=isLogin?startRead(()=>store.getAuth()):null;if(authP)authP.catch(()=>{});
    const body=await bodyP;
    const resolveAuthIdentity=b=>{if(!b||typeof b!=="object")return null;
      const hasE=b.email!==undefined&&b.email!==null&&b.email!=="",hasU=b.username!==undefined&&b.username!==null&&b.username!=="";
      if(!hasE&&!hasU)return null;
      const e=hasE?cleanInviteEmail(b.email):null;if(hasE&&!e)return null;
      const u=hasU?cleanInviteEmail(b.username):null;if(hasU&&!u)return null;
      if(hasE&&hasU&&e!==u)return null;
      return e||u};
    const username=resolveAuthIdentity(body),password=typeof(body&&body.password)==="string"?body.password:"";
    if(!username||password.length<8||password.length>128){noteFail(ip);
      return isLogin?send(res,401,{ok:false,message:"邮箱或密码不正确"}):send(res,400,{ok:false,message:"注册失败，请核对邮箱、密码与验证码"})}
    let outcome;
    if(isLogin){
      const auth=cleanAuthContainer(await authP);
      const hasOwnKey=Object.prototype.hasOwnProperty.call(auth.accounts,username);
      const existing=hasOwnKey?auth.accounts[username]:null;
      const pwOk=await verifyPasswordAsync(password,existing);
      if(!isValidAccount(existing,username)||!pwOk)
        outcome={status:401,body:{ok:false,status:"auth_error",message:"邮箱或密码不正确"}};
      else
        outcome={status:200,acct:{username,email:username,role:existing.role==="superadmin"?"superadmin":"user"}};
    }else{
      outcome=await withAuthLock(async()=>{
        const auth=cleanAuthContainer(await store.getAuth());
        const hasOwnKey=Object.prototype.hasOwnProperty.call(auth.accounts,username);
        const existing=hasOwnKey?auth.accounts[username]:null;
        const hasSuper=Object.entries(auth.accounts).some(([k,a])=>isValidAccount(a,k)&&a.role==="superadmin");
        if(hasOwnKey&&existing!==undefined)return{status:409,body:{ok:false,status:"already_registered",message:"该邮箱已注册，请直接登录"}};
        const regCode=body&&(body.code||body.inviteCode||body.registrationCode||body.verificationCode);
        let role="user",invite=null;
        if(!hasSuper){
          if(!REG_CODE)return{status:503,body:{ok:false,status:"registration_code_not_configured",message:"超管注册验证码未设置，暂不能注册（请先在服务器环境变量中设置）"}};
          if(!verifyRegCode(typeof regCode==="string"?regCode:""))return{status:403,body:{ok:false,status:"bad_registration_code",message:"注册验证码不正确"}};
          role="superadmin";
        }else{
          const hash=sha(canonCode(regCode));
          invite=Object.values(auth.inviteCodes).find(c=>c&&typeof c==="object"&&!Array.isArray(c)&&c.hash===hash)||null;
          if(!invite||invite.usedBy||invite.revokedAt||!(Date.parse(strictOrigUpdatedAt(invite.expiresAt,FUTURE_DATE_MAX_MS))>Date.now()))
            return{status:403,body:{ok:false,status:"bad_registration_code",message:"注册验证码不正确、已使用或已过期"}};
        }
        const hp=await hashPasswordAsync(password);
        const acct={username,email:username,role,salt:hp.salt,hash:hp.hash,createdAt:new Date().toISOString()};
        auth.accounts[username]=acct;
        if(invite){invite.usedBy=username;invite.usedAt=new Date().toISOString()}
        await store.putAuth(auth);
        return{status:200,acct:{username,email:username,role},created:true};
      });
    }
    if(!outcome.acct){noteFail(ip);return isLogin?send(res,401,{ok:false,message:"邮箱或密码不正确"})
      :send(res,400,{ok:false,message:"注册失败，请核对邮箱、密码与验证码"})}
    const cleanRole=outcome.acct.role==="superadmin"?"superadmin":"user";
    const sess=await issueSession(username,cleanRole);
    res.setHeader("Set-Cookie",sessionCookie(req,sess.token,SESSION_MS/1000));
    return send(res,200,{ok:true,email:username,role:cleanRole,sessionToken:sess.token});}
  if(req.method==="GET"&&p==="/api/v1/auth/me"){const info=await authInfo(req);
    if(!info)return deny(res,bearer(req)||cookieVal(req,"glimmer_session")?401:404);
    return send(res,200,{ok:true,email:info.email,role:info.role})}
  if(req.method==="POST"&&p==="/api/v1/auth/logout"){if(authCsrfBlocked(req))return deny(res,403);const tokens=presentedSessionTokens(req);
    if(tokens.length){try{await withAuthLock(async()=>{const sessions=cleanSessionsContainer(await store.getSessions());let deleted=false;for(const t of tokens){const h=sha(t);if(Object.prototype.hasOwnProperty.call(sessions,h)){delete sessions[h];deleted=true}}if(deleted)await store.putSessions(sessions)})}catch(_e){return send(res,503,{ok:false,message:"退出失败，请稍后重试"})}}
    res.setHeader("Set-Cookie",sessionCookie(req,"",0));return send(res,200,{ok:true})}
  const info=await authInfo(req);
  if(!info){noteFail(ip);return deny(res,bearer(req)||cookieVal(req,"glimmer_session")?401:404)}
  if(info.via==="cookie"&&req.method!=="GET"){if(cookieWriteCsrfBlocked(req)){noteFail(ip);return deny(res,403)}}
  if(p.startsWith("/api/v1/admin/")){
    if(info.role!=="superadmin")return deny(res);
    if(req.method==="GET"&&p==="/api/v1/admin/invite-codes"){
      const auth=cleanAuthContainer(await store.getAuth());
      return send(res,200,{ok:true,inviteCodes:Object.values(auth.inviteCodes).sort((a,b)=>String(b&&b.createdAt).localeCompare(String(a&&a.createdAt))).filter(c=>c&&typeof c==="object").map(c=>publicInvite(c)),
        accounts:Object.values(auth.accounts).sort((a,b)=>String(a&&a.createdAt).localeCompare(String(b&&b.createdAt))).map(publicAccount)})}
    if(req.method==="GET"&&p==="/api/v1/admin/credit-records"){
      return send(res,200,creditRecords(cleanAuthContainer(await store.getAuth())))}
    if(req.method==="POST"&&p==="/api/v1/admin/invite-codes"){
      const body=await readBody(req);
      if(body!==null&&body!==undefined&&(typeof body!=="object"||Array.isArray(body)))
        return send(res,400,{ok:false,message:"expiresDays 须为 1-30 的整数"});
      const rawDays=body&&Object.prototype.hasOwnProperty.call(body,"expiresDays")?body.expiresDays:undefined;
      let days=7;
      if(rawDays!==undefined&&rawDays!==null&&rawDays!==""){
        let n=NaN;
        if(typeof rawDays==="number"&&Number.isSafeInteger(rawDays)&&rawDays>0)n=rawDays;
        else if(typeof rawDays==="string"&&/^\d+$/.test(rawDays.trim())){const parsed=Number(rawDays.trim());if(Number.isSafeInteger(parsed)&&parsed>0)n=parsed;}
        if(!Number.isFinite(n))return send(res,400,{ok:false,message:"expiresDays 须为 1-30 的整数"});
        days=Math.min(30,Math.max(1,n));
      }
      const created=await withAuthLock(async()=>{
        const auth=cleanAuthContainer(await store.getAuth());let code,hash;
        do{code=newInviteCode();hash=sha(canonCode(code))}while(Object.values(auth.inviteCodes).some(c=>c&&typeof c==="object"&&c.hash===hash));
        const rec={id:"inv_"+crypto.randomBytes(6).toString("hex"),hash,createdAt:new Date().toISOString(),
          expiresAt:new Date(Date.now()+days*24*3600*1000).toISOString(),usedBy:null,usedAt:null,revokedAt:null,createdBy:info.email};
        auth.inviteCodes[rec.id]=rec;await store.putAuth(auth);return{code,rec}});
      return send(res,201,{ok:true,status:"created",inviteCode:created.code,code:created.code,
        invite:publicInvite(created.rec),message:"注册验证码已生成，只显示这一次，请复制保存"})}
    const im=p.match(/^\/api\/v1\/admin\/invite-codes\/([^/]+)$/);
    if(im&&req.method==="DELETE"){
      let id;try{id=decodeURIComponent(im[1])}catch(_e){return send(res,400,{ok:false,status:"bad_id",message:"验证码ID格式无效"})}
      if(cleanInviteId(id)!==id||id==="__proto__"||id==="constructor"||id==="prototype")
        return send(res,400,{ok:false,status:"bad_id",message:"验证码ID格式无效"});
      const result=await withAuthLock(async()=>{const auth=cleanAuthContainer(await store.getAuth());
        if(!Object.prototype.hasOwnProperty.call(auth.inviteCodes,id))return null;
        const rec=auth.inviteCodes[id];
        if(!rec||typeof rec!=="object"||Array.isArray(rec))return null;
        if(!rec.usedBy&&!rec.revokedAt){rec.revokedAt=new Date().toISOString();await store.putAuth(auth)}return rec});
      if(!result)return send(res,404,{ok:false,status:"not_found",message:"未找到该验证码"});
      return send(res,200,{ok:true,status:"revoked",invite:publicInvite(result),message:"验证码已作废"})}
    if(req.method==="GET"&&p==="/api/v1/admin/lotmi-stores"){
      const stores=cleanLotmiStoresContainer(await store.getLotmiStores());
      return send(res,200,{ok:true,stores:["old","new"].map(n=>publicLotmiStore(n,stores[n]))})}
    if((req.method==="POST"||req.method==="PUT")&&p==="/api/v1/admin/lotmi-stores"){
      const body=await readBody(req);const c=cleanLotmiCredential(body);
      if(c.error)return send(res,400,{ok:false,message:c.error});
      if(!lotmiMasterKey())return send(res,503,{ok:false,code:"encryption_key_not_configured",
        message:"服务端独立主密钥未设置：请先在 Render 环境变量设置 GLIMMER_ENCRYPTION_KEY（32 字节 base64），再保存店铺授权"});
      const saved=await withAuthLock(async()=>{const stores=cleanLotmiStoresContainer(await store.getLotmiStores());
        const c2=cleanLotmiCredential(body,stores);
        if(c2.error)return{error:c2.error};
        stores[c2.store]={clientId:c2.clientId,apiKeyEnc:encryptSecret(c2.apiKey),
          updatedAt:new Date().toISOString(),updatedBy:info.email};
        await store.putLotmiStores(stores);return stores[c2.store]});
      if(saved&&saved.error)return send(res,400,{ok:false,message:saved.error});
      return send(res,200,{ok:true,store:publicLotmiStore(c.store,saved),message:"店铺授权已保存（密钥加密存储，不回显）"})}
    if(req.method==="GET"&&p==="/api/v1/admin/ai-settings"){
      return send(res,200,{ok:true,ai:publicAiSettings(normalizeListingOps(await store.getListingOps()))})}
    if((req.method==="POST"||req.method==="PUT")&&p==="/api/v1/admin/ai-settings"){
      const body=await readBody(req);
      if(!body||typeof body!=="object"||Array.isArray(body))
        return send(res,400,{ok:false,message:"请求体格式不正确"});
      const rawKey=body.apiKey;
      const apiKey=typeof rawKey==="string"?rawKey:"";
      let model="deepseek-chat";
      if(body.model!==undefined&&body.model!==null&&body.model!==""){
        if(typeof body.model!=="string")return send(res,400,{ok:false,message:"模型名称格式不正确"});
        const m=body.model.trim();
        if(!/^[a-zA-Z0-9._:/-]{1,80}$/.test(m))return send(res,400,{ok:false,message:"模型名称格式不正确"});
        model=m;
      }
      if(typeof rawKey!=="string"||apiKey.length<16||apiKey.length>512||/\s/.test(apiKey))
        return send(res,400,{ok:false,message:"DeepSeek 密钥格式不正确"});
      if(!lotmiMasterKey())return send(res,503,{ok:false,code:"encryption_key_not_configured",
        message:"服务端独立主密钥未设置：先设置 GLIMMER_ENCRYPTION_KEY 再保存 AI 密钥"});
      const ops=await withAuthLock(async()=>{const o=normalizeListingOps(await store.getListingOps());
        o.aiSettings={provider:"deepseek",model,apiKeyEnc:encryptSecret(apiKey),
          updatedAt:new Date().toISOString(),updatedBy:info.email};
        await store.putListingOps(o);return o});
      return send(res,200,{ok:true,ai:publicAiSettings(ops),message:"AI 设置已保存（密钥加密存储，不回显）"})}
    if(req.method==="DELETE"&&p==="/api/v1/admin/ai-settings"){
      const ops=await withAuthLock(async()=>{const o=normalizeListingOps(await store.getListingOps());
        o.aiSettings={provider:"deepseek",model:"deepseek-chat",apiKeyEnc:null,updatedAt:null,updatedBy:""};
        await store.putListingOps(o);return o});
      return send(res,200,{ok:true,ai:publicAiSettings(ops),message:"AI 密钥已清除，口头上架回落规则模板"})}
    const lm=p.match(/^\/api\/v1\/admin\/lotmi-stores\/(old|new)$/);
    if(lm&&req.method==="DELETE"){
      await withAuthLock(async()=>{const stores=cleanLotmiStoresContainer(await store.getLotmiStores());delete stores[lm[1]];await store.putLotmiStores(stores)});
      return send(res,200,{ok:true,store:publicLotmiStore(lm[1],null),message:"店铺授权已清除"})}
    return deny(res)}
  if(req.method==="GET"&&p==="/api/v1/status"){const count=await store.count();return send(res,200,{ok:true,count})}
  if(req.method==="POST"&&p==="/api/v1/lotmi/stocks"){
    if(info.role!=="superadmin")return deny(res);
    const body=await readBody(req)||{};
    const r=await updateStocks(body.store,body.stocks,{confirm:body.confirm===true});
    return send(res,r.ok?200:(r.status||502),r);}
  if(req.method==="POST"&&p==="/api/v1/lotmi/prices"){
    if(info.role!=="superadmin")return deny(res);
    const body=await readBody(req)||{};
    const r=await updatePrices(body.store,body.prices,{confirm:body.confirm===true,expectedCurrent:body.expectedCurrent});
    return send(res,r.ok?200:(r.status||502),r);}
  if(req.method==="GET"&&p.startsWith("/api/v1/lotmi/")){
    if(info.role!=="superadmin")return deny(res);
    const storeName=u.searchParams.get("store")==="new"?"new":"old";
    if(p==="/api/v1/lotmi/status"){const stores=cleanLotmiStoresContainer(await store.getLotmiStores());
      return send(res,200,{ok:true,stores:["old","new"].map(n=>publicLotmiStore(n,stores[n]))})}
    if(p==="/api/v1/lotmi/category-search"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchCategorySearch(rawStore,u.searchParams.get("q"),u.searchParams.get("limit"));
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/category-attributes"||p==="/api/v1/lotmi/category-attribute-values"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const num=(k)=>{const v=u.searchParams.get(k);if(!v||!/^\d+$/.test(v))return null;
        const n=Number(v);return Number.isSafeInteger(n)&&n>0?n:null};
      const categoryId=num("categoryId");
      if(categoryId===null)return send(res,400,{ok:false,message:"categoryId 须为正整数"});
      let apiPath,body;
      if(p.endsWith("category-attributes")){
        let typeRaw=num("typeId");
        if(!typeRaw){
          const e=await resolveCategoryType(rawStore,String(categoryId),"","",{});
          if(e)typeRaw=Number(e.typeId)}
        if(!typeRaw||typeRaw<=0)
          return send(res,400,{ok:false,message:"typeId 缺失且按 categoryId 反查类目树未能唯一补齐：先用类目搜索选叶子类目，categoryId 与 typeId 成对填入"});
        const r=await fetchCategoryAttributes(rawStore,categoryId,typeRaw);
        return send(res,r.status,{ok:r.ok,store:rawStore,...(r.ok?{data:r.data}:{code:r.code,message:r.message})});
      }else{
        const attributeId=num("attributeId");
        if(attributeId===null)return send(res,400,{ok:false,message:"attributeId 须为正整数"});
        const lastRaw=u.searchParams.get("lastValueId");
        if(lastRaw&&(!/^\d+$/.test(lastRaw)||!Number.isSafeInteger(Number(lastRaw))))
          return send(res,400,{ok:false,message:"lastValueId 须为非负整数"});
        let typeId=num("typeId");
        if(!typeId){const e=await resolveCategoryType(rawStore,String(categoryId),"","",{});
          if(e)typeId=Number(e.typeId)}
        if(!typeId)return send(res,400,{ok:false,message:"typeId 缺失且按 categoryId 反查类目树未能唯一补齐：先用类目搜索选叶子，categoryId 与 typeId 成对传入"});
        const rawLim=Number(u.searchParams.get("limit"));
        const lim=Number.isFinite(rawLim)?Math.min(100,Math.max(1,Math.trunc(rawLim)||50)):50;
        const r=await fetchCategoryAttributeValues(rawStore,categoryId,typeId,attributeId,{limit:lim,lastValueId:lastRaw?Number(lastRaw):0});
        return send(res,r.status,{ok:r.ok,store:rawStore,...(r.ok?{data:r.data}:{code:r.code,message:r.message})});
      }
    }
    if(p==="/api/v1/lotmi/online-products"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      // 全量分页模式：为兼容旧调用（如 workbench 传 limit=50）可接受 limit/lastId 入参，但统一按每页 100 全量翻页
      const vis=u.searchParams.get("visibility");
      const visibility=["ALL","VISIBLE","INVISIBLE","EMPTY_STOCK","ARCHIVED"].includes(vis)?vis:"ALL";
      const r=await fetchAllOnlineProducts(rawStore,{limit:100,visibility,enrich:true});
      if(!r.ok)return send(res,r.status||502,{ok:false,store:rawStore,code:r.code,message:r.message,pages:r.pages});
      return send(res,200,{ok:true,store:rawStore,readOnly:true,total:r.total,items:r.items,pages:r.pages,truncated:r.truncated,lastId:"",...(r.enrichNote?{enrichNote:r.enrichNote}:{})});}
    if(p==="/api/v1/lotmi/orders"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const days=Math.min(90,Math.max(1,Math.floor(Number(u.searchParams.get("days")))||30));
      const status=safe(u.searchParams.get("status")||"",60);
      // 全量分页模式：为兼容旧调用（如 workbench 传 limit=50/cursor）可接受 limit/cursor 入参但忽略，统一按每页 100 全量翻页
      const r=await fetchAllOrders(rawStore,{limit:100,days,status});
      if(!r.ok)return send(res,r.status||502,{ok:false,store:rawStore,code:r.code,message:r.message,pages:r.pages});
      return send(res,200,{ok:true,store:rawStore,readOnly:true,days,total:r.total,items:r.items,pages:r.pages,truncated:r.truncated,hasNext:r.truncated});}
    if(p==="/api/v1/lotmi/returns"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const lastRaw=u.searchParams.get("lastId");
      if(lastRaw&&!/^\d+$/.test(lastRaw))return send(res,400,{ok:false,message:"lastId 须为数字"});
      // 全量分页模式：为兼容旧调用（如 workbench 传 limit=50/lastId）保留 lastId 数字校验并接受 limit/lastId 入参但忽略，统一按每页 100 全量翻页
      const r=await fetchAllReturns(rawStore,{limit:100});
      if(!r.ok)return send(res,r.status||502,{ok:false,store:rawStore,code:r.code,message:r.message,pages:r.pages});
      return send(res,200,{ok:true,store:rawStore,readOnly:true,total:r.total,items:r.items,pages:r.pages,truncated:r.truncated,hasNext:r.truncated});}
    if(p==="/api/v1/lotmi/prices"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const rawLim=Number(u.searchParams.get("limit"));
      const limit=Number.isFinite(rawLim)&&rawLim>0?Math.min(100,Math.max(1,Math.trunc(rawLim))):100;
      const offerId=safe(u.searchParams.get("offerId")||"",200);
      const filter={visibility:"ALL"};if(offerId)filter.offer_id=[offerId];
      const r=await fetchAllPrices(rawStore,{limit,filter,maxPages:offerId?1:20});
      if(!r.ok)return send(res,r.status||502,{ok:false,store:rawStore,code:r.code,message:r.message,pages:r.pages});
      return send(res,200,{ok:true,store:rawStore,readOnly:true,total:r.total,cursor:r.cursor,items:r.items,pages:r.pages,truncated:r.truncated,shapeUnknown:r.shapeUnknown});}
    if(p==="/api/v1/lotmi/promotions"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchPromotions(rawStore);
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/promotion-products"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      /* limit/lastId 入参接受但全量分页模式忽略（按每页 100 全量翻页合并） */
      void u.searchParams.get("limit");
      void u.searchParams.get("lastId");
      const r=await fetchAllPromotionProducts(rawStore,u.searchParams.get("actionId"));
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/overview"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchOverview(rawStore,u.searchParams.get("days"));
      return send(res,200,r);}
    if(p==="/api/v1/lotmi/store-health"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchStoreHealth(rawStore);
      return send(res,200,r);}
    if(p==="/api/v1/lotmi/self-check"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchLotmiSelfCheck(rawStore);
      return send(res,200,r);}
    if(p==="/api/v1/lotmi/chats"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      /* limit/cursor 入参接受但全量分页模式忽略（按每页 100 全量翻页合并） */
      void u.searchParams.get("limit");
      void u.searchParams.get("cursor");
      const r=await fetchAllChats(rawStore,{unreadOnly:u.searchParams.get("unreadOnly")==="1",
        chatStatus:u.searchParams.get("chatStatus")});
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/chat-history"){
      const rawStore=u.searchParams.get("store");
      /* limit 入参接受但全量分页模式忽略（兼容旧调用，按每页 100 全量翻页合并） */
      void u.searchParams.get("limit");
      const r=await fetchAllChatHistory(rawStore,u.searchParams.get("chatId"));
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/discount-tasks"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      /* limit/lastId 入参接受但全量分页模式忽略（兼容旧调用，按每页 100 全量翻页合并） */
      void u.searchParams.get("limit");
      void u.searchParams.get("lastId");
      const r=await fetchAllDiscountTasks(rawStore,{status:u.searchParams.get("status")});
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/ads-status"&&req.method==="GET"){
      const rawStore=u.searchParams.get("store");
      const r=adsEntryStatus(rawStore);
      return send(res,r.ok?200:(r.status||400),r);}
    if(p==="/api/v1/lotmi/daily-profit"){
      const rawStore=u.searchParams.get("store");
      const r=await fetchDailyProfit(rawStore,u.searchParams.get("days"));
      return send(res,r.ok?200:(r.status||502),{readOnly:true,...r});}
    if(p==="/api/v1/lotmi/selection-data"){
      const rawStore=u.searchParams.get("store");
      const r=await fetchSelectionData(rawStore,u.searchParams.get("days"),
        u.searchParams.get("keyword"));
      return send(res,r.ok?200:(r.status||502),r);}
    if(p==="/api/v1/lotmi/market"){
      const rawStore=u.searchParams.get("store");
      const r=await fetchMarket(rawStore,u.searchParams.get("days"));
      return send(res,r.ok?200:(r.status||502),{readOnly:true,...r});}
    if(p==="/api/v1/lotmi/categories"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchCategories(rawStore);
      return send(res,r.status,{ok:r.ok,store:rawStore,...(r.ok?{data:r.data}:{code:r.code,message:r.message})});}
    if(p==="/api/v1/lotmi/warehouses"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      const r=await fetchWarehouses(rawStore);
      return send(res,r.status,{ok:r.ok,store:rawStore,...(r.ok?{data:r.data}:{code:r.code,message:r.message})});}
    if(p==="/api/v1/lotmi/products"){
      const rawStore=u.searchParams.get("store");
      if(rawStore!=="old"&&rawStore!=="new")return send(res,400,{ok:false,code:"invalid_store",message:"store 必须为 old 或 new"});
      // 全量分页模式：为兼容旧调用可接受 limit 入参但忽略，统一按每页 100 全量翻页；data.result.items 为归一化字段
      const r=await fetchAllOnlineProducts(rawStore,{limit:100,visibility:"ALL"});
      const out=formatLotmiProductsResponse(rawStore,r);
      return send(res,out.status,out.body);}
    return deny(res);}

  if(p.startsWith("/api/v1/ops-config")){
    if(info.role!=="superadmin")return deny(res);
    if(req.method==="GET"&&p==="/api/v1/ops-config"){
      const ops=normalizeListingOps(await store.getListingOps());
      return send(res,200,{ok:true,offerNoConfigs:ops.offerNoConfigs,
        watermarks:ops.watermarks,descriptionSuffixes:ops.descriptionSuffixes,
        autoMessageTemplates:ops.autoMessageTemplates,oglPackTasks:ops.oglPackTasks,
        oglPack:oglPackEntryStatus()})}
    if(req.method==="POST"&&p==="/api/v1/ops-config/offer-no"){
      const body=await readBody(req)||{};
      if(body.store!==undefined&&body.store!=="old"&&body.store!=="new")
        return send(res,400,{ok:false,message:"店铺须为 old 或 new"});
      const storeName=body.store==="new"?"new":"old";
      const out=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const r=cleanOfferNoConfig(body,storeName,ops.offerNoConfigs[storeName]);
        if(r.error)return r;
        r.config.updatedAt=new Date().toISOString();
        ops.offerNoConfigs[storeName]=r.config;await store.putListingOps(ops);return r});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,config:out.config,
        preview:generateOfferId(out.config,null,out.config.nextSeq),message:"货号配置已保存"})}
    if(req.method==="POST"&&p==="/api/v1/ops-config/offer-no/allocate"){
      const body=await readBody(req)||{};
      if(body.store!==undefined&&body.store!=="old"&&body.store!=="new")
        return send(res,400,{ok:false,message:"店铺须为 old 或 new"});
      const storeName=body.store==="new"?"new":"old";
      const confirm=body.confirm===true;
      const out=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const r=allocateOfferIds(ops.offerNoConfigs[storeName],body.count,null,confirm);
        if(r.error)return r;
        if(confirm){ops.offerNoConfigs[storeName]=r.config;await store.putListingOps(ops)}
        return r});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,store:storeName,...out})}
    if(req.method==="POST"&&(p==="/api/v1/ops-config/watermarks"||
        p==="/api/v1/ops-config/description-suffixes")){
      const isWm=p.endsWith("watermarks");
      const body=await readBody(req)||{};
      const out=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const list=isWm?ops.watermarks:ops.descriptionSuffixes;
        const prev=findPrevByBodyId(list,body.id);
        const r=isWm?cleanWatermark(body,prev):cleanDescriptionSuffix(body,prev);
        if(r.error)return r;
        const rec=isWm?r.watermark:r.suffix;
        const next=prev?list.map(x=>x.id===prev.id?rec:x):[rec,...list].slice(0,50);
        if(isWm)ops.watermarks=next;else ops.descriptionSuffixes=next;
        await store.putListingOps(ops);return{rec}});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,[isWm?"watermark":"suffix"]:out.rec,
        message:(isWm?"水印模板":"简介后缀")+"已保存"})}
    const om=p.match(/^\/api\/v1\/ops-config\/(watermarks|description-suffixes)\/([^/]+)$/);
    if(om&&req.method==="DELETE"){
      let id;try{id=decodeURIComponent(om[2])}catch{return send(res,400,{ok:false,message:"无效的资源 ID"})}
      const isWm=om[1]==="watermarks",label=isWm?"水印模板":"简介后缀";
      const found=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const list=isWm?ops.watermarks:ops.descriptionSuffixes;
        if(!list.some(x=>x&&x.id===id))return false;
        if(isWm)ops.watermarks=list.filter(x=>x.id!==id);
        else ops.descriptionSuffixes=list.filter(x=>x.id!==id);
        await store.putListingOps(ops);return true});
      if(!found)return send(res,404,{ok:false,status:"not_found",message:"未找到该"+label});
      return send(res,200,{ok:true,message:label+"已删除"})}
    if(req.method==="POST"&&(p==="/api/v1/ops-config/auto-message-templates"||
        p==="/api/v1/ops-config/ogl-pack-tasks")){
      const isMsg=p.endsWith("auto-message-templates");
      const body=await readBody(req)||{};
      const out=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const list=isMsg?ops.autoMessageTemplates:ops.oglPackTasks;
        const prev=findPrevByBodyId(list,body.id);
        const r=isMsg?cleanAutoMessageTemplate(body,prev):cleanOglPackTask(body,prev);
        if(r.error)return r;
        const rec=isMsg?r.template:r.task;
        if(!isMsg&&rec.status!=="cancelled"){
          const dup=list.some(x=>x.id!==rec.id&&x.store===rec.store&&x.status!=="cancelled"&&
            Array.isArray(x.postingNumbers)&&x.postingNumbers.some(p=>rec.postingNumbers.includes(p)));
          if(dup)return{error:"同店铺未取消组包任务中已存在相同订单号"};
        }
        const next=prev?list.map(x=>x.id===prev.id?rec:x):[rec,...list].slice(0,isMsg?50:100);
        if(isMsg)ops.autoMessageTemplates=next;else ops.oglPackTasks=next;
        await store.putListingOps(ops);return{rec}});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,[isMsg?"template":"task"]:out.rec,
        message:isMsg?"自动消息模板已保存（仅预览，不自动发送）":"OGL组包任务已保存（本地任务，未提交物流）"})}
    if(req.method==="POST"&&p==="/api/v1/ops-config/auto-message-templates/preview"){
      const body=await readBody(req)||{};
      const tpl=body.templateId?findPrevByBodyId(normalizeListingOps(await store.getListingOps()).autoMessageTemplates,body.templateId):null;
      const r=tpl?{template:tpl}:cleanAutoMessageTemplate(body);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      if(body.templateId&&!tpl)return send(res,404,{ok:false,message:"未找到自动消息模板"});
      return send(res,200,{ok:true,template:r.template,
        ...renderAutoMessage(r.template,body.vars||{})})}
    const nm=p.match(/^\/api\/v1\/ops-config\/(auto-message-templates|ogl-pack-tasks)\/([^/]+)$/);
    if(nm&&req.method==="DELETE"){
      let id;try{id=decodeURIComponent(nm[2])}catch{return send(res,400,{ok:false,message:"无效的资源 ID"})}
      const isMsg=nm[1]==="auto-message-templates",label=isMsg?"自动消息模板":"OGL组包任务";
      const found=await withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());
        const list=isMsg?ops.autoMessageTemplates:ops.oglPackTasks;
        if(!list.some(x=>x&&x.id===id))return false;
        if(isMsg)ops.autoMessageTemplates=list.filter(x=>x.id!==id);
        else ops.oglPackTasks=list.filter(x=>x.id!==id);
        await store.putListingOps(ops);return true});
      if(!found)return send(res,404,{ok:false,status:"not_found",message:"未找到该"+label});
      return send(res,200,{ok:true,message:label+"已删除"})}
    if(req.method==="POST"&&p==="/api/v1/ops-config/description-suffixes/apply"){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
      const opsP=startRead(()=>store.getListingOps());opsP.catch(()=>{});
      const body=(await bodyP)||{};const ops=normalizeListingOps(await opsP);
      const storeName=body.store==="new"?"new":"old";
      const suffix=body.suffixId?findPrevByBodyId(ops.descriptionSuffixes,body.suffixId)
        :ops.descriptionSuffixes.find(x=>x.enabled&&(x.store==="all"||x.store===storeName));
      if(!suffix)return send(res,404,{ok:false,message:"未找到可用简介后缀"});
      return send(res,200,{ok:true,suffix,
        description:appendDescriptionSuffix(body.description||"",suffix),
        message:"后缀拼接预览（幂等，未写商品）"})}
    return deny(res)}
  if(p.startsWith("/api/v1/listing-")){
    if(info.role!=="superadmin")return deny(res);
    let opsP=null;const getOps=()=>(opsP||(opsP=store.getListingOps().then(normalizeListingOps)));
    if(req.method==="GET"&&p==="/api/v1/listing-templates")return send(res,200,{ok:true,templates:(await getOps()).templates});
    if(req.method==="POST"&&p==="/api/v1/listing-templates"){
      const body=await readBody(req)||{};
      const out=await withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
        const prev=findPrevByBodyId(ops2.templates,body.id);
        const r=cleanListingTemplate(body,prev);if(r.error)return r;
        ops2.templates=prev?ops2.templates.map(t=>t.id===prev.id?r.template:t):[r.template,...ops2.templates].slice(0,100);
        await store.putListingOps(ops2);return{template:r.template}});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,template:out.template,message:"配置模板已保存"})}
    const tm=p.match(/^\/api\/v1\/listing-templates\/([^/]+)$/);
    if(tm&&req.method==="DELETE"){
      let id;try{id=decodeURIComponent(tm[1])}catch{return send(res,400,{ok:false,message:"无效的资源 ID"})}
      const found=await withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
        if(!ops2.templates.some(t=>t&&t.id===id))return false;
        ops2.templates=ops2.templates.filter(t=>t.id!==id);await store.putListingOps(ops2);return true});
      if(!found)return send(res,404,{ok:false,status:"not_found",message:"未找到该配置模板"});
      return send(res,200,{ok:true,message:"配置模板已删除"})}
    if(req.method==="POST"&&p==="/api/v1/listing-oral/preview"){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const opsP=startRead(getOps);opsP.catch(()=>{});
      const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
      const itemsP=startRead(()=>store.list());itemsP.catch(()=>{});
      const body=(await bodyP)||{};const items=await itemsP;
      const parsed=parseOralListInstruction(body.instruction,items);
      if(parsed.error)return send(res,400,{ok:false,message:parsed.error});
      if(!parsed.itemId)return send(res,422,{ok:false,candidates:parsed.candidates,
        message:parsed.candidates.length?"口头指令命中多件，请说清标题关键词或“最新采集的”":"采集箱没找到对应商品，请核对关键词或先采集"});
      const item=items.find(x=>x.id===parsed.itemId);
      const preview=await buildOralListing(item,parsed,await opsP,{templateId:body.templateId});
      const patch={listingDraft:preview.draft};
      if(preview.assetLifecyclePatch)patch.assetLifecycle=preview.assetLifecyclePatch;
      if(preview.specSelection)patch.specSelection=preview.specSelection;
      if(preview.pricing)patch.pricing=preview.pricing;
      await store.patch(item.id,patch);
      return send(res,200,{ok:true,preview,message:preview.message})}
    if(req.method==="POST"&&p==="/api/v1/listing-oral/submit"){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
      const itemsP=startRead(()=>store.list());itemsP.catch(()=>{});
      const body=(await bodyP)||{};const items=await itemsP;
      const it=findPrevByBodyId(items,body.itemId);
      if(!it)return send(res,404,{ok:false,message:"未找到该商品，先口头预览生成草稿"});
      if(body.confirm!==true){
        const r=await submitListing(it,{confirm:false});
        return send(res,r.ok?200:422,{...r,message:r.ok?"dry-run 预览，未真提交；预览弹窗确认后才提交":r.message||"草稿未就绪"})}
      if(oralSubmitInFlight.has(it.id))
        return send(res,409,{ok:false,submitted:false,duplicate:true,code:"submit_in_flight",message:"该商品正在提交中，请勿重复点击"});
      oralSubmitInFlight.add(it.id);
      try{
        const r=await submitListing(it,{confirm:true});
        if(r.submitted){
          const pw=priceWatchFromItem(it,r.store);
          const patchP=startRead(()=>store.patch(it.id,{listingSubmission:cleanListingSubmission({taskId:r.taskId,store:r.store,status:"submitted",
            submittedAt:new Date().toISOString(),submittedBy:info.email,priceWatch:pw})}));patchP.catch(()=>{});
          const opsP=startRead(()=>withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
            const n=Math.max(1,(it.listingDraft&&it.listingDraft.variants||[]).length);
            const alloc=allocateOfferIds(ops2.offerNoConfigs[r.store],n,null,true);
            if(!alloc.error)ops2.offerNoConfigs[r.store]=alloc.config;
            unshiftListingRecord(ops2.records,{kind:"oral",store:r.store,taskId:r.taskId,
              itemIds:[it.id],offerIds:(it.listingDraft.variants||[]).map(v=>v.offerId),
              status:"submitted",message:r.message});
            ops2.records=ops2.records.slice(0,200);await store.putListingOps(ops2)}));opsP.catch(()=>{});
          await patchP;await opsP}
        return send(res,r.ok?200:422,r);
      }finally{oralSubmitInFlight.delete(it.id)}}
    if(req.method==="GET"&&p==="/api/v1/listing-records")return send(res,200,{ok:true,records:(await getOps()).records});
    if(req.method==="GET"&&p==="/api/v1/listing-schedules")return send(res,200,{ok:true,schedules:(await getOps()).schedules});
    if(req.method==="POST"&&p==="/api/v1/listing-schedules"){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const opsP=startRead(getOps);opsP.catch(()=>{});
      const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
      const itemsP=startRead(()=>store.list());itemsP.catch(()=>{});
      const ops=await opsP;
      const body=(await bodyP)||{};const prev0=findPrevByBodyId(ops.schedules,body.id);
      const r0=cleanListingSchedule(body,prev0);if(r0.error)return send(res,400,{ok:false,message:r0.error});
      /* 保存前先预览：武装但当前 0 件就绪时降为草稿定时并明说原因，绝不静默拒绝或假武装 */
      const items=await itemsP;
      const prev2=batchPreview(items,r0.schedule,ops.templates);
      let warning="";let forceDisarm=false;
      if(r0.schedule.armed&&(!prev2.ok||!prev2.ready)){
        forceDisarm=true;
        const why=!prev2.ok?(prev2.message||"未选中商品")
          :"当前预览 "+prev2.ready+"/"+prev2.total+" 件可提交，缺："+[...new Set(prev2.entries.flatMap(e=>(e.errors||[]).map(x=>x.field)))].slice(0,8).join("、");
        warning="已保存为草稿定时（未武装）："+why+"。修好草稿后重新保存并确认武装，到点才会真提交";}
      else if(prev2.ok&&prev2.ready<prev2.total)
        warning="注意：当前预览 "+prev2.ready+"/"+prev2.total+" 件可提交，未就绪件到点会整批拦截（除非 allowPartial）";
      const out=await withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
        const prev=findPrevByBodyId(ops2.schedules,body.id);
        const r=cleanListingSchedule(body,prev);if(r.error)return r;
        if(forceDisarm)r.schedule.armed=false;
        ops2.schedules=prev?ops2.schedules.map(x=>x.id===prev.id?r.schedule:x):[r.schedule,...ops2.schedules].slice(0,100);
        await store.putListingOps(ops2);return{schedule:r.schedule}});
      if(out.error)return send(res,400,{ok:false,message:out.error});
      return send(res,200,{ok:true,schedule:out.schedule,
        preview:prev2.ok?{total:prev2.total,ready:prev2.ready}:null,
        message:warning||(out.schedule.armed?"定时上架已确认武装，到点真提交并写记录":"定时草稿已保存，未确认武装、到点不提交")})}
    if(req.method==="POST"&&p==="/api/v1/listing-schedules/run-due"){
      const r=await processDueSchedules();return send(res,200,{ok:true,ran:r.ran,message:r.ran.length?"到期定时已执行 "+r.ran.length+" 个":"无到期已武装定时"})}
    const sm=p.match(/^\/api\/v1\/listing-schedules\/([^/]+)$/);
    if(sm&&req.method==="DELETE"){
      let id;try{id=decodeURIComponent(sm[1])}catch{return send(res,400,{ok:false,message:"无效的资源 ID"})}
      const found=await withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
        if(!ops2.schedules.some(x=>x&&x.id===id))return false;
        ops2.schedules=ops2.schedules.filter(x=>x.id!==id);await store.putListingOps(ops2);return true});
      if(!found)return send(res,404,{ok:false,status:"not_found",message:"未找到该定时上架"});
      return send(res,200,{ok:true,message:"定时上架已删除"})}
    if(req.method==="POST"&&(p==="/api/v1/listing-batch/preview"||p==="/api/v1/listing-batch/submit"||p==="/api/v1/listing-table/drafts")){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const opsP=startRead(getOps);opsP.catch(()=>{});
      const bodyP=startRead(()=>readBody(req));bodyP.catch(()=>{});
      const itemsP=startRead(()=>store.list());itemsP.catch(()=>{});
      const ops=await opsP;
      const body=await bodyP||{};const items=await itemsP;
      if(p.endsWith("/drafts")){
        const prev=batchPreview(items,body,ops.templates);
        if(!prev.ok)return send(res,prev.status||422,prev);
        const tpl=findPrevByBodyId(ops.templates,body.templateId)||null;let saved=0;
        for(const e of prev.entries){const it=items.find(x=>x.id===e.itemId);if(!it)continue;
          const row=(prev.tableRows||[]).find(r=>r.itemId===it.id||r.title===it.title||
            (r.offerId&&it.listingDraft&&it.listingDraft.offerId===r.offerId));
          const draft=cleanListingDraft(row?tableRowToDraft(row,tpl,it):applyTemplateToDraft(tpl,it.listingDraft),it);
          await store.patch(it.id,{listingDraft:draft});saved++}
        return send(res,200,{ok:true,saved,entries:prev.entries,message:"表格/模板草稿已保存 "+saved+" 件，未真提交"})}
      const isConfirmSubmit=p.endsWith("/submit")&&body.confirm===true;
      if(isConfirmSubmit&&batchSubmitInFlight)
        return send(res,409,{ok:false,submitted:false,duplicate:true,code:"submit_in_flight",message:"批量上架正在提交中，请勿重复点击"});
      if(isConfirmSubmit)batchSubmitInFlight=true;
      try{
        const r=await submitListingBatch(items,body,{confirm:isConfirmSubmit,
          allowPartial:body.allowPartial===true,allowTruncated:body.allowTruncated===true,templates:ops.templates});
        if(r.submitted){
          const recordsP=startRead(()=>withAuthLock(async()=>{const ops2=normalizeListingOps(await store.getListingOps());
            for(const res of(r.results||[]))unshiftListingRecord(ops2.records,{kind:"batch",
              store:res.store,taskId:res.taskId,itemIds:res.itemIds,offerIds:res.offerIds,
              status:res.ok?"submitted":"failed",message:res.message});
            ops2.records=ops2.records.slice(0,200);await store.putListingOps(ops2)}));recordsP.catch(()=>{});
          const patchP=startRead(async()=>{for(const e of r.entries.filter(x=>x.ready)){const res=(r.results||[]).find(x=>x.itemIds.includes(e.itemId));
            if(res&&res.taskId){const batchIt=items.find(x=>x.id===e.itemId);await store.patch(e.itemId,{listingSubmission:cleanListingSubmission({taskId:res.taskId,store:res.store,status:"submitted",submittedAt:new Date().toISOString(),submittedBy:info.email,priceWatch:priceWatchFromItem(batchIt,res.store)})})}}});patchP.catch(()=>{});
          await recordsP;await patchP}
        return send(res,r.ok?200:(r.status||422),r)
      }finally{if(isConfirmSubmit)batchSubmitInFlight=false}}
    return deny(res)}
  if(req.method==="GET"&&p==="/api/v1/inbox"){const payload=await inboxListPayload(store);return send(res,200,{ok:true,...payload})}
  const ms=p.match(/^\/api\/v1\/inbox\/([^/]+)\/(listing-submit|listing-import-info|listing-attributes|image-public-links)$/);
  if(ms&&req.method==="POST"){
    if(info.role!=="superadmin")return deny(res);
    let id;try{id=decodeURIComponent(ms[1])}catch(_e){return send(res,400,{ok:false,message:"商品 ID 编码无效"})}
    const it=await store.get(id);
    if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
    const body=await readBody(req)||{};
    if(ms[2]==="image-public-links"){
      const r=convertImagePublicLinks(it,body.confirm===true);
      if(!r.ok)return send(res,r.status||422,r);
      if(r.dryRun)return send(res,200,r);
      const patch={};
      if(it.assetLifecycle&&typeof it.assetLifecycle==="object"&&!Array.isArray(it.assetLifecycle))patch.assetLifecycle={...it.assetLifecycle,assets:r.assets};
      if(it.listingDraft&&typeof it.listingDraft==="object"&&!Array.isArray(it.listingDraft))patch.listingDraft={...it.listingDraft,images:r.images};
      refreshListingDraft(it,patch,Boolean(it.listingDraft));
      const saved=await store.patch(id,patch);
      return send(res,200,{...r,item:publicInboxItem(saved)});}
    if(ms[2]==="listing-attributes"){
      const d=it.listingDraft||{};
      if(!/^\d+$/.test(String(d.categoryId||"")))return send(res,422,{ok:false,message:"草稿未选类目，先在类目搜索里选叶子类目（自动带 categoryId+typeId）再拉属性"});
      let typeId=d.typeId;
      if(!/^\d+$/.test(String(typeId||""))||Number(typeId)<=0){
        const e=await resolveCategoryType(d.store==="new"?"new":"old",String(d.categoryId),"","",{});
        if(e)typeId=e.typeId}
      if(!/^\d+$/.test(String(typeId||""))||Number(typeId)<=0)
        return send(res,422,{ok:false,message:"草稿缺 typeId 且按 categoryId 反查类目树未能唯一补齐：类目搜索选叶子类目自动成对填入，或口头指令补“类型<真实typeId>”，再拉属性"});
      const r=await fetchCategoryAttributes(d.store==="new"?"new":"old",d.categoryId,typeId);
      if(!r.ok)return send(res,r.status,{ok:false,code:r.code,message:r.message});
      const merged=mergeCategoryAttributes(r.data&&r.data.result,body.attributes||d.attributes);
      const draft=cleanListingDraft({...d,typeId:String(typeId),attributes:merged.attributes,requiredAttributes:merged.requiredAttributes,missingRequired:merged.missingRequired},it);
      const saved=await store.patch(id,{listingDraft:draft});
      return send(res,200,{ok:true,item:publicInboxItem(saved),missingRequired:merged.missingRequired,
        ...(merged.inputUnreadable?{inputUnreadable:true}:{}),
        message:merged.inputUnreadable?"类目属性 schema 含不可读条目，必填是否齐全无法确认，请重试拉属性":(merged.missingRequired.length?"类目必填属性还缺 "+merged.missingRequired.length+" 项："+merged.missingRequired.map(a=>a.name||a.id).join("、"):"类目必填属性已齐")});
    }
    if(ms[2]==="listing-import-info"){
      const prevSub=cleanListingSubmission(it.listingSubmission);
      const target=resolveListingPollTarget({bodyStore:body.store,bodyTaskId:body.taskId,draftStore:it.listingDraft&&it.listingDraft.store,prevStore:prevSub&&prevSub.store,prevTaskId:prevSub&&prevSub.taskId});
      if(target.error)return send(res,400,{ok:false,message:target.error});
      const storeName=target.store;
      const r=await pollListingImport(storeName,target.taskId);
      let verification=null;
      if(r.ok){
        const draftOffers=it.listingDraft&&Array.isArray(it.listingDraft.variants)&&it.listingDraft.variants.length
          ?it.listingDraft.variants.map(v=>v&&v.offerId).filter(Boolean)
          :(it.listingDraft&&it.listingDraft.offerId?[it.listingDraft.offerId]:undefined);
        verification=await verifyListingImportOnline(storeName,{importItems:r.items,expectedOfferIds:body.expectedOfferIds||draftOffers,
          expectedCount:body.expectedCount,minRating:body.minRating});
        const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
        const patchP=startRead(()=>store.patch(id,{listingSubmission:cleanListingSubmission({...(prevSub||{}),taskId:r.taskId,store:r.store,status:r.status,polledAt:new Date().toISOString(),items:r.items,verification})}));patchP.catch(()=>{});
        const opsP=startRead(()=>withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());const rec=findListingRecordForPoll(ops.records,r.store,r.taskId);
          if(rec){rec.status=r.status||rec.status;rec.items=r.items;rec.updatedAt=new Date().toISOString()}
          else unshiftListingRecord(ops.records,{kind:"poll",store:r.store,taskId:r.taskId,itemIds:[id],status:r.status||"polled",items:r.items});
          ops.records=ops.records.slice(0,200);await store.putListingOps(ops)}));opsP.catch(()=>{});
        await patchP;await opsP}
      return send(res,r.ok?200:(r.status||502),verification?{...r,verification}:r);
    }
    const r=await submitListing(it,{confirm:body.confirm===true});
    if(r.submitted){
      const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      const pw=priceWatchFromItem(it,r.store);
      const patchP=startRead(()=>store.patch(id,{listingSubmission:cleanListingSubmission({taskId:r.taskId,store:r.store,status:"submitted",submittedAt:new Date().toISOString(),submittedBy:info.email,priceWatch:pw})}));patchP.catch(()=>{});
      const opsP=startRead(()=>withAuthLock(async()=>{const ops=normalizeListingOps(await store.getListingOps());unshiftListingRecord(ops.records,{kind:"single",store:r.store,taskId:r.taskId,itemIds:[id],offerIds:[it.listingDraft&&it.listingDraft.offerId||""],status:"submitted",message:r.message});
        ops.records=ops.records.slice(0,200);await store.putListingOps(ops)}));opsP.catch(()=>{});
      await patchP;await opsP}
    return send(res,r.ok?200:422,r);
  }
  const mp=p.match(/^\/api\/v1\/inbox\/([^/]+)\/listing-payload$/);
  if(mp&&req.method==="GET"){let id;try{id=decodeURIComponent(mp[1])}catch(_e){return send(res,400,{ok:false,message:"商品 ID 编码无效"})}
    const it=await store.get(id);
    if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
    const payload=buildListingPayload(it);
    return send(res,payload.ok?200:422,{ok:payload.ok,dryRun:true,payload,message:payload.ok?"提交包预览已生成（dry-run，未真上架）":"草稿未就绪，不能生成提交包"})}
  if(req.method==="GET"&&p==="/api/v1/export"){const payload=await inboxListPayload(store);return send(res,200,{ok:true,exportedAt:new Date().toISOString(),...payload})}
  if(req.method==="POST"&&p==="/api/v1/collect"){const body=await readBody(req);const s=sanitize(body);
    if(s.error)return send(res,400,{ok:false,status:"bad_request",message:s.error});
    const r=await store.add(s.item);
    let chain=null;try{chain=autoCollectChain(r.item,body&&body.instruction);
      await store.patch(r.item.id,{autoChain:chain,...(chain.pricing?{pricing:chain.pricing}:{}),...(chain.specSelection?{specSelection:chain.specSelection}:{})})}catch(_e){chain=null}
    if(r.duplicate)return send(res,409,{ok:false,status:"duplicate",updated:r.updated,itemId:r.item.id,total:r.total,autoChain:chain,message:r.updated?"已在采集箱，已用新采集更新规格明细等数据":"已在采集箱，本次采集无新数据"});
    return send(res,201,{ok:true,status:"created",itemId:r.item.id,total:r.total,autoChain:chain,message:"已直达微光 ERP 采集箱"+(chain?"，"+chain.summary:"")})}
  const m=p.match(/^\/api\/v1\/inbox\/([^/]+)$/);
  if(m&&(req.method==="PATCH"||req.method==="DELETE")){let id;try{id=decodeURIComponent(m[1])}catch(_e){return send(res,400,{ok:false,status:"bad_request",message:"商品 ID 编码无效"})}
    if(req.method==="DELETE"){const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
      let countP=null;const startCount=()=>{if(!countP){countP=startRead(()=>store.count());countP.catch(()=>{})}};
      const it=await store.remove(id,startCount);if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const total=await (countP||store.count());return send(res,200,{ok:true,status:"deleted",itemId:id,total,message:"已删除"})}
    const body=await readBody(req),patch={};
    let cachedCur=undefined;
    const getCur=async()=>{if(cachedCur===undefined)cachedCur=await store.get(id);return cachedCur};
    if(!body||typeof body!=="object"||Array.isArray(body))return send(res,400,{ok:false,message:"请求体必须为 JSON 对象"});
    const cleanPatchText=(v,max,label)=>{
      if(typeof v!=="string")return{error:label+"必须为字符串"};
      const s=safe(v,v.length||1);
      if(s.length>max)return{error:label+"长度不能超过 "+max+" 字"};
      return{value:s};
    };
    if(Object.prototype.hasOwnProperty.call(body,"title")){const r=cleanPatchText(body.title,300,"标题");if(r.error)return send(res,400,{ok:false,message:r.error});if(!r.value)return send(res,400,{ok:false,message:"标题不能为空"});patch.title=r.value}
    if(Object.prototype.hasOwnProperty.call(body,"price")){const n=parsePrice(body.price),r=Math.round(n*100)/100;if(!Number.isFinite(n)||n<=0||n>=1e9||r<=0||r>=1e9)return send(res,400,{ok:false,message:"价格必须为大于 0 的数字"});patch.price=r}
    if(Object.prototype.hasOwnProperty.call(body,"note")){const r=cleanPatchText(body.note,500,"备注");if(r.error)return send(res,400,{ok:false,message:r.error});patch.note=r.value}
    let specMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"specSelection")||Object.prototype.hasOwnProperty.call(body,"specInstruction")){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const r=Object.prototype.hasOwnProperty.call(body,"specInstruction")
        ?parseSpecInstruction(body.specInstruction,cur)
        :cleanSpecSelection(body.specSelection,cur,body.specSource==="chat"?"chat":"manual",body.specInstructionText);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.specSelection=r.selection;specMsg="规格筛选已保存："+specSelectionSummary(r.selection)+"，上架只上这些"}
    let listingMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"listingDraft"))patch.listingDraft=body.listingDraft;
    if(Object.prototype.hasOwnProperty.call(body,"listingInstruction")){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const r=parseListingInstruction(body.listingInstruction);
      const specPhrase=/只保留|只留|只上|只上架|规格/.test(String(body.listingInstruction||""));
      let specR=null;
      if(specPhrase||r.error){specR=parseSpecInstruction(body.listingInstruction,cur);
        if(!specR.error){patch.specSelection=specR.selection;patch.specInstruction=String(body.listingInstruction)}}
      if(r.error&&(!specR||specR.error))return send(res,400,{ok:false,message:specPhrase&&specR?specR.error:r.error});
      if(specPhrase&&specR&&specR.error)return send(res,400,{ok:false,message:specR.error});
      const base=patch.listingDraft&&typeof patch.listingDraft==="object"?patch.listingDraft:(cur.listingDraft||{});
      if(!r.error)patch.listingDraft={...base,...r.patch};
      listingMsg="口头指令已应用："+[!r.error&&r.patch.store?(r.patch.store==="new"?"口袋里的纽扣":"TimeLife Gear"):"",
        !r.error&&r.patch.categoryId?"类目 "+r.patch.categoryId+(r.patch.categoryName?" "+r.patch.categoryName:""):"",
        !r.error&&r.patch.warehouseId?"仓库 "+r.patch.warehouseId+(r.patch.warehouseName?" "+r.patch.warehouseName:""):"",
        patch.specSelection?"规格筛选 "+specSelectionSummary(patch.specSelection):""].filter(Boolean).join(" · ");
      try{const chain=autoCollectChain({...cur,...patch},body.listingInstruction);
        patch.autoChain=chain;if(chain.weightAssignments&&chain.weightAssignments.length)patch.skus=chain.skus;
        if(chain.pricing&&!Object.prototype.hasOwnProperty.call(body,"pricing"))patch.pricing=chain.pricing;
        if(chain.specSelection)patch.specSelection=chain.specSelection;
        listingMsg=(listingMsg?listingMsg+" · ":"口头指令已应用：")+chain.summary}catch(_e){}}
    if(Object.prototype.hasOwnProperty.call(body,"note")&&!Object.prototype.hasOwnProperty.call(body,"listingInstruction")){
      const cur=await getCur();
      if(cur){try{const chain=autoCollectChain({...cur,...patch},patch.note);
        if(chain.weightAssignments&&chain.weightAssignments.length){patch.skus=chain.skus;patch.autoChain=chain;
          if(chain.pricing&&!Object.prototype.hasOwnProperty.call(body,"pricing"))patch.pricing=chain.pricing;
          listingMsg="备注毛重已写入规格："+chain.weightAssignments.map(a=>a.specValue+" "+a.weightG+"g").join("；")+" · "+chain.summary}}catch(_e){}}}
    let videoMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"video")){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const r=cleanVideo(body.video,cur.video);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.video=r.video;videoMsg=r.video?"视频字段已保存（https 链接/封面/时长/尺寸）":"视频字段已清除";
      if(cur.listingDraft&&!Object.prototype.hasOwnProperty.call(patch,"listingDraft"))
        patch.listingDraft={...cur.listingDraft,video:r.video};}
    let pricingCalc=null;
    if(Object.prototype.hasOwnProperty.call(body,"pricing")){
      const r=cleanPricing(body.pricing);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.pricing=r.pricing;pricingCalc=r.calc}
    let imagePlanMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"imagePlan")||Object.prototype.hasOwnProperty.call(body,"imagePlanInstruction")){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const raw=Object.prototype.hasOwnProperty.call(body,"imagePlanInstruction")
        ?{instruction:safe(body.imagePlanInstruction,500)}:body.imagePlan;
      const r=cleanImagePlan(raw,cur.imagePlan);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.imagePlan=r.imagePlan;
      imagePlanMsg="生图策划已保存（"+({draft:"草案",approved:"已批图",done:"已完成"}[r.imagePlan.status])+" · 分镜 "+r.imagePlan.shots.length+" 张）"}
    let lifecycleMsg="";
    if(Object.prototype.hasOwnProperty.call(body,"assetLifecycle")||body.archive===true){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      const raw=body.archive===true?{archived:true}:(body.assetLifecycle||{});
      const r=cleanAssetLifecycle(raw,cur.assetLifecycle);
      if(r.error)return send(res,400,{ok:false,message:r.error});
      patch.assetLifecycle=r.assetLifecycle;
      lifecycleMsg=r.assetLifecycle.archived
        ?"已归档，Google网盘原图清理队列："+r.assetLifecycle.cleanup.status+"；Yandex证据单独清理："+r.assetLifecycle.evidenceCleanup.status
        :"资产生命周期已保存（原图Google网盘、证据Yandex，阶段 "+r.assetLifecycle.stage+"）"}
    if(Object.prototype.hasOwnProperty.call(patch,"listingDraft")||Object.prototype.hasOwnProperty.call(patch,"pricing")||Object.prototype.hasOwnProperty.call(patch,"assetLifecycle")||Object.prototype.hasOwnProperty.call(patch,"specSelection")){
      const cur=await getCur();
      if(!cur)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
      refreshListingDraft(cur,patch,Object.prototype.hasOwnProperty.call(patch,"listingDraft"));
    }
    if(!Object.keys(patch).length)return send(res,400,{ok:false,message:"请提供标题、价格、备注、规格筛选、定价测算、生图策划、视频或资产生命周期"});
    const startRead=fn=>{try{return Promise.resolve(fn())}catch(e){return Promise.reject(e)}};
    const patchP=startRead(()=>store.patch(id,patch));patchP.catch(()=>{});
    const countP=startRead(()=>store.count());countP.catch(()=>{});
    const it=await patchP;if(!it)return send(res,404,{ok:false,status:"not_found",message:"未找到该商品"});
    const total=await countP;return send(res,200,{ok:true,status:"updated",item:publicInboxItem(it),total,
      ...(pricingCalc?{pricingCalc}:{}),
      message:listingMsg||lifecycleMsg||imagePlanMsg||videoMsg||specMsg||(pricingCalc?"定价测算已保存：售价(弹性后卡价) ¥"+pricingCalc.cardPrice+" · 最高价系统反推 ¥"+pricingCalc.maxPrice+" · 纯利润率 "+(pricingCalc.profitRate===null?"—（到手≤0）":(pricingCalc.profitRate*100).toFixed(1)+"%"):"已保存")})}
  return deny(res);
}catch(e){
  let status=500;
  try{if(e&&(e.code===400||e.code===408||e.code===413))status=e.code}catch(_e){status=500}
  if(status===500){
    try{
      let pathOnly="/";
      try{pathOnly=new URL(req&&req.url||"/","http://x").pathname.replace(/\/+$/,"")||"/"}catch(_e){}
      const line=formatRouteErrorLog(req&&req.method,pathOnly,status,e);
      if(line){
        const lines=routeErrorLogLimiter.push(line);
        for(let i=0;i<lines.length;i++)console.error(lines[i]);
      }
    }catch(_e){}
  }
  if(!res.headersSent)deny(res,status);else res.end();
}});
server.headersTimeout=_headersTimeoutMs;
server.maxConnections=resolveMaxConnections();
server.maxRequestsPerSocket=resolveMaxRequestsPerSocket();
server.on("clientError",(err,socket)=>{
  if(!socket||socket.destroyed)return;
  if(err&&err.code==="ERR_HTTP_REQUEST_TIMEOUT"){socket.destroy();return}
  if((err&&err.code==="ECONNRESET")||!socket.writable)return;
  socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
});
function createWindowLogLimiter(opts,cfg){
  const parseCount=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>0?n:null}}
    return null;
  };
  let rawMax=null;
  try{if(opts&&typeof opts==="object")rawMax=parseCount(opts.maxPerWindow)}catch(_e){rawMax=null}
  if(rawMax===null){try{rawMax=parseCount(process.env[cfg.maxEnv])}catch(_e){rawMax=null}}
  const maxPerWindow=rawMax===null?cfg.defaultMax:Math.min(100000,Math.max(1,Math.round(rawMax)));
  let rawWin=null;
  try{if(opts&&typeof opts==="object")rawWin=parseCount(opts.windowMs)}catch(_e){rawWin=null}
  if(rawWin===null){try{rawWin=parseCount(process.env[cfg.winEnv])}catch(_e){rawWin=null}}
  const windowMs=rawWin===null?cfg.defaultWin:Math.min(3600000,Math.max(1000,Math.round(rawWin)));
  let windowStart=null,count=0,suppressed=0;
  return{
    push(line,nowMs){
      try{
        if(typeof line!=="string"||line==="")return[];
        const now=typeof nowMs==="number"&&Number.isFinite(nowMs)?nowMs:Date.now();
        if(windowStart===null){
          windowStart=now;
          count=1;
          suppressed=0;
          return[line];
        }
        if(now-windowStart>=windowMs){
          const out=[];
          if(suppressed>0)out.push(`${cfg.summaryPrefix} suppressed ${suppressed} in previous window`);
          windowStart=now;
          count=1;
          suppressed=0;
          out.push(line);
          return out;
        }
        if(count<maxPerWindow){
          count+=1;
          return[line];
        }
        suppressed+=1;
        return[];
      }catch(_e){
        return[];
      }
    },
    flush(){
      try{
        if(suppressed>0){
          const n=suppressed;
          suppressed=0;
          return[`${cfg.summaryPrefix} suppressed ${n} in current window`];
        }
        return[];
      }catch(_e){
        return[];
      }
    }
  };
}
function createAccessLogLimiter(opts){
  return createWindowLogLimiter(opts,{
    maxEnv:"GLIMMER_ACCESS_LOG_MAX_PER_WINDOW",
    winEnv:"GLIMMER_ACCESS_LOG_WINDOW_MS",
    defaultMax:600,
    defaultWin:60000,
    summaryPrefix:"[glimmer] access log"
  });
}
function createRouteErrorLogLimiter(opts){
  return createWindowLogLimiter(opts,{
    maxEnv:"GLIMMER_ROUTE_ERROR_LOG_MAX_PER_WINDOW",
    winEnv:"GLIMMER_ROUTE_ERROR_LOG_WINDOW_MS",
    defaultMax:60,
    defaultWin:60000,
    summaryPrefix:"[glimmer-error] route error log"
  });
}
function createDbErrorLogLimiter(opts){
  return createWindowLogLimiter(opts,{
    maxEnv:"GLIMMER_DB_ERROR_LOG_MAX_PER_WINDOW",
    winEnv:"GLIMMER_DB_ERROR_LOG_WINDOW_MS",
    defaultMax:60,
    defaultWin:60000,
    summaryPrefix:"[glimmer-db] db error log"
  });
}
const accessLogLimiter=createAccessLogLimiter();
const routeErrorLogLimiter=createRouteErrorLogLimiter();
const dbErrorLogLimiter=createDbErrorLogLimiter();
function flushLogLimiters(){
  let emitted=0;
  const targets=[
    [accessLogLimiter,console.log],
    [routeErrorLogLimiter,console.error],
    [dbErrorLogLimiter,console.error]
  ];
  for(const[limiter,logFn]of targets){
    try{
      const lines=limiter.flush();
      for(let i=0;i<lines.length;i++){
        logFn(lines[i]);
        emitted+=1;
      }
    }catch(_e){}
  }
  return emitted;
}
function formatAccessLog(method,pathname,status){
  let m="UNKNOWN";
  if(typeof method==="string"){
    m=method.replace(/[\x00-\x1f\x7f\s]+/g,"").toUpperCase().slice(0,16)||"UNKNOWN";
  }
  let p="/";
  if(typeof pathname==="string"){
    const qIdx=pathname.indexOf("?");
    p=(qIdx>=0?pathname.slice(0,qIdx):pathname).replace(/[\x00-\x1f\x7f]+/g,"").slice(0,120)||"/";
  }
  const st=Number.isInteger(status)&&status>=100&&status<=599?status:0;
  return`[glimmer] ${m} ${p} ${st}`;
}
function formatRouteErrorLog(method,pathname,status,err){
  if(status!==500)return"";
  const cleanLine=(v,maxLen)=>{
    let s="";
    try{s=typeof v==="string"?v:String(v==null?"":v)}catch(_e){s=""}
    s=s.replace(/[\r\n\x00-\x1f\x7f]+/g," ").trim();
    return s.length>maxLen?s.slice(0,maxLen):s;
  };
  const m=cleanLine(method,16).toUpperCase()||"UNKNOWN";
  let p=cleanLine(pathname,256);
  const qIdx=p.indexOf("?");
  if(qIdx>=0)p=p.slice(0,qIdx);
  p=p.slice(0,120)||"/";
  let name="Error",code="",rawMsg="";
  try{
    if(typeof err==="string"){rawMsg=err}
    else if(err&&typeof err==="object"){
      try{if(err.name!=null)name=cleanLine(err.name,48)||"Error"}catch(_e){name="Error"}
      try{if(err.code!=null)code=cleanLine(err.code,48)}catch(_e){code=""}
      try{if(err.message!=null)rawMsg=typeof err.message==="string"?err.message:String(err.message)}catch(_e){rawMsg=""}
    }else if(err!=null){
      rawMsg=String(err);
    }
  }catch(_e){}
  const msg=cleanLine(stripSecret(rawMsg,typeof store!=="undefined"&&store&&store.conn?store.conn:undefined),240);
  const safeName=cleanLine(stripSecret(name),48)||"Error";
  const safeCode=cleanLine(stripSecret(code),48);
  return`[glimmer-error] ${m} ${p} status=${status} name=${safeName}${safeCode?" code="+safeCode:""} message=${msg}`;
}
function resolveShutdownGraceMs(opts){
  const parseMs=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>=0?v:null;
    if(typeof v==="string"){const s=v.trim();if(/^\d+(?:\.\d+)?$/.test(s)){const n=Number(s);return Number.isFinite(n)&&n>=0?n:null}}
    return null;
  };
  let raw=null;
  try{if(opts&&typeof opts==="object")raw=parseMs(opts.graceMs)}catch(_e){raw=null}
  if(raw===null){try{raw=parseMs(process.env.GLIMMER_SHUTDOWN_GRACE_MS)}catch(_e){raw=null}}
  if(raw===null)return 10000;
  return Math.min(25000,Math.max(0,Math.round(raw)));
}
function createGracefulShutdown(server,opts){
  const safeOpts=opts&&typeof opts==="object"?opts:{};
  let exitFn=code=>process.exit(code);
  try{if(typeof safeOpts.exit==="function")exitFn=safeOpts.exit}catch(_e){}
  let onShutdown=null;
  try{if(typeof safeOpts.onShutdown==="function")onShutdown=safeOpts.onShutdown}catch(_e){}
  let logFn=(...a)=>console.log(...a);
  try{if(typeof safeOpts.log==="function")logFn=safeOpts.log}catch(_e){}
  let shuttingDown=false,exited=false,graceTimer=null,idleTimer=null;
  const cleanupTimers=()=>{
    if(graceTimer){clearTimeout(graceTimer);graceTimer=null}
    if(idleTimer){clearInterval(idleTimer);idleTimer=null}
  };
  const finish=()=>{
    if(exited)return;
    exited=true;
    cleanupTimers();
    try{exitFn(0)}catch(_e){}
  };
  const forceCloseAll=()=>{
    try{if(server&&typeof server.closeAllConnections==="function")server.closeAllConnections()}catch(_e){}
  };
  const closeIdle=()=>{
    try{if(server&&typeof server.closeIdleConnections==="function")server.closeIdleConnections()}catch(_e){}
  };
  return function trigger(signal){
    if(shuttingDown){forceCloseAll();finish();return}
    shuttingDown=true;
    try{logFn(`[glimmer-erp] shutdown signal=${String(signal||"SIGTERM")}`)}catch(_e){}
    if(onShutdown){try{onShutdown(signal)}catch(_e){}}
    const graceMs=resolveShutdownGraceMs(safeOpts);
    graceTimer=setTimeout(()=>{forceCloseAll();finish()},graceMs);
    if(graceTimer&&typeof graceTimer.unref==="function")graceTimer.unref();
    closeIdle();
    idleTimer=setInterval(closeIdle,100);
    if(idleTimer&&typeof idleTimer.unref==="function")idleTimer.unref();
    try{
      if(server&&typeof server.close==="function"){server.close(_err=>{finish()})}
      else{finish()}
    }catch(_e){
      forceCloseAll();
      finish();
    }
  };
}
function installGracefulShutdown(server,opts){
  const trigger=createGracefulShutdown(server,opts);
  const onSigterm=()=>trigger("SIGTERM");
  const onSigint=()=>trigger("SIGINT");
  process.on("SIGTERM",onSigterm);
  process.on("SIGINT",onSigint);
  return{
    trigger,
    uninstall(){
      process.off("SIGTERM",onSigterm);
      process.off("SIGINT",onSigint);
    }
  };
}
if(require.main===module){server.listen(PORT,HOST,()=>console.log(`[glimmer-erp] http://${HOST}:${PORT} storage=${storageMode}`));
  const scheduleTimer=setInterval(()=>{processDueSchedules().catch(e=>console.error("[glimmer-schedule]",e.message))},60000);
  scheduleTimer.unref();
  installGracefulShutdown(server,{onShutdown:()=>{clearInterval(scheduleTimer);flushLogLimiters()}})}
function parseStrictStock(v){
  if(typeof v==="number")return Number.isFinite(v)&&Number.isInteger(v)&&v>=0?v:null;
  if(typeof v==="string"){
    const s=v.trim();
    if(!/^\d+$/.test(s))return null;
    const n=Number(s);
    return Number.isFinite(n)&&Number.isInteger(n)&&n>=0?n:null;
  }
  return null;
}
function buildSetMergePreview_raw(components){
  const list=Array.isArray(components)?components.filter(c=>c&&typeof c==="object"):[];
  if(list.length<2)return{ok:false,ready:false,variants:[],dropped:[],incomplete:[],message:"至少需要2个组件才能合并成套装"};
  const comps=list.map((c,idx)=>{
    const title=String(c.title||c.id||("组件"+(idx+1))).trim();
    const map=new Map();
    for(const v of (Array.isArray(c.variants)?c.variants:[])){
      if(!v||typeof v!=="object")continue;
      const size=String(v.size??"").trim();
      if(!size||map.has(size))continue;
      map.set(size,{...v,size});
    }
    return{id:c.id??"",title,map};
  });
  const allSizes=[...new Set(comps.flatMap(c=>[...c.map.keys()]))].sort((a,b)=>{
    const na=/^\d+(?:\.\d+)?$/.test(a),nb=/^\d+(?:\.\d+)?$/.test(b);
    if(na&&nb)return Number(a)-Number(b);
    return a.localeCompare(b);
  });
  const posNum=v=>typeof v==="number"?(Number.isFinite(v)&&v>0?v:null):(typeof v==="string"&&/^\d+(\.\d+)?$/.test(v.trim())&&Number.isFinite(Number(v.trim()))&&Number(v.trim())>0?Number(v.trim()):null);
  const variants=[],dropped=[],incomplete=[];
  for(const size of allSizes){
    const missingIn=comps.filter(c=>!c.map.has(size)).map(c=>c.title);
    if(missingIn.length){dropped.push({size,missingIn});continue}
    const compVariants=comps.map(c=>({id:c.id,title:c.title,...c.map.get(size)}));
    const missing=[];
    let costSum=0,weightSum=0,costValid=true,weightValid=true,stockValid=true;
    const stocks=[];
    for(const cv of compVariants){
      const cost=posNum(cv.cost),weightG=posNum(cv.weightG);
      if(cost===null){costValid=false;missing.push(cv.title+"缺成本")}
      else costSum+=cost;
      if(weightG===null){weightValid=false;missing.push(cv.title+"缺毛重")}
      else weightSum+=weightG;
      const st=parseStrictStock(cv.stock);
      if(st===null){stockValid=false;missing.push(cv.title+"缺库存")}
      else stocks.push(st);
    }
    const isIncomplete=missing.length>0;
    if(isIncomplete)incomplete.push({size,missing});
    variants.push({
      size,
      cost:costValid?Math.round(costSum*100)/100:null,
      weightG:weightValid?Math.round(weightSum*100)/100:null,
      stock:stockValid?Math.min(...stocks):null,
      incomplete:isIncomplete,
      ...(isIncomplete?{missing}:{}),
      components:compVariants
    });
  }
  if(!variants.length)return{ok:false,ready:false,variants:[],dropped,incomplete:[],message:"各组件没有共同尺码交集，无法合并成套装"};
  const ready=incomplete.length===0;
  return{ok:true,ready,variants,dropped,incomplete,message:ready?"":"部分尺码缺少成本、毛重或库存，请补齐后再上架"};
}

/* 导出纯函数入参门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报 ready */
function buildSetMergePreview(components){try{return buildSetMergePreview_raw(components)}catch(_e){
  const r=buildSetMergePreview_raw([]);r.inputUnreadable=true;r.message="套装合并输入不可读";return r}}
/* ---------- G4: 提交后直读验证 verifyListingLive（纯函数，只读） ---------- */
function verifyListingLive_raw(input){
  const cfg=(input&&typeof input==="object")?input:{};
  const importItems=Array.isArray(cfg.importItems)?cfg.importItems:(Array.isArray(cfg.items)?cfg.items:[]);
  const rows=Array.isArray(cfg.onlineRows)?cfg.onlineRows:(Array.isArray(cfg.rows)?cfg.rows:(Array.isArray(cfg.products)?cfg.products:[]));
  const parseThreshold=v=>{
    if(typeof v==="number")return Number.isFinite(v)&&v>80?v:null;
    if(typeof v==="string"&&v.trim()!==""){const n=Number(v);return Number.isFinite(n)&&n>80?n:null}
    return null;
  };
  const threshold=parseThreshold(cfg.minRating)??parseThreshold(cfg.ratingThreshold)??80;
  let expectedCount=null;
  let expectedCountInvalid=false;
  for(const k of["expectedCount","expectedModelCount","modelCount"]){
    const v=cfg[k];
    if(v==null||(typeof v==="string"&&v.trim()===""))continue;
    if(typeof v==="number"){
      if(Number.isSafeInteger(v)&&v>0){expectedCount=v}else{expectedCountInvalid=true}
    }else if(typeof v==="string"){
      const s=v.trim();
      if(/^\d+$/.test(s)){
        const n=Number(s);
        if(Number.isSafeInteger(n)&&n>0){expectedCount=n}else{expectedCountInvalid=true}
      }else{expectedCountInvalid=true}
    }else{
      expectedCountInvalid=true;
    }
    break;
  }

  const getOfferId=o=>{
    if(!o||typeof o!=="object")return"";
    const v=o.offerId!=null?o.offerId:(o.offer_id!=null?o.offer_id:o.offer);
    return v==null?"":String(v).trim();
  };
  const posId=v=>{
    if(v==null||v==="")return null;
    const n=Number(v);
    return Number.isSafeInteger(n)&&n>0?n:null;
  };
  const getProductId=o=>{
    if(!o||typeof o!=="object")return null;
    return posId(o.productId)||posId(o.product_id)||posId(o.sku)||posId(o.id);
  };
  const getRating=o=>{
    if(!o||typeof o!=="object")return null;
    for(const k of["rating","contentRating","content_rating","content_rating_value","rating_value","score"]){
      const v=o[k];
      if(typeof v==="number"||(typeof v==="string"&&v.trim()!=="")){
        const n=Number(v);
        if(Number.isFinite(n)&&n>=0&&n<=100)return n;
      }
    }
    return null;
  };
  const getCount=o=>{
    if(!o||typeof o!=="object")return null;
    for(const k of["modelCount","model_count","count","mergeCount","merge_count","variantsCount","variants_count"]){
      const v=o[k];
      if(typeof v==="number"){
        if(Number.isSafeInteger(v)&&v>0)return v;
      }else if(typeof v==="string"){
        const s=v.trim();
        if(/^\d+$/.test(s)){
          const n=Number(s);
          if(Number.isSafeInteger(n)&&n>0)return n;
        }
      }
    }
    return null;
  };

  const parseArchivedFlag=v=>{
    if(v===true||v===1)return true;
    if(v===false||v===0)return false;
    if(typeof v==="string"){
      const s=v.trim().toLowerCase();
      if(s==="true"||s==="1"||s==="yes")return true;
      if(s==="false"||s==="0"||s==="no")return false;
    }
    return null;
  };
  const getArchivedState=o=>{
    if(!o||typeof o!=="object")return false;
    let unknown=false;
    for(const k of["is_archived","archived","isArchived"]){
      if(Object.prototype.hasOwnProperty.call(o,k)&&o[k]!==undefined){
        const p=parseArchivedFlag(o[k]);
        if(p===true)return true;
        if(p===null)unknown=true;
      }
    }
    return unknown?null:false;
  };

  const importMap=new Map();
  for(const it of importItems){const oid=getOfferId(it);if(oid){if(!importMap.has(oid))importMap.set(oid,[]);importMap.get(oid).push(it)}}
  const rowMap=new Map();
  for(const r of rows){const oid=getOfferId(r);if(oid){if(!rowMap.has(oid))rowMap.set(oid,[]);rowMap.get(oid).push(r)}}

  let offerIds=[];
  const rawExpected=Array.isArray(cfg.expectedOfferIds)?cfg.expectedOfferIds:(Array.isArray(cfg.offerIds)?cfg.offerIds:null);
  if(rawExpected&&rawExpected.length){
    offerIds=Array.from(new Set(rawExpected.map(x=>String(x==null?"":x).trim()).filter(Boolean)));
  }else if(importMap.size){
    offerIds=Array.from(importMap.keys());
  }else{
    offerIds=Array.from(rowMap.keys());
  }

  const verified=[],missing=[],failed=[],ratingBelow=[],countMismatch=[],ratingUnknown=[];
  if(expectedCountInvalid)failed.push({offerId:"*",reason:"expected_count_invalid"});

  for(const offerId of offerIds){
    const imps=importMap.get(offerId)||[];
    let badImp=null,badImpErrors=[];
    for(const imp of imps){
      const impErrors=imp&&Array.isArray(imp.errors)?imp.errors.filter(Boolean):[];
      if(impErrors.length>0||imp.status==="failed"||imp.updated===false){
        badImp=imp;badImpErrors=impErrors;break;
      }
    }
    if(badImp){
      failed.push({offerId,reason:"import_failed",status:badImp.status||null,errors:badImpErrors});
      continue;
    }
    const offerRows=rowMap.get(offerId);
    if(!offerRows||offerRows.length===0){
      missing.push(offerId);
      continue;
    }

    const pids=new Set();
    let hasNoPid=false,hasArchived=false,hasArchivedUnknown=false,hasRatingUnknown=false;
    let lowestBadRating=null,hasBadCount=false,badCount=null,repRow=offerRows[offerRows.length-1];

    for(const row of offerRows){
      const pid=getProductId(row);
      if(!pid){hasNoPid=true}else{pids.add(pid)}
      const arch=getArchivedState(row);
      if(arch===true)hasArchived=true;
      else if(arch===null)hasArchivedUnknown=true;
      const r=getRating(row);
      if(r===null){hasRatingUnknown=true}
      else if(r<=threshold){if(lowestBadRating===null||r<lowestBadRating)lowestBadRating=r}
      const c=getCount(row);
      if(expectedCount!==null&&(c===null||c!==expectedCount)&&!hasBadCount){
        hasBadCount=true;badCount=c;
      }
      if(pid&&arch===false&&r!==null&&r>threshold&&(expectedCount===null||c===expectedCount)){
        repRow=row;
      }
    }

    if(hasNoPid){
      failed.push({offerId,reason:"no_product_id"});
      continue;
    }
    if(pids.size>1){
      failed.push({offerId,reason:"duplicate_product_id",productIds:Array.from(pids)});
      continue;
    }
    const productId=Array.from(pids)[0];
    if(hasArchived){
      failed.push({offerId,productId,reason:"archived"});
      continue;
    }
    if(hasArchivedUnknown){
      failed.push({offerId,productId,reason:"archived_unknown"});
      continue;
    }

    const entry={offerId,productId,archived:false,rating:getRating(repRow),count:getCount(repRow)};
    if(hasRatingUnknown){
      entry.ratingUnknown=true;
      ratingUnknown.push(offerId);
    }
    if(lowestBadRating!==null){
      ratingBelow.push({offerId,productId,rating:lowestBadRating,threshold});
    }
    if(hasBadCount){
      countMismatch.push({offerId,productId,actual:badCount,expected:expectedCount});
    }
    verified.push(entry);
  }

  const ok=verified.length>0&&missing.length===0&&failed.length===0&&ratingBelow.length===0&&countMismatch.length===0&&ratingUnknown.length===0;
  return{ok,verified,missing,failed,ratingBelow,countMismatch,ratingUnknown,ready:ok};
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function verifyListingLive(input){try{return verifyListingLive_raw(input)}catch(_e){
  const r=verifyListingLive_raw({});r.ok=false;r.ready=false;r.inputUnreadable=true;r.failed.push({offerId:"*",reason:"input_unreadable"});return r}}
async function verifyListingImportOnline(storeName,opts){
  /* opts 门禁（2026-12-23）：全部被采用字段拉取前单读快照，不可读 422 不调上游，
     不再误报分页异常；importItems 等核实字段同样拉取前拦截 */
  const snap=optsSnap(opts,["fetchFn","configOverride","maxPages","limit","visibility",
    "importItems","expectedOfferIds","expectedCount","minRating"]);
  if(snap.bad){const m="上架在线核实选项 "+snap.bad+" 不可读";
    return{ok:false,status:422,code:"invalid_options",ready:false,unverified:true,pages:0,
      truncated:false,reason:m,message:m}}
  opts=snap.v;
  try{
    // 上架后在线核实绝不能吃 30 秒缓存列表，避免误判未上架/已上架
    const lr=await fetchAllOnlineProducts(storeName,{
      fetchFn:opts.fetchFn,configOverride:opts.configOverride,
      maxPages:opts.maxPages,limit:opts.limit,visibility:opts.visibility,useCache:false});
    if(!lr.ok){
      return{ok:false,ready:false,unverified:true,pages:lr.pages||0,truncated:false,
        reason:"/v3/product/list 分页拉取失败（已拉 "+(lr.pages||0)+" 页）："+(lr.message||lr.code||"unknown")};
    }
    const base=verifyListingLive({importItems:opts.importItems,onlineRows:lr.items,
      expectedOfferIds:opts.expectedOfferIds,expectedCount:opts.expectedCount,minRating:opts.minRating});
    const verification={...base,pages:lr.pages,truncated:Boolean(lr.truncated)};
    if(lr.truncated){
      verification.ready=false;
      verification.unverified=true;
      verification.reason="/v3/product/list 分页已截断（共 "+lr.pages+" 页，未拉全量），不能确认为全量已就绪";
    }
    return verification;
  }catch(e){
    return{ok:false,ready:false,unverified:true,pages:0,truncated:false,
      reason:"/v3/product/list 分页异常："+(e&&e.message||String(e))};
  }
}

/* ---------- G5: 弹性加入复算守线 elasticJoinCheck（绝不自动加入，只复算拦截） ---------- */
function elasticJoinCheck_raw(input){
  const cfg=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const num=v=>{if(v==null||v==="")return null;const n=parsePrice(v);return Number.isFinite(n)?n:null};
  const hasVal=v=>v!==undefined&&v!==null&&v!=="";

  const pick=(...keys)=>{for(const k of keys){const v=cfg[k];if(hasVal(v))return v}return undefined};
  const rawJoinMax=pick("joinMaxPrice","actionMaxPrice","promoMaxPrice","requiredMaxPrice");
  const rawTargetCard=rawJoinMax===undefined?pick("targetCard","salePrice","elasticCardPrice"):undefined;
  const rawCurrentMax=cfg.currentMaxPrice;
  const currentMaxPrice=num(rawCurrentMax!=null?rawCurrentMax:cfg.maxPrice);
  const purchasePrice=num(cfg.purchasePrice);
  const commissionRate=num(cfg.commissionRate);
  const rawCardRatio=cfg.cardRatio;
  const hasCardRatio=hasVal(rawCardRatio);
  const cardRatioParsed=hasCardRatio?num(rawCardRatio):0.88;
  const cardRatioValid=cardRatioParsed!==null&&cardRatioParsed>=0.1&&cardRatioParsed<=1;
  const cardRatio=cardRatioValid?cardRatioParsed:null;
  const rawFreight=cfg.freight;
  const freightOverride=num(rawFreight);
  const weightGParsed=num(cfg.weightG);
  const weightG=weightGParsed!=null?weightGParsed:100;
  const rawTier=cfg.tier;
  const tierValid=!hasVal(rawTier)||rawTier==="now25"||rawTier==="vat20";
  const tier=rawTier==="vat20"?"vat20":"now25";
  const rawMinProfit=pick("minProfit","minNetProfit");
  const hasMinProfit=hasVal(rawMinProfit);
  const minProfitParsed=hasMinProfit?num(rawMinProfit):null;
  const minProfitValid=!hasMinProfit||(minProfitParsed!==null&&minProfitParsed>=0);
  const minProfit=minProfitValid?minProfitParsed:null;

  const blockers=[];
  if(!cardRatioValid)blockers.push("卡价比 cardRatio 须为 0.1–1（默认 0.88）");
  if(!tierValid)blockers.push("守线档位 tier 须为 now25 或 vat20");
  if(!minProfitValid)blockers.push("每件净利润下限 minProfit 须为不小于 0 的数字");

  let joinMaxPrice=null;
  let derivedMaxPrice=null;
  let maxPriceDerived=false;
  let targetCardVal=null;

  if(hasVal(rawJoinMax)){
    joinMaxPrice=num(rawJoinMax);
    if(joinMaxPrice===null||joinMaxPrice<0.01||joinMaxPrice>1e7)blockers.push("缺少有效的活动要求价 joinMaxPrice");
  }else if(hasVal(rawTargetCard)){
    const inv=elasticHighestForCard(rawTargetCard,hasCardRatio?rawCardRatio:0.88);
    if(inv.error){
      if(cardRatioValid)blockers.push(inv.error);
      else{
        const tcCheck=parsePrice(rawTargetCard);
        if(!Number.isFinite(tcCheck)||tcCheck<0.01||tcCheck>1e7)blockers.push("目标售价（弹性后卡价）须为大于 0 的数字");
      }
    }else{
      joinMaxPrice=inv.maxPrice;
      derivedMaxPrice=inv.maxPrice;
      maxPriceDerived=true;
      targetCardVal=inv.targetCard;
    }
  }else{
    blockers.push("缺少有效的活动要求价 joinMaxPrice 或目标售价 targetCard/salePrice");
  }

  if(purchasePrice===null||purchasePrice<=0)blockers.push("缺少有效的采购价 purchasePrice");
  if(commissionRate===null||commissionRate<0||commissionRate>0.9)blockers.push("缺少有效的佣金率 commissionRate");
  if(hasVal(rawFreight)){
    if(freightOverride===null||freightOverride<0)blockers.push("缺少有效的配送费 freight");
  }else if(weightGParsed===null||weightGParsed<=0){
    blockers.push("缺少配送费 freight 或毛重 weightG");
  }
  if(blockers.length){
    return{ok:false,tier,currentMaxPrice,joinMaxPrice,derivedMaxPrice,maxPriceDerived,
      targetCard:targetCardVal,cardPrice:null,salePrice:null,elasticCardPrice:null,
      profit:null,rate:null,profitAfterVat:null,rateAfterVat:null,
      priceBasis:ELASTIC_PRICE_BASIS,blockers,autoJoin:false};
  }

  const baseRes=calcAtMax({
    purchasePrice,weightG,
    lenCm:num(cfg.lenCm),widCm:num(cfg.widCm),heiCm:num(cfg.heiCm),
    commissionRate,cardRatio
  },joinMaxPrice);

  const freight=freightOverride!==null?r2(freightOverride):baseRes.freight;
  const profit=freightOverride!==null?r2(baseRes.proceeds-purchasePrice-freight):baseRes.profit;
  const rate=baseRes.proceeds>0?Math.round(profit/baseRes.proceeds*10000)/10000:null;
  const profitAfterVat=freightOverride!==null?r2(profit-baseRes.vat2027):baseRes.profitAfterVat;
  const rateAfterVat=baseRes.proceedsAfterVat>0?Math.round(profitAfterVat/baseRes.proceedsAfterVat*10000)/10000:null;

  const pct=v=>v===null?"N/A":(v*100).toFixed(2)+"%";
  if(tier==="now25"){
    if(rate===null||rate<0.25){
      const diff=rate===null?null:r2((0.25-rate)*100);
      blockers.push("纯利润率 "+pct(rate)+" 低于 now25 守线 25.00%"+(diff!==null?"（差 "+diff.toFixed(2)+"%）":""));
    }
  }else{
    if(rateAfterVat===null||rateAfterVat<0.20){
      const diff=rateAfterVat===null?null:r2((0.20-rateAfterVat)*100);
      blockers.push("税后利润率 "+pct(rateAfterVat)+" 低于 vat20 守线 20.00%"+(diff!==null?"（差 "+diff.toFixed(2)+"%）":""));
    }
  }
  if(minProfit!==null){
    const netProfit=tier==="vat20"?profitAfterVat:profit;
    if(netProfit<minProfit){
      const diff=r2(minProfit-netProfit);
      blockers.push("每件净利润 ¥"+netProfit.toFixed(2)+" 低于下限 ¥"+minProfit.toFixed(2)+"（差 ¥"+diff.toFixed(2)+"）");
    }
  }

  return{
    ok:blockers.length===0,
    tier,
    currentMaxPrice,
    joinMaxPrice:baseRes.maxPrice,
    derivedMaxPrice,
    maxPriceDerived,
    targetCard:targetCardVal,
    cardPrice:baseRes.cardPrice,
    salePrice:baseRes.salePrice,
    elasticCardPrice:baseRes.elasticCardPrice,
    freight,
    profit,
    rate,
    profitAfterVat,
    rateAfterVat,
    priceBasis:ELASTIC_PRICE_BASIS,
    blockers,
    autoJoin:false
  };
}

/* 导出纯函数入参门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报 ok */
function elasticJoinCheck(input){try{return elasticJoinCheck_raw(input)}catch(_e){
  const r=elasticJoinCheck_raw({});r.inputUnreadable=true;r.blockers.unshift("弹性加入复算输入不可读");return r}}
/* ---------- 今日上架实操新学（2026-12-23 用户令搬进微光） ----------
   6款实操：显微镜/火箭SD505/金属探测仪/水晶/磁力方块/投影手电筒。
   纯函数门禁，入参不可读 fail-closed 不编造、不误报通过。 */
const BADGE_SPRING_2027="НОВИНКА 2027 ВЕСНА";
const BADGE_TEACHING_GIFT_2027="ЛУЧШИЙ ОБУЧАЮЩИЙ ПОДАРОК 2027";
const GIFT_PACKAGING_RU="в подарочной упаковке";
/* 1 徽章按类目：只有服装春季徽章；教学礼物类教学徽章；其他未定不乱贴问用户 */
function badgeForCategory_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const catRaw=pureField(o,"category"),titleRaw=pureField(o,"title");
  if(catRaw===UNREADABLE||titleRaw===UNREADABLE)
    return{badge:null,kind:"unknown",position:"top-right",blocker:"类目不可读，徽章未定，待确认"};
  const text=((pureStr(catRaw)||"")+" "+(pureStr(titleRaw)||"")).toLowerCase();
  const clothing=/服装|童装|开衫|连衣裙|半裙|裙子|卫衣|睡衣|睡袍|衬衫|毛衣|针织衫|夹克|棒球服|长裤|短裤|裤子|t恤|одежд|платье|костюм|кардиган|толстовк|рубашк|брюк|юбк|куртк|футболк|пижам|халат/.test(text);
  const teaching=/教学|玩具|实验|显微镜|金属探测|磁力方块|磁力片|火箭投影|投影手电筒|水晶种植|望远镜|научн|эксперимент|микроскоп|металлоискатель|проектор|конструктор|кристалл|игрушк|обучающ|фонарь/.test(text);
  if(clothing&&teaching)
    return{badge:null,kind:"ambiguous",position:"top-right",blocker:"类目同时命中服装与教学礼物，徽章待用户确认，不静默取一"};
  if(clothing)return{badge:BADGE_SPRING_2027,kind:"clothing-spring",position:"top-right",blocker:null};
  if(teaching)return{badge:BADGE_TEACHING_GIFT_2027,kind:"teaching-gift",position:"top-right",blocker:null};
  return{badge:null,kind:"undecided",position:"top-right",blocker:"类目徽章未定，不乱贴春季徽章，待用户确认"}}
function badgeForCategory(input){try{return badgeForCategory_raw(input)}catch(_e){
  return{badge:null,kind:"unknown",position:"top-right",blocker:"类目不可读，徽章未定，待确认",inputUnreadable:true}}}
/* 2 赠礼字样标题图片同步；无额外赠品证据禁用«в подарок» */
function giftWordingCheck_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const tRaw=pureField(o,"titleRu"),aRaw=pureField(o,"imageAnnotationRu"),gRaw=pureField(o,"extraGiftEvidence"),pkRaw=pureField(o,"packagingEvidence");
  if(tRaw===UNREADABLE||aRaw===UNREADABLE||gRaw===UNREADABLE||pkRaw===UNREADABLE)
    return{ok:false,blockers:["赠礼字样输入不可读，未核"]};
  const homo={a:"а",o:"о",p:"р",c:"с",e:"е",x:"х",y:"у"};
  const norm=s=>(pureStr(s)||"").toLowerCase()
    .replace(/[\u200b-\u200f\ufeff\u00ad\u2060]/g,"")
    .replace(/[aopcexy]/g,ch=>homo[ch])
    .replace(/[\s\u00a0\-–—]+/g," ");
  const title=norm(tRaw),ann=norm(aRaw);
  const blockers=[];
  const misleading=s=>/(?:в подарок|в подарочек)(?![а-яё])/.test(s);
  if(gRaw!==true&&(misleading(title)||misleading(ann)))
    blockers.push("无额外赠品证据禁用«в подарок»，礼盒装用«"+GIFT_PACKAGING_RU+"»");
  const inTitle=title.includes(GIFT_PACKAGING_RU),inAnn=ann.includes(GIFT_PACKAGING_RU);
  if(pkRaw!==true&&(inTitle||inAnn))blockers.push("无礼盒装证据不得用赠礼字样");
  if(inTitle!==inAnn)blockers.push("赠礼字样标题与图片标注须同步（标题"+(inTitle?"有":"无")+"/图片"+(inAnn?"有":"无")+"）");
  return{ok:blockers.length===0,phrase:GIFT_PACKAGING_RU,inTitle,inAnnotation:inAnn,blockers}}
function giftWordingCheck(input){try{return giftWordingCheck_raw(input)}catch(_e){
  return{ok:false,blockers:["赠礼字样输入不可读，未核"],inputUnreadable:true}}}
/* 3 跨境证书逐份核：覆盖型号含本款+PASS才可展示检测参数；无证书不写检测结论 */
function certClaimGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const mRaw=pureField(o,"model"),cRaw=pureField(o,"certificates");
  if(mRaw===UNREADABLE||cRaw===UNREADABLE)
    return{claimsAllowed:false,paramImageAllowed:false,verified:[],blockers:["证书输入不可读，文案不写检测结论"]};
  const model=(pureStr(mRaw)||"").trim();
  const snap=pureArr(cRaw,100);
  if(snap.notArray||snap.bad||snap.truncated||!model)
    return{claimsAllowed:false,paramImageAllowed:false,verified:[],blockers:["证书未逐份核实或型号未明，文案不写检测结论"]};
  const validCal=(y,m,d)=>{
    if(m<1||m>12||d<1)return false;
    const dim=[31,(y%4===0&&(y%100!==0||y%400===0))?29:28,31,30,31,30,31,31,30,31,30,31];
    return d<=dim[m-1];
  };
  const parseIsoTz=s=>{
    if(typeof s!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(s);
    if(!m)return NaN;
    const y=+m[1],mo=+m[2],d=+m[3],hh=+m[4],mm=+m[5],ss=m[6]?+m[6]:0,ms=m[7]?+m[7].padEnd(3,"0"):0;
    if(!validCal(y,mo,d)||hh>23||mm>59||ss>59)return NaN;
    let off=0;
    if(m[8]!=="Z"){
      const oh=+m[10],om=+m[11];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;
      off=(m[9]==="+"?1:-1)*(oh*60+om)*60000;
    }
    return Date.UTC(y,mo-1,d,hh,mm,ss,ms)-off;
  };
  const parseExpiry=s=>{
    if(typeof s!=="string")return NaN;
    const dm=/^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
    if(dm){
      const y=+dm[1],mo=+dm[2],d=+dm[3];
      return validCal(y,mo,d)?Date.UTC(y,mo-1,d,23,59,59,999):NaN;
    }
    return parseIsoTz(s);
  };
  let nowMs=Date.now();
  if(Object.prototype.hasOwnProperty.call(o,"now")){
    const nRaw=pureField(o,"now");
    nowMs=nRaw===UNREADABLE?NaN:parseIsoTz(nRaw);
  }
  const EXP_KEYS=["expiresAt","validUntil","expiryDate","expires_at","valid_until"];
  const PH=new Set(["","-","--","—","–",".","。","/","\\","n/a","na","null","undefined","none","unknown","无","未知","未提供","待核","待确认"]);
  const isPh=v=>PH.has(String(v).trim().toLowerCase());
  const verified=[];
  for(const c of snap.items){
    if(!pureObj(c))continue;
    const modelsRaw=pureField(c,"models"),stdRaw=pureField(c,"standard"),
      resRaw=pureField(c,"result"),orgRaw=pureField(c,"org"),noRaw=pureField(c,"reportNo");
    if([modelsRaw,stdRaw,resRaw,orgRaw,noRaw].includes(UNREADABLE))continue;
    const ms=pureArr(modelsRaw,1000);
    if(ms.notArray||ms.bad||ms.truncated)continue;
    const covers=ms.items.some(x=>String(x).trim().toUpperCase()===model.toUpperCase());
    const pass=/^pass$/i.test((pureStr(resRaw)||"").trim());
    const stdS=(pureStr(stdRaw)||"").trim(),orgS=(pureStr(orgRaw)||"").trim(),noS=(pureStr(noRaw)||"").trim();
    if(!covers||!pass||!stdS||!orgS||!noS||isPh(stdS)||isPh(orgS)||isPh(noS))continue;
    let expOk=true;
    for(const k of EXP_KEYS){
      if(!Object.prototype.hasOwnProperty.call(c,k))continue;
      const ev=pureField(c,k);
      if(ev===UNREADABLE){expOk=false;break;}
      const expMs=parseExpiry(ev);
      if(!Number.isFinite(nowMs)||!Number.isFinite(expMs)||expMs<=nowMs){expOk=false;break;}
    }
    if(!expOk)continue;
    verified.push({standard:pureStr(stdRaw)||"",org:pureStr(orgRaw)||"",
      reportNo:pureStr(noRaw)||"",model,result:"PASS"})}
  if(!verified.length)
    return{claimsAllowed:false,paramImageAllowed:false,verified:[],
      blockers:["无覆盖型号"+model+"且PASS的跨境证书，文案不写检测结论、不做检测参数图"]};
  return{claimsAllowed:true,paramImageAllowed:true,verified,
    paramImageNote:"检测参数图照证书原文：标准/机构/报告号/PASS，不写EAC、不写成分无毒",blockers:[]}}
function certClaimGate(input){try{return certClaimGate_raw(input)}catch(_e){
  return{claimsAllowed:false,paramImageAllowed:false,verified:[],blockers:["证书输入不可读，文案不写检测结论"],inputUnreadable:true}}}
/* 4 规格实物对不上拦截：规格名≠规格图实物停下等用户确认 */
function specPhysicalMismatchGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const sRaw=pureField(o,"specName"),pRaw=pureField(o,"physicalName"),cRaw=pureField(o,"userConfirmed");
  if(sRaw===UNREADABLE||pRaw===UNREADABLE||cRaw===UNREADABLE)
    return{ok:false,blockers:["规格/实物输入不可读，未核，不提交"]};
  const spec=(pureStr(sRaw)||"").trim(),phys=(pureStr(pRaw)||"").trim();
  if(!spec||!phys)return{ok:false,blockers:["规格名或实物未核，不提交"]};
  if(spec!==phys&&cRaw!==true)
    return{ok:false,blockers:["规格与实物对不上（规格「"+spec+"」/实物「"+phys+"」），停下等用户选款确认，不擅自提交"]};
  return{ok:true,blockers:[]}}
function specPhysicalMismatchGate(input){try{return specPhysicalMismatchGate_raw(input)}catch(_e){
  return{ok:false,blockers:["规格/实物输入不可读，未核，不提交"],inputUnreadable:true}}}
/* 5 合并变体专属主图：每变体一张、互不重复 */
function variantMainImageGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const vRaw=pureField(o,"variants");
  if(vRaw===UNREADABLE)return{ok:false,blockers:["变体输入不可读，未核"]};
  const snap=pureArr(vRaw,1000);
  if(snap.notArray||snap.bad||snap.truncated||!snap.items.length)
    return{ok:false,blockers:["变体未明，每变体专属主图未核"]};
  const seen=new Map(),blockers=[];
  snap.items.forEach((v,i)=>{
    if(!pureObj(v)){blockers.push("变体"+(i+1)+"不可读");return}
    const nameRaw=pureField(v,"name"),imgRaw=pureField(v,"mainImage");
    if(nameRaw===UNREADABLE||imgRaw===UNREADABLE){blockers.push("变体"+(i+1)+"主图不可读");return}
    const name=pureStr(nameRaw)||("变体"+(i+1));
    const imgRawStr=(pureStr(imgRaw)||"").trim();
    if(!imgRawStr){blockers.push("变体「"+name+"」无专属主图");return}
    const imgKey=canonicalImageKey(imgRawStr);
    if(!imgKey){blockers.push("变体「"+name+"」主图须为 https");return}
    if(seen.has(imgKey))blockers.push("变体「"+name+"」与「"+seen.get(imgKey)+"」共用主图，须专属主图不串色");
    else seen.set(imgKey,name)});
  return{ok:blockers.length===0,variantCount:snap.items.length,blockers}}
function variantMainImageGate(input){try{return variantMainImageGate_raw(input)}catch(_e){
  return{ok:false,blockers:["变体输入不可读，未核"],inputUnreadable:true}}}
/* 6 弹性候选滞后巡查：候选未生成排巡查，出现即加入守卡价 */
function elasticPatrolPlan_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const inRaw=pureField(o,"inElastic"),candRaw=pureField(o,"candidateLimit"),cardRaw=pureField(o,"targetCardPrice");
  if(inRaw===UNREADABLE||candRaw===UNREADABLE||cardRaw===UNREADABLE)
    return{action:"recheck",blockers:["弹性状态不可读，巡查直读后再定"]};
  if(inRaw===true)return{action:"none",note:"已在弹性内，巡查守卡价",blockers:[]};
  if(inRaw!==false)return{action:"recheck",blockers:["inElastic 须直读为 true/false，巡查直读后再定"]};
  const parsePrice=(v)=>{
    let n=null;
    if(typeof v==="number")n=v;
    else if(typeof v==="string"){const s=v.trim();if(/^\d+(\.\d+)?$/.test(s))n=Number(s)}
    return Number.isFinite(n)&&n>=0.01&&n<=1e7?n:null;
  };
  const cand=parsePrice(candRaw),card=parsePrice(cardRaw);
  if(cand===null)return{action:"patrol",note:"弹性候选名单滞后未生成，巡查候选出现即加入守卡价"+(card?"¥"+card:""),blockers:[]};
  return{action:"join",candidateLimit:cand,targetCardPrice:card,
    note:"候选已出现，以限价¥"+cand+"加入守卡价"+(card?"¥"+card:"")+"；限价守不住不要硬加，等限价重算或单测后再定",blockers:[]}}
function elasticPatrolPlan(input){try{return elasticPatrolPlan_raw(input)}catch(_e){
  return{action:"recheck",blockers:["弹性状态不可读，巡查直读后再定"],inputUnreadable:true}}}
/* 7 ERP价格翻倍修正：实际≈2倍预期须API调回+直读验证 */
function priceDoublingCheck_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const eRaw=pureField(o,"expectedMaxPrice"),aRaw=pureField(o,"actualMaxPrice");
  if(eRaw===UNREADABLE||aRaw===UNREADABLE)
    return{doubled:false,action:"recheck",blockers:["价格输入不可读，直读后再定"]};
  const parsePrice=(v)=>{
    let n=null;
    if(typeof v==="number")n=v;
    else if(typeof v==="string"){
      const s=v.trim();
      if(/^\d+(\.\d+)?$/.test(s))n=Number(s);
    }
    return n!==null&&Number.isFinite(n)&&n>0&&n<1e9&&Math.round(n*100)/100>0?n:null;
  };
  const exp=parsePrice(eRaw);
  const act=parsePrice(aRaw);
  if(exp===null||act===null)return{doubled:false,action:"recheck",blockers:["预期/实际最高价未明，直读后再定"]};
  const ratio=act/exp;
  if(ratio>=1.8&&ratio<=2.2)
    return{doubled:true,ratio,action:"api-correct",
      note:"ERP提交价疑翻倍（预期¥"+exp+"/实际¥"+act+"），API调回预期并直读验证，盯价格回写",blockers:[]};
  if(Math.abs(ratio-1)>0.05)
    return{doubled:false,ratio,action:"review",note:"实际最高价偏离预期"+Math.round((ratio-1)*100)+"%，直读核活动状态",blockers:[]};
  return{doubled:false,ratio,action:"none",blockers:[]}}
function priceDoublingCheck(input){try{return priceDoublingCheck_raw(input)}catch(_e){
  return{doubled:false,action:"recheck",blockers:["价格输入不可读，直读后再定"],inputUnreadable:true}}}
/* ---------- 12-24维护只读/12-25全链验收门禁（2026-12-23） ----------
   纯函数，入参单读、不可读 fail-closed；unknown 不冒充 pass；只读验收出现写即整体 fail。 */
const MAINTENANCE_CHECKS=["health","loginBlackBox","products","orders","returns","prices","promotions","customerService","collectionBox"];
function gateStatusOf(v){
  if(v===true||v==="pass"||v==="ok")return"pass";
  if(v===false||v==="fail"||v==="failed")return"fail";
  return"unknown"}
function maintenanceReadonlyPlan_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const checksRaw=pureField(o,"checks"),writeRaw=pureField(o,"writeAttempted"),confirmRaw=pureField(o,"confirm");
  const items=[],blockers=[],nextActions=[];
  const addBlock=(code,item,detail)=>{blockers.push({code,item,detail});
    nextActions.push(item+"："+detail)};
  if(writeRaw===UNREADABLE||confirmRaw===UNREADABLE||checksRaw===UNREADABLE)
    addBlock("FIELD_UNKNOWN","input","维护只读输入不可读，直读后再验收");
  if(writeRaw===true)addBlock("READONLY_WRITE_ATTEMPT","input","只读验收出现写入尝试，整体不通过，查明写来源");
  if(confirmRaw===true)addBlock("READONLY_CONFIRM_PRESENT","input","只读验收出现 confirm=true，整体不通过");
  const checks=(checksRaw&&typeof checksRaw==="object"&&!Array.isArray(checksRaw))?checksRaw:{};
  if(pureField(checks,"writeAttempted")===true)addBlock("READONLY_WRITE_ATTEMPT","checks","容器层出现写入尝试，只读验收整体不通过");
  if(pureField(checks,"confirm")===true)addBlock("READONLY_CONFIRM_PRESENT","checks","容器层出现 confirm=true，只读验收整体不通过");
  const readItem=(name,raw)=>{
    if(raw===UNREADABLE){items.push({name,status:"unknown"});
      addBlock("CHECK_UNKNOWN",name,"核查结果不可读，补直读证据");return}
    const it=(raw&&typeof raw==="object"&&!Array.isArray(raw))?raw:null;
    if(it){
      const w=pureField(it,"writeAttempted"),c=pureField(it,"confirm"),s=pureField(it,"status");
      if(w===true)addBlock("READONLY_WRITE_ATTEMPT",name,"该项出现写入尝试，只读验收整体不通过");
      if(c===true)addBlock("READONLY_CONFIRM_PRESENT",name,"该项出现 confirm=true，只读验收整体不通过");
      if(w===UNREADABLE||c===UNREADABLE||s===UNREADABLE){items.push({name,status:"unknown"});
        addBlock("CHECK_UNKNOWN",name,"核查结果不可读，补直读证据");return}
      const st=gateStatusOf(s);items.push({name,status:st});
      if(st==="fail")addBlock("CHECK_FAILED",name,"核查未通过，处理后复验");
      else if(st==="unknown")addBlock("CHECK_UNKNOWN",name,"核查状态未明，补直读证据");
      return}
    const st=gateStatusOf(raw);items.push({name,status:st});
    if(st==="fail")addBlock("CHECK_FAILED",name,"核查未通过，处理后复验");
    else if(st==="unknown")addBlock("CHECK_UNKNOWN",name,"核查状态未明，补直读证据")};
  for(const name of MAINTENANCE_CHECKS)readItem(name,pureField(checks,name));
  const authRaw=pureField(checks,"storeAuth");
  if(authRaw===UNREADABLE||!(authRaw&&typeof authRaw==="object"&&!Array.isArray(authRaw))){
    items.push({name:"storeAuth",status:"unknown"});
    addBlock("STORE_AUTH_UNKNOWN","storeAuth","两店授权未逐店核，补直读")}
  else{
    if(pureField(authRaw,"writeAttempted")===true)addBlock("READONLY_WRITE_ATTEMPT","storeAuth","容器层出现写入尝试，只读验收整体不通过");
    if(pureField(authRaw,"confirm")===true)addBlock("READONLY_CONFIRM_PRESENT","storeAuth","容器层出现 confirm=true，只读验收整体不通过");
    for(const shop of["timelife","pocket"]){
    const raw=pureField(authRaw,shop);
    if(raw===undefined){items.push({name:"storeAuth."+shop,status:"unknown"});
      addBlock("STORE_AUTH_UNKNOWN","storeAuth."+shop,"该店授权未核，补直读")}
    else if(raw===null){items.push({name:"storeAuth."+shop,status:"unknown"});
      addBlock("STORE_AUTH_UNKNOWN","storeAuth."+shop,"该店授权未核，补直读")}
    else readItem("storeAuth."+shop,raw)}}
  const status=blockers.some(b=>b.code==="READONLY_WRITE_ATTEMPT"||b.code==="READONLY_CONFIRM_PRESENT"||b.code==="CHECK_FAILED")?"fail"
    :(items.every(i=>i.status==="pass")&&blockers.length===0?"pass":"unknown");
  return{status,ok:status==="pass",readOnly:true,items,blockers,nextActions}}
function maintenanceReadonlyPlan(input){try{return maintenanceReadonlyPlan_raw(input)}catch(_e){
  return{status:"unknown",ok:false,readOnly:true,items:[],inputUnreadable:true,
    blockers:[{code:"FIELD_UNKNOWN",item:"input",detail:"维护只读输入不可读"}],
    nextActions:["input：维护只读输入不可读，直读后再验收"]}}}
function oralDryRunChecklistGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const previewRaw=pureField(o,"preview"),submitRaw=pureField(o,"submitResult"),rulesRaw=pureField(o,"storeRules");
  const steps=[],blockers=[];
  const step=(name,status,code,detail,extra)=>{steps.push({name,status,...(code?{code}:{}),...(extra||{})});
    if(status!=="pass")blockers.push({code:code||"FIELD_UNKNOWN",item:name,detail})};
  const p=(previewRaw&&typeof previewRaw==="object"&&!Array.isArray(previewRaw))?previewRaw:null;
  const s=(submitRaw&&typeof submitRaw==="object"&&!Array.isArray(submitRaw))?submitRaw:null;
  const r=(rulesRaw&&typeof rulesRaw==="object"&&!Array.isArray(rulesRaw))?rulesRaw:null;
  if(!p||previewRaw===UNREADABLE)step("preview","unknown","FIELD_UNKNOWN","预览不可读，干跑未核");
  const pf=k=>p?pureField(p,k):UNREADABLE;
  const store=pf("store");
  if(typeof store==="string"&&store.trim())step("store","pass");
  else step("store",store===UNREADABLE?"unknown":"fail","STORE_UNCLEAR","店铺未明确，不落默认店");
  const sel=pf("selectedCount"),varc=pf("variantCount");
  if(Number.isInteger(sel)&&Number.isInteger(varc)&&sel>0&&sel===varc)step("variantCount","pass");
  else if(sel===UNREADABLE||varc===UNREADABLE)step("variantCount","unknown","FIELD_UNKNOWN","选中规格/变体数不可读");
  else step("variantCount","fail","VARIANT_COUNT_MISMATCH","变体数≠选中规格数");
  const mergeKeys=pf("mergeKeys");
  /* 单规格 count=1 无合并键是真实形态（无卡可并），仅 sel===varc===1 严格整数时豁免；
     多变体维持原口径不放松：键数=变体数、全非空同值。 */
  const singleVariant=sel===1&&varc===1;
  const validKey=k=>k!==null&&k!==undefined&&String(k).trim()!=="";
  if(singleVariant&&(mergeKeys===undefined||(Array.isArray(mergeKeys)&&mergeKeys.length===0)))
    step("mergeKey","pass",null,null,{mergeKeyExempt:true});
  else if(Array.isArray(mergeKeys)&&Number.isInteger(varc)&&mergeKeys.length===varc&&mergeKeys.length>0
    &&mergeKeys.every(k=>validKey(k)&&String(k)===String(mergeKeys[0])))
    step("mergeKey","pass");
  else if(mergeKeys===UNREADABLE)step("mergeKey","unknown","FIELD_UNKNOWN","合并键不可读");
  else step("mergeKey","fail","MERGE_KEY_MISMATCH",singleVariant
    ?"单变体合并键形态非法（须缺失/空数组/单个非空键）"
    :"合并键缺失或不一致，变体不会合并一卡");
  const rating=pf("rating");
  if(typeof rating==="number"&&Number.isFinite(rating)&&rating>80)step("rating","pass");
  else if(rating===UNREADABLE||typeof rating!=="number"||!Number.isFinite(rating))
    step("rating","unknown","FIELD_UNKNOWN","评级不可读");
  else step("rating","fail","RATING_NOT_ABOVE_80","评级须>80，现"+rating);
  const pBlockers=pf("blockers");
  if(Array.isArray(pBlockers)&&pBlockers.length===0)step("previewBlockers","pass");
  else if(pBlockers===UNREADABLE||!Array.isArray(pBlockers))
    step("previewBlockers","unknown","FIELD_UNKNOWN","预览 blockers 不可读");
  else step("previewBlockers","fail","PREVIEW_BLOCKERS_PRESENT","预览仍有 "+pBlockers.length+" 个阻塞项");
  const dry=s?pureField(s,"dryRun"):UNREADABLE,sub=s?pureField(s,"submitted"):UNREADABLE;
  if(dry===true)step("dryRun","pass");
  else if(dry===UNREADABLE||dry===undefined)step("dryRun","unknown","FIELD_UNKNOWN","dryRun 状态未明");
  else step("dryRun","fail","DRY_RUN_REQUIRED","干跑须 dryRun=true");
  if(sub===false)step("notSubmitted","pass");
  else if(sub===UNREADABLE||sub===undefined)step("notSubmitted","unknown","FIELD_UNKNOWN","submitted 状态未明");
  else step("notSubmitted","fail","ALREADY_SUBMITTED","干跑不得真提交，submitted 须为 false");
  const offerIds=pf("offerIds"),pattern=r?pureField(r,"offerPattern"):UNREADABLE;
  let re=null;
  if(pattern instanceof RegExp){try{re=new RegExp(pattern.source,pattern.flags.replace(/[gy]/g,""))}catch(_e){re=null}}
  else if(typeof pattern==="string"&&pattern){try{re=new RegExp(pattern)}catch(_e){re=null}}
  if(Array.isArray(offerIds)&&offerIds.length>0&&re&&offerIds.every(id=>typeof id==="string"&&re.test(id)))
    step("offerIds","pass");
  else if(offerIds===UNREADABLE||pattern===UNREADABLE||!re)
    step("offerIds","unknown","FIELD_UNKNOWN","货号或本店货号规则不可读");
  else step("offerIds","fail","SKU_STORE_MISMATCH","货号不符合本店格式（防串店）");
  const cents=v=>{if(typeof v!=="number"||!Number.isFinite(v)||v<=0)return null;
    const c=Math.round(v*100);return Math.abs(v*100-c)<1e-9?c:null};
  const card=cents(pf("cardPrice")),max=cents(pf("maxPrice")),old=cents(pf("oldPrice"));
  if(card!==null&&max!==null&&card<=max)step("cardPrice","pass");
  else if(card===null||max===null)step("cardPrice","unknown","FIELD_UNKNOWN","卡价/最高价不可读或精度非法");
  else step("cardPrice","fail","PRICE_LIMIT_EXCEEDED","卡价超过最高价");
  /* 划线分两态：提交态（缺省，fail-closed）划线=2×提交最高价精确成立；
     弹性后态最高价被弹性压低、划线未同步，只核划线≥最高价且必须标注来源，
     无标注/未知态不放行。priceState 精确匹配，不做大小写/空白归一。 */
  const priceStateRaw=pf("priceState");
  const priceState=priceStateRaw===undefined?"submit":priceStateRaw;
  if(priceStateRaw===UNREADABLE)
    step("oldPrice","unknown","FIELD_UNKNOWN","priceState 不可读，划线口径未明");
  else if(priceState!=="submit"&&priceState!=="elastic-post")
    step("oldPrice","fail","STRIKETHROUGH_MISMATCH","priceState 非法（仅 submit/elastic-post），划线口径未明不放行");
  else if(max===null||old===null)
    step("oldPrice","unknown","FIELD_UNKNOWN","最高价/划线价不可读或精度非法");
  else if(priceState==="submit"){
    if(old===max*2)step("oldPrice","pass",null,null,{priceState});
    else step("oldPrice","fail","STRIKETHROUGH_MISMATCH","提交态划线价须精确等于提交最高价2倍")}
  else{
    /* priceState 是调用方按弹性直读事实填的口径声明（同评级/费用，纯门禁无法上游验真），
       step 标注来源备审计；来源先清零宽/控制字符防冒充与日志注入。 */
    const oldPriceSource=pf("oldPriceSource");
    const cleanSource=typeof oldPriceSource==="string"
      ?oldPriceSource.replace(/[\u200b-\u200d\ufeff]/g,"").replace(/[\x00-\x1f\x7f]/g," ")
        .replace(/\s+/g," ").trim():"";
    if(oldPriceSource===UNREADABLE)
      step("oldPrice","unknown","FIELD_UNKNOWN","弹性后划线来源不可读");
    else if(old>=max&&cleanSource)
      step("oldPrice","pass",null,null,{priceState,oldPriceSource:cleanSource.slice(0,200)});
    else step("oldPrice","fail","STRIKETHROUGH_MISMATCH",
      "弹性后态划线须≥最高价且标注来源（oldPriceSource 非空）")}
  const currency=pf("currency");
  if(typeof currency==="string"&&currency.trim())step("currency","pass");
  else step("currency","unknown","FIELD_UNKNOWN","币种未明，金额不可核");
  const fees=pf("fees"),required=r?pureField(r,"requiredFees"):UNREADABLE;
  if(fees&&typeof fees==="object"&&!Array.isArray(fees)&&Array.isArray(required)&&required.length>0
    &&required.every(k=>{const v=pureField(fees,k);return typeof v==="number"&&Number.isFinite(v)&&v>=0
      &&Math.abs(v*100-Math.round(v*100))<1e-9}))
    step("fees","pass");
  else if(fees===UNREADABLE||required===UNREADABLE||!Array.isArray(required)||required.length===0)
    step("fees","unknown","FIELD_UNKNOWN","费用明细或必需费用规则不可读");
  else step("fees","fail","FEES_INCOMPLETE","费用明细缺项（配送/佣金/收单/电子服务费须齐）");
  const status=steps.some(x=>x.status==="fail")?"fail":(steps.every(x=>x.status==="pass")?"pass":"unknown");
  return{gate:"oralDryRun",status,ok:status==="pass",readyForUserConfirm:status==="pass",steps,blockers,
    nextActions:blockers.map(b=>b.item+"："+b.detail)}}
function oralDryRunChecklistGate(input){try{return stampGateSubject({...oralDryRunChecklistGate_raw(input),gate:"oralDryRun"},input,{previewStoreFallback:true})}catch(_e){
  return stampGateSubject({gate:"oralDryRun",status:"unknown",ok:false,readyForUserConfirm:false,steps:[],inputUnreadable:true,
    blockers:[{code:"FIELD_UNKNOWN",item:"input",detail:"干跑输入不可读"}],
    nextActions:["input：干跑输入不可读，直读后再验收"]},input,{previewStoreFallback:true})}}
function summaryContradiction(res){
  const sm=pureField(res,"summary");
  if(sm===undefined)return null;
  if(sm===UNREADABLE||!sm||typeof sm!=="object"||Array.isArray(sm))return"门禁 summary 非普通对象";
  for(const k of["ok","ready","acceptable","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep","readyForRealDevice","readyForFullChainAcceptance","readyForUserConfirm"]){
    const v=pureField(sm,k);
    if(v!==undefined&&v!==true)return"门禁 summary 旗标矛盾："+k+" 非 true"}
  for(const k of["inputUnreadable","executed","submitted","writeAttempted"]){
    const v=pureField(sm,k);
    if(v!==undefined&&v!==false)return"门禁 summary 旗标矛盾："+k+" 非 false"}
  const st=pureField(sm,"status");
  if(st!==undefined&&st!=="pass"&&st!=="ready")return"门禁 summary 状态矛盾：status 非 pass/ready";
  for(const k of["blockers","gaps"]){
    const v=pureField(sm,k);
    if(v!==undefined&&(!Array.isArray(v)||v.length>0))return"门禁 summary 旗标矛盾："+k+" 非空数组"}
  const t100=pureField(sm,"top100Status");
  if(t100!==undefined&&t100!=="passed"&&t100!=="not_required")return"门禁 summary 状态矛盾：top100Status 非 passed/not_required";
  for(const k of["failed","unknown"]){
    const v=pureField(sm,k);
    if(v!==undefined&&(!Number.isInteger(v)||v!==0))return"门禁 summary 计数矛盾："+k+" 异常"}
  const ps=pureField(sm,"passed"),tt=pureField(sm,"total");
  if(ps!==undefined&&(!Number.isInteger(ps)||ps<1))return"门禁 summary 计数矛盾：passed 非正整数";
  if(tt!==undefined&&(!Number.isInteger(tt)||tt<1))return"门禁 summary 计数矛盾：total 非正整数";
  if(ps!==undefined&&tt!==undefined&&ps!==tt)return"门禁 summary 计数矛盾：passed 与 total 不等";
  return null}
function gatePayloadContradiction(res){
  const bk=pureField(res,"blocked");
  if(bk!==undefined&&bk!==false)return"门禁旗标矛盾：blocked 非 false";
  for(const k of["dryRun","pass","success","valid","approved","verified"]){
    const v=pureField(res,k);
    if(v!==undefined&&v!==true)return"门禁旗标矛盾："+k+" 非 true"}
  const pd=pureField(res,"passed");
  if(pd!==undefined&&pd!==true&&(!Number.isInteger(pd)||pd<1))return"门禁旗标矛盾：passed 非 true 或正整数";
  for(const k of["confirm","mutated","wrote","realSubmit","awaitingSample","pending","incomplete"]){
    const v=pureField(res,k);
    if(v!==undefined&&v!==false)return"门禁旗标矛盾："+k+" 非 false"}
  const er=pureField(res,"error");
  if(er!==undefined&&er!==null&&er!=="")return"门禁旗标矛盾：error 非空";
  const fl=pureField(res,"failed");
  if(fl!==undefined&&fl!==0)return"门禁旗标矛盾：failed 非 0";
  const sa=pureField(res,"state");
  if(sa!==undefined&&sa!=="pass"&&sa!=="ready"&&sa!=="ok")return"门禁旗标矛盾：state 非通过态";
  const st=pureField(res,"status");
  if(st!==undefined&&st!=="pass"&&st!=="ready"&&st!=="ok")return"门禁旗标矛盾：status 非通过态";
  const gp=pureField(res,"gaps");
  if(gp!==undefined&&(!Array.isArray(gp)||gp.length>0))return"门禁 gaps 矛盾：存在未清空 gaps";
  return checkItemsFlagContradiction(res)}
function checkItemsFlagContradiction(res,depth=0,seen=new Set(),prefix=""){
  if(depth>32)return"门禁 "+prefix+"items 矛盾：items 嵌套过深";
  const it=pureField(res,"items");
  if(it!==undefined){
    if(!Array.isArray(it))return"门禁 "+prefix+"items 矛盾：items 非数组";
    for(const el of it){
      if(!el||typeof el!=="object"||Array.isArray(el))return"门禁 "+prefix+"items 矛盾：元素非对象";
      if(seen.has(el))return"门禁 "+prefix+"items 矛盾：items 存在循环引用";
      const est=pureField(el,"status");
      if(est!==undefined&&est!=="pass"&&est!=="ready"&&est!=="ok")return"门禁 "+prefix+"items 矛盾：存在未通过 item";
      for(const k of["ok","ready","readyForUserConfirm","acceptable","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
        const v=pureField(el,k);
        if(v!==undefined&&v!==true)return"门禁 "+prefix+"items 旗标矛盾："+k+" 非 true"}
      for(const k of["inputUnreadable","executed","submitted","writeAttempted","unknown","confirm","mutated","wrote","realSubmit","blocked","pending","incomplete","awaitingSample"]){
        const v=pureField(el,k);
        if(v!==undefined&&v!==false)return"门禁 "+prefix+"items 旗标矛盾："+k+" 非 false"}
      for(const k of["blockers","gaps"]){
        const v=pureField(el,k);
        if(v!==undefined&&(!Array.isArray(v)||v.length>0))return"门禁 "+prefix+"items 旗标矛盾："+k+" 非空数组"}
      const eer=pureField(el,"error");
      if(eer!==undefined&&eer!==null&&eer!=="")return"门禁 "+prefix+"items 旗标矛盾：error 非空";
      const efl=pureField(el,"failed");
      if(efl!==undefined&&efl!==0)return"门禁 "+prefix+"items 旗标矛盾：failed 非 0";
      const esa=pureField(el,"state");
      if(esa!==undefined&&esa!=="pass"&&esa!=="ready"&&esa!=="ok")return"门禁 "+prefix+"items 旗标矛盾：state 非通过态";
      seen.add(el);
      const subErr=checkItemsFlagContradiction(el,depth+1,seen,prefix);
      seen.delete(el);
      if(subErr)return subErr}}
  const sm=pureField(res,"summary");
  if(sm!==undefined&&sm!==UNREADABLE&&sm&&typeof sm==="object"&&!Array.isArray(sm)){
    if(seen.has(sm))return"门禁 "+prefix+"summary.items 矛盾：存在循环引用";
    seen.add(sm);
    const smErr=checkItemsFlagContradiction(sm,depth+1,seen,prefix+"summary.");
    seen.delete(sm);
    if(smErr)return smErr}
  return null}
function imageStageContradiction(res){
  const bc=pureField(res,"batchComplete");
  if(bc!==undefined&&bc!==true)return"生图门禁旗标矛盾：batchComplete 非 true";
  const sab=pureField(res,"sampleApprovedByUser");
  if(sab!==undefined&&sab!==true)return"生图门禁旗标矛盾：sampleApprovedByUser 非 true";
  const cnt=pureField(res,"counts");
  if(cnt!==undefined){
    if(cnt===UNREADABLE||!cnt||typeof cnt!=="object"||Array.isArray(cnt))return"生图门禁 counts 非普通对象";
    for(const k of["sampleReturned","batchReturned","batchTotal"]){
      const v=pureField(cnt,k);
      if(v!==undefined&&(!Number.isInteger(v)||v<0))return"生图门禁 counts 计数矛盾："+k+" 非非负整数"}
    const br=pureField(cnt,"batchReturned"),bt=pureField(cnt,"batchTotal");
    if(br!==undefined&&bt!==undefined&&br<bt)return"生图门禁 counts 计数矛盾：batchReturned 小于 batchTotal"}
  return null}
function checkItemsCheckedAt(res,nowMs,maxAgeMinutes,prefix="",depth=0,seen=new Set()){
  const basePath=prefix+"items";
  if(depth>32)
    return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+basePath+".checkedAt 嵌套过深（>32层）"};
  const validateCheckedAt=(obj,fieldPath)=>{
    const at=pureField(obj,"checkedAt");
    if(at===undefined)return null;
    if(!Number.isFinite(nowMs))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+fieldPath+" 基准时刻 now 非法，无法核验时效"};
    const atMs=parseStrictIsoMs(at);
    if(!Number.isFinite(atMs))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+fieldPath+" 非严格 ISO 带时区时间"};
    if(atMs>nowMs)
      return{code:"CHECKED_AT_IN_FUTURE",detail:"门禁结果 "+fieldPath+" 在未来，不可信"};
    if(nowMs-atMs>maxAgeMinutes*60000)
      return{code:"CHECKED_AT_EXPIRED",detail:"门禁结果 "+fieldPath+" 已超过 "+maxAgeMinutes+" 分钟有效期"};
    return null};
  const items=pureField(res,"items");
  if(items!==undefined){
    if(items===UNREADABLE||!Array.isArray(items)||items.length>10000)
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+basePath+" 非合法数组或超长"};
    if(seen.has(items))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+basePath+".checkedAt 存在循环引用"};
    seen.add(items);
    try{
      for(let i=0;i<items.length;i++){
        const it=items[i];
        const itemPath=basePath+"["+i+"]";
        if(!it||typeof it!=="object"||Array.isArray(it))
          return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+itemPath+" 非普通对象"};
        if(seen.has(it))
          return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+itemPath+".checkedAt 存在循环引用"};
        const atErr=validateCheckedAt(it,itemPath+".checkedAt");
        if(atErr)return atErr;
        seen.add(it);
        try{
          const subErr=checkItemsCheckedAt(it,nowMs,maxAgeMinutes,itemPath+".",depth+1,seen);
          if(subErr)return subErr}
        finally{seen.delete(it)}}
    }finally{seen.delete(items)}}
  const summary=pureField(res,"summary");
  if(summary!==undefined&&summary!==UNREADABLE&&summary&&typeof summary==="object"&&!Array.isArray(summary)){
    if(seen.has(summary))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 "+prefix+"summary.items.checkedAt 存在循环引用"};
    seen.add(summary);
    try{
      const summErr=checkItemsCheckedAt(summary,nowMs,maxAgeMinutes,prefix+"summary.",depth+1,seen);
      if(summErr)return summErr;
      const summAtErr=validateCheckedAt(summary,prefix+"summary.checkedAt");
      if(summAtErr)return summAtErr}
    finally{seen.delete(summary)}}
  return null}
function checkGateCheckedAt(res,nowMs,maxAgeMinutes){
  const at=pureField(res,"checkedAt");
  if(at!==undefined){
    if(!Number.isFinite(nowMs))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果带 checkedAt 但基准时刻 now 非法，无法核验时效"};
    const atMs=parseStrictIsoMs(at);
    if(!Number.isFinite(atMs))
      return{code:"CHECKED_AT_INVALID",detail:"门禁结果 checkedAt 非严格 ISO 带时区时间"};
    if(atMs>nowMs)
      return{code:"CHECKED_AT_IN_FUTURE",detail:"门禁结果 checkedAt 在未来，不可信"};
    if(nowMs-atMs>maxAgeMinutes*60000)
      return{code:"CHECKED_AT_EXPIRED",detail:"门禁结果 checkedAt 已超过 "+maxAgeMinutes+" 分钟有效期"}}
  return checkItemsCheckedAt(res,nowMs,maxAgeMinutes)}
function normalizeSubjectItemId(v){
  if(v===undefined)return{present:false,valid:true,value:undefined};
  if(v===UNREADABLE)return{present:true,valid:false,reason:"itemId不可读"};
  if(typeof v==="number"){
    if(Number.isFinite(v)){const s=String(v);return s.length<=200?{present:true,valid:true,value:s}:{present:true,valid:false,reason:"itemId超长"}}
    return{present:true,valid:false,reason:"itemId非有限数字"}}
  if(typeof v==="string"){
    const s=v.trim();
    if(!s.length)return{present:true,valid:false,reason:"itemId为空"};
    if(s.length>200)return{present:true,valid:false,reason:"itemId超长"};
    return{present:true,valid:true,value:s}}
  return{present:true,valid:false,reason:"itemId类型非法"}}
const SUBJECT_STORE_ALIASES={old:"old",timelife:"old","timelife gear":"old","老店":"old",new:"new",pocket:"new","口袋里的纽扣":"new","пуговка в кармашке":"new","新店":"new"};
function normalizeSubjectStore(v){
  if(v===undefined)return{present:false,valid:true,value:undefined};
  if(v===UNREADABLE)return{present:true,valid:false,reason:"store不可读"};
  if(typeof v!=="string")return{present:true,valid:false,reason:"store类型非法"};
  const s=v.trim();
  if(!s.length)return{present:true,valid:false,reason:"store为空"};
  const low=s.toLowerCase();
  return{present:true,valid:true,value:SUBJECT_STORE_ALIASES[low]||low}}
function stampGateCheckedAt(res,input){
  if(!res||typeof res!=="object"||Array.isArray(res))return res;
  let ms=NaN;
  if(input&&typeof input==="object"&&!Array.isArray(input)){
    const nowRaw=pureField(input,"now");
    ms=parseStrictIsoMs(nowRaw)}
  if(!Number.isFinite(ms))ms=Date.now();
  res.checkedAt=new Date(ms).toISOString();
  return res}
function stampGateSubject(res,input,opts){
  if(!res||typeof res!=="object"||Array.isArray(res))return res;
  stampGateCheckedAt(res,input);
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  if(!o)return res;
  const topItem=normalizeSubjectItemId(pureField(o,"itemId"));
  const topStore=normalizeSubjectStore(pureField(o,"store"));
  const subjRaw=pureField(o,"subject");
  const subjObj=(subjRaw&&subjRaw!==UNREADABLE&&typeof subjRaw==="object"&&!Array.isArray(subjRaw))?subjRaw:null;
  const subItem=subjObj?normalizeSubjectItemId(pureField(subjObj,"itemId")):{present:false,valid:true,value:undefined};
  const subStore=subjObj?normalizeSubjectStore(pureField(subjObj,"store")):{present:false,valid:true,value:undefined};
  let prevStore={present:false,valid:true,value:undefined};
  if(opts&&opts.previewStoreFallback){
    const prevRaw=pureField(o,"preview");
    const prevObj=(prevRaw&&prevRaw!==UNREADABLE&&typeof prevRaw==="object"&&!Array.isArray(prevRaw))?prevRaw:null;
    if(prevObj)prevStore=normalizeSubjectStore(pureField(prevObj,"store"))}
  const itemId=(topItem.present&&topItem.valid)?topItem.value:((subItem.present&&subItem.valid)?subItem.value:undefined);
  const store=(topStore.present&&topStore.valid)?topStore.value:((subStore.present&&subStore.valid)?subStore.value:((prevStore.present&&prevStore.valid)?prevStore.value:undefined));
  if(itemId!==undefined)res.itemId=itemId;
  if(store!==undefined)res.store=store;
  return res}
function checkFullChainSubjects(slots){
  const errs=[],itemIds=new Map(),stores=new Map();
  for(const[source,res]of slots){
    if(res===UNREADABLE||!res||typeof res!=="object"||Array.isArray(res))continue;
    const subjRaw=pureField(res,"subject");
    if(subjRaw!==undefined&&(subjRaw===UNREADABLE||!subjRaw||typeof subjRaw!=="object"||Array.isArray(subjRaw))){
      errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 subject 非普通对象或不可读"})}
    const subjObj=(subjRaw&&subjRaw!==UNREADABLE&&typeof subjRaw==="object"&&!Array.isArray(subjRaw))?subjRaw:null;
    const topItem=normalizeSubjectItemId(pureField(res,"itemId"));
    const topStore=normalizeSubjectStore(pureField(res,"store"));
    const subItem=subjObj?normalizeSubjectItemId(pureField(subjObj,"itemId")):{present:false,valid:true,value:undefined};
    const subStore=subjObj?normalizeSubjectStore(pureField(subjObj,"store")):{present:false,valid:true,value:undefined};
    if(topItem.present&&!topItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果顶层 "+topItem.reason});
    if(subItem.present&&!subItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 subject."+subItem.reason});
    if(topStore.present&&!topStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果顶层 "+topStore.reason});
    if(subStore.present&&!subStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 subject."+subStore.reason});
    if(topItem.present&&topItem.valid&&subItem.present&&subItem.valid&&topItem.value!==subItem.value){
      errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果顶层与 subject.itemId 冲突："+topItem.value+" vs "+subItem.value})}
    if(topStore.present&&topStore.valid&&subStore.present&&subStore.valid&&topStore.value!==subStore.value){
      errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果顶层与 subject.store 冲突："+topStore.value+" vs "+subStore.value})}
    const effItem=(topItem.present&&topItem.valid)?topItem.value:((subItem.present&&subItem.valid)?subItem.value:undefined);
    if(effItem!==undefined&&!itemIds.has(effItem))itemIds.set(effItem,source);
    const effStore=(topStore.present&&topStore.valid)?topStore.value:((subStore.present&&subStore.valid)?subStore.value:undefined);
    if(effStore!==undefined&&!stores.has(effStore))stores.set(effStore,source);
    const seen=new Set([res]);
    const checkItems=(arr,arrPath,arrSource,depth)=>{
      if(arr===UNREADABLE||!Array.isArray(arr)||arr.length>10000){
        errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+arrPath+" 非数组、不可读或超长"});
        return}
      for(let i=0;i<arr.length;i++){
        const it=arr[i];
        const elemPath=arrPath+"["+i+"]";
        if(!it||typeof it!=="object"||Array.isArray(it)){
          errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+" 非普通对象"});
          continue}
        if(seen.has(it)){
          errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+" 存在循环引用"});
          continue}
        if(depth>32){
          errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+" 嵌套深度超过上限(32)"});
          continue}
        const itSubjRaw=pureField(it,"subject");
        if(itSubjRaw!==undefined&&(itSubjRaw===UNREADABLE||!itSubjRaw||typeof itSubjRaw!=="object"||Array.isArray(itSubjRaw))){
          errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+".subject 非普通对象或不可读"})}
        const itSubjObj=(itSubjRaw&&itSubjRaw!==UNREADABLE&&typeof itSubjRaw==="object"&&!Array.isArray(itSubjRaw))?itSubjRaw:null;
        const itTopItem=normalizeSubjectItemId(pureField(it,"itemId"));
        const itTopStore=normalizeSubjectStore(pureField(it,"store"));
        const itSubItem=itSubjObj?normalizeSubjectItemId(pureField(itSubjObj,"itemId")):{present:false,valid:true,value:undefined};
        const itSubStore=itSubjObj?normalizeSubjectStore(pureField(itSubjObj,"store")):{present:false,valid:true,value:undefined};
        if(itTopItem.present&&!itTopItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+" 顶层 "+itTopItem.reason});
        if(itSubItem.present&&!itSubItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+".subject."+itSubItem.reason});
        if(itTopStore.present&&!itTopStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+" 顶层 "+itTopStore.reason});
        if(itSubStore.present&&!itSubStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 "+elemPath+".subject."+itSubStore.reason});
        if(itTopItem.present&&itTopItem.valid&&itSubItem.present&&itSubItem.valid&&itTopItem.value!==itSubItem.value){
          errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果 "+elemPath+" 顶层与 subject.itemId 冲突："+itTopItem.value+" vs "+itSubItem.value})}
        if(itTopStore.present&&itTopStore.valid&&itSubStore.present&&itSubStore.valid&&itTopStore.value!==itSubStore.value){
          errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果 "+elemPath+" 顶层与 subject.store 冲突："+itTopStore.value+" vs "+itSubStore.value})}
        const itEffItem=(itTopItem.present&&itTopItem.valid)?itTopItem.value:((itSubItem.present&&itSubItem.valid)?itSubItem.value:undefined);
        if(itEffItem!==undefined&&!itemIds.has(itEffItem))itemIds.set(itEffItem,arrSource);
        const itEffStore=(itTopStore.present&&itTopStore.valid)?itTopStore.value:((itSubStore.present&&itSubStore.valid)?itSubStore.value:undefined);
        if(itEffStore!==undefined&&!stores.has(itEffStore))stores.set(itEffStore,arrSource);
        const subItemsRaw=pureField(it,"items");
        if(subItemsRaw!==undefined){
          seen.add(it);
          checkItems(subItemsRaw,elemPath+".items",arrSource+".items",depth+1);
          seen.delete(it)}}};
    const itemsRaw=pureField(res,"items");
    if(itemsRaw!==undefined)checkItems(itemsRaw,"items",source+".items",1);
    const sumRaw=pureField(res,"summary");
    if(sumRaw!==undefined){
      if(sumRaw===UNREADABLE||!sumRaw||typeof sumRaw!=="object"||Array.isArray(sumRaw)){
        errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary 非普通对象或不可读"})}
      else{
        const sumSource=source+".summary";
        const sumSubjRaw=pureField(sumRaw,"subject");
        if(sumSubjRaw!==undefined&&(sumSubjRaw===UNREADABLE||!sumSubjRaw||typeof sumSubjRaw!=="object"||Array.isArray(sumSubjRaw))){
          errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary.subject 非普通对象或不可读"})}
        const sumSubjObj=(sumSubjRaw&&sumSubjRaw!==UNREADABLE&&typeof sumSubjRaw==="object"&&!Array.isArray(sumSubjRaw))?sumSubjRaw:null;
        const sumTopItem=normalizeSubjectItemId(pureField(sumRaw,"itemId"));
        const sumTopStore=normalizeSubjectStore(pureField(sumRaw,"store"));
        const sumSubItem=sumSubjObj?normalizeSubjectItemId(pureField(sumSubjObj,"itemId")):{present:false,valid:true,value:undefined};
        const sumSubStore=sumSubjObj?normalizeSubjectStore(pureField(sumSubjObj,"store")):{present:false,valid:true,value:undefined};
        if(sumTopItem.present&&!sumTopItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary 顶层 "+sumTopItem.reason});
        if(sumSubItem.present&&!sumSubItem.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary.subject."+sumSubItem.reason});
        if(sumTopStore.present&&!sumTopStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary 顶层 "+sumTopStore.reason});
        if(sumSubStore.present&&!sumSubStore.valid)errs.push({source,code:"SUBJECT_INVALID",detail:"门禁结果 summary.subject."+sumSubStore.reason});
        if(sumTopItem.present&&sumTopItem.valid&&sumSubItem.present&&sumSubItem.valid&&sumTopItem.value!==sumSubItem.value){
          errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果 summary 顶层与 summary.subject.itemId 冲突："+sumTopItem.value+" vs "+sumSubItem.value})}
        if(sumTopStore.present&&sumTopStore.valid&&sumSubStore.present&&sumSubStore.valid&&sumTopStore.value!==sumSubStore.value){
          errs.push({source,code:"SUBJECT_MISMATCH",detail:"门禁结果 summary 顶层与 summary.subject.store 冲突："+sumTopStore.value+" vs "+sumSubStore.value})}
        const sumEffItem=(sumTopItem.present&&sumTopItem.valid)?sumTopItem.value:((sumSubItem.present&&sumSubItem.valid)?sumSubItem.value:undefined);
        if(sumEffItem!==undefined&&!itemIds.has(sumEffItem))itemIds.set(sumEffItem,sumSource);
        const sumEffStore=(sumTopStore.present&&sumTopStore.valid)?sumTopStore.value:((sumSubStore.present&&sumSubStore.valid)?sumSubStore.value:undefined);
        if(sumEffStore!==undefined&&!stores.has(sumEffStore))stores.set(sumEffStore,sumSource);
        const sumItemsRaw=pureField(sumRaw,"items");
        if(sumItemsRaw!==undefined){
          seen.add(sumRaw);
          checkItems(sumItemsRaw,"summary.items",sumSource+".items",1);
          seen.delete(sumRaw)}}}}
  if(itemIds.size>1)errs.push({source:"input",code:"SUBJECT_MISMATCH",detail:"跨槽位主体混搭(itemId)："+[...itemIds.entries()].map(([v,s])=>s+"="+v).join(", ")});
  if(stores.size>1)errs.push({source:"input",code:"SUBJECT_MISMATCH",detail:"跨槽位主体混搭(store)："+[...stores.entries()].map(([v,s])=>s+"="+v).join(", ")});
  return errs}
function resolveMaxSpreadMinutes(raw){
  return(typeof raw==="number"&&Number.isFinite(raw)&&raw>0)?Math.min(raw,1440):60}
function checkFullChainCheckedAtSpread(slots,maxSpreadMinutes){
  const times=[];
  for(const pair of slots){
    const res=pair&&pair[1];
    if(res===UNREADABLE||!res||typeof res!=="object"||Array.isArray(res))continue;
    const ca=pureField(res,"checkedAt");
    if(ca===undefined||ca===UNREADABLE)continue;
    const ms=parseStrictIsoMs(ca);
    if(Number.isFinite(ms))times.push(ms)}
  if(times.length<2)return null;
  let minMs=times[0],maxMs=times[0];
  for(let i=1;i<times.length;i++){
    if(times[i]<minMs)minMs=times[i];
    if(times[i]>maxMs)maxMs=times[i]}
  if(maxMs-minMs>maxSpreadMinutes*60000){
    return{code:"CHECKED_AT_SPREAD",detail:"跨槽 checkedAt 跨度超过 "+maxSpreadMinutes+" 分钟，非同一轮验收结果，须同轮重跑"}}
  return null}
function fullChainAcceptanceGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const nowRaw=pureField(o,"now"),ageRaw=pureField(o,"maxAgeMinutes"),spreadRaw=pureField(o,"maxSpreadMinutes");
  const gateNowMs=nowRaw===undefined?Date.now():parseStrictIsoMs(nowRaw);
  const gateMaxAge=(typeof ageRaw==="number"&&Number.isFinite(ageRaw)&&ageRaw>0)?Math.min(ageRaw,1440):1440;
  const gateMaxSpread=resolveMaxSpreadMinutes(spreadRaw);
  const c=pureField(o,"collectionResult"),p=pureField(o,"pricingResult"),
    img=pureField(o,"imageResult"),m=pureField(o,"maintenanceResult"),d=pureField(o,"oralDryRunResult"),
    mk=pureField(o,"marketResult"),ui=pureField(o,"uiResult");
  const gaps=[],seen=new Set();
  const checkIdentity=(source,res)=>{
    if(seen.has(res)){gaps.push({source,status:"fail",code:"STAGE_IDENTITY_MISMATCH",detail:"门禁结果对象在多个阶段槽位复用"});return false}
    seen.add(res);
    if(pureField(res,"gate")!==source){gaps.push({source,status:"fail",code:"STAGE_IDENTITY_MISMATCH",detail:"门禁阶段身份缺失或不匹配：gate"});return false}
    for(const k of["stageId","gateName"]){
      const v=pureField(res,k);
      if(v!==undefined&&v!==source){gaps.push({source,status:"fail",code:"STAGE_IDENTITY_MISMATCH",detail:"门禁阶段身份不匹配："+k});return false}}
    return true};
  const pushGaps=(source,status,bl)=>{
    if(Array.isArray(bl)&&bl.length)for(const b of bl.slice(0,100)){
      const bc=b&&typeof b==="object"?pureField(b,"code"):undefined;
      const bd=b&&typeof b==="object"?pureField(b,"detail"):undefined;
      gaps.push({source,status,code:typeof bc==="string"&&bc?bc:"FIELD_UNKNOWN",
        detail:typeof bd==="string"&&bd?bd:"未通过"})}
    else gaps.push({source,status,code:"FIELD_UNKNOWN",detail:"未通过且无 blocker 明细"})};
  const takeStatus=(source,res)=>{
    if(res===UNREADABLE||!(res&&typeof res==="object"&&!Array.isArray(res))){
      gaps.push({source,status:"unknown",code:"FIELD_UNKNOWN",detail:"门禁结果缺失或不可读"});return"unknown"}
    if(!checkIdentity(source,res))return"fail";
    const st=pureField(res,"status"),bl=pureField(res,"blockers");
    let status;
    if(st==="fail"||st==="blocked")status="fail";
    else if(st==="pass"||st==="ready"){
      if(!Array.isArray(bl))status="unknown";
      else status=bl.length?"fail":"pass";
    }else status="unknown";
    if(status!=="pass"){pushGaps(source,status,bl);return status}
    for(const k of["ok","ready","readyForUserConfirm","acceptable","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
      const v=pureField(res,k);
      if(v!==undefined&&v!==true){
        gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:"门禁旗标矛盾："+k+" 非 true"});
        return"fail"}}
    for(const k of["inputUnreadable","executed","submitted","writeAttempted","unknown"]){
      const v=pureField(res,k);
      if(v!==undefined&&v!==false){
        gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:"门禁旗标矛盾："+k+" 非 false"});
        return"fail"}}
    const smErr=summaryContradiction(res)||gatePayloadContradiction(res);
    if(smErr){gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:smErr});return"fail"}
    const caErr=checkGateCheckedAt(res,gateNowMs,gateMaxAge);
    if(caErr){gaps.push({source,status:"fail",code:caErr.code,detail:caErr.detail});return"fail"}
    return"pass"};
  const takeImage=(source,res)=>{
    if(res===UNREADABLE||!(res&&typeof res==="object"&&!Array.isArray(res))){
      gaps.push({source,status:"unknown",code:"FIELD_UNKNOWN",detail:"门禁结果缺失或不可读"});return"unknown"}
    if(!checkIdentity(source,res))return"fail";
    const ok=pureField(res,"ok"),stage=pureField(res,"stage"),bl=pureField(res,"blockers");
    if(stage==="sample"||stage==="ready_for_user_approval"||stage==="awaiting_sample"){
      gaps.push({source,status:"fail",code:"IMAGE_SAMPLE_ONLY",detail:"生图仅样张或待批阶段，批量未完成"});
      return"fail"}
    let status;
    if(ok===false)status="fail";
    else if(ok===true&&(stage==="batch"||stage==="batch_unlocked")){
      if(!Array.isArray(bl))status="unknown";
      else status=bl.length?"fail":"pass";
    }else status="unknown";
    if(status!=="pass"){pushGaps(source,status,bl);return status}
    for(const k of["ok","ready","readyForUserConfirm","acceptable","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
      const v=pureField(res,k);
      if(v!==undefined&&v!==true){
        gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:"门禁旗标矛盾："+k+" 非 true"});
        return"fail"}}
    for(const k of["inputUnreadable","executed","submitted","writeAttempted","unknown"]){
      const v=pureField(res,k);
      if(v!==undefined&&v!==false){
        gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:"门禁旗标矛盾："+k+" 非 false"});
        return"fail"}}
    const smErr=summaryContradiction(res)||gatePayloadContradiction(res)||imageStageContradiction(res);
    if(smErr){gaps.push({source,status:"fail",code:"FLAG_CONTRADICTION",detail:smErr});return"fail"}
    const caErr=checkGateCheckedAt(res,gateNowMs,gateMaxAge);
    if(caErr){gaps.push({source,status:"fail",code:caErr.code,detail:caErr.detail});return"fail"}
    return"pass"};
  const statuses=[
    takeStatus("collection",c),
    takeStatus("pricing",p),
    takeImage("image",img),
    takeStatus("maintenance",m),
    takeStatus("oralDryRun",d),
    takeStatus("market",mk),
    takeStatus("ui",ui)
  ];
  const slotPairs=[["collection",c],["pricing",p],["image",img],["maintenance",m],["oralDryRun",d],["market",mk],["ui",ui]];
  for(const e of checkFullChainSubjects([["input",o],...slotPairs])){
    gaps.push({source:e.source,status:"fail",code:e.code,detail:e.detail});
    statuses.push("fail")}
  const spreadErr=checkFullChainCheckedAtSpread([["input",o],...slotPairs],gateMaxSpread);
  if(spreadErr){
    gaps.push({source:"input",status:"fail",code:spreadErr.code,detail:spreadErr.detail});
    statuses.push("fail")}
  const topCaErr=checkGateCheckedAt(o,gateNowMs,gateMaxAge);
  if(topCaErr){
    gaps.push({source:"input",status:"fail",code:topCaErr.code,detail:topCaErr.detail});
    statuses.push("fail")}
  for(const k of["submitted","oralDryRunSubmitted","writeAttempted","executed","confirm"]){
    const v=pureField(o,k);
    if(v!==undefined&&v!==false){
      gaps.push({source:"input",status:"fail",code:"FLAG_CONTRADICTION",detail:"全链顶层旗标矛盾："+k+" 非 false"});
      statuses.push("fail")}}
  const topStatus=pureField(o,"status");
  if(topStatus!==undefined&&topStatus!=="pass"&&topStatus!=="ready"){
    gaps.push({source:"input",status:"fail",code:"FLAG_CONTRADICTION",detail:"全链顶层旗标矛盾：status 非 pass/ready"});
    statuses.push("fail")}
  const topOk=pureField(o,"ok");
  if(topOk!==undefined&&topOk!==true){
    gaps.push({source:"input",status:"fail",code:"FLAG_CONTRADICTION",detail:"全链顶层旗标矛盾：ok 非 true"});
    statuses.push("fail")}
  for(const k of["ready","acceptable","readyForUserConfirm","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
    const v=pureField(o,k);
    if(v!==undefined&&v!==true){
      gaps.push({source:"input",status:"fail",code:"FLAG_CONTRADICTION",detail:"全链顶层旗标矛盾："+k+" 非 true"});
      statuses.push("fail")}}
  const acceptable=statuses.every(s=>s==="pass");
  return{status:acceptable?"pass":(statuses.includes("fail")?"fail":"unknown"),
    ok:acceptable,acceptable,gaps,
    nextActions:gaps.map(g=>g.source+"："+g.detail)}}
function fullChainAcceptanceGate(input){try{return fullChainAcceptanceGate_raw(input)}catch(_e){
  return{status:"unknown",ok:false,acceptable:false,inputUnreadable:true,
    gaps:[{source:"input",status:"unknown",code:"FIELD_UNKNOWN",detail:"全链输入不可读"}],
    nextActions:["input：全链输入不可读，直读后再验收"]}}}
/* ---------- G6: 价守望登记 buildPriceWatchEntry ---------- */
function normalizeWatchStoreName(raw){
  if(typeof raw!=="string")return"";
  const s=raw.trim();
  if(!s)return"";
  if(s==="old"||s==="老店"||/^TimeLife\s*Gear$/i.test(s))return"TimeLife Gear";
  if(s==="new"||s==="新店"||s==="口袋里的纽扣"||s==="Пуговка в кармашке")return"口袋里的纽扣";
  return"";
}
function buildPriceWatchEntry_raw(input){
  const cfg=(input&&typeof input==="object")?input:{};
  const num=v=>{
    if(typeof v==="number")return Number.isFinite(v)?v:null;
    if(typeof v==="string"){
      const s=v.trim();
      if(!/^-?\d+(\.\d+)?$/.test(s))return null;
      const n=Number(s);
      return Number.isFinite(n)?n:null;
    }
    return null;
  };
  const _oid=cfg.offerId;const _rawOid=_oid!=null?_oid:cfg.offer_id;const offerId=typeof _rawOid==="string"?_rawOid.trim():"";
  const store=normalizeWatchStoreName(cfg.store);
  const posR2=v=>{const n=num(v);if(n===null||n<=0||n>1e7)return null;const r=r2(n);return r>0&&r<=1e7?r:null;};
  const nonNegR2=v=>{const n=num(v);if(n===null||n<0||n>1e7)return null;const r=r2(n);return r>=0&&r<=1e7?(r===0?0:r):null;};
  const rateNum=v=>{const n=num(v);return n!==null&&n>=0&&n<=0.9?(n===0?0:n):null;};
  const purchasePrice=posR2(cfg.purchasePrice);
  const freight=nonNegR2(cfg.freight);
  const commissionRate=rateNum(cfg.commissionRate);
  const maxPrice=posR2(cfg.maxPrice);
  const stockRaw=num(cfg.stock);
  const stock=stockRaw!==null&&Number.isInteger(stockRaw)&&stockRaw>=0?stockRaw:null;

  const missing=[];
  if(!offerId)missing.push("offerId");
  if(!store)missing.push("store");
  if(purchasePrice===null)missing.push("purchasePrice");
  if(freight===null)missing.push("freight");
  if(commissionRate===null)missing.push("commissionRate");
  if(maxPrice===null)missing.push("maxPrice");

  const complete=missing.length===0;
  const excludedZeroStock=stock===0;
  return{
    offerId,
    store,
    purchasePrice,
    freight,
    commissionRate,
    maxPrice,
    stock,
    registeredAt:(()=>{const now=Date.now(),s=(()=>{const _ra=cfg.registeredAt;return typeof _ra==="string"?_ra.trim():""})(),m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,3})?(Z|[+-](\d{2}):(\d{2}))$/.exec(s);if(m){const [y,mo,d,h,mi,se]=m.slice(1,7).map(Number),c=new Date(Date.UTC(y,mo-1,d,h,mi,se));if(c.getUTCFullYear()===y&&c.getUTCMonth()===mo-1&&c.getUTCDate()===d&&h<24&&mi<60&&se<60&&(m[7]==="Z"||(+m[8]<24&&+m[9]<60))){const t=Date.parse(s);if(!Number.isNaN(t)&&t>=Date.UTC(2020,0,1)&&t<=now+300000)return new Date(t).toISOString();}}return new Date(now).toISOString();})(),
    complete,
    missing,
    excludedZeroStock
  };
}
function priceWatchFromItem_raw(it,storeCode){
  const item=(it&&typeof it==="object"&&!Array.isArray(it))?it:{};
  let p=null,pc=null;
  try{
    const rawPricing=item.pricing;
    if(rawPricing&&typeof rawPricing==="object"&&!Array.isArray(rawPricing)){
      const r=cleanPricing(rawPricing);
      if(r&&!r.error&&r.pricing&&r.calc){p=r.pricing;pc=r.calc;}
    }
  }catch{}
  let d={};
  try{
    const rawDraft=item.listingDraft;
    if(rawDraft&&typeof rawDraft==="object"&&!Array.isArray(rawDraft)){
      const ctx={pricing:p};
      d=cleanListingDraft(rawDraft,ctx)||{};
    }
  }catch{d={};}
  const offerId=d.offerId||(Array.isArray(d.variants)&&d.variants[0]&&d.variants[0].offerId)||"";
  const maxPrice=(d.price&&d.price.highest!=null)?d.price.highest:(pc&&pc.maxPrice!=null?pc.maxPrice:null);
  return buildPriceWatchEntry({
    offerId,
    store:normalizeWatchStoreName(storeCode)?storeCode:(d.store||""),
    purchasePrice:p&&p.purchasePrice!=null?p.purchasePrice:null,
    freight:pc&&pc.freight!=null?pc.freight:null,
    commissionRate:p&&p.commissionRate!=null?p.commissionRate:null,
    maxPrice,
    stock:d.stock!=null?d.stock:null
  });
}

/* 导出纯函数入参门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报 complete */
function buildPriceWatchEntry(input){try{return buildPriceWatchEntry_raw(input)}catch(_e){
  const r=buildPriceWatchEntry_raw({});r.inputUnreadable=true;return r}}
function priceWatchFromItem(it,storeCode){try{return priceWatchFromItem_raw(it,storeCode)}catch(_e){
  const r=buildPriceWatchEntry_raw({store:storeCode});r.inputUnreadable=true;return r}}
/* 阶段4 桌面生图实测任务包（纯函数）：不真生图、不存凭证/Cookie/二进制/本地路径。
   先做1张样张，批样张前其余批量分镜 locked=true；复用 buildImagePlanPrompt 与不可关闭默认规则。 */
const DESKTOP_IMAGE_QC_CHECKLIST=[
  {id:"fidelity",label:"实物还原",required:true,detail:"逐项核对原商品图轮廓、工艺、刺绣/图案/结构，无实物证据不添加"},
  {id:"color",label:"颜色核对",required:true,detail:"与原商品图及目标颜色一致，无色偏、无串色"},
  {id:"motif_count",label:"元素数量",required:true,detail:"刺绣/图案/纽扣等元素数量逐项数清（motifCountExpected === motifCountActual）"},
  {id:"single_color_consistency",label:"单色同色",required:true,detail:"单色上架全套图片同色不混色；多色按规格对应不串色"},
  {id:"badge_logo_original_overlay",label:"徽章右上Logo右下原图贴入",required:true,detail:"徽章按类目：服装类春季新款、教学礼物类教学礼物徽章，右上角；店铺Logo右下角原图贴入，禁止AI重绘文字Logo"},
  {id:"gift_wording_sync",label:"赠礼字样标题图片同步",required:true,detail:"礼盒装标题与主图标注同用«в подарочной упаковке»，无赠品证据不用«в подарок»"},
  {id:"cert_param_image",label:"检测参数图证书核实",required:false,detail:"跨境证书逐份核覆盖型号含本款且PASS才做检测参数图，参数照原文；无证书不写检测结论"},
  {id:"variant_main_image",label:"合并变体专属主图",required:true,detail:"多变体合并一卡每变体专属主图、规格标注区分、不串色"},
  {id:"clean_master",label:"干净底稿",required:true,detail:"先保留无Logo/无徽章/无水印的干净底稿（cleanMasterDriveId）存Google网盘"},
  {id:"watermark_sample_first",label:"水印样张先批",required:true,detail:"先生成1张样张并审批通过后，再解锁批量8图生成与贴标/水印"}
];
function buildDesktopImageJobPacket_raw(itemOrPlan,opts){
  const input=(itemOrPlan&&typeof itemOrPlan==="object"&&!Array.isArray(itemOrPlan))?itemOrPlan:{};
  const options=(opts&&typeof opts==="object"&&!Array.isArray(opts))?opts:{};
  const hasNestedPlan=Boolean(input.imagePlan&&typeof input.imagePlan==="object"&&!Array.isArray(input.imagePlan));
  const rawPlan=hasNestedPlan?input.imagePlan
    :(Array.isArray(input.shots)||input.designLanguage!==undefined||input.instruction!==undefined?input:{});
  const rawColors=[
    ...(Array.isArray(options.colors)?options.colors:[]),
    ...(Array.isArray(options.selectedColors)?options.selectedColors:[]),
    ...(Array.isArray(input.selectedColors)?input.selectedColors:[]),
    ...(Array.isArray(input.colors)?input.colors:[]),
    ...(Array.isArray(rawPlan.selectedColors)?rawPlan.selectedColors:[]),
    ...(Array.isArray(rawPlan.colors)?rawPlan.colors:[]),
    ...(input.specSelection&&Array.isArray(input.specSelection.colors)?input.specSelection.colors:[])
  ];
  const selectedColors=[...new Set(rawColors.filter(c=>typeof c==="string"||typeof c==="number").map(c=>String(c).trim()).filter(Boolean))];
  const blockers=[];
  const warnings=[];
  const referenceImages=[];
  const seenRefs=new Set();
  const MAX_REFS=8;
  const collectRefs=(list,role)=>{
    if(!Array.isArray(list))return;
    for(const entry of list){
      const rawUrl=typeof entry==="string"?entry:(entry&&typeof entry==="object"&&!Array.isArray(entry)?(entry.url||entry.src||""):"");
      const trimmed=String(rawUrl||"").trim();
      if(!trimmed)continue;
      const cleaned=cleanHttpsUrl(trimmed);
      if(!cleaned){
        warnings.push("非 https 参考图已剔除（role="+role+"）");
        continue;
      }
      if(seenRefs.has(cleaned))continue;
      if(referenceImages.length>=MAX_REFS){
        warnings.push("参考图超过 "+MAX_REFS+" 张上限，多余图片已截断");
        break;
      }
      seenRefs.add(cleaned);
      referenceImages.push({index:referenceImages.length+1,role,url:cleaned});
    }
  };
  collectRefs(input.images,"original");
  collectRefs(options.images,"original");
  collectRefs(input.detailImages,"detail");
  collectRefs(options.detailImages,"detail");
  if(!referenceImages.length){
    blockers.push("缺少可用 https 原商品参考图（referenceImages 为空），无法按原图实物还原生图");
  }
  const cleanShots=[];
  if(Array.isArray(rawPlan.shots)){
    for(const e of rawPlan.shots){
      if(cleanShots.length>=12)break;
      if(!e||typeof e!=="object"||Array.isArray(e))continue;
      const shot={kind:safe(e.kind,40),title:safe(e.title,120),copyRu:safe(e.copyRu,200),note:safe(e.note,300)};
      if(shot.kind||shot.title||shot.copyRu||shot.note)cleanShots.push(shot);
    }
  }
  if(!cleanShots.length){
    blockers.push("缺少生图分镜（imagePlan.shots 为空），请先制定分镜后再进入桌面生图实测");
  }
  const planForPrompt={
    designLanguage:safe(rawPlan.designLanguage,1000),
    instruction:safe(rawPlan.instruction,500),
    shots:cleanShots
  };
  const prompt=buildImagePlanPrompt(planForPrompt,selectedColors);
  const sampleApproved=options.sampleApproved===true;
  let sampleIdx=0;
  if(cleanShots.length>0){
    const mainIdx=cleanShots.findIndex(s=>/^(main|hero|primary|主图)$/i.test(s.kind)||/主图|main/i.test(s.kind));
    sampleIdx=mainIdx>=0?mainIdx:0;
  }
  let sampleShot=null;
  const batchShots=[];
  const orderedShots=[];
  if(cleanShots.length>0){
    const sRaw=cleanShots[sampleIdx];
    sampleShot={
      slotId:"shot-1",
      shotIndex:1,
      stage:"sample",
      isSample:true,
      locked:false,
      unlockCondition:null,
      kind:sRaw.kind,
      title:sRaw.title,
      copyRu:sRaw.copyRu,
      note:sRaw.note,
      prompt:buildImagePlanPrompt({...planForPrompt,shots:[sRaw]},selectedColors)
    };
    orderedShots.push(sampleShot);
    let seq=2;
    for(let i=0;i<cleanShots.length;i++){
      if(i===sampleIdx)continue;
      const bRaw=cleanShots[i];
      const bShot={
        slotId:"shot-"+seq,
        shotIndex:seq,
        stage:"batch",
        isSample:false,
        locked:!sampleApproved,
        unlockCondition:"sample_approved",
        kind:bRaw.kind,
        title:bRaw.title,
        copyRu:bRaw.copyRu,
        note:bRaw.note,
        prompt:buildImagePlanPrompt({...planForPrompt,shots:[bRaw]},selectedColors)
      };
      batchShots.push(bShot);
      orderedShots.push(bShot);
      seq++;
    }
  }
  const pickStr=(...vs)=>{for(const v of vs)if(typeof v==="string"&&v.trim())return v;return ""};
  const badgeInfo=badgeForCategory({category:pickStr(input.category,input.categoryName,options.category,options.categoryName),
    title:pickStr(input.title,options.title)});
  if(badgeInfo.blocker)warnings.push("徽章按类目未定："+badgeInfo.blocker);
  const returnSlots=orderedShots.map(s=>({
    slotId:s.slotId,
    shotIndex:s.shotIndex,
    shotKind:s.kind,
    shotTitle:s.title,
    isSample:s.isSample,
    locked:s.locked,
    expectedOverlay:{badge:Boolean(badgeInfo.badge),logo:true,watermark:true,badgeText:badgeInfo.badge||"",
      badgePosition:badgeInfo.badge?"top-right":"",logoSource:"original-paste",logoPosition:"bottom-right",
      watermarkLayers:["visible","invisible"]},
    overlay:{badge:false,logo:false,watermark:false,badgeText:"",badgePosition:"",
      logoSource:"",logoPosition:"",watermarkLayers:[]},
    cleanMasterDriveId:"",
    finalPublicUrl:"",
    qc:{
      fidelityChecked:false,
      colorChecked:false,
      motifCountExpected:null,
      motifCountActual:null,
      notes:""
    },
    fieldMap:{
      cleanMasterDriveId:"masterDriveFileId",
      finalPublicUrl:"publicUrl",
      qc:"qc"
    }
  }));
  const rawSourceUrl=input.sourceUrl||input.url||options.sourceUrl||"";
  const sourceUrl=cleanHttpsUrl(rawSourceUrl);
  if(rawSourceUrl&&!sourceUrl)warnings.push("sourceUrl 非 https 链接，已忽略");
  return{
    version:"stage4-desktop-job-packet-v1",
    ready:blockers.length===0,
    providerOrder:[...DESKTOP_PROVIDERS],
    mode:"sample-first",
    sampleApproved,
    badge:badgeInfo,
    categoryBadgeExpected:badgeInfo.badge,
    itemMeta:{
      id:safe(input.id||options.itemId,120),
      title:safe(input.title||options.title,200),
      sourceUrl,
      selectedColors
    },
    sampleShot,
    batchShots,
    referenceImages,
    prompt,
    rules:imageRulesForColors(selectedColors),
    returnSlots,
    qcChecklist:DESKTOP_IMAGE_QC_CHECKLIST.map(c=>({...c})),
    blockers,
    warnings
  };
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function buildDesktopImageJobPacket(itemOrPlan,opts){try{return buildDesktopImageJobPacket_raw(itemOrPlan,opts)}catch(_e){
  let r;try{r=buildDesktopImageJobPacket_raw(itemOrPlan,{})}catch(_e2){r=buildDesktopImageJobPacket_raw({},{})}
  r.blockers.unshift("桌面生图任务输入不可读");r.ready=false;return r}}

/* ---------- 微光快速上架全链 17 步纯函数 buildFastLanePlan（绝不自动提交、绝不自动加入弹性） ---------- */
function buildFastLanePlan_raw(input){
  const inp=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const num=v=>{
    if(typeof v==="number")return Number.isFinite(v)?v:null;
    if(typeof v==="string"){
      const s=v.trim();
      if(!/^-?\d+(\.\d+)?$/.test(s))return null;
      const n=Number(s);
      return Number.isFinite(n)?n:null;
    }
    return null;
  };
  const vLabel=(v,idx)=>[v&&v.style,v&&v.color,v&&v.size]
    .filter(x=>x!==undefined&&x!==null&&String(x).trim()!=="")
    .join("/")||("变体#"+(idx+1));

  // 店铺识别
  const rawStore=typeof inp.store==="string"?inp.store.trim():"";
  let store="",storeName="";
  if(rawStore==="old"||/^TimeLife\s*Gear$/i.test(rawStore)){store="old";storeName="TimeLife Gear"}
  else if(rawStore==="new"||rawStore==="口袋里的纽扣"){store="new";storeName="口袋里的纽扣"}

  const date=(typeof inp.date==="string"&&inp.date.trim())?inp.date.trim():new Date().toISOString();
  const steps=[];
  const makeStep=(id,title,applicable,blockers,warnings,inputs,outputs,failureAction)=>({
    id,title,
    gate:(!applicable||blockers.length===0)?"ready":"blocked",
    applicable:Boolean(applicable),
    blockers,warnings,inputs,outputs,failureAction
  });

  // 1. collect_box_verify
  {
    const blockers=[];
    const verified=inp.collectBoxVerified===true;
    if(!verified)blockers.push("采集箱未核箱（collectBoxVerified !== true），须与原商品页逐项核对款/色/码/图/价");
    steps.push(makeStep(
      "collect_box_verify","采集箱核箱",true,blockers,[],
      {collectBoxVerified:verified},
      {verified},
      "停：先核箱（款/色/码/图/价与原商品页逐项对），不进下一步"
    ));
  }

  // 2. variant_selection
  const selectedVariants=[];
  const droppedVariants=[];
  {
    const blockers=[],warnings=[];
    const sel=(inp.selection&&typeof inp.selection==="object"&&!Array.isArray(inp.selection))?inp.selection:{};
    const normArr=a=>Array.isArray(a)?a.map(x=>String(x==null?"":x).trim()).filter(Boolean):[];
    const selStyles=normArr(sel.styles),selColors=normArr(sel.colors),selSizes=normArr(sel.sizes);
    const rawVariants=Array.isArray(inp.variants)?inp.variants.filter(v=>v&&typeof v==="object"&&!Array.isArray(v)):[];

    rawVariants.forEach((v,idx)=>{
      const label=vLabel(v,idx);
      const stStyle=v.style!=null?String(v.style).trim():"";
      const stColor=v.color!=null?String(v.color).trim():"";
      const stSize=v.size!=null?String(v.size).trim():"";
      if((selStyles.length&&!selStyles.includes(stStyle))||
         (selColors.length&&!selColors.includes(stColor))||
         (selSizes.length&&!selSizes.includes(stSize))){
        droppedVariants.push({...v,reason:"selection_filtered"});
        return;
      }
      const st=parseStrictStock(v.stock);
      if(st===0){
        droppedVariants.push({...v,reason:"zero_stock"});
        warnings.push("变体 "+label+" 库存为 0，已剔除");
        return;
      }
      if(st===null){
        blockers.push("变体 "+label+" 库存未核实（stock 为空或无效），绝不编造库存");
      }
      selectedVariants.push(v);
    });

    if(selectedVariants.length===0){
      blockers.push("无入选变体（请检查 variants 与 selection 筛选条件）");
    }
    steps.push(makeStep(
      "variant_selection","变体筛选",true,blockers,warnings,
      {selection:{styles:selStyles,colors:selColors,sizes:selSizes},totalInputVariants:rawVariants.length},
      {selectedCount:selectedVariants.length,droppedCount:droppedVariants.length,selectedVariants,droppedVariants},
      "只上指定款/色/码；库存 0 剔除并警告，库存未知 blocked 待核实，绝不编库存"
    ));
  }

  // 3. set_merge
  {
    const hasSet=Array.isArray(inp.setComponents)&&inp.setComponents.length>0;
    if(!hasSet){
      steps.push(makeStep(
        "set_merge","套装合并",false,[],[],
        {setComponentsCount:0},
        {note:"非套装，不适用"},
        "尺码交集凑不齐的码不上（dropped 明示）；缺成本/毛重补齐再上；非套装标 notApplicable"
      ));
    }else{
      const blockers=[],warnings=[];
      const mergeRes=buildSetMergePreview(inp.setComponents);
      if(!mergeRes.ok||!mergeRes.ready){
        if(mergeRes.message)blockers.push(mergeRes.message);
        else blockers.push("套装合并预览未就绪");
        if(Array.isArray(mergeRes.dropped)&&mergeRes.dropped.length){
          blockers.push("尺码交集凑不齐已剔除："+mergeRes.dropped.map(d=>d.size+"(缺:"+d.missingIn.join(",")+")").join("、"));
        }
        if(Array.isArray(mergeRes.incomplete)&&mergeRes.incomplete.length){
          blockers.push("部分尺码缺成本、毛重或库存："+mergeRes.incomplete.map(x=>x.size+"("+x.missing.join(",")+")").join("、"));
        }
      }else if(Array.isArray(mergeRes.dropped)&&mergeRes.dropped.length){
        warnings.push("尺码交集凑不齐已剔除："+mergeRes.dropped.map(d=>d.size+"(缺:"+d.missingIn.join(",")+")").join("、"));
      }
      steps.push(makeStep(
        "set_merge","套装合并",true,blockers,warnings,
        {setComponentsCount:inp.setComponents.length},
        mergeRes,
        "尺码交集凑不齐的码不上（dropped 明示）；缺成本/毛重补齐再上；非套装标 notApplicable"
      ));
    }
  }

  // 4. purchase_price_confirm
  {
    const blockers=[];
    let confirmedCount=0;
    if(selectedVariants.length===0){
      blockers.push("无入选变体，无法核对采购价");
    }else{
      selectedVariants.forEach((v,idx)=>{
        const label=vLabel(v,idx);
        const pp=num(v.purchasePrice);
        if(v.purchaseConfirmed===true&&pp!==null&&pp>0){
          confirmedCount++;
        }else{
          blockers.push("变体 "+label+" 采购价未确认或无效（purchaseConfirmed="+Boolean(v.purchaseConfirmed)+", purchasePrice="+(v.purchasePrice??"空")+"）");
        }
      });
    }
    steps.push(makeStep(
      "purchase_price_confirm","采购价逐项确认",true,blockers,[],
      {variantCount:selectedVariants.length},
      {confirmedCount,totalCount:selectedVariants.length},
      "停：采购价逐项经用户确认才进定价；旧测算价被判定不对时以用户核实价为准"
    ));
  }

  // 5. weight_packaging
  {
    const blockers=[],warnings=[];
    if(selectedVariants.length===0){
      blockers.push("无入选变体，无法核对毛重/包装");
    }else{
      selectedVariants.forEach((v,idx)=>{
        const label=vLabel(v,idx);
        const wg=num(v.weightG);
        if(wg===null||wg<=1){
          blockers.push("变体 "+label+" 毛重缺失或为 ≤1g 占位假数（weightG="+(v.weightG??"空")+"）");
        }
        if(v.weightSource==="borrowed"){
          const note=typeof v.weightNote==="string"?v.weightNote.trim():"";
          if(!note){
            blockers.push("变体 "+label+" 毛重为借同类估（borrowed），须注明来源 weightNote");
          }else{
            warnings.push("变体 "+label+" 毛重为借同类估："+note);
          }
        }
      });
    }
    steps.push(makeStep(
      "weight_packaging","毛重/包装",true,blockers,warnings,
      {variantCount:selectedVariants.length},
      {weights:selectedVariants.map((v,idx)=>({variant:vLabel(v,idx),weightG:num(v.weightG),weightSource:v.weightSource||"",weightNote:v.weightNote||""}))},
      "1g 占位拦截；借 Ozon 同类高销量款估须注明来源（borrowed+note），量级摸不准问用户不瞎编"
    ));
  }

  // 6. claims_evidence
  {
    const blockers=[];
    const claims=(inp.claims&&typeof inp.claims==="object"&&!Array.isArray(inp.claims))?inp.claims:{};
    for(const [k,item] of Object.entries(claims)){
      if(!item||typeof item!=="object")continue;
      const hasVal=item.value!==undefined&&item.value!==null&&String(item.value).trim()!=="";
      const hasEv=item.evidence===true||(typeof item.evidence==="string"&&item.evidence.trim()!=="");
      if(hasVal&&!hasEv){
        blockers.push("宣称项 "+k+" 有值（"+String(item.value).trim()+"）但无证据，无证据不编");
      }
    }
    steps.push(makeStep(
      "claims_evidence","成分/电流/医疗认证",true,blockers,[],
      {claimKeys:Object.keys(claims)},
      {claims},
      "无证据不编：宣称留空或补证据；标题/标签/简介同此，无证据工艺词不写"
    ));
  }

  // 7. dual_tier_pricing
  const planVariants=[];
  {
    const blockers=[],warnings=[];
    if(selectedVariants.length===0){
      blockers.push("无入选变体，无法测算定价");
    }else{
      selectedVariants.forEach((v,idx)=>{
        const label=vLabel(v,idx);
        const rawRatio=num(v.elasticLimitRatio);
        const ratioValid=rawRatio!==null&&rawRatio>0&&rawRatio<=1;
        const ratio=ratioValid?rawRatio:0.9246;
        const ratioSource=ratioValid?"live_candidate":"measured_default";
        if(ratioSource==="measured_default"){
          warnings.push("变体 "+label+" 使用实测默认弹性限价比例 0.9246，直读候选限价后须复核");
        }
        const cand=num(v.candidateLimitPrice);
        const target=num(v.targetCardPrice);
        let submitMaxPrice=null,joinMaxPrice=null,expectedCardPrice=null;
        if(cand!==null&&cand>0){
          joinMaxPrice=r2(cand);
          submitMaxPrice=r2(joinMaxPrice/ratio);
          expectedCardPrice=r2(joinMaxPrice*0.88);
        }else if(target!==null&&target>0){
          const rawSubmit=target/(ratio*0.88);
          const rawJoin=rawSubmit*ratio;
          submitMaxPrice=r2(rawSubmit);
          joinMaxPrice=r2(rawJoin);
          expectedCardPrice=r2(rawJoin*0.88);
        }else{
          blockers.push("变体 "+label+" 缺少有效的 targetCardPrice 或 candidateLimitPrice，无法反推三价");
        }

        const pp=num(v.purchasePrice),wg=num(v.weightG),cr=num(v.commissionRate);
        let tiers=null;
        if(pp!==null&&pp>0&&wg!==null&&wg>0&&cr!==null&&cr>=0&&cr<=0.9){
          const rawTiers=calcPricingTiers({
            purchasePrice:pp,weightG:wg,
            lenCm:num(v.lenCm),widCm:num(v.widCm),heiCm:num(v.heiCm),
            commissionRate:cr,cardRatio:0.88
          });
          if(rawTiers&&rawTiers.now25&&!rawTiers.now25.error&&rawTiers.vat20&&!rawTiers.vat20.error){
            tiers={
              now25:{
                joinMaxPrice:r2(rawTiers.now25.maxPrice),
                submitMaxPrice:r2(rawTiers.now25.maxPrice/ratio),
                cardPrice:r2(rawTiers.now25.cardPrice)
              },
              vat20:{
                joinMaxPrice:r2(rawTiers.vat20.maxPrice),
                submitMaxPrice:r2(rawTiers.vat20.maxPrice/ratio),
                cardPrice:r2(rawTiers.vat20.cardPrice)
              }
            };
          }else{
            blockers.push("变体 "+label+" 双档定价求解失败");
          }
        }else{
          blockers.push("变体 "+label+" 缺少采购价/毛重/佣金率，无法测算双档定价");
        }

        planVariants.push({
          ...v,
          offerId:"",
          pricing:{
            ratio,ratioSource,
            submitMaxPrice,joinMaxPrice,expectedCardPrice,
            tiers
          }
        });
      });
    }
    steps.push(makeStep(
      "dual_tier_pricing","双档定价+反推提交价",true,blockers,warnings,
      {variantCount:selectedVariants.length},
      {variants:planVariants.map((pv,idx)=>({variant:vLabel(pv,idx),pricing:pv.pricing}))},
      "补齐参数重算；佣金率上架后直读回填复核（类目表不可信）"
    ));
  }

  // 8. offer_id_allocation
  const offerIds=[];
  const skippedOfferIds=[];
  {
    const blockers=[];
    if(!store){
      blockers.push("店铺无法识别（store 须为 old/new/TimeLife Gear/口袋里的纽扣）");
    }else{
      const cfg=defaultOfferNoConfig(store);
      const ns=num(inp.nextSeq);
      cfg.nextSeq=(ns!==null&&Number.isInteger(ns)&&ns>=1&&ns<=999999)?ns:1;
      const usedSet=new Set((Array.isArray(inp.usedOfferIds)?inp.usedOfferIds:[]).map(x=>String(x==null?"":x).trim()).filter(Boolean));
      let seq=cfg.nextSeq;
      for(let i=0;i<planVariants.length;i++){
        let allocated="";
        while(seq<=999999){
          const candId=generateOfferId(cfg,date,seq);
          seq++;
          if(usedSet.has(candId)){skippedOfferIds.push(candId);continue}
          allocated=candId;
          usedSet.add(candId);
          break;
        }
        if(!allocated){
          blockers.push("货号序号溢出，无法为变体 "+vLabel(planVariants[i],i)+" 分配货号");
        }else{
          planVariants[i].offerId=allocated;
          offerIds.push(allocated);
        }
      }
    }
    steps.push(makeStep(
      "offer_id_allocation","货号顺延防冲突",true,blockers,[],
      {store,storeName,date,nextSeq:inp.nextSeq??1,usedCount:Array.isArray(inp.usedOfferIds)?inp.usedOfferIds.length:0},
      {offerIds,skippedOfferIds,consumed:false},
      "TimeLife Gear hooy1ann-YYYYMMDD-NN、口袋里的纽扣 G.ice.YYMMDD.NN，提交前核已用号避让跳过，纯预览不消费序号"
    ));
  }

  // 9. sample_approval
  const fidelityGate=validateImageFidelityGate({
    sampleApproved:inp.sampleApproved,
    sampleComparison:inp.sampleComparison,
    variants:selectedVariants,
    variantImages:inp.variantImages
  });
  {
    const blockers=[];
    const approved=inp.sampleApproved===true;
    if(!approved)blockers.push("样张未批图（sampleApproved !== true），未批不批量、不提交");
    const cmp=fidelityGate.comparison;
    if(!cmp.compared||!cmp.comparedAgainst){
      blockers.push("样张未完成原图/视频帧对照（须 compared=true 且 comparedAgainst 有效）");
    }else{
      if((cmp.comparedAgainst==="original"||cmp.comparedAgainst==="both")&&cmp.originalRefsCount===0){
        blockers.push("对照模式为 "+cmp.comparedAgainst+" 但缺少 originalRefs");
      }
      if((cmp.comparedAgainst==="video_frame"||cmp.comparedAgainst==="both")&&cmp.videoFrameRefsCount===0){
        blockers.push("对照模式为 "+cmp.comparedAgainst+" 但缺少 videoFrameRefs");
      }
    }
    if(cmp.unresolvedDeviationsCount>0){
      blockers.push("样张存在 "+cmp.unresolvedDeviationsCount+" 项未解决偏差，须清零后再批量");
    }
    steps.push(makeStep(
      "sample_approval","样张批图与实物对照拦截",true,blockers,[],
      {sampleApproved:approved,sampleComparison:inp.sampleComparison||null},
      {sampleApproved:approved,fidelity:fidelityGate.comparison},
      "未批不批量、不提交；须对照原图/视频帧且偏差清零；简短批准只覆盖当时展示内容"
    ));
  }

  // 10. images_8
  {
    const imgGate=validateImageGate(inp.images,{
      imageApproved:inp.sampleApproved===true,
      cleanMasterSaved:inp.cleanMasterSaved===true
    });
    const variantBlockers=fidelityGate.reasons.filter(r=>r.startsWith("变体 ")||r.startsWith("不同颜色或款式变体"));
    const blockers=(imgGate.ok?[]:imgGate.reasons.slice()).concat(variantBlockers);
    steps.push(makeStep(
      "images_8","8 图实物/变体一致性/徽章 Logo/底稿/双层水印",true,blockers,[],
      {imageCount:Array.isArray(inp.images)?inp.images.length:0,cleanMasterSaved:inp.cleanMasterSaved===true,imageApproved:inp.sampleApproved===true,variantImagesCount:Array.isArray(inp.variantImages)?inp.variantImages.length:0},
      {...imgGate,fidelity:fidelityGate},
      "按实物原则重生：原商品是啥样就啥样、无证据不添工艺；变体图不得串色/复用；先留干净底稿；QC 后上传前打双层水印"
    ));
  }

  // 11. video_ru
  let videoTask=null;
  {
    const blockers=[],warnings=[];
    const vid=(inp.video&&typeof inp.video==="object"&&!Array.isArray(inp.video))?inp.video:{};
    const requiresInstall=vid.requiresInstallVideo===true;
    const hasSource=vid.hasSourceVideo===true;
    const vidApproved=vid.sampleApproved===true;
    videoTask={
      required:requiresInstall,
      reason:requiresInstall?"必须带安装视频（俄文化字幕/语音）":(hasSource?"有源视频，可按俄文化规范处理":"非必须且无源视频"),
      sourceLang:typeof vid.sourceLang==="string"?vid.sourceLang:"",
      targetLang:"ru",
      keepRealMotion:true,
      subtitleRu:true,
      voiceRu:true,
      sampleApprovalRequired:true,
      sampleApproved:vidApproved,
      preventSourceVideoHijack:true,
      hijackCheck:"提交后查评级视频子项与视频URL，不得为源视频（防偷挂）",
      specs:{durationSec:"20-30",maxMb:20,aspect:"3:4"}
    };
    if(requiresInstall&&!hasSource){
      blockers.push("必须带安装视频但无源视频（hasSourceVideo !== true）");
    }else if(requiresInstall&&!vidApproved){
      blockers.push("安装视频样片未批（video.sampleApproved !== true），样片批后才挂");
    }else if(!requiresInstall&&!hasSource){
      warnings.push("非必须带安装视频且无源视频，可后续补充俄文化视频提升评级");
    }
    steps.push(makeStep(
      "video_ru","视频俄文化",true,blockers,warnings,
      {hasSourceVideo:hasSource,requiresInstallVideo:requiresInstall,sampleApproved:vidApproved,sourceLang:videoTask.sourceLang},
      {videoTask},
      "原中文安装视频换俄文字幕/语音、保留真实动作不扭曲不换零件；样片批后才挂；提交后查视频子项防偷挂源视频"
    ));
  }

  // 12. evidence_yandex
  {
    const blockers=[],warnings=[];
    const ev=(inp.evidence&&typeof inp.evidence==="object"&&!Array.isArray(inp.evidence))?inp.evidence:{};
    const reqKeys=["psd","layerShot","sideBySide","firstPublishPage","claimLetter","timeline"];
    const items={};
    for(const k of reqKeys){
      items[k]=ev[k]===true;
      if(!items[k])blockers.push("证据缺件："+k);
    }
    const sigAuth=ev.signatureAuthorized===true;
    if(!sigAuth)warnings.push("签名未授权不贴，未签版先传、授权后补签");
    steps.push(makeStep(
      "evidence_yandex","证据 Yandex 五件套",true,blockers,warnings,
      {signatureAuthorized:sigAuth,evidenceUploadReviewRequired:false},
      {items,signatureStatus:sigAuth?"authorized":"pending_authorization",uploadMode:"direct_no_review",requiresReview:false,autoUpload:true,reviewStatus:"not_required"},
      "证据五件套齐后直接上传 Yandex /evidence-sku/<SKU>/，不等审核/批复，上传后做 MD5 核对；分层 PSD+图层截图、并排对比、先发证明页、索赔函、创作时间线；签名授权仍是独立门禁，未授权不贴签名、先传未签版（这不是审核）"
    ));
  }

  // 13. submit
  {
    const blockers=[];
    const blockedPrior=steps.filter(s=>s.applicable&&s.gate==="blocked").map(s=>s.id);
    if(blockedPrior.length){
      blockers.push("前置步骤未就绪："+blockedPrior.join(", "));
    }
    if(inp.submitConfirm!==true){
      blockers.push("提交预览待确认（submitConfirm !== true）");
    }
    if(inp.penguinPrice!==undefined&&inp.penguinPrice!==null){
      if(planVariants.length===1){
        const expected=planVariants[0].pricing.submitMaxPrice;
        let pv=null,shapeOk=true;
        if(Array.isArray(inp.penguinPrice)){
          if(inp.penguinPrice.length!==1)shapeOk=false;
          else pv=num(inp.penguinPrice[0]);
        }else{
          pv=num(inp.penguinPrice);
        }
        if(!shapeOk||pv===null||expected===null||Math.abs(pv-expected)>0.01){
          blockers.push("企鹅 price（"+JSON.stringify(inp.penguinPrice)+"）与提交最高价（"+expected+"）不一致（企鹅 price=最高价语义防翻倍）");
        }
      }else if(planVariants.length>1){
        if(!Array.isArray(inp.penguinPrice)||inp.penguinPrice.length!==planVariants.length){
          blockers.push("多变体时 penguinPrice 须为与入选变体等长的数组（企鹅 price=最高价语义防翻倍）");
        }else{
          planVariants.forEach((v,idx)=>{
            const pv=num(inp.penguinPrice[idx]);
            const expected=v.pricing.submitMaxPrice;
            if(pv===null||expected===null||Math.abs(pv-expected)>0.01){
              blockers.push("变体 "+vLabel(v,idx)+" 企鹅 price（"+inp.penguinPrice[idx]+"）与提交最高价（"+expected+"）不一致（企鹅 price=最高价语义防翻倍）");
            }
          });
        }
      }
    }
    steps.push(makeStep(
      "submit","提交",true,blockers,[],
      {submitConfirm:inp.submitConfirm===true,penguinPrice:inp.penguinPrice??null},
      {autoSubmit:false,confirmed:inp.submitConfirm===true},
      "微光 confirm 门禁：预览确认后才 import；企鹅 price = 最高价语义，填卡价会翻倍须拦截核对"
    ));
  }

  // 14. verify_live
  {
    const blockers=[];
    let outputs={ok:false,pending:true};
    if(Array.isArray(inp.onlineRows)&&inp.onlineRows.length>0){
      const vRes=verifyListingLive({
        importItems:inp.importItems,
        onlineRows:inp.onlineRows,
        expectedOfferIds:offerIds,
        expectedCount:inp.expectedCount
      });
      outputs=vRes;
      if(!vRes.ok){
        if(vRes.missing.length)blockers.push("线上缺失货号："+vRes.missing.join(", "));
        if(vRes.failed.length)blockers.push("线上失败/归档："+vRes.failed.map(f=>f.offerId+"("+f.reason+")").join(", "));
        if(vRes.ratingBelow.length)blockers.push("评级未达标（须 >80）："+vRes.ratingBelow.map(r=>r.offerId+"="+r.rating).join(", "));
        if(vRes.countMismatch.length)blockers.push("合并 count 不符："+vRes.countMismatch.map(c=>c.offerId+"("+c.actual+"!="+c.expected+")").join(", "));
        if(!blockers.length)blockers.push("直读验证未通过");
      }
    }else{
      blockers.push("待提交后直读验证（评级>80+合并count），未直读不报通过");
    }
    steps.push(makeStep(
      "verify_live","评级>80 直读+合并 count 验证",true,blockers,[],
      {onlineRowsCount:Array.isArray(inp.onlineRows)?inp.onlineRows.length:0,expectedCount:inp.expectedCount??null},
      outputs,
      "评级 ≤80 按公式补（挂视频+属性填 50–70%）；合并 count 不符查合并键；未直读不报通过"
    ));
  }

  // 15. elastic_join_check
  const elasticResults=[];
  {
    const blockers=[],warnings=[];
    const tier=inp.tier==="vat20"?"vat20":"now25";
    const joinedMap=(inp.elasticJoinedMaxPrices&&typeof inp.elasticJoinedMaxPrices==="object"&&!Array.isArray(inp.elasticJoinedMaxPrices))?inp.elasticJoinedMaxPrices:{};
    if(planVariants.length===0){
      blockers.push("无入选变体，无法复算弹性守线");
    }else{
      const hasMinVal=v=>{try{return v!==undefined&&v!==null&&v!==""}catch(_e){return true}};
      const globalHasMin=hasMinVal(inp.minProfit)||hasMinVal(inp.minNetProfit);
      const globalHasTier=hasMinVal(inp.tier);
      planVariants.forEach((pv,idx)=>{
        const label=vLabel(pv,idx);
        const liveJoin=pv.offerId?num(joinedMap[pv.offerId]):null;
        const effectiveJoin=(liveJoin!==null&&liveJoin>0)?liveJoin:pv.pricing.joinMaxPrice;
        const variantHasMin=hasMinVal(pv.minProfit)||hasMinVal(pv.minNetProfit);
        const minProfitSource=variantHasMin?"variant":(globalHasMin?"global":null);
        const variantHasTier=hasMinVal(pv.tier);
        const tierSource=variantHasTier?"variant":(globalHasTier?"global":null);
        const ej=elasticJoinCheck({
          joinMaxPrice:effectiveJoin,
          purchasePrice:pv.purchasePrice,
          commissionRate:pv.commissionRate,
          weightG:pv.weightG,
          lenCm:pv.lenCm,widCm:pv.widCm,heiCm:pv.heiCm,
          freight:pv.freight,
          tier:variantHasTier?pv.tier:inp.tier,
          minProfit:variantHasMin?pv.minProfit:inp.minProfit,
          minNetProfit:variantHasMin?pv.minNetProfit:inp.minNetProfit
        });
        elasticResults.push({offerId:pv.offerId,variant:label,minProfitSource,tierSource,...ej});
        if(!ej.ok){
          if(inp.profitOverrideConfirmed===true){
            warnings.push("变体 "+label+" 弹性守线未过，已按用户 profitOverrideConfirmed=true 放行："+ej.blockers.join("；"));
          }else{
            blockers.push("变体 "+label+"："+ej.blockers.join("；"));
          }
        }
      });
    }
    steps.push(makeStep(
      "elastic_join_check","弹性加入后卡价验证守利润线",true,blockers,warnings,
      {tier,profitOverrideConfirmed:inp.profitOverrideConfirmed===true},
      {autoJoin:false,tier,profitOverrideConfirmed:inp.profitOverrideConfirmed===true,results:elasticResults},
      "只复算拦截、绝不自动加入；加入后直读卡价复核，跌破利润线告警待用户决定（退出/抬价/接受）"
    ));
  }

  // 16. price_writeback_watch
  const watchItems=planVariants.map(pv=>({
    offerId:pv.offerId,
    expectedMaxPrice:pv.pricing.submitMaxPrice,
    alertOnMismatch:true,
    action:"最高价被顶回旧价即告警，只告警不自动改价"
  }));
  {
    const blockers=[],warnings=[];
    let conflicts=[];
    const observed=Array.isArray(inp.writebackObserved)?inp.writebackObserved:[];
    if(observed.length>0){
      const obsIds=new Set(observed.map(o=>o&&typeof o==="object"?String(o.offer_id||o.offerId||"").trim():"").filter(Boolean));
      const expectedCurrent=[];
      for(const w of watchItems){
        if(w.offerId&&obsIds.has(w.offerId)){
          expectedCurrent.push({offer_id:w.offerId,price:w.expectedMaxPrice});
        }else if(w.offerId){
          warnings.push("货号 "+w.offerId+" 未在回写直读中覆盖，待巡查");
        }
      }
      conflicts=detectPriceWritebackConflicts(expectedCurrent,observed);
      if(conflicts.length){
        for(const c of conflicts){
          blockers.push((c.offer_id||"unknown")+"："+(c.message||c.reason));
        }
      }
    }else{
      warnings.push("尚无提交后回写直读数据，盯防项已生成待巡查");
    }
    steps.push(makeStep(
      "price_writeback_watch","企鹅价格回写盯防",true,blockers,warnings,
      {observedCount:observed.length},
      {watchItems,conflicts,observedCount:observed.length},
      "提交后巡查最高价被企鹅价格同步顶回即告警；只告警不自动改价，改价经用户确认"
    ));
  }

  // 17. price_watch_register
  const priceWatchEntries=[];
  {
    const blockers=[];
    if(planVariants.length===0){
      blockers.push("无入选变体，无法生成价守望条目");
    }else{
      planVariants.forEach((pv,idx)=>{
        const label=vLabel(pv,idx);
        const ej=elasticResults[idx];
        const freightVal=(ej&&ej.freight!=null)?ej.freight:pv.freight;
        const entry=buildPriceWatchEntry({
          offerId:pv.offerId,
          store:storeName||store,
          purchasePrice:pv.purchasePrice,
          freight:freightVal,
          commissionRate:pv.commissionRate,
          maxPrice:pv.pricing.joinMaxPrice,
          stock:pv.stock
        });
        priceWatchEntries.push(entry);
        if(!entry.complete){
          blockers.push("变体 "+label+" 价守望登记缺字段："+entry.missing.join(", "));
        }
      });
    }
    steps.push(makeStep(
      "price_watch_register","价守望登记",true,blockers,[],
      {variantCount:planVariants.length},
      {entries:priceWatchEntries},
      "登记进全店价守望每日巡查；零库存排除不报；跌破 25% 才报"
    ));
  }

  const previewReady=steps.slice(0,12).every(s=>!s.applicable||s.gate==="ready");
  const submitReady=steps.slice(0,13).every(s=>!s.applicable||s.gate==="ready");
  const ready=steps.every(s=>!s.applicable||s.gate==="ready");
  const blockers=[];
  for(const s of steps){
    for(const b of s.blockers)blockers.push(s.id+": "+b);
  }

  return{
    ok:ready,
    ready,
    previewReady,
    submitReady,
    autoSubmit:false,
    autoJoinElastic:false,
    store,
    storeName,
    steps,
    variants:planVariants,
    droppedVariants,
    offerIds,
    skippedOfferIds,
    videoTask,
    writebackWatch:watchItems,
    priceWatchEntries,
    blockers
  };
}
/* 内部入口 opts/input 门禁（2026-12-23）：撤销 Proxy/throwing getter fail-closed 不抛错、不误报通过 */
function buildFastLanePlan(input){try{return buildFastLanePlan_raw(input)}catch(_e){
  const r=buildFastLanePlan_raw({});if(!Array.isArray(r.blockers))r.blockers=[];
  r.blockers.unshift("快速上架计划输入不可读");r.inputUnreadable=true;
  r.ok=false;r.ready=false;r.previewReady=false;r.submitReady=false;r.autoSubmit=false;r.autoJoinElastic=false;return r}}

function findPrevByBodyId(list,bodyId){
  let isArr;try{isArr=Array.isArray(list)}catch(_e){return undefined}
  if(!isArr||typeof bodyId!=="string")return undefined;
  const id=bodyId.trim();if(!id)return undefined;
  for(const x of safeArrayItems(list)){
    if(!x)continue;
    let xid;try{xid=x.id}catch(_e){continue}
    if(xid===id)return x}
  return undefined;
}

/* 清洗入口 Proxy/throwing-getter 兜底（Codex审计模式）：入口抛错回该函数既有无效输入默认，合法语义不变 */
function cleanListingDraft(...a){try{return cleanListingDraft_raw(...a)}catch(_e){try{return cleanListingDraft_raw(a[0],null)}catch(_e2){return cleanListingDraft_raw(null,null)}}}
function cleanVideo(...a){try{return cleanVideo_raw(...a)}catch(_e){return{error:"视频不可读"}}}
function cleanListingTemplate(...a){try{return cleanListingTemplate_raw(...a)}catch(_e){return{error:"配置模板不可读"}}}
function cleanListingSchedule(...a){try{return cleanListingSchedule_raw(...a)}catch(_e){return{error:"定时上架不可读"}}}
function resolveListingPollTarget(input){
  if(!input||typeof input!=="object"||Array.isArray(input))return{error:"轮询目标参数无效"};
  let rawBodyStore,rawBodyTaskId,rawDraftStore,rawPrevStore,rawPrevTaskId;
  try{
    rawBodyStore=input.bodyStore;
    rawBodyTaskId=input.bodyTaskId;
    rawDraftStore=input.draftStore;
    rawPrevStore=input.prevStore;
    rawPrevTaskId=input.prevTaskId;
  }catch(_e){return{error:"轮询目标参数含不可读字段"}}
  let bodyStore="";
  if(rawBodyStore!==undefined&&rawBodyStore!==null){
    if(typeof rawBodyStore!=="string")return{error:"body.store 必须为 old 或 new"};
    const t=rawBodyStore.trim();
    if(t){
      if(t!=="old"&&t!=="new")return{error:"body.store 必须为 old 或 new"};
      bodyStore=t;
    }
  }
  const prevStore=rawPrevStore==="old"||rawPrevStore==="new"?rawPrevStore:"";
  const draftStore=rawDraftStore==="old"||rawDraftStore==="new"?rawDraftStore:"";
  const hasBodyTaskId=rawBodyTaskId!==undefined&&rawBodyTaskId!==null&&(typeof rawBodyTaskId!=="string"||rawBodyTaskId.trim()!=="");
  let bodyTaskId=null;
  if(hasBodyTaskId){
    bodyTaskId=posSafeInt(rawBodyTaskId);
    if(!bodyTaskId)return{error:"body.taskId 必须为正整数"};
  }
  const prevTaskId=posSafeInt(rawPrevTaskId);
  if(prevStore&&bodyStore&&prevStore!==bodyStore)return{error:"请求店铺与已提交记录店铺不一致"};
  if(prevTaskId&&bodyTaskId&&prevTaskId!==bodyTaskId)return{error:"请求 taskId 与已提交记录 taskId 不一致"};
  const store=bodyStore||prevStore||draftStore||"old";
  const taskId=bodyTaskId||prevTaskId;
  if(!taskId)return{error:"缺少有效的 taskId，无法轮询"};
  return{store,taskId};
}
function findListingRecordForPoll(records,store,taskId){
  try{if(!Array.isArray(records))return null}catch(_e){return null}
  if(store!=="old"&&store!=="new")return null;
  const tid=posSafeInt(taskId);
  if(!tid)return null;
  let len=0;
  try{len=records.length}catch(_e){return null}
  if(typeof len!=="number"||!Number.isFinite(len)||len<=0)return null;
  for(let i=0;i<len;i++){
    let rec;
    try{rec=records[i]}catch(_e){continue}
    if(!rec||typeof rec!=="object")continue;
    let rStore,rTaskId;
    try{rStore=rec.store;rTaskId=rec.taskId}catch(_e){continue}
    if(rStore===store&&typeof rTaskId==="number"&&rTaskId===tid)return rec;
  }
  return null;
}
function cleanListingRecord(...a){try{return cleanListingRecord_raw(...a)}catch(_e){return null}}
function cleanListingSubmission(...a){try{return cleanListingSubmission_raw(...a)}catch(_e){try{return cleanListingSubmission_raw(null,...a.slice(1))}catch(_e2){return cleanListingSubmission_raw({})}}}
function publicInboxItem(...a){try{return publicInboxItem_raw(...a)}catch(_e){return{}}}
async function inboxListPayload(store){
  const s=store&&typeof store==="object"?store:null;
  const safeCount=(method)=>Promise.resolve().then(()=>(s&&typeof s[method]==="function"?s[method]():NaN)).catch(()=>NaN);
  const [rawItems,rawDeleted,rawCount,rawDeletedCount]=await Promise.all([
    Promise.resolve().then(()=>(s&&typeof s.list==="function"?s.list():[])),
    Promise.resolve().then(()=>(s&&typeof s.listDeleted==="function"?s.listDeleted():[])),
    safeCount("count"),
    safeCount("countDeleted"),
  ]);
  const items=(Array.isArray(rawItems)?rawItems:[]).map(publicInboxItem);
  const deletedKeys=Array.isArray(rawDeleted)?rawDeleted:[];
  const normCount=(raw,fallbackLen)=>(Number.isFinite(raw)&&raw>=0?Math.max(Math.floor(raw),fallbackLen):fallbackLen);
  const total=normCount(rawCount,items.length);
  const truncated=total>items.length;
  const deletedTotal=normCount(rawDeletedCount,deletedKeys.length);
  const deletedTruncated=deletedTotal>deletedKeys.length;
  return{total,truncated,items,deletedKeys,deletedTotal,deletedTruncated};
}
function cleanStockUpdates(...a){try{return cleanStockUpdates_raw(...a)}catch(_e){try{return cleanStockUpdates_raw(null,...a.slice(1))}catch(_e2){return cleanStockUpdates_raw({})}}}
function normalizeOnlineProducts(...a){try{return normalizeOnlineProducts_raw(...a)}catch(_e){try{return normalizeOnlineProducts_raw(null,...a.slice(1))}catch(_e2){return normalizeOnlineProducts_raw({})}}}
function normalizeOrders(...a){try{return normalizeOrders_raw(...a)}catch(_e){try{return normalizeOrders_raw(null,...a.slice(1))}catch(_e2){return normalizeOrders_raw({})}}}
function normalizeReturns(...a){try{return normalizeReturns_raw(...a)}catch(_e){try{return normalizeReturns_raw(null,...a.slice(1))}catch(_e2){return normalizeReturns_raw({})}}}
function normalizePrices(...a){try{return normalizePrices_raw(...a)}catch(_e){try{return normalizePrices_raw(null,...a.slice(1))}catch(_e2){return normalizePrices_raw({})}}}
function cleanPriceUpdates(...a){try{return cleanPriceUpdates_raw(...a)}catch(_e){try{return cleanPriceUpdates_raw(null,...a.slice(1))}catch(_e2){return cleanPriceUpdates_raw({})}}}
function normalizeMarket(...a){try{return normalizeMarket_raw(...a)}catch(_e){try{return normalizeMarket_raw(null,...a.slice(1))}catch(_e2){return normalizeMarket_raw({})}}}
function normalizePromotions(...a){try{return normalizePromotions_raw(...a)}catch(_e){try{return normalizePromotions_raw(null,...a.slice(1))}catch(_e2){return normalizePromotions_raw({})}}}
function normalizePromotionProducts(...a){try{return normalizePromotionProducts_raw(...a)}catch(_e){try{return normalizePromotionProducts_raw(null,...a.slice(1))}catch(_e2){return normalizePromotionProducts_raw({})}}}
function cleanOfferNoConfig(...a){try{return cleanOfferNoConfig_raw(...a)}catch(_e){return cleanOfferNoConfig_raw(null,typeof a[1]==="string"?a[1]:undefined)}}
function cleanWatermark(...a){try{return cleanWatermark_raw(...a)}catch(_e){return{error:"水印模板不可读"}}}
function cleanDescriptionSuffix(...a){try{return cleanDescriptionSuffix_raw(...a)}catch(_e){return{error:"简介后缀不可读"}}}
function normalizeChats(...a){try{return normalizeChats_raw(...a)}catch(_e){try{return normalizeChats_raw(null,...a.slice(1))}catch(_e2){return normalizeChats_raw({})}}}
function normalizeChatHistory(...a){try{return normalizeChatHistory_raw(...a)}catch(_e){try{return normalizeChatHistory_raw(null,...a.slice(1))}catch(_e2){return normalizeChatHistory_raw({})}}}
function normalizeDiscountTasks(...a){try{return normalizeDiscountTasks_raw(...a)}catch(_e){try{return normalizeDiscountTasks_raw(null,...a.slice(1))}catch(_e2){return normalizeDiscountTasks_raw({})}}}
function cleanAutoMessageTemplate(...a){try{return cleanAutoMessageTemplate_raw(...a)}catch(_e){return{error:"自动消息模板不可读"}}}
function cleanOglPackTask(...a){try{return cleanOglPackTask_raw(...a)}catch(_e){return{error:"组包任务不可读"}}}
function cleanLotmiCredential(...a){try{return cleanLotmiCredential_raw(...a)}catch(_e){try{return cleanLotmiCredential_raw(null,...a.slice(1))}catch(_e2){return cleanLotmiCredential_raw({})}}}
function cleanHashtags(...a){try{return cleanHashtags_raw(...a)}catch(_e){try{return cleanHashtags_raw(null,...a.slice(1))}catch(_e2){return cleanHashtags_raw({})}}}
function cleanPricing(...a){try{return cleanPricing_raw(...a)}catch(_e){try{return cleanPricing_raw(null,...a.slice(1))}catch(_e2){return cleanPricing_raw({})}}}
function cleanImagePlan(...a){try{return cleanImagePlan_raw(...a)}catch(_e){return{error:"生图策划 imagePlan 不可读"}}}
function cleanAssetLifecycle(...a){try{return cleanAssetLifecycle_raw(...a)}catch(_e){return{error:"资产生命周期 assetLifecycle 不可读"}}}
function publicAccount(...a){try{return publicAccount_raw(...a)}catch(_e){try{return publicAccount_raw(null,...a.slice(1))}catch(_e2){return publicAccount_raw({})}}}
function publicInvite(...a){try{return publicInvite_raw(...a)}catch(_e){return null}}
function cleanAuthSession(...a){try{return cleanAuthSession_raw(...a)}catch(_e){try{return cleanAuthSession_raw(null,...a.slice(1))}catch(_e2){return cleanAuthSession_raw({})}}}
function cleanSessionsContainer(...a){try{return cleanSessionsContainer_raw(...a)}catch(_e){try{return cleanSessionsContainer_raw(null,...a.slice(1))}catch(_e2){return cleanSessionsContainer_raw({})}}}
function cleanAuthContainer(...a){try{return cleanAuthContainer_raw(...a)}catch(_e){try{return cleanAuthContainer_raw(null,...a.slice(1))}catch(_e2){return cleanAuthContainer_raw({})}}}
function cleanItemsContainer(...a){try{return cleanItemsContainer_raw(...a)}catch(_e){try{return cleanItemsContainer_raw(null,...a.slice(1))}catch(_e2){return cleanItemsContainer_raw({})}}}
function cleanDeletedKeysContainer(...a){try{return cleanDeletedKeysContainer_raw(...a)}catch(_e){try{return cleanDeletedKeysContainer_raw(null,...a.slice(1))}catch(_e2){return cleanDeletedKeysContainer_raw({})}}}
function cleanFileState(...a){try{return cleanFileState_raw(...a)}catch(_e){try{return cleanFileState_raw(null,...a.slice(1))}catch(_e2){return cleanFileState_raw({})}}}
function cleanListingAttributes(...a){try{return cleanListingAttributes_raw(...a)}catch(_e){try{return cleanListingAttributes_raw(null,...a.slice(1))}catch(_e2){return cleanListingAttributes_raw({})}}}
function parseStrictIsoMs(v){
  return typeof v==="string"&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,3})?)?(Z|[+-]\d{2}:\d{2})$/.test(v)?Date.parse(v):NaN}
function isDirectEvidenceSource(s){
  return typeof s==="string"&&/^(?:[a-z0-9]+(?:-[a-z0-9]+)*-)?(?:direct|live)-read$/.test(s)
    &&!/(?:^|-)(?:mock|fake|self-report)(?:-|$)/.test(s)}
function maintenanceReadonlySelfCheck_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const reqRaw=pureField(o,"requiredKeys"),evRaw=pureField(o,"evidence"),
    nowRaw=pureField(o,"now"),ageRaw=pureField(o,"maxAgeMinutes");
  const items=[],blockers=[],nextActions=[];
  const addBlock=(code,item,detail)=>{blockers.push({code,item,detail});nextActions.push(item+"："+detail)};
  const nowMs=parseStrictIsoMs(nowRaw);
  if(!Number.isFinite(nowMs))addBlock("INVALID_NOW","input","自检时刻不可读，补直读时间");
  if(!(typeof ageRaw==="number"&&Number.isFinite(ageRaw)&&ageRaw>0&&ageRaw<=1440))
    addBlock("INVALID_MAX_AGE","input","证据有效期须为正数分钟且不超过1440分钟");
  let required=[];
  if(!Array.isArray(reqRaw)||reqRaw.length===0||reqRaw.length>100)
    addBlock("INVALID_EVIDENCE","requiredKeys","必检清单缺失或过长，不放行");
  else{
    const seen=new Set();
    for(const k of reqRaw){
      if(typeof k!=="string"||!k.trim()){addBlock("INVALID_EVIDENCE","requiredKeys","必检 key 非法");continue}
      if(seen.has(k)){addBlock("DUPLICATE_KEY",k,"必检清单重复 key");continue}
      seen.add(k);required.push(k)}}
  const byKey=new Map();
  if(!Array.isArray(evRaw)||evRaw.length>10000)
    addBlock("INVALID_EVIDENCE","evidence","证据清单不可读或过长");
  else for(const e of evRaw){
    if(!e||typeof e!=="object"||Array.isArray(e)){addBlock("INVALID_EVIDENCE","evidence","证据条目非法");continue}
    const k=pureField(e,"key");
    if(typeof k!=="string"||!k.trim()){addBlock("INVALID_EVIDENCE","evidence","证据 key 缺失");continue}
    if(!required.includes(k)){addBlock("INVALID_EVIDENCE",k,"未知 key 证据，不静默忽略");continue}
    if(byKey.has(k)){addBlock("DUPLICATE_KEY",k,"同一 key 多份证据冲突，不选最新掩盖");byKey.set(k,null);continue}
    byKey.set(k,e)}
  for(const k of required){
    if(!byKey.has(k)){items.push({key:k,status:"unknown"});
      addBlock("MISSING_EVIDENCE",k,"缺只读核查证据，补直读");continue}
    const e=byKey.get(k);
    if(e===null){items.push({key:k,status:"fail"});continue}
    const st=pureField(e,"status"),at=pureField(e,"checkedAt"),src=pureField(e,"source"),
      w=pureField(e,"writeAttempted"),c=pureField(e,"confirm");
    let status=null;
    if(w===true){addBlock("WRITE_ATTEMPTED",k,"只读自检出现写入尝试，整体不通过");status="fail"}
    else if(w!==false){addBlock("INVALID_EVIDENCE",k,"writeAttempted 须明确为 false");status="fail"}
    if(c===true){addBlock("CONFIRM_TRUE",k,"只读自检出现 confirm=true，整体不通过");status="fail"}
    else if(c!==false){addBlock("INVALID_EVIDENCE",k,"confirm 须明确为 false");status="fail"}
    if(typeof src!=="string"||!src.trim()){addBlock("MISSING_SOURCE",k,"证据来源缺失，补直读来源");status="fail"}
    else if(!isDirectEvidenceSource(src)){addBlock("INVALID_SOURCE",k,"证据来源非法，须直读来源 direct-read/live-read");status="fail"}
    const atMs=parseStrictIsoMs(at);
    if(!Number.isFinite(atMs)){addBlock("INVALID_CHECKED_AT",k,"核查时间不可读");status="fail"}
    else if(Number.isFinite(nowMs)&&atMs>nowMs){addBlock("FUTURE_CHECKED_AT",k,"核查时间在未来，证据不可信");status="fail"}
    else if(Number.isFinite(nowMs)&&typeof ageRaw==="number"&&Number.isFinite(ageRaw)&&ageRaw>0
      &&nowMs-atMs>ageRaw*60000){addBlock("EVIDENCE_STALE",k,"证据已过期，重新只读核查");
      if(status!=="fail")status="stale"}
    if(st==="fail"){addBlock("CHECK_FAILED",k,"核查未通过，处理后复验");status="fail"}
    else if(st==="unknown"){addBlock("CHECK_UNKNOWN",k,"核查状态未明，补直读证据");
      if(status!=="fail"&&status!=="stale")status="unknown"}
    else if(st!=="pass"){addBlock("INVALID_EVIDENCE",k,"核查状态非法");
      if(status!=="fail"&&status!=="stale")status="unknown"}
    let contra=null;
    for(const f of["submitted","executed","unknown","inputUnreadable"]){
      const v=pureField(e,f);if(v!==undefined&&v!==false){contra=f;break}}
    if(!contra)for(const f of["ok","ready","acceptable"]){
      const v=pureField(e,f);if(v!==undefined&&v!==true){contra=f;break}}
    if(!contra)for(const f of["blockers","gaps"]){
      const v=pureField(e,f);if(v===undefined)continue;
      let len=-1;try{if(Array.isArray(v))len=v.length}catch(_e){len=-1}
      if(len!==0){contra=f;break}}
    if(contra){addBlock("FLAG_CONTRADICTION",k,"证据旗标矛盾："+contra);status="fail"}
    items.push({key:k,status:status||"pass"})}
  const ready=required.length>0&&blockers.length===0&&items.length===required.length
    &&items.every(i=>i.status==="pass");
  return{status:ready?"pass":(items.some(i=>i.status==="fail")?"fail":"unknown"),
    ok:ready,readOnly:true,readyForRealDevice:ready,items,blockers,nextActions}}
function maintenanceReadonlySelfCheck(input){try{return maintenanceReadonlySelfCheck_raw(input)}catch(_e){
  return{status:"unknown",ok:false,readOnly:true,readyForRealDevice:false,items:[],inputUnreadable:true,
    blockers:[{code:"INVALID_EVIDENCE",item:"input",detail:"维护只读自检输入不可读"}],
    nextActions:["input：维护只读自检输入不可读，直读后再验收"]}}}

const FULL_CHAIN_STAGES=["collection_direct","collection_fidelity","pricing_shipping","image_generation","oral_listing_dry_run","maintenance_readonly","market_data","left_progress_sync","user_device_confirmation"];
function fullChainAcceptancePrep_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const evidence=pureField(o,"evidence"),now=pureField(o,"now"),age=pureField(o,"maxAgeMinutes"),
    spreadRaw=pureField(o,"maxSpreadMinutes"),gates=pureField(o,"gates"),submitted=pureField(o,"oralDryRunSubmitted");
  const base=maintenanceReadonlySelfCheck({requiredKeys:FULL_CHAIN_STAGES.slice(),evidence,now,maxAgeMinutes:age});
  const prepNowMs=parseStrictIsoMs(now);
  const prepMaxAge=(typeof age==="number"&&Number.isFinite(age)&&age>0)?Math.min(age,1440):1440;
  const prepMaxSpread=resolveMaxSpreadMinutes(spreadRaw);
  const blockers=base.blockers.slice(),nextActions=base.nextActions.slice(),seen=new Set();
  const addBlock=(code,item,detail)=>{blockers.push({code,item,detail});nextActions.push(item+"："+detail)};
  const checkIdentity=(name,g)=>{
    if(seen.has(g)){addBlock("STAGE_IDENTITY_MISMATCH",name,"门禁结果对象在多个阶段槽位复用");return false}
    seen.add(g);
    if(pureField(g,"gate")!==name){addBlock("STAGE_IDENTITY_MISMATCH",name,"门禁阶段身份缺失或不匹配：gate");return false}
    for(const k of["stageId","gateName"]){
      const v=pureField(g,k);
      if(v!==undefined&&v!==name){addBlock("STAGE_IDENTITY_MISMATCH",name,"门禁阶段身份不匹配："+k);return false}}
    return true};
  const gateCheck=(name,g)=>{
    if(g===UNREADABLE||!g||typeof g!=="object"||Array.isArray(g)){addBlock("GATE_NOT_PASS",name,"门禁结果不可读，补直读");return}
    if(!checkIdentity(name,g))return;
    const st=pureField(g,"status"),bl=pureField(g,"blockers");
    if(st!=="pass"&&st!=="ready")addBlock("GATE_NOT_PASS",name,"门禁未 pass/ready，不进入全链验收");
    if(!Array.isArray(bl))addBlock("GATE_HAS_BLOCKERS",name,"门禁 blockers 不可读，不冒充无阻塞");
    else if(bl.length>0)addBlock("GATE_HAS_BLOCKERS",name,"门禁带 blockers，判不通过");
    else if(st==="pass"||st==="ready"){
      let bad=false;
      for(const k of["ok","ready","readyForUserConfirm","acceptable","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
        const v=pureField(g,k);
        if(v!==undefined&&v!==true){addBlock("FLAG_CONTRADICTION",name,"门禁旗标矛盾："+k+" 非 true");bad=true;break}}
      if(!bad)for(const k of["inputUnreadable","executed","submitted","writeAttempted","unknown"]){
        const v=pureField(g,k);
        if(v!==undefined&&v!==false){addBlock("FLAG_CONTRADICTION",name,"门禁旗标矛盾："+k+" 非 false");bad=true;break}}
      if(!bad){const smErr=summaryContradiction(g)||gatePayloadContradiction(g);if(smErr){addBlock("FLAG_CONTRADICTION",name,smErr);bad=true}}
      if(!bad){const caErr=checkGateCheckedAt(g,prepNowMs,prepMaxAge);if(caErr)addBlock(caErr.code,name,caErr.detail)}}};
  const imageGateCheck=(g)=>{
    if(g===UNREADABLE||!g||typeof g!=="object"||Array.isArray(g)){addBlock("GATE_NOT_PASS","image","生图门禁结果不可读，补直读");return}
    if(!checkIdentity("image",g))return;
    const ok=pureField(g,"ok"),stage=pureField(g,"stage"),bl=pureField(g,"blockers");
    const isSampleStage=stage==="sample"||stage==="ready_for_user_approval"||stage==="awaiting_sample";
    if(isSampleStage)addBlock("IMAGE_SAMPLE_ONLY","image","生图仅样张或待批阶段，批量未完成");
    else if(ok!==true||(stage!=="batch"&&stage!=="batch_unlocked"))addBlock("GATE_NOT_PASS","image","生图门禁未就绪，不进入全链验收");
    if(!Array.isArray(bl))addBlock("GATE_HAS_BLOCKERS","image","生图门禁 blockers 不可读，不冒充无阻塞");
    else if(bl.length>0)addBlock("GATE_HAS_BLOCKERS","image","生图门禁带 blockers，判不通过");
    else if(ok===true&&(stage==="batch"||stage==="batch_unlocked")){
      let bad=false;
      for(const k of["ok","ready","readyForUserConfirm","acceptable","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
        const v=pureField(g,k);
        if(v!==undefined&&v!==true){addBlock("FLAG_CONTRADICTION","image","门禁旗标矛盾："+k+" 非 true");bad=true;break}}
      if(!bad)for(const k of["inputUnreadable","executed","submitted","writeAttempted","unknown"]){
        const v=pureField(g,k);
        if(v!==undefined&&v!==false){addBlock("FLAG_CONTRADICTION","image","门禁旗标矛盾："+k+" 非 false");bad=true;break}}
      if(!bad){const smErr=summaryContradiction(g)||gatePayloadContradiction(g)||imageStageContradiction(g);if(smErr){addBlock("FLAG_CONTRADICTION","image",smErr);bad=true}}
      if(!bad){const caErr=checkGateCheckedAt(g,prepNowMs,prepMaxAge);if(caErr)addBlock(caErr.code,"image",caErr.detail)}}};
  const spreadPairs=[];
  if(Array.isArray(evidence)&&evidence.length<=200){
    const stageSet=new Set(FULL_CHAIN_STAGES);
    for(const ev of evidence){
      if(ev===UNREADABLE||!ev||typeof ev!=="object"||Array.isArray(ev))continue;
      const ek=pureField(ev,"key");
      if(typeof ek==="string"&&stageSet.has(ek))spreadPairs.push([ek,ev])}}
  if(!gates||typeof gates!=="object"||Array.isArray(gates)){
    for(const k of["collection","pricing","image","maintenance","oralDryRun","market","ui"])
      addBlock("GATE_NOT_PASS",k,"门禁结果缺失，补直读")}
  else{
    for(const k of["collection","pricing","maintenance","oralDryRun","market","ui"]){
      const g=pureField(gates,k);gateCheck(k,g);spreadPairs.push([k,g])}
    const ig=pureField(gates,"image");imageGateCheck(ig);spreadPairs.push(["image",ig])}
  for(const e of checkFullChainSubjects([["input",o],...spreadPairs]))addBlock(e.code,e.source,e.detail);
  const stageSetCheck=new Set(FULL_CHAIN_STAGES);
  for(const[source,ev]of spreadPairs){
    if(!stageSetCheck.has(source))continue;
    const itemCaErr=checkItemsCheckedAt(ev,prepNowMs,prepMaxAge);
    if(itemCaErr)addBlock(itemCaErr.code,source,itemCaErr.detail);
    const itemFlagErr=checkItemsFlagContradiction(ev);
    if(itemFlagErr)addBlock("FLAG_CONTRADICTION",source,itemFlagErr)}
  const spreadErr=checkFullChainCheckedAtSpread([["input",o],...spreadPairs],prepMaxSpread);
  if(spreadErr)addBlock(spreadErr.code,"input",spreadErr.detail);
  const topCaErr=checkGateCheckedAt(o,prepNowMs,prepMaxAge);
  if(topCaErr)addBlock(topCaErr.code,"input",topCaErr.detail);
  if(submitted===true)addBlock("DRY_RUN_SUBMITTED","oral_listing_dry_run","干跑已提交，全链准备不通过");
  else if(submitted!==false)addBlock("DRY_RUN_STATE_INVALID","oral_listing_dry_run","干跑 submitted 须明确为 false");
  for(const k of["submitted","writeAttempted","executed","confirm","inputUnreadable","unknown"]){
    const v=pureField(o,k);
    if(v!==undefined&&v!==false)addBlock("FLAG_CONTRADICTION","input","全链顶层旗标矛盾："+k+" 非 false")}
  const topStatus=pureField(o,"status");
  if(topStatus!==undefined&&topStatus!=="pass"&&topStatus!=="ready")addBlock("FLAG_CONTRADICTION","input","全链顶层旗标矛盾：status 非 pass/ready");
  const topOk=pureField(o,"ok");
  if(topOk!==undefined&&topOk!==true)addBlock("FLAG_CONTRADICTION","input","全链顶层旗标矛盾：ok 非 true");
  for(const k of["ready","acceptable","readyForUserConfirm","readyForRealDevice","readyForFullChainAcceptance","readOnly","readyForAcceptance","readyForUserRecognition","readyForOralListingPrep"]){
    const v=pureField(o,k);
    if(v!==undefined&&v!==true)addBlock("FLAG_CONTRADICTION","input","全链顶层旗标矛盾："+k+" 非 true")}
  const ready=base.readyForRealDevice===true&&blockers.length===0;
  return{status:ready?"pass":(base.status==="fail"||blockers.some(b=>b.code!=="MISSING_EVIDENCE"&&b.code!=="CHECK_UNKNOWN")?"fail":"unknown"),
    ok:ready,readOnly:true,readyForFullChainAcceptance:ready,
    note:"ready 只表示准备进入12-25全链验收，不代表验收通过，阶段判定以用户真机可见为准",
    items:base.items,blockers,nextActions}}
function fullChainAcceptancePrep(input){try{return fullChainAcceptancePrep_raw(input)}catch(_e){
  return{status:"unknown",ok:false,readOnly:true,readyForFullChainAcceptance:false,items:[],inputUnreadable:true,
    blockers:[{code:"INVALID_EVIDENCE",item:"input",detail:"全链验收准备输入不可读"}],
    nextActions:["input：全链验收准备输入不可读，直读后再验收"]}}}

/* 真改价/写库存只读预演门禁（2026-12-23 Codex做设计、小胖娃儿落盘）：
   纯函数不写上游，executed 恒 false；ready 只表示可呈用户确认，确认后仍须走
   updatePrices/updateStocks 的 confirm=true 路径，本门禁绝不触发写入。 */
function priceStockWriteRehearsalGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const F=k=>pureField(o,k);
  const blockers=[],nextActions=[];
  const addBlock=(code,item,detail)=>{blockers.push({code,item,detail});nextActions.push(item+"："+detail)};
  const storeRaw=F("store"),dryRun=F("dryRun"),confirm=F("confirm"),writeAttempted=F("writeAttempted"),
    nowRaw=F("now"),ageRaw=F("maxAgeMinutes"),snapRaw=F("snapshot"),
    priceUpdRaw=F("priceUpdates"),stockUpdRaw=F("stockUpdates"),
    expWhRaw=F("expectedWarehouseId"),largeAck=F("largeChangeAcknowledged"),zeroAck=F("zeroStockAcknowledged");
  let store=null,storeName=null;
  if(storeRaw==="old"||storeRaw==="TimeLife Gear"){store="old";storeName="TimeLife Gear"}
  else if(storeRaw==="new"||storeRaw==="口袋里的纽扣"||storeRaw==="Пуговка в кармашке"){store="new";storeName="口袋里的纽扣"}
  else addBlock("INVALID_STORE","store","店铺须明确为 TimeLife Gear 或口袋里的纽扣，不静默落默认店");
  if(dryRun!==true)addBlock("DRY_RUN_REQUIRED","dryRun","预演须 dryRun 严格为 true");
  if(confirm===true)addBlock("CONFIRM_FORBIDDEN","confirm","预演阶段 confirm=true 阻断，确认须在预演呈报后另行给出");
  else if(confirm!==false)addBlock("CONFIRM_FORBIDDEN","confirm","confirm 须明确为 false，不强转");
  if(writeAttempted===true)addBlock("WRITE_ATTEMPT_FORBIDDEN","writeAttempted","预演出现写入尝试，整体不通过");
  else if(writeAttempted!==false)addBlock("WRITE_ATTEMPT_FORBIDDEN","writeAttempted","writeAttempted 须明确为 false，不强转");
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const nowMs=strictIsoMs(nowRaw);
  if(!Number.isFinite(nowMs))addBlock("INVALID_NOW","now","预演时刻不可读，补直读时间");
  if(!(typeof ageRaw==="number"&&Number.isFinite(ageRaw)&&ageRaw>0&&ageRaw<=1440))
    addBlock("INVALID_MAX_AGE","maxAgeMinutes","快照有效期须为正数分钟且不超过 1440（24小时）");
  const snap=(snapRaw&&typeof snapRaw==="object"&&!Array.isArray(snapRaw))?snapRaw:null;
  let snapPrices=[],snapStocks=[];
  if(!snap)addBlock("SNAPSHOT_INVALID","snapshot","缺线上直读快照，不预演");
  else{
    const at=pureField(snap,"checkedAt"),src=pureField(snap,"source");
    snapPrices=pureField(snap,"prices");snapStocks=pureField(snap,"stocks");
    if(typeof src!=="string"||!src.trim())addBlock("SNAPSHOT_SOURCE_MISSING","snapshot","快照来源缺失，补直读来源");
    const atMs=strictIsoMs(at);
    if(!Number.isFinite(atMs))addBlock("SNAPSHOT_INVALID","snapshot","快照时间不可读");
    else if(Number.isFinite(nowMs)&&atMs>nowMs)addBlock("SNAPSHOT_IN_FUTURE","snapshot","快照时间在未来，不可信");
    else if(Number.isFinite(nowMs)&&typeof ageRaw==="number"&&Number.isFinite(ageRaw)&&ageRaw>0&&ageRaw<=1440
      &&nowMs-atMs>ageRaw*60000)addBlock("SNAPSHOT_EXPIRED","snapshot","快照已过期，重新直读线上价/库存");
    if(snapPrices===undefined||snapPrices===null)snapPrices=[];
    if(snapStocks===undefined||snapStocks===null)snapStocks=[];
    if(!Array.isArray(snapPrices)||snapPrices.length>10000){addBlock("SNAPSHOT_INVALID","snapshot.prices","快照价格清单不可读或过长");snapPrices=[]}
    if(!Array.isArray(snapStocks)||snapStocks.length>10000){addBlock("SNAPSHOT_INVALID","snapshot.stocks","快照库存清单不可读或过长");snapStocks=[]}
  }
  const offerOk=oid=>store==="old"?/^hooy1ann-\d{8}-\d{2,}$/.test(oid)
    :store==="new"?/^G\.ice\.\d{6}\.\d{2,}$/.test(oid):false;
  const indexSnap=(arr,kind)=>{
    const byOffer=new Map(),byProduct=new Map();
    for(const e of arr){
      if(!e||typeof e!=="object"||Array.isArray(e)){addBlock("SNAPSHOT_INVALID","snapshot."+kind,"快照条目非法");continue}
      const oidRaw=pureField(e,"offer_id"),pidRaw=pureField(e,"product_id");
      const oid=typeof oidRaw==="string"?oidRaw.trim():"";
      const pid=strictPid(pidRaw);
      if(!oid&&pid===null){addBlock("SNAPSHOT_INVALID","snapshot."+kind,"快照条目缺 offer_id/product_id");continue}
      if(oid){if(byOffer.has(oid))addBlock("SNAPSHOT_DUPLICATE",oid,"快照同货号重复，不选一掩盖");else byOffer.set(oid,e)}
      if(pid!==null){if(byProduct.has(pid))addBlock("SNAPSHOT_DUPLICATE",String(pid),"快照同 product_id 重复");else byProduct.set(pid,e)}
    }
    return{byOffer,byProduct}};
  const priceIdx=indexSnap(snapPrices,"prices"),stockIdx=indexSnap(snapStocks,"stocks");
  const lookup=(idx,u)=>u.offer_id?idx.byOffer.get(u.offer_id)
    :(u.product_id!==undefined?idx.byProduct.get(u.product_id):undefined);
  const label=u=>u.offer_id||String(u.product_id||"");
  const cleanSide=(raw,cleaner,code,item)=>{
    if(raw===undefined||raw===null)return[];
    if(!Array.isArray(raw)){addBlock(code,item,"拟改清单须为数组");return[]}
    if(raw.length===0)return[];
    const c=cleaner(raw);
    if(c.error){addBlock(code,item,c.error);return[]}
    return c.prices||c.stocks||[]};
  const priceUpdates=cleanSide(priceUpdRaw,cleanPriceUpdates,"PRICE_UPDATES_INVALID","priceUpdates");
  const stockUpdates=cleanSide(stockUpdRaw,cleanStockUpdates,"STOCK_UPDATES_INVALID","stockUpdates");
  if(priceUpdates.length===0&&stockUpdates.length===0
    &&!blockers.some(b=>b.code==="PRICE_UPDATES_INVALID"||b.code==="STOCK_UPDATES_INVALID"))
    addBlock("NO_UPDATES","updates","改价与库存拟改清单均为空，无可预演");
  const expWh=(expWhRaw===undefined||expWhRaw===null)?null:strictPid(expWhRaw);
  if(expWhRaw!==undefined&&expWhRaw!==null&&expWh===null)
    addBlock("WAREHOUSE_MISMATCH","expectedWarehouseId","预期仓库须为正整数");
  const priceDiffs=[],stockDiffs=[];
  for(const u of priceUpdates){
    const id=label(u);
    if(u.offer_id&&store&&!offerOk(u.offer_id))
      addBlock("INVALID_SKU",id,"货号格式与店铺 "+storeName+" 不符，防跨店误改");
    const cur=lookup(priceIdx,u);
    if(!cur){addBlock("SNAPSHOT_ITEM_MISSING",id,"快照无此商品当前价，先直读再预演");continue}
    const curCents=priceToCents(pureField(cur,"price"));
    const newCents=priceToCents(u.price);
    if(curCents===null||newCents===null){addBlock("SNAPSHOT_INVALID",id,"快照当前价不可读");continue}
    const oldCents=u.old_price!==undefined?priceToCents(u.old_price):null;
    if(oldCents===null||oldCents!==newCents*2)
      addBlock("CROSSED_PRICE_NOT_DOUBLE",id,"划线价须为最高价精确 2 倍（按分比）");
    const changePercent=Math.round((newCents-curCents)/curCents*10000)/100;
    if(Math.abs(changePercent)>=30&&largeAck!==true)
      addBlock("LARGE_CHANGE_ACK_REQUIRED",id,"改价幅度 "+changePercent+"% ≥30%，须用户明示接受后预演");
    priceDiffs.push({sku:id,before:curCents/100,after:newCents/100,changePercent})}
  for(const u of stockUpdates){
    const id=label(u);
    if(u.offer_id&&store&&!offerOk(u.offer_id))
      addBlock("INVALID_SKU",id,"货号格式与店铺 "+storeName+" 不符，防跨店误写");
    if(expWh!==null&&u.warehouse_id!==expWh)
      addBlock("WAREHOUSE_MISMATCH",id,"拟写仓库与预期仓库不符，防跨店仓库误写");
    const cur=lookup(stockIdx,u);
    if(!cur){addBlock("SNAPSHOT_ITEM_MISSING",id,"快照无此商品当前库存，先直读再预演");continue}
    const curWh=strictPid(pureField(cur,"warehouse_id"));
    if(curWh===null||curWh!==u.warehouse_id)
      addBlock("WAREHOUSE_MISMATCH",id,"拟写仓库与快照库存仓库不符");
    const curStock=pureField(cur,"stock");
    if(!(Number.isSafeInteger(curStock)&&curStock>=0)){addBlock("SNAPSHOT_INVALID",id,"快照当前库存不可读");continue}
    if(curStock>0&&u.stock===0&&zeroAck!==true)
      addBlock("ZERO_STOCK_ACK_REQUIRED",id,"库存由 "+curStock+" 清零，须用户明示接受后预演");
    stockDiffs.push({sku:id,warehouseId:u.warehouse_id,before:curStock,after:u.stock})}
  const ready=blockers.length===0&&(priceDiffs.length+stockDiffs.length)>0;
  return{status:ready?"pass":"fail",ok:ready,readOnly:true,executed:false,
    readyForUserConfirm:ready,store,storeName,
    note:"预演只读未执行；ready 只表示可呈用户确认，真改价/写库存须用户确认后另走 confirm=true 路径",
    diffs:{prices:priceDiffs,stocks:stockDiffs},blockers,nextActions}}
function priceStockWriteRehearsalGate(input){try{return priceStockWriteRehearsalGate_raw(input)}catch(_e){
  return{status:"unknown",ok:false,readOnly:true,executed:false,readyForUserConfirm:false,
    store:null,storeName:null,diffs:{prices:[],stocks:[]},inputUnreadable:true,
    blockers:[{code:"INVALID_INPUT",item:"input",detail:"改价/库存预演输入不可读"}],
    nextActions:["input：改价/库存预演输入不可读，直读后再预演"]}}}


/* 桌面生图实测回传验收门禁（2026-12-23 Codex做设计、小胖娃儿落盘）：
   桌面 GPT(主)/Gemini(辅) 样张回传后判定可否呈用户批图、批后批量是否解锁。
   纯函数不真生图/不写库/不上架，executed 恒 false；assetDrafts 仅整次无 blocker
   时输出，落库仍须 cleanAssetLifecycle 复验、approved 仍须用户批图后另走。 */
function desktopImageReturnGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:{};
  const blockers=[],nextActions=[];
  const addBlock=(code,item,detail)=>{blockers.push({code,item,detail});nextActions.push(item+"："+detail)};
  const finish=(stage,extra)=>({gate:"image",ok:blockers.length===0&&stage!=="awaiting_sample",
    stage,readOnly:true,executed:false,
    sampleApprovedByUser:extra&&extra.approved===true,
    batchComplete:!!(extra&&extra.batchComplete),
    counts:(extra&&extra.counts)||{sampleReturned:0,batchReturned:0,batchTotal:0},
    assetDrafts:blockers.length===0&&extra&&extra.drafts?extra.drafts:[],
    blockers,nextActions,
    note:"回传门禁只判定样张/批量状态，不真生图、不写库、不上架；批图须用户本人确认"});
  /* 禁用字段递归扫描（键名）：二进制/本地路径/Cookie 不进 ERP */
  let forbidden=false,scanBad=false;
  const seenNodes=new WeakSet();let nodeCount=0;
  const scan=(v,depth)=>{
    if(forbidden||scanBad||depth>8)return;
    if(!v||typeof v!=="object")return;
    if(seenNodes.has(v))return;seenNodes.add(v);
    if(++nodeCount>10000){scanBad=true;return}
    let keys;try{keys=Object.keys(v)}catch(_e){scanBad=true;return}
    for(const k of keys){
      if(/base64|localpath|cookie/i.test(k)||/^(data|binary|blob)$/i.test(k)){forbidden=true;return}
      let child;try{child=v[k]}catch(_e){scanBad=true;return}
      scan(child,depth+1);if(forbidden||scanBad)return}};
  scan(o,0);
  if(scanBad){addBlock("INVALID_INPUT","input","回传输入不可读，fail-closed 不解锁批量");return finish("awaiting_sample")}
  if(forbidden){addBlock("FORBIDDEN_FIELD","input","回传含二进制/本地路径/Cookie 字段，ERP 只存 Google 网盘 ID 与 https 链接");return finish("awaiting_sample")}
  const packetRaw=pureField(o,"packet"),returnsRaw=pureField(o,"returns"),
    approvedRaw=pureField(o,"sampleApprovedByUser"),badgeExpRaw=pureField(o,"categoryBadgeExpected");
  if(packetRaw===UNREADABLE||returnsRaw===UNREADABLE||approvedRaw===UNREADABLE||badgeExpRaw===UNREADABLE){
    addBlock("INVALID_INPUT","input","回传门禁输入不可读");return finish("awaiting_sample")}
  let approved=false;
  if(approvedRaw===true)approved=true;
  else if(approvedRaw!==undefined&&approvedRaw!==false)
    addBlock("INVALID_BOOLEAN","sampleApprovedByUser","批图须用户明确布尔 true，不强转");
  let badgeExpected=(typeof badgeExpRaw==="string"&&badgeExpRaw.trim())?badgeExpRaw.trim()
    :(badgeExpRaw===null?null:undefined);
  if(badgeExpRaw!==undefined&&badgeExpRaw!==null&&badgeExpected===undefined)
    addBlock("BADGE_MISMATCH","categoryBadgeExpected","预期徽章须为徽章原文或 null（未定不贴）");
  const packet=pureObj(packetRaw)?packetRaw:null;
  if(!packet){addBlock("PACKET_NOT_READY","packet","缺桌面生图任务包，先 buildDesktopImageJobPacket");return finish("awaiting_sample",{approved})}
  const readyRaw=pureField(packet,"ready"),packetBlockersRaw=pureField(packet,"blockers"),
    slotsRaw=pureField(packet,"returnSlots"),sampleShotRaw=pureField(packet,"sampleShot");
  if(readyRaw!==true)addBlock("PACKET_NOT_READY","packet","任务包未 ready（缺参考图/分镜），不进入桌面生图实测");
  const pbSnap=packetBlockersRaw===undefined?{items:[]}:pureArr(packetBlockersRaw,100);
  if(pbSnap.bad||pbSnap.truncated||pbSnap.items.length)
    addBlock("PACKET_NOT_READY","packet","任务包带 blockers，先清任务包阻断");
  const slotSnap=pureArr(slotsRaw,60);
  const slots=new Map();let sampleSlotId=null,sampleSlotCount=0;
  if(slotSnap.notArray||slotSnap.bad||slotSnap.truncated||!slotSnap.items.length)
    addBlock("INVALID_SLOT_MAPPING","packet.returnSlots","任务包回传槽位缺失/不可读");
  for(const sl of slotSnap.items){
    if(!pureObj(sl)){addBlock("INVALID_SLOT_MAPPING","packet.returnSlots","槽位条目非法");continue}
    const idRaw=pureField(sl,"slotId"),isSampleRaw=pureField(sl,"isSample"),slotKindRaw=pureField(sl,"shotKind");
    const id=(typeof idRaw==="string"&&idRaw.trim())?idRaw.trim():"";
    if(!id||slots.has(id)){addBlock("INVALID_SLOT_MAPPING","packet.returnSlots","槽位 slotId 缺失或重复");continue}
    const slotKind=(typeof slotKindRaw==="string"&&slotKindRaw.trim())?slotKindRaw.trim():"";
    if(!slotKind){addBlock("INVALID_SLOT_MAPPING","packet.returnSlots","槽位 "+id+" 缺 shotKind");continue}
    if(isSampleRaw!==true&&isSampleRaw!==false&&isSampleRaw!==undefined)
      addBlock("INVALID_BOOLEAN",id,"槽位 isSample 须为布尔");
    slots.set(id,{slotId:id,isSample:isSampleRaw===true,shotKind:slotKind});
    if(isSampleRaw===true){sampleSlotCount++;sampleSlotId=id}}
  if(slots.size&&sampleSlotCount!==1)
    addBlock(sampleSlotCount>1?"SAMPLE_MULTIPLE":"INVALID_SLOT_MAPPING","packet.returnSlots",
      "样张槽位须恰好 1 个（当前 "+sampleSlotCount+" 个），先批一张样张再批量");
  if(pureObj(sampleShotRaw)){
    const ssId=pureField(sampleShotRaw,"slotId");
    if(typeof ssId==="string"&&ssId.trim()&&sampleSlotId&&ssId.trim()!==sampleSlotId)
      addBlock("INVALID_SLOT_MAPPING","packet.sampleShot","样张分镜与样张槽位不一致")}
  {const pktExpRaw=pureField(packet,"categoryBadgeExpected");
   const pktBadgeRaw=pureField(packet,"badge");
   let pktExpected=undefined,pktBadgeVal=undefined,pktMalformed=false;
   if(pktExpRaw===UNREADABLE||pktBadgeRaw===UNREADABLE)pktMalformed=true;
   if(typeof pktExpRaw==="string"&&pktExpRaw.trim())pktExpected=pktExpRaw.trim();
   else if(pktExpRaw===null)pktExpected=null;
   else if(pktExpRaw!==undefined)pktMalformed=true;
   if(pureObj(pktBadgeRaw)){const b=pureField(pktBadgeRaw,"badge");
     if(b===UNREADABLE)pktMalformed=true;
     else if(typeof b==="string"&&b.trim())pktBadgeVal=b.trim();
     else if(b===null)pktBadgeVal=null;
     else if(b!==undefined)pktMalformed=true}
   else if(pktBadgeRaw!==undefined&&pktBadgeRaw!==null)pktMalformed=true;
   if(pktExpected!==undefined&&pktBadgeVal!==undefined&&pktExpected!==pktBadgeVal)pktMalformed=true;
   if(pktExpected===undefined&&pktBadgeVal!==undefined)pktExpected=pktBadgeVal;
   if(pktMalformed)
     addBlock("BADGE_EXPECTATION_CONFLICT","packet","任务包内嵌徽章预期畸形/不可读/自相矛盾，重建任务包不静默降级");
   if(badgeExpected!==undefined&&pktExpected!==undefined&&badgeExpected!==pktExpected)
     addBlock("BADGE_EXPECTATION_CONFLICT","categoryBadgeExpected","调用方预期徽章与任务包内嵌预期不一致，不静默取一，先对齐类目重建任务包");
   else if(badgeExpected===undefined&&pktExpected!==undefined)badgeExpected=pktExpected;
   else if(badgeExpected===undefined)
     addBlock("BADGE_EXPECTATION_MISSING","categoryBadgeExpected","缺类目徽章预期（显式 categoryBadgeExpected 或任务包内嵌），不以回传 badgeText 反推预期");}
  const batchTotal=[...slots.values()].filter(s=>!s.isSample).length;
  const retSnap=pureArr(returnsRaw,60);
  if(retSnap.notArray||retSnap.bad||retSnap.truncated)
    addBlock("INVALID_INPUT","returns","回传清单须为数组且可读");
  const strictBool=(v,item,field)=>{
    if(v===true)return true;
    if(v===false||v===undefined)return false;
    addBlock("INVALID_BOOLEAN",item,field+" 须为布尔，不强转");return false};
  const seenSlots=new Set(),seenDriveIds=new Map();
  const drafts=[];let sampleReturned=0,batchReturned=0,sampleValid=false;
  const sampleBlockerStart=blockers.length;
  for(const r of retSnap.items){
    if(!pureObj(r)){addBlock("INVALID_INPUT","returns","回传条目非法");continue}
    const slotRaw=pureField(r,"slotId");
    const slotId=(typeof slotRaw==="string"&&slotRaw.trim())?slotRaw.trim():"";
    const item=slotId||"returns";
    if(!slotId||!slots.has(slotId)){addBlock("UNKNOWN_SLOT",item,"回传 slotId 不在任务包槽位内，不认领");continue}
    if(seenSlots.has(slotId)){addBlock("DUPLICATE_SLOT",slotId,"同槽位重复回传，不选一掩盖");continue}
    seenSlots.add(slotId);
    const isSample=slots.get(slotId).isSample;
    if(isSample)sampleReturned++;else batchReturned++;
    const before=blockers.length;
    const providerRaw=pureField(r,"provider"),driveRaw=pureField(r,"driveFileId"),
      masterRaw=pureField(r,"masterDriveFileId"),urlRaw=pureField(r,"publicUrl"),
      sharingRaw=pureField(r,"sharingConfirmed"),overlayRaw=pureField(r,"overlay"),
      qcRaw=pureField(r,"qc"),sourceRaw=pureField(r,"sourceRef"),promptRaw=pureField(r,"promptVersion"),
      nameRaw=pureField(r,"name"),kindRaw=pureField(r,"shotKind");
    if([providerRaw,driveRaw,masterRaw,urlRaw,sharingRaw,overlayRaw,qcRaw,sourceRaw,promptRaw,nameRaw,kindRaw].includes(UNREADABLE)){
      addBlock("INVALID_INPUT",slotId,"回传字段不可读");continue}
    const expectedShotKind=slots.get(slotId).shotKind;
    const shotKind=(typeof kindRaw==="string"&&kindRaw.trim())?kindRaw.trim():"";
    if(!shotKind||shotKind!==expectedShotKind)
      addBlock("SHOT_KIND_MISMATCH",slotId,"回传 shotKind（"+(shotKind||"缺失")+"）与槽位 "+slotId+" 预期（"+expectedShotKind+"）不一致");
    const provider=typeof providerRaw==="string"?providerRaw.trim():"";
    if(!DESKTOP_PROVIDERS.includes(provider))
      addBlock("INVALID_PROVIDER",slotId,"生图来源须为 desktop-gpt（主）或 desktop-gemini（辅）");
    const driveId=typeof driveRaw==="string"?driveRaw.trim():"";
    if(!DRIVE_ID_RE.test(driveId))
      addBlock("INVALID_DRIVE_ID",slotId,"成品须为 Google 网盘文件 ID，不接受本地路径/图片数据");
    else if(seenDriveIds.has(driveId))
      addBlock("DUPLICATE_DRIVE_ID",slotId,"网盘文件 ID 与 "+seenDriveIds.get(driveId)+" 重复，每槽位专属成品/底稿");
    else seenDriveIds.set(driveId,slotId);
    const masterId=(typeof masterRaw==="string"&&masterRaw.trim())?masterRaw.trim():"";
    if(masterRaw!==undefined&&masterRaw!==null&&masterRaw!==""&&!DRIVE_ID_RE.test(masterId))
      addBlock("INVALID_DRIVE_ID",slotId,"干净底稿须为 Google 网盘文件 ID");
    if(masterId&&driveId&&masterId===driveId)
      addBlock("MASTER_EQUALS_ASSET",slotId,"干净底稿不能与成品同一文件");
    else if(masterId&&seenDriveIds.has(masterId))
      addBlock("DUPLICATE_DRIVE_ID",slotId,"干净底稿 ID 与 "+seenDriveIds.get(masterId)+" 重复");
    else if(masterId)seenDriveIds.set(masterId,slotId+"底稿");
    const ov=pureObj(overlayRaw)?overlayRaw:{};
    const overlay={badge:strictBool(pureField(ov,"badge"),slotId,"overlay.badge"),
      logo:strictBool(pureField(ov,"logo"),slotId,"overlay.logo"),
      watermark:strictBool(pureField(ov,"watermark"),slotId,"overlay.watermark")};
    const badgeTextRaw=pureField(ov,"badgeText");
    const badgeText=typeof badgeTextRaw==="string"?badgeTextRaw.trim():"";
    if((overlay.badge||overlay.logo||overlay.watermark)&&!masterId)
      addBlock("CLEAN_MASTER_REQUIRED",slotId,"贴徽章/Logo/水印前须保留无贴标干净底稿存 Google 网盘");
    if(badgeExpected===null&&overlay.badge)
      addBlock("BADGE_MISMATCH",slotId,"类目徽章未定不乱贴，先问用户定徽章");
    if(typeof badgeExpected==="string"&&(!overlay.badge||badgeText!==badgeExpected))
      addBlock("BADGE_MISMATCH",slotId,"徽章须按类目贴「"+badgeExpected+"」右上角，原文照贴不 AI 重绘");
    const badgePosRaw=pureField(ov,"badgePosition"),logoSrcRaw=pureField(ov,"logoSource"),
      logoPosRaw=pureField(ov,"logoPosition"),wmLayersRaw=pureField(ov,"watermarkLayers");
    if([badgePosRaw,logoSrcRaw,logoPosRaw,wmLayersRaw].includes(UNREADABLE))
      addBlock("INVALID_INPUT",slotId,"overlay 证明字段不可读");
    const badgePosition=typeof badgePosRaw==="string"?badgePosRaw.trim():"",
      logoSource=typeof logoSrcRaw==="string"?logoSrcRaw.trim():"",
      logoPosition=typeof logoPosRaw==="string"?logoPosRaw.trim():"";
    const wmSnap=pureArr(wmLayersRaw,10);
    const wmBad=wmSnap.notArray||wmSnap.bad||wmSnap.truncated
      ||wmSnap.items.some(x=>typeof x!=="string"||!x.trim());
    const watermarkLayers=wmBad?[]:[...new Set(wmSnap.items.map(x=>x.trim()))];
    if(!overlay.badge&&(badgeText||badgePosition))
      addBlock("BADGE_MISMATCH",slotId,"未贴徽章不得残留 badgeText/badgePosition 证明字段");
    if(overlay.badge&&badgePosition!=="top-right")
      addBlock("BADGE_POSITION_INVALID",slotId,"徽章须右上角 top-right（当前 "+(badgePosition||"未填")+"）");
    if(!overlay.logo)
      addBlock("LOGO_MISSING",slotId,"须贴店铺 Logo（右下角原图贴入）后回传，不贴不呈批");
    else{
      if(logoSource!=="original-paste")
        addBlock("LOGO_SOURCE_INVALID",slotId,"Logo 须原图贴入 logoSource=original-paste，禁 AI 重绘文字 Logo");
      if(logoPosition!=="bottom-right")
        addBlock("LOGO_POSITION_INVALID",slotId,"Logo 须右下角 bottom-right（当前 "+(logoPosition||"未填")+"）")}
    if(!overlay.watermark)
      addBlock("WATERMARK_MISSING",slotId,"须打双层水印（可见斜铺+不可见扩频）后回传");
    else if(wmBad||!(watermarkLayers.includes("visible")&&watermarkLayers.includes("invisible"))
      ||watermarkLayers.some(x=>x!=="visible"&&x!=="invisible"))
      addBlock("WATERMARK_LAYERS_INVALID",slotId,"水印须双层 watermarkLayers=[visible,invisible]，缺层/未知层不放行");
    const publicUrl=(typeof urlRaw==="string"&&urlRaw.trim())?cleanHttpsUrl(urlRaw.trim()):"";
    if(urlRaw!==undefined&&urlRaw!==null&&urlRaw!==""&&!publicUrl)
      addBlock("INVALID_PUBLIC_URL",slotId,"成品公开链接须为 https");
    const sharingConfirmed=strictBool(sharingRaw,slotId,"sharingConfirmed");
    if(publicUrl&&!sharingConfirmed)
      addBlock("SHARING_NOT_CONFIRMED",slotId,"Drive 分享未确认（知道链接的人可查看）不冒充公开图");
    const qcObj=pureObj(qcRaw)?qcRaw:{};
    const fidelityChecked=strictBool(pureField(qcObj,"fidelityChecked"),slotId,"qc.fidelityChecked");
    const colorChecked=strictBool(pureField(qcObj,"colorChecked"),slotId,"qc.colorChecked");
    if(!fidelityChecked||!colorChecked)
      addBlock("QC_INCOMPLETE",slotId,"须逐项核实物还原与颜色（对照原商品图/特写）后回传");
    const expRaw=pureField(qcObj,"motifCountExpected"),actRaw=pureField(qcObj,"motifCountActual");
    const motifOk=v=>Number.isInteger(v)&&v>=0&&v<=999;
    if(!motifOk(expRaw)||!motifOk(actRaw))
      addBlock("QC_INCOMPLETE",slotId,"元素数量须逐项数清填整数（无元素填 0/0）");
    else if(expRaw!==actRaw)
      addBlock("MOTIF_COUNT_MISMATCH",slotId,"元素数量不一致（期望 "+expRaw+"，实际 "+actRaw+"），不符重做");
    const sourceRef=typeof sourceRaw==="string"?sourceRaw.trim():"";
    const promptVersion=typeof promptRaw==="string"?promptRaw.trim():"";
    if(!sourceRef||!promptVersion)
      addBlock("MISSING_TRACEABILITY",slotId,"回传须带原图参照 sourceRef 与提示词版本 promptVersion 可追溯");
    const notesRaw=pureField(qcObj,"notes");
    if(blockers.length===before){
      if(isSample)sampleValid=true;
      drafts.push({slotId,isSample,driveFileId:driveId,
        name:safe(nameRaw,160).replace(/[\\/]/g,"-"),shotKind:safe(kindRaw,40),
        status:"generated",provider,version:1,publicUrl,sharingConfirmed,
        sourceRef:safe(sourceRef,300),promptVersion:safe(promptVersion,40),
        masterDriveFileId:masterId,overlay:{...overlay,badgeText,badgePosition,logoSource,logoPosition,watermarkLayers,
          verificationMode:"caller-asserted"},
        qc:{fidelityChecked,colorChecked,motifCountExpected:expRaw,motifCountActual:actRaw,
          notes:safe(notesRaw,300)}})}}
  if(sampleSlotId&&sampleReturned===0)
    addBlock("SAMPLE_MISSING",sampleSlotId,"样张未回传，先桌面生成 1 张样张呈批，批量不抢跑");
  if(batchReturned>0&&!approved)
    addBlock("BATCH_BEFORE_APPROVAL","returns","用户未批样张，批量回传不解锁（先批一张样张再批量）");
  if(approved&&!sampleValid)
    addBlock("APPROVAL_WITHOUT_VALID_SAMPLE","sampleApprovedByUser","无有效样张不能批图解锁批量");
  const packetBlocked=blockers.slice(0,sampleBlockerStart).length>0;
  let stage="awaiting_sample";
  if(sampleValid&&!packetBlocked)stage=approved?"batch_unlocked":"ready_for_user_approval";
  if(stage==="awaiting_sample")nextActions.push("桌面生图工位（GPT 主/Gemini 辅）按任务包生成 1 张样张，干净底稿存 Google 网盘后回传");
  if(stage==="ready_for_user_approval")nextActions.push("样张呈用户批图：实物/颜色/元素数量/徽章Logo 对照原图，批前不批量");
  if(stage==="batch_unlocked")nextActions.push("批量解锁：其余分镜逐张生成回传 QC，证据与上架另走门禁");
  return finish(stage,{approved,drafts,
    batchComplete:stage==="batch_unlocked"&&batchReturned===batchTotal,
    counts:{sampleReturned,batchReturned,batchTotal}})}
function desktopImageReturnGate(input){try{return stampGateSubject({...desktopImageReturnGate_raw(input),gate:"image"},input)}catch(_e){
  return stampGateSubject({gate:"image",ok:false,stage:"awaiting_sample",readOnly:true,executed:false,
    sampleApprovedByUser:false,batchComplete:false,
    counts:{sampleReturned:0,batchReturned:0,batchTotal:0},assetDrafts:[],
    inputUnreadable:true,
    blockers:[{code:"INVALID_INPUT",item:"input",detail:"桌面生图回传输入不可读"}],
    nextActions:["input：桌面生图回传输入不可读，直读后再判定"],
    note:"回传门禁只判定样张/批量状态，不真生图、不写库、不上架"},input)}}


/* ---------- 市场数据/订单只读真机准备门禁（2026-12-23） ----------
   纯函数：两店 orders/returns/market 六路只读证据齐全一致才 pass 可报验收；
   truncated/hasNext/stale 不冒充全量实时；个人信息混入阻断且不回显；写入/confirm 整体 fail。 */
const MARKET_ORDERS_FRESH_MS=30*60*1000,MARKET_ORDERS_SKEW_MS=5*60*1000;
const MARKET_ORDERS_PII_KEYS=new Set(["buyer","buyername","buyer_name","customer","customername","customer_name",
  "phone","telephone","mobile","address","deliveryaddress","delivery_address","email","passport","inn"]);
function marketOrdersPiiScan(v,depth,seen){
  if(depth>8)return true;
  if(!v||typeof v!=="object")return false;
  if(seen.has(v))return false;seen.add(v);
  let keys;try{keys=Object.keys(v)}catch(_e){return true}
  for(const k of keys){
    if(MARKET_ORDERS_PII_KEYS.has(String(k).toLowerCase()))return true;
    let child;try{child=v[k]}catch(_e){return true}
    if(child&&typeof child==="object"&&marketOrdersPiiScan(child,depth+1,seen))return true}
  return false}
function marketOrdersReadonlyGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const items=[],blockers=[];
  const add=(code,store,source,detail,kind)=>blockers.push({code,store,source,detail,kind:kind||"fail"});
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const nowRaw=o?pureField(o,"now"):UNREADABLE;
  const nowMs=strictIsoMs(nowRaw);
  if(!o)add("INPUT_UNREADABLE","-","input","输入不可读，补直读证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_ATTEMPTED","-","input","只读验收出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","-","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("CONFIRM_PRESENT","-","input","只读验收出现 confirm=true，整体不通过");
    else if(c!==false)add("FIELD_UNKNOWN","-","input","confirm 须严格为 false","unknown")}
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","-","now","now 不可读，新鲜度不可核","unknown");
  const storesRaw=o?pureField(o,"stores"):UNREADABLE;
  const stores=(storesRaw&&typeof storesRaw==="object"&&!Array.isArray(storesRaw))?storesRaw:null;
  const fresh=(store,source,src)=>{
    const f=pureField(src,"fetchedAt");
    const ms=strictIsoMs(f);
    if(!Number.isFinite(ms)){add("FETCHED_AT_INVALID",store,source,"fetchedAt 缺失或非法，补直读",f===UNREADABLE?"unknown":"fail");return}
    if(!Number.isFinite(nowMs))return;
    if(ms>nowMs+MARKET_ORDERS_SKEW_MS)add("FETCHED_AT_FUTURE",store,source,"fetchedAt 在未来，证据不可信");
    else if(nowMs-ms>MARKET_ORDERS_FRESH_MS)add("FETCHED_AT_EXPIRED",store,source,"证据已过期，重新直读")};
  const checkList=(store,source,src,isOrders)=>{
    const before=blockers.length;
    const ok=pureField(src,"ok");
    if(ok!==true)add("SOURCE_NOT_OK",store,source,"该路 ok 非 true，未拉通",ok===UNREADABLE||ok===undefined?"unknown":"fail");
    const trunc=pureField(src,"truncated"),hasNext=pureField(src,"hasNext");
    if(trunc===true)add("TRUNCATED",store,source,"结果被截断，不得冒充全量");
    else if(trunc!==false)add("FIELD_UNKNOWN",store,source,"truncated 须严格为 false","unknown");
    if(hasNext===true)add("PAGINATION_INCOMPLETE",store,source,"分页未翻完，不得冒充全量");
    else if(hasNext!==false)add("FIELD_UNKNOWN",store,source,"hasNext 须严格为 false","unknown");
    const total=pureField(src,"total"),list=pureField(src,"items");
    if(!Number.isInteger(total)||total<0||!Array.isArray(list))
      add("FIELD_UNKNOWN",store,source,"total/items 不可读或类型非法","unknown");
    else if(total!==list.length)add("TOTAL_MISMATCH",store,source,"total 与 items 条数不一致");
    fresh(store,source,src);
    if(marketOrdersPiiScan(src,0,new Set()))
      add("PERSONAL_DATA_PRESENT",store,source,"混入买家个人信息字段，阻断且不回显");
    if(isOrders&&Array.isArray(list)){
      const seen=new Set();
      for(const it of list){
        if(!it||typeof it!=="object"||Array.isArray(it)){add("INVALID_TYPE",store,source,"订单条目类型非法");continue}
        const pn=pureField(it,"postingNumber"),st=pureField(it,"status"),sub=pureField(it,"substatus");
        if(typeof pn!=="string"||!pn.trim())add("ORDER_ID_MISSING",store,source,"订单缺 postingNumber",pn===UNREADABLE?"unknown":"fail");
        else if(seen.has(pn))add("DUPLICATE_POSTING_NUMBER",store,source,"postingNumber 重复，分页去重失效");
        else seen.add(pn);
        if(typeof st!=="string"||!st.trim())add("ORDER_STATUS_MISSING",store,source,"订单缺 status",st===UNREADABLE?"unknown":"fail");
        else if(st==="awaiting_deliver"&&(typeof sub!=="string"||!sub.trim()))
          add("ORDER_SUBSTATUS_MISSING",store,source,"awaiting_deliver 缺 substatus，防误报待发货");
        const prods=pureField(it,"products");
        if(Array.isArray(prods))for(const pr of prods){
          if(!pr||typeof pr!=="object")continue;
          const price=pureField(pr,"price"),cur=pureField(pr,"currency");
          if(price!==null&&price!==undefined&&
            (typeof price!=="number"||!Number.isFinite(price)||typeof cur!=="string"||!cur.trim()))
            add("MONEY_OR_CURRENCY_MISSING",store,source,"商品金额/币种缺失或类型非法")}} }
    if(!isOrders&&Array.isArray(list))for(const it of list){
      if(!it||typeof it!=="object"||Array.isArray(it)){add("INVALID_TYPE",store,source,"退货条目类型非法");continue}
      const rid=pureField(it,"returnId"),pn2=pureField(it,"postingNumber");
      const hasId=(typeof rid==="string"&&rid.trim())||(typeof rid==="number"&&Number.isFinite(rid))
        ||(typeof pn2==="string"&&pn2.trim());
      if(!hasId)add("RETURN_ID_MISSING",store,source,"退货缺 returnId/postingNumber",
        rid===UNREADABLE||pn2===UNREADABLE?"unknown":"fail")}
    return blockers.length===before};
  const checkMarket=(store,src)=>{
    const before=blockers.length,source="market";
    const ok=pureField(src,"ok");
    if(ok!==true)add("SOURCE_NOT_OK",store,source,"市场数据 ok 非 true",ok===UNREADABLE||ok===undefined?"unknown":"fail");
    const stale=pureField(src,"stale");
    if(stale===true)add("MARKET_STALE",store,source,"stale 缓存不得冒充实时");
    else if(stale!==false)add("FIELD_UNKNOWN",store,source,"stale 须严格为 false","unknown");
    const days=pureField(src,"days"),rows=pureField(src,"rows"),totals=pureField(src,"totals");
    if(!Number.isInteger(days)||days<1||days>30||!Array.isArray(rows))
      add("FIELD_UNKNOWN",store,source,"days/rows 不可读或类型非法","unknown");
    else{
      if(rows.length!==days)add("MARKET_DAYS_MISMATCH",store,source,"rows 天数与 days 不一致");
      const dates=new Set(),sums=[0,0,0];let metricsBad=false;
      for(const row of rows.slice(0,31)){
        if(!row||typeof row!=="object"){metricsBad=true;continue}
        const dims=pureField(row,"dimensions"),m=pureField(row,"metrics");
        const d0=Array.isArray(dims)&&dims[0]&&typeof dims[0]==="object"?pureField(dims[0],"id"):undefined;
        if(typeof d0!=="string"||!/^\d{4}-\d{2}-\d{2}$/.test(d0))metricsBad=true;
        else if(dates.has(d0))add("MARKET_DAYS_MISMATCH",store,source,"市场日期重复");
        else dates.add(d0);
        if(!Array.isArray(m)||m.length!==3||m.some(x=>typeof x!=="number"||!Number.isFinite(x)||x<0))metricsBad=true;
        else for(let i=0;i<3;i++)sums[i]+=m[i]}
      if(metricsBad)add("MARKET_METRICS_INVALID",store,source,"市场行日期/指标非法");
      if(!Array.isArray(totals)||totals.length!==3||totals.some(x=>typeof x!=="number"||!Number.isFinite(x)))
        add("FIELD_UNKNOWN",store,source,"totals 不可读或类型非法","unknown");
      else if(!metricsBad&&totals.some((x,i)=>Math.abs(x-sums[i])>0.005))
        add("MARKET_TOTALS_MISMATCH",store,source,"totals 与 rows 指标求和不一致")}
    fresh(store,source,src);
    if(marketOrdersPiiScan(src,0,new Set()))
      add("PERSONAL_DATA_PRESENT",store,source,"混入买家个人信息字段，阻断且不回显");
    return blockers.length===before};
  for(const store of["timelife","pocket"]){
    const shopRaw=stores?pureField(stores,store):UNREADABLE;
    const shop=(shopRaw&&typeof shopRaw==="object"&&!Array.isArray(shopRaw))?shopRaw:null;
    for(const source of["orders","returns","market"]){
      const srcRaw=shop?pureField(shop,source):UNREADABLE;
      const src=(srcRaw&&typeof srcRaw==="object"&&!Array.isArray(srcRaw))?srcRaw:null;
      if(!src){add(shop?"SOURCE_MISSING":"STORE_MISSING",store,source,"该路只读证据缺失，补直读","unknown");
        items.push({store,source,status:"unknown"});continue}
      const pass=source==="market"?checkMarket(store,src):checkList(store,source,src,source==="orders");
      const mine=blockers.filter(b=>b.store===store&&b.source===source);
      items.push({store,source,status:pass?"pass":(mine.some(b=>b.kind==="fail")?"fail":"unknown")})}}
  const failed=items.filter(i=>i.status==="fail").length
    +(blockers.some(b=>b.store==="-"&&b.kind==="fail")?1:0);
  const unknown=items.filter(i=>i.status==="unknown").length;
  const passed=items.filter(i=>i.status==="pass").length;
  const status=blockers.length===0&&passed===6?"pass":(blockers.some(b=>b.kind==="fail")?"fail":"unknown");
  return{status,ok:status==="pass",readOnly:true,items,
    blockers:blockers.map(({code,store,source,detail})=>({code,store,source,detail})),
    nextActions:blockers.map(b=>b.store+"/"+b.source+"："+b.detail),
    summary:{passed,failed,unknown,readyForAcceptance:status==="pass"}}}
function marketOrdersReadonlyGate(input){try{return marketOrdersReadonlyGate_raw(input)}catch(_e){
  return{status:"unknown",ok:false,readOnly:true,items:[],inputUnreadable:true,
    blockers:[{code:"FIELD_UNKNOWN",store:"-",source:"input",detail:"市场/订单只读输入不可读"}],
    nextActions:["-/input：市场/订单只读输入不可读，直读后再验收"],
    summary:{passed:0,failed:0,unknown:6,readyForAcceptance:false}}}}
/* ---------- UI 可见苹果风真机验收准备门禁（2026-12-23） ----------
   纯函数：真机截图/量测证据齐全才 ready 呈用户一眼识别；ready 不等于验收通过，
   用户识别为最终判定，自报已识别不冒充拍板。Antigravity+Codex 做 UI、Gemini+小胖娃儿查。 */
const UI_APPLE_CHECKS=["title_tab","light_theme_visible","dark_theme_visible","liquid_glass",
  "gradient_background","left_rail_one_screen","collection_box_one_screen","no_checkbox_ui",
  "rmb_primary","chinese_status","motion_ease_out","press_feedback","hover_gated",
  "reduced_motion","contrast_aa","no_google_fonts","blackbox_login"];
const UI_APPLE_SKEW_MS=5*60*1000,UI_APPLE_DEFAULT_MAX_AGE_MS=24*60*60*1000;
function uiAppleAcceptanceGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const blockers=[];
  const add=(code,item,detail,kind)=>blockers.push({code,item,detail,kind:kind||"fail"});
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const nowRaw=o?pureField(o,"now"):UNREADABLE;
  const nowMs=strictIsoMs(nowRaw);
  if(!o)add("INPUT_UNREADABLE","input","输入不可读，补真机证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_ATTEMPTED","input","验收准备出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("CONFIRM_PRESENT","input","验收准备出现 confirm=true，整体不通过");
    else if(c!==false)add("FIELD_UNKNOWN","input","confirm 须严格为 false","unknown");
    const ur=pureField(o,"userRecognition");
    if(ur!=="pending")add("USER_RECOGNITION_NOT_PENDING","userRecognition",
      "用户一眼识别须为 pending，自报已识别/已拒绝不冒充用户拍板",
      ur===UNREADABLE||ur===undefined?"unknown":"fail")}
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","now","now 不可读，证据新鲜度不可核","unknown");
  const maxAgeRaw=o?pureField(o,"evidenceMaxAgeMs"):undefined;
  const maxAge=(typeof maxAgeRaw==="number"&&Number.isFinite(maxAgeRaw)&&maxAgeRaw>0&&maxAgeRaw<=7*24*60*60*1000)
    ?maxAgeRaw:UI_APPLE_DEFAULT_MAX_AGE_MS;
  if(maxAgeRaw!==undefined&&maxAgeRaw!==UNREADABLE&&maxAge!==maxAgeRaw)
    add("FIELD_UNKNOWN","evidenceMaxAgeMs","evidenceMaxAgeMs 非法，按默认 24 小时核","unknown");
  const freshEvidence=(item,src)=>{
    const at=pureField(src,"checkedAt"),source=pureField(src,"source"),ref=pureField(src,"evidenceRef");
    const ms=strictIsoMs(at);
    if(!Number.isFinite(ms))add("EVIDENCE_INVALID",item,"checkedAt 缺失或非法，补真机截图",
      at===UNREADABLE?"unknown":"fail");
    else if(Number.isFinite(nowMs)){
      if(ms>nowMs+UI_APPLE_SKEW_MS)add("EVIDENCE_FUTURE",item,"证据时间在未来，不可信");
      else if(nowMs-ms>maxAge)add("EVIDENCE_EXPIRED",item,"证据已过期，重新真机截图")}
    if(typeof source!=="string"||!source.trim())
      add("EVIDENCE_INVALID",item,"证据无来源，须注明真机截图/量测来源",source===UNREADABLE?"unknown":"fail");
    if(typeof ref!=="string"||!ref.trim())
      add("EVIDENCE_INVALID",item,"证据无截图引用，CSS 里有不等于可见",ref===UNREADABLE?"unknown":"fail");
    return typeof ref==="string"&&ref.trim()?ref.trim():null};
  const obj=(parent,key)=>{const v=parent?pureField(parent,key):UNREADABLE;
    return(v&&typeof v==="object"&&!Array.isArray(v))?v:null};
  const vp=obj(o,"viewport");
  if(!vp)add("VIEWPORT_INVALID","viewport","实际 CSS 视口缺失，真机量测后判定","unknown");
  else{const w=pureField(vp,"width"),h=pureField(vp,"height"),d=pureField(vp,"dpr");
    if(!(typeof w==="number"&&Number.isFinite(w)&&w>=800)||!(typeof h==="number"&&Number.isFinite(h)&&h>=500)
      ||!(typeof d==="number"&&Number.isFinite(d)&&d>=1))
      add("VIEWPORT_INVALID","viewport","视口 width/height/dpr 非法或过小，按实际 CSS 视口量测")}
  const themes=obj(o,"themes");const themeRefs={};
  for(const t of["light","dark"]){
    const th=obj(themes,t);
    if(!th){add("THEME_MISSING","themes."+t,"缺"+(t==="light"?"浅色":"深色")+"真机截图证据","unknown");continue}
    themeRefs[t]=freshEvidence("themes."+t,th);
    if(pureField(th,"visibleGlass")!==true)
      add("THEME_NOT_VISIBLE","themes."+t,"液态玻璃须真机可见，visibleGlass 须严格为 true",
        pureField(th,"visibleGlass")===UNREADABLE?"unknown":"fail");
    if(pureField(th,"gradientBackground")!==true)
      add("THEME_NOT_VISIBLE","themes."+t,"大面积模糊渐变背景须真机可见，gradientBackground 须严格为 true",
        pureField(th,"gradientBackground")===UNREADABLE?"unknown":"fail")}
  if(themeRefs.light&&themeRefs.dark&&themeRefs.light===themeRefs.dark)
    add("THEME_EVIDENCE_DUPLICATE","themes","浅深同图冒充，须两套主题各一张真机截图");
  const layout=obj(o,"layout");
  if(!layout)add("LAYOUT_MISSING","layout","布局量测缺失，真机量测后判定","unknown");
  else{
    for(const[scroll,client,label]of[["leftRailScrollHeight","leftRailClientHeight","左栏"],
        ["collectionScrollHeight","collectionClientHeight","采集箱"]]){
      const s=pureField(layout,scroll),cl=pureField(layout,client);
      if(!(typeof s==="number"&&Number.isFinite(s)&&s>=0)||!(typeof cl==="number"&&Number.isFinite(cl)&&cl>0))
        add("LAYOUT_INVALID","layout",label+"滚动高/可视高不可读或非法","unknown");
      else if(s>cl)add("LAYOUT_OVERFLOW","layout",label+"未一屏（滚动高大于可视高），不得冒充一屏")}
    if(pureField(layout,"horizontalOverflow")!==false)
      add("LAYOUT_OVERFLOW","layout","横向溢出须严格为 false",
        pureField(layout,"horizontalOverflow")===UNREADABLE?"unknown":"fail");
    const cb=pureField(layout,"checkboxCount");
    if(cb!==0)add("CHECKBOX_PRESENT","layout","无勾选 UI：checkboxCount 须严格为 0",
      cb===UNREADABLE||cb===undefined?"unknown":"fail");
    const gf=pureField(layout,"googleFonts");
    if(gf!==false)add("GOOGLE_FONTS_PRESENT","layout","页面不用 Google Fonts，googleFonts 须严格为 false",
      gf===UNREADABLE||gf===undefined?"unknown":"fail")}
  const motion=obj(o,"motion");
  if(!motion)add("MOTION_MISSING","motion","动效量测缺失，真机量测后判定","unknown");
  else{
    const durs=pureField(motion,"durationsMs");
    if(!Array.isArray(durs)||durs.length===0||durs.length>1000)
      add("MOTION_INVALID","motion","durationsMs 须为非空数组","unknown");
    else for(let i=0;i<durs.length;i++){const d=pureField(durs,String(i));
      if(!(typeof d==="number"&&Number.isFinite(d)&&d>=120&&d<=250))
        add("MOTION_INVALID","motion","UI 动效须 120–250ms，严禁 >300ms")}
    const eas=pureField(motion,"easings");
    if(!Array.isArray(eas)||eas.length===0||eas.length>1000)
      add("MOTION_INVALID","motion","easings 须为非空数组","unknown");
    else for(let i=0;i<eas.length;i++){const e=pureField(eas,String(i));
      if(e!=="ease-out"&&e!=="cubic-bezier(0.23,1,0.32,1)")
        add("MOTION_INVALID","motion","只用强 ease-out cubic-bezier(0.23,1,0.32,1)，不用 ease-in")}
    const props=pureField(motion,"properties");
    if(!Array.isArray(props)||props.length===0||props.length>1000)
      add("MOTION_INVALID","motion","properties 须为非空数组","unknown");
    else for(let i=0;i<props.length;i++){const p=pureField(props,String(i));
      if(p!=="transform"&&p!=="opacity")
        add("MOTION_INVALID","motion","只动 transform/opacity，禁 width/height/top/margin/padding 动效")}
    if(pureField(motion,"pressScale")!==0.97)
      add("MOTION_INVALID","motion","按钮按压 scale 须为 0.97",
        pureField(motion,"pressScale")===UNREADABLE?"unknown":"fail");
    if(pureField(motion,"reducedMotion")!==true)
      add("MOTION_INVALID","motion","prefers-reduced-motion 须严格为 true",
        pureField(motion,"reducedMotion")===UNREADABLE?"unknown":"fail");
    if(pureField(motion,"hoverGated")!==true)
      add("MOTION_INVALID","motion","hover 须包 @media (hover:hover)，hoverGated 须严格为 true",
        pureField(motion,"hoverGated")===UNREADABLE?"unknown":"fail")}
  const contrast=obj(o,"contrast");
  const ratio=contrast?pureField(contrast,"minRatio"):UNREADABLE;
  if(!(typeof ratio==="number"&&Number.isFinite(ratio)))
    add("CONTRAST_INVALID","contrast","对比度 minRatio 不可读或非法","unknown");
  else if(ratio<4.5)add("CONTRAST_FAIL","contrast","对比度须 WCAG AA ≥4.5:1");
  const checksRaw=o?pureField(o,"checks"):UNREADABLE;
  const seen=new Map();
  if(!Array.isArray(checksRaw))add("CHECKS_MISSING","checks","固定清单证据缺失，逐项真机截图后判定","unknown");
  else{
    const len=pureField(checksRaw,"length");
    if(!Number.isInteger(len)||len<0||len>1000)add("CHECKS_INVALID","checks","清单条数非法","unknown");
    else for(let i=0;i<len;i++){
      const it=pureField(checksRaw,String(i));
      if(!it||typeof it!=="object"||Array.isArray(it)){add("CHECK_INVALID","checks","清单条目类型非法");continue}
      const key=pureField(it,"key");
      if(typeof key!=="string"||!UI_APPLE_CHECKS.includes(key)){
        add("CHECK_UNKNOWN","checks","清单出现未知 key，不在固定 17 项内");continue}
      if(seen.has(key)){add("CHECK_DUPLICATE",key,"清单项重复");continue}
      seen.set(key,it);
      const st=pureField(it,"status");
      if(st!=="pass")add("CHECK_NOT_PASS",key,"该项 status 须严格为 pass",
        st===UNREADABLE||st===undefined||st==="unknown"?"unknown":"fail");
      freshEvidence(key,it)}}
  const items=UI_APPLE_CHECKS.map(key=>{
    if(!seen.has(key)){add("CHECK_MISSING",key,"固定清单缺项，补真机证据","unknown");
      return{key,status:"unknown"}}
    const mine=blockers.filter(b=>b.item===key);
    return{key,status:mine.length===0?"pass":(mine.some(b=>b.kind==="fail")?"fail":"unknown")}});
  const gem=obj(o,"geminiReview");
  if(!gem)add("GEMINI_REVIEW_MISSING","geminiReview","Gemini 第一轮 UI 验收缺失","unknown");
  else{
    if(pureField(gem,"status")!=="pass")
      add("GEMINI_REVIEW_BLOCKED","geminiReview","Gemini 验收 status 须严格为 pass",
        pureField(gem,"status")===UNREADABLE?"unknown":"fail");
    const gb=pureField(gem,"blockers");
    if(!Array.isArray(gb)||pureField(gb,"length")!==0)
      add("GEMINI_REVIEW_BLOCKED","geminiReview","Gemini 验收 blockers 须为空数组",
        gb===UNREADABLE||gb===undefined?"unknown":"fail")}
  const passed=items.filter(i=>i.status==="pass").length;
  const ready=blockers.length===0&&passed===UI_APPLE_CHECKS.length;
  const status=ready?"ready":(blockers.some(b=>b.kind==="fail")?"fail":"unknown");
  return{gate:"ui",status,ready,ok:ready,readOnly:true,executed:false,userDecision:"pending",items,
    blockers:blockers.map(({code,item,detail})=>({code,item,detail})),
    nextActions:ready?["呈用户一眼识别：浅/深真机截图并排，用户认出苹果风才算过"]
      :blockers.map(b=>b.item+"："+b.detail),
    summary:{passed,total:UI_APPLE_CHECKS.length,readyForUserRecognition:ready},
    note:"ready 只表示可呈用户确认，不代表 UI 验收通过；用户一眼识别为最终判定"}}
function uiAppleAcceptanceGate(input){try{return stampGateSubject({...uiAppleAcceptanceGate_raw(input),gate:"ui"},input)}catch(_e){
  return stampGateSubject({gate:"ui",status:"unknown",ready:false,ok:false,readOnly:true,executed:false,userDecision:"pending",
    items:UI_APPLE_CHECKS.map(key=>({key,status:"unknown"})),inputUnreadable:true,
    blockers:[{code:"FIELD_UNKNOWN",item:"input",detail:"UI 验收证据输入不可读"}],
    nextActions:["input：UI 验收证据输入不可读，真机截图后再判定"],
    summary:{passed:0,total:UI_APPLE_CHECKS.length,readyForUserRecognition:false},
    note:"ready 只表示可呈用户确认，不代表 UI 验收通过；用户一眼识别为最终判定"},input)}}

const COLLECTION_FIDELITY_DEFAULT_MAX_AGE_MS=24*60*60*1000,COLLECTION_FIDELITY_SKEW_MS=5*60*1000;
function collectionFidelityGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const blockers=[];
  const add=(code,item,detail,kind)=>blockers.push({code,item,detail,kind:kind||"fail"});
  const obj=(parent,key)=>{const v=parent?pureField(parent,key):UNREADABLE;
    return(v&&typeof v==="object"&&!Array.isArray(v))?v:null};
  const str=v=>typeof v==="string"&&v.trim()?v.trim():null;
  const num=v=>(typeof v==="number"&&Number.isFinite(v))?v:null;
  if(!o)add("INPUT_UNREADABLE","input","输入不可读，补真机实采证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_OR_CONFIRM_ATTEMPTED","input","保真准备出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("WRITE_OR_CONFIRM_ATTEMPTED","input","保真准备出现 confirm=true，整体不通过");
    else if(c!==false)add("FIELD_UNKNOWN","input","confirm 须严格为 false","unknown");
    const dup=pureField(o,"duplicateOf");
    if(dup!==null&&dup!==undefined&&dup!==false)
      add("DUPLICATE_OFFER","duplicateOf","同 offer 已进采集箱，重复采集拦截",
        dup===UNREADABLE?"unknown":"fail");
    const mf=pureField(o,"missingFields");
    if(!Array.isArray(mf))add("MISSING_FIELD","missingFields","missingFields 须为数组显式列缺失字段","unknown");
    else{const len=pureField(mf,"length");
      if(!Number.isInteger(len)||len<0||len>1000)add("MISSING_FIELD","missingFields","missingFields 条数非法","unknown");
      else for(let i=0;i<len;i++){const f=str(pureField(mf,String(i)));
        add("MISSING_FIELD",f||"missingFields","显式缺失字段未补齐，不得默认值填充冒充","unknown")}}}
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const nowRaw=o?pureField(o,"now"):UNREADABLE;
  const nowMs=strictIsoMs(nowRaw);
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","now","now 不可读，采集新鲜度不可核","unknown");
  const maxAgeRaw=o?pureField(o,"evidenceMaxAgeMs"):undefined;
  const maxAge=(typeof maxAgeRaw==="number"&&Number.isFinite(maxAgeRaw)&&maxAgeRaw>0&&maxAgeRaw<=7*24*60*60*1000)
    ?maxAgeRaw:COLLECTION_FIDELITY_DEFAULT_MAX_AGE_MS;
  if(maxAgeRaw!==undefined&&maxAgeRaw!==UNREADABLE&&maxAge!==maxAgeRaw)
    add("FIELD_UNKNOWN","evidenceMaxAgeMs","evidenceMaxAgeMs 非法，按默认 24 小时核","unknown");
  /* 源库存独立证据通道（2026-12-24加速，Codex设计）：采集箱封顶100不得冒充源库存，
     逐规格独立证据（源页直读/供应商确认/人工清点）可救封顶规格；证据双键（规格名+源SKU）
     对齐、stockCapped严格false、读数新鲜度复用now/evidenceMaxAgeMs（默认24h+5min偏差），
     过期/字段非法unknown，与未封顶采集值冲突blocked，重复/多余/不对齐blocked。
     无证据规格完全走旧路径（兼容旧输入与混合输入）；有证据必须全校验，不得挑拣忽略坏证据。 */
  const STOCK_EVIDENCE_TYPES=["source-page-read","supplier-confirmation","manual-count"];
  const evStats={provided:false,evidenceCount:0,matchedCount:0,passedCount:0,rescuedCount:0,unknownCount:0,blockedCount:0};
  const evEntries=[];
  const evRaw=o?pureField(o,"sourceStockEvidence"):undefined;
  if(evRaw!==undefined){
    evStats.provided=true;
    if(!Array.isArray(evRaw)){
      add("SOURCE_STOCK_EVIDENCE_INVALID","sourceStockEvidence","sourceStockEvidence 须为数组逐规格列证据","unknown");
      evStats.unknownCount++}
    else{
      const elen=pureField(evRaw,"length");
      if(!Number.isInteger(elen)||elen<0||elen>10000){
        add("SOURCE_STOCK_EVIDENCE_INVALID","sourceStockEvidence","sourceStockEvidence 条数非法","unknown");
        evStats.unknownCount++}
      else{
        evStats.evidenceCount=elen;const seenKey=new Set();
        for(let i=0;i<elen;i++){
          const e=pureField(evRaw,String(i)),item="sourceStockEvidence["+i+"]";
          if(!e||typeof e!=="object"||Array.isArray(e)){
            add("SOURCE_STOCK_EVIDENCE_INVALID",item,"证据条目类型非法","unknown");
            evStats.unknownCount++;continue}
          const en=str(pureField(e,"name")),esRaw=pureField(e,"sourceSkuId");
          const es=(typeof esRaw==="string"&&esRaw.trim())?esRaw.trim()
            :(typeof esRaw==="number"&&Number.isFinite(esRaw)?String(esRaw):null);
          const entry={item,name:en,sku:es,raw:e,consumed:false};
          if(!en||!es){
            add("SOURCE_STOCK_EVIDENCE_INVALID",item,"证据须列规格名与源SKU id双键对齐","unknown");
            evStats.unknownCount++;entry.consumed=true}
          else{
            const key=en+"\u0000"+es;
            if(seenKey.has(key)){
              add("SOURCE_STOCK_EVIDENCE_DUPLICATE",item,"同规格证据重复，逐规格只认一条");
              evStats.blockedCount++;entry.consumed=true}
            else seenKey.add(key)}
          evEntries.push(entry)}}}}
  const validateStockEvidence=entry=>{
    const e=entry.raw,item=entry.item;let ok=true;
    const st=str(pureField(e,"sourceType"));
    if(!st||!STOCK_EVIDENCE_TYPES.includes(st)){
      add("SOURCE_STOCK_EVIDENCE_INVALID",item+".sourceType",
        "证据来源须 source-page-read/supplier-confirmation/manual-count 之一","unknown");ok=false}
    if(pureField(e,"stockCapped")!==false){
      add("SOURCE_STOCK_EVIDENCE_INVALID",item+".stockCapped",
        "证据 stockCapped 须严格为 false，封顶值不得冒充源库存","unknown");ok=false}
    const stock=num(pureField(e,"sourceStock"));
    const rawStock=(stock!==null&&stock>=0&&Number.isSafeInteger(stock))?stock:null;
    if(rawStock===null){
      add("SOURCE_STOCK_EVIDENCE_INVALID",item+".sourceStock","证据源库存须非负安全整数","unknown");ok=false}
    const at=pureField(e,"readAt");
    const ms=strictIsoMs(at);
    if(!Number.isFinite(ms)){
      add("SOURCE_STOCK_EVIDENCE_INVALID",item+".readAt","证据读数时间缺失或非法","unknown");ok=false}
    else if(!Number.isFinite(nowMs)){
      add("SOURCE_STOCK_EVIDENCE_INVALID",item+".readAt","now 不可读，证据新鲜度不可核","unknown");ok=false}
    else if(ms>nowMs+COLLECTION_FIDELITY_SKEW_MS){
      add("SOURCE_STOCK_EVIDENCE_STALE",item+".readAt","证据读数时间在未来超出偏差，不可信","unknown");ok=false}
    else if(nowMs-ms>maxAge){
      add("SOURCE_STOCK_EVIDENCE_STALE",item+".readAt","证据已过期，重新读数再判定","unknown");ok=false}
    if(!ok)evStats.unknownCount++;
    return{ok,stock:ok?rawStock:null,rawStock}};
  const findStockEvidence=(name,sku)=>{
    if(!name||!sku)return null;
    let partial=null;
    for(const entry of evEntries){
      if(entry.consumed)continue;
      if(entry.name===name&&entry.sku===sku){
        entry.consumed=true;evStats.matchedCount++;return entry}
      if(!partial&&(entry.sku===sku||entry.name===name))partial=entry}
    if(partial){
      partial.consumed=true;evStats.matchedCount++;evStats.blockedCount++;
      add("SOURCE_STOCK_EVIDENCE_MISMATCH",partial.item,
        "证据规格名/SKU与采集规格不对齐（须双键同时一致）");
      return{invalid:true}}
    return null};
  const src=obj(o,"source");
  let sourceVariantCount=null;
  if(!src)add("SOURCE_IDENTITY_UNKNOWN","source","源商品身份缺失，补源页对照证据","unknown");
  else{
    const url=str(pureField(src,"url")),offerId=pureField(src,"offerId");
    let parsedUrl=null;
    if(!url||!/^https?:\/\//.test(url))
      add("SOURCE_IDENTITY_UNKNOWN","source.url","源 URL 缺失或非法，须可追溯源商品页","unknown");
    else{
      try{parsedUrl=new URL(url)}catch(_e){
        add("SOURCE_IDENTITY_UNKNOWN","source.url","源 URL 缺失或非法，须可追溯源商品页","unknown");
      }
    }
    const oid=(typeof offerId==="string"&&offerId.trim())?offerId.trim()
      :(typeof offerId==="number"&&Number.isFinite(offerId)?String(offerId):null);
    const urlMatchesOfferId=(u,id)=>{
      const segs=u.pathname.split("/");
      for(const seg of segs)if(seg.replace(/\.html?$/i,"")===id)return true;
      for(const k of ["id","itemId","offerId"])if(u.searchParams.getAll(k).includes(id))return true;
      return false;
    };
    if(!oid)add("SOURCE_IDENTITY_UNKNOWN","source.offerId","源 offer_id 缺失，须可追溯","unknown");
    else if(parsedUrl&&!urlMatchesOfferId(parsedUrl,oid))
      add("SOURCE_IDENTITY_MISMATCH","source.offerId","offer_id 与源 URL 对不上，疑采错商品");
    const platform=str(pureField(src,"platform"));
    if(!platform)
      add("SOURCE_IDENTITY_UNKNOWN","source.platform","源平台缺失","unknown");
    else if(parsedUrl){
      const PLATFORM_HOSTS={
        "1688":["1688.com"],
        taobao:["taobao.com"],
        tmall:["tmall.com"],
        pdd:["yangkeduo.com","pinduoduo.com"]
      };
      const allowed=PLATFORM_HOSTS[platform.toLowerCase()];
      if(allowed){
        const host=parsedUrl.hostname.toLowerCase().replace(/\.+$/,"");
        if(!allowed.some(d=>host===d||host.endsWith("."+d)))
          add("SOURCE_IDENTITY_MISMATCH","source.platform","源平台与源 URL 域名不一致，疑冒充源站");
      }
    }
    const title=str(pureField(src,"title")),srcTitle=str(pureField(src,"sourceTitle"));
    if(!title||!srcTitle)add("TITLE_UNKNOWN","source.title","标题原文/源标题缺失，不得改写冒充原文","unknown");
    else if(title!==srcTitle)add("TITLE_MISMATCH","source.title","采集标题与源标题原文不一致");
    const svc=pureField(src,"sourceVariantCount");
    if(!(Number.isInteger(svc)&&svc>0&&svc<=10000))
      add("VARIANT_COUNT_UNKNOWN","source.sourceVariantCount","源规格数缺失或非法，须源页逐规格数","unknown");
    else sourceVariantCount=svc;
    const at=pureField(src,"collectedAt");
    const ms=strictIsoMs(at);
    if(!Number.isFinite(ms))add("COLLECTED_AT_UNKNOWN","source.collectedAt","采集时间缺失或非法","unknown");
    else if(Number.isFinite(nowMs)){
      if(ms>nowMs+COLLECTION_FIDELITY_SKEW_MS)
        add("COLLECTED_AT_INVALID","source.collectedAt","采集时间在未来，不可信");
      else if(nowMs-ms>maxAge)
        add("COLLECTION_STALE","source.collectedAt","采集已过期，重新实采再判定")}}
  const varsRaw=o?pureField(o,"variants"):UNREADABLE;
  let variantCount=0,excludedCount=0,subsetDeclared=false;const excludedByReason={};const variantRefs=[];
  const selectedNames=new Set(),selectedSkus=new Set();
  if(!Array.isArray(varsRaw))add("VARIANT_COUNT_UNKNOWN","variants","采集规格缺失，逐规格实采后判定","unknown");
  else{
    const len=pureField(varsRaw,"length");
    if(!Number.isInteger(len)||len<0||len>10000)
      add("VARIANT_COUNT_UNKNOWN","variants","采集规格条数非法","unknown");
    else{
      variantCount=len;
      if(len===0)
        add("SELECTED_VARIANTS_EMPTY","variants","选中规格数为 0（variants 为空），选中 0 规格不得进入口头上架准备");
      const seenSku=selectedSkus,seenName=selectedNames,seenRef=new Set();
      for(let i=0;i<len;i++){
        const v=pureField(varsRaw,String(i)),item="variants["+i+"]";
        if(!v||typeof v!=="object"||Array.isArray(v)){
          add("VARIANT_FIELD_UNKNOWN",item,"规格条目类型非法","unknown");continue}
        const name=str(pureField(v,"name"));
        if(!name)add("VARIANT_FIELD_UNKNOWN",item+".name","规格名缺失","unknown");
        else if(seenName.has(name))add("VARIANT_FIELD_MISMATCH",item+".name","规格名重复，变体不可区分");
        else seenName.add(name);
        const skuRaw=pureField(v,"sourceSkuId");
        const sku=(typeof skuRaw==="string"&&skuRaw.trim())?skuRaw.trim()
          :(typeof skuRaw==="number"&&Number.isFinite(skuRaw)?String(skuRaw):null);
        if(!sku)add("VARIANT_FIELD_UNKNOWN",item+".sourceSkuId","源 SKU id 缺失","unknown");
        else if(seenSku.has(sku))add("VARIANT_FIELD_MISMATCH",item+".sourceSkuId","源 SKU id 重复");
        else seenSku.add(sku);
        const price=num(pureField(v,"purchasePrice"));
        if(price===null||price<=0)
          add("VARIANT_FIELD_UNKNOWN",item+".purchasePrice","采购价缺失或非法，须源页实价","unknown");
        const capped=pureField(v,"stockCapped"),stock=num(pureField(v,"sourceStock"));
        const stockValid=stock!==null&&stock>=0&&Number.isInteger(stock);
        const ev=findStockEvidence(name,sku);
        if(ev&&ev.invalid){/* 证据不对齐已 blocked，不回退旧路径 */}
        else if(ev){
          const vv=validateStockEvidence(ev);
          if(vv.rawStock!==null&&capped===false&&stockValid&&stock!==vv.rawStock){
            add("SOURCE_STOCK_EVIDENCE_CONFLICT",item+".sourceStock",
              "采集源库存与独立证据冲突（未封顶采集值≠证据值）");
            evStats.blockedCount++}
          else if(vv.ok){
            if(vv.rawStock===0){
              add("SOURCE_STOCK_ZERO",item+".sourceStock",
                "选中规格独立证据源库存为 0，只上原网页有库存规格");
              evStats.blockedCount++}
            else{
              evStats.passedCount++;
              if(!(capped===false&&stockValid))evStats.rescuedCount++}}}
        else if(capped===true)
          add("SOURCE_STOCK_CAPPED_OR_UNKNOWN",item+".sourceStock",
            "采集箱封顶值（如100）不得冒充源库存，须独立源库存证据","unknown");
        else if(capped!==false)
          add("SOURCE_STOCK_CAPPED_OR_UNKNOWN",item+".stockCapped","stockCapped 须严格为 false","unknown");
        else if(stock===null||stock<0||!Number.isInteger(stock))
          add("SOURCE_STOCK_CAPPED_OR_UNKNOWN",item+".sourceStock","源库存缺失或非法","unknown");
        else if(stock===0)
          add("SOURCE_STOCK_ZERO",item+".sourceStock","选中规格源库存为 0，只上原网页有库存规格");
        const weight=num(pureField(v,"weightG")),pack=str(pureField(v,"packaging")),
          wsrc=str(pureField(v,"weightSource"));
        if(weight===null||weight<=0||!pack)
          add("WEIGHT_PACKAGING_UNKNOWN",item,"毛重/包装缺失标 unknown，不得编造","unknown");
        if(!wsrc||!["source-page","measured","supplier"].includes(wsrc))
          add("WEIGHT_PACKAGING_SOURCE_INVALID",item+".weightSource",
            "毛重/包装来源须 source-page/measured/supplier 之一",wsrc?"fail":"unknown");
        const ref=str(pureField(v,"mainImageRef"));
        if(!ref)add("VARIANT_IMAGE_MISMATCH",item+".mainImageRef","变体专属主图缺失","unknown");
        else if(seenRef.has(ref))add("VARIANT_IMAGE_MISMATCH",item+".mainImageRef","变体专属主图重复，疑串款共用主图");
        else{seenRef.add(ref);variantRefs.push(ref)}}}}
  /* 子集声明（2026-12-23加速）：只上部分规格须声明源规格数/选中数/剔除清单+理由，
     无声明仍按漏采拦截；声明与实采逐项对账，剔除不得与选中重叠，理由枚举外不认。 */
  if(sourceVariantCount!==null&&Array.isArray(varsRaw)){
    const subRaw=o?pureField(o,"selectedSubset"):UNREADABLE;
    if(variantCount>sourceVariantCount)
      add("VARIANT_COUNT_MISMATCH","variants","采集规格数多于源规格数，疑多采/串款");
    else if(subRaw===undefined||subRaw===null){
      if(variantCount!==sourceVariantCount)
        add("VARIANT_COUNT_MISMATCH","variants",
          "采集规格数与源规格数不一致且无子集声明（selectedSubset：源规格数/选中数/剔除清单+理由），疑漏采")}
    else{
      subsetDeclared=true;
      const sub=(subRaw&&typeof subRaw==="object"&&!Array.isArray(subRaw))?subRaw:null;
      if(!sub)add("SUBSET_DECLARATION_INVALID","selectedSubset","子集声明须为对象","unknown");
      else{
        const sSrc=pureField(sub,"sourceVariantCount"),sSel=pureField(sub,"selectedCount");
        if(sSrc!==sourceVariantCount)
          add("SUBSET_DECLARATION_INVALID","selectedSubset.sourceVariantCount",
            "声明源规格数与 source.sourceVariantCount 不一致",sSrc===UNREADABLE||sSrc===undefined?"unknown":"fail");
        if(sSel!==variantCount)
          add("SUBSET_DECLARATION_INVALID","selectedSubset.selectedCount",
            "声明选中数与实采规格数不一致",sSel===UNREADABLE||sSel===undefined?"unknown":"fail");
        const sExc=pureField(sub,"excludedCount");
        if(sExc!==undefined&&(!Number.isInteger(sExc)||sExc<0||sExc!==sourceVariantCount-variantCount))
          add("SUBSET_DECLARATION_INVALID","selectedSubset.excludedCount","声明剔除数与源规格数-选中数不一致",sExc===UNREADABLE?"unknown":"fail");
        const selIds=pureField(sub,"selectedSourceSkuIds");
        if(selIds!==undefined){
          if(!Array.isArray(selIds))add("SUBSET_DECLARATION_INVALID","selectedSubset.selectedSourceSkuIds","选中SKU清单须为数组","unknown");
          else{const sl=pureField(selIds,"length");const idSet=new Set();
            if(!Number.isInteger(sl)||sl!==variantCount)add("SUBSET_DECLARATION_INVALID","selectedSubset.selectedSourceSkuIds","选中SKU清单条数与实采不一致");
            else for(let i=0;i<sl;i++){const v=pureField(selIds,String(i));
              const id=(typeof v==="string"&&v.trim())?v.trim():(typeof v==="number"&&Number.isFinite(v)?String(v):null);
              if(!id||idSet.has(id)||!selectedSkus.has(id))add("SUBSET_DECLARATION_INVALID","selectedSubset.selectedSourceSkuIds","选中SKU清单与实采集合不一致");
              else idSet.add(id)}}}
        const userConfirmed=pureField(sub,"userConfirmed");
        const exRaw=pureField(sub,"excluded");
        if(!Array.isArray(exRaw))
          add("SUBSET_DECLARATION_INVALID","selectedSubset.excluded","剔除清单须为数组逐款列明","unknown");
        else{
          const elen=pureField(exRaw,"length");
          if(!Number.isInteger(elen)||elen<0||elen>10000)
            add("SUBSET_DECLARATION_INVALID","selectedSubset.excluded","剔除清单条数非法","unknown");
          else{
            excludedCount=elen;
            if(variantCount+elen!==sourceVariantCount)
              add("SUBSET_DECLARATION_INVALID","selectedSubset.excluded",
                "选中数+剔除数≠源规格数，子集对账不平");
            const REASONS=["user-instruction","low-stock","out-of-stock","packaging-not-eligible","duplicate-variant","other"];
            const exNames=new Set(),exSkus=new Set();
            for(let i=0;i<elen;i++){
              const e=pureField(exRaw,String(i)),item="selectedSubset.excluded["+i+"]";
              if(!e||typeof e!=="object"||Array.isArray(e)){
                add("SUBSET_DECLARATION_INVALID",item,"剔除条目类型非法","unknown");continue}
              const en=str(pureField(e,"name")),esRaw=pureField(e,"sourceSkuId");
              const es=(typeof esRaw==="string"&&esRaw.trim())?esRaw.trim()
                :(typeof esRaw==="number"&&Number.isFinite(esRaw)?String(esRaw):null);
              if(!en)add("SUBSET_DECLARATION_INVALID",item+".name","剔除规格须同时列规格名 name","unknown");
              if(!es)add("SUBSET_DECLARATION_INVALID",item+".sourceSkuId","剔除规格须同时列源SKU id sourceSkuId","unknown");
              if(en&&(selectedNames.has(en)||exNames.has(en)))
                add("SUBSET_DECLARATION_INVALID",item+".name","剔除规格名与选中/其他剔除重叠");
              if(en)exNames.add(en);
              if(es&&(selectedSkus.has(es)||exSkus.has(es)))
                add("SUBSET_DECLARATION_INVALID",item+".sourceSkuId","剔除源SKU与选中/其他剔除重叠");
              if(es)exSkus.add(es);
              const reason=str(pureField(e,"reason"));
              if(!reason||!REASONS.includes(reason))
                add("SUBSET_DECLARATION_INVALID",item+".reason",
                  "剔除理由须枚举之一："+REASONS.join("/"),reason?"fail":"unknown");
              else if(reason==="other"&&!str(pureField(e,"reasonDetail")))
                add("SUBSET_DECLARATION_INVALID",item+".reasonDetail","理由 other 须写明 reasonDetail","unknown");
              if(reason&&REASONS.includes(reason))excludedByReason[reason]=(excludedByReason[reason]||0)+1;
              if((reason==="user-instruction"||reason==="packaging-not-eligible")&&userConfirmed!==true)
                add("SUBSET_DECLARATION_INVALID",item+".reason","用户指令/包装不合格剔除须 selectedSubset.userConfirmed 严格为 true",userConfirmed===UNREADABLE||userConfirmed===undefined?"unknown":"fail");
              if(reason==="low-stock"||reason==="out-of-stock"){
                const cappedE=pureField(e,"stockCapped");
                const st=num(pureField(e,"sourceStock")),th=num(pureField(e,"stockThreshold"));
                const stValid=st!==null&&st>=0&&Number.isInteger(st);
                const thValid=th!==null&&Number.isInteger(th)&&th>=1&&th<=100;
                const ev=(en&&es)?findStockEvidence(en,es):null;
                if(ev&&ev.invalid){/* 证据不对齐已 blocked */}
                else if(ev){
                  const vv=validateStockEvidence(ev);
                  if(vv.rawStock!==null&&cappedE===false&&stValid&&st!==vv.rawStock){
                    add("SOURCE_STOCK_EVIDENCE_CONFLICT",item+".sourceStock",
                      "剔除规格采集库存与独立证据冲突（未封顶采集值≠证据值）");
                    evStats.blockedCount++}
                  else if(vv.ok){
                    if(reason==="out-of-stock"&&vv.stock!==0)
                      add("SUBSET_DECLARATION_INVALID",item+".sourceStock","无库存剔除须证据源库存严格为 0","unknown");
                    else if(reason==="low-stock"&&(!thValid||vv.stock>=th))
                      add("SUBSET_DECLARATION_INVALID",item+".sourceStock",
                        "低库存剔除须列整数阈值(1..100)且证据源库存<阈值","unknown");
                    else{
                      evStats.passedCount++;
                      if(!(cappedE===false&&stValid))evStats.rescuedCount++}}}
                else{
                  if(cappedE!==false)
                    add("SUBSET_DECLARATION_INVALID",item+".stockCapped","库存类剔除须 stockCapped 严格为 false，封顶值不得冒充源库存","unknown");
                  if(reason==="out-of-stock"&&(st!==0))
                    add("SUBSET_DECLARATION_INVALID",item+".sourceStock","无库存剔除须 sourceStock 严格为 0","unknown");
                  else if(reason==="low-stock"&&(!stValid||!thValid||st>=th))
                    add("SUBSET_DECLARATION_INVALID",item+".sourceStock",
                      "低库存剔除须列整数源库存与整数阈值(1..100)且库存<阈值","unknown")}}}}}}}}
  for(const entry of evEntries)if(!entry.consumed){
    entry.consumed=true;evStats.blockedCount++;
    add("SOURCE_STOCK_EVIDENCE_EXTRA",entry.item,"证据无对应选中/库存剔除规格，多余证据拦截")}
  const imgs=obj(o,"images");
  if(!imgs)add("IMAGE_EVIDENCE_UNKNOWN","images","图片证据缺失，补源页图对照","unknown");
  else{
    const origin=pureField(imgs,"origin");
    if(origin!=="source-page")
      add("IMAGE_ORIGIN_INVALID","images.origin","图片须原商品网页图，AI 生成图不得冒充原图",
        origin===UNREADABLE||origin===undefined?"unknown":"fail");
    for(const[k,sk,label]of[["mainCount","sourceMainCount","主图"],["detailCount","sourceDetailCount","详情图"]]){
      const n=pureField(imgs,k),sn=pureField(imgs,sk);
      if(!(Number.isInteger(n)&&n>=0)||!(Number.isInteger(sn)&&sn>=0))
        add("IMAGE_EVIDENCE_UNKNOWN","images."+k,label+"计数/源计数缺失或非法","unknown");
      else if(n===0||sn===0)add("IMAGE_COUNT_MISMATCH","images."+k,"源页"+label+"为 0 不得进入口头上架准备");
      else if(n!==sn)add("IMAGE_COUNT_MISMATCH","images."+k,label+"计数与源页不一致")}
    const refs=pureField(imgs,"variantMainRefs");
    if(!Array.isArray(refs))add("IMAGE_EVIDENCE_UNKNOWN","images.variantMainRefs","变体主图引用清单缺失","unknown");
    else{
      const len=pureField(refs,"length");
      if(!Number.isInteger(len)||len<0||len>10000)
        add("IMAGE_EVIDENCE_UNKNOWN","images.variantMainRefs","变体主图引用条数非法","unknown");
      else{
        const list=[];
        for(let i=0;i<len;i++){const r=str(pureField(refs,String(i)));
          if(!r)add("VARIANT_IMAGE_MISMATCH","images.variantMainRefs","变体主图引用为空","unknown");
          else list.push(r)}
        if(variantCount>0&&list.length!==variantCount)
          add("VARIANT_IMAGE_MISMATCH","images.variantMainRefs","变体主图数与规格数不一致");
        if(new Set(list).size!==list.length)
          add("VARIANT_IMAGE_MISMATCH","images.variantMainRefs","变体主图重复，疑串款共用主图");
        for(const r of variantRefs)if(!list.includes(r))
          add("VARIANT_IMAGE_MISMATCH","images.variantMainRefs","规格主图不在图片清单内，疑串款");
        const mc=pureField(imgs,"mainCount");
        if(Number.isInteger(mc)&&mc>=0&&mc<len)
          add("IMAGE_COUNT_MISMATCH","images.mainCount","主图数少于变体专属主图数")}}}
  const certs=obj(o,"certificates");
  if(!certs)add("CERTIFICATE_UNCHECKED","certificates","跨境证书区未核，逐份核后判定","unknown");
  else{
    const st=pureField(certs,"status");
    if(st==="unchecked"||st===undefined||st===UNREADABLE)
      add("CERTIFICATE_UNCHECKED","certificates.status","跨境证书区未核，不得声称有/无证书","unknown");
    else if(st!=="checked"&&st!=="none")
      add("CERTIFICATE_UNCHECKED","certificates.status","证书状态须 checked/none/unchecked 之一");
    else{
      const items=pureField(certs,"items");
      if(!Array.isArray(items))
        add("CERTIFICATE_UNCHECKED","certificates.items","证书清单缺失","unknown");
      else{
        const len=pureField(items,"length");
        if(!Number.isInteger(len)||len<0||len>1000)
          add("CERTIFICATE_UNCHECKED","certificates.items","证书条数非法","unknown");
        else{
          if(st==="none"&&len>0)
            add("CERTIFICATE_COVERAGE_MISMATCH","certificates","声称无证书但清单非空，状态矛盾");
          if(st==="checked"&&len===0)
            add("CERTIFICATE_COVERAGE_MISMATCH","certificates","声称已核有证书但清单为空，须改 none 或补清单");
          const seenCerts=new Set();
          for(let i=0;i<len;i++){
            const it=pureField(items,String(i)),item="certificates.items["+i+"]";
            if(!it||typeof it!=="object"||Array.isArray(it)){
              add("CERTIFICATE_UNCHECKED",item,"证书条目类型非法","unknown");continue}
            const std=str(pureField(it,"standard")),iss=str(pureField(it,"issuer")),rep=str(pureField(it,"reportNo"));
            if(!std||!iss||!rep)
              add("CERTIFICATE_UNCHECKED",item,"证书标准/机构/报告号不齐","unknown");
            else{
              const certKey=JSON.stringify([std,iss,rep]);
              if(seenCerts.has(certKey))
                add("CERTIFICATE_COVERAGE_MISMATCH",item,"证书清单存在重复条目");
              else seenCerts.add(certKey)}
            const cov=pureField(it,"coverage");
            if(cov==="unmapped")
              add("CERTIFICATE_UNCHECKED",item+".coverage",
                "证书型号代码对不上中文规格，不得声称覆盖本款","unknown");
            else if(cov!=="mapped")
              add("CERTIFICATE_COVERAGE_MISMATCH",item+".coverage",
                "证书覆盖关系须 mapped/unmapped 之一",cov===UNREADABLE||cov===undefined?"unknown":"fail")}}}}}
  const ui=obj(o,"ui");
  if(!ui)add("UI_EVIDENCE_UNKNOWN","ui","采集箱界面证据缺失，真机核后判定","unknown");
  else{
    const cb=pureField(ui,"checkboxCount");
    if(cb!==0)add("CHECKBOX_PRESENT","ui.checkboxCount","无勾选 UI：checkboxCount 须严格为 0",
      cb===UNREADABLE||cb===undefined?"unknown":"fail");
    const badge=pureField(ui,"skuBadgeOnly");
    if(badge!==true)add("SKU_BADGE_INVALID","ui.skuBadgeOnly","采集箱只显 SKU×N 徽章，skuBadgeOnly 须严格为 true",
      badge===UNREADABLE||badge===undefined?"unknown":"fail")}
  const ready=blockers.length===0;
  const status=ready?"ready":(blockers.some(b=>b.kind==="fail")?"blocked":"unknown");
  return{gate:"collection",status,ready,ok:ready,readOnly:true,executed:false,
    blockers:blockers.map(({code,item,detail})=>({code,item,detail})),
    nextActions:ready?["可进入口头上架准备；阶段2验收仍须真机实采+用户确认"]
      :blockers.map(b=>b.item+"："+b.detail),
    summary:{variantCount,sourceVariantCount,selectedCount:variantCount,excludedCount,subsetDeclared,isSubset:subsetDeclared&&excludedCount>0,excludedByReason,sourceStockEvidence:evStats,readyForOralListingPrep:ready},
    note:"ready 只表示采集保真证据齐、可进入口头上架准备，不代表阶段2验收通过"}}
function collectionFidelityGate(input){try{return stampGateSubject({...collectionFidelityGate_raw(input),gate:"collection"},input)}catch(_e){
  return stampGateSubject({gate:"collection",status:"unknown",ready:false,ok:false,readOnly:true,executed:false,inputUnreadable:true,
    blockers:[{code:"FIELD_UNKNOWN",item:"input",detail:"采集保真证据输入不可读"}],
    nextActions:["input：采集保真证据输入不可读，真机实采后再判定"],
    summary:{variantCount:0,sourceVariantCount:null,sourceStockEvidence:{provided:false,evidenceCount:0,matchedCount:0,passedCount:0,rescuedCount:0,unknownCount:0,blockedCount:0},readyForOralListingPrep:false},
    note:"ready 只表示采集保真证据齐、可进入口头上架准备，不代表阶段2验收通过"},input)}}

/* ---------- 阶段3定价运费真机准备门禁（2026-12-23，Codex设计/Antigravity降档查） ----------
   纯函数：判定一份定价测算可否呈用户选档/进入上架准备；ready 不等于阶段3验收通过，
   真机核价+用户选档为最终判定。费用逐项按 2026-12-17 三方求证定版与 calcAtMax 重算
   对账到分（0 分容差）；假设（借估毛重/包装、保守佣金）须明示确认，采购价未确认拦截；
   利润底线现在≥25%、2027含税≥20%，恰达通过，低于须用户明示薄利并显式标记；
   type122 中介费基数未明不含、note 明示。unknown 不冒充 ready，冻结/throwing getter fail-closed。 */
const PRICING_FX_MAX_AGE_MS=31*24*60*60*1000;
function pricingFreightGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const blockers=[];const assumptions=[];
  const add=(code,item,detail,kind)=>blockers.push({code,item,detail,kind:kind||"fail"});
  const obj=(parent,key)=>{const v=parent?pureField(parent,key):UNREADABLE;
    return(v&&typeof v==="object"&&!Array.isArray(v))?v:null};
  const num=v=>(typeof v==="number"&&Number.isFinite(v))?v:null;
  const str=v=>typeof v==="string"&&v.trim()?v.trim():null;
  if(!o)add("INPUT_UNREADABLE","input","输入不可读，补定价测算证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_OR_CONFIRM_ATTEMPTED","input","定价准备出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("WRITE_OR_CONFIRM_ATTEMPTED","input","定价准备出现 confirm=true，整体不通过");
    else if(c!==false)add("FIELD_UNKNOWN","input","confirm 须严格为 false","unknown");}
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const nowRaw=o?pureField(o,"now"):UNREADABLE;
  const nowMs=strictIsoMs(nowRaw);
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","now","now 不可读，汇率新鲜度不可核","unknown");
  const inp=obj(o,"inputs");
  let snap=null,maxPrice=null;
  if(!inp)add("INPUT_MISSING","inputs","定价输入缺失，补采购价/毛重/包装/佣金率及来源","unknown");
  else{
    const purchasePrice=num(pureField(inp,"purchasePrice"));
    const weightG=num(pureField(inp,"weightG"));
    const commissionRate=num(pureField(inp,"commissionRate"));
    const cardRatioRaw=pureField(inp,"cardRatio");
    const cardRatio=(cardRatioRaw===undefined||cardRatioRaw===null)?0.88:num(cardRatioRaw);
    const dims={};let dimCount=0;
    for(const k of["lenCm","widCm","heiCm"]){const v=pureField(inp,k);
      dims[k]=(v===undefined||v===null)?null:num(v);if(dims[k]!==null)dimCount++}
    if(!(purchasePrice>0&&purchasePrice<=1e7))add("INPUT_INVALID","inputs.purchasePrice","采购价须为大于 0 的数字");
    if(!(weightG>=1&&weightG<=200000))add("INPUT_INVALID","inputs.weightG","毛重(g)须为 1–200000 的数字");
    if(!(commissionRate>=0&&commissionRate<=0.9))add("INPUT_INVALID","inputs.commissionRate","佣金率须为 0–90% 小数");
    if(!(cardRatio>=0.1&&cardRatio<=1))add("INPUT_INVALID","inputs.cardRatio","卡价比须为 10%–100%（默认 88%）");
    if(dimCount>0&&dimCount<3)add("INPUT_INVALID","inputs.packaging","包装长宽高须三项齐全或全缺");
    for(const k of["lenCm","widCm","heiCm"])
      if(dims[k]!==null&&!(dims[k]>0&&dims[k]<=1000))add("INPUT_INVALID","inputs."+k,"包装尺寸(cm)须为大于 0 的数字");
    const srcCheck=(key,allowed,assumedVal,label)=>{
      const s=str(pureField(inp,key));
      if(!s||!allowed.includes(s)){add("SOURCE_MISSING","inputs."+key,label+"来源缺失或非法，须明示来源","unknown");return null}
      if(s===assumedVal)assumptions.push(key+"="+s);
      return s};
    const pSrc=srcCheck("purchaseSource",["user-confirmed","source-page","assumed"],"assumed","采购价");
    if(pSrc==="assumed")add("PURCHASE_UNCONFIRMED","inputs.purchaseSource","采购价为假设值，须用户确认或源页核实后才可呈选档");
    srcCheck("weightSource",["measured","source-page","borrowed-assumed"],"borrowed-assumed","毛重");
    if(dimCount===3)srcCheck("packagingSource",["measured","source-page","borrowed-assumed"],"borrowed-assumed","包装");
    srcCheck("commissionSource",["live-read","conservative-assumed"],"conservative-assumed","佣金率");
    const fx=num(pureField(inp,"fxRub"));
    if(fx===null)add("FX_INVALID","inputs.fxRub","汇率缺失，定版 ¥1≈₽10.4","unknown");
    else if(fx!==FX_RUB)add("FX_INVALID","inputs.fxRub","汇率非定版 10.4，旧汇率口径禁用");
    const fxAt=pureField(inp,"fxCheckedAt");
    const fxMs=strictIsoMs(fxAt);
    if(!Number.isFinite(fxMs))add("FX_DATE_MISSING","inputs.fxCheckedAt","汇率核验日期缺失，每月复核","unknown");
    else if(Number.isFinite(nowMs)){
      if(fxMs>nowMs+5*60*1000)add("FX_DATE_INVALID","inputs.fxCheckedAt","汇率核验日期在未来");
      else if(nowMs-fxMs>PRICING_FX_MAX_AGE_MS)add("FX_STALE","inputs.fxCheckedAt","汇率核验超 31 天，须复核后再呈选档","unknown");}
    if(purchasePrice>0&&weightG>=1&&commissionRate>=0&&cardRatio>=0.1)
      snap={cardRatio,weightG,lenCm:dims.lenCm,widCm:dims.widCm,heiCm:dims.heiCm,commissionRate,purchasePrice};}
  const mpRaw=o?pureField(o,"maxPrice"):UNREADABLE;
  maxPrice=num(mpRaw);
  if(!(maxPrice>0&&maxPrice<=1e7)){add("INPUT_INVALID","maxPrice","最高价须为大于 0 的数字");maxPrice=null}
  let recomputed=null;
  if(snap&&maxPrice){
    const r=calcAtMax(snap,maxPrice);
    if(!r||r.error)add("RECALC_FAILED","result","定版重算失败："+((r&&r.error)||"未知"));
    else recomputed=r;
    if(recomputed&&(recomputed.tier==="Big"||recomputed.tier==="Premium Big")&&snap.lenCm===null)
      add("PACKAGING_UNKNOWN","inputs.packaging","Big 档须包装尺寸算体积重，缺失不得默认","unknown");}
  const result=obj(o,"result");
  if(!result)add("BREAKDOWN_MISSING","result","费用逐项明细缺失","unknown");
  else if(recomputed){
    const money=["maxPrice","cardPrice","listPrice","valueRub","freight","freightP","freightQ",
      "eService","eServiceRub","acquiring","commission","discount","proceeds","profit",
      "vat2027","proceedsAfterVat","profitAfterVat"];
    for(const k of money){const v=num(pureField(result,k));
      if(v===null)add("BREAKDOWN_MISSING","result."+k,"费用逐项缺失："+k,"unknown");
      else if(Math.round(v*100)!==Math.round(recomputed[k]*100))
        add("BREAKDOWN_MISMATCH","result."+k,"与定版重算对账不符（0 分容差）："+k)}
    for(const k of["profitRate","profitRateAfterVat"]){const v=num(pureField(result,k));
      if(v===null)add("BREAKDOWN_MISSING","result."+k,"利润率缺失："+k,"unknown");
      else if(recomputed[k]===null||Math.round(v*10000)!==Math.round(recomputed[k]*10000))
        add("BREAKDOWN_MISMATCH","result."+k,"利润率与定版重算不符："+k)}
    for(const k of["billWeightG","volWeightG"]){const v=pureField(result,k);
      if(v===undefined)add("BREAKDOWN_MISSING","result."+k,"计费重缺失："+k,"unknown");
      else if(v!==recomputed[k])add("BREAKDOWN_MISMATCH","result."+k,"计费重与定版重算不符："+k)}
    const tier=str(pureField(result,"tier"));
    if(!tier)add("BREAKDOWN_MISSING","result.tier","运费档位缺失","unknown");
    else if(tier!==recomputed.tier)add("BREAKDOWN_MISMATCH","result.tier","运费档位与定版分档不符");
    const fxR=num(pureField(result,"fxRub"));
    if(fxR===null)add("BREAKDOWN_MISSING","result.fxRub","明细汇率缺失","unknown");
    else if(fxR!==FX_RUB)add("BREAKDOWN_MISMATCH","result.fxRub","明细汇率非定版 10.4");
    for(const k of["salePrice","elasticCardPrice","eServiceRawRub","commissionGross","commissionFloor"]){
      if(!Object.prototype.hasOwnProperty.call(result,k))continue;
      const raw=pureField(result,k);
      if(raw===undefined)continue;
      const v=num(raw);
      if(v===null||Math.round(v*100)!==Math.round(recomputed[k]*100))
        add("BREAKDOWN_MISMATCH","result."+k,"呈现字段与定版重算对账不符（0 分容差）："+k)}
    for(const k of["priceBasis","basis"]){
      if(!Object.prototype.hasOwnProperty.call(result,k))continue;
      const raw=pureField(result,k);
      if(raw!==undefined&&raw!==recomputed[k])
        add("BREAKDOWN_MISMATCH","result."+k,"呈现口径与定版重算不符："+k)}}
  const tiers=obj(o,"tiers");
  const singleTier=o?str(pureField(o,"singleTier")):null;
  const tierCheck=(key,rateKey,floor)=>{
    const t=tiers?obj(tiers,key):null;
    if(!t)return false;
    const err=pureField(t,"error");
    if(err!==undefined&&err!==null){add("TIERS_UNREACHABLE","tiers."+key,"该档目标利润率达不到，须降档或核采购价");return true}
    const rate=num(pureField(t,rateKey)),mp=num(pureField(t,"maxPrice"));
    if(rate===null||!(mp>0&&mp<=1e7)){add("TIERS_INCOMPLETE","tiers."+key,"双档明细不全或 maxPrice 越界","unknown");return true}
    if(!snap){add("TIERS_UNRECONCILED","tiers."+key,"定价输入缺失，无法重算核验该档","unknown");return true}
    const tr=calcAtMax(snap,mp);
    if(!tr||tr.error||tr[rateKey]===null||!Number.isFinite(tr[rateKey])){
      add("TIERS_MISMATCH","tiers."+key,"该档按定版重算失败或利润率不可判");return true}
    if(Math.round(rate*10000)!==Math.round(tr[rateKey]*10000))
      add("TIERS_MISMATCH","tiers."+key,"该档声明利润率与定版重算不符");
    for(const k of["cardPrice","salePrice","elasticCardPrice","listPrice","profit","vat2027","profitAfterVat"]){
      if(!Object.prototype.hasOwnProperty.call(t,k))continue;
      const raw=pureField(t,k);
      if(raw===undefined)continue;
      const v=num(raw);
      if(v===null||Math.round(v*100)!==Math.round(tr[k]*100))
        add("TIERS_MISMATCH","tiers."+key,"该档呈现字段与定版重算不符："+k)}
    const otherRateKey=rateKey==="profitRate"?"profitRateAfterVat":"profitRate";
    if(Object.prototype.hasOwnProperty.call(t,otherRateKey)){
      const raw=pureField(t,otherRateKey);
      if(raw!==undefined){
        const v=num(raw);
        if(v===null||tr[otherRateKey]===null||Math.round(v*10000)!==Math.round(tr[otherRateKey]*10000))
          add("TIERS_MISMATCH","tiers."+key,"该档呈现利润率与定版重算不符："+otherRateKey)}}
    if(Object.prototype.hasOwnProperty.call(t,"priceBasis")){
      const raw=pureField(t,"priceBasis");
      if(raw!==undefined&&raw!==tr.priceBasis)
        add("TIERS_MISMATCH","tiers."+key,"该档呈现口径与定版重算不符：priceBasis")}
    if(rate<floor)add("TIERS_BELOW_FLOOR","tiers."+key,"该档利润率未达底线");
    return true};
  const hasNow=tierCheck("now25","profitRate",0.25);
  const hasVat=tierCheck("vat20","profitRateAfterVat",0.20);
  if(!hasNow||!hasVat){
    const declared=(singleTier==="now25"&&hasNow&&!hasVat)||(singleTier==="vat20"&&hasVat&&!hasNow);
    if(!declared)add("TIERS_INCOMPLETE","tiers","双档 now25/vat20 不全，单档须明示 singleTier","unknown");}
  let belowFloor=false;
  if(recomputed){
    if(recomputed.profitRate===null||recomputed.profitRateAfterVat===null)
      add("PROFIT_RATE_INVALID","result.profitRate","到手非正，利润率不可判");
    else if(recomputed.profitRate<0.25||recomputed.profitRateAfterVat<0.20){
      belowFloor=true;
      if(!o||pureField(o,"belowFloorAcknowledged")!==true)
        add("BELOW_FLOOR_UNACKNOWLEDGED","result","纯利润未达现在25%/2027含税20%底线，须用户明示薄利决定");}
    if(recomputed.cardPrice>recomputed.maxPrice)
      add("CARD_ABOVE_MAX","result.cardPrice","卡价高于最高价，售价口径错误");}
  if(assumptions.length&&(!o||pureField(o,"assumptionsAcknowledged")!==true))
    add("ASSUMPTION_UNACKNOWLEDGED","inputs","假设项未明示确认："+assumptions.join("、"));
  const hasFail=blockers.some(b=>b.kind!=="unknown");
  const status=hasFail?"blocked":(blockers.length?"unknown":"ready");
  return{gate:"pricing",status,ready:status==="ready",blockers,assumptions,belowFloor,
    breakdown:recomputed?{maxPrice:recomputed.maxPrice,cardPrice:recomputed.cardPrice,
      listPrice:recomputed.listPrice,tier:recomputed.tier,valueRub:recomputed.valueRub,
      billWeightG:recomputed.billWeightG,volWeightG:recomputed.volWeightG,
      freight:recomputed.freight,freightP:recomputed.freightP,freightQ:recomputed.freightQ,
      eService:recomputed.eService,eServiceRub:recomputed.eServiceRub,
      acquiring:recomputed.acquiring,commission:recomputed.commission,discount:recomputed.discount,
      proceeds:recomputed.proceeds,profit:recomputed.profit,profitRate:recomputed.profitRate,
      vat2027:recomputed.vat2027,proceedsAfterVat:recomputed.proceedsAfterVat,
      profitAfterVat:recomputed.profitAfterVat,profitRateAfterVat:recomputed.profitRateAfterVat,
      fxRub:recomputed.fxRub,priceBasis:recomputed.priceBasis}:null,
    note:"ready 只表示可呈用户选档/进入上架准备，不等于阶段3验收通过；type122 中介费基数未明、未计入。"}}
function pricingFreightGate(input){try{return stampGateSubject({...pricingFreightGate_raw(input),gate:"pricing"},input)}catch(_e){
  return stampGateSubject({gate:"pricing",status:"blocked",ready:false,assumptions:[],belowFloor:false,breakdown:null,
    blockers:[{code:"INPUT_UNREADABLE",item:"input",detail:"输入不可读，fail-closed",kind:"fail"}],
    note:"ready 只表示可呈用户选档/进入上架准备，不等于阶段3验收通过；type122 中介费基数未明、未计入。"},input)}}

function listedMaintenanceGate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const blockers=[],decisions=[];
  const add=(code,item,detail,kind)=>blockers.push({code,item,detail,kind:kind||"fail"});
  const obj=(p,k)=>{const v=p?pureField(p,k):UNREADABLE;
    return(v&&typeof v==="object"&&!Array.isArray(v))?v:null};
  const num=v=>(typeof v==="number"&&Number.isFinite(v))?v:null;
  const str=v=>typeof v==="string"&&v.trim()?v.trim():null;
  const strictIsoMs=v=>{
    if(typeof v!=="string")return NaN;
    const m=/^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,3})?)?(Z|([+-])(\d{2}):(\d{2}))$/.exec(v);
    if(!m)return NaN;
    const yr=+m[1],mo=+m[2],dy=+m[3],hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
    if(mo<1||mo>12||dy<1||hr>23||mn>59||sc>59)return NaN;
    const isLeap=(yr%4===0&&yr%100!==0)||yr%400===0;
    const maxDay=[31,isLeap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if(dy>maxDay)return NaN;
    if(m[7]!=="Z"){
      const oh=+m[9],om=+m[10];
      if(oh>14||om>59||(oh===14&&om!==0))return NaN;}
    return Date.parse(v);};
  const summary={itemCount:0,zeroStock:0,belowFloor:0,unsignedEvidence:0,
    elasticIn:0,elasticCandidate:0,elasticPending:0,promoFuture:0,promoRecheckDue:0,writebackConflicts:0,
    strikethroughExempt:0};
  if(!o)add("INPUT_UNREADABLE","input","维护巡查输入不可读，补直读证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_ATTEMPTED","input","维护巡查出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("CONFIRM_FORBIDDEN","input","维护巡查出现 confirm=true，动作须用户确认后另走");
    else if(c!==false)add("FIELD_UNKNOWN","input","confirm 须严格为 false","unknown");}
  const nowRaw=o?pureField(o,"now"):UNREADABLE;
  const nowMs=strictIsoMs(nowRaw);
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","now","now 不可读，快照新鲜度不可核","unknown");
  const storeRaw=o?str(pureField(o,"store")):null;
  const store=storeRaw==="timelife"||storeRaw==="old"?"old"
    :storeRaw==="pocket"||storeRaw==="new"?"new":null;
  if(!store)add("STORE_UNCLEAR","store","店铺未明确（timelife/pocket），不落默认店","unknown");
  const offerRe=store==="old"?/^hooy1ann-\d{8}-\d{2,}$/
    :store==="new"?/^G\.ice\.\d{6}\.\d{2,}$/:null;
  const ack=obj(o,"acknowledgements")||{};
  const acked=k=>pureField(ack,k)===true;
  const snap=obj(o,"snapshot");
  if(!snap)add("SNAPSHOT_MISSING","snapshot","直读快照缺失，旧表旧快照不得汇报","unknown");
  else{
    const src=str(pureField(snap,"source"));
    if(src!=="live-read"&&src!=="api-live")
      add("SNAPSHOT_SOURCE_INVALID","snapshot.source","快照来源须为当时直读 live-read/api-live","unknown");
    if(pureField(snap,"complete")!==true)
      add("SNAPSHOT_INCOMPLETE","snapshot.complete","快照完整性未证实，不得冒充全量","unknown");
    const trunc=pureField(snap,"truncated");
    if(trunc===true)add("SNAPSHOT_TRUNCATED","snapshot.truncated","快照已截断，翻完分页再巡查");
    else if(trunc!==false)add("FIELD_UNKNOWN","snapshot.truncated","truncated 须严格为 false","unknown");
    const maxAgeRaw=pureField(o,"maxAgeMinutes");
    const maxAge=(maxAgeRaw===undefined||maxAgeRaw===null)?30:num(maxAgeRaw);
    if(!(maxAge>0&&maxAge<=1440))add("FIELD_UNKNOWN","maxAgeMinutes","新鲜度上限须为 1–1440 分钟","unknown");
    const atRaw=pureField(snap,"checkedAt");
    const atMs=strictIsoMs(atRaw);
    if(!Number.isFinite(atMs))add("SNAPSHOT_TIME_UNKNOWN","snapshot.checkedAt","快照直读时间缺失","unknown");
    else if(Number.isFinite(nowMs)&&maxAge>0){
      if(atMs>nowMs+5*60*1000)add("SNAPSHOT_TIME_INVALID","snapshot.checkedAt","快照时间在未来");
      else if(nowMs-atMs>maxAge*60*1000)
        add("SNAPSHOT_STALE","snapshot.checkedAt","快照超新鲜度上限，重新直读后再汇报","unknown");}}
  const expected=obj(o,"expected");
  const expCount=expected?pureField(expected,"itemCount"):UNREADABLE;
  const expWarehouse=expected?str(pureField(expected,"warehouseId")):null;
  if(!Number.isInteger(expCount)||expCount<1)
    add("EXPECTED_COUNT_UNKNOWN","expected.itemCount","预期在售款数未明，完整性不可核","unknown");
  if(!expWarehouse)add("EXPECTED_WAREHOUSE_UNKNOWN","expected.warehouseId","预期仓库未明","unknown");
  const itemsRaw=o?pureField(o,"items"):UNREADABLE;
  const items=Array.isArray(itemsRaw)?itemsRaw:null;
  if(!items||items.length===0)add("ITEMS_MISSING","items","巡查商品清单缺失或为空","unknown");
  else if(items.length>10000)add("ITEMS_TOO_MANY","items","巡查清单超 10000 条上限，分批直读");
  else{
    summary.itemCount=items.length;
    if(Number.isInteger(expCount)&&items.length!==expCount)
      add("ITEM_COUNT_MISMATCH","items","巡查款数与预期在售款数不符，查漏读/归档混入");
    const seenSku=new Set(),seenOffer=new Set();
    items.forEach((raw,idx)=>{
      const it=(raw&&typeof raw==="object"&&!Array.isArray(raw))?raw:null;
      const at="items["+idx+"]";
      if(!it){add("ITEM_UNREADABLE",at,"商品条目不可读","unknown");return}
      const offerId=str(pureField(it,"offerId")),skuRaw=pureField(it,"sku");
      const sku=(typeof skuRaw==="string"&&skuRaw.trim())?skuRaw.trim()
        :(Number.isInteger(skuRaw)&&skuRaw>0?String(skuRaw):null);
      const label=offerId||sku||at;
      if(!offerId||(offerRe&&!offerRe.test(offerId)))
        add("OFFER_ID_INVALID",label,"货号缺失或与本店格式不符");
      else if(seenOffer.has(offerId))add("DUPLICATE_OFFER",label,"货号重复");
      else seenOffer.add(offerId);
      if(!sku)add("SKU_MISSING",label,"SKU 缺失","unknown");
      else if(seenSku.has(sku))add("DUPLICATE_SKU",label,"SKU 重复");
      else seenSku.add(sku);
      const arch=pureField(it,"isArchived");
      if(arch===true)add("ARCHIVED_ITEM_INCLUDED",label,"归档商品混入巡查，归档不扫不报、证据应删");
      else if(arch!==false)add("ARCHIVED_UNKNOWN",label,"isArchived 未直读核实","unknown");
      const stock=pureField(it,"stock");
      const stockOk=Number.isInteger(stock)&&stock>=0;
      if(!stockOk)add("STOCK_INVALID",label,"库存须为非负整数直读值");
      else if(stock===0){summary.zeroStock++;
        decisions.push({code:"ZERO_STOCK",item:label,detail:"零库存，价守望排除、待用户决定补货/归档"});
        if(!acked("zeroStock"))add("ZERO_STOCK_UNACKNOWLEDGED",label,"零库存未明示知悉");}
      const wh=str(pureField(it,"warehouseId"));
      if(!wh)add("WAREHOUSE_UNKNOWN",label,"仓库未核","unknown");
      else if(expWarehouse&&wh!==expWarehouse)
        add("WAREHOUSE_MISMATCH",label,"仓库与预期不符，warehouse_id 按账号走不可跨店复用");
      const highest=num(pureField(it,"highestPrice")),card=num(pureField(it,"cardPrice")),
        oldP=num(pureField(it,"oldPrice"));
      if(!(highest>0)||!(card>0)||!(oldP>0))
        add("PRICE_MISSING",label,"最高价/卡价/划线价缺失或非正","unknown");
      else{
        if(card>highest)add("PRICE_RELATION_INVALID",label,"卡价高于最高价，售价口径错误");
        /* 划线分态（2026-12-23 阶段6）：存量/弹性后划线普遍高于 2×现最高价（最高价被弹性压低、
           划线未同步），精确2倍只适用于提交态。豁免须显式 priceState+来源标注，来源是调用方声明、
           非可信证据，倍率上限 4 防任意大划线掩盖坏价；缺省不豁免 fail-closed */
        const psRaw=pureField(it,"priceState");
        const exact2=Math.round(oldP*100)===Math.round(highest*2*100);
        if(psRaw===UNREADABLE)
          add("PRICE_RELATION_INVALID",label,"priceState 不可读，划线口径未核","unknown");
        else if(psRaw===undefined||psRaw===null||psRaw==="submit"){
          if(!exact2)add("PRICE_RELATION_INVALID",label,"划线价非最高价精确 2 倍（按分，提交态）")}
        else if(psRaw==="elastic-post"||psRaw==="legacy"){
          const srcRaw=pureField(it,"oldPriceSource");
          const cleanSrc=typeof srcRaw==="string"
            ?srcRaw.replace(/[\u200b-\u200d\ufeff]/g,"").replace(/[\x00-\x1f\x7f]/g," ")
              .replace(/\s+/g," ").trim().slice(0,200):"";
          if(srcRaw===UNREADABLE)
            add("PRICE_RELATION_INVALID",label,"oldPriceSource 不可读，豁免来源未核","unknown");
          else if(oldP<highest)
            add("PRICE_RELATION_INVALID",label,"划线价低于最高价，价格关系错误");
          else if(oldP>highest*3)
            add("PRICE_RELATION_INVALID",label,"划线价超最高价 3 倍，异常倍率不豁免、直读核价");
          else if(!exact2&&(cleanSrc.length<4||
              /^(unknown|manual|n\/a|none|null|未知|无|待补|直读)$/i.test(cleanSrc)))
            add("PRICE_RELATION_INVALID",label,"弹性后/存量划线豁免须标注来源 oldPriceSource（非空）");
          else if(!exact2)summary.strikethroughExempt++}
        else add("PRICE_RELATION_INVALID",label,"priceState 非法值，划线口径未核","unknown");}
      const rating=num(pureField(it,"rating"));
      if(rating===null)add("RATING_UNKNOWN",label,"内容评级未直读","unknown");
      else if(rating>100)add("RATING_INVALID",label,"内容评级须 <=100，异常值不采信");
      else if(!(rating>80))add("RATING_NOT_ABOVE_80",label,"评级须强制 >80，补属性/视频后复核");
      const mergeCount=pureField(it,"mergeCount");
      if(!Number.isInteger(mergeCount)||mergeCount<1)
        add("MERGE_COUNT_INVALID",label,"合并 count 须为正整数直读值");
      else if(Number.isInteger(expCount)&&expCount>=1&&mergeCount>expCount)
        add("MERGE_COUNT_MISMATCH",label,`合并 count (${mergeCount}) 超过全店预期在售款数 (${expCount})，不采信`);
      const elastic=obj(it,"elastic");
      if(!elastic)add("ELASTIC_UNKNOWN",label,"弹性状态未直读","unknown");
      else{
        const inE=pureField(elastic,"inElastic"),boost=num(pureField(elastic,"boostPercent")),
          cand=num(pureField(elastic,"candidatePrice"));
        if(inE===true){summary.elasticIn++;
          if(!(boost>0&&boost<=100))add("ELASTIC_INCONSISTENT",label,"在弹性内但助推%缺失或非法");}
        else if(inE===false){
          if(cand!==null&&cand>0&&highest>0&&cand<highest){summary.elasticCandidate++;
            decisions.push({code:"ELASTIC_CANDIDATE",item:label,
              detail:"弹性候选已生成，待用户确认后加入守卡价，候选价 "+cand});}
          else if(cand!==null)add("ELASTIC_CANDIDATE_INVALID",label,"弹性候选价非法或不低于最高价");
          else{summary.elasticPending++;
            decisions.push({code:"ELASTIC_PENDING",item:label,detail:"弹性候选未生成，巡查滞后待补加"});
            if(!acked("elasticPending"))
              add("ELASTIC_CANDIDATE_UNKNOWN",label,"不在弹性且无候选，未明示巡查待补","unknown");}}
        else add("ELASTIC_UNKNOWN",label,"inElastic 未直读核实","unknown");}
      const watch=obj(it,"priceWatch");
      if(!watch)add("PRICE_WATCH_UNKNOWN",label,"价守望登记状态未核","unknown");
      else{
        if(pureField(watch,"registered")!==true)
          add("PRICE_WATCH_UNREGISTERED",label,"未登记价守望，登记后才可巡查");
        const rate=num(pureField(watch,"profitRate"));
        if(rate===null)add("PROFIT_RATE_UNKNOWN",label,"纯利润率未测算","unknown");
        else if(rate>1)add("PROFIT_RATE_INVALID",label,"纯利润率须 <=1（小数口径，如 0.35），异常值不采信");
        else{
          const below=stockOk&&stock>0&&rate<0.25;
          const belowField=pureField(watch,"belowFloor");
          if(typeof belowField==="boolean"&&belowField!==below)
            add("PRICE_WATCH_INCONSISTENT",label,"belowFloor 与利润率/库存口径不一致（零库存排除、恰25%不跌破）");
          if(below){summary.belowFloor++;
            decisions.push({code:"BELOW_FLOOR",item:label,
              detail:"纯利润率 "+(rate*100).toFixed(1)+"% 跌破 25% 底线，待用户决定"});
            if(!acked("belowFloor"))
              add("BELOW_FLOOR_UNACKNOWLEDGED",label,"跌破 25% 未明示知悉");}}}
      const evidence=obj(it,"evidence");
      if(!evidence)add("EVIDENCE_UNKNOWN",label,"证据状态未核","unknown");
      else if(pureField(evidence,"present")!==true)
        add("EVIDENCE_MISSING",label,"证据文件不在位，补证据后才进投诉候选");
      else if(pureField(evidence,"signed")!==true){summary.unsignedEvidence++;
        decisions.push({code:"UNSIGNED_EVIDENCE",item:label,detail:"权利声明无签名，待用户授权补签"});
        if(!acked("unsignedEvidence"))
          add("UNSIGNED_EVIDENCE_UNACKNOWLEDGED",label,"无签名证据未明示知悉");}
      const promoRaw=pureField(it,"promoFuture");
      if(promoRaw!==undefined&&promoRaw!==null){
        if(!Array.isArray(promoRaw))add("PROMO_UNKNOWN",label,"未来活动名单不可读","unknown");
        else for(const p of promoRaw){
          const po=(p&&typeof p==="object"&&!Array.isArray(p))?p:null;
          if(!po){add("PROMO_UNKNOWN",label,"未来活动条目不可读","unknown");continue}
          if(pureField(po,"listed")!==true)continue;
          summary.promoFuture++;
          const dlRaw=pureField(po,"deadlineAt");
          const dlMs=strictIsoMs(dlRaw);
          const actionId=str(pureField(po,"actionId"))||"?";
          if(!Number.isFinite(dlMs))add("PROMO_DEADLINE_UNKNOWN",label,
            "活动 "+actionId+" 改价/移除截止未明","unknown");
          else if(Number.isFinite(nowMs)&&dlMs<nowMs)
            add("PROMO_DEADLINE_PASSED",label,"活动 "+actionId+" 已过截止仍在未来名单，立即直读复核");
          else if(Number.isFinite(nowMs)&&dlMs-nowMs<=72*60*60*1000){
            summary.promoRecheckDue++;
            decisions.push({code:"PROMO_RECHECK_DUE",item:label,
              detail:"活动 "+actionId+" 截止临近（72h 内），截止前复查、改价/移除须用户确认"});
            if(!acked("promoRecheck"))
              add("PROMO_RECHECK_DUE",label,"活动 "+actionId+" 截止临近未明示复查安排");}}}
      const wb=pureField(it,"writebackConflict");
      if(wb===true){summary.writebackConflicts++;
        add("WRITEBACK_CONFLICT",label,"疑似 ERP 价格回写冲突，直读核价后呈用户，不自动改价");}
      else if(wb!==false&&wb!==undefined)
        add("WRITEBACK_UNKNOWN",label,"价格回写冲突状态未核","unknown");});}
  if(summary.strikethroughExempt>0)
    decisions.push({code:"STRIKETHROUGH_EXEMPT",item:"items",
      detail:summary.strikethroughExempt+" 款划线按弹性后/存量口径豁免精确2倍（来源标注在输入侧，倍率≤3），呈用户知悉"});
  const hasFail=blockers.some(b=>b.kind!=="unknown");
  const status=hasFail?"blocked":(blockers.length?"unknown":"ready");
  return{gate:"maintenance",status,ready:status==="ready",executed:false,summary,decisions,blockers,
    note:"ready 只表示巡查证据齐全可呈用户决策，不等于阶段6验收通过；改价/加弹性/归档等动作须用户确认后另走，本门禁不执行。"}}
function listedMaintenanceGate(input){try{return stampGateSubject({...listedMaintenanceGate_raw(input),gate:"maintenance"},input)}catch(_e){
  return stampGateSubject({gate:"maintenance",status:"blocked",ready:false,executed:false,
    summary:{itemCount:0,zeroStock:0,belowFloor:0,unsignedEvidence:0,elasticIn:0,
      elasticCandidate:0,elasticPending:0,promoFuture:0,promoRecheckDue:0,writebackConflicts:0,
      strikethroughExempt:0},
    decisions:[],blockers:[{code:"INPUT_UNREADABLE",item:"input",detail:"输入不可读，fail-closed",kind:"fail"}],
    note:"ready 只表示巡查证据齐全可呈用户决策，不等于阶段6验收通过；改价/加弹性/归档等动作须用户确认后另走，本门禁不执行。"},input)}}

/* 阶段6 证据/仓库喂入通道（2026-12-23）：把逐款直读 items 与证据索引/仓库索引合并成
   listedMaintenanceGate 输入。索引以 sku 与 offerId 双键登记；双键指向不同记录、重复键、
   来源缺失、checkedAt 过期/未来/非法一律不喂（保持 unknown fail-closed）并给诊断，
   不静默选一、不跨店复用未限定店铺的索引。纯函数 executed=false，不证明来源可信。 */
/* 签名索引判准（2026-12-23）：权利声明文件名标识签名状态——
   rights-declaration-signed.pdf=已签、rights-declaration-unsigned.pdf=未签，
   旧名 rights-declaration.pdf 签名未知 unknown fail-closed 不喂（不猜已签/未签）。
   signed=true 须同时带 declarationFile 已签标识与 signatureVerify 校验方式枚举
   （pdf-signature-image-checked 已下载验签名图/registry 签名登记表核对；
   filename-marker 仅命名标识、单独不足以喂 signed，防改名冒充），
   来源 source 与 checkedAt 新鲜度由索引层既有规则把关；
   冲突（双标识/旗标与文件名矛盾/路径 SKU 不符）、跨店、过期一律不喂。
   兼容存量：present=true/signed=false 且未带 declarationFile（无声明文件/旧索引形状）
   仍按未签喂入；present=false 缺失照旧喂入。纯判定，不证明授权真实性。 */
const SIGNATURE_VERIFY_METHODS=["pdf-signature-image-checked","registry"];
function classifyDeclarationFile(name){
  if(typeof name!=="string"||!name||name!==name.trim())return{kind:"invalid"};
  const raw=name;
  if(raw.endsWith("/")||raw.endsWith("\\"))return{kind:"invalid"};
  const parts=raw.split(/[\\/]+/).filter(Boolean);
  if(parts.some(x=>x===".."||x==="."))return{kind:"invalid"};
  const base=parts.length?parts[parts.length-1]:"";
  const evAt=parts.indexOf("evidence-sku");
  const pathSku=evAt>=0&&parts[evAt+1]&&parts[evAt+1]!==base?parts[evAt+1]:null;
  if(base==="rights-declaration-signed.pdf")return{kind:"signed",file:base,pathSku};
  if(base==="rights-declaration-unsigned.pdf")return{kind:"unsigned",file:base,pathSku};
  if(base==="rights-declaration.pdf")return{kind:"unknown",file:base,pathSku};
  return{kind:"invalid",file:base,pathSku}}
function classifySignatureIndexRecord(rec,present,signed,sku){
  const fileRaw=pureField(rec,"declarationFile"),filesRaw=pureField(rec,"declarationFiles"),
    methodRaw=pureField(rec,"signatureVerify");
  if(fileRaw===UNREADABLE||filesRaw===UNREADABLE||methodRaw===UNREADABLE)
    return{ok:false,code:"SIGNATURE_PROVENANCE_MISSING",detail:"签名索引 declarationFile/signatureVerify 不可读，不喂"};
  let names=[];
  if(filesRaw!==undefined&&filesRaw!==null){
    if(!Array.isArray(filesRaw)||filesRaw.length>20||filesRaw.some(x=>typeof x!=="string"))
      return{ok:false,code:"DECLARATION_FILENAME_INVALID",detail:"declarationFiles 须为文件名数组，不喂"};
    names=filesRaw.slice()}
  if(fileRaw!==undefined&&fileRaw!==null){
    if(typeof fileRaw!=="string")
      return{ok:false,code:"DECLARATION_FILENAME_INVALID",detail:"declarationFile 须为文件名字符串，不喂"};
    names.push(fileRaw)}
  const kinds=names.map(classifyDeclarationFile);
  if(kinds.some(k=>k.kind==="invalid"))
    return{ok:false,code:"DECLARATION_FILENAME_INVALID",
      detail:"权利声明文件名不合规范（须 rights-declaration-signed.pdf / -unsigned.pdf 精确名），不喂"};
  if(sku&&kinds.some(k=>k.pathSku&&k.pathSku!==sku))
    return{ok:false,code:"DECLARATION_FILENAME_CONFLICT",detail:"声明文件路径 SKU 与本款不符（疑跨款/跨店复用），不喂"};
  const distinct=[...new Set(kinds.map(k=>k.kind))];
  if(distinct.length>1)
    return{ok:false,code:"DECLARATION_FILENAME_CONFLICT",detail:"已签/未签/旧名声明文件并存冲突，不喂"};
  const kind=distinct.length?distinct[0]:null;
  const file=kinds.length?kinds[0].file:null;
  const method=typeof methodRaw==="string"&&methodRaw.trim()?methodRaw.trim():null;
  if(methodRaw!==undefined&&methodRaw!==null&&!method)
    return{ok:false,code:"SIGNATURE_METHOD_INVALID",detail:"signatureVerify 须为校验方式枚举字符串，不喂"};
  if(method&&!SIGNATURE_VERIFY_METHODS.includes(method))
    return{ok:false,code:"SIGNATURE_METHOD_INVALID",
      detail:"signatureVerify 须为 pdf-signature-image-checked/registry（filename-marker 仅命名标识不足以喂 signed），不喂"};
  if(!present){
    if(signed||kind)
      return{ok:false,code:"DECLARATION_FILENAME_CONFLICT",detail:"证据缺失却带已签标识/声明文件，矛盾不喂"};
    return{ok:true}}
  if(kind==="unknown")
    return{ok:false,code:"DECLARATION_UNKNOWN",
      detail:"旧名 rights-declaration.pdf 签名状态未知，不喂（改名 -signed/-unsigned 并带校验方式后才喂）"};
  if(signed){
    if(!kind||!method)
      return{ok:false,code:"SIGNATURE_PROVENANCE_MISSING",
        detail:"signed=true 须带 declarationFile=rights-declaration-signed.pdf 与 signatureVerify 校验方式，不喂"};
    if(kind!=="signed")
      return{ok:false,code:"DECLARATION_FILENAME_CONFLICT",detail:"signed=true 与未签声明文件名矛盾，不喂"};
    return{ok:true,declarationFile:file,signatureVerify:method}}
  if(kind==="signed")
    return{ok:false,code:"DECLARATION_FILENAME_CONFLICT",detail:"signed=false 与已签声明文件名矛盾，不喂"};
  return{ok:true,declarationFile:file,signatureVerify:method}}
function buildMaintenanceFeed_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const diagnostics=[];
  const diag=(code,item,detail)=>diagnostics.push({code,item,detail});
  if(!o)return{ok:false,executed:false,items:[],diagnostics:[{code:"INPUT_UNREADABLE",item:"input",detail:"喂入输入不可读"}]};
  const nowRaw=pureField(o,"now");
  const nowMs=typeof nowRaw==="string"?Date.parse(nowRaw)
    :(typeof nowRaw==="number"&&Number.isFinite(nowRaw)?nowRaw:NaN);
  const maxAgeRaw=pureField(o,"maxAgeMinutes");
  const maxAge=(maxAgeRaw===undefined||maxAgeRaw===null)?30:
    (typeof maxAgeRaw==="number"&&Number.isFinite(maxAgeRaw)?maxAgeRaw:NaN);
  const storeRaw=pureField(o,"store");
  const store=typeof storeRaw==="string"&&storeRaw.trim()?storeRaw.trim():null;
  if(!Number.isFinite(nowMs))diag("NOW_UNKNOWN","now","now 不可读，索引新鲜度不可核，全部不喂");
  if(!(maxAge>0&&maxAge<=1440))diag("MAX_AGE_INVALID","maxAgeMinutes","新鲜度上限须 1–1440 分钟，全部不喂");
  if(!store)diag("STORE_UNCLEAR","store","店铺未明，索引不跨店复用，全部不喂");
  const freshOk=Number.isFinite(nowMs)&&maxAge>0&&maxAge<=1440&&Boolean(store);
  const cleanSrc=v=>typeof v==="string"
    ?v.replace(/[\u200b-\u200d\ufeff]/g,"").replace(/[\x00-\x1f\x7f]/g," ")
      .replace(/\s+/g," ").trim().slice(0,200):"";
  const indexOf=(field,label)=>{
    const raw=pureField(o,field);
    const bySku=new Map(),byOffer=new Map(),conflicts=new Set();
    if(raw===UNREADABLE){diag("INDEX_UNREADABLE",field,label+"索引不可读，不喂");return{bySku,byOffer,conflicts}}
    if(raw===undefined||raw===null)return{bySku,byOffer,conflicts};
    if(!Array.isArray(raw)){diag("INDEX_INVALID",field,label+"索引须为数组，不喂");return{bySku,byOffer,conflicts}}
    if(raw.length>10000){diag("INDEX_TOO_MANY",field,label+"索引超 10000 条，不喂");return{bySku,byOffer,conflicts}}
    raw.forEach((rec,i)=>{
      const at=field+"["+i+"]";
      if(!rec||typeof rec!=="object"||Array.isArray(rec)){diag("INDEX_RECORD_INVALID",at,label+"索引记录非对象，跳过");return}
      const recStore=pureField(rec,"store");
      if(recStore!==undefined&&recStore!==null&&recStore!==store){
        diag("INDEX_STORE_MISMATCH",at,label+"索引记录店铺与本店不符，不喂");return}
      const skuRaw=pureField(rec,"sku"),offerRaw=pureField(rec,"offerId");
      const sku=(typeof skuRaw==="string"&&skuRaw.trim())?skuRaw.trim()
        :(Number.isInteger(skuRaw)&&skuRaw>0?String(skuRaw):null);
      const offer=typeof offerRaw==="string"&&offerRaw.trim()?offerRaw.trim():null;
      if(skuRaw===UNREADABLE||offerRaw===UNREADABLE){diag("INDEX_KEY_UNREADABLE",at,label+"索引键不可读，跳过");return}
      if(!sku&&!offer){diag("INDEX_KEY_MISSING",at,label+"索引记录无 sku/offerId，跳过");return}
      const srcRaw=pureField(rec,"source"),atRaw=pureField(rec,"checkedAt");
      const src=cleanSrc(srcRaw);
      const atMs=typeof atRaw==="string"?Date.parse(atRaw)
        :(typeof atRaw==="number"&&Number.isFinite(atRaw)?atRaw:NaN);
      if(srcRaw===UNREADABLE||!src){diag("INDEX_SOURCE_MISSING",at,label+"索引来源缺失，不喂");return}
      if(!Number.isFinite(atMs)){diag("INDEX_TIME_UNKNOWN",at,label+"索引 checkedAt 缺失/非法，不喂");return}
      if(freshOk&&(atMs>nowMs+5*60*1000||nowMs-atMs>maxAge*60*1000)){
        diag("INDEX_STALE",at,label+"索引已过期或时间在未来，不喂");return}
      const entry={rec,sku,offer,source:src,checkedAt:atRaw};
      for(const [map,key] of [[bySku,sku],[byOffer,offer]]){
        if(!key)continue;
        if(map.has(key)&&map.get(key)!==entry){conflicts.add(key);
          diag("INDEX_KEY_CONFLICT",key,label+"索引键重复指向不同记录，不喂该键")}
        else map.set(key,entry)}});
    return{bySku,byOffer,conflicts}};
  const evIdx=indexOf("evidenceIndex","证据"),whIdx=indexOf("warehouseIndex","仓库");
  const itemsRaw=pureField(o,"items");
  const itemsIn=Array.isArray(itemsRaw)?itemsRaw:null;
  if(!itemsIn){diag("ITEMS_MISSING","items","直读 items 缺失或非数组");
    return{ok:false,executed:false,items:[],diagnostics}}
  const pick=(idx,sku,offer,label)=>{
    const a=sku&&!idx.conflicts.has(sku)?idx.bySku.get(sku):undefined;
    const b=offer&&!idx.conflicts.has(offer)?idx.byOffer.get(offer):undefined;
    if(a&&b&&a!==b){diag("FEED_IDENTITY_CONFLICT",label,"sku 与 offerId 指向不同索引记录，不喂");return null}
    return a||b||null};
  let fedEvidence=0,fedWarehouse=0;
  const items=itemsIn.map((raw,i)=>{
    const it=(raw&&typeof raw==="object"&&!Array.isArray(raw))?raw:null;
    if(!it)return raw;
    const skuRaw=pureField(it,"sku"),offerRaw=pureField(it,"offerId");
    const sku=(typeof skuRaw==="string"&&skuRaw.trim())?skuRaw.trim()
      :(Number.isInteger(skuRaw)&&skuRaw>0?String(skuRaw):null);
    const offer=typeof offerRaw==="string"&&offerRaw.trim()?offerRaw.trim():null;
    const label=offer||sku||("items["+i+"]");
    const out={...it};
    if(freshOk){
      const hit=pick(evIdx,sku,offer,label);
      if(hit){const present=pureField(hit.rec,"present"),signed=pureField(hit.rec,"signed");
        if(typeof present!=="boolean"||typeof signed!=="boolean")
          diag("EVIDENCE_RECORD_INVALID",label,"证据索引 present/signed 须严格布尔，不喂");
        else{const sig=classifySignatureIndexRecord(hit.rec,present,signed,sku);
          if(sig.ok){out.evidence={present,signed,source:hit.source,checkedAt:hit.checkedAt,
            ...(sig.declarationFile?{declarationFile:sig.declarationFile}:{}),
            ...(sig.signatureVerify?{signatureVerify:sig.signatureVerify}:{})};fedEvidence++}
          else diag(sig.code,label,sig.detail)}}
      else{const ex=pureField(it,"evidence");
        if(ex!==undefined&&!(ex&&typeof ex==="object"&&cleanSrc(pureField(ex,"source"))))
          diag("EVIDENCE_EXISTING_NO_SOURCE",label,"已有证据无来源标注且索引未命中，门禁侧核")}}
    if(freshOk){
      const hit=pick(whIdx,sku,offer,label);
      if(hit){const wh=pureField(hit.rec,"warehouseId");
        if(typeof wh==="string"&&wh.trim()){
          out.warehouseId=wh.trim();out.warehouseSource=hit.source;fedWarehouse++}
        else diag("WAREHOUSE_RECORD_INVALID",label,"仓库索引 warehouseId 缺失，不喂")}}
    return out});
  return{ok:true,executed:false,store,items,fedEvidence,fedWarehouse,diagnostics,
    note:"喂入只合并索引事实，不写上游、不证明来源可信；未喂款在门禁里保持 unknown。"}}
function buildMaintenanceFeed(input){try{return buildMaintenanceFeed_raw(input)}catch(_e){
  return{ok:false,executed:false,items:[],fedEvidence:0,fedWarehouse:0,
    diagnostics:[{code:"INPUT_UNREADABLE",item:"input",detail:"输入不可读，fail-closed"}]}}}

function marketDataStage7Gate_raw(input){
  const o=(input&&typeof input==="object"&&!Array.isArray(input))?input:null;
  const blockers=[],decisions=[];
  const add=(code,item,detail,kind)=>blockers.push({code,item,detail,kind:kind||"fail"});
  const obj=(p,k)=>{const v=p?pureField(p,k):UNREADABLE;
    return(v&&typeof v==="object"&&!Array.isArray(v))?v:null};
  const arr=(p,k)=>{const v=p?pureField(p,k):UNREADABLE;return Array.isArray(v)?v:null};
  const num=v=>(typeof v==="number"&&Number.isFinite(v))?v:null;
  const str=v=>{if(typeof v!=="string")return null;const t=v.trim();return t&&/[\p{L}\p{N}]/u.test(t)?t:null;};
  const ms=(v,requireTime)=>{
    let t=NaN;
    if(typeof v==="number")t=Number.isFinite(v)?v:NaN;
    else if(typeof v==="string"){
      const m=/^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?(Z|[+-]\d{2}:\d{2}))?$/.exec(v);
      if(!m)return NaN;
      const yr=+m[1],mo=+m[2],dy=+m[3];
      if(mo<1||mo>12||dy<1)return NaN;
      const leap=(yr%4===0&&yr%100!==0)||yr%400===0;
      const maxDay=[31,leap?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
      if(dy>maxDay)return NaN;
      if(m[4]===undefined){
        if(requireTime)return NaN;
        t=Date.UTC(yr,mo-1,dy);
      }else{
        const hr=+m[4],mn=+m[5],sc=m[6]!==undefined?+m[6]:0;
        if(hr>23||mn>59||sc>59)return NaN;
        const frac=m[7]?+m[7].padEnd(3,"0"):0;
        let offsetMin=0;
        const tz=m[8];
        if(tz!=="Z"){
          const sign=tz[0]==="-"?-1:1;
          const tzh=+tz.slice(1,3),tzm=+tz.slice(4,6);
          if(tzh>14||tzm>59||(tzh===14&&tzm>0))return NaN;
          offsetMin=sign*(tzh*60+tzm);
        }
        t=Date.UTC(yr,mo-1,dy,hr,mn,sc,frac)-offsetMin*60*1000;
      }
    }
    return(Number.isFinite(t)&&t>=946684800000&&t<=4102444800000)?t:NaN;
  };
  const summary={candidateCount:0,painEvidence:0,dataGaps:0,seasonRisk:0,
    priceInBand:0,top100Rows:0,top100Required:null,top100Status:"unknown",
    top100UniqueSkuCount:0};
  if(!o)add("INPUT_UNREADABLE","input","市场数据证据包不可读，补直读证据","unknown");
  if(o){
    const w=pureField(o,"writeAttempted"),c=pureField(o,"confirm");
    if(w===true)add("WRITE_ATTEMPTED","input","市场数据核查出现写入尝试，整体不通过");
    else if(w!==false)add("FIELD_UNKNOWN","input","writeAttempted 须严格为 false","unknown");
    if(c===true)add("CONFIRM_FORBIDDEN","input","出现 confirm=true，上架/采购须用户拍板后另走");
    else if(c!==false)add("FIELD_UNKNOWN","input","confirm 须严格为 false","unknown");}
  const nowMs=o?ms(pureField(o,"now"),true):NaN;
  if(!Number.isFinite(nowMs))add("FIELD_UNKNOWN","now","now 不可读，新鲜度不可核","unknown");
  const ack=obj(o,"acknowledgements")||{};
  const acked=k=>pureField(ack,k)===true;
  const snap=obj(o,"snapshot");
  if(!snap)add("SNAPSHOT_MISSING","snapshot","直读快照缺失，旧表旧快照不得汇报","unknown");
  else{
    const src=str(pureField(snap,"source"));
    if(src!=="live-read"&&src!=="api-live")
      add("SNAPSHOT_SOURCE_INVALID","snapshot.source","快照来源须为当时直读 live-read/api-live","unknown");
    if(pureField(snap,"complete")!==true)
      add("SNAPSHOT_INCOMPLETE","snapshot.complete","快照完整性未证实，不得冒充全量","unknown");
    const trunc=pureField(snap,"truncated");
    if(trunc===true)add("SNAPSHOT_TRUNCATED","snapshot.truncated","快照已截断，翻完分页再核");
    else if(trunc!==false)add("FIELD_UNKNOWN","snapshot.truncated","truncated 须严格为 false","unknown");
    const maxAgeRaw=pureField(o,"maxAgeMinutes");
    const maxAge=(maxAgeRaw===undefined||maxAgeRaw===null)?30:num(maxAgeRaw);
    if(!(maxAge>0&&maxAge<=1440))add("FIELD_UNKNOWN","maxAgeMinutes","新鲜度上限须为 1–1440 分钟","unknown");
    const atMs=ms(pureField(snap,"checkedAt"),true);
    if(!Number.isFinite(atMs))add("SNAPSHOT_TIME_UNKNOWN","snapshot.checkedAt","快照直读时间缺失","unknown");
    else if(Number.isFinite(nowMs)&&maxAge>0){
      if(atMs>nowMs+5*60*1000)add("SNAPSHOT_TIME_INVALID","snapshot.checkedAt","快照时间在未来");
      else if(nowMs-atMs>maxAge*60*1000)
        add("SNAPSHOT_STALE","snapshot.checkedAt","快照超新鲜度上限，重新直读后再汇报","unknown");}}
  const rate=obj(o,"exchangeRate");
  if(!rate)add("RATE_MISSING","exchangeRate","汇率缺失，卢布数不得汇报","unknown");
  else{
    const v=num(pureField(rate,"cnyRub"));
    if(v===null||!(v>0))add("RATE_INVALID","exchangeRate.cnyRub","汇率须为正数","unknown");
    else if(Math.abs(v-5.96)<0.005)
      add("RATE_LEGACY_5_96","exchangeRate.cnyRub","旧汇率 5.96 已作废，永不恢复");
    else if(v<5||v>20)
      add("RATE_OUT_OF_BOUNDS","exchangeRate.cnyRub","汇率量级异常（合法区间 [5,20]），须复核来源/口径");
    const rateSrc=str(pureField(rate,"source"));
    if(!rateSrc||new Set(rateSrc.normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").toLowerCase().replace(/ё/g,"е").match(/\p{L}/gu)||[]).size<3)
      add("RATE_SOURCE_UNKNOWN","exchangeRate.source","汇率须标来源","unknown");
    const rMs=ms(pureField(rate,"checkedAt"));
    if(!Number.isFinite(rMs))add("RATE_TIME_UNKNOWN","exchangeRate.checkedAt","汇率核对日期缺失","unknown");
    else if(Number.isFinite(nowMs)){
      if(rMs>nowMs+5*60*1000)add("RATE_TIME_INVALID","exchangeRate.checkedAt","汇率日期在未来");
      else if(nowMs-rMs>31*24*60*60*1000)
        add("RATE_STALE","exchangeRate.checkedAt","汇率超一月未复核，复核后再汇报","unknown");}}
  const cands=arr(o,"candidates");
  if(!cands||cands.length===0)add("CANDIDATES_MISSING","candidates","候选清单缺失或为空","unknown");
  else if(cands.length>10000)add("CANDIDATES_TOO_MANY","candidates","候选超 10000 条上限，分批核");
  else{
    summary.candidateCount=cands.length;
    const seen=new Set(),urls=new Set(),quotes=new Set();
    cands.forEach((raw,idx)=>{
      const it=(raw&&typeof raw==="object"&&!Array.isArray(raw))?raw:null;
      const at="candidates["+idx+"]";
      if(!it){add("CANDIDATE_UNREADABLE",at,"候选条目不可读","unknown");return}
      const rawId=str(pureField(it,"id")),rawName=str(pureField(it,"name"));
      const id=rawId||rawName;
      const normKey=v=>v?v.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu,"").replace(/\s+/g," ").trim().toLowerCase().replace(/ё/g,"е").replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>({а:"a",е:"e",о:"o",р:"p",с:"c",у:"y",х:"x",к:"k",м:"m",н:"h",т:"t",в:"b",і:"i",ј:"j",ѕ:"s",ο:"o",α:"a",ρ:"p",ε:"e",ι:"i",κ:"k",ν:"v",τ:"t",υ:"u",χ:"x"})[ch]||ch):"";
      const keys=[...new Set([normKey(rawId),normKey(rawName)].filter(Boolean))];
      const hasValidIdKey=keys.some(k=>new Set(k.match(/[\p{L}\p{N}]/gu)||[]).size>=2);
      const label=id||at;
      if(!hasValidIdKey)add("CANDIDATE_ID_MISSING",at,"候选 id/名称缺失","unknown");
      else if(keys.some(k=>seen.has(k)))add("DUPLICATE_CANDIDATE",label,"候选重复");
      else keys.forEach(k=>seen.add(k));
      const pain=arr(it,"painEvidence");
      if(!pain)add("PAIN_EVIDENCE_MISSING",label,"痛点证据缺失，无痛点证据不上榜","unknown");
      else if(pain.length>100)add("PAIN_EVIDENCE_TOO_MANY",label,"痛点证据超 100 条上限，精选独立原文再核");
      else{
        let valid=0;
        for(const p of pain){
          const po=(p&&typeof p==="object"&&!Array.isArray(p))?p:null;
          if(!po){add("PAIN_EVIDENCE_INVALID",label,"痛点条目不可读","unknown");continue}
          const quote=str(pureField(po,"quote")),url=str(pureField(po,"url")),
            platform=str(pureField(po,"platform")),dMs=ms(pureField(po,"date"));
          if(!quote||quote.length<8||!url||!/^https?:\/\//.test(url)||!platform
            ||!Number.isFinite(dMs)){
            add("PAIN_EVIDENCE_INVALID",label,"痛点须附原文+链接+日期+平台");continue}
          let parsedUrl=null;
          try{parsedUrl=new URL(url)}catch(_e){parsedUrl=null}
          if(parsedUrl&&(parsedUrl.username||parsedUrl.password)){
            add("PAIN_EVIDENCE_INVALID",label,"痛点链接不得包含账号或密码信息");continue}
          const normPlat=platform.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu,"").trim().toLowerCase().replace(/ё/g,"е").replace(/[\s_]+/g,"-");
          if(new Set(normPlat.match(/\p{L}/gu)||[]).size<2){
            add("PAIN_EVIDENCE_INVALID",label,"痛点平台须含至少2个不同字母");continue}
          const CYR_HOMOGLYPHS={а:"a",е:"e",о:"o",р:"p",с:"c",у:"y",х:"x",к:"k",м:"m",н:"h",т:"t",в:"b",і:"i",ј:"j",ѕ:"s",ο:"o",α:"a",ρ:"p",ε:"e",ι:"i",κ:"k",ν:"v",τ:"t",υ:"u",χ:"x"};
          const foldPlat=normPlat.replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>CYR_HOMOGLYPHS[ch]||ch);
          const PAIN_PLATFORM_HOSTS={
            ozon:["ozon.ru","ozon.com"],
            "озон":["ozon.ru","ozon.com"],
            wildberries:["wildberries.ru","wildberries.com","wb.ru"],
            wildberris:["wildberries.ru","wildberries.com","wb.ru"],
            vayldberriz:["wildberries.ru","wildberries.com","wb.ru"],
            "ваилдберриз":["wildberries.ru","wildberries.com","wb.ru"],
            "ваилдберрис":["wildberries.ru","wildberries.com","wb.ru"],
            wb:["wildberries.ru","wildberries.com","wb.ru"],
            "вб":["wildberries.ru","wildberries.com","wb.ru"],
            "detsky-mir":["detmir.ru","detsky-mir.ru"],
            "detskiy-mir":["detmir.ru","detsky-mir.ru"],
            "detskii-mir":["detmir.ru","detsky-mir.ru"],
            "детский-мир":["detmir.ru","detsky-mir.ru"],
            "детскии-мир":["detmir.ru","detsky-mir.ru"],
            detskymir:["detmir.ru","detsky-mir.ru"],
            "детмир":["detmir.ru","detsky-mir.ru"],
            detmir:["detmir.ru","detsky-mir.ru"],
          };
          const hasMinCyrillic=(s,minCount)=>{
            const cyr=(s.match(/[\u0400-\u04FF]/g)||[]).length;
            if(cyr<minCount)return false;
            const lat=(s.match(/\p{Script=Latin}/gu)||[]).length;
            const han=(s.match(/\p{Script=Han}/gu)||[]).length;
            return cyr*2>=(cyr+lat+han);
          };
          const resolvePainPlatformHosts=s=>{
            if(!s)return null;
            if(PAIN_PLATFORM_HOSTS[s])return PAIN_PLATFORM_HOSTS[s];
            for(const hosts of Object.values(PAIN_PLATFORM_HOSTS)){
              if(hosts.some(h=>s===h||s.endsWith("."+h)))return hosts;
            }
            const tokens=s.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
            for(const t of tokens){
              if(PAIN_PLATFORM_HOSTS[t])return PAIN_PLATFORM_HOSTS[t];
              const tBase=t.replace(/\d+/g,"");
              if(tBase&&PAIN_PLATFORM_HOSTS[tBase])return PAIN_PLATFORM_HOSTS[tBase];
            }
            for(let i=0;i<tokens.length-1;i++){
              const pair=tokens[i]+"-"+tokens[i+1];
              if(PAIN_PLATFORM_HOSTS[pair])return PAIN_PLATFORM_HOSTS[pair];
              const pairBase=pair.replace(/\d+/g,"");
              if(pairBase&&PAIN_PLATFORM_HOSTS[pairBase])return PAIN_PLATFORM_HOSTS[pairBase];
            }
            const compact=s.replace(/[^\p{L}\p{N}]+/gu,"");
            const PAIN_PLATFORM_COMPACT={
              ozonmarketplace:PAIN_PLATFORM_HOSTS.ozon,
              marketplaceozon:PAIN_PLATFORM_HOSTS.ozon,
              "озонмаркетплеис":PAIN_PLATFORM_HOSTS.ozon,
              "озонроссия":PAIN_PLATFORM_HOSTS.ozon,
              ozonru:PAIN_PLATFORM_HOSTS.ozon,
              ozonshop:PAIN_PLATFORM_HOSTS.ozon,
              ozontm:PAIN_PLATFORM_HOSTS.ozon,
              wildberriesrussia:PAIN_PLATFORM_HOSTS.wildberries,
              "ваилдберризроссия":PAIN_PLATFORM_HOSTS.wildberries,
              wildberriesmarketplace:PAIN_PLATFORM_HOSTS.wildberries,
              wbmarketplace:PAIN_PLATFORM_HOSTS.wildberries,
              wbrussia:PAIN_PLATFORM_HOSTS.wildberries,
              detskymirrussia:PAIN_PLATFORM_HOSTS.detskymir,
              "детскиимир":PAIN_PLATFORM_HOSTS.detskymir,
              "детскиймир":PAIN_PLATFORM_HOSTS.detskymir,
              "детскиимирроссия":PAIN_PLATFORM_HOSTS.detskymir,
              "детскиймирроссия":PAIN_PLATFORM_HOSTS.detskymir,
            };
            if(PAIN_PLATFORM_COMPACT[compact])return PAIN_PLATFORM_COMPACT[compact];
            const compactBase=compact.replace(/\d+/g,"");
            if(compactBase&&PAIN_PLATFORM_HOSTS[compactBase])return PAIN_PLATFORM_HOSTS[compactBase];
            if(compactBase&&PAIN_PLATFORM_COMPACT[compactBase])return PAIN_PLATFORM_COMPACT[compactBase];
            return null;
          };
          const KNOWN_RU_PAIN_HOSTS=["ozon.ru","ozon.com","wildberries.ru","wildberries.com","wb.ru","detmir.ru","detsky-mir.ru"];
          let host="";
          try{host=new URL(url).hostname.toLowerCase().replace(/\.+$/,"")}catch(_e){host=""}
          let decodedHost="";
          if(host){
            try{decodedHost=domainToUnicode(host)}catch(_e){decodedHost=""}
            if(!decodedHost){
              add("PAIN_EVIDENCE_INVALID",label,"痛点链接域名解码失败");continue}
          }
          const foldHost=decodedHost.toLowerCase().replace(/\.+$/,"").normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu,"").replace(/ё/g,"е").replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>CYR_HOMOGLYPHS[ch]||ch);
          const isKnownHost=h=>!!h&&KNOWN_RU_PAIN_HOSTS.some(k=>h===k||h.endsWith("."+k));
          if(isKnownHost(foldHost)&&!isKnownHost(host)){
            add("PAIN_EVIDENCE_INVALID",label,"痛点链接疑似仿冒已知俄站域名");continue}
          const allowedHosts=resolvePainPlatformHosts(normPlat)||resolvePainPlatformHosts(foldPlat);
          if(allowedHosts){
            if(!host||!allowedHosts.some(h=>host===h||host.endsWith("."+h))){
              add("PAIN_EVIDENCE_PLATFORM_MISMATCH",label,"痛点平台与链接域名不匹配");continue}
          }
          if((allowedHosts||(host&&KNOWN_RU_PAIN_HOSTS.some(h=>host===h||host.endsWith("."+h))))&&!hasMinCyrillic(quote,8)){
            add("PAIN_EVIDENCE_NOT_RUSSIAN",label,"已知俄站痛点原文须为真俄文（至少8个西里尔字母且占比>=50%）");continue}
          if(Number.isFinite(nowMs)&&dMs>nowMs+5*60*1000){
            add("PAIN_EVIDENCE_INVALID",label,"痛点日期在未来");continue}
          if(Number.isFinite(nowMs)&&nowMs-dMs>365*24*60*60*1000){
            add("PAIN_EVIDENCE_STALE",label,"痛点证据超一年，补近期评价原文","unknown");continue}
          let normUrl="";
          try{
            const u=new URL(url);
            if(u.protocol!=="http:"&&u.protocol!=="https:")throw new Error("bad protocol");
            const rawHost=u.hostname.toLowerCase().replace(/\.+$/,"");
            if(!rawHost)throw new Error("empty host");
            if(rawHost.startsWith("[")||/^\d+\.\d+\.\d+\.\d+$/.test(rawHost))throw new Error("ip host");
            if(!rawHost.includes("."))throw new Error("single-label host");
            if(rawHost==="localhost"||rawHost.endsWith(".localhost"))throw new Error("localhost");
            if(["example.com","example.net","example.org"].some(d=>rawHost===d||rawHost.endsWith("."+d)))throw new Error("reserved example domain");
            if([".local",".test",".invalid",".example",".internal",".home",".lan",".corp"].some(tld=>rawHost.endsWith(tld)))throw new Error("reserved tld");
            if(rawHost.length>253)throw new Error("host too long");
            const labels=rawHost.split(".");
            if(labels.some(l=>!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)))throw new Error("bad dns label");
            const tld=labels[labels.length-1];
            if(!/^[a-z]{2,}$/.test(tld)&&!/^xn--[a-z0-9-]+$/.test(tld))throw new Error("bad tld");
            const knownHost=KNOWN_RU_PAIN_HOSTS.find(k=>rawHost===k||rawHost.endsWith("."+k));
            const host=knownHost||rawHost.replace(/^(?:(?:www|m|mobile|wap|touch|amp)\.)+/,"");
            if(!host)throw new Error("empty host");
            let path=decodeURIComponent(u.pathname).normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").replace(/;[^/]*/g,"").replace(/\/+/g,"/").replace(/\/+$/,"").toLowerCase().replace(/ё/g,"е").replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>({а:"a",е:"e",о:"o",р:"p",с:"c",у:"y",х:"x",к:"k",м:"m",н:"h",т:"t",в:"b",і:"i",ј:"j",ѕ:"s",ο:"o",α:"a",ρ:"p",ε:"e",ι:"i",κ:"k",ν:"v",τ:"t",υ:"u",χ:"x"})[ch]||ch);
            let prevPath;
            do{prevPath=path;path=path.replace(/(?:\/(?:amp|print|index\.(?:dhtml\d{0,2}|rhtml\d{0,2}|shtml\d{0,2}|xhtml\d{0,2}|html\d{0,2}|htm\d{0,2}|blade\.php\d{0,2}|php\d{0,2}|aspx\d{0,2}|asp\d{0,2}|jsp\d{0,2}|cfm\d{0,2}|erb\d{0,2}|ejs\d{0,2}|hbs\d{0,2}|mustache\d{0,2}|pug\d{0,2}|jade\d{0,2}|njk\d{0,2}|liquid\d{0,2}|twig\d{0,2}|handlebars\d{0,2}|jinja\d{0,2}|smarty\d{0,2}|volt\d{0,2}|tpl\d{0,2}|ftlh\d{0,2}|ftl\d{0,2}|velocity\d{0,2}|peb\d{0,2}|vm\d{0,2}|thymeleaf\d{0,2}|gsp\d{0,2}|ssp\d{0,2}|scaml\d{0,2}|haml\d{0,2}|slim\d{0,2}|heex\d{0,2}|eex\d{0,2}|razor\d{0,2}|cshtml\d{0,2}|vbhtml\d{0,2}|asax\d{0,2}|ascx\d{0,2}|ashx\d{0,2}|asmx\d{0,2}|axd\d{0,2}|svc\d{0,2}|xaml(?:x|\d{0,2}))|default\.(?:dhtml\d{0,2}|rhtml\d{0,2}|shtml\d{0,2}|xhtml\d{0,2}|html\d{0,2}|htm\d{0,2}|blade\.php\d{0,2}|php\d{0,2}|aspx\d{0,2}|asp\d{0,2}|jsp\d{0,2}|cfm\d{0,2}|erb\d{0,2}|ejs\d{0,2}|hbs\d{0,2}|mustache\d{0,2}|pug\d{0,2}|jade\d{0,2}|njk\d{0,2}|liquid\d{0,2}|twig\d{0,2}|handlebars\d{0,2}|jinja\d{0,2}|smarty\d{0,2}|volt\d{0,2}|tpl\d{0,2}|ftlh\d{0,2}|ftl\d{0,2}|velocity\d{0,2}|peb\d{0,2}|vm\d{0,2}|thymeleaf\d{0,2}|gsp\d{0,2}|ssp\d{0,2}|scaml\d{0,2}|haml\d{0,2}|slim\d{0,2}|heex\d{0,2}|eex\d{0,2}|razor\d{0,2}|cshtml\d{0,2}|vbhtml\d{0,2}|asax\d{0,2}|ascx\d{0,2}|ashx\d{0,2}|asmx\d{0,2}|axd\d{0,2}|svc\d{0,2}|xaml(?:x|\d{0,2})))|\.(?:dhtml\d{0,2}|rhtml\d{0,2}|shtml\d{0,2}|xhtml\d{0,2}|html\d{0,2}|htm\d{0,2}|blade\.php\d{0,2}|php\d{0,2}|aspx\d{0,2}|asp\d{0,2}|jsp\d{0,2}|cfm\d{0,2}|erb\d{0,2}|ejs\d{0,2}|hbs\d{0,2}|mustache\d{0,2}|pug\d{0,2}|jade\d{0,2}|njk\d{0,2}|liquid\d{0,2}|twig\d{0,2}|handlebars\d{0,2}|jinja\d{0,2}|smarty\d{0,2}|volt\d{0,2}|tpl\d{0,2}|ftlh\d{0,2}|ftl\d{0,2}|velocity\d{0,2}|peb\d{0,2}|vm\d{0,2}|thymeleaf\d{0,2}|gsp\d{0,2}|ssp\d{0,2}|scaml\d{0,2}|haml\d{0,2}|slim\d{0,2}|heex\d{0,2}|eex\d{0,2}|razor\d{0,2}|cshtml\d{0,2}|vbhtml\d{0,2}|asax\d{0,2}|ascx\d{0,2}|ashx\d{0,2}|asmx\d{0,2}|axd\d{0,2}|svc\d{0,2}|xaml(?:x|\d{0,2}))|[._-]+)$/,"");}while(path!==prevPath);
            if(!/[\p{L}\p{N}]/u.test(path))throw new Error("empty path");
            normUrl=`${host}${path}`;
          }catch(_e){normUrl=""}
          if(!normUrl){
            add("PAIN_EVIDENCE_INVALID",label,"痛点链接格式无效或无法规范化");continue}
          const normQuote=quote.normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").replace(/[\p{P}\p{S}]+/gu," ").replace(/\s+/g," ").trim().toLowerCase().replace(/ё/g,"е").replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>({а:"a",е:"e",о:"o",р:"p",с:"c",у:"y",х:"x",к:"k",м:"m",н:"h",т:"t",в:"b",і:"i",ј:"j",ѕ:"s",ο:"o",α:"a",ρ:"p",ε:"e",ι:"i",κ:"k",ν:"v",τ:"t",υ:"u",χ:"x"})[ch]||ch);
          if(!normQuote){
            add("PAIN_EVIDENCE_INVALID",label,"痛点原文去标点后为空，不算有效证据");continue}
          const quoteLetters=quote.normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").toLowerCase().replace(/ё/g,"е");
          const wordTokens=quoteLetters.match(/\p{L}{2,}/gu)||[];
          const uniqueLetters=new Set(quoteLetters.match(/\p{L}/gu)||[]);
          if(wordTokens.length<2||uniqueLetters.size<4){
            add("PAIN_EVIDENCE_INVALID",label,"痛点原文须含至少2个词且不少于4个不同字母");continue}
          if(urls.has(normUrl)||quotes.has(normQuote)){
            add("PAIN_EVIDENCE_DUPLICATE",label,"痛点同源/同原文重复，不算独立证据");continue}
          urls.add(normUrl);quotes.add(normQuote);valid++;}
        summary.painEvidence+=valid;
        if(valid<2)add("PAIN_EVIDENCE_INSUFFICIENT",label,
          "独立痛点原文不足 2 条（现 "+valid+"），无痛点证据不上榜");}
      const diff=obj(it,"difference");
      if(!diff)add("DIFFERENCE_UNKNOWN",label,"差异化证据缺失","unknown");
      else{
        if(pureField(diff,"existsInProduct")!==true)
          add("DIFFERENCE_UNPROVEN",label,"差异须产品本身已有，未确认定制不算差异");
        if(pureField(diff,"counterSearchDone")!==true
          ||!hasMeaningfulNote(pureField(diff,"counterSearchNote")))
          add("COUNTER_SEARCH_MISSING",label,"须查俄站同类反证并留记录","unknown");
        if(pureField(diff,"mainImageVisible")!==true)
          add("DIFFERENCE_NOT_VISIBLE",label,"差异须主图可见");
        const ruSp=str(pureField(diff,"ruSellingPoint"));
        const hasMinCyrillicSp=(s,minCount)=>{
          const cyr=(s.match(/[\u0400-\u04FF]/g)||[]).length;
          if(cyr<minCount)return false;
          const lat=(s.match(/\p{Script=Latin}/gu)||[]).length;
          const han=(s.match(/\p{Script=Han}/gu)||[]).length;
          return cyr*2>=(cyr+lat+han);
        };
        if(!ruSp)
          add("RU_SELLING_POINT_MISSING",label,"须附主图俄语卖点","unknown");
        else{
          const spLetters=ruSp.normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").toLowerCase().replace(/ё/g,"е");
          const spWordTokens=spLetters.match(/\p{L}{2,}/gu)||[];
          const spUniqueLetters=new Set(spLetters.match(/\p{L}/gu)||[]);
          if(!hasMinCyrillicSp(ruSp,4)||spWordTokens.length<2||spUniqueLetters.size<4)
            add("RU_SELLING_POINT_NOT_RUSSIAN",label,"主图俄语卖点须为真俄文（至少4个西里尔字母且占比>=50%，且含至少2个词和不少于4个不同字母）");}}
      const season=str(pureField(it,"seasonFit"));
      const targetMs=ms(pureField(it,"targetSaleDate"));
      if(season!=="fit"&&season!=="risk")
        add("SEASON_UNVERIFIABLE",label,"季节适配未按跨境约30天倒推核实","unknown");
      if(!Number.isFinite(targetMs))
        add("SEASON_UNVERIFIABLE",label,"目标销售日期缺失，季节倒推不可核","unknown");
      else if(Number.isFinite(nowMs)&&targetMs<=nowMs){
        if(season==="risk")summary.seasonRisk++;
        add("SEASON_UNVERIFIABLE",label,"目标销售日期已过期或早于当前时间，季节倒推不可核","unknown");}
      else if(Number.isFinite(nowMs)&&targetMs-nowMs<30*24*60*60*1000){
        summary.seasonRisk++;
        decisions.push({code:"SEASON_RISK",item:label,
          detail:"目标销售距今不足跨境约30天，赶不上季节/春节窗口风险"});
        if(season!=="risk"||!acked("seasonRisk"))
          add("SEASON_RISK_UNACKNOWLEDGED",label,"季节风险未明示知悉");}
      else if(Number.isFinite(nowMs)&&targetMs-nowMs>366*24*60*60*1000)
        add("SEASON_UNVERIFIABLE",label,"目标销售距今超过一年，季节倒推与证据时效不可核","unknown");
      else if(season==="risk"){summary.seasonRisk++;
        decisions.push({code:"SEASON_RISK",item:label,detail:"季节风险已标注，待用户拍板"});
        if(!acked("seasonRisk"))
          add("SEASON_RISK_UNACKNOWLEDGED",label,"季节风险未明示知悉");}
      const comp=obj(it,"compliance");
      if(!comp)add("COMPLIANCE_UNKNOWN",label,"合规筛查缺失","unknown");
      else{
        if(pureField(comp,"screened")!==true)
          add("COMPLIANCE_UNSCREENED",label,"玩具/儿童用品合规须前置筛查");
        const eac=pureField(comp,"eacRequired");
        if(eac!==true&&eac!==false)
          add("EAC_UNKNOWN",label,"EAC 是否需要未核","unknown");
        else if(eac===true&&!hasMeaningfulNote(pureField(comp,"note")))
          add("EAC_UNRESOLVED",label,"需 EAC 但无解决说明，不得上榜");}
      const card=num(pureField(it,"cardPriceCny")),
        ceiling=num(pureField(it,"purchaseCeilingCny"));
      if(!(card>0))add("CARD_PRICE_MISSING",label,"卡价缺失","unknown");
      else if(card<250||card>400)
        add("PRICE_OUT_OF_BAND",label,"卡价 ¥"+card+" 不在中高客单主线 ¥250–400，偏离须用户拍板");
      else summary.priceInBand++;
      if(!(ceiling>0))add("PURCHASE_CEILING_MISSING",label,"采购价上限缺失","unknown");
      else if(card>0&&ceiling>=card)
        add("PURCHASE_CEILING_INVALID",label,"采购价上限不低于卡价，利润不可行");
      else if(card>0&&Math.round((card-ceiling)*100)<2000)
        add("PURCHASE_CEILING_INVALID",label,"卡价与采购价上限毛空间不足 ¥20，扣配送佣金税费后达不到每件至少 ¥20 净利润");
      const gaps=arr(it,"dataGaps");
      if(gaps===null)add("DATA_GAPS_UNKNOWN",label,"数据缺口字段缺失，缺口须如实标注不编数","unknown");
      else if(gaps.length>0){
        const seenGaps=new Set();
        let hasInvalidGap=false;
        for(const g of gaps){
          if(typeof g!=="string"){hasInvalidGap=true;continue;}
          const normGap=g.normalize("NFKD").replace(/[\p{M}\p{Cf}]/gu,"").replace(/\s+/g," ").trim().toLowerCase().replace(/ё/g,"е").replace(/[аеорсухкмнтвіјѕοαρεικντυχ]/g,ch=>({а:"a",е:"e",о:"o",р:"p",с:"c",у:"y",х:"x",к:"k",м:"m",н:"h",т:"t",в:"b",і:"i",ј:"j",ѕ:"s",ο:"o",α:"a",ρ:"p",ε:"e",ι:"i",κ:"k",ν:"v",τ:"t",υ:"u",χ:"x"})[ch]||ch);
          if(!normGap||new Set(normGap.match(/\p{L}/gu)||[]).size<3){hasInvalidGap=true;continue;}
          seenGaps.add(normGap);}
        if(hasInvalidGap)
          add("DATA_GAPS_INVALID",label,"数据缺口条目须为非空字符串","unknown");
        if(seenGaps.size>0){
          summary.dataGaps+=seenGaps.size;
          decisions.push({code:"DATA_GAPS",item:label,
            detail:"数据缺口 "+seenGaps.size+" 项已标注，待用户知悉"});
          if(pureField(it,"acknowledgedGaps")!==true&&!acked("dataGaps"))
            add("DATA_GAP_UNACKNOWLEDGED",label,"数据缺口未明示知悉");}}});}
  function hasMeaningfulNote(v){
    const s=str(v);
    if(!s)return false;
    const norm=s.normalize("NFKD").replace(/[\p{M}\p{Cf}]+/gu,"").toLowerCase().replace(/ё/g,"е");
    return new Set(norm.match(/\p{L}/gu)||[]).size>=4;
  }
  const topReq=o?pureField(o,"top100Required"):undefined;
  if(topReq!==true&&topReq!==false)
    add("FIELD_UNKNOWN","top100Required","top100Required 须严格声明 true/false，未声明不得默认跳过 Top100","unknown");
  else{summary.top100Required=topReq;
    if(topReq===false&&!hasMeaningfulNote(pureField(o,"top100NotRequiredReason")))
      add("TOP100_EXEMPTION_UNJUSTIFIED","top100NotRequiredReason",
        "声明不验 Top100 须留豁免理由，不得静默豁免冒充已验","unknown");}
  const topRaw=o?pureField(o,"top100"):undefined;
  const top=obj(o,"top100");
  let topPresent=null;
  if(topRaw!==undefined&&!top)
    add("TOP100_UNREADABLE","top100","Top100 证据包不可读","unknown");
  else if(top){
    const pres=pureField(top,"present");
    if(pres!==true&&pres!==false)
      add("TOP100_PRESENT_INVALID","top100.present","present 须严格为 true/false");
    else topPresent=pres;
    if(topPresent===false&&pureField(top,"rows")!==undefined)
      add("TOP100_CONTRADICTION","top100","present=false 却附 rows，证据自相矛盾");
    if(topPresent===false&&pureField(top,"checkedAt")!==undefined){
      const cMs=ms(pureField(top,"checkedAt"));
      if(!Number.isFinite(cMs)||(Number.isFinite(nowMs)&&cMs>nowMs+5*60*1000))
        add("TOP100_TIME_INVALID","top100.checkedAt","present=false 附带畸形/未来 checkedAt");}}
  if(topReq===true&&topRaw===undefined)
    add("TOP100_MISSING","top100","本包声明须验 Top100 但未附行数据","unknown");
  if(topReq===true&&topPresent===false)
    add("TOP100_ABSENT","top100.present","本包声明须验 Top100 但明确无数据，不得以缺席过关");
  if(top&&topPresent===true){
    const rows=arr(top,"rows");
    if(rows){
      summary.top100Rows=rows.length;
      if(rows.length!==100)
        add("TOP100_ROW_COUNT_INVALID","top100.rows","Top100 须恰 100 行（现 "+rows.length+"）");
      if(rows.length>1000)add("TOP100_TOO_MANY","top100.rows","Top100 行数超 1000 上限，不逐行遍历");
      else{const seenSku=new Set();
        for(let i=0;i<rows.length;i++){
          const r=rows[i];
          const ro=(r&&typeof r==="object"&&!Array.isArray(r))?r:null;
          const price=ro?num(pureField(ro,"priceRub")):null;
          if(!(price>500&&price<=10000000))
            add("TOP100_PRICE_INVALID","top100.rows["+i+"]","Top100 只收 ₽500 以上且不超 ₽10000000（恰500不收）");
          const skuRaw=ro?pureField(ro,"sku"):undefined;
          const skuStr=str(skuRaw);
          const sku=(typeof skuRaw==="number"&&Number.isSafeInteger(skuRaw)&&skuRaw>0)
            ?String(skuRaw)
            :(skuStr&&/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(skuStr)
              ?(/^[0-9]+$/.test(skuStr)?(skuStr.replace(/^0+/,"")||null)
                :skuStr.toLowerCase()):null);
          const skuAlnum=sku?sku.replace(/[^a-z0-9]/g,""):"";
          if(!sku||skuAlnum.length<6||new Set(skuAlnum).size<2)add("TOP100_SKU_MISSING","top100.rows["+i+"]","Top100 行须附 SKU 身份，无身份行不算数");
          else if(seenSku.has(sku))
            add("TOP100_SKU_DUPLICATE","top100.rows["+i+"]","Top100 SKU 重复（"+sku+"），重复行不得凑满 100");
          else seenSku.add(sku);}
        summary.top100UniqueSkuCount=seenSku.size;}}
    else{
      const rc=pureField(top,"rowCount"),minP=num(pureField(top,"minPriceRub"));
      if(rc!==100)add("TOP100_ROW_COUNT_INVALID","top100.rowCount","Top100 须恰 100 行");
      else summary.top100Rows=100;
      if(!(minP>500&&minP<=10000000))add("TOP100_PRICE_INVALID","top100.minPriceRub","Top100 只收 ₽500 以上且不超 ₽10000000（恰500不收）");
      add("TOP100_UNVERIFIABLE","top100","只有聚合字段无法逐行验价，附行数据再核","unknown");}
    const tRaw=pureField(top,"checkedAt"),tMs=ms(tRaw);
    if(typeof tRaw==="string"&&!/^\d{4}-\d{2}-\d{2}$/.test(tRaw.trim())
        &&!/(Z|[+-]\d{2}:?\d{2})$/i.test(tRaw.trim()))
      add("TOP100_TIME_INVALID","top100.checkedAt","Top100 拉取时间须带时区（或纯日期），本地模糊时间不收");
    else if(!Number.isFinite(tMs))add("TOP100_TIME_UNKNOWN","top100.checkedAt","Top100 拉取日期缺失","unknown");
    else if(Number.isFinite(nowMs)&&tMs>nowMs+5*60*1000)
      add("TOP100_TIME_INVALID","top100.checkedAt","Top100 拉取日期在未来（超 5 分钟偏差）");
    else if(Number.isFinite(nowMs)&&nowMs-tMs>7*24*60*60*1000)
      add("TOP100_STALE","top100.checkedAt","Top100 超一周，周榜须当周直读","unknown");}
  {const topBlockers=blockers.filter(b=>b.code.indexOf("TOP100_")===0
      ||b.item==="top100Required");
   summary.top100Status=topBlockers.some(b=>b.kind!=="unknown")?"blocked"
     :topBlockers.length?"unknown"
     :(topPresent===true?"passed":"not_required");}
  const hasFail=blockers.some(b=>b.kind!=="unknown");
  const status=hasFail?"blocked":(blockers.length?"unknown":"ready");
  return{gate:"market",status,ready:status==="ready",executed:false,summary,decisions,blockers,
    note:"ready 只表示市场数据/选品证据包齐全可呈用户拍板，不等于阶段7验收通过；上架/采购须用户确认后另走，本门禁不执行、不编数。"}}
function marketDataStage7Gate(input){try{return stampGateSubject({...marketDataStage7Gate_raw(input),gate:"market"},input)}catch(_e){
  return stampGateSubject({gate:"market",status:"blocked",ready:false,executed:false,
    summary:{candidateCount:0,painEvidence:0,dataGaps:0,seasonRisk:0,priceInBand:0,top100Rows:0,top100Required:null,top100Status:"unknown",top100UniqueSkuCount:0},
    decisions:[],blockers:[{code:"INPUT_UNREADABLE",item:"input",detail:"输入不可读，fail-closed",kind:"fail"}],
    note:"ready 只表示市场数据/选品证据包齐全可呈用户拍板，不等于阶段7验收通过；上架/采购须用户确认后另走，本门禁不执行、不编数。"},input)}}

function authCsrfBlocked(req){
  try{
    if(!req||typeof req!=="object")return true;
    const headers=req.headers;
    if(!headers||typeof headers!=="object"||Array.isArray(headers))return true;
    if(typeof headers.origin==="string"&&headers.origin.trim()==="chrome-extension://ccnbihfafnfdooildiopoefgphdoppdi")return false;
    const sfsRaw=headers["sec-fetch-site"];
    if(sfsRaw!==undefined){
      if(typeof sfsRaw!=="string")return true;
      const sfs=sfsRaw.trim().toLowerCase();
      if(sfs==="cross-site"||sfs==="same-site")return true;
    }
    const originRaw=headers.origin;
    if(originRaw===undefined||originRaw==="")return false;
    if(typeof originRaw!=="string")return true;
    const origin=originRaw.trim();
    if(!origin)return false;
    const hostRaw=headers.host;
    if(typeof hostRaw!=="string")return true;
    const host=hostRaw.trim();
    if(!host)return true;
    const url=new URL(origin);
    if(url.protocol!=="http:"&&url.protocol!=="https:")return true;
    return url.host!==host;
  }catch(_e){
    return true;
  }
}

function cookieWriteCsrfBlocked(req){
  try{
    if(!req||typeof req!=="object")return true;
    const headers=req.headers;
    if(!headers||typeof headers!=="object"||Array.isArray(headers))return true;
    const sfsRaw=headers["sec-fetch-site"];
    if(sfsRaw!==undefined){
      if(typeof sfsRaw!=="string")return true;
      const sfs=sfsRaw.trim().toLowerCase();
      if(sfs==="cross-site"||sfs==="same-site")return true;
    }
    const originRaw=headers.origin;
    if(typeof originRaw!=="string")return true;
    const origin=originRaw.trim();
    if(!origin)return true;
    const hostRaw=headers.host;
    if(typeof hostRaw!=="string")return true;
    const host=hostRaw.trim();
    if(!host)return true;
    const url=new URL(origin);
    if(url.protocol!=="http:"&&url.protocol!=="https:")return true;
    if(origin!==url.protocol+"//"+url.host)return true;
    if(url.host!==host)return true;
    const protoRaw=headers["x-forwarded-proto"];
    if(protoRaw!==undefined){
      if(typeof protoRaw!=="string")return true;
      const proto=protoRaw.split(",")[0].trim().toLowerCase();
      if(proto==="https"&&url.protocol!=="https:")return true;
    }
    return false;
  }catch(_e){
    return true;
  }
}

module.exports={server,store,NeonStore,stripSecret,sanitize,dedupeKey,normalizeUrl,specAxesOf,cleanSpecSelection,parseSpecInstruction,selectedSkus,skuCountOf,specSelectionSummary,ELASTIC_PRICE_BASIS,elasticHighestForCard,calcAtMax,calcPricing,calcPricingTiers,calcPricingByProfitAfterVat,cleanPricing,freightTier,cleanImagePlan,cleanAssetLifecycle,cleanListingDraft,refreshListingDraft,buildListingPayload,buildOzonImportItems,submitListing,pollListingImport,cleanListingAttributes,cleanListingAttributesMeta,mergeCategoryAttributes,parseListingInstruction,cleanStockUpdates,updateStocks,normalizeOnlineProducts,fetchAllOnlineProducts,ONLINE_PRODUCTS_CACHE_TTL_MS,invalidateOnlineProductsCache,formatLotmiProductsResponse,normalizeOrders,fetchAllOrders,ORDERS_CACHE_TTL_MS,normalizeReturns,fetchAllReturns,RETURNS_CACHE_TTL_MS,normalizePrices,fetchAllPrices,PRICES_CACHE_TTL_MS,invalidatePricesCache,priceToCents,cleanPriceUpdates,detectPriceWritebackConflicts,updatePrices,normalizeMarket,fetchMarket,MARKET_CACHE_TTL_MS,countCategoryTree,flattenCategoryTree,fetchCategorySearch,fetchCategories,CATEGORY_TREE_TTL_MS,resolveCategoryType,fetchDictionaryValues,DICTIONARY_VALUES_CACHE_TTL_MS,fetchCategoryAttributes,CATEGORY_ATTRIBUTES_CACHE_TTL_MS,fetchCategoryAttributeValues,CATEGORY_ATTRIBUTE_VALUES_CACHE_TTL_MS,fetchWarehouses,WAREHOUSES_CACHE_TTL_MS,splitDelimited,fetchSelectionData,creditRecords,driveFileIdFromRef,drivePublicUrl,cleanVideo,convertImagePublicLinks,cleanListingTemplate,applyTemplateToDraft,selectBatchItems,parseTableRows,tableRowToDraft,batchPreview,submitListingBatch,cleanListingSchedule,cleanListingRecord,cleanListingSubmission,publicInboxItem,inboxListPayload,cleanAiSettings,normalizeListingOps,processDueSchedules,normalizePromotions,normalizePromotionProducts,fetchPromotions,PROMOTIONS_CACHE_TTL_MS,fetchPromotionProducts,fetchAllPromotionProducts,PROMOTION_PRODUCTS_CACHE_TTL_MS,adsEntryStatus,defaultOfferNoConfig,cleanOfferNoConfig,generateOfferId,allocateOfferIds,cleanWatermark,cleanDescriptionSuffix,appendDescriptionSuffix,normalizeChats,normalizeChatHistory,fetchChats,fetchAllChats,CHATS_CACHE_TTL_MS,fetchLotmiSelfCheck,LOTMI_SELF_CHECK_CACHE_TTL_MS,invalidateLotmiSelfCheckCache,fetchChatHistory,fetchAllChatHistory,CHAT_HISTORY_CACHE_TTL_MS,normalizeDiscountTasks,fetchDiscountTasks,fetchAllDiscountTasks,DISCOUNT_TASKS_CACHE_TTL_MS,fetchOverview,OVERVIEW_CACHE_TTL_MS,fetchStoreHealth,STORE_HEALTH_CACHE_TTL_MS,upstreamErrorZh,zonedYmd,shiftYmd,moneyAmount,moneyCurrency,accrualServices,normalizeAccrualDay,fetchDailyProfit,DAILY_PROFIT_CACHE_TTL_MS,fetchAccrualTypes,ACCRUAL_TYPES_CACHE_TTL_MS,cleanAutoMessageTemplate,renderAutoMessage,cleanOglPackTask,oglPackEntryStatus,lotmiConfig,invalidateLotmiConfigCache,LOTMI_CONFIG_TTL_MS,AUTH_INFO_TTL_MS,invalidateAuthInfoCache,lotmiRequest,LOTMI_RESPONSE_MAX_BYTES,NEON_RESPONSE_MAX_BYTES,DEEPSEEK_RESPONSE_MAX_BYTES,readUpstreamJson,encryptSecret,decryptSecret,decryptSecretResult,lotmiMasterKey,cleanLotmiStoresContainer,cleanLotmiCredential,publicLotmiStore,parseOralListInstruction,buildSetMergePreview,generateListingCopy,autoCollectChain,parseSkuWeights,applySkuWeights,cleanHashtags,penguinTitle,penguinHashtags,validatePenguinTitle,validatePenguinHashtags,mapRequiredAttributes,matchDictionaryValue,dictionaryCandidates,ruKidsSize,desiredAttrValue,buildOralListing,publicAiSettings,deepseekCopy,itemFacts,stripCraftDescription,KNOWN_BRANDLESS,mergeModelKey,MERGE_MODEL_ATTR_ID,estimateContentRating,fetchContentRating,CONTENT_RATING_CACHE_TTL_MS,invalidateContentRatingCache,IMAGE_GENERATION_RULES,imageRulesForColors,buildImagePlanPrompt,verifyListingLive,verifyListingImportOnline,elasticJoinCheck,badgeForCategory,giftWordingCheck,certClaimGate,specPhysicalMismatchGate,variantMainImageGate,elasticPatrolPlan,priceDoublingCheck,maintenanceReadonlyPlan,maintenanceReadonlySelfCheck,oralDryRunChecklistGate,fullChainAcceptanceGate,fullChainAcceptancePrep,FULL_CHAIN_STAGES,priceStockWriteRehearsalGate,desktopImageReturnGate,marketOrdersReadonlyGate,uiAppleAcceptanceGate,UI_APPLE_CHECKS,collectionFidelityGate,pricingFreightGate,listedMaintenanceGate,buildMaintenanceFeed,classifyDeclarationFile,SIGNATURE_VERIFY_METHODS,marketDataStage7Gate,BADGE_SPRING_2027,BADGE_TEACHING_GIFT_2027,GIFT_PACKAGING_RU,buildPriceWatchEntry,priceWatchFromItem,validateImageGate,validateImageFidelityGate,buildDesktopImageJobPacket,buildFastLanePlan,publicAccount,publicInvite,issueSession,cleanAuthSession,cleanSessionsContainer,cleanAuthContainer,cleanItemsContainer,cleanDeletedKeysContainer,cleanFileState,neonStateValue,migrateLegacyAccount,isValidAccount,verifyPassword,verifyPasswordAsync,hashPasswordAsync,findPrevByBodyId,resolveListingPollTarget,findListingRecordForPoll,clientIpForRateLimit,trustProxyEnabled,createFailLimiter,readBody,createHealthChecker,acceptsGzip,resolveShutdownGraceMs,createGracefulShutdown,installGracefulShutdown,formatAccessLog,createAccessLogLimiter,createRouteErrorLogLimiter,createDbErrorLogLimiter,flushLogLimiters,formatRouteErrorLog,resolveHeadersTimeoutMs,resolveMaxConnections,resolveMaxRequestsPerSocket,authCsrfBlocked,cookieWriteCsrfBlocked,API_JSON_GZIP_MIN_BYTES,encodeApiJsonBody,PERMISSIONS_POLICY,CROSS_ORIGIN_OPENER_POLICY,CROSS_ORIGIN_RESOURCE_POLICY,STRICT_TRANSPORT_SECURITY,ORIGIN_AGENT_CLUSTER,X_DNS_PREFETCH_CONTROL,X_DOWNLOAD_OPTIONS,X_PERMITTED_CROSS_DOMAIN_POLICIES,LOGIN_THEME_COLOR_LIGHT,LOGIN_THEME_COLOR_DARK,isSecureRequest,sessionCookie,send};
