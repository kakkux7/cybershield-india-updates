import { compareVersion, isTrustedReleasePage, newerRelease } from './release-policy.mjs';
import { companionAdvice } from './intelligence.mjs';
/* CyberShield v0.7: verified-provider lookups when configured, keyless DNS evidence otherwise.
   Never mistake a DNS record, telephone number format, or absent match for a safety verdict.
   Automatic domain-only lookup transmits the HOSTNAME, not the full URL, after user asks to scan.
*/
const $ = id => document.getElementById(id);
const put=(id,message)=>{const e=$(id);if(e){e.hidden=false;e.textContent=String(message);}};
const native=()=>typeof window.CyberShieldAndroid?.onlineRequest==='function';
const APP_VERSION='0.9.14';
let latestRelease='',lastQRUrl='',counter=0;
const pending=new Map();
let status={reputationConfigured:false,phoneConfigured:false,remoteAIConfigured:false};

function normalizedURL(input){
  let raw=String(input||'').trim();if(!/^https?:\/\//i.test(raw))raw='https://'+raw;
  if(raw.length>2048||/[\s\x00-\x1f\x7f]/.test(raw))throw Error('Enter a single complete URL without spaces.');
  const u=new URL(raw);
  if(!['http:','https:'].includes(u.protocol)||u.username||u.password)throw Error('Only normal website URLs are accepted.');
  const host=u.hostname.replace(/\.$/,'').toLowerCase();
  if(!host.includes('.')||host.endsWith('.local')||host.endsWith('.localhost')||host.endsWith('.internal')||host==='localhost'||/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.includes(':'))throw Error('Local and numeric-IP destinations cannot be checked here.');
  return {url:u.href,host};
}
async function dnsEvidence(value){
  const {host}=normalizedURL(value);
  const addr='https://dns.google/resolve?'+new URLSearchParams({name:host,type:'A'});
  try{
    const r=await fetch(addr,{headers:{Accept:'application/json'},cache:'no-store',signal:AbortSignal.timeout(6500)});
    if(!r.ok)throw Error('DNS endpoint unavailable');
    const j=await r.json();const records=(j.Answer||[]).filter(x=>x?.type===1||x?.type===5);
    if(j.Status!==0&&j.Status!==3)throw Error('Unknown DNS response');
    return {checked:true,resolves:j.Status===0&&records.length>0,answerCount:records.length,
      detail:records.length?'A public DNS record exists. This does NOT mean the site is safe.':'No public IPv4 record was found; the site may use IPv6, be offline, or be blocked.'};
  }catch(e){return {checked:false,resolves:null,answerCount:0,detail:'Live DNS evidence unavailable on this network.'};}
}
function basicPhone(number){
  const raw=String(number||'').trim();if(!/^[+\d() .-]{5,35}$/.test(raw))throw Error('Enter one normal phone number.');
  const digits=raw.replace(/\D/g,'');if(digits.length<8||digits.length>15)throw Error('Use a valid-length international number.');
  const indian=/^(?:91)?[6-9]\d{9}$/.test(digits);
  return {source:'Local format hints (no live caller reputation)',maskedNumber:'****'+digits.slice(-4),
   valid:null,possible:digits.length>=8&&digits.length<=15,countryCode:indian?'IN':'Not verified',
   lineType:indian?'possibly Indian mobile':'Not verified',carrier:null,providerChecked:false,
   providerWarning:'No licensed lookup connected. Number ownership, WhatsApp account and fraud reports were not checked.',
   important:'A number that looks valid can still be used for scams or spoofing. Do not share OTP, PIN or payments.'};
}
async function fallback(kind,payload){
  if(kind==='reputation'){
    const {host}=normalizedURL(payload?.url);
    return {source:'Google Public DNS (domain evidence only)',host,threats:[],matched:false,providerChecked:false,
      providerWarning:'Malware and phishing reputation provider is NOT connected. DNS is not a fraud database.',
      dns:await dnsEvidence(payload.url),important:'No website content, scripts, downloads or redirects were inspected. Nothing here proves safety.'};
  }
  if(kind==='phone')return basicPhone(payload?.number);
  if(kind==='status'){
    const proof=await dnsEvidence('https://example.com/');
    return {version:APP_VERSION,reputationConfigured:false,phoneConfigured:false,remoteAIConfigured:false,
      dnsEvidenceSupported:proof.checked,phoneFormatSupported:true,
      note:proof.checked?'Public DNS evidence available; no licensed threat-list or caller database connected.':'Only offline checks available right now.'};
  }
  if(kind==='updates')return {currentBuild:APP_VERSION,latestVersion:APP_VERSION,published:false,checked:false,feedConfigured:false,releasePage:'',
    errorCode:'FEED_UNAVAILABLE',releaseNotes:'The official update server is not published or cannot be reached. Update status is UNKNOWN.'};
  if(kind==='fileHash')return {providerChecked:false,found:false,source:'Unavailable',providerWarning:'A licensed file-hash reputation provider is not connected. The fingerprint was not checked online.',important:'Not a malware scan.'};
  throw Error('Real online AI needs a deployed server with an authorized provider key. Offline safety guidance still works.');
}
async function call(kind,payload={}){
  if(kind==='companion'){
    const question=String(payload.question||'').trim();
    if(question.length<2)throw Error('Please enter a longer question.');
    if(/\b(?:otp|upi[ -]?pin|passcode|password|cvv|one[ -]?time[ -]?password)\s*(?:[:=]\s*\S{3,}|(?:is\s*)?\d{3,})/i.test(question))
      throw Error('Remove secret codes before using online AI.');
  }
  const id=String(++counter);
  if(native())return new Promise((resolve,reject)=>{
    const timeout=setTimeout(()=>{
      if(pending.delete(id))reject(Error('Network request timed out. No verified result.'));
    },90000);
    pending.set(id,{resolve,reject,timeout});
    try{window.CyberShieldAndroid.onlineRequest(kind,JSON.stringify(payload),id);}catch(e){clearTimeout(timeout);pending.delete(id);reject(e);}

  });
  if(kind==='updates'){
    // A public signed release is authoritative even when the deployed backend is older.
    try{
      const r=await fetch('https://raw.githubusercontent.com/kakkux7/cybershield-india-updates/main/latest.json',
        {cache:'no-store',headers:{Accept:'application/json'},signal:AbortSignal.timeout(8000)});
      if(!r.ok)throw Error('Official release feed unavailable');
      const d=await r.json();
      if(d.schemaVersion!==1 || d.channel!=='beta' ||
         !/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(d.latestVersion) ||
         !Number.isSafeInteger(d.versionCode) || d.versionCode<1 || typeof d.published!=='boolean')
        throw Error('Invalid release metadata');
      if(d.published){
        const version=d.latestVersion;
        if(!isTrustedReleasePage(d.releasePage) ||
           d.releasePage!=='https://github.com/kakkux7/cybershield-india-updates/releases/tag/v'+version ||
           d.apkUrl!=='https://github.com/kakkux7/cybershield-india-updates/releases/download/v'+version+'/CyberShield-India-v'+version+'.apk' ||
           !/^[0-9a-fA-F]{64}$/.test(d.apkSha256))throw Error('Unverified signed-release details');
      }
      return {...d,checked:true,feedConfigured:true};
    }catch{return fallback('updates',payload);}
  }
  // Static public site may call only the fixed owner-controlled Render API.
  // The main Render-hosted web app uses same-origin requests instead.
  const hostedOnGithub=typeof location!=='undefined' && location.hostname==='kakkux7.github.io'
    && location.pathname.startsWith('/cybershield-india-updates/app/');
  const apiBase=hostedOnGithub?'https://cybershield-india-beta.onrender.com':'';
  const endpoint={interface:'/api/interface',notice:'/api/notices/check',communityCheck:'/api/community/check',communityReport:'/api/community/report',status:'/api/status',updates:'/api/updates',reputation:'/api/reputation',phone:'/api/phone-lookup',companion:'/api/companion',fileHash:'/api/file-reputation',domain:'/api/domain-details'}[kind];
  if(!endpoint)throw Error('Unsupported online request');
  try{
    const res=await fetch(apiBase+endpoint,{method:['status','updates'].includes(kind)?'GET':'POST',
      headers:{'Content-Type':'application/json'},credentials:'omit',cache:'no-store',
      body:['status','updates'].includes(kind)?undefined:JSON.stringify(payload),signal:AbortSignal.timeout(90000)});
    let data;try{data=await res.json();}catch{throw Error('No CyberShield backend at this address.');}
    if(!res.ok)throw Error(typeof data.detail==='string'?data.detail:'Server response '+res.status);
    return data;
  }catch(error){
    if(['status','reputation','phone','fileHash'].includes(kind))return fallback(kind,payload);
    throw error;
  }
}
window.CyberShieldOnlineReceive=(id,report)=>{
  const item=pending.get(String(id));if(!item)return;
  clearTimeout(item.timeout);pending.delete(String(id));
  if(!report?.ok){item.reject(Error(report?.error||'Connection unavailable'));return;}
  item.resolve(report.data||{});
};
async function connectivity(){
  put('cs-connectivity-message','Connecting to the CyberShield online server… Render Free hosting may take about a minute to wake up. Checking configured services.');
  try{
    const d=await call('status');status=d;
    if($('cs-connectivity-light'))$('cs-connectivity-light').style.color=d.dnsEvidenceSupported?'#26cf96':'#f3be60';
    put('cs-connectivity-message',`CyberShield · DNS evidence: ${d.dnsEvidenceSupported?'online':'not reachable'} · Verified threat lists: ${d.reputationConfigured?'connected':'not connected'} · Phone plan metadata: ${d.phoneFormatSupported?'available':'limited'} · File fingerprint reputation: ${d.fileReputationConfigured?'connected':'not connected'} · Remote AI: ${d.remoteAIConfigured?'connected':'not connected'}.`);
  }catch(e){put('cs-connectivity-message','Internet status unavailable. Offline protection remains active.');}
}
function formatLinkReport(data){
  const types=Array.isArray(data.threats)?data.threats:[];
  if(types.length&&data.providerChecked){
    const confirmed=Array.isArray(data.threatEvidence)?data.threatEvidence.map(x=>String(x.source||'')).filter(Boolean):[];
    return `⚠ THREAT-LIST WARNING (${types.join(', ')}). Avoid opening or sharing this link.\nMatch reported by: ${confirmed.length?confirmed.join(', '):data.source||'connected threat feed'}.\nCommunity reports may contain false positives. Do not enter passwords, OTPs, or make payments until independently verified.`;
  }
  const dns=data.dns||{};
  const name=data.host?'Domain: '+data.host+'\n':'';
  const checked=[...(data.webRiskChecked?['Google Web Risk']:[]),...(Array.isArray(data.communitySources)?data.communitySources.filter(x=>x.checked).map(x=>x.source):[]),...(data.communityFeedChecked?['Community phishing database']:[])];
  return name+`Threat databases checked: ${checked.length?checked.join(', '):'None available yet'}.\nInternet DNS check: ${dns.checked?(dns.resolves?'Domain resolves':'No IPv4 DNS record found'):'Not available'}.
${dns.detail||''}
Verified malicious-link list: ${data.providerChecked?'Checked; no known threat match':'NOT CHECKED'}.
${data.providerWarning||''}

A database check cannot guarantee safety. We did not open the website, scan its code, or test downloads.`;
}
async function lookupLink(url=null,resultId='live-result'){
  const entered=String(url||$('url-input')?.value||'').trim();
  if(!entered){put(resultId,'Enter a URL first.');return;}
  const consent=resultId==='qr-online-result'?'qr-online-consent':'live-opt-in';
  if(!$(consent)?.checked){put(resultId,'Please accept the optional online lookup consent. Automatic hostname-only DNS evidence is shown separately after a scan.');return;}
  put(resultId,'Checking available online evidence without opening the website…');
  const current=scanId;
  const relevant=()=>resultId==='qr-online-result'?lastQRUrl===entered:current===scanId;
  try{
    const data=await call('reputation',{url:normalizedURL(entered).url});
    if(relevant())put(resultId,formatLinkReport(data));
  }
  catch(e){if(relevant())put(resultId,'Could not obtain online evidence: '+e.message+'. Online check incomplete. Use caution.');}
}
let scanId=0;
function resetLinkEvidence(){
  scanId++;
  for(const id of ['live-result','cs-auto-dns','cs-domain-report','cs-link-evidence']){
    const panel=$(id);
    if(panel){panel.hidden=true;panel.replaceChildren();}
  }
}
$('url-input')?.addEventListener('input',()=>{resetLinkEvidence();$('link-result')?.replaceChildren();});
async function automaticDomainCheck(){
  resetLinkEvidence();
  const current=scanId;
  const v=$('url-input')?.value?.trim();if(!v)return;
  put('cs-auto-dns','Checking domain DNS online (host name only; never opening the website)…');
  try{
    const domain=normalizedURL(v).host;
    const dns=await dnsEvidence('https://'+domain+'/');
    if(current===scanId)put('cs-auto-dns',`Domain: ${domain}\n${dns.detail}\nDNS checks the address only. Use the optional threat check below for known scams.`);
  }catch(e){if(current===scanId)put('cs-auto-dns',e.message);}
}
async function domainRegistration(){
  const current=scanId;
  const source=$('url-input')?.value?.trim();
  if(!source){put('cs-domain-report','Paste a link first.');return;}
  if(!$('cs-domain-consent')?.checked){put('cs-domain-report','Choose the public registration lookup checkbox first. Only the domain is sent; no website is opened.');return;}
  put('cs-domain-report','Checking public registrar and registration dates (not website contents)…');
  try{
    const {host}=normalizedURL(source);
    const result=await call('domain',{url:'https://'+host+'/'});
    const who=result.checked?`Registrar: ${result.registrar||'Not publicly listed'}\nRegistered: ${result.created||'Unknown'}\nExpires: ${result.expires||'Unknown'}`:'Registrar and registration dates could not be verified.';
    if(current===scanId)put('cs-domain-report',`Actual host: ${host}\nRegistered domain: ${result.registeredDomain||host}\n${who}\n${result.note||'Public records do not establish trust.'}\nRegistration details alone cannot confirm safety.`);
  }catch(e){if(current===scanId)put('cs-domain-report','Public domain record unavailable: '+e.message+'. Website safety remains unknown.');}
}
$('cs-domain-button')?.addEventListener('click',domainRegistration);
async function phoneLookup(){
  if(!$('number-consent')?.checked){put('number-online-result','Please consent before checking the number. When no provider is connected, we use local numbering-plan hints and do not transmit the number.');return;}
  put('number-online-result','Checking available number details…');
  try{
    const d=await call('phone',{number:$('phone-input').value.trim()});
    put('number-online-result',`Number: ${d.maskedNumber||'masked'}\nPossible number: ${d.possible===true?'Yes':d.possible===false?'No':'Not verified'}\nFormat validity: ${d.valid===true?'Valid format':d.valid===false?'Invalid format':'Unknown'}\nCountry/region: ${d.countryCode||'Unknown'}${d.region?' ('+d.region+')':''}\nLine type: ${d.lineType||'Unknown'}\nCarrier: ${d.carrier||'Unknown'}\nOnline provider check: ${d.providerChecked?'Completed':'NOT completed'}\nWhatsApp account: ${d.whatsappStatus||"NOT verifiable"}\nPrivate name/owner: Not available\nFake or spoofed number: Cannot be established from carrier data\nFraud reputation: UNKNOWN\n${d.providerWarning||''}\n\n${d.important}`);
  }catch(e){put('number-online-result','Number details could not be checked: '+e.message+'. No caller reputation verdict.');}
}
let questionRevision=0,asking=false;
for(const [id,event] of [['companion-form','submit'],['companion-question','input'],['ai-opt-in','change']]){
  $(id)?.addEventListener(event,()=>{questionRevision++;if(event!=='submit')$('companion-result').hidden=true;});
}
async function askAI(){
  if(asking)return;
  const q=$('companion-question')?.value?.trim();if(!q){put('companion-result','Enter a question.');return;}
  if(!$('ai-opt-in')?.checked){put('companion-result','Consent required before sending a question to remote AI. Remove private details.');return;}
  const revision=++questionRevision;
  const button=$('companion-online');
  asking=true;if(button)button.disabled=true;
  put('companion-result','Consulting the configured online security assistant…');
  try{const data=await call('companion',{question:q});
    if(revision!==questionRevision)return;
    if(typeof data?.answer!=='string'||!data.answer.trim())throw Error('No usable live response');
    put('companion-result',(data.source||'AI')+' advice (NOT a verified security verdict):\n'+data.answer+'\n\n'+(data.important||'Do not share private data with AI.'));}
  catch(e){
  if(revision!==questionRevision)return;
  // Keep the product usable without falsely labelling local rule-based help as Gemini AI.
  let advice='';
  try{advice=companionAdvice(q).answer;}catch{advice='Never share OTPs, passwords or UPI PINs; use official channels to verify.';}
  put('companion-result','Live AI unavailable ('+String(e.message).slice(0,140)+').\nOFFLINE RULE-BASED SAFETY GUIDANCE (not AI, not verification):\n'+advice);
}finally{asking=false;if(button)button.disabled=false;}
}
function installedVersion(){
  try{return native() && window.CyberShieldAndroid.appVersion ? window.CyberShieldAndroid.appVersion() : APP_VERSION;}
  catch{return APP_VERSION;}
}
function installedVersionCode(){
  try{return native() && window.CyberShieldAndroid.appVersionCode ? Number(window.CyberShieldAndroid.appVersionCode()) : 24;}
  catch{return 24;}
}
let lastUpdateCheck=0,checkSequence=0;
let offeredVersion='';
const buildLabel=version=>(native()?'Installed: v':'Web app: v')+version;
let readyToInstall=false;
let verifiedUpdateVersion='';
const playStoreBuild=()=>Boolean(native() && window.CyberShieldAndroid.isPlayStoreDistribution?.());
async function checkUpdates(force=false){
  const current=installedVersion();
  if(playStoreBuild()){
    const pill=$('update-count-badge');if(pill)pill.textContent='v'+current;
    put('cs-update-details','Installed: v'+current+'. This is the Google Play distribution. Android updates are delivered through Google Play, not by downloading APKs.');
    for(const id of ['cs-update-open','cs-update-download','cs-update-install',
       'cs-update-install-setup','cs-check-update','cs-update-alerts','cs-update-banner']){
      const control=$(id);if(control)control.hidden=true;
    }
    return;
  }
  const pill=$('update-count-badge');if(pill)pill.textContent='v'+current;
  if(!force && Date.now()-lastUpdateCheck<15*60*1000)return;
  const sequence=++checkSequence;
  lastUpdateCheck=0;
  put('cs-update-details','Checking official published release information…');
  $('cs-update-open').hidden=true;
  if($('cs-update-banner'))$('cs-update-banner').hidden=true;
  latestRelease='';
  if($('cs-update-download'))$('cs-update-download').hidden=true;
  if($('cs-update-install'))$('cs-update-install').hidden=true;
  try{
    const data=await call('updates');
    if(sequence!==checkSequence)return;
    if(data.checked!==true || data.feedConfigured===false){
      put('cs-update-details',`${buildLabel(current)}. UPDATE SERVER UNAVAILABLE (the public release feed may be missing, HTTP 404).\nYour other CyberShield tools can still work. Latest version UNKNOWN; this is not an all-clear. Try again after the publisher announces a signed release.`);
      return;
    }
    if(!data.published){
      offeredVersion='';
      put('cs-update-details',`${buildLabel(current)}. Release feed reachable, but NO newer public signed release is announced.\n${data.releaseNotes||''}`);
      return;
    }
    if(!isTrustedReleasePage(data.releasePage))throw Error('Release URL is not an approved official page');
    lastUpdateCheck=Date.now();
    if(!native()){
      latestRelease=data.releasePage;
      $('cs-update-open').hidden=false;
      put('cs-update-details',buildLabel(current)+'. Latest signed Android beta: v'+data.latestVersion+'. Check for an in-app update on your Android device.');
      return;
    }
    const newer=newerRelease(data,current,installedVersionCode());
    offeredVersion=newer?data.latestVersion:'';
    if(newer){
      latestRelease=data.releasePage;
      put('cs-update-details',`UPDATE AVAILABLE: v${data.latestVersion}\nYou have v${current}.\nWhat's new: ${data.releaseNotes||'A newer version has been published.'}\nOpen the official page to review the release. You must approve installation; signatures must match.`);
      $('cs-update-open').hidden=false;
      if($('cs-update-download')){
        $('cs-update-download').hidden=false;
        $('cs-update-download').textContent=native()?'Download update in CyberShield':'Open official Android APK release';
      }
      if($('cs-update-banner'))$('cs-update-banner').hidden=false;
      if($('cs-update-install'))$('cs-update-install').hidden=!(readyToInstall && verifiedUpdateVersion===data.latestVersion);
    } else put('cs-update-details',`${buildLabel(current)}. The official release feed reports v${data.latestVersion}. No newer compatible version is announced.\n${data.releaseNotes||''}`);
  }catch(e){
    if(sequence!==checkSequence)return;
    put('cs-update-details',`${buildLabel(current)}. Could not verify updates: ${e.message}.\nUpdate status is UNKNOWN, not up to date.`);
  }
}
window.addEventListener('CyberShieldQRDecoded',e=>{
  const payload=String(e.detail?.value||'').trim();lastQRUrl='';
  try{const u=new URL(payload);if(['http:','https:'].includes(u.protocol))lastQRUrl=u.href;}catch{}
  if($('qr-online'))$('qr-online').disabled=!lastQRUrl;
  put('qr-online-result',lastQRUrl?'QR link decoded. Optional online evidence is available.':'QR does not contain a website. CyberShield cannot verify a UPI payee or merchant.');
});
$('link-form')?.addEventListener('submit',automaticDomainCheck);
$('number-online')?.addEventListener('click',phoneLookup);
$('qr-online')?.addEventListener('click',()=>lookupLink(lastQRUrl,'qr-online-result'));
$('cs-check-update')?.addEventListener('click',()=>checkUpdates(true));
window.CyberShieldUpdatePermissionChanged=(report)=>{
  put('cs-update-install-setup-status',report?.message||'Android installation permission status unknown.');
};
if(native() && !playStoreBuild() && typeof window.CyberShieldAndroid.reviewUpdateInstallPermission==='function'){
  const setup=$('cs-update-install-setup');
  if(setup){
    setup.hidden=false;
    setup.addEventListener('click',()=>window.CyberShieldAndroid.reviewUpdateInstallPermission());
  }
}

$('cs-refresh-status')?.addEventListener('click',connectivity);
window.CyberShieldReceiveSignedUpdate=(result)=>{
  const state=result?.status||'error';
  put('cs-update-install-status',result?.message||'Installer status unknown.');
  if(state==='ready'){
    if(!native()||playStoreBuild()||!offeredVersion||result.version!==offeredVersion){
      readyToInstall=false;verifiedUpdateVersion='';
      if($('cs-update-install'))$('cs-update-install').hidden=true;
      put('cs-update-install-status','The release changed. Check for updates again.');
      return;
    }
    readyToInstall=true;
    verifiedUpdateVersion=String(result?.version||'');
    if($('cs-update-install'))$('cs-update-install').hidden=false;
  }
  if(state==='error'){
    readyToInstall=false;
    verifiedUpdateVersion='';
    if($('cs-update-install'))$('cs-update-install').hidden=true;
  }
};
$('cs-update-download')?.addEventListener('click',()=>{
  if(!latestRelease)return;
  if(native() && typeof window.CyberShieldAndroid.downloadOfficialUpdate==='function'){
    readyToInstall=false;verifiedUpdateVersion='';if($('cs-update-install'))$('cs-update-install').hidden=true;
    put('cs-update-install-status','Downloading and verifying official signed APK…');
    try{window.CyberShieldAndroid.downloadOfficialUpdate();}
    catch(e){put('cs-update-install-status','Could not start the signed APK download: '+String(e.message||e));}
  }else{
    window.open(latestRelease,'_blank','noopener,noreferrer');
  }
});
$('cs-update-install')?.addEventListener('click',()=>{
  if(native() && !playStoreBuild() && readyToInstall && verifiedUpdateVersion===offeredVersion)window.CyberShieldAndroid.installVerifiedUpdate();
});
$('cs-update-open')?.addEventListener('click',()=>{
  if(!latestRelease)return;
  if(native())window.CyberShieldAndroid.openOfficialUpdate(latestRelease);
  else window.open(latestRelease,'_blank','noopener,noreferrer');
});
window.CyberShieldOnline={lookupLink,askAI,phoneLookup,connectivity,checkUpdates,compareVersion,dnsEvidence,request:call};
window.CyberShieldUpdateAlertChanged=(enabled)=>put('cs-update-alert-state',enabled?'Daily update reminders enabled.':'Daily update reminders turned off.');
if(native() && !playStoreBuild() && typeof window.CyberShieldAndroid.setUpdateAlerts==='function'){
  const btn=$('cs-update-alerts');
  if(btn){
    btn.hidden=false;
    const updateAlertUI=()=>{const enabled=window.CyberShieldAndroid.updateAlertsEnabled();btn.textContent=enabled?'Disable update reminders':'Enable daily update reminders';return enabled;};
    updateAlertUI();
    btn.addEventListener('click',()=>{const enabled=updateAlertUI();window.CyberShieldAndroid.setUpdateAlerts(!enabled);setTimeout(updateAlertUI,600);});
  }
}
document.addEventListener('visibilitychange',()=>{if(!document.hidden)checkUpdates();});
window.addEventListener('online',()=>checkUpdates(true));
connectivity();checkUpdates();
