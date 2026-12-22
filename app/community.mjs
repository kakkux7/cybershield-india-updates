/** This module never submits the input value, even on scans. */
export function normalize(kind,raw){
  const text=raw.trim();
  if(kind==='phone'){
    const number=text.replace(/[\s().-]/g,'');
    const match=/^(?:\+?91|0)?([6-9]\d{9})$/.exec(number);
    if(!match)throw Error('Enter an Indian mobile number, optionally with +91.');
    return '+91'+match[1];
  }
  if(kind==='message'){
    const value=text.normalize('NFC').replace(/\s+/gu,' ');
    if(value.length<15||value.length>5000)throw Error('Enter 15–5,000 characters. Remove personal details first.');
    return value;
  }
  if(kind==='link'&&text.length<=2048&&!/[\s\\]/.test(text)){
    try{
      const url=new URL(/^https?:\/\//i.test(text)?text:'https://'+text);
      if(!/^https?:$/.test(url.protocol)||!url.hostname.includes('.')||url.username||url.password||text.includes('://')&&!/^https?:\/\//i.test(text))throw Error();
      return url.href;
    }catch{}
  }
  throw Error('Enter one website link without login details.');
}

export async function fingerprint(kind,raw){
  const value=normalize(kind,raw);
  if(!globalThis.crypto?.subtle)throw Error('Private matching requires HTTPS or a supported app. Nothing sent.');
  const bytes=new TextEncoder().encode('cs-community-v1|'+kind+'|'+value);
  const hash=new Uint8Array(await crypto.subtle.digest('SHA-256',bytes));
  return Array.from(hash,x=>x.toString(16).padStart(2,'0')).join('');
}

const lessons=[
  ['“Police aanu. Video call cut cheyyaruthu. Paisa transfer cheyyu.”','Stay on the call','Hang up and verify independently',1,'A threat and an order to stay on video can be a digital arrest scam. Do not send money.'],
  ['“Your scholarship is ready. Pay a processing fee through this link today.”','Check with the school directly','Pay before the deadline',0,'The deadline pressures you to act. Use a contact you already know.'],
  ['“Scan this QR and enter your PIN to receive your refund.”','Enter the PIN','Decline and check the payment app',1,'Entering a UPI PIN can authorise a debit. You do not need it to receive money.']
];
const help={
  money:'Call 1930 immediately and contact your bank through an official channel. Save transaction references and file at cybercrime.gov.in. Do not wait for a community review.',
  code:'Contact the bank or account provider immediately using its official app or number. Secure the account, change exposed credentials and check recent activity. If money moved, call 1930.',
  link:'Close the page. Avoid downloads and permissions. If you entered details, follow the account steps. If you installed an app, use a trusted device to contact your bank.',
  threat:'End the call. Contact a trusted person, then verify the claim independently through official police contacts. Save evidence without forwarding private information.'
};
function init(){
  const el=id=>document.getElementById('community-'+id);
  const kind=el('kind'),input=el('value'),output=el('status'),consent=el('consent'),reason=el('reason');
  let revision=0,busy=false;
  function reset(){
    revision++;consent.checked=false;output.textContent='';
    input.placeholder={phone:'+91 followed by 10 digits',message:'Paste a message without private details',link:'https://example.org/path'}[kind.value];
  }
  kind.onchange=()=>{input.value='';reset();};
  input.oninput=reason.onchange=reset;
  consent.onchange=()=>{revision++;};
  reset();
  for(const button of document.querySelectorAll('[data-community]')){
    button.onclick=()=>{
      kind.value=button.dataset.community;
      input.value=document.getElementById(button.dataset.source).value;
      document.querySelector('[data-page="home"]').click();
      reset();el('box').open=true;el('box').scrollIntoView({block:'start'});input.focus({preventScroll:true});
    };
  }
  async function run(report){
    if(busy)return;
    if(report&&!consent.checked){output.textContent='Confirm that you want to submit this report first.';return;}
    const current=++revision;
    busy=true;el('check').disabled=el('report').disabled=true;
    output.textContent=report?'Submitting for review…':'Checking reviewed reports…';
    try{
      const payload={kind:kind.value,fingerprint:await fingerprint(kind.value,input.value)};
      if(current!==revision)return;
      if(report)Object.assign(payload,{reason:reason.value,consent:true});
      const data=await window.CyberShieldOnline.request(report?'communityReport':'communityCheck',payload);
      if(current!==revision)return;
      if(report&&data.received===true){
        consent.checked=false;
        output.textContent='Submission received. Duplicates count once per network. This does not file a police complaint.';
      }else if(!report&&data.match===true){
        output.textContent='Caution. '+data.reports+' community reports match this item (case #'+data.reference+'). Reports can be mistaken. Verify independently before acting.';
      }else if(!report&&data.match===false){
        output.textContent='No reviewed match. This does not mean it is safe. Check the sender or link separately.';
      }else throw Error();
    }catch(e){
      if(current===revision)output.textContent=(e.message||'Community service unavailable.')+' No result confirmed. Local checks still work.';
    }finally{
      busy=false;el('report').disabled=el('check').disabled=false;
      if(current!==revision)output.textContent='Details changed. Check again.';
    }
  }
  el('check').onclick=()=>run(false);
  el('report').onclick=()=>run(true);
  let index=0;
  function lesson(){
    const [q,a,b,correct,why]=lessons[index];
    el('question').textContent=(index+1)+' / '+lessons.length+'   '+q;
    el('feedback').textContent='';el('next').hidden=true;
    [a,b].forEach((label,i)=>{
      const button=el('answer'+i);
      button.textContent=label;
      button.onclick=()=>{
        el('feedback').textContent=(i===correct?'Good choice. ':'Try another approach. ')+why;
        el('next').hidden=false;
      };
    });
  }
  el('next').onclick=()=>{index=(index+1)%lessons.length;lesson();};lesson();
  el('situation').onchange=()=>{el('guide').textContent=help[el('situation').value];};
  el('situation').onchange();
  el('share').onclick=async()=>{
    const text='I received a suspicious request. Can you call me on my usual number to help me check it before I act?';
    el('draft').textContent=text;
    if(navigator.share)try{await navigator.share({text});}catch{/* Keep the draft available for manual sharing. */}
  };
}
if(typeof document!=='undefined'&&document.getElementById('community-box'))init();
