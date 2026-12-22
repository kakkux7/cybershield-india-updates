import {noticeCode,fileDigest,verifyNotice} from './notice.mjs';
const $=id=>document.getElementById('notice-'+id);
const copy={
 match:'Exact file match · The selected file matches the current CyberShield record.',
 different:'File differs · Editing, compression or re-saving can change the file. Ask for the original.',
 record:'Record located · No file compared. A copied code does not authenticate a document.',
 unknown:'No record found. This does not prove the notice is fake.',
 withdrawn:'Withdrawn · Do not rely on this notice. Ask for the latest version.',
 expired:'Expired · Ask the issuer for a current notice.'
};
let revision=0,digest='',picking=false;
function reset(){revision++;$('result').textContent='';$('result').removeAttribute('data-state');}
function clear(){reset();digest='';$('file').value='';$('selected').textContent='';}
$('code').oninput=reset;
$('file').onchange=reset;
$('clear').onclick=clear;
if(window.CyberShieldAndroid?.selectNotice){
 $('file').hidden=true;$('choose').hidden=false;
 $('choose').onclick=()=>{clear();picking=true;window.CyberShieldAndroid.selectNotice();};
 window.csNoticeFile=data=>{
  if(!picking)return;
  picking=false;clear();
  const f=data?.files?.[0];
  if(!f||!(/^[0-9a-f]{64}$/.test(f.sha256))||!f.size||f.size>20971520){
    $('result').textContent='No file compared. Choose a file up to 20 MB.';return;
  }
  digest=f.sha256;$('selected').textContent='Selected · '+f.name;
 };
}
$('check').onclick=async()=>{
 reset();const id=revision;
 try{
  const code=noticeCode($('code').value);
  const file=$('file').files?.[0];
  $('result').textContent='Checking the current notice record…';
  const hash=file?await fileDigest(file):digest;
  if(id!==revision)return;
  const data=await window.CyberShieldOnline.request('notice',{code});
  const state=await verifyNotice(code,data,hash);
  if(id!==revision)return;
  const details=['match','record','different'].includes(state)?
    '\n'+data.source+' · '+data.title+'\nExpires '+new Date(data.expires*1000).toLocaleString():'';
  $('result').textContent=copy[state]+details;
  $('result').dataset.state=state;
 }catch(e){if(id===revision)$('result').textContent='Could not verify. '+e.message;}
};
function fromReceipt(){
 if(!/^#notice=[a-f0-9]{24}$/i.test(location.hash))return;
 clear();$('code').value=location.hash.slice(8);
 document.querySelector('[data-page="home"]')?.click();
 $('box').open=true;$('box').scrollIntoView({block:'center'});
}
window.addEventListener('hashchange',fromReceipt);
fromReceipt();
