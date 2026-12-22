import {languages} from './languages.mjs';
const key='cs-language-v1';
export function choice(code){
 const base=String(code).toLowerCase().split('-')[0];
 return languages.find(l=>l.code===base)||languages[0];
}
let saved;
try{saved=localStorage.getItem(key);}catch{}
export let lang=choice(saved||globalThis.navigator?.language);
let active=null,revision=0;
export function stop(){
 revision++;
 active?.abort?.();active=null;
 window.speechSynthesis?.cancel();
 window.CyberShieldAndroid?.stopReading?.();
}
export function choose(code){
 stop();
 lang=choice(code);
 try{localStorage.setItem(key,lang.code);}catch{}
}
let callback;
window.csSpeechResult=(id,text)=>{
 if(id===revision)callback?.(text);
};
export function speak(text,fail){
 stop();
 const id=revision, tag=lang.code+'-IN';
 callback=()=>fail();
 try{
  const native=window.CyberShieldAndroid;
  if(native?.readAloud)return native.readAloud(tag,text.slice(0,3000),id);
  const synth=window.speechSynthesis;
  const voice=synth?.getVoices().find(v=>v.localService&&v.lang.toLowerCase().split(/[-_]/)[0]===lang.code);
  if(!voice)return fail();
  const u=new SpeechSynthesisUtterance(text);
  u.voice=voice;u.lang=voice.lang;
  u.onerror=()=>{if(id===revision)fail();};
  synth.speak(u);
 }catch{fail();}
}
export function dictate(field,status){
 stop();
 if(!window.confirm(lang.privacy))return;
 const id=revision,tag=lang.code+'-IN';
 status.textContent='🎙 …';
 const finish=text=>{
  if(id!==revision)return;
  active=null;
  if(!text){status.textContent=lang.error;return;}
  status.textContent='';
  field.value=text.slice(0,field.maxLength);
  field.dispatchEvent(new Event('input',{bubbles:true}));
  field.focus();
 };
 callback=finish;
 try{
  const native=window.CyberShieldAndroid;
  if(native?.dictate)return native.dictate(tag,id);
  const Recognition=window.SpeechRecognition||window.webkitSpeechRecognition;
  const rec=active=new Recognition();
  rec.lang=tag;rec.continuous=false;rec.interimResults=false;
  rec.onresult=e=>finish(e.results[0][0].transcript);
  rec.onerror=()=>finish('');
  rec.onend=()=>{if(active===rec)finish('');};
  rec.start();
 }catch{finish('');}
}
export function summary(score){
 return lang.warning+' '+score+' / 100. '+(score>=18?lang.stop+' ':'')+lang.verify;
}
window.addEventListener('pagehide',stop);
