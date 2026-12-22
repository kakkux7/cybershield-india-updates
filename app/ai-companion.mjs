/** Small, user-initiated AI Companion on Home. No prompts stored or sent without consent. */
import {companionAdvice} from './intelligence.mjs';
import {lang,summary} from './voice.mjs';
import {analyzeMessage} from './detector.mjs';
const $=id=>document.getElementById(id);
const toggle=$('cs-ai-toggle'),panel=$('cs-ai-panel'),close=$('cs-ai-close'),form=$('cs-ai-form'),question=$('cs-ai-question'),submit=$('cs-ai-submit'),answer=$('cs-ai-answer');
let pending=false,revision=0;
function invalidate(){revision++;answer.hidden=true;}
question?.addEventListener('input',invalidate);
$('cs-ai-consent')?.addEventListener('change',invalidate);
function show(message){answer.hidden=false;answer.textContent=message;}
function openPanel(open){
 panel.hidden=!open;
 toggle.setAttribute('aria-expanded',String(open));
 if(open)question.focus();else toggle.focus();
}
toggle?.addEventListener('click',()=>openPanel(panel.hidden));
close?.addEventListener('click',()=>openPanel(false));
form?.addEventListener('submit',async e=>{
 e.preventDefault();if(pending)return;
 const q=question.value.trim();
 if(!q||q.length>800){show('Enter a cyber-safety question under 800 characters. Do not include OTPs, passwords or identifying information.');return;}
 if(!$('cs-ai-consent')?.checked){show('To use live AI, first consent to sending this question to the external Gemini provider. Or use Offline guidance.');return;}
 const requestRevision=++revision;
 pending=true;submit.disabled=true;show('Asking the optional online AI provider…');
 try{
   if(typeof window.CyberShieldOnline?.request!=='function')throw Error('Connection is not ready');
   const data=await window.CyberShieldOnline.request('companion',{question:lang.code==='en'?q:'Reply in '+lang.name+' ('+lang.code+'). '+q});
   if(requestRevision!==revision)return;
   if(!data||typeof data.answer!=='string'||!data.answer.trim())throw Error('No usable live response');
   show((data.source||'Online AI')+' — AI guidance, not verified evidence:\n'+data.answer+'\n\n'+(data.important||'Verify independently.'));
 }catch{
   if(requestRevision!==revision)return;
   show('LIVE AI UNAVAILABLE. Offline rule-based safety guidance (not generative AI):\n'+(lang.code==='en'?companionAdvice(q).answer:summary(analyzeMessage(q).score)));
 }finally{pending=false;submit.disabled=false;}
});
$('cs-ai-offline')?.addEventListener('click',()=>{
 revision++;
 const q=question.value.trim();
 try{show('OFFLINE RULE-BASED GUIDANCE (not generative AI):\n'+(lang.code==='en'?companionAdvice(q).answer:summary(analyzeMessage(q).score)));}
 catch(e){show(e.message);}
});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!panel.hidden)openPanel(false);});
