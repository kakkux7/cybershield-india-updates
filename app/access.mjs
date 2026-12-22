import {languages,consent} from './languages.mjs';
import {lang,choose,dictate,speak,stop,summary} from './voice.mjs';
import {analyzeLink,analyzeMessage} from './detector.mjs';
const $=id=>document.getElementById(id);
const panel=$('cs-simple'),picker=$('cs-languages'),input=$('cs-simple-input'),output=$('cs-simple-output'),status=$('cs-simple-status');
const button=(id,fn)=>$(id).addEventListener('click',fn);
for(const l of languages)picker.add(new Option(l.name,l.code));
function reset(){
 stop();output.hidden=true;output.textContent='';status.textContent='';
}
function draw(){
 reset();panel.dir=lang.dir;panel.lang=lang.code;picker.value=lang.code;
 $('cs-simple-label').textContent=lang.input;
 $('cs-simple-check').textContent=lang.check;
 $('cs-simple-speak').textContent='🎙 '+lang.speak;
 $('cs-simple-listen').textContent='▶ '+lang.listen;
 $('cs-ai-speak').textContent='🎙 '+lang.speak;
 $('cs-ai-listen').textContent='▶ '+lang.listen;
 const ai=$('cs-ai-question');
 ai.dir='auto';
 ai.placeholder=lang.input;
 document.querySelector('label[for="cs-ai-question"]').textContent=lang.input;
 $('cs-ai-panel').dir=lang.dir;
 $('cs-ai-panel').lang=lang.code;
 const agree=$('cs-ai-consent');
 agree.checked=false;
 agree.nextSibling.textContent=' '+consent[lang.code];
 $('cs-ai-offline').textContent=lang.check+' · Offline';
 $('cs-ai-submit').textContent=lang.code==='en'?'Ask live AI':'Gemini AI ↗';
 $('cs-ai-question').lang=input.lang=lang.code;
 $('cs-ai-question').dispatchEvent(new Event('input'));
 for(const node of document.querySelectorAll('[data-local-score]')){
  node.dir=lang.dir;node.lang=lang.code;node.textContent=summary(Number(node.dataset.localScore));
  node.nextElementSibling.textContent='▶ '+lang.listen;
 }
}
picker.onchange=()=>{choose(picker.value);draw();};
input.oninput=reset;
button('cs-simple-speak',()=>dictate(input,status));
button('cs-simple-stop',resetVoice);
function resetVoice(){stop();status.textContent='';$('cs-ai-status').textContent='';}
button('cs-simple-listen',()=>speak(output.hidden?lang.input+'. '+lang.stop:output.textContent,()=>status.textContent=lang.error));
button('cs-ai-speak',()=>dictate($('cs-ai-question'),$('cs-ai-status')));
button('cs-ai-listen',()=>{
 const a=$('cs-ai-answer');
 speak(a.hidden?lang.input:a.textContent,()=>$('cs-ai-status').textContent=lang.error);
});
button('cs-ai-stop',resetVoice);
button('cs-ai-close',resetVoice);
button('cs-simple-check',()=>{
 reset();
 const value=input.value.trim();
 if(!value){input.focus();status.textContent=lang.input;return;}
 const url=/^(?:https?:\/\/|www\.)|^[^\s/]+\.[a-z]{2,}(?:[/?#]|$)/i.test(value)&&!(/\s/.test(value));
 output.hidden=false;
 try{
  if(/^\+?[\d ()-]{8,}$/.test(value))throw Error();
  const report=url?analyzeLink(value):analyzeMessage(value);
  output.dataset.level=report.level;
  output.textContent=summary(report.score);
 }catch{output.dataset.level='caution';output.textContent='⚠ — '+lang.verify;}
});
draw();
