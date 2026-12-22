import {lang} from './voice.mjs';
import {labels,malayalam} from './catalog.mjs';
const ids=new Map(labels.map((v,i)=>[v,i]));
const originals=new WeakMap();
const navigation={
hi:'मुखपृष्ठ|लिंक|संदेश|ऐप|मार्गदर्शिका',
ta:'முகப்பு|இணைப்புகள்|செய்திகள்|செயலிகள்|வழிகாட்டி',
te:'హోమ్|లింకులు|సందేశాలు|యాప్‌లు|మార్గదర్శిని',
kn:'ಮುಖಪುಟ|ಲಿಂಕ್‌ಗಳು|ಸಂದೇಶಗಳು|ಆ್ಯಪ್‌ಗಳು|ಮಾರ್ಗದರ್ಶಿ',
bn:'প্রথম পাতা|লিঙ্ক|বার্তা|অ্যাপ|নির্দেশিকা',
mr:'मुख्यपृष्ठ|दुवे|संदेश|अ‍ॅप्स|मार्गदर्शक',
gu:'મુખ્ય પાનું|લિંક્સ|સંદેશા|ઍપ્સ|માર્ગદર્શિકા',
pa:'ਮੁੱਖ ਪੰਨਾ|ਲਿੰਕ|ਸੁਨੇਹੇ|ਐਪਾਂ|ਗਾਈਡ',
ur:'صفحۂ اول|لنکس|پیغامات|ایپس|رہنما',
as:'মূল পৃষ্ঠা|লিংক|বাৰ্তা|এপ|নিৰ্দেশিকা',
or:'ମୂଳ ପୃଷ୍ଠା|ଲିଙ୍କ୍|ସନ୍ଦେଶ|ଆପ୍|ମାର୍ଗଦର୍ଶିକା',
ne:'गृहपृष्ठ|लिङ्कहरू|सन्देशहरू|एपहरू|मार्गदर्शिका',
sa:'मुखपृष्ठम्|सम्पर्कसूत्राणि|सन्देशाः|अनुप्रयोगाः|मार्गदर्शिका',
mai:'मुखपृष्ठ|लिंक|सन्देश|ऐप|मार्गदर्शिका',
kok:'मुखेल पान|लिंक|संदेश|अ‍ॅप|मार्गदर्शक',
doi:'मुख सफा|लिंक|सनेहे|ऐप|रैहबर',
sd:'مکيه صفحو|لنڪس|پيغام|ايپس|رهنمائي',
ks:'گَر|لِنک|پیغام|ایپ|رہنما',
mni:'ꯌꯨꯝ|ꯂꯤꯉ꯭ꯛ|ꯄꯥꯎ|ꯑꯦꯞ|ꯂꯝꯖꯤꯡ',
brx:'गाहाय बिलाइ|लिंक|खौरां|एप|दिथा',
sat:'ᱚᱲᱟᱜ|ᱞᱤᱝᱠ|ᱠᱷᱚᱵᱚᱨ|ᱮᱯ|ᱰᱟᱦᱟᱨ'
};
const picker=document.getElementById('cs-languages');
const status=document.createElement('small');
status.setAttribute('role','status');
picker.closest('.cs-language-row').after(status);
let pack=[],generation=0;
function translated(value){
 const lookup=x=>pack[ids.get(x)]||x;
 if(lang.code==='en')return value;
 const s=value.trim();
 let output=lookup(s);
 if(!ids.has(s)){
  const score=s.match(/^(\d+)% warning score$/);
  const heading=s.match(/^(.+?)( \(\+\d+\))$/);
  if(s.startsWith('CyberShield · DNS evidence: ')){
   output=s.slice(0,-1).split(' · ').map(x=>x.split(': ').map(lookup).join(': ')).join(' · ')+'.';
  }else if(/^Web app: v[\d.]+ Latest signed Android beta: v/.test(s)){
   output=s.replace('Web app',()=>lookup('Web app')).replace('Latest signed Android beta',()=>lookup('Latest signed Android beta')).replace('Check for an in-app update on your Android device.',()=>lookup('Check for an in-app update on your Android device.'));
  }else if(/^Installed: v[\d.]+ The official release feed reports/.test(s)){
   output=s.replace('Installed',()=>lookup('Installed')).replace('The official release feed reports',()=>lookup('The official release feed reports')).replace('No newer compatible version is announced.',()=>lookup('No newer compatible version is announced.'));
  }else if(s===lang.check+' · Offline')output=lang.check+' · '+lookup('Offline');
  else if(score)output=lang.warning+' '+score[1]+' / 100';
  else if(heading)output=lookup(heading[1])+heading[2];
  else if(s.startsWith('Could not verify. '))output=lookup('Could not verify.')+' '+lookup(s.slice(18));
  else if(s.includes(' · ')&&s.split(' · ').every(x=>ids.has(x)))output=s.split(' · ').map(lookup).join(' · ');
  else if(s.includes('\n'))output=lookup(s.split('\n')[0])+s.slice(s.indexOf('\n'));
 }
 return value.replace(s,()=>output);
}
function apply(node,key,value,write){
 const state=originals.get(node)||{};
 const original=state[key]?.shown===value?state[key].original:value;
 const shown=translated(original);
 state[key]={original,shown};
 originals.set(node,state);
 if(shown!==value)write(shown);
}
const attrs=['placeholder','aria-label','title','alt'];
function paint(){
 observer.disconnect();
 try{
  const walker=document.createTreeWalker(document.documentElement,NodeFilter.SHOW_TEXT);
  for(let n=walker.nextNode();n;n=walker.nextNode()){
   const el=n.parentElement;
   if(!n.data.trim()||el.closest('script,style,textarea,code,pre,[contenteditable],#cs-languages,#cs-ai-answer,.result-caption,[translate="no"]'))continue;
   if(el.tagName==='OPTION'&&!el.hasAttribute('value'))el.value=el.textContent;
   apply(n,'text',n.data,v=>n.data=v);
  }
  for(const el of document.querySelectorAll('[placeholder],[aria-label],[title],[alt]')){
   for(const key of attrs)if(el.hasAttribute(key))apply(el,key,el.getAttribute(key),v=>el.setAttribute(key,v));
  }
 }finally{
  observer.observe(document.documentElement,{subtree:true,childList:true,characterData:true,attributes:true,attributeFilter:attrs});
 }
}
let queued=false;
const observer=new MutationObserver(()=>{
 if(!queued&&lang.code!=='en'){
  queued=true;requestAnimationFrame(()=>{queued=false;paint();});
 }
});
async function refresh(){
 const id=++generation,language=lang.code;
 document.documentElement.lang=language;
 document.documentElement.dir=lang.dir;
 pack=language==='ml'?[...malayalam]:[];
 navigation[language]?.split("|").forEach((v,i)=>pack[i+5]=v);
 status.textContent='';
 const missing=[];
 if(language!=='en')for(let section=0;section*100<labels.length;section++){
  const key='cs-ui-'+([0,2,8].includes(section)?'0.9.14':'0.9.13')+'-'+language+'-'+section;
  const use=data=>{
   const entries=Object.entries(data);
   if(!entries.length||entries.some(([k,v])=>!/^\d+$/.test(k)||Math.floor(Number(k)/100)!==section||typeof v!=='string'||!v.trim()))throw Error();
   for(const [k,v] of entries)if(!pack[k])pack[k]=v;
  };
  if(language==='ml'&&malayalam.slice(section*100,section*100+100).every(Boolean))continue;
  try{use(JSON.parse(localStorage.getItem(key)));}
  catch{missing.push({key,section,use});}
 }
 paint();
 for(const {key,section,use} of missing){
  if(id!==generation)return;
  status.textContent='🌐 '+lang.name+' …';
  try{
   const data=await window.CyberShieldOnline.request('interface',{language,section});
   if(id!==generation)return;
   use(data);
   try{localStorage.setItem(key,JSON.stringify(data));}catch{}
   paint();
  }catch{
   if(id===generation)status.textContent=language==='ml'?'ചില വിവർത്തനങ്ങൾ ലഭ്യമല്ല. ചില ഭാഗങ്ങൾ ഇംഗ്ലീഷിൽ കാണാം.':'⚠ '+lang.name+' + English';
   return;
  }
 }
 if(id===generation)status.textContent='';
}
picker.addEventListener('change',refresh);
window.addEventListener('online',refresh);
refresh();
