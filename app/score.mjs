import {lang,summary,speak,stop} from './voice.mjs';
import {warningTitle} from './detector.mjs';

export function scorePanel(report){
  const box=document.createElement('section');
  box.className='warning-score '+report.level;
  function line(tag,text){
    const element=document.createElement(tag);
    element.textContent=text;
    box.append(element);
    return element;
  }
  if(!Number.isFinite(report.score)){
    line('b','Score unavailable');
    line('div','A phone number alone cannot tell us if a call is a scam. Describe what the caller asked you to do.');
    return box;
  }
  const kind=report.type==='call'?'Call description':report.type==='message'?'Message':'Link';
  line('div',kind+' · '+warningTitle(report));
  line('b',report.score+'% warning score');
  const bar=line('progress','');
  bar.max=100;
  bar.value=report.score;
  bar.setAttribute('aria-label',kind+' warning score');
  if(report.knownHost)line('div',report.knownHost+' address matched. The page itself has not been checked.');
  line('div',report.score===0?'No patterns matched. A scam can still look normal.':
    report.level==='high'?'Stop. Do not pay or share codes. Contact the organisation directly.':
    'Check with the sender through a separate, trusted channel.');
  line('small','Warning points out of 100, capped at 100. This does not measure the chance of fraud or safety.');
  const local=line('div',summary(report.score));
  local.dir=lang.dir;local.lang=lang.code;local.dataset.localScore=String(report.score);
  const listen=line('button','▶ '+lang.listen);
  listen.type='button';
  listen.onclick=()=>speak(summary(report.score),()=>listen.textContent=lang.error);
  const halt=line('button','■');
  halt.type='button';halt.setAttribute('aria-label','Stop');halt.onclick=stop;
  return box;
}
