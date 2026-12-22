/* CyberShield India Beta 0.2 — offline, explainable indicators only.
 * Does NOT query reputation feeds, visit URLs, or claim a link is safe.
 */

const BRAND_DOMAINS = [
  { re: /(?:^|[.-])rbi(?:[.-]|$)/i, domains: ['rbi.org.in'], name: 'Reserve Bank of India' },
  { re: /(?:^|[.-])cybercrime(?:[.-]|$)/i, domains: ['cybercrime.gov.in'], name: 'National Cyber Crime Reporting Portal' },
  { re: /(?:^|[.-])sbi(?:[.-]|$)|statebank/i, domains: ['sbi.co.in','onlinesbi.sbi','bank.sbi','sbi'] , name: 'SBI' },
  { re: /(?:^|[.-])hdfc(?:[.-]|$)/i, domains: ['hdfcbank.com'], name: 'HDFC Bank' },
  { re: /(?:^|[.-])icici(?:[.-]|$)/i, domains: ['icicibank.com'], name: 'ICICI Bank' },
  { re: /(?:^|[.-])axis(?:[.-]|$)/i, domains: ['axisbank.com'], name: 'Axis Bank' },
  { re: /(?:^|[.-])paytm(?:[.-]|$)/i, domains: ['paytm.com','paytmbank.com'], name: 'Paytm' },
  { re: /phonepe/i, domains: ['phonepe.com'], name: 'PhonePe' },
  { re: /(?:^|[.-])irctc(?:[.-]|$)/i, domains: ['irctc.co.in','irctc.com'], name: 'IRCTC' },
  { re: /(?:^|[.-])aadhaar(?:[.-]|$)|uidai/i, domains: ['uidai.gov.in'], name: 'Aadhaar / UIDAI' },
  { re: /(?:^|[.-])amazon(?:[.-]|$)/i, domains: ['amazon.in','amazon.com'], name: 'Amazon' },
];
const SHORTENERS = new Set(['bit.ly','tinyurl.com','t.co','cutt.ly','is.gd','rb.gy','shorturl.at','tiny.cc','rebrand.ly']);
const UNUSUAL_TLDS = new Set(['zip','mov','click','top','xyz','icu','rest','cam','buzz']);
const EXECUTABLE_EXT = /\.(?:apk|exe|scr|bat|cmd|msi|jar|ps1|vbs)(?:$|[?#])/i;
const URL_PATTERN = /https?:\/\/[^\s<>"'`]+|\b(?:www\.)?[a-z0-9][a-z0-9.-]+\.[a-z]{2,}(?:\/[^\s<>"'`]*)?/i;

export function warningTitle(report){
  if(report.level==='high')return 'High risk';
  if(report.level==='caution')return 'Use caution';
  return report.score?'Minor warning signs':'No warning signs found';
}
function add(findings, weight, heading, detail) { findings.push({ weight, heading, detail }); }
function result(type, score, findings, subject) {
  const capped = Math.min(100, score);
  const level = capped >= 55 ? 'high' : capped >= 18 ? 'caution' : 'unknown';
  return { type, level, score: capped, subject, findings,
    label: warningTitle({level,score:capped}),
    summary: level === 'high' ? 'Avoid opening or sharing sensitive information until independently verified.' :
      level === 'caution' ? 'Some signals deserve a closer check. Verify through official channels.' :
      'This basic offline check found no major indicators. It cannot confirm that this is safe.' };
}
export function extractURL(text) {
  if (typeof text !== 'string') return '';
  return (text.match(URL_PATTERN) || [''])[0].replace(/[),.;!?]+$/, '');
}
export function analyzeLink(input) {
  if (typeof input !== 'string' || !input.trim()) throw new Error('Enter a link to analyze.');
  const candidate = input.trim();
  if (candidate.length > 2048) throw new Error('This link is too long for the beta checker (2,048 characters max).');
  if (/[\x00-\x1F\x7F]/.test(candidate) || /\s/.test(candidate)) throw new Error('Paste one URL without spaces or line breaks.');
  if (/^[a-z][a-z\d+.-]*:/i.test(candidate) && !/^https?:\/\//i.test(candidate)) {
    throw new Error('Only http:// and https:// website links are supported. Never open scripts or file links from strangers.');
  }
  const normalized = /^https?:\/\//i.test(candidate) ? candidate : `https://${candidate}`;
  let url;
  try { url = new URL(normalized); } catch { throw new Error('This does not look like a valid website link.'); }
  if (!['http:', 'https:'].includes(url.protocol) || !url.hostname || !url.hostname.includes('.') && url.hostname !== 'localhost') {
    throw new Error('Enter a complete public website address, such as example.com.');
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const path = `${url.pathname}${url.search}`.toLowerCase();
  const findings = [];
  const officialMatch = (domain) => host === domain || host.endsWith(`.${domain}`);
  if (url.protocol === 'http:') add(findings, 18, 'Connection is not encrypted', 'The link uses HTTP rather than HTTPS.');
  if (url.username || url.password || /@/.test(candidate.slice(0, candidate.indexOf('/') === -1 ? candidate.length : candidate.indexOf('/', 8)))) {
    add(findings, 45, 'Misleading address structure', 'An @ sign or embedded username can conceal the actual destination.');
  }
  if (host.includes('xn--')) add(findings, 30, 'Punycode domain', 'Encoded international characters can sometimes imitate well-known domains.');
  if (/\d+\.\d+\.\d+\.\d+/.test(host) && /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    add(findings, 22, 'IP address instead of a domain', 'Direct IP links are less recognizable than named websites.');
  }
  if (SHORTENERS.has(host)) add(findings, 23, 'Shortened destination', 'The final website is hidden until the shortened link is resolved.');
  const pieces = host.split('.');
  if (pieces.length > 4) add(findings, 11, 'Complex subdomain', 'The hostname has many segments, which can make the true site hard to spot.');
  if (pieces.some(s => s.length > 35)) add(findings, 12, 'Unusually long domain segment', 'Long or confusing domain segments may deserve extra caution.');
  if (UNUSUAL_TLDS.has(pieces.at(-1))) add(findings, 12, 'Uncommon domain ending', 'The domain ending is sometimes used in scams, although legitimate sites use it too.');
  if (EXECUTABLE_EXT.test(path)) add(findings, 35, 'Software download link', 'The URL appears to download an installable or executable file. Avoid unknown software.');
  if (/(?:kyc|verify|verification|unlock|suspended|re-activate|reactivate|claim-prize|urgent|lottery|free-gift|refund)/i.test(path)) {
    add(findings, 17, 'Sensitive action in the URL', 'The path mentions verification, account access, reward or urgency.');
  }
  if (/(?:kyc|verify|update|secure|customer|support|login|banking|refund|claim|bonus)/i.test(host)) {
    add(findings, 12, 'Pressure or banking language in domain', 'Such words in a domain can be used to impersonate official services.');
  }
  for (const brand of BRAND_DOMAINS) {
    if (brand.re.test(host) && !brand.domains.some(officialMatch)) {
      add(findings, 44, `${brand.name} name on an unofficial-looking domain`, 'The domain mentions a familiar organization but does not match its listed main domains. This is a warning, not definitive proof of fraud.');
      break;
    }
  }
  if (/%(?:25|2f|40|5c)/i.test(candidate)) add(findings, 12, 'Encoded address characters', 'Some URL encoding can make a destination harder to read.');
  const external = [...url.searchParams].some(([key,value])=>{
    if(!/^(next|url|u|redirect|redirect_url|redirect_uri|return|return_url|continue|target|dest|destination|callback)$/i.test(key))return false;
    try{return new URL(value,url).origin!==url.origin;}catch{return true;}
  });
  if(external)add(findings,35,'Possible redirect','This address may send you to a different site. Check the final destination independently.');
  if([...url.searchParams.keys()].some(k=>/(?:^|_)(token|otp|password|passwd|secret|key|session|auth|code)(?:_|$)/i.test(k)))
    add(findings,18,'Private information possible','This link may contain a personal code. Do not forward it.');
  const score = findings.reduce((sum, item) => sum + item.weight, 0);
  if (!findings.length) add(findings, 0, 'No obvious structural warnings', 'No major indicators were spotted by this offline ruleset. New phishing sites can still look normal.');
  const report = result('link', score, findings, host);
  // Match only listed hosts and www variants. Never suppress warning points.
  const exact = d => d.includes('.') && (host===d || host==='www.'+d);
  const known = BRAND_DOMAINS.find(b=>b.domains.some(exact))?.name ||
    (exact('google.com')?'Google':null);
  if(known && url.protocol==='https:' && !url.port && !url.username && !url.password)
    report.knownHost=known;
  return report;
}

// Tiny nearest-neighbour model for local suggestions only. These are synthetic
// examples, not reports. A similarity score is never a probability of fraud.
const examples=[
  ['police', 'police aanu phone cut cheyyaruthu'],
  ['police', 'cbi case undu video callil nilkkanam'],
  ['police', 'arrest warrant do not disconnect the video call'],
  ['police', 'പോലീസ് ആണ് ഫോൺ വെക്കരുത്'],
  ['fee', 'joli kittan registration fees adakkanam'],
  ['fee', 'job kittan aadyam deposit venam'],
  ['fee', 'pay registration amount to confirm interview'],
  ['fee', 'ജോലി കിട്ടാൻ ഫീസ് അടയ്ക്കണം'],
  ['code','mobile il kittiya number paranju tharu'],
  ['code','phonil vannathu onnu paranju tharamo'],
  ['code','read the verification digits back to me'],
  ['ordinary','your interview is confirmed'],
  ['ordinary','please call me on my mobile'],
  ['ordinary','never share your verification code']
];
const words=s=>new Set(s.toLowerCase().normalize('NFC').match(/[\p{L}\p{M}\p{N}]+/gu)||[]);
const vectors=examples.map(([topic,text])=>[topic,words(text)]);
export function similarScenario(text){
  const query=words(text);
  let best=0,topic='';
  for(const [label,vector] of vectors){
    const hits=[...vector].filter(word=>query.has(word)).length;
    if(hits<3)continue;
    const similarity=hits/Math.sqrt(vector.size*query.size);
    if(similarity>best){best=similarity;topic=label;}
  }
  if(best<0.72)return;
  return {
    police:'Possible impersonation. End the call and check with the police independently.',
    fee:'Possible advance fee request. Verify the employer independently before paying.',
    code:'Someone may be asking for a login code. Never read out private codes.'
  }[topic];
}

import {languages} from './languages.mjs';
const MESSAGE_RULES = [
  {regex:/\b(?:send|tell|give|read|share|forward)\b.{0,40}\b(?:six|four|4|6)[ -]?digits?\b|(?:aaru|6|naalu|4)\s*digit.{0,30}(?:paray|ayakk|thar|tharu)|(?:vanna|vannathaya)\s*code\s*(?:paray|ayakk|thar)/i,weight:35,heading:'Possible request for a login code',detail:'Keep verification digits private, even when someone avoids the word OTP.'},
  {regex:/(?:police|cbi|customs|പോലീസ്).{0,65}(?:video call|cut cheyy|paisa|panam|arrest|പണം)|video call.{0,20}(?:cut cheyyaruth|disconnect cheyyaruth)/i,weight:38,heading:'Possible digital arrest pressure',detail:'End the call. Verify any claim independently with the police. Do not transfer money.'},
  {regex:/(?:paisa|panam|cash|പണം).{0,20}(?:ayakk|ayach|transfer cheyy|അയക്ക)|(?:upi|qr).{0,22}(?:scan cheyy|adikk)/i,weight:26,heading:'Payment request in Malayalam or Manglish',detail:'Confirm the request independently before paying.'},
  {regex:/\b(?:ippo(?:l|zh)?\s*(?:than[n]?e)?|vegam|pett[eai]nn[u]?|udane)\b/i,weight:13,heading:'Pressure to act quickly',detail:'Take a moment to verify the request.'},
  { regex: /\b(?:otp|one.time.password|pin|cvv|password|passcode)\b|ഒടിപി|पासवर्ड|ओटीपी/i, weight: 35, heading: 'Request involving secret codes', detail: 'Never disclose OTP, UPI PIN, CVV or passwords to anyone.' },
  { regex: /digital\s*arrest|police\s*(?:case|custody|notice)|cbi\s*officer|ഡിജിറ്റൽ അറസ്റ്റ്|डिजिटल अरेस्ट/i, weight: 38, heading: 'Authority impersonation', detail: 'Digital arrest threats are a widely used intimidation tactic. Verify through official channels.' },
  { regex: /(?:account|bank|sim|kyc).{0,45}(?:block|suspend|expire|deactivat|freeze)|(?:block|suspend|expire).{0,45}(?:account|bank|sim)|അക്കൗണ്ട്.*(?:ബ്ലോക്ക്|സസ്പെൻഡ്)|खाता.*(?:बंद|ब्लॉक)/i, weight: 25, heading: 'Account shutdown pressure', detail: 'Scammers often threaten account suspension to force quick action.' },
  { regex: /urgent|immediately|within\s*\d+\s*(?:minutes|hours)|last\s*chance|ഇപ്പോൾ തന്നെ|ഉടൻ|तुरंत|अभी/i, weight: 13, heading: 'Urgency or pressure', detail: 'Take time to verify requests before acting.' },
  { regex: /(?:guaranteed|daily|quick|instant).{0,30}(?:profit|return|income)|double your money|\b(?:earn|salary)\s*₹?\s*\d{4,}/i, weight: 24, heading: 'Unrealistic financial promise', detail: 'Guaranteed returns and effortless earning offers can be warning signs.' },
  { regex: /(?:scan|share|send).{0,40}(?:qr|upi|payment)|pay\s*(?:a\s*)?(?:fee|deposit|charge).{0,30}(?:refund|prize|job)/i, weight: 26, heading: 'Suspicious payment instruction', detail: 'Receiving money does not require entering a UPI PIN. Be careful with payment requests.' },
  { regex: /(?:click|open|visit|tap).{0,20}(?:link|here|url)|(?:verify|update).{0,25}(?:https?:\/\/|www\.)|ലിങ്കിൽ ക്ലിക്ക്|लिंक पर क्लिक/i, weight: 14, heading: 'Instruction to follow a link', detail: 'Open the official app or type the known official address yourself instead.' },
  { regex: /(?:lottery|winner|congratulations|prize|gift card|free reward)|ലോട്ടറി|സമ്മാനം|इनाम|लॉटरी/i, weight: 19, heading: 'Prize or reward claim', detail: 'Unexpected prizes often come with fraudulent conditions.' },
];
export function analyzeMessage(input) {
  if (typeof input !== 'string' || !input.trim()) throw new Error('Paste a message to analyze.');
  const text = input.trim().slice(0, 5000);
  const findings = [];
  // Only suppress an entire, narrowly recognised advice sentence.
  const adviceOnly=/^(?:never|do not|don't) share (?:your |an )?(?:otp|pin|password)(?: with anyone)?[.!]?$/i.test(text);
  for (const rule of MESSAGE_RULES) if (!adviceOnly && rule.regex.test(text)) add(findings, rule.weight, rule.heading, rule.detail);
  if(!adviceOnly && !findings.some(f=>f.weight===26) &&
     (languages.some(l=>text.toLowerCase().includes(l.money)) || /paise bhejo|paisa bhej|panam anuppu|dabbu pampu|പൈസ അയക്ക|പണം അയച്ചു തര|पैसे भेजें/i.test(text)))
    add(findings,26,'Payment request','Check with the recipient separately before transferring money.');
  if(!adviceOnly && !findings.some(f=>f.weight===35) &&
    /ഒടിപി|ഓടിപി|ഓ ടി പി|ஓடிபி|ஓ டி பி|ఓటీపీ|ಒಟಿಪಿ|ওটিপি|ઓટીપી|ਓਟੀਪੀ|او ٹی پی|ଓଟିପି|ओ टी पी|\bo[ .-]t[ .-]p\b/i.test(text))
    add(findings,35,'Private code mentioned','Do not disclose a one-time code.');
  if(!adviceOnly && !findings.length){
    const suggestion=similarScenario(text);
    if(suggestion)add(findings,20,'Similar to an offline practice example',suggestion);
  }
  const extracted = extractURL(text);
  if (extracted) {
    add(findings, 10, 'Message contains a website link', 'Check the link separately before following it.');
    try {
      const check = analyzeLink(extracted);
      if (check.score >= 18) add(findings, Math.min(40, Math.ceil(check.score / 2)), 'Link contains risk indicators', `The included link (${check.subject}) also deserves caution.`);
    } catch { /* no remote request */ }
  }
  if (!findings.length) add(findings, 0, 'No obvious scam phrases found', 'This is only a pattern check. Fraudsters can use convincing, ordinary-sounding language.');
  return result('message', findings.reduce((s,f)=>s+f.weight,0), findings, 'Message analysis');
}
