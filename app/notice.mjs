// A verification code retrieves metadata. Only compare file bytes locally.
const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
export function noticeCode(raw){
 const code=raw.trim().replace(/^https:\/\/cybershield-india-beta\.onrender\.com\/#notice=/i,'').replace(/[ -]/g,'').toUpperCase();
 if(!/^[0-9A-F]{24}$/.test(code))throw Error('Enter the 24-character notice code or the CyberShield receipt link.');
 return code;
}
export async function fileDigest(file){
 if(!file?.size||file.size>20*1024*1024)throw Error('Choose a non-empty file up to 20 MB.');
 return hex(await crypto.subtle.digest('SHA-256',await file.arrayBuffer()));
}
function bytes(s,length){
 if(typeof s!=='string'||s.length!==length*2||!/^[0-9a-f]+$/.test(s))throw Error('Invalid receipt.');
 return Uint8Array.from(s.match(/../g),x=>parseInt(x,16));
}
function message(n){
 return new TextEncoder().encode(['CyberShield-notice-v1',n.code,n.source,n.title,n.digest,n.expires].join('\n'));
}
const algorithm={name:'ECDSA',namedCurve:'P-256'};
const signing={name:'ECDSA',hash:'SHA-256'};
// One non-exportable private key per receipt. Owner identity comes from the authenticated registry.
export async function signNotice(source,title,file,days){
 const pair=await crypto.subtle.generateKey(algorithm,false,['sign','verify']);
 const n={code:hex(crypto.getRandomValues(new Uint8Array(12))).toUpperCase(),source:source.trim(),title:title.trim(),
  digest:await fileDigest(file),expires:Math.floor(Date.now()/1000)+days*86400,
  public_key:hex(await crypto.subtle.exportKey('raw',pair.publicKey))};
 n.signature=hex(await crypto.subtle.sign(signing,pair.privateKey,message(n)));
 return n;
}
export async function verifyNotice(code,n,digest){
 if(['expired','withdrawn','unknown'].includes(n.state))return n.state;
 if(n.state!=='current'||n.code!==code||!Number.isSafeInteger(n.expires)||!/^([a-f0-9]{64})$/.test(n.digest)
   ||[n.title,n.source].some(s=>typeof s!=='string'||/[\r\n]/.test(s)))throw Error('Invalid notice record.');
 const key=await crypto.subtle.importKey('raw',bytes(n.public_key,65),algorithm,false,['verify']);
 if(!await crypto.subtle.verify(signing,key,bytes(n.signature,64),message(n)))throw Error('Signature check failed. Contact the issuer directly.');
 if(n.expires*1000<=Date.now())return 'expired';
 return !digest?'record':digest===n.digest?'match':'different';
}
