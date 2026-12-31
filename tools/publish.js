// Locks app files for the website. Never writes a password or a plain app.
//   PW=<password> node publish.js list.json <website folder> [apps]
// list: [{slug,title,file,bin,src}]  file = plain app, bin = where the locked file goes, src = address the page loads it from
// One secret key locks every file of a set. key/<set>.json holds that key, locked with the password.
// New password for a set: OLD=<old> PW=<new> node publish.js --password <website folder> [apps]
const fs=require('fs'),path=require('path'),c=require('crypto'),N=5000000;
const pw=process.env.PW,[list,site,set='apps']=process.argv.slice(2);
if(!pw||!list||!site){console.error('PW=... node publish.js list.json <website folder> [set]');process.exit(1)}
const kf=path.join(site,'key',set+'.json'),der=(p,s,n)=>c.pbkdf2Sync(p,s,n,32,'sha256');
const lock=(k,b)=>{const iv=c.randomBytes(12),e=c.createCipheriv('aes-256-gcm',k,iv);return Buffer.concat([iv,e.update(b),e.final(),e.getAuthTag()])};
const open=(k,b)=>{const d=c.createDecipheriv('aes-256-gcm',k,b.subarray(0,12));d.setAuthTag(b.subarray(-16));return Buffer.concat([d.update(b.subarray(12,-16)),d.final()])};
const read=p=>{const j=JSON.parse(fs.readFileSync(kf));return open(der(p,Buffer.from(j.salt,'base64'),j.n),Buffer.concat([Buffer.from(j.iv,'base64'),Buffer.from(j.key,'base64')]))};
const write=m=>{const s=c.randomBytes(16),w=lock(der(pw,s,N),m);fs.mkdirSync(path.dirname(kf),{recursive:true});fs.writeFileSync(kf,JSON.stringify({v:c.randomBytes(6).toString('hex'),n:N,salt:s.toString('base64'),iv:w.subarray(0,12).toString('base64'),key:w.subarray(12).toString('base64')}))};
if(list==='--password'){write(read(process.env.OLD));console.log('password changed');process.exit()}
let m;if(fs.existsSync(kf))m=read(pw);else{m=c.randomBytes(32);write(m)}
const gate=fs.readFileSync(path.join(__dirname,'gate.html'),'utf8'),esc=t=>t.replace(/&/g,'&amp;').replace(/</g,'&lt;');
const L=JSON.parse(fs.readFileSync(list,'utf8'));let ok=0;
for(const a of L){const b=fs.readFileSync(a.file);
  fs.mkdirSync(path.dirname(a.bin),{recursive:true});fs.writeFileSync(a.bin,lock(m,b));
  if(!open(m,fs.readFileSync(a.bin)).equals(b))throw Error('bad '+a.slug);ok++;
  const d=path.join(site,a.slug);fs.mkdirSync(d,{recursive:true});
  const up='../'.repeat(a.slug.split('/').length);
  fs.writeFileSync(path.join(d,'index.html'),gate.split('__TITLE__').join(esc(a.title)).replace('__SRC__',()=>a.src).replace('__KEY__',up+'key/'+set+'.json').replace('__STORE__','trcKey-'+set));
}
console.log('locked and checked',ok);
