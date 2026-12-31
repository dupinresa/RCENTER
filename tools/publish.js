// Locks app files and lays them out for the website. Never writes the password or a plain app.
// PW=<password> node publish.js <list.json> <pages dir> ; list: [{slug,title,file,bin,src}]
//   file = plain app, bin = where the locked file goes, src = web path the page loads it from
const fs=require('fs'),path=require('path'),c=require('crypto');
const pw=process.env.PW,[list,pages]=process.argv.slice(2);
if(!pw||!list||!pages){console.error('PW=... node publish.js list.json <pages dir>');process.exit(1)}
const gate=fs.readFileSync(path.join(__dirname,'gate.html'),'utf8'),esc=t=>t.replace(/&/g,'&amp;').replace(/</g,'&lt;');
const L=JSON.parse(fs.readFileSync(list,'utf8'));
for(const a of L){
  const salt=c.randomBytes(16),iv=c.randomBytes(12),key=c.pbkdf2Sync(pw,salt,600000,32,'sha256');
  const e=c.createCipheriv('aes-256-gcm',key,iv),ct=Buffer.concat([salt,iv,e.update(fs.readFileSync(a.file)),e.final(),e.getAuthTag()]);
  fs.mkdirSync(path.dirname(a.bin),{recursive:true});fs.writeFileSync(a.bin,ct);
  const d=path.join(pages,a.slug);fs.mkdirSync(d,{recursive:true});
  fs.writeFileSync(path.join(d,'index.html'),gate.split('__TITLE__').join(esc(a.title)).replace('__SRC__',a.src));
}
console.log('locked',L.length);
