'use strict';
const fs=require('node:fs'),path=require('node:path');
async function check() {
  const dir=path.join(__dirname,'../.hosted-private');
  const env=Object.fromEntries(fs.readFileSync(path.join(dir,'render.env'),'utf8').trim().split(/\r?\n/).map(line=>{
    const n=line.indexOf('=');return [line.slice(0,n),line.slice(n+1)];}));
  const origin=env.BANK_PUBLIC_ORIGIN;
  if(!['https://digitalbank-huy978.onrender.com','https://digitalbank-huy978-us.onrender.com'].includes(origin))throw Error('Unexpected service');
  const account=JSON.parse(fs.readFileSync(path.join(dir,'online-admin.json'),'utf8'));
  const login=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+env.BANK_FIREBASE_WEB_API_KEY,{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),headers:{'Content-Type':'application/json'},
    body:JSON.stringify({email:account.email,password:account.password,returnSecureToken:true})});
  const auth=await login.json();
  if(!login.ok)throw Object.assign(Error('Firebase password login failed'),{code:auth.error?.message});
  if(auth.localId!==account.uid)throw Error('Auth UID mismatch');
  const response=await fetch(origin+'/api/profile',{method:'POST',redirect:'error',signal:AbortSignal.timeout(90000),
    headers:{Authorization:'Bearer '+auth.idToken,'Content-Type':'application/json'},body:JSON.stringify({data:{}})});
  const profile=await response.json();
  if(!response.ok||profile.result?.id!==account.uid||profile.result?.role!=='OFFICER')
    throw Object.assign(Error('HTTPS profile verification failed'),{code:profile.error?.status||response.status});
  const unauthorized=await fetch(origin+'/api/profile',{method:'POST',headers:{'Content-Type':'application/json'},body:'{"data":{}}',signal:AbortSignal.timeout(15000)});
  const proof={origin,firebasePasswordLogin:true,firebaseIdTokenVerifiedByPublicServer:true,officerProfile:true,
    unauthenticatedApiDenied:unauthorized.status===401,computerBackendUsed:false};
  fs.writeFileSync(path.join(__dirname,'../../build/verification/online-login.json'),JSON.stringify(proof,null,2));
  console.log(JSON.stringify(proof));
}
check().catch(e=>{console.error(JSON.stringify({ready:false,code:String(e.code||'UNAVAILABLE'),message:'Public login check failed; no passwords or tokens printed'}));process.exitCode=1;});
