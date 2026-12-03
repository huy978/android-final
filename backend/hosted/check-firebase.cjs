'use strict';
const fs=require('node:fs'),path=require('node:path');
const fromFunctions=require('node:module').createRequire(path.join(__dirname,'../functions/package.json'));
async function check() {
  if(Object.keys(process.env).some(k=>k.endsWith('_EMULATOR_HOST')||k==='FUNCTIONS_EMULATOR'))throw Error('Emulator variables are prohibited');
  const credential=JSON.parse(fs.readFileSync(path.join(__dirname,'../.hosted-private/firebase-admin.json'),'utf8').replace(/^\uFEFF/,''));
  if(credential.type!=='service_account'||credential.project_id!=='digitalbank-6bf3a')throw Error('Wrong credential');
  const {initializeApp,cert,deleteApp}=fromFunctions('firebase-admin/app');
  const {getAuth}=fromFunctions('firebase-admin/auth'),{getFirestore}=fromFunctions('firebase-admin/firestore');
  const app=initializeApp({projectId:credential.project_id,credential:cert(credential)});
  try {
    const checks=await Promise.allSettled([getAuth(app).listUsers(1),getFirestore(app).collection('users').limit(1).get()]);
    for(const [index,result] of checks.entries())if(result.status==='rejected') {
      const e=result.reason;
      const diagnostic=String(e.details||e.message||'Unavailable')
        .replace(/-----BEGIN [^-]*PRIVATE KEY-----[\s\S]*?-----END [^-]*PRIVATE KEY-----/g,'[private key hidden]')
        .replace(/[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}/g,'[service identity hidden]')
        .replace(/(?:AIza|AQ\.|ya29\.|eyJ)[A-Za-z0-9_.-]{20,}/g,'[credential hidden]').slice(0,900);
      console.log(JSON.stringify({service:index===0?'Firebase Auth':'Firestore',ready:false,code:String(e.code||'UNAVAILABLE'),diagnostic}));
    }
    if(checks.some(r=>r.status==='rejected')) {
      const proof={project:credential.project_id,authReachable:checks[0].status==='fulfilled',
        firestoreReachable:checks[1].status==='fulfilled',readOnly:true};
      const target=path.join(__dirname,'../../build/verification/online-firebase-readiness.json');
      fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,JSON.stringify(proof,null,2));
      throw Error('Cloud prerequisites not ready');
    }
    const [auth,profiles]=checks.map(r=>r.value);
    const proof={project:credential.project_id,authReachable:true,firestoreReachable:true,
      authHasUsers:auth.users.length>0,bankHasProfiles:!profiles.empty,readOnly:true};
    const target=path.join(__dirname,'../../build/verification/online-firebase-readiness.json');
    fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,JSON.stringify(proof,null,2));
    console.log(JSON.stringify(proof));
  } finally {await deleteApp(app);}
}
check().catch(e=>{console.error(JSON.stringify({ready:false,code:String(e.code||'UNAVAILABLE').slice(0,80),message:'Firebase cloud check failed; no credentials or user data printed'}));process.exitCode=1;});
