'use strict';
const fs=require('node:fs'),path=require('node:path');
const fromFunctions=require('node:module').createRequire(path.join(__dirname,'../functions/package.json'));
async function check() {
  if(Object.keys(process.env).some(k=>k.endsWith('_EMULATOR_HOST')||k==='FUNCTIONS_EMULATOR'))throw Error('Emulator environment prohibited');
  const credential=JSON.parse(fs.readFileSync(path.join(__dirname,'../.hosted-private/firebase-admin.json'),'utf8').replace(/^\uFEFF/,''));
  if(credential.project_id!=='digitalbank-6bf3a'||credential.type!=='service_account')throw Error('Wrong project');
  const {initializeApp,cert,deleteApp}=fromFunctions('firebase-admin/app');
  const {getFirestore}=fromFunctions('firebase-admin/firestore');
  const app=initializeApp({projectId:credential.project_id,credential:cert(credential)});
  let proof;
  try {
    await getFirestore(app).collection('interbankTransfers').where('ownerId','==','deployment-check-no-user').orderBy('createdAt','desc').orderBy('__name__','desc').limit(1).get();
    proof={interbankHistoryQueryReady:true,readOnly:true};
  } catch(e) {
    const candidate=String(e.message||'').match(/https:\/\/console\.firebase\.google\.com\/[^\s]+/)?.[0];
    const url=candidate&&new URL(candidate).pathname.includes('/digitalbank-6bf3a/') ? candidate : null;
    proof={interbankHistoryQueryReady:false,code:String(e.code||'UNAVAILABLE'),...(url?{createIndexUrl:url}:{}),readOnly:true};
  } finally {await deleteApp(app);}
  fs.writeFileSync(path.join(__dirname,'../../build/verification/online-firestore-query.json'),JSON.stringify(proof,null,2));
  console.log(JSON.stringify(proof));
}
check().catch(()=>{console.error('Could not check cloud query; no credential data printed');process.exitCode=1;});
