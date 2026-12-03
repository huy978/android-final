'use strict';
// Only enables the Firestore API in the already authorized Spark project.
// Does not enable billing, create service accounts, change IAM or create a database.
const fs=require('node:fs'),path=require('node:path');
const fromFunctions=require('node:module').createRequire(path.join(__dirname,'../functions/package.json'));
async function enable() {
  if(Object.keys(process.env).some(k=>k.endsWith('_EMULATOR_HOST')||k==='FUNCTIONS_EMULATOR'))throw Error('Emulator environment prohibited');
  const credential=JSON.parse(fs.readFileSync(path.join(__dirname,'../.hosted-private/firebase-admin.json'),'utf8').replace(/^\uFEFF/,''));
  if(credential.project_id!=='digitalbank-6bf3a'||credential.type!=='service_account')throw Error('Wrong project');
  const {cert}=fromFunctions('firebase-admin/app');
  const token=await cert(credential).getAccessToken();
  const response=await fetch('https://serviceusage.googleapis.com/v1/projects/656652629936/services/firestore.googleapis.com:enable',{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),
    headers:{Authorization:'Bearer '+token.access_token,'Content-Type':'application/json'},body:'{}'});
  const body=await response.json();
  console.log(JSON.stringify({operation:'enable-firestore-api-only',httpStatus:response.status,
    accepted:response.ok,done:body.done===true,errorCode:body.error?.status||'',billingChanged:false}));
  if(!response.ok)process.exitCode=1;
}
enable().catch(()=>{console.error('Could not enable Firestore API. No credentials printed or IAM/billing changed.');process.exitCode=1;});
