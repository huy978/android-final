'use strict';
const fs=require('node:fs'),path=require('node:path');
const fromFunctions=require('node:module').createRequire(path.join(__dirname,'../functions/package.json'));
async function provision() {
  if(Object.keys(process.env).some(k=>k.endsWith('_EMULATOR_HOST')||k==='FUNCTIONS_EMULATOR'))throw Error('Emulator environment prohibited');
  const credential=JSON.parse(fs.readFileSync(path.join(__dirname,'../.hosted-private/firebase-admin.json'),'utf8').replace(/^\uFEFF/,''));
  if(credential.project_id!=='digitalbank-6bf3a'||credential.type!=='service_account')throw Error('Wrong project');
  const {cert}=fromFunctions('firebase-admin/app'),token=await cert(credential).getAccessToken();
  const base='https://firestore.googleapis.com/v1/projects/digitalbank-6bf3a/databases/(default)';
  async function request(suffix,method='GET',body) {
    const response=await fetch(base+suffix,{method,redirect:'error',signal:AbortSignal.timeout(20000),headers:{
      Authorization:'Bearer '+token.access_token,'Content-Type':'application/json'},...(body?{body:JSON.stringify(body)}:{})});
    const result=await response.json();
    if(!response.ok)throw Object.assign(Error('Firestore Admin operation failed'),{status:response.status,reason:result.error?.status});
    return result;
  }
  const config=JSON.parse(fs.readFileSync(path.join(__dirname,'firestore.indexes.json'),'utf8'));
  const proof={compositeIndexes:[],byteIndexExemption:false,billingChanged:false,existingIndexesDeleted:false};
  for(const index of config.indexes) {
    const suffix='/collectionGroups/'+index.collectionGroup+'/indexes';
    const existing=await request(suffix);
    const signature=fields=>JSON.stringify(fields.filter(f=>f.fieldPath!=='__name__').map(f=>({fieldPath:f.fieldPath,order:f.order})));
    const found=(existing.indexes||[]).find(i=>i.queryScope===index.queryScope&&signature(i.fields)===signature(index.fields));
    if(found)proof.compositeIndexes.push({collection:index.collectionGroup,state:found.state,created:false});
    else if(process.argv.includes('--apply')) {
      await request(suffix,'POST',{queryScope:index.queryScope,fields:index.fields});
      proof.compositeIndexes.push({collection:index.collectionGroup,state:'CREATING',created:true});
    } else proof.compositeIndexes.push({collection:index.collectionGroup,state:'MISSING',created:false});
  }
  const suffix='/collectionGroups/privateKycImages/fields/bytes';
  const field=await request(suffix);
  if(Array.isArray(field.indexConfig?.indexes)&&field.indexConfig.indexes.length===0&&field.indexConfig.usesAncestorConfig===false)proof.byteIndexExemption=true;
  else if(process.argv.includes('--apply')) {
    await request(suffix+'?updateMask=indexConfig','PATCH',{name:'projects/digitalbank-6bf3a/databases/(default)'+suffix,indexConfig:{indexes:[]}});
    proof.byteIndexExemption=true;
  }
  const response=await fetch(base+'/documents/accounts?pageSize=1',{redirect:'error',signal:AbortSignal.timeout(10000)});
  proof.directUnauthenticatedReadDenied=response.status===403;
  const target=path.join(__dirname,'../../build/verification/online-firestore-indexes.json');
  fs.writeFileSync(target,JSON.stringify(proof,null,2));console.log(JSON.stringify(proof));
}
provision().catch(e=>{console.error(JSON.stringify({ready:false,httpStatus:e.status||0,reason:e.reason||'UNAVAILABLE',existingDataChanged:false}));process.exitCode=1;});
