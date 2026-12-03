'use strict';
// One-time setup for this empty Sandbox. Credentials remain in the private local folder.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const fromFunctions=require('node:module').createRequire(path.join(__dirname,'../functions/package.json'));
async function initialize() {
  if(Object.keys(process.env).some(k=>k.endsWith('_EMULATOR_HOST')||k==='FUNCTIONS_EMULATOR'))throw Error('Emulator environment prohibited');
  const privateDir=path.join(__dirname,'../.hosted-private');
  const credential=JSON.parse(fs.readFileSync(path.join(privateDir,'firebase-admin.json'),'utf8').replace(/^\uFEFF/,''));
  if(credential.project_id!=='digitalbank-6bf3a'||credential.type!=='service_account')throw Error('Wrong project');
  const {initializeApp,cert,deleteApp}=fromFunctions('firebase-admin/app');
  const {getFirestore}=fromFunctions('firebase-admin/firestore'),{getAuth}=fromFunctions('firebase-admin/auth');
  const app=initializeApp({projectId:credential.project_id,credential:cert(credential)}),db=getFirestore(app),auth=getAuth(app);
  try {
    const stateFile=path.join(privateDir,'online-admin.json');
    const lock=await db.doc('settings/firstOfficer').get();
    if(lock.exists) {
      if(!fs.existsSync(stateFile)||JSON.parse(fs.readFileSync(stateFile,'utf8')).uid!==lock.data().uid)
        throw Error('Existing owner profile; no account was changed');
      console.log('Online officer already initialized; password and data preserved');return;
    }
    if(!(await db.collection('users').limit(1).get()).empty)throw Error('Online profiles already exist; initialization refused');
    let account;
    if(fs.existsSync(stateFile))account=JSON.parse(fs.readFileSync(stateFile,'utf8'));
    else {
      account={uid:'digitalbank_initial_officer',email:'officer@digitalbank.test',
        password:'Db1!'+crypto.randomBytes(24).toString('base64url'),name:'Nhân viên Digital Bank',phone:'0900000000'};
      fs.writeFileSync(stateFile,JSON.stringify(account,null,2),{flag:'wx',mode:0o600});
    }
    if(account.uid!=='digitalbank_initial_officer'||account.email!=='officer@digitalbank.test')throw Error('Unexpected private setup state');
    let user;
    try {user=await auth.getUser(account.uid);}catch(e) {
      if(e.code!=='auth/user-not-found')throw e;
      user=await auth.createUser({uid:account.uid,email:account.email,password:account.password,displayName:account.name,disabled:false});
    }
    if(user.email!==account.email||user.disabled)throw Error('Auth owner mismatch; no password reset attempted');
    await db.runTransaction(async tx=>{
      const [lock,profiles]=await Promise.all([tx.get(db.doc('settings/firstOfficer')),tx.get(db.collection('users').limit(1))]);
      if(lock.exists||!profiles.empty)throw Error('Database changed during initialization; no profile overwritten');
      tx.create(db.doc('users/'+account.uid),{name:account.name,email:account.email,phone:account.phone,role:'OFFICER',active:true,kycStatus:'STAFF',createdAt:Date.now()});
      tx.create(db.doc('settings/firstOfficer'),{uid:account.uid,createdAt:Date.now()});
      tx.create(db.collection('auditLogs').doc(),{action:'INITIALIZE_ONLINE_OFFICER',actorId:account.uid,createdAt:Date.now()});
    });
    console.log('Private online officer initialized. Credentials: backend/.hosted-private/online-admin.json; values not printed.');
  } finally {await deleteApp(app);}
}
initialize().catch(e=>{console.error(JSON.stringify({initialized:false,code:String(e.code||'FAILED'),message:'Online owner setup stopped; no secrets printed or existing accounts reset'}));process.exitCode=1;});
