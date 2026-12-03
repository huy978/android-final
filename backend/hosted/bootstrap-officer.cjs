'use strict';
// Explicit one-time owner operation. No HTTP administration route and no default password.
const {loadConfig}=require('./config.cjs');
async function bootstrap() {
  const options={};
  for(let i=2;i<process.argv.length;i+=2)options[process.argv[i]]=process.argv[i+1];
  const uid=options['--uid'],email=options['--email'],name=options['--name'],phone=options['--phone'];
  if(!/^[A-Za-z0-9_-]{1,128}$/.test(uid||'') || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email||'') ||
    typeof name!=='string' || name.trim().length<2 || name.length>80 || !/^0\d{9}$/.test(phone||''))
    throw Error('Provide --uid --email --name --phone of the intended Firebase Auth owner account');
  const config=loadConfig();
  const requireFunctions=require('node:module').createRequire(require('node:path').join(__dirname,'../functions/package.json'));
  const {initializeApp,cert,deleteApp}=requireFunctions('firebase-admin/app');
  const {getAuth}=requireFunctions('firebase-admin/auth');
  const {getFirestore}=requireFunctions('firebase-admin/firestore');
  const app=initializeApp({projectId:config.project,credential:cert(config.credential)});
  try {
    const user=await getAuth(app).getUser(uid);
    if(user.disabled || user.email?.toLowerCase()!==email.toLowerCase())throw Error('Firebase Auth UID/email mismatch or disabled account');
    const db=getFirestore(app);
    await db.runTransaction(async tx=>{
      const [lock,users]=await Promise.all([tx.get(db.doc('settings/firstOfficer')),tx.get(db.collection('users').limit(1))]);
      if(lock.exists || !users.empty)throw Error('Online data already exists; bootstrap refused without changing it');
      tx.create(db.doc('users/'+uid),{name:name.trim(),email:user.email,phone,role:'OFFICER',active:true,kycStatus:'STAFF',createdAt:Date.now()});
      tx.create(db.doc('settings/firstOfficer'),{uid,createdAt:Date.now()});
    });
    console.log('First online officer created. Existing local data and Auth password were not changed.');
  } finally {await deleteApp(app);}
}
bootstrap().catch(()=>{console.error('Officer bootstrap failed; check configuration, UID/email and empty online database. No credentials were printed.');process.exitCode=1;});
