'use strict';
// Load and validate before initializing any Admin client. No emulator variables are accepted.
const {loadConfig} = require('./config.cjs');
const config = loadConfig();
const requireFunctions = require('node:module').createRequire(require('node:path').join(__dirname,'../functions/package.json'));
const {initializeApp,cert} = requireFunctions('firebase-admin/app');
const {getFirestore} = requireFunctions('firebase-admin/firestore');
const {getAuth} = requireFunctions('firebase-admin/auth');
initializeApp({projectId:config.project,credential:cert(config.credential)});
const db = getFirestore(), auth = getAuth();
const didit = require('../functions/didit-client.cjs').createClient({config:config.didit});
const vnpay = require('../functions/vnpay-client.cjs').createClient({config:config.vnpay,hostedSandbox:true,
  returnUrl:config.origin + '/vnpay/return'});
const assistant = require('../functions/gemini-client.cjs').createClient({config:config.gemini});
const handlers = require('../functions/bank-app.cjs')({db,auth,PROJECT:config.project,HOSTED_SANDBOX:true,
  OTP_KEY:config.hmacKey,hostedAuthKey:config.webKey,wrap:h=>h,onRequest:(_options,h)=>h,
  imageStore:require('../functions/kyc-firestore-store.cjs')(db),
  providers:{didit:()=>didit,vnpay:()=>vnpay,assistant:()=>assistant}});
const server = require('./http.cjs').createServer({handlers,auth});
server.listen(config.port,'0.0.0.0',()=>console.log('Digital Bank Internet Sandbox listening'));
for (const signal of ['SIGTERM','SIGINT']) process.on(signal,()=>{
  server.close(()=>process.exit(0));setTimeout(()=>process.exit(1),25000).unref();
});
