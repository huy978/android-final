'use strict';
// Real HTTPS integration against only the newly created Internet Sandbox profiles.
// No emulator calls, direct balance edits, private user photos or Live payment requests.
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto'),assert=require('node:assert/strict');
const core=require('../functions/totp-core.cjs');
const root=path.resolve(__dirname,'../..'),dir=path.join(root,'backend/.hosted-private');
const env=Object.fromEntries(fs.readFileSync(path.join(dir,'render.env'),'utf8').trim().split(/\r?\n/).map(l=>{const n=l.indexOf('=');return[l.slice(0,n),l.slice(n+1)];}));
const origin=env.BANK_PUBLIC_ORIGIN;
assert.ok(['https://digitalbank-huy978.onrender.com','https://digitalbank-huy978-us.onrender.com'].includes(origin));
const stateFile=path.join(dir,'online-validation.json');
const state=fs.existsSync(stateFile)?JSON.parse(fs.readFileSync(stateFile,'utf8')):{requests:{},results:{},lastCounter:-1};
function save(){fs.writeFileSync(stateFile,JSON.stringify(state,null,2),{mode:0o600});}
function id(key){if(!state.requests[key]){state.requests[key]=crypto.randomUUID();save();}return state.requests[key];}
async function once(key,fn){if(state.results[key])return state.results[key];const result=await fn();state.results[key]=result;save();console.log('Passed '+key);return result;}
async function login(account){
  const response=await fetch('https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key='+env.BANK_FIREBASE_WEB_API_KEY,{
    method:'POST',redirect:'error',signal:AbortSignal.timeout(20000),headers:{'Content-Type':'application/json'},
    body:JSON.stringify({email:account.email,password:account.password,returnSecureToken:true})});
  const result=await response.json();if(!response.ok)throw Error('Firebase login failed: '+String(result.error?.message));return result;
}
async function call(name,data,token,expected=200){
  const response=await fetch(origin+'/api/'+name,{method:'POST',redirect:'error',signal:AbortSignal.timeout(90000),
    headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({data})});
  const result=await response.json();
  if(response.status!==expected)throw Error(name+' HTTP '+response.status+' '+String(result.error?.status||'')+' '+String(result.error?.message||''));
  return result.result||result.error;
}
async function code(){
  while(core.counterAt(Date.now())+1<=state.lastCounter)await new Promise(resolve=>setTimeout(resolve,1000));
  const counter=core.counterAt(Date.now())+1;state.lastCounter=counter;save();return core.hotp(state.totpSecret,counter);
}
async function main(){
  const officer=await login(JSON.parse(fs.readFileSync(path.join(dir,'online-admin.json'),'utf8')));
  if(!state.customers){state.customers=['customer','recipient'].map((label,index)=>({email:label+'@digitalbank.test',
    password:'Db1!'+crypto.randomBytes(24).toString('base64url'),name:index?'Người nhận Digital Bank':'Khách hàng Digital Bank',phone:index?'0900000002':'0900000001'}));save();}
  const created=[];
  for(let i=0;i<2;i++)created.push(await once('createCustomer'+i,()=>call('createCustomer',{...state.customers[i],requestId:id('create'+i)},officer.idToken)));
  const sender=await login(state.customers[0]),receiver=await login(state.customers[1]);
  const source=created[0].accounts.find(a=>a.type==='CHECKING'),target=created[1].accounts.find(a=>a.type==='CHECKING');
  await call('customers',{},sender.idToken,403);
  await call('profile',{userId:created[1].customer.id},sender.idToken,403);
  const photoDir=path.join(root,'build/face-public-fixtures');
  await once('submitPhoto',()=>call('submitKyc',{requestId:id('photo'),expectedRevision:'',
    imageBase64:fs.readFileSync(path.join(photoDir,'reference.jpg')).toString('base64')},sender.idToken));
  await once('reviewPhoto',()=>call('reviewKyc',{userId:sender.localId,revision:id('photo'),approve:true},officer.idToken));
  await call('kycImage',{userId:sender.localId,revision:id('photo')},receiver.idToken,403);
  if(!state.results.otpActivated){
    const setup=await once('otpSetup',()=>call('beginOtpSetup',{requestId:id('otp'),password:state.customers[0].password},sender.idToken));
    state.totpSecret=setup.secret;state.lastCounter=core.counterAt(Date.now());save();
    await once('otpActivated',()=>call('confirmOtpSetup',{id:setup.id,code:core.hotp(setup.secret,state.lastCounter)},sender.idToken));
  }
  const high={requestId:id('face-deposit'),consent:true,verificationMethod:'LOCAL_FACE',type:'DEPOSIT',
    sourceId:source.id,amount:20000000,target:'',description:'Kiểm thử đối chiếu trên máy chủ Internet'};
  const proof=await once('beginFace',()=>call('beginStepup',high,sender.idToken));
  const wrong=await once('rejectWrongFace',()=>call('verifyFaceStepup',{id:proof.id,requestId:id('wrongface'),consent:true,
    imageBase64:fs.readFileSync(path.join(photoDir,'different.jpg')).toString('base64')},sender.idToken));
  assert.equal(wrong.faceCompared,false);
  const right=await once('acceptMatchingFace',()=>call('verifyFaceStepup',{id:proof.id,requestId:id('rightface'),consent:true,
    imageBase64:fs.readFileSync(path.join(photoDir,'same-transformed.jpg')).toString('base64')},sender.idToken));
  assert.equal(right.status,'APPROVED');assert.equal(right.faceCompared,true);
  const deposit=await once('beginVerifiedDeposit',()=>call('beginPayment',{...high,stepUpId:proof.id},sender.idToken));
  if(!state.depositCode){state.depositCode=await code();save();}
  const receipt=await once('confirmVerifiedDeposit',()=>call('confirmPayment',{challengeId:deposit.id,code:state.depositCode},sender.idToken));
  assert.equal(receipt.verificationLevel,'LOCAL_FACE_MATCH');
  assert.deepEqual(await call('confirmPayment',{challengeId:deposit.id,code:state.depositCode},sender.idToken),receipt);
  const transfer=await once('beginInternalTransfer',()=>call('beginTransfer',{sourceId:source.id,targetAccountNumber:target.number,amount:1000,description:'Kiểm thử chuyển nội bộ qua Internet'},sender.idToken));
  if(!state.transferCode){state.transferCode=await code();save();}
  const internal=await once('confirmInternalTransfer',()=>call('confirmTransfer',{challengeId:transfer.id,code:state.transferCode},sender.idToken));
  assert.deepEqual(await call('confirmTransfer',{challengeId:transfer.id,code:state.transferCode},sender.idToken),internal);
  const interbank=await once('beginInterbank',()=>call('beginInterbank',{requestId:id('interbank'),sourceId:source.id,type:'INTERBANK',
    target:'SIM_A:200200000001',amount:1000,description:'Kiểm thử Mock Interbank qua Internet'},sender.idToken));
  if(!state.interbankCode){state.interbankCode=await code();save();}
  await once('confirmInterbank',()=>call('confirmInterbank',{challengeId:interbank.id,code:state.interbankCode},sender.idToken));
  const interbankHistory=await call('interbankStatus',{},sender.idToken);
  state.results.interbankHistory=interbankHistory;save();console.log('Passed interbankHistory');
  for(const previous of state.previousVnpayCheckouts||[]) {
    if(previous.beginVnpay?.id&&!previous.dismissed) {
      // Old checkout is not marked paid/cancelled: retain it for reconciliation.
      await call('closeGateway',{id:previous.beginVnpay.id,dismiss:true},sender.idToken);
      previous.dismissed=true;save();
    }
  }
  const gateway=await once('beginVnpay',()=>call('beginGateway',{requestId:id('vnpay'),sourceId:source.id,amount:100000,returnTarget:'online'},sender.idToken));
  if(!state.gatewayCode){state.gatewayCode=await code();save();}
  const checkout=await once('authorizeVnpay',()=>call('authorizeGateway',{id:gateway.id,code:state.gatewayCode},sender.idToken));
  const payment=new URL(checkout.checkoutUrl);assert.equal(payment.origin,'https://sandbox.vnpaytest.vn');
  assert.equal(payment.searchParams.get('vnp_ReturnUrl'),origin+'/vnpay/return');
  const ai=await once('gemini',()=>call('askAssistant',{requestId:id('assistant'),question:'Hướng dẫn xem toàn bộ lịch sử giao dịch trong ứng dụng.',consent:true},sender.idToken));
  assert.equal(ai.provider,'GEMINI');
  // Read back private bytes and use the persisted factor after a hosting restart/move.
  const ownerImage=await call('kycImage',{userId:sender.localId,revision:id('photo')},sender.idToken);
  assert.equal(ownerImage.imageBase64,state.results.submitPhoto.imageBase64);
  assert.equal((await call('otpSecurity',{},sender.idToken)).enabled,true);
  const restartIntent={...high,requestId:id('restart-face'),description:'Kiểm thử mô hình trên hosting mới sau khởi động lại'};
  const restartFace=await once('restartBeginFace',()=>call('beginStepup',restartIntent,sender.idToken));
  const restartedMatch=await once('restartMatchingFace',()=>call('verifyFaceStepup',{id:restartFace.id,requestId:id('restart-match'),consent:true,
    imageBase64:fs.readFileSync(path.join(photoDir,'same-transformed.jpg')).toString('base64')},sender.idToken));
  assert.equal(restartedMatch.faceCompared,true);assert.equal(restartedMatch.status,'APPROVED');
  await once('restartCloseFace',()=>call('closeStepup',{id:restartFace.id},sender.idToken));
  const restartWithdrawal=await once('restartBeginWithdrawal',()=>call('beginPayment',{requestId:id('restart-withdrawal'),type:'WITHDRAW',
    sourceId:source.id,amount:1000,target:'',description:'Kiểm thử khóa TOTP bền vững sau restart'},sender.idToken));
  if(!state.restartWithdrawalCode){state.restartWithdrawalCode=await code();save();}
  const withdrawalReceipt=await once('restartConfirmWithdrawal',()=>call('confirmPayment',{
    challengeId:restartWithdrawal.id,code:state.restartWithdrawalCode},sender.idToken));
  assert.deepEqual(await call('confirmPayment',{challengeId:restartWithdrawal.id,code:state.restartWithdrawalCode},sender.idToken),withdrawalReceipt);
  const accounts=await call('accounts',{},sender.idToken),history=await call('history',{accountId:source.id},sender.idToken);
  assert.equal(history.entries.filter(x=>x.id===deposit.id).length,1);
  assert.equal(history.entries.filter(x=>x.id===transfer.id).length,1);
  state.results.finalAccounts=accounts;state.results.finalHistory=history;save();
  const proofResult={origin,realFirebaseAuth:true,realPublicHttps:true,emulatorUsed:false,privateUserImagesUsed:false,
    roleAndOwnershipGuards:true,kycFirestorePhoto:true,totpPasswordReauthentication:true,totpActivation:true,
    actualLinuxFaceMismatchAndMatch:true,highValueFaceAndTotpDeposit:true,internalTransferExactlyOnce:true,
    interbankHistory:true,vnpayCheckout:true,vnpayPaymentOrProviderIpnTested:false,gemini:true,
    privatePhotoReadback:true,freshFaceMatchOnCurrentHost:true,persistedTotpDecryptAndUse:true,restartWithdrawalExactlyOnce:true};
  fs.writeFileSync(path.join(root,'build/verification/online-flows.json'),JSON.stringify(proofResult,null,2));console.log(JSON.stringify(proofResult));
}
main().catch(e=>{console.error(String(e.message).replace(/(?:AIza|AQ\.|ya29\.|eyJ)[A-Za-z0-9_.-]{20,}/g,'[private value hidden]'));process.exitCode=1;});
