'use strict';
const crypto=require('node:crypto');
const inputs=require('./transaction-input.cjs');
const gatewayFactory=require('./mock-interbank-gateway.cjs');

module.exports=function interbank({db,wrap,error,actor,demoOnly,identifier,requiredText,amountValue,
  validCustomer,validateAccount,checkedBalance,availableBalance,fingerprint,otp,OTP_KEY,stepup,gateway=gatewayFactory({db})}) {
  const normalize=data=>{
    if(data?.type!=='INTERBANK')error('invalid-argument','Chỉ nhận chuyển liên ngân hàng Mock.');
    return inputs.paymentInput(data,{error,identifier,requiredText,amountValue},typeof data?.stepUpId==='string');
  };
  const trace=(uid,id,code,b)=>crypto.createHmac('sha256',OTP_KEY).update(JSON.stringify([uid,id,code,b])).digest('hex');
  const matches=(uid,id,code,c)=>typeof c.confirmationHash==='string'&&/^[a-f0-9]{64}$/.test(c.confirmationHash)
    &&crypto.timingSafeEqual(Buffer.from(c.confirmationHash,'hex'),Buffer.from(trace(uid,id,code,c.binding),'hex'));
  const publicState=s=>({id:s.id,type:'INTERBANK',provider:'MOCK_INTERBANK',simulation:true,status:s.status,
    amount:s.amount,description:s.description,createdAt:s.createdAt,sourceAccountNumber:s.sourceNumber,
    targetAccountNumber:s.target,recipientName:s.recipientName,bankName:s.bankName,responseCode:s.responseCode||'68',
    stan:s.stan||'',rrn:s.rrn||'',...(s.verificationLevel?{verificationLevel:s.verificationLevel,faceCompared:s.faceCompared===true,identityVerified:false}:{})});
  async function owner(request){
    const uid=actor(request);demoOnly();const user=(await db.doc('users/'+uid).get()).data();
    if(!user?.active||user.role!=='CUSTOMER')error('permission-denied','Chỉ khách hàng hoạt động được xem chuyển khoản Mock.');
    return uid;
  }
  const challengeView=c=>({id:c.id,type:'INTERBANK',simulation:true,amount:c.binding.amount,expiresAt:c.expiresAt,
    requiresFace:false,otpMethod:'TOTP',sourceAccountNumber:c.binding.sourceNumber,targetAccountNumber:c.binding.target,
    recipientName:c.recipientName,description:c.binding.description,...(c.stepUpId?{stepUpVerified:true,stepUpEnvironment:'sandbox',verificationLevel:c.verificationLevel,faceCompared:c.faceCompared===true,identityVerified:false}:{})});
  const beginInterbank=wrap(async request=>{
    const uid=actor(request);demoOnly();const b=normalize(request.data),recipient=gatewayFactory.beneficiary(b.target);
    const id='ib_'+fingerprint([uid,b.requestId]),ref=db.doc('challenges/'+id),stepUpId=b.amount>=20000000?request.data?.stepUpId:null;
    const payload=fingerprint({...b,...(stepUpId?{stepUpId}:{})});
    return db.runTransaction(async tx=>{
      const [u,a,f,old]=await Promise.all([tx.get(db.doc('users/'+uid)),tx.get(db.doc('accounts/'+b.sourceId)),tx.get(otp.factorRef(uid)),tx.get(ref)]);
      validCustomer(u.data());validateAccount(a.data(),uid);
      if(old.exists){
        const c=old.data();if(c.ownerId!==uid||c.kind!=='INTERBANK'||c.payload!==payload)error('already-exists','Mã yêu cầu đã dùng cho giao dịch khác.');
        if(!['PENDING','COMPLETED'].includes(c.status))error('failed-precondition','Yêu cầu đã đóng.');
        if(c.status==='PENDING'&&c.expiresAt<=Date.now())error('deadline-exceeded','Yêu cầu đã hết hạn.');
        return challengeView(c);
      }
      if(otp.prepareTransfer(uid,u.data(),f.data())!=='TOTP')error('failed-precondition','Bật ứng dụng xác thực trước khi chuyển qua cổng Mock.');
      checkedBalance(availableBalance(a.data()),-b.amount);
      const proof=b.amount>=20000000?await stepup.reserve(tx,{uid,id:stepUpId,binding:b,user:u.data(),source:a.data(),factor:f.data(),challengeId:id}):null;
      if(proof?.previous)return challengeView(proof.previous.data());
      const c={id,ownerId:uid,kind:'INTERBANK',payload,binding:{...b,sourceNumber:a.data().number},recipientName:recipient.recipientName,
        status:'PENDING',attempts:0,otpMethod:'TOTP',factorRevision:f.data().revision,createdAt:Date.now(),
        expiresAt:Math.min(Date.now()+180000,proof?.state.expiresAt||Infinity),...(proof?{stepUpId,...stepup.verification(proof)}:{})};
      tx.create(ref,c);return challengeView(c);
    });
  });
  async function settle(uid,id,result) {
    return db.runTransaction(async tx=>{
      const ref=db.doc('interbankTransfers/'+id),snap=await tx.get(ref),s=snap.data();
      if(!s||s.ownerId!==uid)error('permission-denied','Không có quyền xem chuyển khoản Mock.');
      if(s.status!=='PENDING')return publicState(s);
      if(!result||result.id!==id||result.provider!=='MOCK_INTERBANK'||result.simulation!==true||result.amount!==s.amount
          ||result.target!==s.target||result.sourceNumber!==s.sourceNumber||!['PENDING','SUCCEEDED','DECLINED'].includes(result.status)
          ||!/^\d{6}$/.test(result.stan||'')||!/^\d{12}$/.test(result.rrn||'')
          ||(result.status==='SUCCEEDED'&&result.responseCode!=='00')||(result.status==='DECLINED'&&result.responseCode!=='05'))
        error('failed-precondition','Phản hồi cổng Mock không khớp. Giữ tiền chờ đối soát, chưa kết luận thành công.');
      if(result.status==='PENDING')return publicState(s);
      const account=await tx.get(db.doc('accounts/'+s.sourceId)),a=account.data();
      if(!a||a.ownerId!==uid||a.number!==s.sourceNumber||!Number.isSafeInteger(a.interbankHeld)||a.interbankHeld<s.amount)
        error('failed-precondition','Số tiền giữ chờ đối soát không hợp lệ.');
      availableBalance(a);
      const balance=checkedBalance(a.balance,result.status==='SUCCEEDED'?-s.amount:0);
      const updated={...s,status:result.status,responseCode:result.responseCode,stan:result.stan,rrn:result.rrn,resolvedAt:Date.now()};
      tx.update(account.ref,{balance,interbankHeld:a.interbankHeld-s.amount});
      tx.update(ref,updated);tx.set(db.doc('receipts/'+id),publicState(updated));
      if(result.status==='SUCCEEDED')tx.create(account.ref.collection('entries').doc(id),{accountId:s.sourceId,type:'INTERBANK',target:s.target,
        description:s.description,amount:s.amount,incoming:false,createdAt:updated.resolvedAt,simulation:true,provider:'MOCK_INTERBANK',
        ...(s.verificationLevel?{verificationLevel:s.verificationLevel,faceCompared:s.faceCompared===true,identityVerified:false}:{})});
      tx.create(db.doc('auditLogs/interbank_result_'+id),{actorId:uid,action:'MOCK_INTERBANK_RESULT',receiptId:id,status:updated.status,amount:s.amount,simulation:true,createdAt:updated.resolvedAt});
      return publicState(updated);
    });
  }
  async function dispatch(uid,id) {
    const s=(await db.doc('interbankTransfers/'+id).get()).data();
    if(!s||s.ownerId!==uid)error('permission-denied','Không có quyền xem chuyển khoản Mock.');
    if(s.status!=='PENDING')return publicState(s);
    let result;
    try{result=await gateway.query(id);if(!result)result=await gateway.submit({id,sourceNumber:s.sourceNumber,target:s.target,amount:s.amount});}
    catch(_){return publicState(s);}// Ambiguous response never releases held funds or changes the request ID.
    return settle(uid,id,result);
  }
  const confirmInterbank=wrap(async request=>{
    const uid=actor(request);demoOnly();const id=identifier(request.data?.challengeId,'Mã yêu cầu'),code=request.data?.code;
    if(typeof code!=='string'||!/^\d{6}$/.test(code))error('invalid-argument','TOTP cần 6 chữ số.');
    const result=await db.runTransaction(async tx=>{
      const ref=db.doc('challenges/'+id),snap=await tx.get(ref),c=snap.data();
      if(!c||c.ownerId!==uid||c.kind!=='INTERBANK')error('permission-denied','Không có quyền xác nhận chuyển khoản này.');
      const u=await tx.get(db.doc('users/'+uid));
      if(!u.data()?.active||u.data().role!=='CUSTOMER')error('permission-denied','Tài khoản không hoạt động.');
      if(c.status==='COMPLETED'){if(!matches(uid,id,code,c))error('permission-denied','TOTP không khớp xác nhận trước.');return {};}
      if(c.status!=='PENDING')error('failed-precondition','Yêu cầu đã hủy hoặc bị khóa.');
      if(c.expiresAt<=Date.now()){tx.update(ref,{status:'EXPIRED'});return {failure:['deadline-exceeded','OTP đã hết hạn.']};}
      validCustomer(u.data());const b=c.binding;amountValue(b.amount,typeof c.stepUpId==='string');
      const [a,f]=await Promise.all([tx.get(db.doc('accounts/'+b.sourceId)),tx.get(otp.factorRef(uid))]);
      validateAccount(a.data(),uid);if(a.data().number!==b.sourceNumber)error('failed-precondition','Tài khoản nguồn đã thay đổi.');
      checkedBalance(availableBalance(a.data()),-b.amount);
      const recipient=gatewayFactory.beneficiary(b.target);
      const proof=b.amount>=20000000?await stepup.check(tx,{uid,id:c.stepUpId,binding:b,user:u.data(),source:a.data(),factor:f.data(),challengeId:id}):null;
      const validation=otp.transferCheck(uid,u.data(),f.data(),c,code,Date.now());
      if(validation.failure){
        if(validation.factorUpdate)tx.update(f.ref,validation.factorUpdate);
        if(validation.wrong)tx.update(ref,{attempts:c.attempts+1,status:c.attempts+1>=5?'LOCKED':'PENDING'});
        return {failure:validation.failure};
      }
      const state={id,ownerId:uid,sourceId:b.sourceId,sourceNumber:b.sourceNumber,target:b.target,bankName:recipient.bankName,
        recipientName:recipient.recipientName,amount:b.amount,description:b.description,createdAt:Date.now(),status:'PENDING',
        ...(proof?stepup.verification(proof):{})};
      stepup.consume(tx,proof,id);tx.update(f.ref,validation.factorUpdate);
      tx.update(a.ref,{interbankHeld:(a.data().interbankHeld||0)+b.amount});
      tx.create(db.doc('interbankTransfers/'+id),state);tx.create(db.doc('receipts/'+id),publicState(state));
      tx.create(db.doc('auditLogs/interbank_hold_'+id),{actorId:uid,action:'MOCK_INTERBANK_HOLD',amount:b.amount,receiptId:id,simulation:true,createdAt:state.createdAt});
      tx.update(ref,{status:'COMPLETED',completedAt:state.createdAt,confirmationHash:trace(uid,id,code,b)});return {};
    });
    if(result.failure)error(...result.failure);return dispatch(uid,id);
  });
  const reconcileInterbank=wrap(async request=>{const uid=await owner(request),id=identifier(request.data?.id,'Mã chuyển khoản');return dispatch(uid,id);});
  const interbankStatus=wrap(async request=>{
    const uid=await owner(request);let query=db.collection('interbankTransfers').where('ownerId','==',uid).orderBy('createdAt','desc').orderBy('__name__','desc');
    const cursor=request.data?.cursor||'';
    if(cursor){
      const id=identifier(cursor,'Trang lịch sử');const snap=await db.doc('interbankTransfers/'+id).get();
      if(!snap.exists||snap.data().ownerId!==uid)error('permission-denied','Trang lịch sử không thuộc người dùng.');
      query=query.startAfter(snap);
    }
    const page=await query.limit(26).get(),rows=page.docs.slice(0,25);
    return {provider:'MOCK_INTERBANK',simulation:true,banks:gatewayFactory.directory(),transfers:rows.map(d=>publicState(d.data())),nextCursor:page.size>25?rows[24].id:''};
  });
  return {beginInterbank,confirmInterbank,reconcileInterbank,interbankStatus};
};
