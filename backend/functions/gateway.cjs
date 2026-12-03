'use strict';
const crypto=require('node:crypto');
const {FieldPath}=require('firebase-admin/firestore');
const adapter=require('./vnpay-client.cjs');
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const ID=/^vp[a-f0-9]{48}$/;
const AUTHORIZED=new Set(['AWAITING_PAYMENT','REVIEW','FAILED']);

/** TOTP authorizes; a bound signed server notification or QueryDr result proves payment. */
module.exports=function gateway({db,wrap,error,actor,demoOnly,readUser,validCustomer,validateAccount,
  amountValue,checkedBalance,fingerprint,otp,OTP_KEY,clientFactory=adapter.createClient,returnTargets=['emulator','usb'],now=Date.now}) {
  function customer(user) {
    if(!user||user.active!==true||user.role!=='CUSTOMER')error('permission-denied','Chức năng dành cho khách hàng hoạt động.');
  }
  async function owner(request){const uid=actor(request);demoOnly();customer(await readUser(uid));return uid;}
  function stateRef(uid){return db.doc('gatewayUsers/'+uid);}
  function attemptRef(uid,id){if(typeof id!=='string'||!ID.test(id))error('invalid-argument','Mã yêu cầu cổng thanh toán không hợp lệ.');return stateRef(uid).collection('attempts').doc(id);}
  function publicState(state) {
    if(!state)return null;
    return {id:state.id,status:state.status,amount:state.amount,accountNumber:state.accountNumber,
      createdAt:state.createdAt,expiresAt:state.otpExpiresAt,checkoutExpiresAt:state.checkoutExpiresAt||0,
      checkoutUrl:state.status==='AWAITING_PAYMENT'&&state.checkoutExpiresAt>now()?state.checkoutUrl:'',
      receiptId:state.receiptId||'',checkedAt:state.checkedAt||0,lastError:state.lastError||'',
      sandbox:true,provider:'VNPAY_SANDBOX',otpMethod:'TOTP'};
  }
  function confirmHash(uid,id,code,payload){return crypto.createHmac('sha256',OTP_KEY).update(JSON.stringify([uid,id,code,payload])).digest('hex');}
  function matches(state,uid,code){const expected=state.confirmationHash;if(typeof expected!=='string'||!/^[a-f0-9]{64}$/.test(expected))return false;
    return crypto.timingSafeEqual(Buffer.from(expected,'hex'),Buffer.from(confirmHash(uid,state.id,code,state.payload),'hex'));}
  function providerError(e){if(e instanceof adapter.VnpayError)error(e.code,e.message);error('unavailable','Chưa đối soát được cổng thanh toán. Giữ nguyên yêu cầu để thử lại.');}
  function signedNotification(state) {
    // These private fields are written only by the IPN receiver AFTER signature,
    // merchant, environment, original reference and exact amount checks in its transaction.
    // Client Firestore access is denied; neither the redirect nor callable input writes them.
    if(!/^[a-f0-9]{64}$/.test(state.notificationDigest||'')||!Number.isSafeInteger(state.notificationReceivedAt)||
        !Number.isSafeInteger(state.authorizedAt)||state.authorizedAt<=0||state.notificationReceivedAt<state.authorizedAt||!/^\d{2}$/.test(state.notificationCode||'')||
        !/^\d{2}$/.test(state.notificationStatus||'')||!/^\d{1,15}$/.test(state.notificationTransactionNo||''))return null;
    const paid=state.notificationCode==='00'&&state.notificationStatus==='00'&&/^[1-9]\d{0,14}$/.test(state.notificationTransactionNo);
    return {status:state.notificationReviewRequired?'REVIEW':paid?'PAID':state.notificationStatus==='02'?'FAILED':state.notificationStatus==='01'?'PENDING':'REVIEW',
      transactionNo:paid?state.notificationTransactionNo:'',transactionStatus:state.notificationStatus,source:'SIGNED_IPN'};
  }
  const gatewayStatus=wrap(async request=>{
    const uid=await owner(request),meta=(await stateRef(uid).get()).data(),client=clientFactory();
    let query=stateRef(uid).collection('attempts').orderBy('createdAt','desc').orderBy(FieldPath.documentId(),'desc');
    const cursor=request.data?.cursor;
    if(cursor!=null&&cursor!==''){
      let data;
      try{if(typeof cursor!=='string'||cursor.length>1024||!/^[A-Za-z0-9_-]+$/.test(cursor))throw Error();
        data=JSON.parse(Buffer.from(cursor,'base64url').toString('utf8'));
        if(data.owner!==fingerprint(uid)||!Number.isSafeInteger(data.createdAt)||data.createdAt<=0||!ID.test(data.id))throw Error();
      }catch(_){error('invalid-argument','Mốc danh sách yêu cầu không hợp lệ.');}
      query=query.startAfter(data.createdAt,data.id);
    }
    const page=await query.limit(26).get(),rows=page.docs.slice(0,25),last=rows[rows.length-1];
    const current=meta?.activeId?(await attemptRef(uid,meta.activeId).get()).data():null;
    return {configured:client.configured,environment:'sandbox',current:publicState(current),attempts:rows.map(row=>publicState(row.data())),
      nextCursor:page.size>25?Buffer.from(JSON.stringify({owner:fingerprint(uid),createdAt:last.data().createdAt,id:last.id})).toString('base64url'):''};
  });
  const beginGateway=wrap(async request=>{
    const uid=await owner(request),client=clientFactory();
    if(!client.configured)error('failed-precondition','Chưa cấu hình merchant VNPAY Sandbox trên backend.');
    const data=request.data;
    if(typeof data?.requestId!=='string'||!UUID.test(data.requestId)||typeof data?.sourceId!=='string'||!/^[A-Za-z0-9_-]{1,80}$/.test(data.sourceId)||
      !returnTargets.includes(data.returnTarget))error('invalid-argument','Thông tin yêu cầu nạp tiền không hợp lệ.');
    const amount=amountValue(data.amount),id='vp'+fingerprint([uid,data.requestId.toLowerCase()]).slice(0,48);
    if(amount<5000)error('invalid-argument','VNPAY yêu cầu số tiền nạp thử tối thiểu 5.000 VND.');
    const binding={accountId:data.sourceId,amount,returnTarget:data.returnTarget},payload=fingerprint(binding),ref=attemptRef(uid,id),metaRef=stateRef(uid);
    return db.runTransaction(async tx=>{
      const [user,account,factor,previous,meta]=await Promise.all([tx.get(db.doc('users/'+uid)),tx.get(db.doc('accounts/'+binding.accountId)),
        tx.get(otp.factorRef(uid)),tx.get(ref),tx.get(metaRef)]);
      validCustomer(user.data());validateAccount(account.data(),uid);
      if(previous.exists){if(previous.data().payload!==payload||meta.data()?.activeId!==id)error('already-exists','Mã yêu cầu đã được sử dụng. Mở lại từ danh sách yêu cầu.');return publicState(previous.data());}
      const active=meta.data()?.activeId?await tx.get(attemptRef(uid,meta.data().activeId)):null;
      if(active?.exists&&(['PENDING_OTP',...AUTHORIZED].includes(active.data().status))){
        if(active.data().status!=='PENDING_OTP'||active.data().otpExpiresAt>now())
          error('failed-precondition','Còn yêu cầu chưa xử lý. Mở lại hoặc chọn để đối soát sau trước khi tạo yêu cầu mới.');
      }
      if(otp.prepareTransfer(uid,user.data(),factor.data())!=='TOTP')error('failed-precondition','Bật ứng dụng xác thực TOTP trước khi dùng VNPAY Sandbox.');
      checkedBalance(account.data().balance,amount);
      const timestamp=now(),fresh=timestamp-(meta.data()?.windowStart||0)>=86400000,count=fresh?0:meta.data()?.count||0;
      if(count>=10)error('resource-exhausted','Mỗi tài khoản tạo tối đa 10 yêu cầu VNPAY Sandbox trong 24 giờ.');
      const state={id,ownerId:uid,binding,payload,amount,accountNumber:account.data().number,status:'PENDING_OTP',attempts:0,
        otpMethod:'TOTP',factorRevision:factor.data().revision,createdAt:timestamp,otpExpiresAt:timestamp+180000};
      if(active?.exists&&active.data().status==='PENDING_OTP')tx.update(active.ref,{status:'EXPIRED'});
      tx.create(ref,state);tx.set(metaRef,{activeId:id,windowStart:fresh?timestamp:meta.data()?.windowStart||timestamp,count:count+1},{merge:true});
      return publicState(state);
    });
  });
  const authorizeGateway=wrap(async request=>{
    const uid=await owner(request),client=clientFactory(),id=request.data?.id,code=request.data?.code,ref=attemptRef(uid,id);
    if(!client.configured)error('failed-precondition','Chưa cấu hình merchant VNPAY Sandbox.');
    if(typeof code!=='string'||!/^\d{6}$/.test(code))error('invalid-argument','Mã xác thực cần 6 chữ số.');
    const result=await db.runTransaction(async tx=>{
      const [saved,user]=await Promise.all([tx.get(ref),tx.get(db.doc('users/'+uid))]);const state=saved.data();
      customer(user.data());if(!state||state.ownerId!==uid)error('permission-denied','Không có quyền xác nhận yêu cầu này.');
      if(state.status!=='PENDING_OTP'){
        if((AUTHORIZED.has(state.status)||state.status==='COMPLETED')&&matches(state,uid,code))return {state};
        error('failed-precondition','Yêu cầu đã đóng hoặc mã xác nhận không khớp.');
      }
      if(state.otpExpiresAt<=now()){tx.update(ref,{status:'EXPIRED'});return {failure:['deadline-exceeded','Yêu cầu xác thực đã hết hạn.']};}
      validCustomer(user.data());amountValue(state.amount);
      const [account,factor]=await Promise.all([tx.get(db.doc('accounts/'+state.binding.accountId)),tx.get(otp.factorRef(uid))]);
      validateAccount(account.data(),uid);if(account.data().number!==state.accountNumber)error('failed-precondition','Tài khoản nhận đã thay đổi.');
      checkedBalance(account.data().balance,state.amount);
      const check=otp.transferCheck(uid,user.data(),factor.data(),state,code,now());
      if(check.failure){
        if(check.factorUpdate)tx.update(factor.ref,check.factorUpdate);
        if(check.wrong)tx.update(ref,{attempts:state.attempts+1,status:state.attempts+1>=5?'LOCKED':'PENDING_OTP'});
        return {failure:check.failure};
      }
      const createdAt=now(),checkoutExpiresAt=createdAt+900000;
      const checkout=client.checkout({reference:id,amount:state.amount,createdAt,expiresAt:checkoutExpiresAt,returnTarget:state.binding.returnTarget});
      const updated={...state,status:'AWAITING_PAYMENT',authorizedAt:createdAt,providerCreatedAt:createdAt,checkoutExpiresAt,
        merchant:checkout.merchant,providerEnvironment:checkout.environment||'legacy',checkoutUrl:checkout.url,confirmationHash:confirmHash(uid,id,code,state.payload)};
      tx.update(factor.ref,check.factorUpdate);tx.set(ref,updated);
      tx.create(db.doc('auditLogs/gateway_authorize_'+id),{actorId:uid,action:'AUTHORIZE_VNPAY_SANDBOX',amount:state.amount,createdAt,id});
      return {state:updated};
    });
    if(result.failure)error(...result.failure);return publicState(result.state);
  });
  const closeGateway=wrap(async request=>{
    const uid=await owner(request),ref=attemptRef(uid,request.data?.id),metaRef=stateRef(uid),dismiss=request.data?.dismiss===true;
    return db.runTransaction(async tx=>{
      const [saved,meta]=await Promise.all([tx.get(ref),tx.get(metaRef)]);const state=saved.data();
      if(!state||state.ownerId!==uid)error('permission-denied','Không có quyền dùng yêu cầu này.');
      if(!dismiss&&!['PENDING_OTP','LOCKED','EXPIRED','CANCELLED'].includes(state.status))
        error('failed-precondition','Yêu cầu đã được xác thực; phải đối soát với VNPAY, không thể coi đóng app là hủy thanh toán.');
      const updated=dismiss?state:{...state,status:'CANCELLED'};
      if(!dismiss)tx.set(ref,updated);
      if(meta.data()?.activeId===state.id)tx.set(metaRef,{activeId:null},{merge:true});
      return publicState(updated);
    });
  });
  const reconcileGateway=wrap(async request=>{
    const uid=await owner(request),ref=attemptRef(uid,request.data?.id),client=clientFactory(),pollToken=crypto.randomUUID();
    if(!client.configured)error('failed-precondition','Chưa cấu hình merchant VNPAY Sandbox để đối soát.');
    const claim=await db.runTransaction(async tx=>{
      const [saved,meta]=await Promise.all([tx.get(ref),tx.get(stateRef(uid))]);const state=saved.data();
      if(!state||state.ownerId!==uid)error('permission-denied','Không có quyền đối soát yêu cầu này.');
      if(!AUTHORIZED.has(state.status))return {state};
      if(state.pollUntil>now()||now()-(state.lastQueryAt||0)<5000)return {state};
      const timestamp=now(),fresh=timestamp-(meta.data()?.queryWindow||0)>=60000,count=fresh?0:meta.data()?.queryCount||0;
      if(count>=30)error('resource-exhausted','Đã đạt giới hạn đối soát. Chờ một phút rồi thử lại.');
      tx.update(ref,{pollToken,pollUntil:timestamp+30000,lastQueryAt:timestamp});
      tx.set(stateRef(uid),{queryWindow:fresh?timestamp:meta.data()?.queryWindow||timestamp,queryCount:count+1},{merge:true});
      return {poll:true,state};
    });
    if(!claim.poll)return publicState(claim.state);
    let verified=signedNotification(claim.state);
    try{if(!verified)verified={...await client.query({reference:claim.state.id,amount:claim.state.amount,createdAt:claim.state.providerCreatedAt,merchant:claim.state.merchant,
      environment:claim.state.providerEnvironment||'legacy'}),source:'QUERYDR'};}
    catch(e){
      await db.runTransaction(async tx=>{const saved=await tx.get(ref);if(saved.data()?.pollToken===pollToken)
        tx.update(ref,{pollUntil:0,lastError:'Chưa đối soát được. Giữ yêu cầu và kiểm tra lại.'});});
      providerError(e);
    }
    return db.runTransaction(async tx=>{
      const [saved,user,account]=await Promise.all([tx.get(ref),tx.get(db.doc('users/'+uid)),tx.get(db.doc('accounts/'+claim.state.binding.accountId))]);
      const state=saved.data();if(!state||state.ownerId!==uid)error('permission-denied','Yêu cầu không còn hợp lệ.');
      if(state.status==='COMPLETED'||state.pollToken!==pollToken)return publicState(state);
      if(!AUTHORIZED.has(state.status))error('failed-precondition','Yêu cầu chưa được xác thực.');
      // A newer signed IPN supersedes an in-flight query result (including late fraud/reversal).
      const notification=signedNotification(state);if(notification)verified=notification;
      const timestamp=now(),patch={pollUntil:0,checkedAt:timestamp,lastError:state.notificationReviewRequired?
        'VNPAY đã gửi cảnh báo hoặc kết quả không nhất quán. Cần kiểm tra; chưa cộng thêm số dư.':'',providerStatus:verified.transactionStatus};
      if(verified.status!=='PAID'){
        patch.status=verified.status==='FAILED'?'FAILED':verified.status==='REVIEW'?'REVIEW':'AWAITING_PAYMENT';
        tx.update(ref,patch);return publicState({...state,...patch});
      }
      let balance;
      try{validCustomer(user.data());validateAccount(account.data(),uid);
        if(account.data().number!==state.accountNumber)throw Error();balance=checkedBalance(account.data().balance,state.amount);
      }catch(_){patch.status='REVIEW';patch.lastError='VNPAY đã xác nhận thanh toán nhưng hồ sơ/tài khoản cần kiểm tra. Chưa cộng số dư.';
        tx.update(ref,patch);return publicState({...state,...patch});}
      if(!/^[1-9]\d{0,14}$/.test(verified.transactionNo||''))error('unavailable','Kết quả đối soát chưa hợp lệ.');
      const providerRef=db.doc('gatewayProviderRefs/'+fingerprint([state.merchant,verified.transactionNo]));
      const [existing,receipt]=await Promise.all([tx.get(providerRef),tx.get(db.doc('receipts/'+state.id))]);
      if(existing.exists||receipt.exists){
        patch.status='REVIEW';patch.lastError='Mã giao dịch nhà cung cấp đã được ghi nhận. Cần kiểm tra đối soát, không cộng tiền lần nữa.';
        tx.update(ref,patch);return publicState({...state,...patch});
      }
      const description='VNPAY Sandbox · Nạp số dư thử',completed={...patch,status:'COMPLETED',receiptId:state.id,completedAt:timestamp};
      tx.update(account.ref,{balance});tx.create(providerRef,{receiptId:state.id,ownerId:uid,createdAt:timestamp,merchant:state.merchant});
      tx.create(db.doc('receipts/'+state.id),{id:state.id,type:'VNPAY_TOPUP',description,amount:state.amount,createdAt:timestamp,simulation:true,provider:'VNPAY_SANDBOX',verificationSource:verified.source});
      tx.create(account.ref.collection('entries').doc(state.id),{accountId:state.binding.accountId,type:'VNPAY_TOPUP',target:'VNPAY Sandbox',description,
        amount:state.amount,incoming:true,createdAt:timestamp,simulation:true,provider:'VNPAY_SANDBOX'});
      tx.create(db.doc('auditLogs/gateway_settle_'+state.id),{actorId:uid,action:'SETTLE_VNPAY_SANDBOX',receiptId:state.id,
        providerTransactionNo:verified.transactionNo,verificationSource:verified.source,amount:state.amount,createdAt:timestamp});
      tx.update(ref,completed);return publicState({...state,...completed});
    });
  });
  return {gatewayStatus,beginGateway,authorizeGateway,closeGateway,reconcileGateway};
};
