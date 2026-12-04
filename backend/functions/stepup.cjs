'use strict';
const crypto=require('node:crypto');
const adapter=require('./didit-client.cjs');
const input=require('./transaction-input.cjs');
const ID=/^su[a-f0-9]{48}$/;
const TERMINAL=new Set(['CANCELLED','EXPIRED','CONSUMED','DECLINED','FAILED']);
const OPEN=new Set(['Not Started','In Progress','Awaiting User','Resubmitted','In Review']);
const HIGH=10000000,TTL=20*60000;

/** Transaction-bound Sandbox step-up. It never asserts that a real face/identity was verified. */
module.exports=function({db,wrap,error,actor,demoOnly,readUser,validCustomer,validateAccount,
  amountValue,identifier,requiredText,checkedBalance,availableBalance=a=>a.balance-(a.interbankHeld||0),fingerprint,otp,clientFactory=adapter.createClient,
  faceClient={configured:false},readKycImage,now=Date.now}) {
  const helpers={error,amountValue,identifier,requiredText};
  function stateRef(uid){return db.doc('stepupUsers/'+uid);}
  function refFor(uid,id) {
    if(typeof id!=='string'||!ID.test(id))error('invalid-argument','Mã xác minh giao dịch không hợp lệ.');
    return stateRef(uid).collection('requests').doc(id);
  }
  function customer(user) {
    if(!user?.active||user.role!=='CUSTOMER')error('permission-denied','Chức năng dành cho khách hàng hoạt động.');
  }
  async function owner(request){const uid=actor(request);demoOnly();customer(await readUser(uid));return uid;}
  function eligibility(uid,user,source,factor) {
    validCustomer(user);validateAccount(source,uid);
    if(typeof user.imageRevision!=='string'||!input.UUID.test(user.imageRevision))
      error('failed-precondition','Gửi ảnh hồ sơ và được nhân viên duyệt thử trước khi xác minh giao dịch lớn.');
    if(otp.prepareTransfer(uid,user,factor)!=='TOTP')error('failed-precondition','Bật ứng dụng xác thực TOTP trước khi thực hiện giao dịch lớn.');
  }
  function view(state,client) {
    const local=state?.verificationMethod==='LOCAL_FACE';
    return {configured:local?faceClient.configured:client.configured,environment:'sandbox',identityVerified:false,
      ...(local?{verificationMethod:'LOCAL_FACE',faceCompared:state.faceCompared===true,faceStatus:state.faceStatus||'',faceAttemptsLeft:Math.max(0,3-(state.faceAttempts||0))}:{}),
      id:state?.id||'',status:state?.status||'NOT_STARTED',createdAt:state?.createdAt||0,expiresAt:state?.expiresAt||0,
      verificationUrl:state&&OPEN.has(state.providerStatus)&&!TERMINAL.has(state.status)&&state.status!=='RESERVED'?state.url||'':'',
      providerStatus:state?.providerStatus||'',binding:state?.binding||null,sourceNumber:state?.sourceNumber||'',
      recipientName:state?.recipientName||'',challengeId:state?.challengeId||'',receiptId:state?.receiptId||''};
  }
  function expired(state){return state.expiresAt<=now()&&!['CONSUMED','CANCELLED'].includes(state.status);}
  const stepupStatus=wrap(async request=>{
    const uid=await owner(request),client=clientFactory(),meta=(await stateRef(uid).get()).data();
    const id=request.data?.id||meta?.activeId;
    if(!id)return view(null,client);
    const ref=refFor(uid,id);
    const state=await db.runTransaction(async tx=>{
      const saved=await tx.get(ref);if(!saved.exists||saved.data().ownerId!==uid)error('permission-denied','Không có quyền xem yêu cầu này.');
      const state=saved.data();
      if(expired(state)&&state.status!=='RESERVED'){tx.update(ref,{status:'EXPIRED'});return {...state,status:'EXPIRED'};}
      return state;
    });
    return view(state,client);
  });
  const beginStepup=wrap(async request=>{
    const uid=await owner(request),client=clientFactory(),data=request.data;
    const method=data?.verificationMethod||'DIDIT_SANDBOX';
    if(!['DIDIT_SANDBOX','LOCAL_FACE'].includes(method))error('invalid-argument','Phương thức xác minh không hợp lệ.');
    if(method==='LOCAL_FACE'?!faceClient.configured:!client.configured)error('failed-precondition',method==='LOCAL_FACE'?
      'Chưa cài bộ đối chiếu khuôn mặt miễn phí trên backend. Chạy tools/install-local-face.ps1.':'Chưa cấu hình Didit Sandbox để xác minh bổ sung.');
    if(data?.consent!==true)error('invalid-argument','Cần đồng ý thực hiện phiên xác minh thử với dữ liệu mẫu.');
    if(typeof data?.requestId!=='string'||!input.UUID.test(data.requestId))error('invalid-argument','Mã yêu cầu không hợp lệ.');
    const b=input.canonical(data.type==='TRANSFER'?input.transferInput(data,helpers,true):input.paymentInput(data,helpers,true));
    if(b.amount<HIGH)error('invalid-argument','Xác minh bổ sung dành cho giao dịch từ 10 triệu VND.');
    const id='su'+fingerprint([uid,data.requestId.toLowerCase()]).slice(0,48),payload=fingerprint(b),ref=refFor(uid,id),metaRef=stateRef(uid),token=crypto.randomUUID();
    const reserved=await db.runTransaction(async tx=>{
      const [user,source,factor,previous,meta]=await Promise.all([tx.get(db.doc('users/'+uid)),tx.get(db.doc('accounts/'+b.sourceId)),
        tx.get(otp.factorRef(uid)),tx.get(ref),tx.get(metaRef)]);
      eligibility(uid,user.data(),source.data(),factor.data());
      if(method==='LOCAL_FACE'&&!/^[a-f0-9]{64}$/.test(user.data().imageDigest||''))
        error('failed-precondition','Cần ảnh hồ sơ riêng tư đã được nhân viên duyệt trước khi đối chiếu khuôn mặt.');
      if(previous.exists) {
        if(previous.data().payload!==payload||meta.data()?.activeId!==id||(previous.data().verificationMethod||'DIDIT_SANDBOX')!==method)error('already-exists','Mã yêu cầu đã được dùng. Mở lại yêu cầu đang có.');
        return {state:previous.data()};
      }
      const active=meta.data()?.activeId?await tx.get(refFor(uid,meta.data().activeId)):null;
      if(active?.exists&&!TERMINAL.has(active.data().status)&&!expired(active.data()))
        error('failed-precondition','Còn yêu cầu xác minh đang xử lý. Mở lại hoặc hủy yêu cầu đó trước.');
      if(active?.data()?.status==='RESERVED')error('failed-precondition','Hủy giao dịch OTP đang có trước khi xác minh yêu cầu mới.');
      checkedBalance(b.type==='DEPOSIT'?source.data().balance:availableBalance(source.data()),b.type==='DEPOSIT'?b.amount:-b.amount);
      let recipientName=input.LABELS[b.type]||'';
      if(b.type==='INTERBANK')recipientName=require('./mock-interbank-gateway.cjs').beneficiary(b.target).recipientName;
      if(b.type==='TRANSFER') {
        const number=await tx.get(db.doc('accountNumbers/'+b.target));
        if(!number.exists||number.data().accountId===b.sourceId)error('invalid-argument','Tài khoản nhận nội bộ không hợp lệ.');
        const target=await tx.get(db.doc('accounts/'+number.data().accountId));
        if(!target.data()?.active||target.data().type!=='CHECKING')error('failed-precondition','Tài khoản nhận không hoạt động.');
        const targetUser=await tx.get(db.doc('users/'+target.data().ownerId));customer(targetUser.data());
        checkedBalance(target.data().balance,b.amount);recipientName=targetUser.data().name;
      }
      const timestamp=now(),fresh=timestamp-(meta.data()?.windowStart||0)>=86400000,count=fresh?0:meta.data()?.count||0;
      if(count>=10)error('resource-exhausted','Tối đa 10 phiên xác minh giao dịch thử trong 24 giờ.');
      const state={id,ownerId:uid,binding:b,payload,sourceNumber:source.data().number,recipientName,
        ...(method==='LOCAL_FACE'?{verificationMethod:method,referenceDigest:user.data().imageDigest}:{}),
        imageRevision:user.data().imageRevision,factorRevision:factor.data().revision,status:'CREATING',providerStatus:'',
        createdAt:timestamp,expiresAt:timestamp+TTL,token,vendorData:'db_'+fingerprint(['stepup',uid,id,payload]).slice(0,48)};
      if(active?.exists&&!TERMINAL.has(active.data().status))tx.update(active.ref,{status:'EXPIRED'});
      tx.create(ref,state);tx.set(metaRef,{activeId:id,windowStart:fresh?timestamp:meta.data()?.windowStart||timestamp,count:count+1},{merge:true});
      return {pending:state};
    });
    if(reserved.state)return view(reserved.state,client);
    let result;
    try{result=method==='LOCAL_FACE'?{sessionId:crypto.randomUUID(),status:'Not Started',url:''}:await client.create(reserved.pending.vendorData);}
    catch(e) {
      await db.runTransaction(async tx=>{const saved=await tx.get(ref);
        if(saved.data()?.token===token&&saved.data().status==='CREATING')tx.update(ref,{status:e.definitive===true?'FAILED':'UNKNOWN'});});
      if(e instanceof adapter.DiditError)error(e.code,e.message);
      error('unavailable','Chưa xác định được kết quả tạo phiên. Giữ yêu cầu để kiểm tra lại.');
    }
    return db.runTransaction(async tx=>{
      const saved=await tx.get(ref),state=saved.data();
      if(state?.token!==token||state.status!=='CREATING')error('aborted','Yêu cầu xác minh đã thay đổi.');
      const status=result.status==='Approved'?'APPROVED':result.status==='Declined'?'DECLINED':OPEN.has(result.status)?'AWAITING_VERIFICATION':'EXPIRED';
      const updated={...state,sessionId:result.sessionId,url:result.url,providerStatus:result.status,status,checkedAt:now()};
      tx.set(ref,updated);return view(updated,client);
    });
  });
  const refreshStepup=wrap(async request=>{
    const uid=await owner(request),ref=refFor(uid,request.data?.id),client=clientFactory(),saved=await ref.get(),state=saved.data();
    if(!state||state.ownerId!==uid)error('permission-denied','Không có quyền dùng yêu cầu này.');
    if(TERMINAL.has(state.status)||state.status==='RESERVED'||!state.sessionId)return view(state,client);
    if(expired(state)) {await db.runTransaction(async tx=>{const current=await tx.get(ref);
      if(current.data()?.token===state.token&&!['RESERVED','CONSUMED','CANCELLED'].includes(current.data().status))tx.update(ref,{status:'EXPIRED'});});
      return view((await ref.get()).data(),client);}
    if(state.verificationMethod==='LOCAL_FACE')return view(state,client);
    if(now()-(state.checkedAt||0)<2000)return view(state,client);
    let decision;
    try{decision=await client.decision(state.sessionId,state.vendorData);}
    catch(e){if(e instanceof adapter.DiditError)error(e.code,e.message);error('unavailable','Chưa kiểm tra được phiên xác minh thử.');}
    return db.runTransaction(async tx=>{
      const current=(await tx.get(ref)).data();
      if(current?.token!==state.token)error('aborted','Yêu cầu đã thay đổi.');
      if(TERMINAL.has(current.status)||current.status==='RESERVED'||(current.checkedAt||0)>(state.checkedAt||0))return view(current,client);
      const status=expired(current)?'EXPIRED':decision.status==='Approved'?'APPROVED':decision.status==='Declined'?'DECLINED':OPEN.has(decision.status)?'AWAITING_VERIFICATION':'EXPIRED';
      const updated={...current,status,providerStatus:decision.status,checkedAt:now()};tx.set(ref,updated);return view(updated,client);
    });
  });
  async function check(tx,{uid,id,binding,user,source,factor,challengeId,reserve=false}) {
    const ref=refFor(uid,id),[saved,meta]=await Promise.all([tx.get(ref),tx.get(stateRef(uid))]),state=saved.data();
    eligibility(uid,user,source,factor);
    if(!state||state.ownerId!==uid||state.payload!==fingerprint(input.canonical(binding))||state.sourceNumber!==source.number||
        state.imageRevision!==user.imageRevision||state.factorRevision!==factor.revision)
      error('failed-precondition','Xác minh không khớp giao dịch, hồ sơ hoặc ứng dụng xác thực hiện tại.');
    if(meta.data()?.activeId!==id)error('failed-precondition','Yêu cầu đã được thay thế.');
    if(state.verificationMethod==='LOCAL_FACE'&&
       (!faceClient.policyVersion||state.facePolicyVersion!==faceClient.policyVersion))
      error('failed-precondition','Yêu cầu dùng tiêu chuẩn đối chiếu cũ. Hủy yêu cầu và chụp lại khuôn mặt cho giao dịch mới.');
    if(reserve&&['RESERVED','CONSUMED'].includes(state.status)&&state.challengeId) {
      const previous=await tx.get(db.doc('challenges/'+state.challengeId));
      if(previous.data()?.ownerId===uid&&previous.data().stepUpId===id&&['PENDING','COMPLETED'].includes(previous.data().status)&&
          (previous.data().status==='COMPLETED'||previous.data().expiresAt>now()))return {previous,ref,state};
      error('failed-precondition','Giao dịch OTP đã đóng. Hủy yêu cầu cũ trước khi tạo lại.');
    }
    if(expired(state))error('deadline-exceeded','Xác minh bổ sung đã hết hạn.');
    if(state.verificationMethod==='LOCAL_FACE'&&(state.faceCompared!==true||state.referenceDigest!==user.imageDigest))
      error('failed-precondition','Chưa đối chiếu khuôn mặt với đúng ảnh hồ sơ hiện tại.');
    if(state.providerStatus!=='Approved'||state.status!==(reserve?'APPROVED':'RESERVED')||(!reserve&&state.challengeId!==challengeId))
      error('failed-precondition','Chưa có kết quả xác minh thử hợp lệ cho giao dịch này.');
    return {ref,state};
  }
  async function reserve(tx,context) {
    const result=await check(tx,{...context,reserve:true});
    if(!result.previous)tx.update(result.ref,{status:'RESERVED',challengeId:context.challengeId});
    return result;
  }
  function consume(tx,proof,receiptId){if(proof)tx.update(proof.ref,{status:'CONSUMED',receiptId,consumedAt:now()});}
  async function release(tx,uid,challenge) {
    if(!challenge.stepUpId)return;
    const ref=refFor(uid,challenge.stepUpId),saved=await tx.get(ref);
    if(saved.data()?.ownerId===uid&&saved.data().challengeId===challenge.id&&saved.data().status==='RESERVED')
      tx.update(ref,{status:'CANCELLED'});
  }
  const closeStepup=wrap(async request=>{
    const uid=await owner(request),ref=refFor(uid,request.data?.id),client=clientFactory();
    return db.runTransaction(async tx=>{
      const saved=await tx.get(ref),state=saved.data();if(!state||state.ownerId!==uid)error('permission-denied','Không có quyền hủy yêu cầu.');
      if(state.status==='CONSUMED')error('failed-precondition','Xác minh đã được dùng cho giao dịch, không thể hủy phiên này.');
      const challenge=state.status==='RESERVED'&&state.challengeId?await tx.get(db.doc('challenges/'+state.challengeId)):null;
      if(challenge?.data()?.status==='COMPLETED')error('failed-precondition','Giao dịch đã hoàn tất.');
      if(challenge?.exists) {
        if(challenge.data().ownerId!==uid||challenge.data().stepUpId!==state.id)error('failed-precondition','Yêu cầu không còn hợp lệ.');
        tx.update(challenge.ref,{status:'CANCELLED'});
      }
      const updated={...state,status:'CANCELLED'};tx.set(ref,updated);return view(updated,client);
    });
  });
  const verifyFaceStepup=wrap(async request=>{
    const uid=await owner(request),id=request.data?.id,ref=refFor(uid,id),requestId=request.data?.requestId;
    if(request.data?.consent!==true)error('invalid-argument','Cần đồng ý đối chiếu ảnh camera với ảnh hồ sơ trên backend cục bộ.');
    if(!input.UUID.test(requestId||''))error('invalid-argument','Mã lần đối chiếu không hợp lệ.');
    if(!faceClient.configured||typeof readKycImage!=='function')error('failed-precondition','Bộ đối chiếu khuôn mặt chưa sẵn sàng.');
    const encoded=request.data?.imageBase64;
    if(typeof encoded!=='string'||encoded.length>163840||!encoded.length||! /^[A-Za-z0-9+/]+={0,2}$/.test(encoded))
      error('invalid-argument','Ảnh camera phải là JPEG tối đa 120 KiB.');
    const raw=Buffer.from(encoded,'base64');
    if(raw.toString('base64')!==encoded||raw.length>122880||raw[0]!==255||raw[1]!==216||raw[2]!==255)
      error('invalid-argument','Ảnh camera không hợp lệ.');
    let capture;
    try{capture=await require('sharp')(raw,{failOn:'warning',limitInputPixels:16000000,autoOrient:true})
      .resize({width:800,height:800,fit:'inside',withoutEnlargement:true}).jpeg({quality:82}).toBuffer();}
    catch(_){error('invalid-argument','Không giải mã được ảnh camera.');}
    if(capture.length>122880)error('invalid-argument','Ảnh camera vượt giới hạn sau xử lý.');
    const digest=fingerprint(encoded),attemptRef=ref.collection('faceAttempts').doc(requestId.toLowerCase()),token=crypto.randomUUID();
    const held=await db.runTransaction(async tx=>{
      const [saved,meta,attempt,user]=await Promise.all([tx.get(ref),tx.get(stateRef(uid)),tx.get(attemptRef),tx.get(db.doc('users/'+uid))]);
      const s=saved.data();
      if(!s||s.ownerId!==uid||s.verificationMethod!=='LOCAL_FACE')error('permission-denied','Không có quyền đối chiếu yêu cầu này.');
      if(attempt.exists){if(attempt.data().digest!==digest)error('already-exists','Mã đối chiếu đã dùng cho ảnh khác.');
        if(attempt.data().status==='COMPLETED')return {cached:s};
        error('failed-precondition','Lần đối chiếu này chưa rõ kết quả. Tải trạng thái đã lưu trước khi chụp lại.');}
      const [source,factor]=await Promise.all([tx.get(db.doc('accounts/'+s.binding.sourceId)),tx.get(otp.factorRef(uid))]);
      eligibility(uid,user.data(),source.data(),factor.data());
      if(meta.data()?.activeId!==id||s.status!=='AWAITING_VERIFICATION'||expired(s)||s.faceAttempts>=3||
         s.imageRevision!==user.data().imageRevision||s.factorRevision!==factor.data().revision||s.referenceDigest!==user.data().imageDigest)
        error('failed-precondition','Yêu cầu đã hết hạn, đóng hoặc hồ sơ/khóa xác thực đã thay đổi.');
      if(s.faceInFlightUntil>now())error('resource-exhausted','Đang xử lý ảnh trước. Chờ một lát rồi tải trạng thái.');
      checkedBalance(s.binding.type==='DEPOSIT'?source.data().balance:availableBalance(source.data()),s.binding.type==='DEPOSIT'?s.binding.amount:-s.binding.amount);
      tx.create(attemptRef,{ownerId:uid,digest,status:'PROCESSING',createdAt:now()});
      tx.update(ref,{faceAttemptToken:token,faceInFlightUntil:now()+30000,faceAttempts:(s.faceAttempts||0)+1});
      return {state:s,user:user.data()};
    });
    if(held.cached)return view(held.cached,clientFactory());
    let compared,reference;
    try{reference=await readKycImage(uid,held.user);compared=await faceClient.verify(reference,capture);}
    catch(_){
      await db.runTransaction(async tx=>{const saved=await tx.get(ref);
        tx.set(attemptRef,{status:'FAILED',finishedAt:now()},{merge:true});
        if(saved.data()?.faceAttemptToken===token)tx.update(ref,{faceInFlightUntil:0,faceStatus:'ENGINE_UNAVAILABLE'});});
      error('unavailable','Chưa đối chiếu được ảnh. Tải trạng thái rồi chụp lại; chưa có giao dịch nào được ghi nhận.');
    }finally{capture.fill(0);raw.fill(0);reference?.fill(0);}
    return db.runTransaction(async tx=>{
      const [saved,user,factor,meta]=await Promise.all([tx.get(ref),tx.get(db.doc('users/'+uid)),tx.get(otp.factorRef(uid)),tx.get(stateRef(uid))]);
      const s=saved.data();
      if(s?.faceAttemptToken!==token||s.status!=='AWAITING_VERIFICATION'||expired(s)||meta.data()?.activeId!==id||
         user.data()?.imageRevision!==s.imageRevision||user.data()?.imageDigest!==s.referenceDigest||factor.data()?.revision!==s.factorRevision||
         user.data()?.active!==true||user.data()?.role!=='CUSTOMER'||user.data()?.kycStatus!=='REVIEWED_DEMO'||factor.data()?.enabled!==true)
        error('aborted','Yêu cầu hoặc hồ sơ đã thay đổi trong lúc đối chiếu. Không cấp xác minh.');
      if(!faceClient.policyVersion||compared.policyVersion!==faceClient.policyVersion)
        error('failed-precondition','Kết quả đối chiếu không đúng tiêu chuẩn hiện tại. Chưa cấp xác minh.');
      const matched=compared.status==='MATCHED';
      const updated={...s,faceInFlightUntil:0,faceStatus:compared.status,faceCompared:matched,
        facePolicyVersion:compared.policyVersion,
        ...(matched?{status:'APPROVED',providerStatus:'Approved',faceVerifiedAt:now()}:
          s.faceAttempts>=3?{status:'DECLINED',providerStatus:'Declined'}:{})};
      tx.update(ref,updated);tx.set(attemptRef,{status:'COMPLETED',finishedAt:now(),result:compared.status},{merge:true});
      tx.create(db.doc('auditLogs/face_'+fingerprint([uid,id,requestId])),{action:'COMPARE_FACE',actorId:uid,stepUpId:id,
        matched,engine:'OPENCV_SFACE',decisionPolicyVersion:compared.policyVersion,livenessVerified:false,createdAt:now()});
      return view(updated,clientFactory());
    });
  });
  function verification(proof){return proof?.state.verificationMethod==='LOCAL_FACE'?
    {verificationLevel:'LOCAL_FACE_MATCH',faceCompared:true,livenessVerified:false,identityVerified:false}:
    {verificationLevel:'DIDIT_SANDBOX_STEPUP',identityVerified:false};}
  return {endpoints:{stepupStatus,beginStepup,refreshStepup,closeStepup,verifyFaceStepup},reserve,check,consume,release,verification,highValue:HIGH};
};
