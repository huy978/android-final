'use strict';
const adapter=require('./vnpay-client.cjs');
const crypto=require('node:crypto');
/** Persist a verified notification only. All credits still require independent signed QueryDr. */
module.exports=function({db,clientFactory=adapter.createClient,now=Date.now}) {
  const result=(RspCode,Message)=>({RspCode,Message});
  return async function receive(input) {
    const client=clientFactory();if(!client.configured)return result('99','Sandbox merchant not configured');
    let verified;
    try{verified=client.verifyNotification(input);}catch(_){return result('97','Invalid signature or parameters');}
    try {
      const found=await db.collectionGroup('attempts').where('id','==',verified.reference).limit(2).get();
      if(found.size!==1)return result('01','Order not found');
      const ref=found.docs[0].ref,path=ref.path.split('/');
      if(path.length!==4||path[0]!=='gatewayUsers'||path[2]!=='attempts'||path[3]!==verified.reference)
        return result('01','Order not found');
      return await db.runTransaction(async tx=>{
        const state=(await tx.get(ref)).data();
        if(!state||state.ownerId!==path[1]||state.id!==verified.reference||state.merchant!==verified.merchant||
            (state.providerEnvironment||'legacy')!==(client.environment||'legacy')||
            !['AWAITING_PAYMENT','REVIEW','FAILED','COMPLETED'].includes(state.status))return result('01','Order not found');
        if(state.amount!==verified.amount)return result('04','Invalid amount');
        const digest=crypto.createHash('sha256').update(JSON.stringify(verified)).digest('hex');
        const paid=verified.responseCode==='00'&&verified.status==='00';
        const seenPaid=state.notificationSeenPaidNo||
          (state.notificationCode==='00'&&state.notificationStatus==='00'?state.notificationTransactionNo:'');
        const review=state.notificationReviewRequired===true||verified.responseCode==='07'||
          ['04','05','06','07','09'].includes(verified.status)||(paid&&!!seenPaid&&seenPaid!==verified.transactionNo);
        if(state.notificationDigest!==digest)tx.update(ref,{notificationDigest:digest,notificationReceivedAt:now(),
          notificationCode:verified.responseCode,notificationStatus:verified.status,notificationTransactionNo:verified.transactionNo,
          notificationSeenPaidNo:seenPaid||(paid?verified.transactionNo:''),notificationReviewRequired:review,
          ...(review?{lastError:'VNPAY đã gửi cảnh báo hoặc kết quả không nhất quán. Cần kiểm tra; không tự cộng thêm số dư.'}:{})});
        return result('00','Notification received; awaiting reconciliation');
      });
    }catch(_){return result('99','Backend unavailable, please retry');}
  };
};
