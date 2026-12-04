'use strict';
const crypto = require('node:crypto');
const transactionInput = require('./transaction-input.cjs');
const TYPES = new Set(['DEPOSIT', 'WITHDRAW', 'ELECTRICITY', 'WATER', 'PHONE', 'SHOPPING']);
const ONCE = new Set(['ELECTRICITY', 'WATER', 'SHOPPING']);
const LABELS = { DEPOSIT: 'Nạp tiền thử', WITHDRAW: 'Rút tiền thử', ELECTRICITY: 'Tiền điện thử',
  WATER: 'Tiền nước thử', PHONE: 'Nạp điện thoại thử', SHOPPING: 'Đơn hàng thử' };

/** Local simulator only: no payment provider, cash machine or real phone top-up is called. */
module.exports = function payments({ db, wrap, error, actor, demoOnly, identifier, requiredText,
  amountValue, validCustomer, validateAccount, checkedBalance, availableBalance, fingerprint, otp, OTP_KEY, stepup, utilities }) {
  function normalize(data) {
    if(!TYPES.has(data?.type))error('invalid-argument','Loại nghiệp vụ thử không hợp lệ.');
    return transactionInput.paymentInput(data,{error,amountValue,identifier,requiredText},typeof data?.stepUpId==='string');
  }

  function hash(uid, id, code, binding) {
    return crypto.createHmac('sha256', OTP_KEY).update(JSON.stringify([uid, id, code, binding.requestId,
      binding.sourceId, binding.type, binding.target, binding.amount, binding.description, binding.sourceNumber])).digest('hex');
  }
  function matches(uid, id, challenge, code) {
    if (typeof challenge.confirmationHash !== 'string' || !/^[a-f0-9]{64}$/.test(challenge.confirmationHash)) return false;
    return crypto.timingSafeEqual(Buffer.from(challenge.confirmationHash, 'hex'), Buffer.from(hash(uid, id, code, challenge.binding), 'hex'));
  }
  function reference(uid, binding) {
    return ONCE.has(binding.type) ? db.doc('paymentReferences/' + fingerprint([uid, binding.type, binding.target])) : null;
  }
  function summary(id, state) {
    const b = state.binding;
    return { id, type: b.type, simulation: true, amount: b.amount, expiresAt: state.expiresAt,
      requiresFace: false, otpMethod: 'TOTP', sourceAccountNumber: b.sourceNumber,
      targetAccountNumber: b.target, recipientName: b.utilityProvider || LABELS[b.type], description: b.description,
      ...(state.stepUpId?{stepUpVerified:true,stepUpEnvironment:'sandbox',verificationLevel:state.verificationLevel,faceCompared:state.faceCompared===true,identityVerified:false}:{}) };
  }
  const beginPayment = wrap(async request => {
    const uid = actor(request); demoOnly();
    const b = normalize(request.data), id = 'payment_' + fingerprint([uid, b.requestId]);
    const stepUpId=b.amount>=10000000?request.data?.stepUpId:null;
    const ref = db.doc('challenges/' + id), payload = fingerprint({...b,...(stepUpId?{stepUpId}:{})});
    return db.runTransaction(async tx => {
      const [user, source, factor, previous] = await Promise.all([tx.get(db.doc('users/' + uid)),
        tx.get(db.doc('accounts/' + b.sourceId)), tx.get(otp.factorRef(uid)), tx.get(ref)]);
      validCustomer(user.data()); validateAccount(source.data(), uid);
      if (previous.exists) {
        if (previous.data().kind !== 'PAYMENT' || previous.data().ownerId !== uid || previous.data().payload !== payload)
          error('already-exists', 'Mã yêu cầu đã được dùng cho nội dung khác.');
        if (!['PENDING', 'COMPLETED'].includes(previous.data().status)) error('failed-precondition', 'Yêu cầu thử đã đóng. Tạo yêu cầu mới.');
        if (previous.data().status === 'PENDING' && previous.data().expiresAt <= Date.now()) error('deadline-exceeded', 'Yêu cầu thử đã hết hạn. Hủy yêu cầu cũ rồi tạo lại.');
        return summary(id, previous.data());
      }
      if (otp.prepareTransfer(uid, user.data(), factor.data()) !== 'TOTP')
        error('failed-precondition', 'Bật ứng dụng xác thực trong mục Cá nhân trước khi dùng nghiệp vụ thử này.');
      checkedBalance(b.type==='DEPOSIT'?source.data().balance:availableBalance(source.data()), b.type === 'DEPOSIT' ? b.amount : -b.amount);
      const paidRef = reference(uid, b);
      if (paidRef && (await tx.get(paidRef)).exists) error('already-exists', 'Mã hóa đơn/đơn hàng thử này đã được thanh toán.');
      const utility = await utilities.check(tx, uid, b);
      const proof=b.amount>=10000000?await stepup.reserve(tx,{uid,id:stepUpId,binding:b,user:user.data(),source:source.data(),factor:factor.data(),challengeId:id}):null;
      if(proof?.previous)return summary(proof.previous.id,proof.previous.data());
      const now = Date.now(), state = { id,kind: 'PAYMENT', ownerId: uid, payload,
        binding: { ...b, sourceNumber: source.data().number, ...(utility ? { utilityRevision: utility.row.revision,
          utilityProvider: utility.row.provider } : {}) }, otpMethod: 'TOTP', factorRevision: factor.data().revision,
        simulation: true, provider: 'LOCAL_SIMULATOR', status: 'PENDING', attempts: 0, createdAt: now,
        expiresAt:Math.min(now+180000,proof?.state.expiresAt||Infinity),...(proof?{stepUpId,...stepup.verification(proof)}:{}) };
      tx.create(ref, state);
      return summary(id, state);
    });
  });
  const confirmPayment = wrap(async request => {
    const uid = actor(request); demoOnly();
    const id = identifier(request.data?.challengeId, 'Mã giao dịch'), code = request.data?.code;
    if (typeof code !== 'string' || !/^\d{6}$/.test(code)) error('invalid-argument', 'Mã xác thực cần 6 chữ số.');
    const result = await db.runTransaction(async tx => {
      const ref = db.doc('challenges/' + id), snap = await tx.get(ref), challenge = snap.data();
      if (!challenge || challenge.ownerId !== uid || challenge.kind !== 'PAYMENT') error('permission-denied', 'Không có quyền xác nhận nghiệp vụ thử này.');
      const user = await tx.get(db.doc('users/' + uid));
      if (!user.data()?.active || user.data()?.role !== 'CUSTOMER') error('permission-denied', 'Tài khoản không hoạt động.');
      if (challenge.status === 'COMPLETED') {
        if (!matches(uid, id, challenge, code)) error('permission-denied', 'Mã xác nhận không khớp giao dịch đã hoàn tất.');
        const receipt = await tx.get(db.doc('receipts/' + id));
        if (!receipt.exists) error('internal', 'Thiếu biên nhận thử nghiệm.');
        return { receipt: receipt.data() };
      }
      if (challenge.status !== 'PENDING') error('failed-precondition', 'Yêu cầu đã đóng hoặc bị khóa.');
      const now = Date.now();
      if (now >= challenge.expiresAt) {
        tx.update(ref, { status: 'EXPIRED' }); return { failure: ['deadline-exceeded', 'Yêu cầu đã hết hạn.'] };
      }
      validCustomer(user.data());
      const b = challenge.binding;
      if (!TYPES.has(b.type)) error('failed-precondition', 'Nghiệp vụ không hợp lệ.');
      amountValue(b.amount,typeof challenge.stepUpId==='string');
      const [source, factor] = await Promise.all([tx.get(db.doc('accounts/' + b.sourceId)), tx.get(otp.factorRef(uid))]);
      validateAccount(source.data(), uid);
      if (source.data().number !== b.sourceNumber) error('failed-precondition', 'Tài khoản nguồn đã thay đổi.');
      const paidRef = reference(uid, b), paid = paidRef ? await tx.get(paidRef) : null;
      if (paid?.exists) error('already-exists', 'Mã hóa đơn/đơn hàng thử đã được thanh toán bởi giao dịch khác.');
      const utility = await utilities.check(tx, uid, b, b.utilityRevision);
      if(b.type!=='DEPOSIT')checkedBalance(availableBalance(source.data()),-b.amount);
      const balance = checkedBalance(source.data().balance, b.type === 'DEPOSIT' ? b.amount : -b.amount);
      const proof=b.amount>=10000000?await stepup.check(tx,{uid,id:challenge.stepUpId,binding:b,user:user.data(),source:source.data(),factor:factor.data(),challengeId:id}):null;
      const validation = otp.transferCheck(uid, user.data(), factor.data(), challenge, code, now);
      if (validation.failure) {
        if (validation.factorUpdate) tx.update(factor.ref, validation.factorUpdate);
        if (validation.wrong) {
          const attempts = challenge.attempts + 1;
          tx.update(ref, { attempts, status: attempts >= 5 ? 'LOCKED' : 'PENDING' });
        }
        return { failure: validation.failure };
      }
      const receipt = { id, description: b.description, amount: b.amount, createdAt: now, type: b.type, simulation: true, provider: 'LOCAL_SIMULATOR',
        ...(proof?stepup.verification(proof):{}) };
      stepup.consume(tx,proof,id);
      utilities.settle(tx, utility, id, now);
      tx.update(factor.ref, validation.factorUpdate);
      tx.update(source.ref, { balance });
      tx.create(db.doc('receipts/' + id), receipt);
      tx.create(source.ref.collection('entries').doc(id), { accountId: b.sourceId, type: b.type, target: b.target,
        description: b.description, amount: b.amount, incoming: b.type === 'DEPOSIT', createdAt: now, simulation: true,
        ...(proof?stepup.verification(proof):{}) });
      if (paidRef) tx.create(paidRef, { ownerId: uid, type: b.type, target: b.target, receiptId: id, amount: b.amount, createdAt: now, simulation: true });
      tx.create(db.doc('auditLogs/' + id), { actorId: uid, action: 'SIMULATE_PAYMENT', type: b.type,
        accountId: b.sourceId, receiptId: id, amount: b.amount, simulation: true, createdAt: now });
      tx.update(ref, { status: 'COMPLETED', completedAt: now, receiptId: id, confirmationHash: hash(uid, id, code, b) });
      return { receipt };
    });
    if (result.failure) error(...result.failure);
    return result.receipt;
  });
  return { beginPayment, confirmPayment };
};
