'use strict';
const crypto = require('node:crypto');
const adapter = require('./didit-client.cjs');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const RESTARTABLE = new Set(['FAILED', 'Expired', 'Abandoned', 'Kyc Expired', 'Declined']);
const OPEN = new Set(['Not Started', 'In Progress', 'Resubmitted']);

module.exports = function diditService({ db, wrap, error, actor, demoOnly, activeUser, readUser,
  clientFactory = adapter.createClient, now = Date.now }) {
  function customer(user) {
    activeUser(user);
    if (user.role !== 'CUSTOMER') error('permission-denied', 'Didit Sandbox dành cho khách hàng tự kiểm thử.');
  }
  function view(state, client) {
    return { configured: client.configured, environment: 'sandbox', identityVerified: false,
      status: state?.status || 'NOT_STARTED', requestId: state?.requestId || '',
      verificationUrl: OPEN.has(state?.status) ? state.url || '' : '', updatedAt: state?.updatedAt || 0 };
  }
  async function owner(request) {
    const uid = actor(request); demoOnly(); customer(await readUser(uid)); return uid;
  }
  function providerError(e) {
    if (e instanceof adapter.DiditError) error(e.code, e.message);
    error('unavailable', 'Chưa kết nối được Didit Sandbox.');
  }
  const diditStatus = wrap(async request => {
    const uid = await owner(request);
    return view((await db.doc('diditStates/' + uid).get()).data(), clientFactory());
  });
  const beginDidit = wrap(async request => {
    const uid = await owner(request), client = clientFactory();
    if (!client.configured) error('failed-precondition', 'Chưa cấu hình Didit Sandbox trên backend.');
    if (request.data?.consent !== true) error('invalid-argument', 'Cần đồng ý dùng dữ liệu mẫu trước khi mở Didit Sandbox.');
    const id = request.data?.requestId;
    if (typeof id !== 'string' || !UUID.test(id)) error('invalid-argument', 'Mã yêu cầu Didit không hợp lệ.');
    const ref = db.doc('diditStates/' + uid), operation = ref.collection('requests').doc(id);
    const timestamp = now(), token = crypto.randomUUID();
    const reserved = await db.runTransaction(async tx => {
      const [user, current, previous] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(ref), tx.get(operation)]);
      customer(user.data());
      const state = current.data();
      // An old request can never replace a newer verification, including after app reinstalls.
      if (previous.exists && state?.requestId !== id) error('already-exists', 'Yêu cầu này đã được sử dụng. Làm mới trạng thái.');
      if (previous.exists && state?.status !== 'FAILED') return { state };
      if (state && !RESTARTABLE.has(state.status)) return { state };
      const windowStart = state?.windowStart || timestamp;
      const count = timestamp - windowStart < 86400000 ? state?.count || 0 : 0;
      if (count >= 10) error('resource-exhausted', 'Mỗi tài khoản được tạo tối đa 10 phiên thử trong 24 giờ.');
      if (state && timestamp - state.createdAt < 10000) error('resource-exhausted', 'Vui lòng chờ 10 giây trước khi tạo lại phiên thử.');
      const pending = { requestId: id, token, status: 'CREATING', createdAt: timestamp, updatedAt: timestamp,
        windowStart: count ? windowStart : timestamp, count: count + 1,
        vendorData: 'db_' + crypto.createHash('sha256').update(uid).digest('hex').slice(0, 48) };
      tx.set(ref, pending); tx.set(operation, { createdAt: timestamp }); return { pending };
    });
    if (reserved.state) return view(reserved.state, client);
    let result;
    try { result = await client.create(reserved.pending.vendorData); }
    catch (e) {
      await db.runTransaction(async tx => {
        const current = await tx.get(ref);
        if (current.data()?.token === token) tx.update(ref, { status: e.definitive === true ? 'FAILED' : 'UNKNOWN', updatedAt: now() });
      });
      providerError(e);
    }
    return db.runTransaction(async tx => {
      const [current, user] = await Promise.all([tx.get(ref), tx.get(db.doc('users/' + uid))]);
      customer(user.data());
      if (current.data()?.token !== token) error('aborted', 'Phiên Didit đã thay đổi.');
      const updated = { ...current.data(), ...result, updatedAt: now(), checkedAt: now() };
      tx.set(ref, updated); return view(updated, client);
    });
  });
  const refreshDidit = wrap(async request => {
    const uid = await owner(request), ref = db.doc('diditStates/' + uid), client = clientFactory();
    const state = (await ref.get()).data();
    if (!state?.sessionId || now() - (state.checkedAt || 0) < 2000) return view(state, client);
    let result;
    try { result = await client.decision(state.sessionId, state.vendorData); }
    catch (e) { providerError(e); }
    return db.runTransaction(async tx => {
      const [current, user] = await Promise.all([tx.get(ref), tx.get(db.doc('users/' + uid))]);
      customer(user.data());
      if (current.data()?.token !== state.token) error('aborted', 'Phiên Didit đã thay đổi. Làm mới lại.');
      // Ignore an older concurrent poll which completed after a newer poll committed.
      if ((current.data().checkedAt || 0) > (state.checkedAt || 0)) return view(current.data(), client);
      const updated = { ...current.data(), status: result.status, updatedAt: now(), checkedAt: now() };
      tx.set(ref, updated); return view(updated, client);
    });
  });
  // No financial/profile writes: a sandbox approval is never a real identity approval.
  return { diditStatus, beginDidit, refreshDidit };
};
