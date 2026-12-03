'use strict';
const crypto = require('node:crypto');
const { FieldValue } = require('firebase-admin/firestore');
const core = require('./totp-core.cjs');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const PERIOD = 5 * 60 * 1000;

module.exports = function totpService({ db, auth, IS_DEMO, HOSTED_SANDBOX = false, hostedAuthKey, wrap, error, actor, demoOnly, activeUser, readUser, fingerprint }) {
  function key() {
    if (!IS_DEMO && !HOSTED_SANDBOX) error('failed-precondition', 'Máy chủ chưa bật ứng dụng xác thực.');
    try { return core.encryptionKey(process.env.BANK_TOTP_ENCRYPTION_KEY); }
    catch (_) { error('failed-precondition', 'Máy chủ chưa cấu hình khóa ứng dụng xác thực. Khởi động bằng tools/firebase-demo.ps1.'); }
  }
  function customer(user) {
    activeUser(user);
    if (user.role !== 'CUSTOMER') error('permission-denied', 'Chức năng ứng dụng xác thực dành cho khách hàng.');
    return user;
  }
  function setupId(value) {
    if (typeof value !== 'string' || !UUID.test(value)) error('invalid-argument', 'Mã thiết lập không hợp lệ.');
    return value.toLowerCase();
  }
  function codeValue(value) {
    if (typeof value !== 'string' || !/^\d{6}$/.test(value)) error('invalid-argument', 'Mã xác thực cần đúng 6 chữ số.');
    return value;
  }
  function factorRef(uid) { return db.doc('otpFactors/' + uid); }
  function setupRef(uid, id) { return db.doc('otpSetups/' + id); }
  function method(user, factor) {
    customer(user);
    if (factor?.enabled === true) return 'TOTP';
    if (HOSTED_SANDBOX || user.otpPolicy === 'TOTP_REQUIRED') return 'SETUP_REQUIRED';
    if (!IS_DEMO || (user.otpPolicy != null && user.otpPolicy !== 'DEVELOPMENT')) error('failed-precondition', 'Chính sách xác thực chưa hợp lệ.');
    return 'DEVELOPMENT';
  }
  function status(user, factor) { const selected = method(user, factor); return { method: selected, enabled: selected === 'TOTP' }; }
  function prepareTransfer(uid, user, factor) {
    const selected = method(user, factor);
    if (selected === 'TOTP') {
      if (!UUID.test(factor.revision || '')) error('failed-precondition', 'Khóa xác thực chưa hợp lệ.');
      if (!Number.isSafeInteger(factor.lastCounter) || factor.lastCounter < 0) error('failed-precondition', 'Trạng thái chống dùng lại mã xác thực chưa hợp lệ.');
      const encryption = key();
      try { core.decrypt(factor.encryptedSecret, encryption, 'factor:' + uid + ':' + factor.revision); }
      catch (_) { error('failed-precondition', 'Máy chủ không đọc được khóa xác thực. Giao dịch chưa được tạo.'); }
    }
    return selected;
  }
  async function reauthenticate(uid, password) {
    if (typeof password !== 'string' || !password.length || password.length > 128) error('invalid-argument', 'Vui lòng nhập lại mật khẩu đăng nhập.');
    const host = process.env.FIREBASE_AUTH_EMULATOR_HOST || '';
    const local = IS_DEMO && /^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(host);
    if (!local && !(HOSTED_SANDBOX && /^AIza[A-Za-z0-9_-]{30,50}$/.test(hostedAuthKey || ''))) error('failed-precondition', 'Chưa cấu hình xác thực lại an toàn.');
    const canonical = await auth.getUser(uid);
    if (canonical.disabled || !canonical.email) error('permission-denied', 'Không thể xác thực tài khoản này.');
    let response, body;
    try {
      const url = local ? 'http://' + host + '/identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=demo-key'
        : 'https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=' + hostedAuthKey;
      response = await fetch(url, {
        method: 'POST', redirect:'error', signal: AbortSignal.timeout(10000), headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: canonical.email, password, returnSecureToken: true })
      });
      body = await response.json();
    } catch (_) { error('unavailable', 'Chưa xác thực lại được mật khẩu. Vui lòng thử lại.'); }
    if (!response.ok || body.localId !== uid) error('permission-denied', 'Mật khẩu xác thực lại không đúng.');
    // ID/refresh tokens from this check are deliberately neither returned nor persisted.
    return canonical.email;
  }
  function resultSetup(uid, pending, email, encryption) {
    let secret;
    try { secret = core.decrypt(pending.encryptedSecret, encryption, 'setup:' + uid + ':' + pending.id); }
    catch (_) { error('failed-precondition', 'Không đọc được khóa thiết lập. Hủy yêu cầu và tạo lại.'); }
    return { id: pending.id, secret, otpauthUri: core.uri(secret, email), expiresAt: pending.expiresAt };
  }
  function failure(message, code = 'failed-precondition') { return { failure: [code, message] }; }
  const otpSecurity = wrap(async request => {
    const uid = actor(request), user = customer(await readUser(uid));
    return status(user, (await factorRef(uid).get()).data());
  });
  const beginOtpSetup = wrap(async request => {
    const uid = actor(request); demoOnly();
    const encryption = key(), id = setupId(request.data?.requestId);
    customer(await readUser(uid));
    if ((await factorRef(uid).get()).data()?.enabled) error('failed-precondition', 'Ứng dụng xác thực đã được bật. Không thể thay khóa bằng luồng thiết lập mới.');
    const email = await reauthenticate(uid, request.data?.password);
    const now = Date.now(), secret = core.base32(crypto.randomBytes(20));
    const pending = await db.runTransaction(async tx => {
      const ref = setupRef(uid, id), fref = factorRef(uid);
      const [profile, factor, previous] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(fref), tx.get(ref)]);
      customer(profile.data());
      if (factor.data()?.enabled) error('failed-precondition', 'Ứng dụng xác thực đã được bật.');
      if (previous.exists) {
        const existing = previous.data();
        if (existing.ownerId !== uid) error('permission-denied', 'Không có quyền dùng mã thiết lập này.');
        if (existing.status !== 'PENDING' || existing.expiresAt <= now || factor.data()?.pendingId !== id) error('failed-precondition', 'Yêu cầu thiết lập đã đóng hoặc hết hạn. Vui lòng tạo yêu cầu mới.');
        return existing;
      }
      const oldId = factor.data()?.pendingId;
      const old = oldId ? await tx.get(setupRef(uid, oldId)) : null;
      if (old?.exists && old.data().ownerId !== uid) error('failed-precondition', 'Trạng thái thiết lập chưa hợp lệ.');
      if (old?.exists && old.data().status === 'PENDING') tx.update(old.ref, { status: 'SUPERSEDED', encryptedSecret: FieldValue.delete() });
      const created = { id, ownerId: uid, status: 'PENDING', encryptedSecret: core.encrypt(secret, encryption, 'setup:' + uid + ':' + id), createdAt: now, expiresAt: now + PERIOD, attempts: 0 };
      tx.create(ref, created); tx.set(fref, { enabled: false, pendingId: id });
      tx.create(db.doc('auditLogs/otp_setup_' + fingerprint([uid, id])), { action: 'BEGIN_OTP_SETUP', actorId: uid, createdAt: now, setupId: id });
      return created;
    });
    return resultSetup(uid, pending, email, encryption);
  });
  const confirmOtpSetup = wrap(async request => {
    const uid = actor(request); demoOnly();
    const encryption = key(), id = setupId(request.data?.id), code = codeValue(request.data?.code), now = Date.now();
    const result = await db.runTransaction(async tx => {
      const ref = setupRef(uid, id), fref = factorRef(uid);
      const [profile, factor, pending] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(fref), tx.get(ref)]);
      customer(profile.data());
      if (!pending.exists || pending.data().ownerId !== uid) error('permission-denied', 'Không có quyền xác nhận thiết lập này.');
      const state = pending.data(), current = factor.data();
      if (state.status === 'ACTIVE' && current?.enabled && current.revision === id) {
        // Activation already committed. This authenticated status read must remain retryable
        // after a lost response, without trying to activate or replace a factor again.
        if (profile.data().otpPolicy !== 'TOTP_REQUIRED') tx.update(profile.ref, { otpPolicy: 'TOTP_REQUIRED' });
        return { method: 'TOTP', enabled: true };
      }
      if (current?.enabled || state.status !== 'PENDING' || current?.pendingId !== id) return failure('Yêu cầu thiết lập đã đóng hoặc bị thay thế.');
      if (state.expiresAt <= now) {
        tx.update(ref, { status: 'EXPIRED', encryptedSecret: FieldValue.delete() }); tx.set(fref, { enabled: false });
        return failure('Yêu cầu thiết lập đã hết hạn.', 'deadline-exceeded');
      }
      let secret;
      try { secret = core.decrypt(state.encryptedSecret, encryption, 'setup:' + uid + ':' + id); }
      catch (_) { return failure('Không đọc được khóa thiết lập. Hủy yêu cầu và tạo lại.'); }
      const matched = core.matchCounter(secret, code, now);
      if (matched === null) {
        const attempts = state.attempts + 1;
        tx.update(ref, { attempts, ...(attempts >= 5 ? { status: 'LOCKED', encryptedSecret: FieldValue.delete() } : {}) });
        if (attempts >= 5) tx.set(fref, { enabled: false });
        return failure(attempts >= 5 ? 'Mã sai 5 lần, thiết lập đã khóa. Vui lòng tạo yêu cầu mới.' : 'Mã xác thực không đúng.', 'permission-denied');
      }
      tx.set(fref, { enabled: true, revision: id, encryptedSecret: core.encrypt(secret, encryption, 'factor:' + uid + ':' + id), lastCounter: matched, failedAttempts: 0, failureWindowStart: now, lockedUntil: 0, activatedAt: now });
      // Sticky policy prevents a missing/corrupt factor record from restoring legacy demo OTP.
      tx.update(profile.ref, { otpPolicy: 'TOTP_REQUIRED' });
      tx.update(ref, { status: 'ACTIVE', encryptedSecret: FieldValue.delete(), activatedAt: now });
      tx.create(db.doc('auditLogs/otp_activate_' + fingerprint([uid, id])), { action: 'ACTIVATE_OTP', actorId: uid, setupId: id, createdAt: now });
      return { method: 'TOTP', enabled: true };
    });
    if (result.failure) error(...result.failure); return result;
  });
  const cancelOtpSetup = wrap(async request => {
    const uid = actor(request); demoOnly();
    const id = setupId(request.data?.id);
    return db.runTransaction(async tx => {
      const ref = setupRef(uid, id), fref = factorRef(uid);
      const [profile, factor, pending] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(fref), tx.get(ref)]);
      customer(profile.data());
      if (!pending.exists) {
        // A cancellation can reach Firestore before an in-flight password check finishes.
        // This tombstone prevents that delayed begin request from recreating the setup.
        const now = Date.now();
        tx.create(ref, { id, ownerId: uid, status: 'CANCELLED', createdAt: now });
        tx.create(db.doc('auditLogs/otp_cancel_' + fingerprint([uid, id])), { action: 'CANCEL_OTP_SETUP', actorId: uid, setupId: id, createdAt: now });
        return { cancelled: true, ...status(profile.data(), factor.data()) };
      }
      if (pending.data().ownerId !== uid) error('permission-denied', 'Không có quyền hủy thiết lập này.');
      if (pending.data().status === 'ACTIVE') {
        if (factor.data()?.enabled && factor.data()?.revision === id) return { cancelled: true, method: 'TOTP', enabled: true };
        error('failed-precondition', 'Yêu cầu thiết lập đã được thay thế.');
      }
      if (pending.data().status !== 'CANCELLED') {
        tx.update(ref, { status: 'CANCELLED', encryptedSecret: FieldValue.delete() });
        if (!factor.data()?.enabled && factor.data()?.pendingId === id) tx.set(fref, { enabled: false });
        tx.create(db.doc('auditLogs/otp_cancel_' + fingerprint([uid, id])), { action: 'CANCEL_OTP_SETUP', actorId: uid, setupId: id, createdAt: Date.now() });
      }
      return { cancelled: true, ...status(profile.data(), factor.data()) };
    });
  });
  function transferCheck(uid, user, factor, challenge, code, now) {
    const selected = method(user, factor);
    if (selected !== challenge.otpMethod) return failure('Phương thức xác thực đã thay đổi. Hủy yêu cầu và tạo giao dịch mới.');
    if (selected !== 'TOTP') return {};
    if (!factor?.enabled || factor.revision !== challenge.factorRevision) return failure('Khóa xác thực đã thay đổi. Vui lòng tạo giao dịch mới.');
    if (!Number.isSafeInteger(factor.lastCounter) || factor.lastCounter < 0) return failure('Trạng thái chống dùng lại mã xác thực chưa hợp lệ.');
    if (factor.lockedUntil > now) return failure('Ứng dụng xác thực tạm khóa do nhập sai nhiều lần. Vui lòng thử lại sau 5 phút.', 'resource-exhausted');
    const encryption = key(); let secret;
    try { secret = core.decrypt(factor.encryptedSecret, encryption, 'factor:' + uid + ':' + factor.revision); }
    catch (_) { return failure('Máy chủ không đọc được khóa xác thực. Giao dịch chưa được xác nhận.'); }
    const matched = core.matchCounter(secret, code, now, factor.lastCounter);
    if (matched === null) {
      // A used step is not counted as a wrong guess, but can never settle another challenge.
      if (core.matchCounter(secret, code, now) !== null) return failure('Mã này đã được dùng. Đợi mã mới trong ứng dụng xác thực.', 'permission-denied');
      const freshWindow = !Number.isSafeInteger(factor.failureWindowStart) || now - factor.failureWindowStart >= PERIOD;
      const attempts = (freshWindow ? 0 : factor.failedAttempts || 0) + 1;
      return { ...failure(attempts >= 5 ? 'Mã sai 5 lần, ứng dụng xác thực tạm khóa 5 phút.' : 'Mã xác thực không đúng.', 'permission-denied'), factorUpdate: { failedAttempts: attempts, failureWindowStart: freshWindow ? now : factor.failureWindowStart, lockedUntil: attempts >= 5 ? now + PERIOD : 0 }, wrong: true };
    }
    return { factorUpdate: { lastCounter: matched, failedAttempts: 0, failureWindowStart: now, lockedUntil: 0 } };
  }
  return { endpoints: { otpSecurity, beginOtpSetup, confirmOtpSetup, cancelOtpSetup }, factorRef, prepareTransfer, transferCheck };
};
