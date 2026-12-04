'use strict';
const { HttpsError } = require('firebase-functions/v2/https');
const { FieldPath } = require('firebase-admin/firestore');
const crypto = require('node:crypto');
const transactionInput = require('./transaction-input.cjs');

// Both runtimes use these exact business handlers. Runtime authorization is explicit,
// never enabled by spoofing Firebase's emulator environment on an Internet server.
module.exports = function createBankApp({ db, auth, PROJECT, IS_DEMO = false,
  HOSTED_SANDBOX = false, OTP_KEY, wrap, onRequest, imageStore, hostedAuthKey,
  providers = {} }) {
const exports = {};
const SANDBOX_ENABLED = IS_DEMO || HOSTED_SANDBOX;
const MAX_MONEY = 9_000_000_000_000_000;
const HIGH_VALUE = 10_000_000;
const REGION = 'us-central1';

function error(code, message) { throw new HttpsError(code, message); }
function actor(request) {
  if (!request.auth?.uid) error('unauthenticated', 'Vui lòng đăng nhập.');
  return request.auth.uid;
}
function requiredText(value, field, max = 160) {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > max) {
    error('invalid-argument', field + ' không hợp lệ.');
  }
  return value.trim();
}
function identifier(value, field) {
  const id = requiredText(value, field, 80);
  if (!/^[A-Za-z0-9_-]+$/.test(id)) error('invalid-argument', field + ' không hợp lệ.');
  return id;
}
function amountValue(value, allowStepup = false) {
  if (!Number.isSafeInteger(value) || value <= 0 || value > MAX_MONEY) {
    error('invalid-argument', 'Số tiền phải là số nguyên VND dương.');
  }
  if (value >= HIGH_VALUE && !allowStepup) error('failed-precondition', 'Từ 10 triệu VND cần phiên xác minh bổ sung riêng và TOTP trong môi trường thử.');
  return value;
}
function demoOnly() {
  if (!SANDBOX_ENABLED || !OTP_KEY) error('failed-precondition', 'Giao dịch đang khóa: chưa cấu hình eKYC và kênh OTP độc lập thực.');
}
function validCustomer(user) {
  if (!user || user.role !== 'CUSTOMER' || user.active !== true) error('permission-denied', 'Tài khoản khách hàng không hoạt động.');
  if (user.kycStatus !== 'REVIEWED_DEMO') error('failed-precondition', 'Chưa được duyệt hồ sơ thử nghiệm.');
}
function validateAccount(account, uid) {
  if (!account || account.ownerId !== uid || account.type !== 'CHECKING' || account.active !== true) {
    error('permission-denied', 'Tài khoản nguồn không hợp lệ.');
  }
}
function checkedBalance(balance, delta) {
  const result = balance + delta;
  if (!Number.isSafeInteger(balance) || balance < 0 || !Number.isSafeInteger(result) || result < 0 || result > MAX_MONEY) {
    error('failed-precondition', 'Số dư không đủ hoặc vượt giới hạn.');
  }
  return result;
}
function publicAccount(id, data) {
  return { id, ownerId: data.ownerId, number: data.number, type: data.type, label: data.label, balance: availableBalance(data),
    ...(data.interbankHeld?{ledgerBalance:data.balance,heldBalance:data.interbankHeld}:{}),
    annualRate: data.annualRate || 0, principal: data.principal || 0, termMonths: data.termMonths || 0 };
}
function otpHash(id, uid, code, binding) {
  return crypto.createHmac('sha256', OTP_KEY).update(JSON.stringify([id, uid, code, binding.sourceId, binding.targetId, binding.targetOwnerId, binding.targetNumber, binding.amount, binding.description, binding.sourceAccountNumber, binding.targetAccountNumber, binding.recipientName])).digest('hex');
}
function codeMatches(challenge, code) {
  const expected = Buffer.from(challenge.otpHash, 'hex');
  const actual = Buffer.from(otpHash(challenge.id, challenge.ownerId, code, challenge.binding), 'hex');
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}
function availableBalance(account) {
  const held=account.interbankHeld??0;
  if(!Number.isSafeInteger(held)||held<0)error('failed-precondition','Số tiền chờ đối soát không hợp lệ.');
  return checkedBalance(account.balance,-held);
}
async function readUser(uid) {
  const snap = await db.doc('users/' + uid).get();
  return activeUser(snap.data());
}
function activeUser(user) {
  if (!user || user.active !== true || !['CUSTOMER', 'OFFICER'].includes(user.role)) error('permission-denied', 'Hồ sơ không hoạt động.');
  return user;
}
function requireOfficer(user) {
  activeUser(user);
  if (user.role !== 'OFFICER') error('permission-denied', 'Chức năng dành cho nhân viên.');
}
function allowProfile(uid, acting, targetId, target) {
  activeUser(target);
  if (uid !== targetId && (acting.role !== 'OFFICER' || target.role !== 'CUSTOMER')) error('permission-denied', 'Không có quyền truy cập khách hàng.');
}
function publicProfile(id, user) {
  return { id, name: user.name, email: user.email, phone: user.phone, role: user.role, kycStatus: user.kycStatus, imageRevision: user.imageRevision || '' };
}
function contact(data) {
  const name = requiredText(data?.name, 'Họ tên', 80);
  if (name.length < 2) error('invalid-argument', 'Họ tên cần 2–80 ký tự.');
  const phone = requiredText(data?.phone, 'Số điện thoại', 20).replace(/ /g, '');
  if (!/^(0\d{9}|\+84\d{9})$/.test(phone)) error('invalid-argument', 'Số điện thoại không hợp lệ.');
  const email = requiredText(data?.email, 'Email', 160).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) error('invalid-argument', 'Email không hợp lệ.');
  return { name, phone, email };
}
function passwordValue(password) {
  if (typeof password !== 'string' || password.length < 10 || password.length > 128 || !/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/\d/.test(password) || !/[^A-Za-z0-9]/.test(password)) {
    error('invalid-argument', 'Mật khẩu cần 10–128 ký tự gồm chữ hoa, thường, số và ký tự đặc biệt.');
  }
  return password;
}
function fingerprint(value) { return crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex'); }
function authFailure(e) {
  if (e.code === 'auth/email-already-exists') error('already-exists', 'Email đã được sử dụng.');
  if (e.code === 'auth/invalid-email' || e.code === 'auth/invalid-password') error('invalid-argument', 'Thông tin đăng nhập không hợp lệ.');
  error('unavailable', 'Chưa thể đồng bộ thông tin đăng nhập. Vui lòng thử lại.');
}
function savingsRate(data) {
  const rate = data?.annualRate ?? 0.055;
  if (typeof rate !== 'number' || !Number.isFinite(rate) || rate < 0 || rate > 1) error('failed-precondition', 'Chính sách lãi suất không hợp lệ.');
  return rate;
}
const otp = require('./totp.cjs')({ db, auth, IS_DEMO, HOSTED_SANDBOX, hostedAuthKey, wrap, error, actor, demoOnly, activeUser, readUser, fingerprint });
Object.assign(exports, otp.endpoints);
const utilities = require('./utility-catalog.cjs').createCatalog({ db, error });
exports.lookupUtility = wrap(async request => {
  const uid = actor(request); demoOnly();
  const user = await readUser(uid);
  if (user.role !== 'CUSTOMER') error('permission-denied', 'Tra cứu tiện ích dành cho khách hàng.');
  // Existing customer databases receive only missing sample records; balances/history are untouched.
  await utilities.ensure(uid, user);
  return utilities.lookup(uid, request.data?.type, request.data?.target);
});
const kyc=require('./kyc.cjs')({db,PROJECT,IS_DEMO,imageStore,wrap,error,actor,identifier,demoOnly,readUser,activeUser,requireOfficer,allowProfile,publicProfile,fingerprint});
Object.assign(exports,kyc.endpoints);
const stepup=require('./stepup.cjs')({db,wrap,error,actor,demoOnly,readUser,validCustomer,validateAccount,
  amountValue,identifier,requiredText,checkedBalance,availableBalance,fingerprint,otp,
  ...(providers.didit ? {clientFactory:providers.didit} : {}),
  faceClient:require('./local-face-client.cjs').createClient(),readKycImage:kyc.readImage});
Object.assign(exports,stepup.endpoints);
Object.assign(exports, require('./payments.cjs')({ db, wrap, error, actor, demoOnly, identifier, requiredText,
  amountValue, validCustomer, validateAccount, checkedBalance, availableBalance, fingerprint, otp, OTP_KEY, stepup, utilities }));
Object.assign(exports,require('./interbank.cjs')({db,wrap,error,actor,demoOnly,identifier,requiredText,amountValue,
  validCustomer,validateAccount,checkedBalance,availableBalance,fingerprint,otp,OTP_KEY,stepup}));
Object.assign(exports, require('./didit.cjs')({ db, wrap, error, actor, demoOnly, activeUser, readUser, ...(providers.didit ? {clientFactory:providers.didit} : {}) }));
Object.assign(exports, require('./assistant.cjs')({ db, wrap, error, actor, demoOnly, activeUser, readUser, ...(providers.assistant ? {clientFactory:providers.assistant} : {}) }));
Object.assign(exports, require('./gateway.cjs')({db,wrap,error,actor,demoOnly,readUser,validCustomer,validateAccount,
  amountValue,checkedBalance,fingerprint,otp,OTP_KEY,
  ...(providers.vnpay ? {clientFactory:providers.vnpay,returnTargets:['online']} : {})}));
const receiveVnpayNotification=require('./vnpay-notifications.cjs')({db,...(providers.vnpay ? {clientFactory:providers.vnpay} : {})});
exports.vnpayIpn=onRequest({region:REGION,cors:false,maxInstances:3},async(request,response)=>{
  response.set('Cache-Control','no-store').set('X-Content-Type-Options','nosniff');
  if(!SANDBOX_ENABLED){response.status(404).end();return;}
  if(request.method!=='GET'){response.status(405).end();return;}
  if(typeof request.originalUrl!=='string'||request.originalUrl.length>8192){response.status(413).end();return;}
  const input=Object.create(null),query=new URL(request.originalUrl,'http://localhost').searchParams;
  for(const [key,value] of query) {
    if(Object.hasOwn(input,key)){response.json({RspCode:'97',Message:'Duplicate parameter'});return;}
    input[key]=value;
  }
  response.json(await receiveVnpayNotification(input));
});
exports.vnpayReturn=onRequest({region:REGION,cors:false,maxInstances:3},(request,response)=>{
  // Never trust the redirect (including its query string) as a settlement signal.
  if(!SANDBOX_ENABLED){response.status(404).end();return;}
  response.set('Cache-Control','no-store').set('Content-Security-Policy',"default-src 'none'")
    .type('text/plain; charset=utf-8').send('Quay lại Digital Bank và chọn Kiểm tra kết quả VNPAY. Trang này không cập nhật số dư; backend sẽ đối soát trực tiếp với VNPAY Sandbox.');
});

exports.profile = wrap(async request => {
  const uid = actor(request);
  const acting = await readUser(uid);
  const targetId = request.data?.userId == null ? uid : identifier(request.data.userId, 'Khách hàng');
  const user = targetId === uid ? acting : await readUser(targetId);
  allowProfile(uid, acting, targetId, user);
  return publicProfile(targetId, user);
});
exports.accounts = wrap(async request => {
  const uid = actor(request);
  const acting = await readUser(uid);
  const targetId = request.data?.customerId == null ? uid : identifier(request.data.customerId, 'Khách hàng');
  const user = targetId === uid ? acting : await readUser(targetId);
  allowProfile(uid, acting, targetId, user);
  const snapshot = await db.collection('accounts').where('ownerId', '==', targetId).get();
  return { accounts: snapshot.docs.map(doc => publicAccount(doc.id, doc.data())).sort((a, b) => a.number.localeCompare(b.number)) };
});
exports.history = wrap(async request => {
  const uid = actor(request);
  const acting = await readUser(uid);
  const id = identifier(request.data?.accountId, 'Tài khoản');
  const account = await db.doc('accounts/' + id).get();
  if (!account.exists) error('permission-denied', 'Không có quyền xem lịch sử.');
  const ownerId = identifier(account.data().ownerId, 'Khách hàng');
  const owner = ownerId === uid ? acting : await readUser(ownerId);
  allowProfile(uid, acting, ownerId, owner);
  let query = account.ref.collection('entries').orderBy('createdAt', 'desc').orderBy(FieldPath.documentId(), 'desc');
  const cursor = request.data?.cursor;
  if (cursor != null && cursor !== '') {
    let decoded;
    try {
      if (typeof cursor !== 'string' || cursor.length > 1024 || !/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error();
      decoded = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
      if (decoded.accountId !== id || !Number.isSafeInteger(decoded.createdAt) || decoded.createdAt < 0 ||
          typeof decoded.entryId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(decoded.entryId)) throw new Error();
    } catch (_) { error('invalid-argument', 'Mốc lịch sử không hợp lệ. Làm mới danh sách để thử lại.'); }
    query = query.startAfter(decoded.createdAt, decoded.entryId);
  }
  const snapshot = await query.limit(101).get();
  const page = snapshot.docs.slice(0, 100), last = page[page.length - 1];
  const nextCursor = snapshot.size > 100 ? Buffer.from(JSON.stringify({
    accountId: id, createdAt: last.data().createdAt, entryId: last.id
  })).toString('base64url') : '';
  return { entries: page.map(doc => ({ ...doc.data(), id: doc.id })), nextCursor };
});
exports.customers = wrap(async request => {
  requireOfficer(await readUser(actor(request)));
  const snapshot = await db.collection('users').where('role', '==', 'CUSTOMER').where('active', '==', true).get();
  return { customers: snapshot.docs.map(doc => publicProfile(doc.id, doc.data())).sort((a, b) => a.name.localeCompare(b.name, 'vi')) };
});
exports.createCustomer = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const requestId = identifier(request.data?.requestId, 'Mã yêu cầu');
  const details = contact(request.data);
  const password = passwordValue(request.data?.password);
  // Public data only: neither passwords nor password-derived hashes enter Firestore/audit.
  const key = fingerprint([uid, requestId]);
  const customerId = 'customer_' + key.slice(0, 48);
  const ref = db.doc('customerCreations/' + key);
  const sequenceRef = db.doc('settings/accountSequence');
  const payload = fingerprint(details);
  let reserved = await db.runTransaction(async tx => {
    const [acting, previous, sequence] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(ref), tx.get(sequenceRef)]);
    requireOfficer(acting.data());
    if (previous.exists) {
      if (previous.data().payload !== payload) error('already-exists', 'Mã yêu cầu đã được dùng cho thông tin khác.');
      return previous.data();
    }
    const first = sequence.data()?.nextNumber ?? 100100000100;
    if (!Number.isSafeInteger(first) || first < 100000000000 || first + 1 > 999999999999) error('resource-exhausted', 'Không thể cấp số tài khoản.');
    const numbers = [String(first), String(first + 1)];
    const slots = await Promise.all(numbers.map(number => tx.get(db.doc('accountNumbers/' + number))));
    if (slots.some(slot => slot.exists)) error('failed-precondition', 'Dãy số tài khoản cần được kiểm tra.');
    const reservation = { actorId: uid, customerId, payload, ...details, numbers, status: 'RESERVED', createdAt: Date.now() };
    tx.create(ref, reservation);
    tx.set(sequenceRef, { nextNumber: first + 2 });
    numbers.forEach((number, index) => tx.create(db.doc('accountNumbers/' + number), { accountId: customerId + (index === 0 ? '_checking' : '_savings'), reservationId: key }));
    return reservation;
  });
  if (reserved.status !== 'COMPLETED') {
    let authUser;
    try {
      authUser = await auth.getUser(customerId);
    } catch (e) {
      if (e.code !== 'auth/user-not-found') authFailure(e);
      try { authUser = await auth.createUser({ uid: customerId, email: details.email, displayName: details.name, password, disabled: true }); }
      catch (creationError) {
        // Simultaneous retries can race between lookup and creation. Accept only this reserved UID;
        // an email collision belonging to another Auth user remains an explicit conflict.
        if (!['auth/uid-already-exists', 'auth/email-already-exists'].includes(creationError.code)) authFailure(creationError);
        try { authUser = await auth.getUser(customerId); }
        catch (_) { authFailure(creationError); }
      }
    }
    if (authUser.email?.toLowerCase() !== details.email) error('failed-precondition', 'Thông tin tạo tài khoản đang cần đồng bộ.');
    await db.runTransaction(async tx => {
      const [acting, operation, profile, policy] = await Promise.all([
        tx.get(db.doc('users/' + uid)), tx.get(ref), tx.get(db.doc('users/' + customerId)), tx.get(db.doc('settings/savings'))
      ]);
      requireOfficer(acting.data());
      if (operation.data().status !== 'RESERVED') return;
      if (profile.exists) error('already-exists', 'Hồ sơ đã tồn tại ngoài yêu cầu này.');
      const now = Date.now();
      // Keep the profile inaccessible until Auth has also been enabled and completion commits.
      const user = { ...details, role: 'CUSTOMER', active: false, kycStatus: 'NOT_SUBMITTED', otpPolicy: 'TOTP_REQUIRED', createdAt: now };
      const accounts = [
        { ownerId: customerId, number: reserved.numbers[0], type: 'CHECKING', label: 'Tài khoản thanh toán', balance: 0, active: true },
        { ownerId: customerId, number: reserved.numbers[1], type: 'SAVINGS', label: 'Tiết kiệm kỳ hạn 12 tháng', balance: 0, annualRate: savingsRate(policy.data()), termMonths: 12, active: true }
      ];
      tx.create(db.doc('users/' + customerId), user);
      accounts.forEach((account, index) => tx.create(db.doc('accounts/' + customerId + (index === 0 ? '_checking' : '_savings')), account));
      tx.update(ref, { status: 'PROFILE_READY' });
    });
    try { await auth.updateUser(customerId, { disabled: false }); }
    catch (e) { authFailure(e); }
    await db.runTransaction(async tx => {
      const [acting, operation, profile] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(ref), tx.get(db.doc('users/' + customerId))]);
      requireOfficer(acting.data());
      if (operation.data().status === 'COMPLETED') return;
      if (operation.data().status !== 'PROFILE_READY' || !profile.exists) error('failed-precondition', 'Hồ sơ chưa sẵn sàng. Vui lòng thử lại.');
      const completedAt = Date.now();
      tx.update(profile.ref, { active: true });
      tx.update(ref, { status: 'COMPLETED', completedAt });
      tx.create(db.doc('auditLogs/create_' + key), { action: 'CREATE_CUSTOMER', actorId: uid, customerId, createdAt: completedAt, fields: ['name', 'phone', 'email'], requestId });
    });
  }
  const profile = await db.doc('users/' + customerId).get();
  await utilities.ensure(customerId, profile.data());
  const accounts = await db.collection('accounts').where('ownerId', '==', customerId).get();
  return { customer: publicProfile(customerId, profile.data()), accounts: accounts.docs.map(doc => publicAccount(doc.id, doc.data())).sort((a, b) => a.number.localeCompare(b.number)) };
});
exports.updateProfile = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const targetId = request.data?.userId == null ? uid : identifier(request.data.userId, 'Khách hàng');
  const details = contact(request.data);
  const lockRef = db.doc('profileLocks/' + targetId);
  const token = crypto.randomUUID();
  const auditRef = db.doc('auditLogs/profile_' + token);
  const previous = await db.runTransaction(async tx => {
    const [acting, target, lock] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(db.doc('users/' + targetId)), tx.get(lockRef)]);
    const user = activeUser(acting.data());
    const existing = activeUser(target.data());
    allowProfile(uid, user, targetId, existing);
    if (user.role !== 'OFFICER' && existing.name !== details.name) error('permission-denied', 'Thông tin định danh cần được nhân viên cập nhật.');
    if (lock.exists && lock.data().expiresAt > Date.now()) error('aborted', 'Hồ sơ đang được đồng bộ. Vui lòng thử lại sau.');
    // A two-minute lease outlives the callable timeout. An expired lease can recover a crashed Auth/Firestore sync.
    tx.set(lockRef, { token, actorId: uid, expiresAt: Date.now() + 120000 });
    return existing;
  });
  try {
    await auth.updateUser(targetId, { email: details.email, displayName: details.name });
    return await db.runTransaction(async tx => {
      const [acting, target, lock] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(db.doc('users/' + targetId)), tx.get(lockRef)]);
      const user = activeUser(acting.data());
      const existing = activeUser(target.data());
      allowProfile(uid, user, targetId, existing);
      if (!lock.exists || lock.data().token !== token) error('aborted', 'Hồ sơ đã có yêu cầu cập nhật khác.');
      if (user.role !== 'OFFICER' && existing.name !== details.name) error('permission-denied', 'Thông tin định danh cần được nhân viên cập nhật.');
      tx.update(target.ref, details);
      tx.create(auditRef, { action: 'UPDATE_PROFILE', actorId: uid, customerId: targetId, fields: Object.keys(details).filter(field => details[field] !== existing[field]), createdAt: Date.now() });
      tx.delete(lockRef);
      return { customer: publicProfile(targetId, { ...existing, ...details }) };
    });
  } catch (e) {
    // Either Auth or Firestore may commit before a network timeout. Resolve both durable states;
    // a rejected promise alone is not evidence that an Auth update had no effect.
    let state;
    try {
      state = await db.runTransaction(async tx => {
        const [committed, lock, profile] = await Promise.all([tx.get(auditRef), tx.get(lockRef), tx.get(db.doc('users/' + targetId))]);
        if (committed.exists) return { committed: profile.data() };
        if (!lock.exists || lock.data().token !== token || lock.data().expiresAt <= Date.now()) error('aborted', 'Yêu cầu đồng bộ đã thay đổi.');
        const current = profile.data();
        if (!current || ['name', 'phone', 'email'].some(field => current[field] !== previous[field])) error('aborted', 'Hồ sơ đã được cập nhật bởi yêu cầu khác.');
        // Renew our lease before touching Auth again. A stale invocation cannot compensate a newer update.
        tx.update(lockRef, { expiresAt: Date.now() + 120000 });
        return { committed: null };
      });
    } catch (_) { error('unavailable', 'Đang đồng bộ hồ sơ. Vui lòng thử lại sau hai phút.'); }
    if (state.committed) return { customer: publicProfile(targetId, state.committed) };
    let canonical;
    try { canonical = await auth.getUser(targetId); }
    catch (_) { error('unavailable', 'Chưa xác định được trạng thái đăng nhập. Vui lòng thử lại sau hai phút.'); }
    if (canonical.email?.toLowerCase() !== previous.email || canonical.displayName !== previous.name) {
      try { await auth.updateUser(targetId, { email: previous.email, displayName: previous.name }); }
      catch (_) {
        // The compensating write can itself time out after committing. Keep the lease unless verified.
        try { canonical = await auth.getUser(targetId); }
        catch (_) { error('unavailable', 'Chưa hoàn tất đồng bộ hồ sơ. Vui lòng thử lại sau hai phút.'); }
        if (canonical.email?.toLowerCase() !== previous.email || canonical.displayName !== previous.name) error('unavailable', 'Chưa hoàn tất đồng bộ hồ sơ. Vui lòng thử lại sau hai phút.');
      }
    }
    await db.runTransaction(async tx => {
      const lock = await tx.get(lockRef);
      if (lock.exists && lock.data().token === token) tx.delete(lockRef);
    });
    if (e instanceof HttpsError) throw e;
    authFailure(e);
  }
});
exports.updateSavingsRate = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const annualRate = request.data?.annualRate;
  if (typeof annualRate !== 'number' || !Number.isFinite(annualRate) || annualRate < 0 || annualRate > 1) error('invalid-argument', 'Lãi suất phải từ 0 đến 100%/năm.');
  return db.runTransaction(async tx => {
    const [acting, accounts] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(db.collection('accounts').where('type', '==', 'SAVINGS'))]);
    requireOfficer(acting.data());
    // Keep the operation atomic; never silently update only a subset beyond Firestore's write limit.
    if (accounts.size > 450) error('resource-exhausted', 'Quá nhiều tài khoản cho một lần cập nhật nguyên tử.');
    const effectiveAt = Date.now();
    accounts.docs.forEach(doc => tx.update(doc.ref, { annualRate }));
    tx.set(db.doc('settings/savings'), { annualRate, effectiveAt, updatedBy: uid });
    tx.create(db.collection('auditLogs').doc(), { action: 'UPDATE_SAVINGS_RATE', actorId: uid, annualRate, updatedCount: accounts.size, createdAt: effectiveAt });
    return { annualRate, updatedCount: accounts.size, effectiveAt };
  });
});
exports.beginTransfer = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const normalized=transactionInput.transferInput(request.data,{error,amountValue,identifier,requiredText},typeof request.data?.stepUpId==='string');
  const {sourceId,amount,description}=normalized,targetNumber=normalized.target;
  const stepUpId=amount>=HIGH_VALUE?request.data?.stepUpId:null;
  const challengeRef = db.collection('challenges').doc();
  const id = challengeRef.id;
  const code = String(crypto.randomInt(100000, 1000000));
  const now = Date.now();
  const expiresAt = now + 180000;
  return db.runTransaction(async tx => {
    const [userSnap, sourceSnap, targetNumberSnap, factor] = await Promise.all([
      tx.get(db.doc('users/' + uid)),
      tx.get(db.doc('accounts/' + sourceId)),
      tx.get(db.doc('accountNumbers/' + targetNumber)),
      tx.get(otp.factorRef(uid))
    ]);
    validCustomer(userSnap.data());
    const source = sourceSnap.data();
    validateAccount(source, uid);
    checkedBalance(availableBalance(source), -amount);
    const selectedOtp = otp.prepareTransfer(uid, userSnap.data(), factor.data());
    if (selectedOtp === 'SETUP_REQUIRED') error('failed-precondition', 'Vui lòng bật ứng dụng xác thực trong hồ sơ trước khi chuyển tiền.');
    if (!targetNumberSnap.exists) error('not-found', 'Chỉ hỗ trợ chuyển nội bộ tới tài khoản đã có.');
    const targetId = targetNumberSnap.data().accountId;
    if (targetId === sourceId) error('invalid-argument', 'Tài khoản nhận phải khác tài khoản nguồn.');
    const targetSnap = await tx.get(db.doc('accounts/' + targetId));
    const target = targetSnap.data();
    if (!target || target.type !== 'CHECKING' || !target.active) error('failed-precondition', 'Tài khoản nhận không hoạt động.');
    checkedBalance(target.balance, amount);
    const targetUser = (await tx.get(db.doc('users/' + target.ownerId))).data();
    if (!targetUser || !targetUser.active || targetUser.role !== 'CUSTOMER') error('failed-precondition', 'Người nhận không hoạt động.');
    const summary = { sourceAccountNumber: source.number, targetAccountNumber: targetNumber, recipientName: targetUser.name, description };
    const binding = { sourceId, targetId, targetOwnerId: target.ownerId, targetNumber, amount, description, ...summary };
    let expiry=expiresAt,proof=null;
    if(amount>=HIGH_VALUE) {
      const reserved=await stepup.reserve(tx,{uid,id:stepUpId,binding:normalized,user:userSnap.data(),source,factor:factor.data(),challengeId:id});
      proof=reserved;
      if(reserved.previous) {
        const previous=reserved.previous.data(),b=previous.binding;
        return {id:previous.id,amount:b.amount,expiresAt:previous.expiresAt,requiresFace:false,stepUpVerified:true,stepUpEnvironment:'sandbox',verificationLevel:previous.verificationLevel,faceCompared:previous.faceCompared===true,identityVerified:false,
          otpMethod:'TOTP',sourceAccountNumber:b.sourceAccountNumber,targetAccountNumber:b.targetNumber,recipientName:b.recipientName,description:b.description};
      }
      expiry=Math.min(expiry,reserved.state.expiresAt);
    }
    tx.create(challengeRef, {
      id, ownerId: uid, binding, otpMethod: selectedOtp,
      ...(selectedOtp === 'TOTP' ? { factorRevision: factor.data().revision } : { otpHash: otpHash(id, uid, code, binding) }), attempts: 0,
      status: 'PENDING', createdAt: now, expiresAt:expiry,...(stepUpId?{stepUpId,simulation:true,...stepup.verification(proof)}:{})
    });
    // Development mailbox is never readable through client rules or callable APIs.
    if (selectedOtp === 'DEVELOPMENT') tx.create(db.doc('developmentMailboxes/' + uid + '/messages/' + id), {
      challengeId: id, code, amount, targetAccountNumber: targetNumber, expiresAt:expiry, createdAt: now,
      warning: 'EMULATOR ONLY. Not an independent second factor.'
    });
    return {id,amount,expiresAt:expiry,requiresFace:false,otpMethod:selectedOtp,...summary,
      ...(stepUpId?{stepUpVerified:true,stepUpEnvironment:'sandbox',...stepup.verification(proof)}:{})};
  });
});
exports.confirmTransfer = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const id = identifier(request.data?.challengeId, 'Mã giao dịch');
  const code = requiredText(request.data?.code, 'OTP', 6);
  if (!/^\d{6}$/.test(code)) error('invalid-argument', 'OTP cần đúng 6 chữ số.');
  const challengeRef = db.doc('challenges/' + id);
  const result = await db.runTransaction(async tx => {
    const challengeSnap = await tx.get(challengeRef);
    if (!challengeSnap.exists || challengeSnap.data().ownerId !== uid) error('permission-denied', 'Không có quyền xác nhận giao dịch.');
    const challenge = challengeSnap.data();
    if (challenge.kind === 'PAYMENT') error('failed-precondition', 'Dùng luồng xác nhận nghiệp vụ thử cho yêu cầu này.');
    const match = challenge.otpMethod === 'TOTP'
      ? typeof challenge.confirmationHash === 'string' && codeMatches({ ...challenge, otpHash: challenge.confirmationHash }, code)
      : codeMatches(challenge, code);
    if (challenge.status === 'COMPLETED') {
      if (!match) return { failure: ['permission-denied', 'OTP không đúng.'] };
      const receipt = await tx.get(db.doc('receipts/' + id));
      if (!receipt.exists) error('internal', 'Thiếu biên nhận giao dịch.');
      return { receipt: receipt.data() };
    }
    if (challenge.status !== 'PENDING') return { failure: ['failed-precondition', 'Giao dịch đã đóng hoặc bị khóa.'] };
    if (Date.now() >= challenge.expiresAt) {
      tx.update(challengeRef, { status: 'EXPIRED' });
      return { failure: ['deadline-exceeded', 'OTP đã hết hạn.'] };
    }
    const b = challenge.binding;
    const [userSnap, sourceSnap, targetSnap, factor] = await Promise.all([
      tx.get(db.doc('users/' + uid)), tx.get(db.doc('accounts/' + b.sourceId)), tx.get(db.doc('accounts/' + b.targetId)), tx.get(otp.factorRef(uid))
    ]);
    validCustomer(userSnap.data());
    amountValue(b.amount,typeof challenge.stepUpId==='string');
    const proof=b.amount>=HIGH_VALUE?await stepup.check(tx,{uid,id:challenge.stepUpId,binding:transactionInput.canonical(b),
      user:userSnap.data(),source:sourceSnap.data(),factor:factor.data(),challengeId:id}):null;
    const validation = otp.transferCheck(uid, userSnap.data(), factor.data(), { ...challenge, otpMethod: challenge.otpMethod || 'DEVELOPMENT' }, code, Date.now());
    if (validation.failure) {
      if (validation.factorUpdate) tx.update(factor.ref, validation.factorUpdate);
      if (validation.wrong) {
        const attempts = challenge.attempts + 1;
        tx.update(challengeRef, { attempts, status: attempts >= 5 ? 'LOCKED' : 'PENDING' });
      }
      return { failure: validation.failure };
    }
    if (challenge.otpMethod !== 'TOTP' && !match) {
      const attempts = challenge.attempts + 1;
      tx.update(challengeRef, { attempts, status: attempts >= 5 ? 'LOCKED' : 'PENDING' });
      return { failure: ['permission-denied', attempts >= 5 ? 'OTP sai 5 lần, giao dịch đã khóa.' : 'OTP không đúng.'] };
    }
    const source = sourceSnap.data();
    const target = targetSnap.data();
    validateAccount(source, uid);
    if (!target || !target.active || target.type !== 'CHECKING' || target.number !== b.targetNumber || target.ownerId !== b.targetOwnerId) error('failed-precondition', 'Tài khoản nhận đã thay đổi.');
    const targetUser = (await tx.get(db.doc('users/' + target.ownerId))).data();
    if (!targetUser || !targetUser.active || targetUser.role !== 'CUSTOMER') error('failed-precondition', 'Người nhận không hoạt động.');
    checkedBalance(availableBalance(source),-b.amount);
    const sourceBalance = checkedBalance(source.balance, -b.amount);
    const targetBalance = checkedBalance(target.balance, b.amount);
    const now = Date.now();
    const receipt = { id, description: b.description, amount: b.amount, createdAt: now,
      ...(proof?{simulation:true,...stepup.verification(proof)}: {}) };
    stepup.consume(tx,proof,id);
    if (validation.factorUpdate) tx.update(factor.ref, validation.factorUpdate);
    tx.update(sourceSnap.ref, { balance: sourceBalance });
    tx.update(targetSnap.ref, { balance: targetBalance });
    tx.create(db.doc('receipts/' + id), receipt);
    tx.create(sourceSnap.ref.collection('entries').doc(id), {
      accountId: b.sourceId, type: 'TRANSFER', target: b.targetNumber, description: b.description,
      amount: b.amount, incoming: false, createdAt: now,
      ...(proof?{simulation:true,...stepup.verification(proof)}:{})
    });
    tx.create(targetSnap.ref.collection('entries').doc(id), {
      accountId: b.targetId, type: 'TRANSFER', target: source.number, description: b.description,
      amount: b.amount, incoming: true, createdAt: now,
      ...(proof?{simulation:true,...stepup.verification(proof)}:{})
    });
    tx.update(challengeRef, { status: 'COMPLETED', completedAt: now, receiptId: id,
      ...(challenge.otpMethod === 'TOTP' ? { confirmationHash: otpHash(id, uid, code, b) } : {}) });
    return { receipt };
  });
  // Throw after commit so attempt and expiry updates are not rolled back.
  if (result.failure) error(...result.failure);
  return result.receipt;
});
exports.cancelTransfer = wrap(async request => {
  const uid = actor(request);
  demoOnly();
  const id = identifier(request.data?.challengeId, 'Mã giao dịch');
  const result = await db.runTransaction(async tx => {
    const ref = db.doc('challenges/' + id);
    const snap = await tx.get(ref);
    if (!snap.exists || snap.data().ownerId !== uid) error('permission-denied', 'Không có quyền hủy giao dịch.');
    if (snap.data().status === 'COMPLETED') return { failure: ['failed-precondition', snap.data().kind==='INTERBANK'?
      'Đã xác thực gửi cổng Mock. Xem danh sách chuyển liên ngân hàng để đối soát; không thể hủy OTP này.':'Giao dịch đã hoàn tất.'] };
    await stepup.release(tx,uid,{...snap.data(),id:snap.id});
    if (snap.data().status === 'PENDING') tx.update(ref, { status: 'CANCELLED' });
    return { cancelled: true };
  });
  if (result.failure) error(...result.failure);
  return result;
});

return Object.freeze(exports);
};
