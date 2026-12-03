'use strict';
const { getStorage } = require('firebase-admin/storage');
const crypto = require('node:crypto');
const MAX_BYTES = 120 * 1024;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

module.exports = function kycEndpoints({ db, PROJECT, IS_DEMO, wrap, error, actor, identifier, demoOnly, readUser, activeUser, requireOfficer, allowProfile, publicProfile, fingerprint, imageStore }) {
  function revision(value, empty = false) {
    if (empty && value === '') return '';
    if (typeof value !== 'string' || !UUID.test(value)) error('invalid-argument', 'Phiên bản ảnh hồ sơ không hợp lệ.');
    return value.toLowerCase();
  }
  function bucket() {
    // Explicit runtime dependency only; never switch persisted photos from an environment flag.
    if (imageStore) return imageStore;
    if (!IS_DEMO || !/^(127\.0\.0\.1|localhost|\[::1\]):\d+$/.test(process.env.FIREBASE_STORAGE_EMULATOR_HOST || '')) {
      error('failed-precondition', 'Ảnh hồ sơ chỉ được lưu trong Storage Emulator nội bộ.');
    }
    return getStorage().bucket(PROJECT + '.appspot.com');
  }
  function imagePath(uid, rev) { return 'privateKyc/' + uid + '/' + rev + '.jpg'; }
  function operationRef(uid, rev) { return db.doc('kycSubmissions/' + fingerprint([uid, rev])); }
  function digest(bytes) { return crypto.createHash('sha256').update(bytes).digest('hex'); }
  async function normalize(encoded) {
    if (typeof encoded !== 'string' || !encoded.length || encoded.length % 4 !== 0 || encoded.length > Math.ceil(MAX_BYTES / 3) * 4 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
      error('invalid-argument', 'Ảnh JPEG cần nhỏ hơn hoặc bằng 120 KiB.');
    }
    const raw = Buffer.from(encoded, 'base64');
    if (!raw.length || raw.length > MAX_BYTES || raw.toString('base64') !== encoded || raw[0] !== 0xff || raw[1] !== 0xd8 || raw[2] !== 0xff) error('invalid-argument', 'Vui lòng chọn ảnh JPEG hợp lệ.');
    try {
      // Load the native image engine only in photo submissions; other callable workers stay light.
      const sharp = require('sharp');
      const options = { failOn: 'warning', limitInputPixels: 16_000_000, autoOrient: true };
      const metadata = await sharp(raw, options).metadata();
      if (metadata.format !== 'jpeg') error('invalid-argument', 'Vui lòng chọn ảnh JPEG hợp lệ.');
      for (const quality of [82, 70, 58, 45]) {
        // Decode and re-encode; sharp removes EXIF/GPS/ICC/XMP metadata by default.
        const normalized = await sharp(raw, options).resize({ width: 800, height: 800, fit: 'inside', withoutEnlargement: true }).jpeg({ quality }).toBuffer();
        if (normalized.length <= MAX_BYTES) return { normalized, payloadDigest: digest(raw) };
      }
    } catch (_) { error('invalid-argument', 'Không thể giải mã ảnh JPEG. Vui lòng chọn ảnh khác.'); }
    error('invalid-argument', 'Ảnh sau xử lý vượt giới hạn 120 KiB.');
  }
  async function storeImmutable(path, bytes, hash) {
    const file = bucket().file(path);
    try {
      await file.save(bytes, { resumable: false, validation: false, preconditionOpts: { ifGenerationMatch: 0 }, metadata: { contentType: 'image/jpeg', cacheControl: 'private, no-store', metadata: { sha256: hash } } });
    } catch (e) {
      // Resolve an upload timeout or a concurrent same-request create using the immutable digest.
      try {
        const [metadata] = await file.getMetadata();
        if (metadata.metadata?.sha256 === hash && Number(metadata.size) === bytes.length) return;
      } catch (_) { /* Keep RESERVED state so the same request can recover. */ }
      error('unavailable', 'Chưa lưu được ảnh hồ sơ. Vui lòng thử lại cùng yêu cầu.');
    }
  }
  async function readImage(userId, profile) {
    const rev = revision(profile.imageRevision);
    const path = imagePath(userId, rev);
    if (profile.imagePath !== path || typeof profile.imageDigest !== 'string') error('failed-precondition', 'Ảnh hồ sơ chưa sẵn sàng.');
    const file = bucket().file(path);
    let metadata;
    try { [metadata] = await file.getMetadata(); }
    catch (_) { error('not-found', 'Không tìm thấy ảnh hồ sơ. Vui lòng gửi lại ảnh.'); }
    if (Number(metadata.size) <= 0 || Number(metadata.size) > MAX_BYTES || metadata.contentType !== 'image/jpeg') error('failed-precondition', 'Ảnh hồ sơ vượt giới hạn.');
    const bytes = await new Promise((resolve, reject) => {
      const chunks = []; let length = 0;
      const stream = file.createReadStream({ validation: false, start: 0, end: MAX_BYTES });
      stream.on('data', chunk => { length += chunk.length; if (length > MAX_BYTES) stream.destroy(new Error('Image exceeds limit')); else chunks.push(chunk); });
      stream.on('error', () => reject(new Error('Image unavailable')));
      stream.on('end', () => resolve(Buffer.concat(chunks)));
    }).catch(() => error('unavailable', 'Chưa tải được ảnh hồ sơ. Vui lòng thử lại.'));
    if (!bytes.length || digest(bytes) !== profile.imageDigest || metadata.metadata?.sha256 !== profile.imageDigest) error('failed-precondition', 'Ảnh hồ sơ không khớp phiên bản đã gửi.');
    return bytes;
  }
  async function cleanupUnreferenced(uid, rev) {
    if (!rev) return;
    try {
      const path = imagePath(uid, revision(rev));
      const [profile, operation] = await Promise.all([db.doc('users/' + uid).get(), operationRef(uid, rev).get()]);
      // Finalized request records prevent ABA: an old revision can never become current again.
      if (!operation.exists || !['COMMITTED', 'STALE'].includes(operation.data().status) || profile.data()?.imagePath === path) return;
      await bucket().file(path).delete({ ignoreNotFound: true });
    } catch (_) { /* Cleanup is best effort; retain the private orphan rather than risk a referenced photo. */ }
  }
  const submitKyc = wrap(async request => {
    const uid = actor(request);
    demoOnly(); bucket();
    const acting = await readUser(uid);
    if (acting.role !== 'CUSTOMER') error('permission-denied', 'Chỉ khách hàng được gửi hồ sơ cá nhân.');
    const rev = revision(request.data?.requestId);
    const expected = revision(request.data?.expectedRevision, true);
    const { normalized, payloadDigest } = await normalize(request.data?.imageBase64);
    const hash = digest(normalized);
    const ref = operationRef(uid, rev);
    const payload = fingerprint([payloadDigest, expected]);
    const reservation = await db.runTransaction(async tx => {
      const [profile, previous] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(ref)]);
      const user = activeUser(profile.data());
      if (user.role !== 'CUSTOMER') error('permission-denied', 'Chỉ khách hàng được gửi hồ sơ cá nhân.');
      if (previous.exists) {
        if (previous.data().payload !== payload) error('already-exists', 'Mã yêu cầu đã được dùng cho ảnh khác.');
        if (previous.data().imageDigest !== hash) error('failed-precondition', 'Cách xử lý ảnh đã thay đổi. Vui lòng gửi yêu cầu mới.');
        if (previous.data().status === 'STALE' || (previous.data().status === 'COMMITTED' && user.imageRevision !== rev)) error('failed-precondition', 'Ảnh hồ sơ đã có phiên bản mới hơn. Vui lòng làm mới dữ liệu.');
        return previous.data();
      }
      if ((user.imageRevision || '') !== expected) error('failed-precondition', 'Ảnh hồ sơ đã thay đổi. Vui lòng làm mới dữ liệu.');
      const operation = { ownerId: uid, revision: rev, previousRevision: expected, payload, imageDigest: hash, status: 'RESERVED', createdAt: Date.now() };
      tx.create(ref, operation);
      return operation;
    });
    if (reservation.status !== 'COMMITTED') await storeImmutable(imagePath(uid, rev), normalized, hash);
    const result = await db.runTransaction(async tx => {
      const [profile, operation] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(ref)]);
      const user = activeUser(profile.data());
      if (user.role !== 'CUSTOMER') error('permission-denied', 'Chỉ khách hàng được gửi hồ sơ cá nhân.');
      const previous = operation.data();
      if (previous.status === 'COMMITTED' && user.imageRevision === rev) return { customer: publicProfile(uid, user) };
      if (previous.status === 'STALE' || (user.imageRevision || '') !== expected) {
        if (previous.status === 'RESERVED') tx.update(ref, { status: 'STALE' });
        return { stale: true };
      }
      const now = Date.now();
      const update = { imageRevision: rev, imagePath: imagePath(uid, rev), imageDigest: hash, kycStatus: 'PENDING_REVIEW' };
      tx.update(profile.ref, update);
      tx.update(ref, { status: 'COMMITTED', completedAt: now });
      tx.create(db.doc('auditLogs/kyc_submit_' + fingerprint([uid, rev])), { action: 'SUBMIT_KYC', actorId: uid, customerId: uid, revision: rev, byteCount: normalized.length, createdAt: now });
      return { customer: publicProfile(uid, { ...user, ...update }) };
    });
    if (result.stale) {
      await cleanupUnreferenced(uid, rev);
      error('failed-precondition', 'Ảnh hồ sơ đã có phiên bản mới hơn. Vui lòng làm mới dữ liệu.');
    }
    await cleanupUnreferenced(uid, reservation.previousRevision);
    return { customer: result.customer, imageBase64: normalized.toString('base64') };
  });
  const kycImage = wrap(async request => {
    const uid = actor(request);
    const acting = await readUser(uid);
    const targetId = request.data?.userId == null ? uid : identifier(request.data.userId, 'Khách hàng');
    const rev = revision(request.data?.revision);
    const target = targetId === uid ? acting : await readUser(targetId);
    allowProfile(uid, acting, targetId, target);
    if (target.role !== 'CUSTOMER' || target.imageRevision !== rev) error('failed-precondition', 'Ảnh hồ sơ đã thay đổi. Vui lòng làm mới dữ liệu.');
    const bytes = await readImage(targetId, target);
    const currentActor = await readUser(uid);
    const current = targetId === uid ? currentActor : await readUser(targetId);
    allowProfile(uid, currentActor, targetId, current);
    if (current.imageRevision !== rev) error('failed-precondition', 'Ảnh hồ sơ đã thay đổi. Vui lòng làm mới dữ liệu.');
    return { revision: rev, imageBase64: bytes.toString('base64') };
  });
  const reviewKyc = wrap(async request => {
    const uid = actor(request);
    demoOnly();
    requireOfficer(await readUser(uid));
    const targetId = identifier(request.data?.userId, 'Khách hàng');
    const rev = revision(request.data?.revision);
    const approve = request.data?.approve;
    if (typeof approve !== 'boolean') error('invalid-argument', 'Quyết định duyệt hồ sơ không hợp lệ.');
    const target = await readUser(targetId);
    if (target.role !== 'CUSTOMER' || target.imageRevision !== rev) error('failed-precondition', 'Ảnh hồ sơ đã thay đổi. Vui lòng làm mới dữ liệu.');
    await readImage(targetId, target);
    return db.runTransaction(async tx => {
      const reviewRef = db.doc('kycReviews/' + fingerprint([targetId, rev]));
      const [acting, profile, previous] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(db.doc('users/' + targetId)), tx.get(reviewRef)]);
      requireOfficer(acting.data());
      const user = activeUser(profile.data());
      const status = approve ? 'REVIEWED_DEMO' : 'REJECTED';
      if (user.role !== 'CUSTOMER' || user.imageRevision !== rev) error('failed-precondition', 'Ảnh hồ sơ đã thay đổi. Vui lòng làm mới dữ liệu.');
      if (previous.exists && previous.data().approve === approve && user.kycStatus === status) return { customer: publicProfile(targetId, user) };
      if (user.kycStatus !== 'PENDING_REVIEW' || previous.exists) error('failed-precondition', 'Hồ sơ không còn chờ duyệt.');
      const now = Date.now();
      tx.update(profile.ref, { kycStatus: status });
      tx.create(reviewRef, { actorId: uid, customerId: targetId, revision: rev, approve, createdAt: now });
      tx.create(db.doc('auditLogs/kyc_review_' + fingerprint([targetId, rev])), { action: 'REVIEW_KYC', actorId: uid, customerId: targetId, revision: rev, approve, createdAt: now });
      return { customer: publicProfile(targetId, { ...user, kycStatus: status }) };
    });
  });
  return { endpoints:{ submitKyc, kycImage, reviewKyc },readImage };
};
