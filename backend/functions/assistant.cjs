'use strict';
const crypto = require('node:crypto');
const adapter = require('./gemini-client.cjs');
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
module.exports = function assistant({ db, wrap, error, actor, demoOnly, activeUser, readUser,
  clientFactory = adapter.client, now = Date.now }) {
  return { askAssistant: wrap(async request => {
    const uid = actor(request); demoOnly(); const user = await readUser(uid);
    const question = request.data?.question, id = request.data?.requestId;
    if (request.data?.consent !== true) error('invalid-argument', 'Cần đồng ý gửi câu hỏi tới Gemini.');
    if (typeof question !== 'string' || !question.trim() || question.length > 500 || !UUID.test(id || ''))
      error('invalid-argument', 'Câu hỏi cần 1–500 ký tự và mã yêu cầu hợp lệ.');
    const client = clientFactory();
    if (!client.configured) error('failed-precondition', 'Chưa cấu hình Gemini trên backend.');
    const fingerprint = crypto.createHash('sha256').update(JSON.stringify([uid, user.role, question.trim()])).digest('hex');
    const stateRef = db.doc('assistantUsage/' + uid), ref = stateRef.collection('requests').doc(id), timestamp = now();
    const reserved = await db.runTransaction(async tx => {
      const [acting, usage, previous] = await Promise.all([tx.get(db.doc('users/' + uid)), tx.get(stateRef), tx.get(ref)]);
      activeUser(acting.data());
      if (acting.data().role !== user.role) error('permission-denied', 'Phiên đã thay đổi.');
      if (previous.exists) {
        if (previous.data().fingerprint !== fingerprint) error('already-exists', 'Mã câu hỏi đã dùng cho nội dung khác.');
        if (previous.data().status === 'COMPLETED') return previous.data().reply;
        error('failed-precondition', 'Câu hỏi này đang xử lý hoặc chưa rõ kết quả. Gửi câu hỏi mới sau khi chờ.');
      }
      const state = usage.data() || {}, sameDay = timestamp - (state.windowStart || 0) < 86400000;
      if (sameDay && state.count >= 30) error('resource-exhausted', 'Mỗi tài khoản có tối đa 30 câu hỏi AI trong 24 giờ.');
      if (timestamp - (state.lastAt || 0) < 3000) error('resource-exhausted', 'Vui lòng chờ 3 giây trước câu hỏi tiếp theo.');
      tx.set(stateRef, { windowStart: sameDay ? state.windowStart : timestamp, count: sameDay ? (state.count || 0) + 1 : 1, lastAt: timestamp });
      tx.create(ref, { fingerprint, status: 'PENDING', createdAt: timestamp });
      return null;
    });
    if (reserved) return reserved;
    let reply;
    try { reply = await client.ask(question.trim(), user.role); }
    catch (e) {
      await ref.update({ status: 'FAILED', finishedAt: now() });
      if (e instanceof adapter.AssistantError) error(e.code, e.message);
      error('unavailable', 'Trợ lý chưa trả lời được. Vui lòng thử lại sau.');
    }
    // Provider output can only suggest allowlisted navigation, never execute a bank mutation.
    return db.runTransaction(async tx => {
      const current = await tx.get(db.doc('users/' + uid)); activeUser(current.data());
      if (current.data().role !== user.role) error('permission-denied', 'Phiên đã thay đổi.');
      tx.update(ref, { status: 'COMPLETED', reply, finishedAt: now() }); return reply;
    });
  }) };
};
