'use strict';
const crypto = require('node:crypto');
const TYPES = new Set(['ELECTRICITY', 'WATER', 'SHOPPING', 'PHONE']);
const BILL_TYPES = new Set(['ELECTRICITY', 'WATER', 'SHOPPING']);
const TOPUPS = Object.freeze([20000, 50000, 100000, 200000, 500000]);
function documentId(uid, type, target) {
  return crypto.createHash('sha256').update(JSON.stringify([uid, type, target])).digest('hex');
}
function fixtures(uid, user) {
  const base = { ownerId: uid, customerName: user.name, simulation: true, revision: 1, status: 'UNPAID' };
  const bills = [
    ['ELECTRICITY', 'DIEN001', 'Điện lực mẫu TP.HCM', 'Tiền điện tháng 12/2026', 100000],
    ['ELECTRICITY', 'DIEN002', 'Điện lực mẫu TP.HCM', 'Tiền điện kỳ bổ sung 12/2026', 180000],
    ['WATER', 'NUOC001', 'Cấp nước mẫu TP.HCM', 'Tiền nước tháng 12/2026', 50000],
    ['WATER', 'NUOC002', 'Cấp nước mẫu TP.HCM', 'Tiền nước kỳ bổ sung 12/2026', 75000],
    ['SHOPPING', 'DH001', 'Digital Shop mẫu', 'Đơn hàng phụ kiện điện thoại', 50000],
    ['SHOPPING', 'DH002', 'Digital Shop mẫu', 'Đơn hàng đồ dùng học tập', 120000]
  ].map(([type, target, provider, description, amount]) => ({ ...base, type, target, provider,
    description, amount, period: '12/2026', dueDate: '31/12/2026' }));
  const phones = new Set(['0901234586', user.phone?.replace(/^\+84/, '0').replace(/ /g, '')]);
  for (const target of phones) if (/^0\d{9}$/.test(target || '')) bills.push({ ...base, type: 'PHONE', target,
    provider: 'Nhà mạng mẫu', description: 'Nạp tiền điện thoại', status: 'ACTIVE', amounts: [...TOPUPS] });
  return bills;
}
function createCatalog({ db, error }) {
  const ref = (uid, type, target) => db.doc('utilityBills/' + documentId(uid, type, target));
  // Only create missing fixtures. A lookup/restart must never turn a paid bill back into an unpaid one.
  async function ensure(uid, user) {
    const rows = fixtures(uid, user);
    return db.runTransaction(async tx => {
      const docs = await Promise.all(rows.map(row => tx.get(ref(uid, row.type, row.target))));
      let created = 0;
      docs.forEach((doc, i) => { if (!doc.exists) { tx.create(doc.ref, rows[i]); created++; } });
      return created;
    });
  }
  function normalize(type, value) {
    if (!TYPES.has(type)) error('invalid-argument', 'Tiện ích tra cứu không hợp lệ.');
    if (typeof value !== 'string' || value.length > 40) error('invalid-argument', 'Nhập mã tra cứu hợp lệ.');
    let target = value.trim().toUpperCase();
    if (type === 'PHONE') {
      target = target.replace(/ /g, '').replace(/^\+84/, '0');
      if (!/^0\d{9}$/.test(target)) error('invalid-argument', 'Số điện thoại cần 10 chữ số, bắt đầu bằng 0.');
    } else if (!/^[A-Z0-9][A-Z0-9_-]{2,39}$/.test(target)) error('invalid-argument', 'Mã hóa đơn/đơn hàng không hợp lệ.');
    return target;
  }
  function validate(row, uid, type, target) {
    if (!row || row.ownerId !== uid || row.type !== type || row.target !== target || row.simulation !== true)
      error('not-found', 'Không tìm thấy hóa đơn hoặc thuê bao mẫu của bạn. Kiểm tra lại mã tra cứu.');
    if (!Number.isSafeInteger(row.revision) || row.revision < 1 || typeof row.provider !== 'string')
      error('failed-precondition', 'Dữ liệu tiện ích cần được kiểm tra lại.');
  }
  async function check(tx, uid, binding, expectedRevision) {
    if (!TYPES.has(binding.type)) return null;
    const doc = await tx.get(ref(uid, binding.type, binding.target)), row = doc.data();
    validate(row, uid, binding.type, binding.target);
    if (expectedRevision != null && row.revision !== expectedRevision)
      error('failed-precondition', 'Thông tin tiện ích đã thay đổi. Hãy tra cứu lại.');
    if (BILL_TYPES.has(binding.type)) {
      if (row.status === 'PAID') error('already-exists', 'Hóa đơn/đơn hàng này đã được thanh toán.');
      if (row.status !== 'UNPAID' || !Number.isSafeInteger(row.amount) || row.amount <= 0 || row.amount !== binding.amount)
        error('failed-precondition', 'Số tiền không khớp hóa đơn. Hãy tra cứu lại.');
    } else if (row.status !== 'ACTIVE' || !Array.isArray(row.amounts) || !TOPUPS.includes(binding.amount) || !row.amounts.includes(binding.amount)) {
      error('failed-precondition', 'Thuê bao hoặc mệnh giá nạp không hợp lệ. Hãy tra cứu lại.');
    }
    return { ref: doc.ref, row };
  }
  async function lookup(uid, type, value) {
    const target = normalize(type, value), doc = await ref(uid, type, target).get(), row = doc.data();
    validate(row, uid, type, target);
    if (BILL_TYPES.has(type) && (!['UNPAID', 'PAID'].includes(row.status) || !Number.isSafeInteger(row.amount) || row.amount <= 0))
      error('failed-precondition', 'Dữ liệu hóa đơn không hợp lệ.');
    if (type === 'PHONE' && (row.status !== 'ACTIVE' || !Array.isArray(row.amounts) || !row.amounts.length || row.amounts.some(amount => !TOPUPS.includes(amount))))
      error('failed-precondition', 'Thuê bao mẫu hiện không hoạt động.');
    return { type, target, provider: row.provider, customerName: row.customerName || '',
      description: row.description || '', period: row.period || '', dueDate: row.dueDate || '',
      status: row.status, amount: row.amount || 0, amounts: type === 'PHONE' ? row.amounts : [],
      revision: row.revision, simulation: true };
  }
  function settle(tx, utility, receiptId, now) {
    if (utility && BILL_TYPES.has(utility.row.type)) tx.update(utility.ref, { status: 'PAID', receiptId, paidAt: now });
  }
  return { ensure, lookup, check, settle };
}
module.exports = { createCatalog, documentId, fixtures, TYPES, BILL_TYPES, TOPUPS };
