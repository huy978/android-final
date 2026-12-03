'use strict';
const fs = require('node:fs');
const path = require('node:path');
const BASE = 'https://verification.didit.me';
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUSES = new Set(['Not Started', 'In Progress', 'Approved', 'Declined', 'In Review',
  'Awaiting User', 'Resubmitted', 'Expired', 'Abandoned', 'Kyc Expired']);
class DiditError extends Error {
  constructor(code, message, definitive = false) { super(message); this.code = code; this.definitive = definitive; }
}
function fail(code, message, definitive = false) { throw new DiditError(code, message, definitive); }
function readConfig(env = process.env) {
  if (env.FUNCTIONS_EMULATOR !== 'true' || !(env.GCLOUD_PROJECT || env.GOOGLE_CLOUD_PROJECT || '').startsWith('demo-')) return {};
  if (env.DIDIT_SANDBOX_API_KEY || env.DIDIT_SANDBOX_WORKFLOW_ID)
    return { apiKey: env.DIDIT_SANDBOX_API_KEY, workflowId: env.DIDIT_SANDBOX_WORKFLOW_ID };
  try { return JSON.parse(fs.readFileSync(path.join(__dirname, '../.didit-sandbox.local.json'), 'utf8').replace(/^\uFEFF/, '')); }
  catch (_) { return {}; }
}
function configured(config) {
  return typeof config.apiKey === 'string' && /^sk_test_[A-Za-z0-9_-]{30,150}$/.test(config.apiKey)
    && UUID.test(config.workflowId || '');
}
function verificationUrl(value) {
  try {
    const url = new URL(value);
    if (typeof value !== 'string' || value.length > 2048 || url.protocol !== 'https:'
        || url.hostname !== 'verify.didit.me' || url.port || url.username || url.password
        || !/^\/(?:[a-z]{2}(?:-[A-Za-z]{2})?\/)?session\/[A-Za-z0-9_-]+\/?$/.test(url.pathname)
        || url.search || url.hash) throw new Error();
    return url.href;
  } catch (_) { fail('unavailable', 'Đường dẫn xác minh Didit không hợp lệ.'); }
}
async function jsonBody(response) {
  if (!response.headers.get('content-type')?.includes('application/json') || !response.body)
    fail('unavailable', 'Didit trả dữ liệu chưa hợp lệ.');
  const reader = response.body.getReader(), chunks = []; let length = 0;
  try {
    for (;;) {
      const part = await reader.read(); if (part.done) break;
      length += part.value.byteLength;
      if (length > 512 * 1024) { await reader.cancel(); fail('unavailable', 'Kết quả Didit vượt giới hạn.'); }
      chunks.push(Buffer.from(part.value));
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } finally { reader.releaseLock(); }
}
function createClient({ config = readConfig(), fetchImpl = globalThis.fetch } = {}) {
  async function request(method, endpoint, data) {
    if (!configured(config)) fail('failed-precondition', 'Chưa cấu hình khóa và workflow Didit Sandbox.', true);
    try {
      const response = await fetchImpl(BASE + endpoint, { method, redirect: 'error', signal: AbortSignal.timeout(15000),
        headers: { 'x-api-key': config.apiKey, 'Content-Type': 'application/json' },
        ...(data ? { body: JSON.stringify(data) } : {}) });
      if (!response.ok) {
        // Never include upstream bodies, URLs, credentials or identity data in errors/logs.
        if ([401, 403].includes(response.status)) fail('failed-precondition', 'Didit từ chối khóa Sandbox hoặc quyền của khóa (401/403). Kiểm tra cấu hình backend.', true);
        if (response.status === 429) fail('resource-exhausted', 'Đã đạt giới hạn thử nghiệm Didit. Vui lòng thử lại sau.', true);
        fail('unavailable', 'Didit chưa nhận được yêu cầu hợp lệ. Kiểm tra workflow Sandbox.', [400, 404, 422].includes(response.status));
      }
      return await jsonBody(response);
    } catch (e) {
      if (e instanceof DiditError) throw e;
      fail('unavailable', 'Chưa xác định được kết quả Didit. Không tự tạo lại phiên khi mất kết nối.');
    }
  }
  function validate(body, vendorData, id) {
    if (!body || !UUID.test(body.session_id || '') || (id && body.session_id !== id)
        || body.vendor_data !== vendorData || body.workflow_id !== config.workflowId
        || (body.session_kind != null && body.session_kind !== 'user')
        || (body.environment != null && body.environment !== 'sandbox') || !STATUSES.has(body.status))
      fail('unavailable', 'Kết quả Didit không khớp phiên thử nghiệm của bạn.');
    return { sessionId: body.session_id, status: body.status };
  }
  return Object.freeze({
    configured: configured(config),
    async create(vendorData) {
      if (!/^db_[a-f0-9]{48}$/.test(vendorData || '')) fail('invalid-argument', 'Mã người dùng thử không hợp lệ.', true);
      // Mandatory guard: Didit rejects sandbox_scenario for Live applications.
      // Never remove this field, fall back to Live or retry without it.
      const body = await request('POST', '/v3/session/', { workflow_id: config.workflowId,
        vendor_data: vendorData, sandbox_scenario: 'approve', language: 'vi' });
      return { ...validate(body, vendorData), url: verificationUrl(body.url) };
    },
    async decision(sessionId, vendorData) {
      if (!UUID.test(sessionId || '')) fail('invalid-argument', 'Mã phiên Didit không hợp lệ.', true);
      const body = await request('GET', '/v3/session/' + sessionId + '/decision/');
      // Discard all identity fields, portraits, document links and biometric scores.
      return validate(body, vendorData, sessionId);
    }
  });
}
module.exports = { createClient, configured, readConfig, verificationUrl, DiditError };
