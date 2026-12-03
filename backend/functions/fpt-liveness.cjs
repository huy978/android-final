'use strict';

// Private adapter only. A biometric result never changes a user's KYC or transfer permissions.
const ENDPOINT = 'https://api.fpt.ai/vision/ekyc/liveness';
const MAX_IMAGE = 5 * 1024 * 1024;
const MAX_VIDEO = 10 * 1024 * 1024;
const MAX_RESPONSE = 64 * 1024;
class EkycError extends Error {
  constructor(code, message) { super(message); this.name = 'EkycError'; this.code = code; }
}
function fail(code, message) { throw new EkycError(code, message); }
function readiness(env = process.env) {
  const key = env.FPT_EKYC_API_KEY;
  const keyConfigured = typeof key === 'string' && key.length >= 8 && key.length <= 512
    && key.trim() === key && !/[\r\n]/.test(key);
  const externalEnabled = env.BANK_EKYC_ALLOW_EXTERNAL === 'true';
  return Object.freeze({ provider: 'FPT_AI', keyConfigured, externalEnabled,
    configured: keyConfigured && externalEnabled, endpoint: ENDPOINT,
    identityVerificationReady: false });
}
function boolean(value) {
  if (value === true || value === 'true') return true;
  if (value === false || value === 'false') return false;
  return undefined;
}
function score(value, maximum) {
  if (typeof value !== 'number' && typeof value !== 'string') return undefined;
  if (typeof value === 'string' && !/^\d+(\.\d+)?$/.test(value)) return undefined;
  const result = Number(value);
  return Number.isFinite(result) && result >= 0 && result <= maximum ? result : undefined;
}
function interpret(body) {
  if (!body || typeof body !== 'object' || String(body.code) !== '200')
    fail('PROVIDER_REJECTED', 'Dịch vụ chưa xử lý được dữ liệu sinh trắc học.');
  const live = body.liveness, face = body.face_match;
  if (!live || typeof live !== 'object' || !face || typeof face !== 'object')
    fail('INVALID_RESPONSE', 'Dịch vụ trả kết quả chưa đầy đủ.');
  const isLive = boolean(live.is_live), isMatch = boolean(face.isMatch);
  const deepfake = boolean(live.is_deepfake), review = boolean(live.need_to_review);
  const spoofProbability = score(live.spoof_prob, 1);
  const deepfakeProbability = score(live.deepfake_prob, 1);
  const similarity = score(face.similarity, 100);
  const rejected = String(live.code) !== '200' || String(face.code) !== '200'
    || isLive === false || isMatch === false || deepfake === true;
  const warnings = [live.warning, face.warning].some(value => value != null && value !== '' && value !== 'N/A');
  // Missing/ambiguous signals and low-quality warnings never become an automatic pass.
  const incomplete = [isLive, isMatch, deepfake, review, spoofProbability, deepfakeProbability, similarity]
    .some(value => value === undefined);
  const needsReview = incomplete || review === true || warnings
    || (spoofProbability !== undefined && spoofProbability >= 0.5)
    || (deepfakeProbability !== undefined && deepfakeProbability >= 0.5);
  return Object.freeze({ provider: 'FPT_AI', identityVerified: false,
    status: rejected ? 'NOT_PASSED' : needsReview ? 'REVIEW_REQUIRED' : 'BIOMETRICS_PASSED' });
}
async function referenceImage(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length < 4 || bytes.length > MAX_IMAGE)
    fail('INVALID_INPUT', 'Ảnh đối chiếu phải là JPEG không quá 5 MiB.');
  try {
    const sharp = require('sharp');
    const image = sharp(bytes, { failOn: 'warning', limitInputPixels: 16_000_000, autoOrient: true });
    const metadata = await image.metadata();
    if (metadata.format !== 'jpeg' || Math.min(metadata.width, metadata.height) < 600
        || Math.max(metadata.width, metadata.height) < 800) throw new Error('Invalid reference');
    const normalized = await image.resize({ width: 1600, height: 1600, fit: 'inside', withoutEnlargement: true })
      .jpeg({ quality: 90 }).toBuffer();
    const size = await sharp(normalized).metadata();
    if (normalized.length > MAX_IMAGE || Math.min(size.width, size.height) < 600
        || Math.max(size.width, size.height) < 800) throw new Error('Invalid normalized reference');
    return normalized;
  } catch (_) { fail('INVALID_INPUT', 'Ảnh đối chiếu không hợp lệ hoặc không đủ độ phân giải 800×600.'); }
}
async function responseJson(response) {
  if (!response.ok) fail('PROVIDER_UNAVAILABLE', 'Chưa nhận được kết quả từ dịch vụ sinh trắc học.');
  if (!response.headers.get('content-type')?.toLowerCase().includes('application/json') || !response.body)
    fail('INVALID_RESPONSE', 'Dịch vụ trả dữ liệu không hợp lệ.');
  const reader = response.body.getReader();
  const chunks = []; let length = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      length += part.value.byteLength;
      if (length > MAX_RESPONSE) {
        await reader.cancel();
        fail('INVALID_RESPONSE', 'Kết quả dịch vụ vượt giới hạn.');
      }
      chunks.push(Buffer.from(part.value));
    }
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch (e) {
    if (e instanceof EkycError) throw e;
    fail('INVALID_RESPONSE', 'Không đọc được kết quả dịch vụ.');
  } finally { reader.releaseLock(); }
}
function createClient({ env = process.env, fetchImpl = globalThis.fetch } = {}) {
  return Object.freeze({
    readiness: () => readiness(env),
    async verify({ referenceJpeg, videoMp4, consent } = {}) {
      if (!readiness(env).configured) fail('CONFIG_REQUIRED', 'Chưa bật kết nối FPT.AI hoặc chưa cấu hình khóa dịch vụ.');
      if (consent !== true) fail('CONSENT_REQUIRED', 'Cần đồng ý trước khi chuyển dữ liệu sinh trắc học ra dịch vụ bên ngoài.');
      if (!Buffer.isBuffer(videoMp4) || videoMp4.length < 12 || videoMp4.length > MAX_VIDEO
          || videoMp4.toString('ascii', 4, 8) !== 'ftyp')
        fail('INVALID_INPUT', 'Video phải là tệp MP4 không quá 10 MiB.');
      const reference = await referenceImage(referenceJpeg);
      const form = new FormData();
      form.append('video', new Blob([videoMp4], { type: 'video/mp4' }), 'capture.mp4');
      form.append('cmnd', new Blob([reference], { type: 'image/jpeg' }), 'reference.jpg');
      try {
        const response = await fetchImpl(ENDPOINT, { method: 'POST', redirect: 'error',
          signal: AbortSignal.timeout(30000), headers: { 'api-key': env.FPT_EKYC_API_KEY }, body: form });
        return interpret(await responseJson(response));
      } catch (e) {
        if (e instanceof EkycError) throw e;
        fail('PROVIDER_UNAVAILABLE', 'Không kết nối được dịch vụ sinh trắc học. Vui lòng thử lại sau.');
      }
    }
  });
}
module.exports = { createClient, readiness, interpret, EkycError };
