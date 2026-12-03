'use strict';
const fs = require('node:fs');
const PROJECT = 'digitalbank-6bf3a';
function loadConfig(env = process.env, readFile = fs.readFileSync) {
  const invalid = () => { throw Error('Invalid hosted Sandbox configuration; see backend/hosted/README.md'); };
  if (env.BANK_HOSTED_SANDBOX !== 'true' || env.BANK_PROJECT_ID !== PROJECT ||
      Object.keys(env).some(k => k.endsWith('_EMULATOR_HOST') || k === 'FUNCTIONS_EMULATOR')) invalid();
  if (!/^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.onrender\.com$/.test(env.BANK_PUBLIC_ORIGIN || '')) invalid();
  if (!/^AIza[A-Za-z0-9_-]{30,50}$/.test(env.BANK_FIREBASE_WEB_API_KEY || '')) invalid();
  if (!/^[a-f0-9]{64}$/.test(env.BANK_OTP_HMAC_KEY || '')) invalid();
  if (!/^[A-Za-z0-9+/]{43}=$/.test(env.BANK_TOTP_ENCRYPTION_KEY || '') ||
      Buffer.from(env.BANK_TOTP_ENCRYPTION_KEY, 'base64').length !== 32) invalid();
  let credential;
  try { credential = JSON.parse(readFile(env.BANK_FIREBASE_ADMIN_FILE || '/etc/secrets/firebase-admin.json', 'utf8')); }
  catch (_) { invalid(); }
  if (credential.type !== 'service_account' || credential.project_id !== PROJECT ||
      typeof credential.client_email !== 'string' || !credential.client_email.endsWith('@' + PROJECT + '.iam.gserviceaccount.com') ||
      !credential.private_key?.startsWith('-----BEGIN PRIVATE KEY-----')) invalid();
  const port = Number(env.PORT || 10000);
  if (!Number.isInteger(port) || port < 1024 || port > 65535) invalid();
  let geminiKeys = [];
  try { geminiKeys = JSON.parse(env.BANK_GEMINI_KEYS_JSON || '[]'); } catch (_) { invalid(); }
  if (!Array.isArray(geminiKeys) || geminiKeys.length > 6 || geminiKeys.some(k =>
    typeof k !== 'string' || !/^(?:AQ\.[A-Za-z0-9_-]{30,180}|AIza[A-Za-z0-9_-]{30,100})$/.test(k))) invalid();
  return Object.freeze({project:PROJECT, origin:env.BANK_PUBLIC_ORIGIN, webKey:env.BANK_FIREBASE_WEB_API_KEY,
    credential, port, hmacKey:env.BANK_OTP_HMAC_KEY,
    didit:{apiKey:env.DIDIT_SANDBOX_API_KEY, workflowId:env.DIDIT_SANDBOX_WORKFLOW_ID},
    vnpay:{tmnCode:env.VNPAY_SANDBOX_TMN_CODE,hashSecret:env.VNPAY_SANDBOX_HASH_SECRET,
      environment:env.VNPAY_SANDBOX_ENVIRONMENT || 'vnpaytest'},
    gemini:{enabled:geminiKeys.length > 0,model:require('../functions/gemini-client.cjs').MODEL,apiKeys:geminiKeys}});
}
module.exports = {loadConfig, PROJECT};
