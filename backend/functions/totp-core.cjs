'use strict';
const crypto = require('node:crypto');
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

function base32(bytes) {
  let bits = 0, value = 0, result = '';
  for (const byte of bytes) {
    value = (value << 8) | byte; bits += 8;
    while (bits >= 5) { result += ALPHABET[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits) result += ALPHABET[(value << (5 - bits)) & 31];
  return result;
}
function decode32(secret) {
  if (typeof secret !== 'string' || !/^[A-Z2-7]{16,128}$/.test(secret)) throw new Error('Invalid TOTP secret');
  let bits = 0, value = 0; const bytes = [];
  for (const letter of secret) {
    value = (value << 5) | ALPHABET.indexOf(letter); bits += 5;
    if (bits >= 8) { bytes.push((value >>> (bits - 8)) & 255); bits -= 8; }
  }
  if (bits && (value & ((1 << bits) - 1))) throw new Error('Invalid TOTP secret padding');
  return Buffer.from(bytes);
}
function hotp(secret, counter, digits = 6, algorithm = 'sha1') {
  if (!Number.isSafeInteger(counter) || counter < 0 || ![6, 8].includes(digits) || !['sha1', 'sha256', 'sha512'].includes(algorithm)) throw new Error('Invalid TOTP parameters');
  const moving = Buffer.alloc(8); moving.writeBigUInt64BE(BigInt(counter));
  const hash = crypto.createHmac(algorithm, decode32(secret)).update(moving).digest();
  const offset = hash[hash.length - 1] & 15;
  return String((hash.readUInt32BE(offset) & 0x7fffffff) % (10 ** digits)).padStart(digits, '0');
}
function counterAt(now) {
  if (!Number.isSafeInteger(now) || now < 0) throw new Error('Invalid TOTP time');
  return Math.floor(now / 30000);
}
function matchCounter(secret, code, now, lastCounter = -1) {
  if (typeof code !== 'string' || !/^\d{6}$/.test(code)) return null;
  const current = counterAt(now);
  // Prefer the current step; all accepted steps are globally consumed by the caller's transaction.
  for (const counter of [current, current - 1, current + 1]) {
    if (counter < 0 || counter <= lastCounter) continue;
    const actual = Buffer.from(hotp(secret, counter));
    if (crypto.timingSafeEqual(actual, Buffer.from(code))) return counter;
  }
  return null;
}
function encryptionKey(encoded) {
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9+/]{43}=$/.test(encoded)) throw new Error('TOTP encryption key is not configured');
  const key = Buffer.from(encoded, 'base64');
  if (key.length !== 32 || key.toString('base64') !== encoded) throw new Error('Invalid TOTP encryption key');
  return key;
}
function encrypt(secret, key, context) {
  decode32(secret);
  const iv = crypto.randomBytes(12), cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context));
  const data = Buffer.concat([cipher.update(secret, 'utf8'), cipher.final()]);
  return { version: 1, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: data.toString('base64') };
}
function decrypt(encrypted, key, context) {
  if (encrypted?.version !== 1 || typeof encrypted.iv !== 'string' || typeof encrypted.tag !== 'string' || typeof encrypted.data !== 'string'
      || encrypted.iv.length !== 16 || encrypted.tag.length !== 24 || encrypted.data.length > 180) throw new Error('Invalid encrypted TOTP secret');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(encrypted.iv, 'base64'));
  decipher.setAAD(Buffer.from(context)); decipher.setAuthTag(Buffer.from(encrypted.tag, 'base64'));
  const secret = Buffer.concat([decipher.update(Buffer.from(encrypted.data, 'base64')), decipher.final()]).toString('utf8');
  decode32(secret); return secret;
}
function uri(secret, email) {
  return 'otpauth://totp/' + encodeURIComponent('Digital Bank:' + email)
    + '?secret=' + secret + '&issuer=Digital%20Bank&algorithm=SHA1&digits=6&period=30';
}
module.exports = { base32, decode32, hotp, counterAt, matchCounter, encryptionKey, encrypt, decrypt, uri };
