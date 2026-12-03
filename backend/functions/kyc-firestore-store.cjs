'use strict';
const crypto = require('node:crypto');
const { Readable } = require('node:stream');
const MAX_BYTES = 120 * 1024;
const PATH = /^privateKyc\/[A-Za-z0-9_-]{1,128}\/[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.jpg$/i;
const digest = bytes => crypto.createHash('sha256').update(bytes).digest('hex');

/** Private small-photo store for a future Spark-hosted runtime. Never selected by environment automatically.
 * The existing KYC endpoint owns authorization, normalization and revision/cleanup checks.
 * This adapter preserves its immutable file contract without requiring Cloud Storage or local disk.
 */
module.exports = function firestoreImageStore(db) {
  if (!db || typeof db.doc !== 'function') throw new TypeError('Firestore is required');
  function checked(row, path) {
    if (!row || row.path !== path || row.contentType !== 'image/jpeg' || !Buffer.isBuffer(row.bytes)
        || row.bytes.length < 3 || row.bytes.length > MAX_BYTES || row.size !== row.bytes.length
        || row.bytes[0] !== 0xff || row.bytes[1] !== 0xd8 || row.bytes[2] !== 0xff || digest(row.bytes) !== row.sha256) {
      throw new Error('Private photo is unavailable or corrupt');
    }
    return row;
  }
  return Object.freeze({
    file(path) {
      if (typeof path !== 'string' || !PATH.test(path)) throw new TypeError('Invalid private photo path');
      const ref = db.doc('privateKycImages/' + digest(Buffer.from(path, 'utf8')));
      async function read() {
        const snapshot = await ref.get();
        if (!snapshot.exists) throw Object.assign(new Error('Private photo not found'), { code: 404 });
        return checked(snapshot.data(), path);
      }
      return Object.freeze({
        async save(bytes, options) {
          if (options?.preconditionOpts?.ifGenerationMatch !== 0) throw new TypeError('Immutable create required');
          const row = checked({ path, bytes: Buffer.isBuffer(bytes) ? Buffer.from(bytes) : null,
            size: bytes?.length, sha256: options?.metadata?.metadata?.sha256,
            contentType: options?.metadata?.contentType }, path);
          // Firestore create is atomic: a retry/racing writer never replaces another revision's content.
          await ref.create({ ...row, createdAt: Date.now() });
        },
        async getMetadata() {
          const row = await read();
          return [{ size: String(row.size), contentType: row.contentType, metadata: { sha256: row.sha256 }, cacheControl: 'private, no-store' }];
        },
        createReadStream(options = {}) {
          const start = options.start ?? 0, end = options.end ?? MAX_BYTES;
          return Readable.from((async function* () {
            if (!Number.isInteger(start) || !Number.isInteger(end) || start < 0 || end < start || end > MAX_BYTES) {
              throw new TypeError('Invalid photo byte range');
            }
            const row = await read();yield Buffer.from(row.bytes.subarray(start, end + 1));
          })());
        },
        async delete() { await ref.delete(); }
      });
    }
  });
};
