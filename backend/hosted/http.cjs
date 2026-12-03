'use strict';
const http = require('node:http');
const requireFunctions = require('node:module').createRequire(require('node:path').join(__dirname,'../functions/package.json'));
const { HttpsError } = requireFunctions('firebase-functions/v2/https');
const STATUS = {'invalid-argument':400,'unauthenticated':401,'permission-denied':403,'not-found':404,
  'already-exists':409,'failed-precondition':400,'aborted':409,'out-of-range':400,'resource-exhausted':429,
  'cancelled':499,'data-loss':500,'unknown':500,'internal':500,'unimplemented':501,'unavailable':503,'deadline-exceeded':504};
const BODY_LIMIT = 192 * 1024;
function createServer({handlers, auth, now=Date.now}) {
  // Only the exact callable handlers constructed by the app are reachable. No SDK/admin/debug routes.
  const calls = new Map(Object.entries(handlers).filter(([k,v]) => typeof v === 'function' && !k.startsWith('vnpay')));
  const limits = new Map(); let active = 0;
  function allow(key, maximum) {
    const time = now(), previous = limits.get(key);
    if (!previous || previous.until <= time) {
      if (limits.size >= 2048) {
        for (const [k,v] of limits) if (v.until <= time) limits.delete(k);
        if (limits.size >= 2048) return false;
      }
      limits.set(key,{until:time+60000,count:1});return true;
    }
    return ++previous.count <= maximum;
  }
  function send(res,status,value) {
    if (res.destroyed || res.writableEnded) return;
    res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});
    res.end(JSON.stringify(value));
  }
  function fail(res,code,message) { send(res,STATUS[code] || 500,{error:{status:code.toUpperCase().replaceAll('-','_'),message}}); }
  async function body(req) {
    if (!/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(req.headers['content-type'] || '') || req.headers['content-encoding'])
      throw new HttpsError('invalid-argument','Yêu cầu phải là JSON UTF-8.');
    if (Number(req.headers['content-length'] || 0) > BODY_LIMIT) throw new HttpsError('invalid-argument','Ảnh hoặc yêu cầu quá lớn.');
    let size = 0; const chunks = [];
    for await (const chunk of req) {
      size += chunk.length;
      if (size > BODY_LIMIT) throw new HttpsError('invalid-argument','Ảnh hoặc yêu cầu quá lớn.');
      chunks.push(chunk);
    }
    let value;
    try { value = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch (_) {}
    if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 1 ||
        !value.data || typeof value.data !== 'object' || Array.isArray(value.data))
      throw new HttpsError('invalid-argument','Nội dung yêu cầu không hợp lệ.');
    return value.data;
  }
  const server = http.createServer({maxHeaderSize:8192},async (req,res) => {
    res.setHeader('Cache-Control','no-store');res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Content-Security-Policy',"default-src 'none'; frame-ancestors 'none'");
    res.setHeader('Strict-Transport-Security','max-age=31536000');
    if (req.url === '/healthz' && req.method === 'GET') {send(res,200,{status:'ok',environment:'sandbox'});return;}
    if (active >= 24 || !allow('requests',180)) {fail(res,'resource-exhausted','Máy chủ đang bận. Vui lòng thử lại sau.');return;}
    active++;
    try {
      if (req.url?.length > 8192) {fail(res,'invalid-argument','Đường dẫn quá dài.');return;}
      const url = new URL(req.url,'https://localhost');
      if (url.pathname === '/vnpay/ipn' || url.pathname === '/vnpay/return') {
        // Adapt only these two explicit public callbacks; query is never an authentication token.
        const response = {
          set(k,v){res.setHeader(k,v);return this;},status(n){res.statusCode=n;return this;},
          end(){res.end();},json(v){send(res,res.statusCode || 200,v);},
          type(v){res.setHeader('Content-Type',v);return this;},send(v){res.end(v);}
        };
        if (req.method !== 'GET') {res.writeHead(405);res.end();return;}
        await handlers[url.pathname.endsWith('/ipn') ? 'vnpayIpn' : 'vnpayReturn']({method:req.method,originalUrl:req.url},response);
        return;
      }
      const name = /^\/api\/([A-Za-z][A-Za-z0-9]*)$/.exec(url.pathname)?.[1];
      if (!name || url.search || !calls.has(name)) {fail(res,'not-found','Không có chức năng này.');return;}
      if (req.method !== 'POST') {res.writeHead(405);res.end();return;}
      if (req.headers.origin) {fail(res,'permission-denied','Chỉ nhận yêu cầu từ ứng dụng.');return;}
      const bearer = /^Bearer ([A-Za-z0-9_.-]{100,8192})$/.exec(req.headers.authorization || '')?.[1];
      if (!bearer) {fail(res,'unauthenticated','Vui lòng đăng nhập.');return;}
      let token;
      try { token = await auth.verifyIdToken(bearer,true); } catch (_) {fail(res,'unauthenticated','Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.');return;}
      if (!token?.uid || !allow('uid:' + token.uid,90)) {fail(res,'resource-exhausted','Bạn thao tác quá nhanh. Vui lòng đợi một phút.');return;}
      const data = await body(req);
      const result = await calls.get(name)({auth:{uid:token.uid,token},data});
      send(res,200,{result});
    } catch (e) {
      if (e instanceof HttpsError && STATUS[e.code]) fail(res,e.code,e.message);
      else fail(res,'unavailable','Chưa nhận được kết quả máy chủ. Kiểm tra lịch sử trước khi tạo giao dịch khác.');
    } finally {active--;}
  });
  server.requestTimeout = 30000;server.headersTimeout = 10000;server.keepAliveTimeout = 5000;
  server.maxRequestsPerSocket = 100;
  return server;
}
module.exports = {createServer, BODY_LIMIT};
