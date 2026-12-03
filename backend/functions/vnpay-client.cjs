'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const ORIGINS=Object.freeze({legacy:'https://sandbox.vnpayment.vn',vnpaytest:'https://sandbox.vnpaytest.vn'});
const RESPONSE_FIELDS = ['vnp_ResponseId','vnp_Command','vnp_ResponseCode','vnp_Message','vnp_TmnCode',
  'vnp_TxnRef','vnp_Amount','vnp_BankCode','vnp_PayDate','vnp_TransactionNo','vnp_TransactionType',
  'vnp_TransactionStatus','vnp_OrderInfo','vnp_PromotionCode','vnp_PromotionAmount'];
const RETURN_PATH = '/demo-mach-bank/us-central1/vnpayReturn';
const RETURN_URLS = Object.freeze({ emulator:'http://10.0.2.2:5001'+RETURN_PATH, usb:'http://127.0.0.1:5001'+RETURN_PATH });
class VnpayError extends Error { constructor(code,message){super(message);this.code=code;} }
const fail = (code,message) => {throw new VnpayError(code,message);};
function isDemo(env) {
  return env.FUNCTIONS_EMULATOR === 'true' && (env.GCLOUD_PROJECT || env.GOOGLE_CLOUD_PROJECT || '') === 'demo-mach-bank';
}
function readConfig(env=process.env) {
  if(!isDemo(env))return {};
  if(env.VNPAY_SANDBOX_TMN_CODE || env.VNPAY_SANDBOX_HASH_SECRET)
    return {tmnCode:env.VNPAY_SANDBOX_TMN_CODE,hashSecret:env.VNPAY_SANDBOX_HASH_SECRET,environment:env.VNPAY_SANDBOX_ENVIRONMENT||'legacy'};
  try {
    const file=path.join(__dirname,'../.vnpay-sandbox.local.json');
    if(fs.statSync(file).size>4096)return {};
    return JSON.parse(fs.readFileSync(file,'utf8').replace(/^\uFEFF/,''));
  } catch(_){return {};}
}
function configured(config) {
  return typeof config?.tmnCode==='string' && /^[A-Z0-9]{8}$/.test(config.tmnCode) &&
    typeof config.hashSecret==='string' && /^[\x21-\x7e]{16,256}$/.test(config.hashSecret)&&
    Object.hasOwn(ORIGINS,config.environment||'legacy');
}
function timestamp(value) {
  if(!Number.isSafeInteger(value)||value<0||!Number.isFinite(new Date(value).getTime()))fail('invalid-argument','Thời gian yêu cầu không hợp lệ.');
  // VNPAY uses GMT+7, independently of the Windows/server timezone.
  const date=new Date(value+7*3600000);
  const result=date.toISOString().slice(0,19).replace(/[-:T]/g,'');
  if(!/^\d{14}$/.test(result))fail('invalid-argument','Thời gian yêu cầu không hợp lệ.');
  return result;
}
function orderInfo(reference) { return 'DigitalBank nap tien thu '+reference; }
function amountVnp(amount) {
  if(!Number.isSafeInteger(amount)||amount<=0||amount>=20000000)fail('invalid-argument','Số tiền thử cần là số nguyên VND dương dưới 20 triệu.');
  return String(amount*100);
}
function binding(input) {
  if(!input||typeof input.reference!=='string'||!/^vp[a-f0-9]{48}$/.test(input.reference))fail('invalid-argument','Mã thanh toán thử không hợp lệ.');
  amountVnp(input.amount);timestamp(input.createdAt);
  return input;
}
function canonical(fields) {
  const encode=value=>encodeURIComponent(value).replace(/%20/g,'+');
  return Object.keys(fields).sort().map(key=>{
    if(typeof fields[key]!=='string')fail('invalid-argument','Tham số cổng thanh toán không hợp lệ.');
    return encode(key)+'='+encode(fields[key]);
  }).join('&');
}
function hmac(secret,data) {return crypto.createHmac('sha512',secret).update(data,'utf8').digest('hex');}
function equalHash(actual,expected) {
  return typeof actual==='string'&&/^[a-fA-F0-9]{128}$/.test(actual)&&crypto.timingSafeEqual(Buffer.from(actual,'hex'),Buffer.from(expected,'hex'));
}
async function jsonBody(response) {
  if(!response.body||!response.headers.get('content-type')?.toLowerCase().includes('application/json'))fail('unavailable','Phản hồi đối soát chưa hợp lệ.');
  const reader=response.body.getReader(),chunks=[];let size=0;
  try {
    for(;;){const part=await reader.read();if(part.done)break;size+=part.value.byteLength;
      if(size>65536){await reader.cancel();fail('unavailable','Phản hồi đối soát vượt giới hạn.');}
      chunks.push(Buffer.from(part.value));}
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  }finally{reader.releaseLock();}
}
function createClient({env=process.env,config=readConfig(env),fetchImpl=globalThis.fetch,now=Date.now,hostedSandbox=false,returnUrl=''}={}) {
  const onlineReturn = /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.onrender\.com\/vnpay\/return$/.test(returnUrl);
  const enabled=(isDemo(env) || hostedSandbox && onlineReturn)&&configured(config);
  const returnUrls=hostedSandbox ? Object.freeze({online:returnUrl}) : RETURN_URLS;
  const environment=config.environment||'legacy',origin=ORIGINS[environment];
  function ready(){if(!enabled)fail('failed-precondition','Chưa cấu hình merchant VNPAY Sandbox trên backend.');}
  function verifyResult(result,expected) {
    if(!result||typeof result!=='object'||Array.isArray(result))fail('unavailable','Kết quả đối soát chưa hợp lệ.');
    for(const field of RESPONSE_FIELDS)if(result[field]!=null&&(typeof result[field]!=='string'||result[field].length>1024))fail('unavailable','Kết quả đối soát chưa hợp lệ.');
    // Some sandbox failures return only an unsigned error envelope. It is never payment proof.
    if(!result.vnp_SecureHash&&typeof result.vnp_ResponseCode==='string'&&result.vnp_ResponseCode!=='00')
      fail('unavailable','API truy vấn VNPAY chưa sẵn sàng. Giữ yêu cầu để kiểm tra lại.');
    // QueryDr 2.1.0 signs the optional promotion fields as empty when absent.
    const signature=hmac(config.hashSecret,RESPONSE_FIELDS.map(field=>result[field]??'').join('|'));
    if(!equalHash(result.vnp_SecureHash,signature))fail('unavailable','Chữ ký kết quả VNPAY không hợp lệ. Chưa cập nhật số dư.');
    if(result.vnp_Command!=='querydr'||result.vnp_TmnCode!==config.tmnCode||result.vnp_TxnRef!==expected.reference)
      fail('unavailable','Kết quả VNPAY không khớp yêu cầu thanh toán.');
    if(result.vnp_ResponseCode!=='00')fail('unavailable','VNPAY chưa xác nhận được kết quả. Giữ yêu cầu để đối soát lại.');
    if(result.vnp_Amount!==amountVnp(expected.amount)||result.vnp_OrderInfo!==orderInfo(expected.reference)||result.vnp_TransactionType!=='01'||
       !/^[A-Za-z0-9_-]{1,32}$/.test(result.vnp_ResponseId||'')||!/^\d{2}$/.test(result.vnp_TransactionStatus||''))
      fail('unavailable','Nội dung đối soát VNPAY không khớp. Chưa cập nhật số dư.');
    const code=result.vnp_TransactionStatus;
    if(code==='00'&&(!/^[1-9]\d{0,14}$/.test(result.vnp_TransactionNo||'')||!/^\d{14}$/.test(result.vnp_PayDate||'')||
      !/^[A-Za-z0-9]{3,20}$/.test(result.vnp_BankCode||'')))fail('unavailable','Thiếu thông tin giao dịch VNPAY đã thanh toán.');
    return {status:code==='00'?'PAID':code==='01'?'PENDING':code==='02'?'FAILED':'REVIEW',
      transactionNo:code==='00'?result.vnp_TransactionNo:'',bankCode:code==='00'?result.vnp_BankCode:'',
      payDate:code==='00'?result.vnp_PayDate:'',transactionStatus:code};
  }
  return Object.freeze({configured:enabled,merchant:enabled?config.tmnCode:'',environment,
    verifyNotification(input) {
      ready();
      if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length>40)
        fail('invalid-argument','Thông báo VNPAY không hợp lệ.');
      const fields={};
      for(const [key,value] of Object.entries(input)) {
        if(!/^vnp_[A-Za-z0-9]+$/.test(key)||typeof value!=='string'||value.length>1024)
          fail('invalid-argument','Thông báo VNPAY không hợp lệ.');
        if(key!=='vnp_SecureHash'&&key!=='vnp_SecureHashType')fields[key]=value;
      }
      if(!equalHash(input.vnp_SecureHash,hmac(config.hashSecret,canonical(fields))))
        fail('invalid-argument','Chữ ký thông báo VNPAY không hợp lệ.');
      const reference=input.vnp_TxnRef,amount=Number(input.vnp_Amount)/100;
      if(input.vnp_TmnCode!==config.tmnCode||!/^vp[a-f0-9]{48}$/.test(reference||'')||
          !/^\d{1,12}$/.test(input.vnp_Amount||'')||!Number.isSafeInteger(amount)||amount<5000||amount>=20000000||
          input.vnp_OrderInfo!==orderInfo(reference)||!/^\d{2}$/.test(input.vnp_ResponseCode||'')||
          !/^\d{2}$/.test(input.vnp_TransactionStatus||'')||!/^\d{1,15}$/.test(input.vnp_TransactionNo||''))
        fail('invalid-argument','Thông báo VNPAY không khớp.');
      if(input.vnp_ResponseCode==='00'&&input.vnp_TransactionStatus==='00'&&!/^[1-9]\d{0,14}$/.test(input.vnp_TransactionNo))
        fail('invalid-argument','Thiếu mã giao dịch VNPAY thành công.');
      return {reference,amount,merchant:config.tmnCode,transactionNo:input.vnp_TransactionNo,
        responseCode:input.vnp_ResponseCode,status:input.vnp_TransactionStatus};
    },
    checkout(input) {
      ready();binding(input);
      if(!Object.hasOwn(returnUrls,input.returnTarget)||!Number.isSafeInteger(input.expiresAt)||input.expiresAt<=input.createdAt||input.expiresAt-input.createdAt>15*60000)
        fail('invalid-argument','Đích hoặc thời hạn thanh toán không hợp lệ.');
      const fields={vnp_Version:'2.1.0',vnp_Command:'pay',vnp_TmnCode:config.tmnCode,vnp_Amount:amountVnp(input.amount),
        vnp_CurrCode:'VND',vnp_TxnRef:input.reference,vnp_OrderInfo:orderInfo(input.reference),vnp_OrderType:'other',
        vnp_ReturnUrl:returnUrls[input.returnTarget],vnp_Locale:'vn',vnp_IpAddr:'127.0.0.1',
        vnp_CreateDate:timestamp(input.createdAt),vnp_ExpireDate:timestamp(input.expiresAt)};
      const data=canonical(fields);
      return {url:origin+'/paymentv2/vpcpay.html?'+data+'&vnp_SecureHash='+hmac(config.hashSecret,data),merchant:config.tmnCode,environment};
    },
    async query(input) {
      ready();binding(input);
      if(input.merchant!==config.tmnCode)fail('failed-precondition','Merchant đã thay đổi. Giữ yêu cầu cũ để đối soát đúng cấu hình.');
      if((input.environment||'legacy')!==environment)fail('failed-precondition','Môi trường merchant đã thay đổi. Chưa đối soát yêu cầu cũ.');
      const fields={vnp_RequestId:crypto.randomBytes(16).toString('hex'),vnp_Version:'2.1.0',vnp_Command:'querydr',
        vnp_TmnCode:config.tmnCode,vnp_TxnRef:input.reference,vnp_TransactionDate:timestamp(input.createdAt),
        vnp_CreateDate:timestamp(now()),vnp_IpAddr:'127.0.0.1',vnp_OrderInfo:orderInfo(input.reference)};
      fields.vnp_SecureHash=hmac(config.hashSecret,Object.values(fields).join('|'));
      try {
        const response=await fetchImpl(origin+'/merchant_webapi/api/transaction',{method:'POST',redirect:'error',signal:AbortSignal.timeout(15000),
          headers:{'Content-Type':'application/json'},body:JSON.stringify(fields)});
        if(!response.ok)fail(response.status===429?'resource-exhausted':'unavailable','Chưa đối soát được VNPAY Sandbox. Yêu cầu vẫn được giữ.');
        return verifyResult(await jsonBody(response),input);
      }catch(e){if(e instanceof VnpayError)throw e;fail('unavailable','Kết quả VNPAY chưa xác định. Không tạo nạp tiền mới để thay yêu cầu này.');}
    }
  });
}
module.exports={createClient,readConfig,configured,timestamp,VnpayError};
