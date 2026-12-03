'use strict';
const TYPES=new Set(['DEPOSIT','WITHDRAW','ELECTRICITY','WATER','PHONE','SHOPPING','INTERBANK']);
const LABELS={DEPOSIT:'Nạp tiền thử',WITHDRAW:'Rút tiền thử',ELECTRICITY:'Tiền điện thử',WATER:'Tiền nước thử',PHONE:'Nạp điện thoại thử',SHOPPING:'Đơn hàng thử',INTERBANK:'Chuyển liên ngân hàng Mock'};
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function paymentInput(data,{error,amountValue,identifier,requiredText},allowHigh=false) {
  const type=data?.type;
  if(!TYPES.has(type))error('invalid-argument','Loại nghiệp vụ thử không hợp lệ.');
  const amount=amountValue(data?.amount,allowHigh),sourceId=identifier(data?.sourceId,'Tài khoản'),requestId=data?.requestId;
  if(typeof requestId!=='string'||!UUID.test(requestId))error('invalid-argument','Mã yêu cầu không hợp lệ.');
  let target=data?.target==null?'':data.target;
  if(typeof target!=='string'||target.length>80)error('invalid-argument','Mã dịch vụ không hợp lệ.');
  target=target.trim();
  if(['DEPOSIT','WITHDRAW'].includes(type)) {
    if(target)error('invalid-argument','Nạp/rút thử không nhận thông tin tài khoản bên ngoài.');
    target='Tiền mặt thử nghiệm';
  }else if(type==='INTERBANK') {
    try{require('./mock-interbank-gateway.cjs').beneficiary(target);}catch(e){error('invalid-argument',e.message);}
  }else if(type==='PHONE') {
    target=target.replace(/ /g,'');if(/^\+84\d{9}$/.test(target))target='0'+target.slice(3);
    if(!/^0\d{9}$/.test(target))error('invalid-argument','Số điện thoại thử cần 10 chữ số, bắt đầu bằng 0.');
  }else {
    target=target.toUpperCase();
    if(!/^[A-Z0-9][A-Z0-9_-]{2,39}$/.test(target))error('invalid-argument','Mã hóa đơn/đơn hàng thử cần 3–40 ký tự chữ, số, gạch ngang hoặc gạch dưới.');
  }
  const note=data?.description==null||data.description===''?LABELS[type]:requiredText(data.description,'Nội dung',160);
  return {requestId:requestId.toLowerCase(),sourceId,type,target,amount,description:'Mô phỏng · '+note};
}
function transferInput(data,{error,amountValue,identifier,requiredText},allowHigh=false) {
  const sourceId=identifier(data?.sourceId,'Tài khoản nguồn');
  const target=requiredText(data?.targetAccountNumber??data?.target,'Tài khoản nhận',30);
  if(!/^\d{12}$/.test(target))error('invalid-argument','Số tài khoản nhận cần 12 chữ số.');
  if(data?.targetAccountNumber!=null&&data?.target!=null&&data.targetAccountNumber!==data.target)
    error('invalid-argument','Thông tin tài khoản nhận không nhất quán.');
  return {type:'TRANSFER',sourceId,target,amount:amountValue(data?.amount,allowHigh),
    description:requiredText(data?.description||'Chuyển khoản nội bộ','Nội dung')};
}
function canonical(binding) {
  return {type:binding.type||'TRANSFER',sourceId:binding.sourceId,target:binding.target??binding.targetNumber,
    amount:binding.amount,description:binding.description};
}
module.exports={paymentInput,transferInput,canonical,TYPES,LABELS,UUID};
