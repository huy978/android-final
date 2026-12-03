'use strict';
const crypto=require('node:crypto');
const BANKS=Object.freeze([{code:'SIM_A',name:'Ngân hàng Mẫu A'},{code:'SIM_B',name:'Ngân hàng Mẫu B'}]);
const CASES=Object.freeze({
  '200200000001':{name:'KHACH THU THANH CONG',scenario:'SUCCESS'},
  '200200000002':{name:'KHACH THU TU CHOI',scenario:'DECLINE'},
  '200200000003':{name:'KHACH THU XU LY CHAM',scenario:'DELAY'},
  '200200000004':{name:'KHACH THU MAT PHAN HOI',scenario:'LOST_RESPONSE'}
});
const hash=v=>crypto.createHash('sha256').update(JSON.stringify(v)).digest('hex');
function beneficiary(target) {
  const match=typeof target==='string'&&/^(SIM_A|SIM_B):(\d{12})$/.exec(target);
  const record=match&&CASES[match[2]],bank=match&&BANKS.find(b=>b.code===match[1]);
  if(!bank||!record)throw new TypeError('Chọn ngân hàng mẫu và tài khoản nhận được công bố trong cổng Mock.');
  return {bankCode:bank.code,bankName:bank.name,accountNumber:match[2],recipientName:record.name,scenario:record.scenario};
}
function directory(){return BANKS.map(bank=>({...bank,accounts:Object.entries(CASES).map(([number,row])=>({number,name:row.name,scenario:row.scenario}))}));}

/** Independent, persistent simulated switch/receiving-bank ledger. No real NAPAS or bank connection.
 * Mock response codes/trace fields are illustrative, not a claim of protocol certification.
 */
module.exports=function mockGateway({db,now=Date.now}) {
  function validate(b) {
    if(!b||!/^ib_[a-f0-9]{64}$/.test(b.id)||!Number.isSafeInteger(b.amount)||b.amount<=0||b.amount>9000000000000000
        ||typeof b.sourceNumber!=='string'||!/^\d{12}$/.test(b.sourceNumber))throw new TypeError('Invalid mock switch instruction');
    return beneficiary(b.target);
  }
  function view(row){return {id:row.id,amount:row.amount,target:row.target,sourceNumber:row.sourceNumber,
    status:row.status,responseCode:row.responseCode,stan:row.stan,rrn:row.rrn,simulation:true,provider:'MOCK_INTERBANK'};}
  async function advance(id) {
    return db.runTransaction(async tx=>{
      const ref=db.doc('mockInterbankTransfers/'+id),snap=await tx.get(ref),row=snap.data();
      if(!row)return null;
      if(row.status!=='PENDING'||row.resolveAt>now())return view(row);
      const recipient=beneficiary(row.target),receiverRef=db.doc('mockInterbankReceivers/'+hash(row.target));
      const receiver=await tx.get(receiverRef),balance=receiver.data()?.balance||0;
      const accepted=recipient.scenario!=='DECLINE'&&Number.isSafeInteger(balance)&&balance>=0
        &&Number.isSafeInteger(balance+row.amount)&&balance+row.amount<=9000000000000000;
      const updated={...row,status:accepted?'SUCCEEDED':'DECLINED',responseCode:accepted?'00':'05',resolvedAt:now()};
      if(accepted)tx.set(receiverRef,{bankCode:recipient.bankCode,accountNumber:recipient.accountNumber,balance:balance+row.amount},{merge:true});
      tx.update(ref,updated);return view(updated);
    });
  }
  async function submit(b) {
    const recipient=validate(b),ref=db.doc('mockInterbankTransfers/'+b.id),payload=hash([b.id,b.sourceNumber,b.target,b.amount]);
    await db.runTransaction(async tx=>{
      const old=await tx.get(ref);
      if(old.exists){if(old.data().payload!==payload)throw new Error('Mock idempotency key reused with different instruction');return;}
      const stamp=hash(b.id),number=BigInt('0x'+stamp.slice(0,16));
      tx.create(ref,{id:b.id,payload,sourceNumber:b.sourceNumber,target:b.target,amount:b.amount,status:'PENDING',responseCode:'68',
        stan:(number%1000000n).toString().padStart(6,'0'),rrn:(number%1000000000000n).toString().padStart(12,'0'),
        createdAt:now(),resolveAt:now()+(recipient.scenario==='DELAY'?10000:0)});
    });
    const result=await advance(b.id);
    if(recipient.scenario==='LOST_RESPONSE')throw new Error('Simulated response loss after receiver commit');
    return result;
  }
  return {submit,query:advance};
};
module.exports.beneficiary=beneficiary;
module.exports.directory=directory;
