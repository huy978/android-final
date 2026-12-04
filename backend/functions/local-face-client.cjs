'use strict';
const fs=require('node:fs'),path=require('node:path'),crypto=require('node:crypto');
const {spawn}=require('node:child_process');
const ROOT=path.resolve(__dirname,'..');
const PYTHON=path.join(ROOT,'.runtime/face-python',process.platform==='win32'?'Scripts/python.exe':'bin/python');
const WORKER=path.join(ROOT,'face-runtime/verify.py');
const RESULTS=new Set(['MATCHED','NOT_MATCHED','REFERENCE_NO_FACE','REFERENCE_MULTIPLE_FACES','REFERENCE_LOW_QUALITY',
  'CAPTURE_NO_FACE','CAPTURE_MULTIPLE_FACES','CAPTURE_LOW_QUALITY']);
const {cosineThreshold:THRESHOLD,decisionPolicyVersion:POLICY}=require('../face-runtime/models.json');
const policyValid=typeof POLICY==='string'&&POLICY.length>0&&Number.isFinite(THRESHOLD)&&THRESHOLD>=.5&&THRESHOLD<=1;
let running=false;
function createClient({spawnImpl=spawn,python=PYTHON,worker=WORKER,checkFiles=true}={}){
  let configured=false;
  try{
    configured=policyValid&&(!checkFiles||fs.existsSync(python)&&fs.existsSync(worker)&&JSON.parse(fs.readFileSync(path.join(ROOT,'face-runtime/models.json'),'utf8')).models.every(m=>{
      const p=path.join(ROOT,'.runtime/face-models',m.file);
      return fs.statSync(p).size===m.bytes&&crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex')===m.sha256;
    }));
  }catch(_){}
  return {configured,policyVersion:POLICY,async verify(reference,capture){
    if(!configured)throw Error('Local face models are not ready');
    if(running)throw Error('Local face engine is busy');
    if(!Buffer.isBuffer(reference)||!Buffer.isBuffer(capture)||!reference.length||!capture.length||reference.length>122880||capture.length>122880)
      throw Error('Invalid bounded face images');
    running=true;
    try{return await new Promise((resolve,reject)=>{
      let child,output='',settled=false;
      const timer=setTimeout(()=>{child?.kill();finish(Error('Local face timeout'));},20000);
      function finish(err,value){if(settled)return;settled=true;clearTimeout(timer);err?reject(err):resolve(value);}
      try{
        const childEnv=Object.fromEntries(['PATH','SystemRoot','WINDIR','TEMP','TMP','LANG'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
        child=spawnImpl(python,[worker],{stdio:['pipe','pipe','pipe'],windowsHide:true,env:{...childEnv,
          OPENCV_LOG_LEVEL:'SILENT',OMP_NUM_THREADS:'1',OPENBLAS_NUM_THREADS:'1'}});
        child.on('error',()=>finish(Error('Local face process unavailable')));
        child.stdout.on('data',data=>{output+=data.toString('utf8');if(output.length>2048){child.kill();finish(Error('Invalid face result'));}});
        // Never forward stderr: native libraries can include paths/diagnostics.
        child.stderr.on('data',()=>{});
        child.stdin.on('error',()=>{});
        child.on('close',code=>{
          let value;try{value=JSON.parse(output);}catch(_){}
          if(code!==0||!RESULTS.has(value?.status)||value.engine!=='OPENCV_SFACE'||value.realComparison!==true||
             value.identityVerified!==false||value.livenessVerified!==false||value.decisionPolicyVersion!==POLICY){
            finish(Error('Local face engine failed'));return;}
          if(['MATCHED','NOT_MATCHED'].includes(value.status)&&
             (!Number.isFinite(value.cosineScore)||value.cosineScore < -1||value.cosineScore > 1||
              value.cosineThreshold!==THRESHOLD||(value.status==='MATCHED')!==(value.cosineScore>=THRESHOLD))){
            finish(Error('Inconsistent face decision'));return;
          }
          finish(null,{status:value.status,policyVersion:POLICY});
        });
        child.stdin.end(JSON.stringify({reference:reference.toString('base64'),capture:capture.toString('base64')}));
      }catch(_){child?.kill();finish(Error('Local face process unavailable'));}
    });}finally{running=false;}
  }};
}
module.exports={createClient,POLICY_VERSION:POLICY};
