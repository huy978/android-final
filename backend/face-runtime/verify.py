"""Private stdin/stdout CPU worker. Processes two JPEGs in RAM; no network or image files."""
from pathlib import Path
import base64,hashlib,json,math,sys
BASE=Path(__file__).resolve().parent
MODEL_DIR=BASE.parent/'.runtime/face-models'
MAX_JPEG=120*1024
POLICY=json.loads((BASE/'models.json').read_text(encoding='utf-8'))
POLICY_VERSION=POLICY['decisionPolicyVersion']
THRESHOLD=POLICY['cosineThreshold']
if not isinstance(POLICY_VERSION,str) or not POLICY_VERSION or not isinstance(THRESHOLD,(int,float)) or not .5<=THRESHOLD<=1:
    raise ValueError('Invalid face decision policy')

def result(status):
    return {'status':status,'engine':'OPENCV_SFACE','realComparison':True,
        'identityVerified':False,'livenessVerified':False,'decisionPolicyVersion':POLICY_VERSION}

def load():
    import cv2
    import numpy as np
    cv2.setNumThreads(1)
    manifest=json.loads((BASE/'models.json').read_text(encoding='utf-8'))
    for model in manifest['models']:
        file=MODEL_DIR/model['file']
        if file.stat().st_size!=model['bytes'] or hashlib.sha256(file.read_bytes()).hexdigest()!=model['sha256']:
            raise ValueError('Model integrity check failed')
    detector=cv2.FaceDetectorYN.create(str(MODEL_DIR/manifest['models'][0]['file']),'',(640,640),0.9,0.3,5000)
    recognizer=cv2.FaceRecognizerSF.create(str(MODEL_DIR/manifest['models'][1]['file']),'')
    return cv2,np,detector,recognizer,THRESHOLD

def jpeg_size(raw):
    if len(raw)<4 or raw[:3]!=b'\xff\xd8\xff':raise ValueError()
    i=2
    while i<len(raw):
        if raw[i]!=255:raise ValueError()
        while i<len(raw) and raw[i]==255:i+=1
        if i>=len(raw):raise ValueError()
        marker=raw[i];i+=1
        if marker in (0xd9,0xda):raise ValueError()
        if marker==1 or 0xd0<=marker<=0xd8:continue
        if i+2>len(raw):raise ValueError()
        length=int.from_bytes(raw[i:i+2],'big')
        if length<2 or i+length>len(raw):raise ValueError()
        if marker in (0xc0,0xc1,0xc2,0xc3,0xc5,0xc6,0xc7,0xc9,0xca,0xcb,0xcd,0xce,0xcf):
            if length<8:raise ValueError()
            h=int.from_bytes(raw[i+3:i+5],'big');w=int.from_bytes(raw[i+5:i+7],'big')
            if not (80<=w<=1600 and 80<=h<=1600 and w*h<=2560000):raise ValueError()
            return w,h
        i+=length
    raise ValueError()

def image(encoded,cv2,np):
    if not isinstance(encoded,str) or len(encoded)>4*((MAX_JPEG+2)//3):raise ValueError()
    raw=base64.b64decode(encoded,validate=True)
    if len(raw)>MAX_JPEG or base64.b64encode(raw).decode()!=encoded:raise ValueError()
    jpeg_size(raw)
    pixels=cv2.imdecode(np.frombuffer(raw,dtype=np.uint8),cv2.IMREAD_COLOR)
    if pixels is None:raise ValueError()
    ratio=min(1.,640/max(pixels.shape[:2]));w=max(1,round(pixels.shape[1]*ratio));h=max(1,round(pixels.shape[0]*ratio))
    pixels=cv2.resize(pixels,(w,h))
    return cv2.copyMakeBorder(pixels,0,(-h)%32,0,(-w)%32,cv2.BORDER_CONSTANT,value=(0,0,0))

def feature(pixels,prefix,cv2,np,detector,recognizer):
    detector.setInputSize((pixels.shape[1],pixels.shape[0]))
    _,faces=detector.detect(pixels)
    if faces is None or len(faces)==0:return None,prefix+'_NO_FACE'
    if len(faces)!=1:return None,prefix+'_MULTIPLE_FACES'
    face=faces[0]
    x,y,w,h=map(float,face[:4]);height,width=pixels.shape[:2]
    # Quality uses actual face pixels; background/padding area must not reject an otherwise clear portrait.
    if not np.isfinite(face).all() or min(w,h)<80 or x<0 or y<0 or x+w>width or y+h>height:
        return None,prefix+'_LOW_QUALITY'
    crop=pixels[max(0,int(y)):min(height,int(y+h)),max(0,int(x)):min(width,int(x+w))]
    gray=cv2.cvtColor(crop,cv2.COLOR_BGR2GRAY)
    if not (35<float(gray.mean())<225) or cv2.Laplacian(gray,cv2.CV_64F).var()<20:
        return None,prefix+'_LOW_QUALITY'
    embedding=recognizer.feature(recognizer.alignCrop(pixels,face)).copy()
    if not np.isfinite(embedding).all():raise ValueError()
    return embedding,None

def main():
    cv2,np,detector,recognizer,threshold=load()
    if sys.argv[1:]==['--check']:
        print(json.dumps({'ready':True,'engine':'OPENCV_SFACE','opencv':cv2.__version__,'modelDigestsVerified':True}));return
    raw=sys.stdin.buffer.read(400001)
    if len(raw)>400000:raise ValueError()
    request=json.loads(raw)
    a=image(request['reference'],cv2,np);b=image(request['capture'],cv2,np)
    af,error=feature(a,'REFERENCE',cv2,np,detector,recognizer)
    if error:print(json.dumps(result(error)));return
    bf,error=feature(b,'CAPTURE',cv2,np,detector,recognizer)
    if error:print(json.dumps(result(error)));return
    score=float(recognizer.match(af,bf,cv2.FaceRecognizerSF_FR_COSINE))
    if not math.isfinite(score):raise ValueError()
    decision=result('MATCHED' if score>=threshold else 'NOT_MATCHED')
    # Private worker output only. The Node adapter strips numeric diagnostics
    # before returning a result to the banking endpoints or Android client.
    decision.update(cosineScore=score,cosineThreshold=threshold)
    print(json.dumps(decision))

if __name__=='__main__':
    try:main()
    except Exception:
        # No stack trace, biometric data, model paths or request content in process output.
        print(json.dumps({'status':'ENGINE_UNAVAILABLE','engine':'OPENCV_SFACE'}));sys.exit(1)
