from pathlib import Path
import hashlib,json,urllib.request
base=Path(__file__).resolve().parent
target=base.parent/'.runtime/face-models'
target.mkdir(parents=True,exist_ok=True)
manifest=json.loads((base/'models.json').read_text(encoding='utf-8'))
for model in manifest['models']:
    name=model['file']
    assert Path(name).name==name and name.endswith('.onnx')
    final=target/name
    if final.is_file() and final.stat().st_size==model['bytes'] and hashlib.sha256(final.read_bytes()).hexdigest()==model['sha256']:
        print('Verified '+name);continue
    partial=target/(name+'.part')
    request=urllib.request.Request(model['url'],headers={'User-Agent':'DigitalBank-academic-model-setup'})
    size=0;digest=hashlib.sha256()
    with urllib.request.urlopen(request,timeout=60) as response,partial.open('wb') as output:
        while block:=response.read(65536):
            size+=len(block)
            if size>model['bytes']:raise ValueError('Model download exceeds pinned size')
            digest.update(block);output.write(block)
    if size!=model['bytes'] or digest.hexdigest()!=model['sha256']:raise ValueError('Model digest mismatch; model not activated')
    partial.replace(final)
    print('Installed and verified '+name)
