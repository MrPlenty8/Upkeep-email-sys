import secrets,hashlib,json,os
from pathlib import Path
os.umask(0o077)
email='quinzageq13@gmail.com'
path=Path('owner.key')
if not path.exists():
    path.write_text(secrets.token_urlsafe(32)+'\n')
digest=hashlib.sha256(path.read_text().strip().encode()).hexdigest()
with open('vps.env','x') as env:
    print('EDITORS='+email, 'VIEWERS=', "KEY_DIGESTS='"+json.dumps({email:digest})+"'",sep='\n',file=env)
