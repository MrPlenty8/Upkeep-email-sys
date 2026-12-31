import os,secrets,base64,hashlib
from pathlib import Path
os.umask(0o077)
env=Path('vps.env')
text=env.read_text()
if 'FACTOR_KEY=' not in text:
    setup=secrets.token_urlsafe(24)
    Path('setup.key').write_text(setup+'\n')
    factor=base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()
    with env.open('a') as f:
        print('\nFACTOR_KEY='+factor+'\nSETUP_HASH='+hashlib.sha256(setup.encode()).hexdigest(),file=f)
