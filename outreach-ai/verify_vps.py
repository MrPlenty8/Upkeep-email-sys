import http.cookiejar, urllib.request,urllib.parse,re,json
from pathlib import Path
root='https://outreach.2-25-240-90.sslip.io'
client=urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
page=client.open(root,timeout=12)
assert page.url==root+'/login'
nonce=re.search('name="nonce" value="([^"]+)"',page.read().decode())[1]
data=urllib.parse.urlencode(dict(nonce=nonce,email='quinzageq13@gmail.com',key=Path('owner.key').read_text().strip())).encode()
page=client.open(root+'/login',data,timeout=12)
assert page.url==root+'/'
token=re.search("const token='([^']+)'",page.read().decode())[1]
req=urllib.request.Request(root+'/api/state',headers={'X-App-Token':token})
print('Authenticated',json.load(client.open(req,timeout=12))['configured'])
client.open(root+'/logout',timeout=12)
try:
    client.open(req,timeout=12)
except urllib.error.HTTPError as e:
    assert e.code==403
    print('Signed out, access denied')
else:
    raise RuntimeError('Logout failed')
