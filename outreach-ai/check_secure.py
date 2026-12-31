import os, tempfile, unittest, secrets, json
from pathlib import Path
from unittest.mock import patch
import secure as s
import app

class Security(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        email='owner@example.com'
        self.key=dict(email=email,key='example',setup='setup')
        self.start=1000000000
        for ctx in [patch.object(app,'DB',Path(tmp.name)/'test.db'),
                    patch.dict(os.environ,EDITORS=email,OWNER_ONLY='1',KEY_DIGESTS=json.dumps({email:s.digest('example')}),
                    FACTOR_KEY=s.Fernet.generate_key().decode(),PUBLIC_HOST='example.com',SETUP_HASH=s.digest('setup')),
                    patch.object(s.time,'time',return_value=self.start),patch.object(s.smtplib,'SMTP_SSL')]:
            self.clock=ctx.start()
            self.addCleanup(ctx.stop)
            if hasattr(self.clock,'return_value') and self.clock.return_value==self.start:self.timer=self.clock
        self.client=s.build().test_client()
        self.headers={'Origin':'https://example.com'}

    def post(self,path,**data):
        return self.client.post('/'+path,base_url='https://example.com',json=data,headers=self.headers)

    def enroll(self):
        seed=self.post('auth/key',**self.key).json['seed']
        self.code=s.pyotp.TOTP(seed).at(self.start)
        self.assertEqual(self.post('auth/key',code=self.code,**self.key).json['next'],'/security')
        with self.client.session_transaction(base_url='https://example.com') as sess:
            self.headers['X-App-Token']=sess['csrf']

    def test_ui_assets(self):
        def get(path):
            return self.client.get(path,base_url='https://example.com')
        for name in ('system.css','ui.css','IBMPlexSans-Regular.woff2','ai-generate.svg'):
            with get('/carbon/'+name) as r:
                self.assertEqual(r.status_code,200)
        self.assertEqual(get('/carbon/../secure.py').status_code,404)
        self.assertEqual(get('/api/state').status_code,401)

    def test_owner(self):
        self.assertEqual(self.post('auth/key',email=self.key['email'],key='example').status_code,403)
        self.enroll()
        self.assertEqual(self.post('auth/key',code=self.code,**self.key).status_code,403)
        self.assertTrue(self.post('security/list').json['only'])
        self.assertEqual(self.post('security/invite',email='b@example.com').status_code,403)  # Needs explicit confirmation.
        self.assertIn('challenge',self.post('security/register').json)
        code=self.post('security/codes').json['secret'].splitlines()[0]
        self.post('security/all')
        self.assertEqual(self.post('security/list').status_code,401)
        self.assertEqual(self.post('auth/key',code=code,**self.key).status_code,200)
        self.assertEqual(self.post('auth/key',code=code,**self.key).status_code,403)

    def test_first_signin(self):
        def login():
            return self.client.get('/login',base_url='https://example.com').text
        self.assertIn('const pairing=true', login())
        self.assertIn('<div hidden><button type="button" id="pass"',login())
        self.enroll()
        self.assertIn('const pairing=false', login())

    def test_limit(self):
        for _ in range(6):self.assertEqual(self.post('auth/key').status_code,403)
        self.assertEqual(self.post('auth/key').status_code,429)

    def test_expiry(self):
        self.enroll()
        self.timer.return_value+=301
        self.assertEqual(self.post('security/codes').status_code,428)
        self.assertEqual(self.post('api/approve',id=1).status_code,200)
        self.timer.return_value+=s.IDLE+1
        self.assertEqual(self.post('security/list').status_code,401)
