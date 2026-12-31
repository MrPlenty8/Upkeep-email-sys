import json
import unittest
import urllib.error
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import app
import check_requests
import check_secure
import github_alerts

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                        serialization.NoEncryption()).decode()


class FakeGitHub:
    """Answers like GitHub and keeps what was posted."""
    def __init__(self):
        self.posts, self.calls, self.fail = [], [], None
        self.repos = [dict(full_name='someone/private', private=True)]
        self.accounts = [dict(id=1, account=dict(login='stranger')), dict(id=2, account=dict(login='someone'))]

    def __call__(self, method, path, token=None, body=None):
        self.calls.append((method, path))
        if path.startswith('/app-manifests/'):
            return dict(id=7, pem=PEM, slug='outreach-alerts-x', owner=dict(login='someone'))
        if path.startswith('/app/'):
            jwt.decode(token, KEY.public_key(), algorithms=['RS256'], options=dict(verify_exp=False, verify_iat=False), issuer='7')
        if path == '/app/installations':
            return self.accounts
        if path.endswith('/access_tokens'):
            assert path == '/app/installations/2/access_tokens' and body['permissions'] == dict(issues='write', metadata='read')
            return dict(token='short-lived')
        if method == 'DELETE':
            return {}
        assert token == 'short-lived'
        if path == '/installation/repositories':
            return dict(total_count=len(self.repos), repositories=self.repos)
        if self.fail:
            code, headers = self.fail
            raise urllib.error.HTTPError(path, code, 'x', headers, None)
        self.posts.append(body['body'])
        return dict(number=5)


class GitHub(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll
    website = check_requests.Requests.website
    FORM = check_requests.Requests.FORM

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        self.hub = FakeGitHub()
        fake = patch.object(github_alerts, 'call', self.hub)
        fake.start()
        self.addCleanup(fake.stop)
        self.alerts = self.client.application.alerts

    def get(self, path):
        return self.client.get(path, base_url='https://example.com', headers=self.headers)

    def begin(self):
        start = self.post('api/github/start').json
        return parse_qs(urlsplit(start['url']).query)['state'][0], json.loads(start['manifest'])

    def connect(self):
        state, _ = self.begin()
        made = self.get('/github/created?code=abcdefghij12&state='+state)
        self.assertEqual(made.location, 'https://github.com/apps/outreach-alerts-x/installations/new')
        self.assertEqual(self.get('/github/installed?installation_id=1').location, '/#connections')
        self.alerts.tick()
        self.hub.posts.clear()

    def told(self):
        self.alerts.tick()
        return '\n'.join(self.hub.posts)

    def waiting(self):
        with app.db() as c:
            return c.execute('SELECT count(*) FROM notices').fetchone()[0]

    def test_setup_asks_for_little_and_keeps_the_key_private(self):
        _, wanted = self.begin()
        self.assertEqual((wanted['default_permissions'], wanted['public'], wanted['hook_attributes']['active']),
                         ({'issues': 'write'}, False, False))
        self.assertLessEqual(len(wanted['name']), 34)
        self.connect()
        state = self.get('/api/state')
        self.assertEqual((state.json['github']['connected'], state.json['github']['repo']), (True, 'someone/private'))
        self.assertNotIn('PRIVATE KEY', state.text)
        self.assertNotIn(b'PRIVATE KEY', app.DB.read_bytes())
        self.assertIn("form-action 'self' https://github.com", self.get('/').headers['Content-Security-Policy'])
        self.assertNotIn('github', self.get('/login').headers['Content-Security-Policy'])
        self.timer.return_value += 301
        for op in ('start', 'test', 'remove'):
            self.assertEqual(self.post('api/github/'+op).status_code, 428)

    def test_setup_cannot_be_forged(self):
        self.assertEqual(self.get('/github/created?code=abcdefghij12&state=').status_code, 403)
        state, _ = self.begin()
        self.assertEqual(self.get('/github/created?code=abcdefghij12&state=x').status_code, 403)
        self.assertEqual(self.get('/github/created?code=../x&state='+state).location, '/#connections')
        self.assertEqual(self.get('/github/created?code=abcdefghij12&state='+state).status_code, 403)  # used once
        self.assertEqual(self.hub.calls, [])
        self.headers = {'Origin': 'https://example.com'}
        self.client = self.client.application.test_client()
        for op in ('start', 'test', 'remove'):
            self.assertEqual(self.post('api/github/'+op).status_code, 401)
        for path in ('created', 'installed'):
            self.assertEqual(self.get('/github/'+path).status_code, 401)

    def test_only_one_private_repository(self):
        for repos in ([dict(full_name='someone/open', private=False)], self.hub.repos*2, []):
            self.hub.repos = repos
            self.connect()
            self.assertFalse(self.get('/api/state').json['github']['connected'])
            self.assertIn('exactly one', self.get('/api/state').json['github']['check']['detail'])
        self.assertEqual(self.hub.posts, [])

    def test_every_sign_in_is_reported(self):
        self.connect()
        self.timer.return_value += 60
        code = check_secure.s.pyotp.TOTP(self.seed()).at(self.timer.return_value)
        self.assertEqual(self.post('auth/key', code=code, email=self.key['email'], key='example').status_code, 200)
        self.post('auth/key', email='x', key='x')
        text = self.told()
        self.assertTrue(text.startswith('@someone '))
        self.assertIn('owner: signed in with an access key from 127.0.0.1', text)
        self.assertIn('Someone: Failed login from 127.0.0.1', text)
        self.assertIn('09 Sep 01:47 UTC', text)

    def seed(self):
        with app.db() as c:
            otp = c.execute('SELECT otp FROM users').fetchone()[0]
        return self.alerts.cipher.decrypt(otp).decode()

    def test_requests_without_client_details(self):
        self.connect()
        self.assertEqual(self.website(item='@everyone **Cement** #1 www.evil.example https://evil.example', email='zoe@example.com').status_code, 201)
        self.website()  # the same request again
        text = self.told()
        self.assertEqual(text.count('WEB-00001'), 1)
        self.assertIn('Lubumbashi', text)
        for hidden in ('Zoé', '970', 'zoe@', '@everyone', '**', 'https://', '#1', 'www.'):
            self.assertNotIn(hidden, text)
        self.assertEqual(self.waiting(), 0)

    def test_street_addresses_stay_in_the_app(self):
        self.connect()
        self.website(city='12 Avenue Kasavubu, Lubumbashi, DR Congo')
        self.website(id='b'*32, city='7 Rue Example, Likasi')
        text = self.told()
        self.assertIn('to Lubumbashi, DR Congo', text)
        self.assertIn('to an address in the app', text)
        for hidden in ('Kasavubu', 'Rue'):
            self.assertNotIn(hidden, text)

    def test_nothing_is_lost_when_github_fails(self):
        self.connect()
        self.website()
        self.hub.fail = 403, {'Retry-After': '7'}
        self.assertEqual(self.alerts.tick(), 7)
        self.hub.fail = 500, {}
        self.assertGreater(self.alerts.tick(), 7)
        self.hub.fail = 401, {}
        self.assertEqual(self.alerts.tick(), 600)
        self.assertFalse(self.get('/api/state').json['github']['check']['ok'])
        self.assertEqual(self.waiting(), 1)
        self.hub.fail = None
        self.assertIn('WEB-00001', self.told())
        self.assertEqual(self.waiting(), 0)
        self.assertTrue(self.get('/api/state').json['github']['check']['ok'])

    def test_one_issue_a_month(self):
        self.connect()
        self.website(id='b'*32)
        self.told()
        self.assertEqual(self.hub.calls[-1], ('POST', '/repos/someone/private/issues/5/comments'))
        self.timer.return_value += 40*86400
        with app.db() as c:
            github_alerts.add(c, 'later')
        self.told()
        self.assertEqual(self.hub.calls[-1], ('POST', '/repos/someone/private/issues'))

    def test_campaign_emails_are_counted(self):
        self.connect()
        with app.db() as c:
            c.execute("INSERT INTO contacts(id,email,permission) VALUES(1,'a@example.com','opt_in')")
            c.execute("INSERT INTO campaigns(id,name) VALUES(1,'x')")
            c.execute("INSERT INTO messages(campaign_id,contact_id,subject,body,status,sent_at) VALUES(1,1,'s','b','sent',?)", (self.start+60,))
        self.timer.return_value += 301
        self.assertIn('1 email sent', self.told())
        self.hub.posts.clear()
        self.timer.return_value += 301
        self.assertEqual(self.told(), '')

    def test_turning_it_off_is_announced(self):
        self.connect()
        self.assertEqual(self.post('api/github/test').status_code, 200)
        self.assertEqual(self.post('api/github/remove').status_code, 200)
        self.assertIn('turned off by owner', self.hub.posts[-1])
        self.assertEqual(self.hub.calls[-1], ('DELETE', '/app/installations/2'))
        self.website()
        self.assertEqual(self.waiting(), 0)


class ThreePeople(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()

    def invite(self, email):
        return self.post('security/invite', email=email, enable_team=True)

    def test_no_fourth_person(self):
        self.assertEqual(self.invite('b@example.com').status_code, 200)
        self.assertEqual(self.invite('c@example.com').status_code, 200)
        self.assertEqual(self.invite('d@example.com').status_code, 409)
        self.assertEqual(self.invite('c@example.com').status_code, 200)  # a new link for the same person
        self.post('security/cancel', email='c@example.com')
        link = self.invite('d@example.com').json['secret'].split('invite=')[1]
        with app.db() as c:
            for name, active in (('x', 1), ('y', 1), ('z', 0)):
                c.execute("INSERT INTO users(email,role,keyhash,active) VALUES(?,'owner','x',?)", (name+'@example.com', active))
        self.assertEqual(self.post('security/enable', email='z@example.com').status_code, 409)
        self.assertEqual(self.post('auth/join-options', email='d@example.com', invite=link).status_code, 403)

    def test_search_engines_and_sign_in_page(self):
        page = self.client.get('/login', base_url='https://example.com')
        self.assertIn('noindex', page.headers['X-Robots-Tag'])
        for word in ('Outreach', 'VPS'):
            self.assertNotIn(word, page.text)


if __name__ == '__main__':
    unittest.main()
