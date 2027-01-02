import unittest
from unittest.mock import patch
from urllib.parse import urlsplit
import app
import check_secure


class Team(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        self.owner = self.client, self.headers
        fake = patch('secure.wa.verify_registration_response')
        self.register = fake.start()
        self.addCleanup(fake.stop)
        self.register.return_value.credential_public_key = b'test'
        self.register.return_value.sign_count = 0

    def link(self, name='Sam'):
        response = self.post('security/invite', name=name)
        self.assertEqual(response.status_code, 200)
        token = urlsplit(response.json['secret']).fragment.removeprefix('invite=')
        self.assertNotIn(token, str(self.post('security/list').json))
        return token

    def switch(self, who):
        self.client, self.headers = who

    def join(self, token, key):
        """Open the link on another device. Return that device."""
        self.switch((self.owner[0].application.test_client(), {'Origin': 'https://example.com'}))
        options = self.post('auth/join-options', invite=token)
        self.assertEqual(options.status_code, 200)
        self.assertEqual(options.json['authenticatorSelection']['userVerification'], 'required')
        self.register.return_value.credential_id = key
        self.assertEqual(self.post('auth/join', credential={}, invite=token).status_code, 200)
        self.assertTrue(self.register.call_args.kwargs['require_user_verification'])
        with self.client.session_transaction(base_url='https://example.com') as session:
            self.headers['X-App-Token'] = session['csrf']
        return self.client, self.headers

    def test_replace_cancel_and_expire(self):
        old, current = self.link(), self.link(' sam ')
        self.assertEqual(self.post('auth/join-options', invite=old).status_code, 403)
        self.assertEqual(self.post('auth/join-options', invite=current).status_code, 200)
        self.post('security/cancel', name='Sam')
        self.assertEqual(self.post('auth/join-options', invite=current).status_code, 403)
        token = self.link()
        self.timer.return_value += 86401
        self.assertEqual(self.post('auth/join-options', invite=token).status_code, 403)

    def test_names(self):
        for bad in ('', ' ', 'x'*41, 'a@example.com', 'a\x00b', None, 7):
            self.assertEqual(self.post('security/invite', name=bad).status_code, 400, bad)

    def test_same_account_with_named_people(self):
        token = self.link()
        sam = self.join(token, b'sam')
        self.assertEqual(self.post('auth/join-options', invite=token).status_code, 403)  # works once
        team = self.post('security/list').json
        self.assertEqual((team['email'], team['person'], team['owner']), ('owner@example.com', 'Sam', False))
        self.assertEqual(team['people'], [])  # Staff cannot inspect other identities.
        self.assertEqual(len(team['accounts']), 1)
        self.assertEqual(team['events'], [])
        self.assertNotIn('smtpForm', self.client.get('/', base_url='https://example.com').text)
        for op in ('codes', 'remove-passkey'):  # The other way in belongs to the owner.
            self.assertEqual(self.post('security/'+op).status_code, 403)
        self.assertEqual(self.post('security/all').status_code, 200)
        self.assertEqual(self.post('security/list').status_code, 401)
        self.switch(self.owner)
        self.assertEqual(self.post('security/list').status_code, 200)  # Only Sam was signed out.

    def test_sign_in_again_and_remove_one_person(self):
        self.join(self.link(), b'sam')
        self.switch(self.owner)
        ana = self.join(self.link('Ana'), b'ana')
        self.switch((self.owner[0].application.test_client(), {'Origin': 'https://example.com'}))
        def sign_in():
            self.post('auth/options')
            with patch('secure.wa.verify_authentication_response') as check:
                check.return_value.new_sign_count = 1
                return self.post('auth/passkey', credential={'id': 'c2Ft'}).status_code
        self.assertEqual(sign_in(), 200)
        with app.db() as c:
            self.assertEqual(c.execute("SELECT count(*) FROM sessions WHERE person='Sam'").fetchone()[0], 2)
        again = self.client, self.headers
        self.switch(self.owner)
        self.assertEqual(self.post('security/remove-person', name='Sam').status_code, 200)
        self.switch(again)
        self.assertEqual(self.post('security/list').status_code, 401)
        self.assertEqual(sign_in(), 403)
        self.switch(ana)
        self.assertEqual(self.post('security/list').status_code, 200)
        check_secure.s.build()  # A restart does not bring anyone back.
        with app.db() as c:
            self.assertEqual([r[0] for r in c.execute('SELECT person FROM passkeys')], ['Ana'])

    def test_no_fourth_person(self):
        self.link('Sam')
        ana = self.link('Ana')
        self.assertEqual(self.post('security/invite', name='Ben').status_code, 409)
        self.link('Sam')  # a new link for the same person
        self.post('security/cancel', name='Sam')
        self.link('Ben')
        with app.db() as c:
            for name, active in (('x', 1), ('z', 0)):
                c.execute("INSERT INTO users(email,role,keyhash,active) VALUES(?,'owner','x',?)", (name+'@example.com', active))
        self.assertEqual(self.post('security/enable', email='z@example.com').status_code, 409)
        self.assertEqual(self.post('auth/join-options', invite=ana).status_code, 403)

    def test_second_device_keeps_the_first(self):
        self.join(self.link(), b'phone')
        self.switch(self.owner)
        self.join(self.link(), b'laptop')
        self.switch(self.owner)
        self.assertEqual(self.post('security/list').json['people'], [{'name': 'Sam', 'devices': 2, 'role':'readonly'}])

    def test_separate_accounts_still_work(self):
        with app.db() as c:
            c.execute("INSERT INTO users(email,role,keyhash) VALUES('old@example.com','owner','x')")
        for op in ('suspend', 'remove'):
            self.assertEqual(self.post('security/'+op, email='owner@example.com').status_code, 403)
            self.assertEqual(self.post('security/'+op, email='old@example.com').status_code, 200)

    def test_old_database_upgrade(self):
        with app.db() as c:
            c.executescript("""DROP TABLE passkeys; DROP TABLE sessions;
                CREATE TABLE passkeys(cred TEXT PRIMARY KEY,email TEXT,pub BLOB,counter INTEGER);
                CREATE TABLE sessions(id TEXT PRIMARY KEY,email TEXT,started INTEGER,seen INTEGER,verified INTEGER,ip TEXT,device TEXT);
                INSERT INTO passkeys VALUES('mine','owner@example.com',x'00',0);""")
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual(tuple(c.execute('SELECT cred,person FROM passkeys').fetchone()), ('mine', ''))

    def fresh_device(self):
        self.switch((self.owner[0].application.test_client(), {'Origin': 'https://example.com'}))

    def sign_in(self, password, email='team@upkip.co.za'):
        status = self.post('auth/password', email=email, password=password).status_code
        if status == 200:
            with self.client.session_transaction(base_url='https://example.com') as session:
                self.headers['X-App-Token'] = session['csrf']
        return status

    def test_team_email_and_password(self):
        password = self.post('security/new-password').json['secret']
        self.assertRegex(password, r'^(\w{4}-){4}\w{4}$')
        self.assertNotIn(password.encode(), app.DB.read_bytes())
        self.fresh_device()
        for wrong in (dict(password='x'), dict(password=password, email='owner@example.com'), dict(password=''), dict(password=None)):
            self.assertEqual(self.sign_in(**wrong), 403, wrong)
        self.assertEqual(self.sign_in(password, ' Team@upkip.co.za'), 200)
        team = self.post('security/list').json
        self.assertEqual((team['person'], team['owner']), ('Team', True))
        self.assertNotIn('hash', str(team))
        self.assertIn('smtpForm', self.client.get('/', base_url='https://example.com').text)  # Full control.
        self.assertTrue(self.client.get('/api/state', base_url='https://example.com').json['has_passkey'])
        for op in ('codes', 'remove-passkey'):  # Recovery belongs to the owner.
            self.assertEqual(self.post('security/'+op).status_code, 403)
        for op in ('register', 'finish'):
            self.assertEqual(self.post('security/'+op).status_code, 400)
        self.assertEqual(self.post('security/invite', name='team').status_code, 400)
        guest = self.client, self.headers
        self.switch(self.owner)
        changed = self.post('security/new-password').json['secret']
        self.switch(guest)
        self.assertEqual(self.post('security/list').status_code, 401)
        self.assertEqual(self.sign_in(password), 403)
        check_secure.s.build()  # A restart keeps the current password.
        self.assertEqual(self.sign_in(changed), 200)

    def test_team_password_stays_off(self):
        login = lambda: self.client.get('/login', base_url='https://example.com').text
        self.assertIn('<form id="shared" >', login())  # On from the start, without access codes.
        self.assertIn('<form id="sign" hidden>', login())
        self.assertEqual(self.post('security/password-off').status_code, 200)
        check_secure.s.build()
        self.fresh_device()
        self.assertEqual(self.sign_in('anything'), 403)
        self.assertIn('<form id="shared" hidden>', login())

    def test_password_guessing_is_stopped(self):
        self.fresh_device()
        for _ in range(6):
            self.assertEqual(self.sign_in('guess'), 403)
        self.assertEqual(self.sign_in('guess'), 429)

    def test_old_roles_upgrade(self):
        with app.db() as c:
            c.execute("INSERT INTO users(email,role,keyhash) VALUES('old@example.com','viewer','x')")
            c.execute("INSERT INTO users(email,role,keyhash,active) VALUES('gone@example.com','staff','x',0)")
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual({tuple(r) for r in c.execute("SELECT role,active FROM users WHERE email<>'owner@example.com'")},{('readonly',1),('readonly',0)})
