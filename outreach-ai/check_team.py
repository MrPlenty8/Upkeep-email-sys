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
        self.owner=self.client
        self.owner_headers=self.headers.copy()
        self.email='invitee@example.com'

    def invite(self):
        response=self.post('security/invite',email=self.email,enable_team=True)
        self.assertEqual(response.status_code,200)
        token=urlsplit(response.json['secret']).fragment.removeprefix('invite=')
        self.assertNotIn(token,str(self.post('security/list').json))
        return dict(email=self.email,invite=token)

    def test_replace_cancel_and_expire(self):
        old=self.invite()
        current=self.invite()
        self.assertEqual(self.post('auth/join-options',**old).status_code,403)
        self.assertEqual(self.post('auth/join-options',**current).status_code,200)
        self.post('security/cancel',email=self.email)
        self.assertEqual(self.post('auth/join-options',**current).status_code,403)
        link=self.invite()
        self.timer.return_value+=86401
        self.assertEqual(self.post('auth/join-options',**link).status_code,403)

    @patch('secure.wa.verify_registration_response')
    def test_everyone_is_owner(self,register):
        link=self.invite()
        self.client=self.owner.application.test_client()
        self.assertEqual(self.post('auth/join-options',**link).json['authenticatorSelection']['userVerification'],'required')
        register.return_value.credential_id=b'fake'
        register.return_value.credential_public_key=b'test'
        register.return_value.sign_count=0
        self.assertEqual(self.post('auth/join',credential={},**link).status_code,200)
        self.assertTrue(register.call_args.kwargs['require_user_verification'])
        self.assertEqual(self.post('auth/join-options',**link).status_code,403)
        with self.client.session_transaction(base_url='https://example.com') as session:
            self.headers['X-App-Token']=session['csrf']
        team=self.post('security/list').json
        self.assertTrue(team['owner'])
        self.assertEqual({a['role'] for a in team['accounts']},{'owner'})
        self.assertEqual(self.post('security/remove-passkey').status_code,403)  # Would lock them out.
        self.assertEqual(self.post('security/invite',email='x@example.com').status_code,200)
        page=self.client.get('/',base_url='https://example.com')
        self.assertIn('smtpForm',page.text)
        self.assertEqual(self.client.get('/ai',base_url='https://example.com').status_code,200)
        self.assertEqual(self.post('api/ai/activate',ticket='x').status_code,400)
        self.assertEqual(self.post('api/approve',id=1).status_code,200)
        for op in ('suspend','remove'):  # The recovery account and your own stay in place.
            self.assertEqual(self.post('security/'+op,email='owner@example.com').status_code,403)
            self.assertEqual(self.post('security/'+op,email=self.email).status_code,403)
        self.owner.post('/security/suspend',base_url='https://example.com',headers=self.owner_headers,json={'email':self.email})
        self.assertEqual(self.post('security/list').status_code,401)

    def test_old_roles_upgrade(self):
        with app.db() as c:
            c.execute("INSERT INTO users(email,role,keyhash) VALUES('old@example.com','viewer','x')")
            c.execute("INSERT INTO users(email,role,keyhash,active) VALUES('gone@example.com','staff','x',0)")
        check_secure.s.build()
        with app.db() as c:
            self.assertEqual({tuple(r) for r in c.execute("SELECT role,active FROM users WHERE email<>'owner@example.com'")},{('owner',1),('owner',0)})
