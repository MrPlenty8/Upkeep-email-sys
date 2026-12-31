import os
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
import app
import hosted


class AccessTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with patch.dict(os.environ, ACCESS_TEAM='test', ACCESS_AUD='dashboard',
                        EDITORS='admin@example.com', VIEWERS='view@example.com'):
            with patch.object(jwt, 'PyJWKClient') as keys:
                keys.return_value.get_signing_key_from_jwt.return_value = Mock(key=self.key.public_key())
                db = patch.object(app, 'DB', Path(directory.name)/'test.db')
                db.start()
                self.addCleanup(db.stop)
                self.client = hosted.create_app().test_client()

    def headers(self, email, **changes):
        claims = dict(email=email, iss='https://test.cloudflareaccess.com',
                      aud='dashboard', exp=int(time.time())+600)
        claims.update(changes)
        return {'Cf-Access-Jwt-Assertion': jwt.encode(claims, self.key, algorithm='RS256')}

    def test_denied(self):
        for headers in [{}, self.headers('other@example.com'),
                        self.headers('admin@example.com', exp=1),
                        self.headers('admin@example.com', aud='another'),
                        self.headers('admin@example.com', iss='wrong')]:
            self.assertEqual(self.client.get('/', headers=headers).status_code, 403)

    def test_roles(self):
        for user, status in [('view', 403), ('admin', 200)]:
            headers = self.headers(user+'@example.com')
            page = self.client.get('/', headers=headers).text
            self.assertEqual(self.client.get('/api/state', headers=headers).status_code, 403)
            headers['X-App-Token'] = re.search("const token='([^']+)'", page)[1]
            self.assertEqual(self.client.get('/api/state', headers=headers).status_code, 200)
            result = self.client.post('/api/suppress', json={'email':'a@example.com'}, headers=headers)
            self.assertEqual(result.status_code, status)
