import hashlib
import hmac
import json
import os
import unittest
from unittest.mock import patch

import app
import check_secure

SECRET = 'test-only-secret-0123456789abcdef-0123'
EXAMPLE = {'type': 'request.created', 'request': {
    'id': '7b1c4a52-0d3e-4c55-9a53-5f0a6c1f2e10', 'ref': 'REQ-00042', 'submitted_at': '2026-12-31T12:00:00Z',
    'contact': {'name': 'Example Person', 'company': '', 'email': 'person@example.com', 'phone': '+243000000000',
                'preferred_channel': 'whatsapp'},
    'consent': {'email': True, 'sms': False, 'whatsapp': True, 'marketing': False},
    'destination': {'city': 'Lubumbashi', 'country': 'DR Congo', 'address': ''},
    'required_date': None, 'currency': 'ZAR', 'details': '',
    'items': [{'description': 'Cement', 'quantity': '9', 'unit': 'each', 'specifications': ''}],
    'file_count': 1, 'admin_url': 'https://upkip.example/ops/rfqs/7b1c4a52-0d3e-4c55-9a53-5f0a6c1f2e10'}}


class Requests(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll

    def setUp(self):
        check_secure.Security.setUp(self)
        env = patch.dict(os.environ, INTAKE_SECRET=SECRET)
        env.start()
        self.addCleanup(env.stop)

    def deliver(self, message, secret=SECRET, age=0, tamper=b''):
        raw = json.dumps(message).encode()
        stamp = str(int(self.timer.return_value) - age)
        signature = hmac.new(secret.encode(), stamp.encode() + b'.' + raw, hashlib.sha256).hexdigest()
        return self.client.post('/intake/requests', base_url='https://example.com', data=raw + tamper,
                                headers={'Content-Type': 'application/json', 'X-Upkip-Timestamp': stamp,
                                         'X-Upkip-Signature': signature})

    def requests(self):
        return self.client.get('/api/state', base_url='https://example.com', headers=self.headers).json['requests']

    def test_received_once_and_never_a_contact(self):
        self.assertEqual(self.deliver(EXAMPLE).status_code, 201)
        again = self.deliver(EXAMPLE)
        self.assertEqual((again.status_code, again.json['duplicate']), (200, True))
        with app.db() as c:
            self.assertEqual(c.execute('SELECT count(*) FROM contacts').fetchone()[0], 0)
        self.enroll()
        self.assertEqual([r['ref'] for r in self.requests()], ['REQ-00042'])

    def test_rejects_what_upkip_did_not_sign(self):
        for bad in (dict(secret='x' * 40), dict(age=301), dict(age=-301), dict(tamper=b' ')):
            self.assertEqual(self.deliver(EXAMPLE, **bad).status_code, 401, bad)
        with patch.dict(os.environ, INTAKE_SECRET=''):
            self.assertEqual(self.deliver(EXAMPLE, secret='').status_code, 503)

    def test_rejects_bad_content(self):
        for change in ({'admin_url': 'javascript:alert(1)'}, {'items': []}, {'contact': None}, {'ref': ''}):
            bad = {**EXAMPLE, 'request': {**EXAMPLE['request'], **change}}
            self.assertEqual(self.deliver(bad).status_code, 422, change)
        self.assertEqual(self.deliver([]).status_code, 422)

    def test_deleted_stays_deleted(self):
        self.deliver(EXAMPLE)
        gone = {'type': 'request.deleted', 'request': {'id': EXAMPLE['request']['id']}}
        self.assertEqual(self.deliver(gone).status_code, 200)
        self.deliver(EXAMPLE)
        with app.db() as c:
            self.assertEqual(tuple(c.execute('SELECT payload,deleted FROM client_requests').fetchone()), (None, 1))

    def test_handling(self):
        self.deliver(EXAMPLE)
        self.enroll()
        key = EXAMPLE['request']['id']
        self.assertEqual(self.post('api/request-status', id=key, handling='contacted').status_code, 200)
        self.assertEqual(self.requests()[0]['handling'], 'contacted')
        self.assertEqual(self.post('api/request-status', id=key, handling='other').status_code, 400)

    def test_background_refresh_does_not_keep_people_signed_in(self):
        self.enroll()
        idle = getattr(check_secure.s, 'IDLE', 900)
        def feed():
            return self.client.get('/api/requests', base_url='https://example.com', headers=self.headers)
        self.timer.return_value += idle-10
        self.assertEqual((feed().status_code, feed().headers['X-Background']), (200, '1'))
        self.timer.return_value += 11
        self.assertEqual(feed().status_code, 401)

    def test_limits_and_other_routes_stay_protected(self):
        big = {**EXAMPLE, 'padding': 'x' * 262_144}
        self.assertEqual(self.deliver(big).status_code, 413)
        self.assertEqual(self.client.get('/api/requests', base_url='https://example.com').status_code, 401)
        self.assertEqual(self.client.post('/api/request-status', base_url='https://example.com', json={}).status_code, 403)

    def test_key_created_in_the_dashboard(self):
        os.environ['INTAKE_SECRET'] = ''
        self.assertEqual(self.post('api/intake-key').status_code, 401)
        self.enroll()
        self.assertEqual(self.deliver(EXAMPLE).status_code, 503)
        first, second = (self.post('api/intake-key').json['key'] for _ in range(2))
        self.assertEqual(self.deliver(EXAMPLE, secret=first).status_code, 401)  # Replaced.
        self.assertEqual(self.deliver(EXAMPLE, secret=second).status_code, 201)
        state = self.client.get('/api/state', base_url='https://example.com', headers=self.headers)
        self.assertEqual(state.json['intake'], {'ready': True, 'server': False})
        self.assertNotIn(second, state.text)
        with app.db() as c:
            self.assertNotIn(second.encode(), c.execute('SELECT sealed FROM intake_key').fetchone()[0])
        self.timer.return_value += 301
        self.assertEqual(self.post('api/intake-key').status_code, 428)
        os.environ['INTAKE_SECRET'] = SECRET
        self.assertEqual(self.deliver(EXAMPLE).status_code, 200)
