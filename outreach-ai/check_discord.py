import io
import json
import unittest
import urllib.error
from unittest.mock import patch

import app
import check_requests
import check_secure
import discord_alerts

HOOK = 'https://discord.com/api/webhooks/123456789012345678/' + 'aB3_-' * 13


class Discord(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll
    website = check_requests.Requests.website
    FORM = check_requests.Requests.FORM

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        send = patch.object(discord_alerts, 'post')
        self.sent = send.start()
        self.addCleanup(send.stop)
        self.alerts = self.client.application.alerts

    def connect(self):
        self.assertEqual(self.post('api/discord/connect', url=HOOK).status_code, 200)
        self.alerts.tick()
        self.sent.reset_mock()

    def told(self):
        self.alerts.tick()
        return '\n'.join(call.args[1] for call in self.sent.call_args_list)

    def failure(self, code, headers=None):
        self.sent.side_effect = urllib.error.HTTPError(HOOK, code, 'x', headers or {}, io.BytesIO())

    def waiting(self):
        with app.db() as c:
            return c.execute('SELECT count(*) FROM notices').fetchone()[0]

    def test_webhook_is_private_and_only_discord(self):
        for bad in ('', None, 7, 'http' + HOOK[5:], HOOK.replace('discord.com', 'discord.com.evil.example'),
                    HOOK.replace('discord.com', 'evil.example'), HOOK + '?x=1', HOOK + '\n/x', 'https://a@evil.example/' + HOOK):
            self.assertEqual(self.post('api/discord/connect', url=bad).status_code, 400, bad)
        self.sent.assert_not_called()
        self.assertEqual(self.post('api/discord/test').status_code, 400)
        self.connect()
        state = self.client.get('/api/state', base_url='https://example.com', headers=self.headers)
        self.assertTrue(state.json['discord']['connected'])
        self.assertNotIn(HOOK[-20:], state.text)
        self.assertNotIn(HOOK[-20:].encode(), app.DB.read_bytes())
        self.timer.return_value += 301
        self.assertEqual(self.post('api/discord/remove').status_code, 428)

    def test_strangers_cannot_change_it(self):
        self.headers = {'Origin': 'https://example.com'}
        self.client = self.client.application.test_client()
        for op in ('connect', 'test', 'remove'):
            self.assertEqual(self.post('api/discord/' + op, url=HOOK).status_code, 401)

    def test_activity_is_reported_without_client_details(self):
        self.connect()
        self.assertEqual(self.website(item='@everyone **Cement** https://evil.example', email='zoe@example.com').status_code, 201)
        self.website()  # the same request again
        self.post('auth/key', email='x', key='x')
        text = self.told()
        self.assertEqual(text.count('WEB-00001'), 1)
        self.assertIn('Lubumbashi', text)
        self.assertIn('09 Sep 01:46 UTC', text)
        self.assertIn('Failed login', text)
        for hidden in ('Zoé', '970', 'zoe@', '@everyone', '**', 'https://'):
            self.assertNotIn(hidden, text)
        self.assertEqual(self.waiting(), 0)

    def test_nothing_is_lost_when_discord_fails(self):
        self.connect()
        self.website()
        self.failure(429, {'Retry-After': '7'})
        self.assertEqual(self.alerts.tick(), 7)
        self.failure(500)
        self.assertGreater(self.alerts.tick(), 7)
        self.failure(404)
        self.assertEqual(self.alerts.tick(), 600)
        self.assertEqual(self.waiting(), 1)
        self.sent.side_effect = None
        self.sent.reset_mock()
        self.assertIn('WEB-00001', self.told())
        self.assertEqual(self.waiting(), 0)

    def test_long_queue_fits_discord(self):
        self.connect()
        with app.db() as c:
            for n in range(60):
                discord_alerts.add(c, f'{n} ' + '*' * 300)
        for _ in range(40):
            self.alerts.tick()
        self.assertEqual(self.waiting(), 0)
        self.assertLess(max(len(call.args[1]) for call in self.sent.call_args_list), 2000)

    def test_campaign_emails_are_counted(self):
        self.connect()
        with app.db() as c:
            c.execute("INSERT INTO contacts(id,email,permission) VALUES(1,'a@example.com','opt_in')")
            c.execute("INSERT INTO campaigns(id,name) VALUES(1,'x')")
            c.execute("INSERT INTO messages(campaign_id,contact_id,subject,body,status,sent_at) VALUES(1,1,'s','b','sent',?)", (self.start+60,))
        self.timer.return_value += 301
        self.assertIn('1 email sent', self.told())
        self.sent.reset_mock()
        self.timer.return_value += 301
        self.assertEqual(self.told(), '')

    def test_turning_it_off_is_announced(self):
        self.connect()
        self.assertEqual(self.post('api/discord/remove').status_code, 200)
        self.assertIn('turned off by owner', self.sent.call_args.args[1])
        self.website()
        self.assertEqual(self.waiting(), 0)

    def test_request_sent_to_discord(self):
        patch.stopall()
        with patch.object(discord_alerts.opener, 'open') as opened:
            type(self).real(HOOK, 'hello')
        request = opened.call_args.args[0]
        self.assertEqual((request.full_url, request.get_method()), (HOOK, 'POST'))
        self.assertEqual(json.loads(request.data)['allowed_mentions'], {'parse': []})

    real = staticmethod(discord_alerts.post)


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
