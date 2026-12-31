import smtplib
import unittest
from unittest.mock import patch

import app
import check_secure


class Autopilot(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll

    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        self.smtp = app.smtplib.SMTP_SSL.return_value.__enter__.return_value
        self.engine = self.client.application.autopilot
        # Notices share the fake mail server. Keep them out of campaign counts.
        self.real_notify, self.engine.notify = self.engine.notify, lambda *a: None
        self.post('api/mail/connect', email='owner@example.com', provider='Hostinger', password='example-password')
        self.post('api/import', csv='Email Address;First Name\n'+''.join(f'p{i}@example.com;P{i}\n' for i in range(5)),
                  permission='opt_in', list='Retail')
        self.cid = self.campaign()

    def campaign(self, body='Hi {{first_name}}'):
        return self.post('api/campaign', name='A', sender_name='S', sender_company='C', objective='O',
                         subject='Hello', body=body).json['id']

    def launch(self, cid=None, **kw):
        cid = cid or self.cid
        return self.post('api/run/launch', **{**dict(campaign_id=cid, sender='owner@example.com', list='Retail', days=30,
                         address='1 Example Street, Town', auto=True, office=False, tz='UTC'), **kw})

    def drain(self, times=12):
        for _ in range(times):
            self.engine.draft_tick()
            self.engine.send_tick()
            self.timer.return_value += 61

    def counts(self, cid=None):
        return self.engine.progress()['counts'].get(cid or self.cid, {})

    def status(self):
        return self.engine.runs()[0]

    def test_full_campaign(self):
        self.assertEqual(self.launch().status_code, 400)  # Preview comes first.
        self.assertEqual(len(self.post('api/run/preview', campaign_id=self.cid, list='Retail').json['drafts']), 3)
        self.assertEqual(self.launch(address='').status_code, 400)
        self.assertEqual(self.launch().status_code, 200)
        self.drain()
        self.assertEqual(self.counts(), {'sent': 5})
        self.assertEqual(self.status()['status'], 'done')
        mails = [c.args[0] for c in self.smtp.send_message.call_args_list]
        self.assertEqual(len({m['To'] for m in mails}), 5)
        self.assertIn('1 Example Street', mails[0].get_content())
        # A second campaign respects the gap, then may contact the same people.
        self.assertEqual(self.engine.eligible(99, 'Retail', 30), 0)
        self.timer.return_value += 31*86400
        self.assertEqual(self.engine.eligible(99, 'Retail', 30), 5)

    def test_unsubscribe(self):
        self.post('api/run/preview', campaign_id=self.cid)
        self.launch()
        self.drain(1)
        mail = self.smtp.send_message.call_args.args[0]
        path = mail['List-Unsubscribe'].strip('<>').removeprefix('https://example.com')
        guest = self.client.application.test_client()
        self.assertEqual(guest.get(path, base_url='https://example.com').status_code, 200)
        self.assertEqual(app.state()['suppression'], [])
        self.assertEqual(guest.post(path+'0', base_url='https://example.com').status_code, 404)
        self.assertEqual(guest.post(path, base_url='https://example.com', data={'List-Unsubscribe': 'One-Click'}).status_code, 200)
        self.assertEqual(app.state()['suppression'], [{'email': mail['To']}])

    def test_limit_and_pacing(self):
        self.assertEqual(self.post('api/run/limit', email='owner@example.com', daily=2).status_code, 200)
        self.post('api/run/preview', campaign_id=self.cid)
        self.launch()
        self.engine.draft_tick()
        self.engine.send_tick()
        self.engine.send_tick()
        self.assertEqual(self.counts()['sent'], 1)
        self.drain()
        self.assertEqual(self.counts()['sent'], 2)
        self.timer.return_value += 86400
        self.drain(3)
        self.assertEqual(self.counts()['sent'], 4)

    def test_failures(self):
        self.post('api/run/preview', campaign_id=self.cid)
        self.launch()
        self.smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b'no')
        self.drain(2)
        self.assertEqual(self.status()['status'], 'paused')
        self.assertNotIn('uncertain', self.counts())  # Nobody is lost to a login problem.
        self.smtp.login.side_effect = None
        self.smtp.send_message.side_effect = [smtplib.SMTPRecipientsRefused({'x': (550, b'unknown')}), TimeoutError(), None, None, None]
        self.post('api/run/resume', campaign_id=self.cid)
        self.drain()
        self.assertEqual(self.counts(), {'failed': 1, 'uncertain': 1, 'sent': 3})

    def test_refusal_streak_pauses(self):
        self.post('api/run/preview', campaign_id=self.cid)
        self.launch()
        self.smtp.send_message.side_effect = smtplib.SMTPRecipientsRefused({'x': (550, b'quota')})
        self.drain(6)
        self.assertEqual(self.status()['status'], 'paused')

    def test_ai_outage_pauses(self):
        cid = self.campaign('{{personalized_reason}}')
        with patch('app.ai_reason', return_value='You asked for a demo.'):
            self.post('api/run/preview', campaign_id=cid)
            self.launch(cid)
        self.post('api/import', csv='email\n'+''.join(f'q{i}@example.com\n' for i in range(9)), permission='opt_in', list='Retail')
        with patch('app.ai_reason', side_effect=ValueError('Provider down')):
            for _ in range(8):
                self.engine.draft_tick()
        self.assertEqual((self.status()['status'], self.status()['error']), ('paused', 'Provider down'))
        self.assertNotIn('failed', self.counts(cid))

    def test_review_mode_schedule_and_edit(self):
        self.post('api/run/preview', campaign_id=self.cid)
        later = self.start+7200
        self.launch(auto=False, start_at=later)
        self.drain(6)
        self.assertEqual(self.counts(), {'review': 5})
        edit = dict(id=self.cid, name='A', sender_name='S', sender_company='C', objective='O', subject='New', body='B')
        self.assertEqual(self.post('api/campaign', **edit).status_code, 400)
        self.assertEqual(self.post('api/run/approve', campaign_id=self.cid).json['approved'], 5)
        self.drain(2)
        self.assertNotIn('sent', self.counts())
        self.timer.return_value = later
        self.drain(6)
        self.assertEqual(self.counts(), {'sent': 5})

    def test_office_hours(self):
        run = dict(start_at=0, office=1, tz='UTC')
        self.timer.return_value = 1000008000  # Sunday 04:00
        self.assertFalse(self.engine.open_now(run))
        self.timer.return_value = 1000116000  # Monday 10:00
        self.assertTrue(self.engine.open_now(run))

    def test_notices(self):
        notes = []
        self.engine.notify = lambda *a: notes.append(a)
        self.post('api/run/preview', campaign_id=self.cid)
        self.launch()
        self.post('api/run/pause', campaign_id=self.cid)
        self.assertEqual(notes, [])  # No email when a person pauses it.
        self.post('api/run/resume', campaign_id=self.cid)
        self.smtp.login.side_effect = smtplib.SMTPAuthenticationError(535, b'no')
        self.drain(1)
        self.smtp.login.side_effect = None
        self.post('api/run/resume', campaign_id=self.cid)
        self.drain()
        self.assertEqual([n[0] for n in notes], ['campaign paused', 'campaign finished'])
        self.assertIn('5 emails sent', notes[1][1])

    def test_notice_reaches_every_owner(self):
        with app.db() as c:
            c.execute('UPDATE team_policy SET only_owner=0')
            c.execute("INSERT INTO users(email,role,keyhash) VALUES('b@example.com','owner','x')")
            c.execute("INSERT INTO users(email,role,keyhash,active) VALUES('gone@example.com','owner','x',0)")
        with patch('secure.threading.Thread') as thread:
            self.real_notify('test', 'Hello')
            thread.call_args.kwargs['target']()
        self.assertEqual({c.args[0]['To'] for c in self.smtp.send_message.call_args_list}, {'owner@example.com', 'b@example.com'})

    @patch('secure.wa.verify_registration_response')
    def test_second_device(self, verify):
        verify.return_value.credential_public_key = b'test'
        verify.return_value.sign_count = 0
        for ident in (b'laptop', b'phone'):
            verify.return_value.credential_id = ident
            self.post('security/register')
            self.assertEqual(self.post('security/finish', credential={}).status_code, 200)
        with app.db() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM passkeys').fetchone()[0], 2)
        self.post('security/remove-passkey')
        with app.db() as c:
            self.assertEqual(c.execute('SELECT COUNT(*) FROM passkeys').fetchone()[0], 0)
