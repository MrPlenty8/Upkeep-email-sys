import unittest
import smtplib
from unittest.mock import patch
import app
import check_secure


class Workspace(unittest.TestCase):
    post=check_secure.Security.post
    enroll=check_secure.Security.enroll
    def setUp(self):
        check_secure.Security.setUp(self)
        self.enroll()
        self.mail=dict(email='owner@example.com',provider='Hostinger',password='test-private-credential')
        self.campaign=dict(name='Demo',sender_name='Sam',sender_company='Example',objective='Show product',
                           subject='Hi {{first_name}}',body='Try it with us.')
        self.cid=self.post('api/campaign',**self.campaign).json['id']

    def state(self):
        return self.client.get('/api/state',base_url='https://example.com',headers=self.headers).json

    @patch('app.smtplib.SMTP_SSL')
    def test_mail(self,smtp):
        server=smtp.return_value.__enter__.return_value
        self.assertEqual(self.post('api/mail/connect',**self.mail).status_code,200)
        server.send_message.assert_not_called()
        self.assertEqual(self.state()['mailboxes'][0]['email'],self.mail['email'])
        self.assertNotIn(self.mail['password'],str(self.state()))
        with app.db() as c:
            self.assertNotIn(self.mail['password'].encode(),c.execute('SELECT sealed FROM mailboxes').fetchone()[0])
        server.login.side_effect=smtplib.SMTPAuthenticationError(535,b'invalid')
        self.assertEqual(self.post('api/mail/connect',email=self.mail['email'],provider='Hostinger',password='other').status_code,400)
        self.assertEqual(self.post('api/mail/check',email=self.mail['email']).status_code,400)
        self.assertFalse(self.state()['mailboxes'][0]['check']['ok'])
        server.login.side_effect=None
        self.post('api/mail/check',email=self.mail['email'])
        server.login.assert_called_with(self.mail['email'],self.mail['password'])
        self.post('api/mail/connect',**dict(self.mail,email='other@example.com'))
        self.assertEqual(len(self.state()['mailboxes']),2)
        self.post('api/import',csv='email,permission\nlead@example.com,opt_in\n')
        self.post('api/generate',campaign_id=self.cid,contact_id=1)
        self.assertEqual(self.post('api/send',id=1,email=self.mail['email']).status_code,400)
        server.send_message.assert_not_called()
        self.post('api/approve',id=1)
        self.assertEqual(self.post('api/send',id=1,email='unknown@example.com').status_code,400)
        self.assertTrue(self.post('api/send',id=1,email='other@example.com').json['sent'])
        self.assertEqual(server.send_message.call_args.args[0]['From'],'other@example.com')
        self.assertEqual(self.state()['messages'][0]['sender_email'],'other@example.com')
        self.post('api/mail/remove',email=self.mail['email'])
        self.assertEqual(len(self.state()['mailboxes']),1)

    @patch('app.smtplib.SMTP_SSL')
    def test_permissions_and_limits(self,smtp):
        self.assertEqual(self.post('api/mail/connect',**dict(self.mail,provider='invalid')).status_code,400)
        self.timer.return_value+=301
        self.assertEqual(self.post('api/mail/connect',**self.mail).status_code,428)
        with app.db() as c:
            c.execute("UPDATE users SET role='manager'")
        self.assertEqual(self.post('api/mail/connect',**self.mail).status_code,403)
        smtp.assert_not_called()

    @patch('app.ai_json')
    def test_propose_then_save(self,ai):
        self.post('api/import',csv='email,permission\nlead@example.com,opt_in\n')
        self.post('api/generate',campaign_id=self.cid,contact_id=1)
        ai.return_value=dict(self.campaign,subject='New offer',body='Hi {{first_name}}!')
        proposal=self.post('api/compose',instruction='Make it friendly',**self.campaign).json
        self.assertNotIn('lead@example.com',str(ai.call_args))
        self.assertEqual(self.state()['campaigns'][0]['subject'],self.campaign['subject'])
        self.post('api/campaign',**{**self.campaign,**proposal,'id':self.cid})
        self.assertEqual(self.state()['campaigns'][0]['subject'],'New offer')
        self.assertEqual(self.state()['messages'][0]['subject'],'Hi there')
        ai.return_value['body']='{{bad}}'
        self.assertEqual(self.post('api/compose',instruction='Rewrite').status_code,400)

    @patch('app.ai_json')
    def test_plan(self,ai):
        self.post('api/import',csv='email\nlead@example.com\n',permission='opt_in',list='Shops')
        ai.return_value=dict(self.campaign,body='Hi\n\nBye',list='Shops',days='x',office=True,start='2027-01-04T09:00')
        plan=self.post('api/compose',instruction='Email shops on Monday',plan=True,now='now').json
        self.assertEqual((plan['list'],plan['days'],plan['start']),('Shops',30,'2027-01-04T09:00'))
        self.assertEqual(plan['body'],'Hi\n\n{{personalized_reason}}\n\nBye')
        self.assertEqual(ai.call_args.args[1]['available_lists'],[{'name':'Shops','size':1}])
        self.assertNotIn('lead@example.com',str(ai.call_args))
        self.assertEqual(self.state()['runs'],[])
        ai.return_value['list']='Invented'
        self.assertEqual(self.post('api/compose',instruction='x',plan=True).status_code,400)
