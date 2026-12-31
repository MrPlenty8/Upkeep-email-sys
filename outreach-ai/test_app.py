import unittest,tempfile,os
from pathlib import Path
from unittest.mock import patch,MagicMock
import app
class TestApp(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();app.DB=Path(self.tmp.name)/'test.db';app.init()
        self.csv='email,first_name,company,role,notes,permission\na@example.com,Ada,Acme,Owner,Requested demo,opt_in\n'
        app.import_csv(self.csv)
        with app.db() as c:c.execute('INSERT INTO campaigns(name,sender_name,sender_company,objective,subject,body) VALUES(?,?,?,?,?,?)',('Intro','Sam','Business','Demo','Hi {{first_name}}','Hello {{first_name}} at {{company}}'))
    def tearDown(self):self.tmp.cleanup()
    def test_import(self):
        self.assertEqual(app.import_csv(self.csv),{'added':0,'skipped':1});self.assertEqual(app.import_csv('email,permission\nb@example.com,unknown\n'),{'added':0,'skipped':1})
    def test_generate(self):
        self.assertTrue(app.generate(1,1)['generated']);self.assertTrue(app.generate(1,1)['skipped'])
        with app.db() as c:m=c.execute('SELECT * FROM messages').fetchone();self.assertEqual(m['subject'],'Hi Ada');self.assertIn('unsubscribe',m['body'])
    def test_approval_required(self):
        app.generate(1,1)
        with self.assertRaises(ValueError):app.send(1)
    def test_suppression(self):
        app.generate(1,1)
        with app.db() as c:c.execute("UPDATE messages SET status='approved'");c.execute("INSERT INTO suppression VALUES('a@example.com')")
        with self.assertRaisesRegex(ValueError,'suppressed'):app.send(1)
    @patch('app.smtplib.SMTP_SSL')
    def test_delivery(self,mock):
        app.generate(1,1)
        with app.db() as c:c.execute("UPDATE messages SET status='approved'")
        with patch.dict(os.environ,{'SMTP_HOST':'example.com','SMTP_USER':'sender@example.com','SMTP_PASSWORD':'test','SMTP_FROM':'sender@example.com'}):self.assertTrue(app.send(1)['sent'])
        mock.return_value.__enter__.return_value.send_message.assert_called_once()
        with self.assertRaises(ValueError):app.send(1)
    @patch('app.urllib.request.urlopen')
    def test_ai(self,mock):
        import json,io
        mock.return_value.__enter__.return_value=io.BytesIO(json.dumps({'choices':[{'message':{'content':'{"reason":"You requested a demo."}'}}]}).encode())
        with app.db() as c: contact=c.execute('SELECT * FROM contacts').fetchone();campaign=c.execute('SELECT * FROM campaigns').fetchone()
        with patch.dict(os.environ,{'DEEPSEEK_API_KEY':'fake'}):self.assertEqual(app.ai_reason(contact,campaign),'You requested a demo.')
if __name__=='__main__':unittest.main()
