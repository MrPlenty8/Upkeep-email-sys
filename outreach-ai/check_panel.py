import check_secure
import app
from unittest.mock import patch


class Panel(check_secure.Security):
    def get(self, path):
        return self.client.get(path,base_url='https://example.com',headers=self.headers)

    @patch('app.ai_reason')
    def test_permissions(self, reason):
        self.assertEqual(self.post('api/ai/test',provider='deepseek').status_code,401)
        self.assertEqual(self.get('/ai').location,'/login?next=ai')
        self.enroll()
        self.assertIn('href="/ai">AI Integration',self.get('/').text)
        page=self.get('/ai')
        self.assertEqual(page.status_code,200)
        self.assertIn('id="aiKey"',page.text)
        self.assertNotIn('<script>',page.text)
        for role in ('manager','staff','viewer'):
            with app.db() as c:
                c.execute('UPDATE users SET role=?',(role,))
            self.assertEqual(self.get('/ai').status_code,403)
            self.assertNotIn('AI Integration',self.get('/').text)
            self.assertEqual(self.get('/api/ai/status').status_code,403)
            for op in ('test','activate'):
                self.assertEqual(self.post('api/ai/'+op,provider='deepseek').status_code,403)
        reason.assert_not_called()

    @patch('app.ai_reason')
    def test_save(self, reason):
        self.enroll()
        key='fake-test-secret-123'
        data=dict(provider='opencode-go',key=key)
        self.assertEqual(self.post('api/ai/test',**data).status_code,400)
        result=self.post('api/ai/test',confirmed=True,**data)
        self.assertNotIn(key,result.text)
        self.assertEqual(reason.call_args.args[2],['opencode-go',app.GO_MODEL,key])
        ticket=result.json['ticket']
        self.assertEqual(self.post('api/ai/activate',ticket='invalid').status_code,400)
        self.assertTrue(self.post('api/ai/activate',ticket=ticket).json['active'])
        self.assertEqual(self.post('api/ai/activate',ticket=ticket).status_code,400)
        reason.side_effect=ValueError('Provider unavailable')
        self.assertEqual(self.post('api/ai/test',provider='deepseek',key=key).status_code,400)
        self.assertEqual(self.get('/api/ai/status').json,dict(active=True,model=app.GO_MODEL,provider='OpenCode Go'))
        state=self.get('/api/state')
        self.assertIn('OpenCode Go',state.text)
        self.assertNotIn(key,state.text)
        self.assertNotIn(key,self.post('security/list').text)
        with app.db() as c:
            self.assertNotIn(key.encode(),c.execute('SELECT sealed FROM ai_settings').fetchone()[0])
        with patch('app.generate',return_value={'generated':True}) as gen:
            self.post('api/generate',campaign_id=1,contact_id=1)
            self.assertEqual(gen.call_args.args[2],['opencode-go',app.GO_MODEL,key])
        self.timer.return_value+=301
        self.assertEqual(self.get("/ai").location,"/login?next=ai")
        self.assertEqual(self.post('api/ai/test',confirmed=True,**data).status_code,428)
