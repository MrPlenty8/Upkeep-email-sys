import unittest,os,json,io
from unittest.mock import patch
import app

class Go(unittest.TestCase):
    def reason(self):
        with patch.dict(os.environ,AI_PROVIDER='opencode-go',OPENCODE_API_KEY='example',DEEPSEEK_API_KEY='other'):
            return app.ai_reason(dict(company='Company',role='Rep',notes='demo'),dict(sender_company='Sender',objective='Demo'))

    @patch('app.urllib.request.urlopen')
    def test_go(self,mock):
        usage={k:dict(status='ok',percent=1) for k in ('rolling','weekly','monthly')}
        mock.side_effect=[io.BytesIO(json.dumps(dict(usage=usage)).encode()),io.BytesIO(json.dumps({'choices':[{'message':{'content':'{"reason":"Requested demo."}'}}]}).encode())]
        self.assertEqual(self.reason(),'Requested demo.')
        req=mock.call_args.args[0]
        self.assertEqual(req.full_url,'https://opencode.ai/inference/go/openai/v1/chat/completions')
        self.assertEqual(req.headers['Authorization'],'Bearer example')
        self.assertEqual(json.loads(req.data)['model'],'deepseek-v4.1-flash')

    @patch('app.urllib.request.urlopen')
    def test_limit(self,mock):
        mock.side_effect=[io.BytesIO(b'{"usage":{"rolling":{"status":"rate-limited"}}}')]
        with self.assertRaisesRegex(ValueError,'allowance'):
            self.reason()
        self.assertEqual(mock.call_count,1)
