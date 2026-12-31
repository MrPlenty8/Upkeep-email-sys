import unittest
from unittest.mock import patch
import owner_pair
import check_secure

class Pair(check_secure.Security):
    def test_console(self):
        for _ in range(6):
            self.post('auth/key')
        with patch.object(owner_pair,'render',return_value='bad'),self.assertRaises(SystemExit):
            owner_pair.pair()
        def scan(uri):
            self.otp=owner_pair.pyotp.parse_uri(uri)
            return self.otp.at(self.start)
        with patch.object(owner_pair,'render',side_effect=scan),patch('builtins.print'):
            owner_pair.pair()
            with self.assertRaises(SystemExit):
                owner_pair.pair()
        del self.key['setup']
        self.assertEqual(self.post('auth/key',code=self.otp.at(self.start),**self.key).status_code,403)
        self.timer.return_value+=30
        self.assertEqual(self.post('auth/key',code=self.otp.at(self.start+30),**self.key).status_code,200)
