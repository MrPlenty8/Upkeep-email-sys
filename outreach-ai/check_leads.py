import unittest
from unittest.mock import patch

import app
import check_autopilot
import check_secure
import leads

SITES = {
    'https://gold.example/': '<title>Gold House</title><p>Gold House buys gold in Sandton. Ask for Thandi.</p><a href="/contact">Contact</a>',
    'https://gold.example/contact': '<p>Thandi</p><a href="mailto:Sales@gold.example?subject=x">Mail</a> logo@2x.png',
    'https://ring.example/': '<title>Ring Shop</title><script>x@hidden.example</script>Ring Shop info@ring.example',
    'https://none.example/': '<title>No address</title>',
}


def fetch(url):
    if url not in SITES:
        raise ValueError('missing')
    return url, SITES[url]


def judge(system, data, config=None, tokens=300):
    site = data['website']['address']
    if 'gold' in site:
        return dict(fits=True, company='Gold House', category='Buyers', email='sales@gold.example', contact_name='Thandi', notes='Buys gold.')
    return dict(fits=True, company='Invented Ltd', category='Nonsense', email='owner@made-up.example', contact_name='Bob', notes='')


class Leads(unittest.TestCase):
    post = check_secure.Security.post
    enroll = check_secure.Security.enroll
    launch = check_autopilot.Autopilot.launch
    drain = check_autopilot.Autopilot.drain
    counts = check_autopilot.Autopilot.counts
    campaign = check_autopilot.Autopilot.campaign

    def setUp(self):
        check_autopilot.Autopilot.setUp(self)
        self.finder = self.client.application.finder
        for ctx in (patch.object(leads, 'fetch', side_effect=fetch), patch.object(leads.time, 'sleep'),
                    patch.object(leads, 'open_map', return_value=[*SITES, 'https://www.facebook.com/gold'])):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.suggest = self.finder.suggest
        self.finder.suggest = lambda goal, name: [dict(name='T')]

    def search(self):
        sid = self.finder.create(dict(what='gold businesses', place='Sandton', categories=['Buyers']), 'goal')
        with patch('app.ai_json', side_effect=judge):
            while self.finder.tick():
                pass
        return sid

    def feed(self, path='chat'):
        return self.client.get('/api/'+path, base_url='https://example.com', headers=self.headers).json

    def contact(self):
        with app.db() as c:
            return dict(c.execute("SELECT * FROM contacts WHERE email='sales@gold.example'").fetchone())

    def test_only_published_addresses_are_kept(self):
        sid = self.search()
        found = self.feed(f'leads?search={sid}')['leads']
        self.assertEqual([(f['email'], f['company'], f['first_name'], f['category'], f['source']) for f in found],
                         [('sales@gold.example', 'Gold House', 'Thandi', 'Buyers', 'https://gold.example/contact')])
        chat = self.feed()
        self.assertEqual((chat['searches'][0]['status'], chat['searches'][0]['total']), ('done', 3))
        self.assertEqual(chat['messages'][-1]['card']['type'], 'templates')

    def test_names_not_on_the_site_are_dropped(self):
        page = leads.Page('https://ring.example/', SITES['https://ring.example/'])
        self.assertEqual(page.emails(), ['info@ring.example'])
        plan = dict(what='x', place='y', categories=['A'])
        with patch('app.ai_json', return_value=dict(fits=True, company='Invented Ltd', category='Z', email='info@ring.example', contact_name='Bob')):
            lead = leads.judge(plan, [page], None)
        self.assertEqual((lead['company'], lead['first_name'], lead['category']), ('Ring Shop', '', 'Other'))

    def test_private_network_is_out_of_reach(self):
        for address in ('127.0.0.1', '10.0.0.5', '169.254.169.254', '172.18.0.2', '::1', '::ffff:127.0.0.1'):
            with patch.object(leads.socket, 'getaddrinfo', return_value=[(0, 0, 0, '', ('8.8.8.8', 80)), (0, 0, 0, '', (address, 80))]):
                with self.assertRaises(ValueError, msg=address):
                    leads.resolve('site.example', 80)

    def test_robots_are_respected(self):
        with patch.dict(SITES, {'https://gold.example/robots.txt': 'User-agent: *\nDisallow: /'}):
            with self.assertRaises(ValueError):
                leads.read_site('https://gold.example/')

    def test_one_introduction_then_only_after_yes(self):
        self.search()
        name = 'gold businesses, Sandton'
        # A normal campaign cannot reach them.
        self.assertEqual(self.post('api/run/preview', campaign_id=self.cid, list=name).status_code, 400)
        intro = self.post('api/campaign', name='Hi', sender_name='S', sender_company='C', objective='O', subject='Hello',
                          body='Hi {{first_name}}', intro=True).json['id']
        self.assertEqual(len(self.post('api/run/preview', campaign_id=intro, list=name).json['drafts']), 1)
        self.assertEqual(self.launch(intro, list=name).status_code, 200)
        self.drain(3)
        self.assertEqual(self.counts(intro), {'sent': 1})
        text = self.smtp.send_message.call_args.args[0].get_content()
        for part in ('https://gold.example/contact', 'one-time introduction', '/y/', '/u/'):
            self.assertIn(part, text)
        # Years later, another introduction still leaves them out.
        self.timer.return_value += 5000*86400
        again = self.engine
        with app.db() as c:
            second = c.execute("INSERT INTO campaigns(name,intro) VALUES('again',1)").lastrowid
        self.assertEqual(again.eligible(second, name, 1), 0)
        # Saying yes takes a click, and the unsubscribe signature does not work for it.
        path = next(w for w in text.split() if '/y/' in w).removeprefix('https://example.com')
        guest = self.client.application.test_client()
        visit = dict(base_url='https://example.com')
        self.assertEqual(guest.get(path, **visit).status_code, 200)
        self.assertEqual(self.contact()['permission'], 'public_business')
        wrong = next(w for w in text.split() if '/u/' in w).removeprefix('https://example.com').replace('/u/', '/y/')
        self.assertEqual(guest.post(wrong, **visit).status_code, 404)
        self.assertEqual(guest.post(path, **visit).status_code, 200)
        self.assertEqual(self.contact()['permission'], 'opt_in')
        self.assertEqual(self.engine.eligible(self.cid, 'Said yes', 1), 1)

    def test_editing_a_draft_status_does_not_bypass_the_rule(self):
        self.search()
        with app.db() as c:
            mid = c.execute("INSERT INTO messages(campaign_id,contact_id,subject,body,status) VALUES(?,?,'s','b','approved')",
                            (self.cid, self.contact()['id'])).lastrowid
        self.assertEqual(self.post('api/send', id=mid, email='owner@example.com').status_code, 400)
        self.smtp.send_message.assert_not_called()

    @patch('app.ai_json')
    def test_chat(self, ai):
        ai.return_value = dict(reply='Searching now.', action='find_businesses', args=dict(what='gold businesses', place='Sandton'))
        self.assertEqual(self.post('api/chat', text='Find gold businesses in Sandton').status_code, 200)
        self.assertNotIn('p1@example.com', str(ai.call_args))  # No contact details go to the AI.
        chat = self.feed()
        self.assertEqual([m['content'] for m in chat['messages']], ['Find gold businesses in Sandton', 'Searching now.'])
        self.assertEqual(chat['messages'][-1]['card'], {'type': 'search', 'id': 1})
        ai.return_value = dict(reply='Blocked.', action='block_address', args=dict(email='p2@example.com'))
        self.post('api/chat', text='block someone')
        self.assertEqual(app.state()['suppression'], [])
        self.post('api/chat', text='block p2@example.com')
        self.assertEqual(app.state()['suppression'], [{'email': 'p2@example.com'}])
        for odd in (dict(reply=5, action='launch', args='x'), dict(action='pause_campaign'), dict(action='stop_search', args=dict(search_id=99))):
            ai.return_value = odd
            self.assertEqual(self.post('api/chat', text='hello').status_code, 200)
        self.assertEqual(self.engine.runs(), [])
        ai.side_effect = ValueError('AI response unavailable or invalid. No draft saved.')
        self.post('api/chat', text='hello')
        self.assertIn('unavailable', self.feed()['messages'][-1]['content'])

    @patch('app.ai_json')
    def test_templates_for_found_businesses_are_introductions(self, ai):
        self.search()
        ai.return_value = dict(name='A', objective='B', subject='C', body='Hi {{first_name}}', list='', days=30, office=True, start='')
        options = self.suggest('introduce us', 'gold businesses, Sandton')
        self.assertEqual([(o['intro'], o['list']) for o in options], [(True, 'gold businesses, Sandton')]*3)
        self.assertIn('one-time introduction', ai.call_args.args[0])
        self.assertFalse(self.suggest('offer', 'Retail')[0]['intro'])

    def test_web_search_uses_the_deepseek_key(self):
        rows = dict(type='text', results=[dict(url='https://gold.example/'), dict(title='no address'), 'odd'])
        with patch.object(leads, 'call', return_value=rows) as call:
            self.assertEqual(leads.web_search('gold Sandton', 'the-key'), ['https://gold.example/'])
        self.assertEqual(call.call_args.args[0], 'https://api.deepseek.com/v1/tools/search')
        self.assertEqual(call.call_args.args[2]['Authorization'], 'Bearer the-key')
        empty = leads.urllib.error.HTTPError('u', 402, 'x', {}, None)
        with patch.object(leads, 'call', side_effect=empty), self.assertRaisesRegex(ValueError, 'balance is empty'):
            leads.web_search('gold', 'the-key')
        for config, expected in ((('deepseek', 'm', 'main-key'), 'main-key'), (('opencode-go', 'm', 'go-key'), '')):
            with patch('app.ai_defaults', return_value=config), patch.dict('os.environ', DEEPSEEK_API_KEY=''):
                self.assertEqual(self.finder.key(), expected)
                state = self.client.get('/api/state', base_url='https://example.com', headers=self.headers)
                self.assertEqual(state.json['search'], bool(expected))
