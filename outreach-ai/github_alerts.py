"""Post activity as comments in one private GitHub repository.

GitHub never tells people about their own comments, so Outreach posts as its own
GitHub App and mentions the owner, which GitHub Mobile can show as a push message.
Notices are saved with the activity they describe and sent by a background
thread, so a GitHub problem delays them but never loses or blocks anything.
"""
import json
import logging
import re
import secrets
import threading
import time
import urllib.error
import urllib.request

import jwt

import app

log = logging.getLogger(__name__)
API = 'https://api.github.com'
ADDRESS = re.compile(r'([^\s@<>])[^\s@<>]*@([^\s@<>]+)')
KEEP = 7*86400    # Stop trying to deliver a notice after this long.
SUMMARY = 300     # Report campaign sending at most this often.
BROKEN = 'GitHub no longer accepts this connection. Select Reconnect.'


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def init():
    with app.db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS github(id INTEGER PRIMARY KEY CHECK(id=1),sealed BLOB NOT NULL,counted REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,text TEXT NOT NULL);
        """)


def safe(text, limit=200):
    """One plain line: no full email address, link, mention, reference or formatting."""
    text = ADDRESS.sub(r'\1…@\2', ' '.join(str(text).split()))[:limit]
    text = re.sub(r'(?i)(www)\.', '\\1\u200b.', text.replace('://', ': //'))
    return re.sub(r'([\\`*_~|<>\[\]()&])', r'\\\1', re.sub('([@#])', '\\1\u200b', text))


def add(c, text):
    """Save a notice in the caller's transaction."""
    if c.execute('SELECT 1 FROM github').fetchone():
        c.execute('INSERT INTO notices(ts,text) VALUES(?,?)', (int(time.time()), safe(text)))


def call(method, path, token=None, body=None):
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'outreach-alerts'}
    if token:
        headers['Authorization'] = 'Bearer '+token
    data = None if body is None else json.dumps(body).encode()
    with opener.open(urllib.request.Request(API+path, data=data, headers=headers, method=method), timeout=10) as r:
        raw = r.read()
    return json.loads(raw) if raw else {}


def manifest(origin):
    """The GitHub App a person creates with one click. It can write issues and nothing else."""
    return dict(name='Outreach alerts '+secrets.token_hex(3), url=origin, public=False,
                hook_attributes=dict(url=origin, active=False),
                redirect_url=origin+'/github/created', setup_url=origin+'/github/installed',
                default_permissions=dict(issues='write'), default_events=[])


class Sender:
    def __init__(self, cipher, mark):
        self.cipher, self.mark = cipher, mark
        self.failures = 0
        self.tokens = {}
        self.wake = threading.Event()
        init()

    def settings(self):
        with app.db() as c:
            row = c.execute('SELECT sealed FROM github').fetchone()
        return json.loads(self.cipher.decrypt(row[0])) if row else {}

    def update(self, saved):
        with app.db() as c:
            c.execute('UPDATE github SET sealed=? WHERE id=1', (self.cipher.encrypt(json.dumps(saved).encode()),))

    def create(self, code):
        """Exchange the one-time code for the new app's key. Return its install page."""
        if not re.fullmatch(r'[A-Za-z0-9_-]{10,200}', code):
            raise ValueError('GitHub did not finish creating the connection. Try again.')
        try:
            made = call('POST', f'/app-manifests/{code}/conversions')
        except OSError:
            raise ValueError('GitHub did not finish creating the connection. Try again.') from None
        saved = dict(app=made['id'], pem=made['pem'], login=made['owner']['login'])
        with app.db() as c:
            c.execute('INSERT OR REPLACE INTO github VALUES(1,?,?)',
                      (self.cipher.encrypt(json.dumps(saved).encode()), time.time()))
        self.tokens.clear()
        return made['slug']

    def identity(self, saved):
        now = int(time.time())
        return jwt.encode(dict(iat=now-60, exp=now+540, iss=str(saved['app'])), saved['pem'], algorithm='RS256')

    def token(self, saved):
        key = (saved['app'], saved['installation'])
        value, expires = self.tokens.get(key, ('', 0))
        if expires < time.time():
            value = call('POST', f"/app/installations/{saved['installation']}/access_tokens", self.identity(saved),
                         dict(permissions=dict(issues='write', metadata='read')))['token']
            self.tokens[key] = value, time.time()+3000
        return value

    def attach(self):
        """Find where the app was installed. The address GitHub returns to is not trusted."""
        saved = self.settings()
        if not saved:
            raise ValueError('GitHub is not connected.')
        try:
            found = [i for i in call('GET', '/app/installations', self.identity(saved)) if i['account']['login'] == saved['login']]
            if not found:
                raise ValueError('Install the app on one private repository to finish.')
            saved['installation'] = found[0]['id']
            repos = call('GET', '/installation/repositories', self.token(saved))
        except OSError:
            self.tokens.clear()
            raise ValueError('GitHub could not be reached or refused the connection. Try again.') from None
        if repos['total_count'] != 1 or not repos['repositories'][0]['private']:
            raise ValueError('Give the app access to exactly one repository, and make sure it is private.')
        name = repos['repositories'][0]['full_name']
        if saved.get('repo') != name:
            saved.pop('issue', None)
        saved['repo'] = name
        self.update(saved)

    def post(self, saved, lines):
        """Comment on this month's issue, or start it."""
        text = f"@{saved['login']} "+'\n\n'.join(lines)
        token, path = self.token(saved), f"/repos/{saved['repo']}/issues"
        month = time.strftime('%B %Y', time.gmtime(time.time()))
        if saved.get('issue') and saved.get('month') == month:
            try:
                call('POST', f"{path}/{saved['issue']}/comments", token, dict(body=text))
                return
            except urllib.error.HTTPError as exc:
                if exc.code not in (404, 410):  # The issue was deleted.
                    raise
        made = call('POST', path, token, dict(title='Outreach activity, '+month, body=text))
        self.update({**saved, 'issue': made['number'], 'month': month})

    def test(self):
        self.attach()
        try:
            self.post(self.settings(), ['Outreach is connected. New activity will appear here. Times are UTC.'])
        except OSError:
            self.tokens.clear()
            raise ValueError('GitHub did not accept the test message. Try again in a minute.') from None

    def farewell(self, text):
        """Tell the old place at once, because it hears nothing afterwards. Then give up access."""
        try:
            saved = self.settings()
            if saved.get('repo'):
                self.post(saved, [safe(text)])
                call('DELETE', f"/app/installations/{saved['installation']}", self.identity(saved))
        except Exception as exc:
            log.warning('Last GitHub notice not delivered: %s', type(exc).__name__)

    def disconnect(self, c):
        c.execute('DELETE FROM github')
        c.execute('DELETE FROM notices')
        self.tokens.clear()

    def summarize(self):
        """Campaigns can send thousands of emails, so report a count."""
        now = time.time()
        with app.db() as c:
            row = c.execute('SELECT counted FROM github').fetchone()
            if not row or now-row[0] < SUMMARY:
                return
            until = now-5  # Leave out an email that is being recorded right now.
            sent = c.execute("SELECT COUNT(*) FROM messages WHERE status='sent' AND sent_at>? AND sent_at<=?",
                             (row[0], until)).fetchone()[0]
            c.execute('UPDATE github SET counted=?', (until,))
            if sent:
                add(c, f"{sent} {'email' if sent == 1 else 'emails'} sent")

    def tick(self):
        """Send one comment with the oldest notices. Return seconds to wait."""
        saved = self.settings()
        if not saved.get('repo'):
            return 5
        self.summarize()
        with app.db() as c:
            c.execute('DELETE FROM notices WHERE ts<?', (int(time.time())-KEEP,))
            rows = c.execute('SELECT * FROM notices ORDER BY id LIMIT 40').fetchall()
        if not rows:
            return 5
        try:
            self.post(saved, [r['text']+time.strftime(' (%d %b %H:%M UTC)', time.gmtime(r['ts'])) for r in rows])
        except urllib.error.HTTPError as exc:
            self.tokens.clear()
            limited = exc.headers.get('Retry-After') or exc.headers.get('X-RateLimit-Remaining') == '0'
            if exc.code in (401, 403, 404, 410) and not limited:
                self.mark('github', False, BROKEN)
                self.failures = max(self.failures, 1)
                return 600
            return self.retry(exc.headers.get('Retry-After'))
        except Exception:
            return self.retry()
        if self.failures:
            self.mark('github', True)
        self.failures = 0
        with app.db() as c:
            c.executemany('DELETE FROM notices WHERE id=?', [(r['id'],) for r in rows])
        return 5

    def retry(self, after=None):
        self.failures += 1
        if self.failures == 5:
            self.mark('github', False, 'GitHub cannot be reached. Notices are saved and will be sent later.')
        try:
            return min(max(float(after), 1), 3600)
        except (TypeError, ValueError):
            return min(5*2**self.failures, 600)

    def start(self):
        def loop():
            while True:
                try:
                    wait = self.tick()
                except Exception as exc:
                    log.error('GitHub step failed: %s', type(exc).__name__)
                    wait = 60
                self.wake.wait(wait)
                self.wake.clear()
        threading.Thread(target=loop, daemon=True).start()
