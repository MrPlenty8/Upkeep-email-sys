"""Post activity to one private Discord channel.

Notices are saved with the activity they describe and sent by a background
thread, so a Discord problem delays them but never loses or blocks anything.
"""
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.request

import app

log = logging.getLogger(__name__)
HOOK = re.compile(r'https://(?:discord|discordapp)\.com/api/webhooks/\d{15,25}/[A-Za-z0-9_-]{40,120}')
ADDRESS = re.compile(r'([^\s@<>])[^\s@<>]*@([^\s@<>]+)')
KEEP = 7*86400    # Stop trying to deliver a notice after this long.
SUMMARY = 300     # Report campaign sending at most this often.
ROOM = 1800       # Discord accepts 2,000 characters in a message.



class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


opener = urllib.request.build_opener(NoRedirect)


def init():
    with app.db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS discord(id INTEGER PRIMARY KEY CHECK(id=1),sealed BLOB NOT NULL,counted REAL NOT NULL);
        CREATE TABLE IF NOT EXISTS notices(id INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER NOT NULL,text TEXT NOT NULL);
        """)


def safe(text, limit=200):
    """One plain line: no full email address, link, mention or formatting."""
    text = ADDRESS.sub(r'\1…@\2', ' '.join(str(text).split()))[:limit]
    return re.sub(r'([\\`*_~|<>\[\]()#])', r'\\\1', text.replace('://', ': //').replace('@', '@\u200b'))


def add(c, text):
    """Save a notice in the caller's transaction."""
    if c.execute('SELECT 1 FROM discord').fetchone():
        c.execute('INSERT INTO notices(ts,text) VALUES(?,?)', (int(time.time()), safe(text)))


def post(url, content):
    # flags 4 hides link previews. No text can ping anyone.
    body = json.dumps(dict(content=content, flags=4, allowed_mentions={'parse': []})).encode()
    request = urllib.request.Request(url, data=body, headers={
        'Content-Type': 'application/json', 'User-Agent': 'DiscordBot (https://discord.com, 1.0)'})
    with opener.open(request, timeout=10):
        pass


def test(url):
    """Raise ValueError in plain words when the webhook does not work."""
    if not isinstance(url, str) or not HOOK.fullmatch(url):
        raise ValueError('Paste the full webhook address copied from Discord.')
    try:
        post(url, 'Outreach is connected. New activity will appear here. Times are UTC.')
    except urllib.error.HTTPError as exc:
        raise ValueError('Discord did not accept this webhook. Create a new one and copy it again.'
                         if exc.code in (401, 403, 404) else 'Discord is busy. Try again in a minute.') from None
    except OSError:
        raise ValueError('Discord could not be reached. Try again in a minute.') from None


class Sender:
    def __init__(self, cipher, mark):
        self.cipher, self.mark = cipher, mark
        self.failures = 0
        self.wake = threading.Event()
        init()

    def url(self):
        with app.db() as c:
            row = c.execute('SELECT sealed FROM discord').fetchone()
        return self.cipher.decrypt(row[0]).decode() if row else ''

    def connect(self, c, url):
        c.execute('INSERT OR REPLACE INTO discord VALUES(1,?,?)', (self.cipher.encrypt(url.encode()), time.time()))

    def disconnect(self, c):
        c.execute('DELETE FROM discord')
        c.execute('DELETE FROM notices')

    def farewell(self, url, text):
        """Tell the old channel at once, because it hears nothing afterwards."""
        try:
            post(url, safe(text))
        except Exception:
            log.warning('Last Discord notice not delivered')

    def summarize(self):
        """Campaigns can send thousands of emails, so report a count."""
        now = time.time()
        with app.db() as c:
            row = c.execute('SELECT counted FROM discord').fetchone()
            if not row or now-row[0] < SUMMARY:
                return
            until = now-5  # Leave out an email that is being recorded right now.
            sent = c.execute("SELECT COUNT(*) FROM messages WHERE status='sent' AND sent_at>? AND sent_at<=?",
                             (row[0], until)).fetchone()[0]
            c.execute('UPDATE discord SET counted=?', (until,))
            if sent:
                add(c, f"{sent} {'email' if sent == 1 else 'emails'} sent")

    def tick(self):
        """Send one message with the oldest notices. Return seconds to wait."""
        url = self.url()
        if not url:
            return 5
        self.summarize()
        with app.db() as c:
            c.execute('DELETE FROM notices WHERE ts<?', (int(time.time())-KEEP,))
            rows = c.execute('SELECT * FROM notices ORDER BY id LIMIT 40').fetchall()
        lines, ids = [], []
        for r in rows:
            line = time.strftime('%d %b %H:%M UTC', time.gmtime(r['ts']))+'  '+r['text']
            if sum(map(len, lines))+len(lines)+len(line) > ROOM:
                break
            lines.append(line)
            ids.append(r['id'])
        if not lines:
            return 5
        try:
            post(url, '\n'.join(lines))
        except urllib.error.HTTPError as exc:
            if exc.code == 400:
                log.warning('Discord refused the content of %d notices', len(ids))
            elif exc.code in (401, 403, 404):
                self.mark('discord', False, 'Discord no longer accepts this webhook. Connect a new one.')
                self.failures = max(self.failures, 1)
                return 600
            else:
                return self.retry(exc.headers.get('Retry-After'))
        except Exception:
            return self.retry()
        else:
            if self.failures:
                self.mark('discord', True)
            self.failures = 0
        with app.db() as c:
            c.executemany('DELETE FROM notices WHERE id=?', [(i,) for i in ids])
        return 2

    def retry(self, after=None):
        self.failures += 1
        if self.failures == 5:
            self.mark('discord', False, 'Discord cannot be reached. Notices are saved and will be sent later.')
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
                    log.error('Discord step failed: %s', type(exc).__name__)
                    wait = 60
                self.wake.wait(wait)
                self.wake.clear()
        threading.Thread(target=loop, daemon=True).start()
