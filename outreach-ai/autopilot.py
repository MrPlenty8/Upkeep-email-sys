"""Background campaign delivery. One engine per process, one process per database."""
import logging
import threading
import time
from datetime import datetime
from zoneinfo import ZoneInfo

import app

BACKLOG = 300          # Drafts prepared ahead of delivery, per campaign.
PREVIEWS = 3
MAX_ERRORS = 5         # Consecutive failures before a campaign pauses itself.
log = logging.getLogger('autopilot')

ELIGIBLE = """FROM contacts t WHERE t.email NOT IN (SELECT email FROM suppression)
  AND (?='' OR t.id IN (SELECT contact_id FROM lists WHERE name=?))
  AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.contact_id=t.id AND (m.campaign_id=?
    OR m.status IN ('uncertain','sending') OR (m.status='sent' AND m.sent_at>?)))
  AND (t.permission<>'public_business' OR (EXISTS (SELECT 1 FROM campaigns WHERE id=? AND intro=1)
    AND NOT EXISTS (SELECT 1 FROM messages m WHERE m.contact_id=t.id AND m.status='sent')))"""


def init():
    with app.db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS runs(campaign_id INTEGER PRIMARY KEY,status TEXT NOT NULL,sender TEXT,
          list TEXT,days INTEGER,address TEXT,start_at INTEGER,office INTEGER,tz TEXT,auto INTEGER,error TEXT DEFAULT '');
        CREATE TABLE IF NOT EXISTS sender_limits(email TEXT PRIMARY KEY,daily INTEGER NOT NULL);
        """)


class Engine:
    def __init__(self, ai, senders, mark, link, default_limit, notify=lambda *a: None, agree=None):
        self.ai, self.senders, self.mark, self.link = ai, senders, mark, link
        self.default_limit = default_limit
        self.notify = notify
        self.agree = agree
        self.attempts, self.draft_errors, self.send_errors, self.refused = {}, {}, {}, {}
        self.draft_lock = threading.Lock()
        init()

    # Shared queries
    def limit(self, email):
        with app.db() as c:
            row = c.execute('SELECT daily FROM sender_limits WHERE email=?', (email,)).fetchone()
        return row[0] if row else self.default_limit

    def usage(self, email):
        with app.db() as c:
            return tuple(c.execute('SELECT COUNT(*),COALESCE(MAX(sent_at),0) FROM messages WHERE sender_email=? AND sent_at>?',
                                   (email, time.time()-86400)).fetchone())

    def eligible(self, cid, name, days, limit=None):
        args = (name, name, cid, time.time()-days*86400, cid)
        with app.db() as c:
            if limit is None:
                return c.execute('SELECT COUNT(*) '+ELIGIBLE, args).fetchone()[0]
            return [r[0] for r in c.execute('SELECT t.id '+ELIGIBLE+' ORDER BY t.id LIMIT ?', (*args, limit))]

    def runs(self, status=None):
        with app.db() as c:
            rows = [dict(r) for r in c.execute('SELECT * FROM runs')]
        return [r for r in rows if status is None or r['status'] == status]

    def pause(self, cid, error=''):
        with app.db() as c:
            changed = c.execute("UPDATE runs SET status='paused',error=? WHERE campaign_id=? AND status='running'", (error, cid)).rowcount
        if changed and error:
            self.notify('campaign paused', f'{self.title(cid)} paused itself: {error} Fix the cause, then select Resume.')

    def title(self, cid):
        with app.db() as c:
            row = c.execute('SELECT name FROM campaigns WHERE id=?', (cid,)).fetchone()
        return '"'+' '.join(row[0].split())+'"' if row else 'A campaign'

    def progress(self):
        counts = {}
        with app.db() as c:
            for cid, status, n in c.execute('SELECT campaign_id,status,COUNT(*) FROM messages GROUP BY 1,2'):
                counts.setdefault(cid, {})[status] = n
            recent = [dict(r) for r in c.execute("""SELECT t.email,m.sender_email,m.sent_at FROM messages m
                JOIN contacts t ON t.id=m.contact_id WHERE m.status='sent' ORDER BY m.sent_at DESC LIMIT 4""")]
            day = c.execute('SELECT COUNT(*) FROM messages WHERE sent_at>?', (time.time()-86400,)).fetchone()[0]
        runs = self.runs()
        for r in runs:
            r['remaining'] = self.eligible(r['campaign_id'], r['list'], r['days']) if r['status'] != 'done' else 0
        return dict(counts=counts, recent=recent, day=day, runs=runs)

    # User actions
    def preview(self, cid, name, days):
        """Write a few real drafts, so that people see what recipients will get."""
        if any(r['campaign_id'] == cid for r in self.runs('running')):
            raise ValueError('Pause the campaign before creating new previews.')
        with self.draft_lock:
            with app.db() as c:
                c.execute("DELETE FROM messages WHERE campaign_id=? AND preview=1 AND status='review'", (cid,))
            ids = self.eligible(cid, name, days, PREVIEWS)
            if not ids:
                raise ValueError('No eligible contacts. Import contacts or choose another list.')
            for contact in ids:
                app.generate(cid, contact, self.ai(), preview=1)
        with app.db() as c:
            return [dict(r) for r in c.execute("""SELECT t.email,m.subject,m.body FROM messages m JOIN contacts t
                ON t.id=m.contact_id WHERE m.campaign_id=? AND m.preview=1 AND m.status='review' ORDER BY m.id""", (cid,))]

    def launch(self, cid, p):
        sender, name, address = (str(p.get(k) or '').strip() for k in ('sender', 'list', 'address'))
        days, start, tz = int(p.get('days', 30)), int(p.get('start_at') or 0), str(p.get('tz') or 'UTC')
        if not 1 <= days <= 3650:
            raise ValueError('Choose a gap of 1 to 3650 days between emails to one contact.')
        if not 10 <= len(address) <= 300:
            raise ValueError('Enter your business postal address. Marketing emails must include it.')
        known = {a['email'] for a in self.senders()}
        if not known:
            raise ValueError('Connect a sending account first.')
        if sender and sender not in known:
            raise ValueError('Choose a connected sender.')
        try:
            ZoneInfo(tz)
        except Exception:
            raise ValueError('Unknown time zone.') from None
        with app.db() as c:
            if not c.execute('SELECT 1 FROM campaigns WHERE id=?', (cid,)).fetchone():
                raise ValueError('Campaign no longer exists.')
            if not c.execute("SELECT 1 FROM messages WHERE campaign_id=? AND status<>'failed'", (cid,)).fetchone():
                raise ValueError('Preview the emails before launching.')
            # Contacts whose draft could not be written get another chance.
            c.execute("DELETE FROM messages WHERE campaign_id=? AND status='failed' AND subject=''", (cid,))
            c.execute('INSERT OR REPLACE INTO runs VALUES(?,?,?,?,?,?,?,?,?,?,?)',
                      (cid, 'running', sender, name, days, address, start, int(bool(p.get('office'))), tz,
                       int(p.get('auto') is True), ''))
        self.draft_errors.pop(cid, None)
        self.send_errors.pop(cid, None)

    def resume(self, cid):
        with app.db() as c:
            if not c.execute("UPDATE runs SET status='running',error='' WHERE campaign_id=? AND status='paused'", (cid,)).rowcount:
                raise ValueError('This campaign is not paused.')
        self.draft_errors.pop(cid, None)
        self.send_errors.pop(cid, None)

    # Background work
    def draft_tick(self):
        """Prepare one draft per running campaign. Returns True if there may be more to do."""
        busy = False
        for r in self.runs('running'):
            cid = r['campaign_id']
            with self.draft_lock:
                with app.db() as c:
                    if r['auto']:
                        c.execute("UPDATE messages SET status='approved' WHERE campaign_id=? AND status='review'", (cid,))
                    waiting = c.execute("SELECT COUNT(*) FROM messages WHERE campaign_id=? AND status IN ('review','approved','sending')",
                                        (cid,)).fetchone()[0]
                if waiting >= BACKLOG:
                    continue
                ids = self.eligible(cid, r['list'], r['days'], 20)
                if not ids:
                    if not waiting:
                        with app.db() as c:
                            done = c.execute("UPDATE runs SET status='done' WHERE campaign_id=? AND status='running'", (cid,)).rowcount
                            sent = c.execute("SELECT COUNT(*) FROM messages WHERE campaign_id=? AND status='sent'", (cid,)).fetchone()[0]
                        if done:
                            self.notify('campaign finished', f'{self.title(cid)} is finished. {sent} emails sent.')
                    continue
                contact = min(ids, key=lambda i: self.attempts.get((cid, i), 0))
                try:
                    app.generate(cid, contact, self.ai())
                    self.draft_errors.pop(cid, None)
                    self.attempts.pop((cid, contact), None)
                    busy = True
                except Exception as exc:
                    reason = str(exc) if isinstance(exc, ValueError) else 'Draft could not be prepared.'
                    self.draft_errors[cid] = self.draft_errors.get(cid, 0)+1
                    tries = self.attempts[cid, contact] = self.attempts.get((cid, contact), 0)+1
                    if self.draft_errors[cid] >= MAX_ERRORS:
                        self.pause(cid, reason)
                    elif tries >= 3:
                        self.attempts.pop((cid, contact))
                        with app.db() as c:
                            c.execute("""INSERT OR IGNORE INTO messages(campaign_id,contact_id,subject,body,status,error)
                                VALUES(?,?,'','','failed',?)""", (cid, contact, reason))
        return busy

    def open_now(self, r):
        now = time.time()
        if now < (r['start_at'] or 0):
            return False
        local = datetime.fromtimestamp(now, ZoneInfo(r['tz']))
        return not r['office'] or (local.weekday() < 5 and 8 <= local.hour < 18)

    def pick(self, r, accounts):
        """The least used permitted sender that is under its limit and past its pacing gap."""
        ready = []
        for a in accounts:
            limit = self.limit(a['email'])
            used, last = self.usage(a['email'])
            gap = max(3, min(60, (36000 if r['office'] else 86400)/limit))
            if used < limit and time.time()-last >= gap:
                ready.append((used/limit, a['email'], a, limit))
        return min(ready)[2:] if ready else None

    def send_tick(self):
        """Send at most one email per running campaign."""
        for r in self.runs('running'):
            if not self.open_now(r):
                continue
            cid = r['campaign_id']
            accounts = [a for a in self.senders() if not r['sender'] or a['email'] == r['sender']]
            if not accounts:
                self.pause(cid, 'The sending account is no longer connected.')
                continue
            choice = self.pick(r, accounts)
            if not choice:
                continue
            account, limit = choice
            with app.db() as c:
                c.execute("""UPDATE messages SET status='suppressed' WHERE campaign_id=? AND status='approved' AND contact_id IN
                    (SELECT id FROM contacts WHERE email IN (SELECT email FROM suppression))""", (cid,))
                c.execute("""UPDATE messages SET status='skipped',error='Recently contacted by another campaign'
                    WHERE campaign_id=? AND status='approved' AND contact_id IN (SELECT contact_id FROM messages
                    WHERE status IN ('uncertain','sending') OR (status='sent' AND sent_at>?))""", (cid, time.time()-r['days']*86400))
                c.execute("""UPDATE messages SET status='skipped',error='Already introduced once' WHERE campaign_id=? AND status='approved'
                    AND contact_id IN (SELECT t.id FROM contacts t JOIN messages m ON m.contact_id=t.id
                    WHERE t.permission='public_business' AND m.status='sent')""", (cid,))
                row = c.execute("SELECT id FROM messages WHERE campaign_id=? AND status='approved' ORDER BY id LIMIT 1", (cid,)).fetchone()
            if not row:
                continue
            try:
                app.send(row[0], account, limit=limit, days=r['days'], link=self.link, address=r['address'], agree=self.agree)
                self.send_errors.pop(cid, None)
                self.refused.pop(cid, None)
            except app.Rejected:
                # One bad address is normal. A streak usually means a provider quota or block.
                self.refused[cid] = self.refused.get(cid, 0)+1
                if self.refused[cid] >= MAX_ERRORS:
                    self.refused.pop(cid)
                    self.pause(cid, f'{MAX_ERRORS} addresses in a row were refused. Check the provider and your list before resuming.')
            except app.SenderError as exc:
                self.mark(account['email'], False, str(exc))
                self.pause(cid, str(exc))
            except ValueError as exc:
                self.send_errors[cid] = self.send_errors.get(cid, 0)+1
                if self.send_errors[cid] >= 3:
                    self.pause(cid, str(exc))

    def start(self):
        def loop(tick, idle):
            while True:
                try:
                    busy = tick()
                except Exception:
                    log.exception('Autopilot step failed')
                    busy = False
                time.sleep(0.05 if busy else idle)
        for tick, idle in ((self.draft_tick, 5), (self.send_tick, 1)):
            threading.Thread(target=loop, args=(tick, idle), daemon=True).start()
