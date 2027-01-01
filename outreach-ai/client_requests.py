"""Client requests received from Upkip. Kept apart from marketing contacts."""
import json
import re
import secrets
import time
from urllib.parse import urlsplit

import app

HANDLING = ('new', 'contacted', 'closed')


def init():
    with app.db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS client_requests(id TEXT PRIMARY KEY,ref TEXT,
            received INTEGER NOT NULL,payload TEXT,handling TEXT NOT NULL DEFAULT 'new',
            deleted INTEGER NOT NULL DEFAULT 0)""")


def text(source, key, limit, required=False):
    value = source.get(key)
    if value is None:
        value = ''
    if not isinstance(value, str) or len(value) > limit or (required and not value.strip()):
        raise ValueError(f'Invalid {key}.')
    return value.strip()


def section(source, key):
    value = source.get(key)
    if not isinstance(value, dict):
        raise ValueError(f'Invalid {key}.')
    return value


def clean(data):
    """Keep only the fields we know, so nothing unexpected is stored or shown."""
    person, place, consent = (section(data, k) for k in ('contact', 'destination', 'consent'))
    items = data.get('items')
    if not isinstance(items, list) or not 1 <= len(items) <= 100 or not all(isinstance(i, dict) for i in items):
        raise ValueError('Invalid items.')
    files = data.get('file_count', 0)
    if type(files) is not int or not 0 <= files <= 100:
        raise ValueError('Invalid file_count.')
    email = text(person, 'email', 254).lower()
    phone = text(person, 'phone', 40)
    if email and not app.EMAIL.fullmatch(email):
        raise ValueError('Invalid email.')
    if not email and not phone:
        raise ValueError('Add an email address or phone number.')
    link = text(data, 'admin_url', 500, True)
    if urlsplit(link).scheme not in ('https', 'http'):
        raise ValueError('Invalid admin_url.')
    return {
        'ref': text(data, 'ref', 40, True), 'submitted_at': text(data, 'submitted_at', 40, True),
        'contact': {'name': text(person, 'name', 200, True), 'company': text(person, 'company', 200), 'email': email,
                    'phone': phone, 'preferred_channel': text(person, 'preferred_channel', 20)},
        'consent': {k: consent.get(k) is True for k in ('email', 'sms', 'whatsapp', 'marketing')},
        'destination': {'city': text(place, 'city', 120, True), 'country': text(place, 'country', 80),
                        'address': text(place, 'address', 5000)},
        'required_date': text(data, 'required_date', 10), 'currency': text(data, 'currency', 3),
        'details': text(data, 'details', 5000),
        'items': [{'description': text(i, 'description', 500, True), 'quantity': text(i, 'quantity', 32, True),
                   'unit': text(i, 'unit', 40), 'specifications': text(i, 'specifications', 5000)} for i in items],
        'file_count': files, 'admin_url': link,
    }


def receive(message):
    """Returns (reply, HTTP status). Safe to call again with the same message."""
    if not isinstance(message, dict):
        raise ValueError('Expected a JSON object.')
    kind, data = message.get('type'), section(message, 'request')
    key = text(data, 'id', 64, True)
    if kind == 'request.deleted':
        with app.db() as c:  # the empty row stays, so a late copy cannot bring the person back
            c.execute("""INSERT INTO client_requests(id,received,deleted) VALUES(?,?,1)
                ON CONFLICT(id) DO UPDATE SET ref=NULL,payload=NULL,deleted=1""", (key, int(time.time())))
        return {'deleted': True}, 200
    if kind != 'request.created':
        raise ValueError('Unknown type.')
    if message.get('schema_version', 1) != 1:
        raise ValueError('Unsupported schema_version.')
    details = clean(data)
    canonical = json.dumps(details, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    with app.db() as c:
        c.execute('BEGIN IMMEDIATE')
        previous = c.execute('SELECT payload,deleted FROM client_requests WHERE id=?', (key,)).fetchone()
        if previous:
            if previous['deleted']:
                return {'accepted': False, 'error': 'Request was deleted.', 'id': key}, 410
            old = json.dumps(json.loads(previous['payload']), sort_keys=True, separators=(',', ':'), ensure_ascii=False)
            if old != canonical:
                return {'accepted': False, 'error': 'Request ID already has different contents.', 'id': key}, 409
            return {'accepted': True, 'duplicate': True, 'id': key, 'ref': details['ref']}, 200
        added = c.execute('INSERT OR IGNORE INTO client_requests(id,ref,received,payload) VALUES(?,?,?,?)',
                          (key, details['ref'], int(time.time()), canonical)).rowcount
    return {'accepted': True, 'duplicate': not added, 'id': key, 'ref': details['ref']}, 201 if added else 200


def from_website(form):
    """A request typed into the public website. Returns (reference, details), details being None for a repeat."""
    email, phone = text(form, 'email', 254).lower(), text(form, 'phone', 40)
    if email and not app.EMAIL.fullmatch(email):
        raise ValueError('Check the email address.')
    if phone and sum(c.isdecimal() for c in phone) < 6:
        raise ValueError('Check the phone number.')
    if not email and not phone:
        raise ValueError('Add a phone number or an email address, so we can reply.')
    sent = form.get('id', '')
    key = 'web-' + (sent if re.fullmatch(r'[0-9a-f]{32}', sent) else secrets.token_hex(16))
    details = {
        'submitted_at': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'contact': {'name': text(form, 'name', 200, True), 'company': '', 'email': email, 'phone': phone,
                    'preferred_channel': 'phone or WhatsApp' if phone else 'email'},
        # Asking for a quote allows a reply about it, never marketing.
        'consent': {'email': bool(email), 'sms': False, 'whatsapp': bool(phone), 'marketing': False},
        'destination': {'city': text(form, 'city', 120, True), 'country': '', 'address': ''},
        'required_date': '', 'currency': '', 'details': text(form, 'details', 2000),
        'items': [{'description': text(form, 'item', 200, True), 'quantity': text(form, 'quantity', 30, True),
                   'unit': '', 'specifications': ''}],
        'file_count': 0, 'admin_url': '',
    }
    # People never see this field. Kept under Closed rather than dropped, in case a browser filled it in.
    robot = bool(form.get('leave_blank'))
    with app.db() as c:
        added = c.execute('INSERT OR IGNORE INTO client_requests(id,received,handling) VALUES(?,?,?)',
                          (key, int(time.time()), 'closed' if robot else 'new'))
        if not added.rowcount:
            return c.execute('SELECT ref FROM client_requests WHERE id=?', (key,)).fetchone()[0], None
        ref = f'WEB-{added.lastrowid:05d}'
        c.execute('UPDATE client_requests SET ref=?,payload=? WHERE id=?', (ref, json.dumps({'ref': ref, **details}), key))
    return ref, {} if robot else details


def listing():
    with app.db() as c:
        rows = c.execute('SELECT * FROM client_requests WHERE deleted=0 ORDER BY received DESC,rowid DESC LIMIT 500').fetchall()
    return [{'id': r['id'], 'received': r['received'], 'handling': r['handling'], **json.loads(r['payload'])} for r in rows]


def set_handling(key, value):
    if value not in HANDLING:
        raise ValueError('Unknown status.')
    with app.db() as c:
        if not c.execute('UPDATE client_requests SET handling=? WHERE id=? AND deleted=0', (value, str(key))).rowcount:
            raise ValueError('Request no longer exists.')
    return {'handling': value}
