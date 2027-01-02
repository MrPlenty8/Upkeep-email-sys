"""HTTPS deployment with a single trusted Traefik hop."""
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import smtplib
import ssl
import threading
import time
from email.message import EmailMessage

import pyotp
import qrcode
import webauthn as wa
from qrcode.image.svg import SvgPathImage
from webauthn.helpers.structs import AuthenticatorSelectionCriteria, UserVerificationRequirement
from flask import Flask, abort, g, redirect, request, session
from werkzeug.middleware.proxy_fix import ProxyFix
from cryptography.fernet import Fernet

import app
import autopilot
import client_requests
import github_alerts
import leads
import delivery

IDLE = 4*3600      # Sign out after this long without activity.
LONGEST = 12*3600  # Sign in again at least this often.
MAX_PEOPLE = 3     # The owner and two others. Open links count.
# The first shared password, only as a salted hash of 20 random characters. It is saved once, then replaced or
# turned off under Security, which this line never undoes.
SHARED_EMAIL = 'team@upkip.co.za'
SHARED_HASH = '775fb426d50f568c32677361a9acf000.dc0dfacdf481347833a8225b54832ee7a56b35cf3c4ab104898ab002fcd836d1ea0219944a6c1ee4f438313349453be5152a7ddc16000f7d6a63837389a87082'
SHARED = 'Team'  # How a password sign-in appears in the activity list.
LETTERS = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789'  # none that look alike
FULL = f'Only {MAX_PEOPLE} people can have access. Remove someone or cancel a link first.'


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def scramble(password,salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex()+'.'+hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1).hex()


def build():
    web = Flask(__name__, static_folder='carbon', static_url_path='/carbon')
    web.wsgi_app = ProxyFix(web.wsgi_app, x_for=1, x_proto=1)
    web.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_NAME='__Host-outreach',
                      MAX_CONTENT_LENGTH=20_000_000)
    owner = os.environ['EDITORS'].strip().lower()
    if not app.EMAIL.fullmatch(owner) or ',' in owner:
        raise ValueError('One owner required')
    host = os.environ['PUBLIC_HOST']
    origin = 'https://' + host
    initial_only = os.getenv('OWNER_ONLY') != '0'
    cipher = Fernet(os.environ['FACTOR_KEY'].encode())
    app.init()
    client_requests.init()
    github_alerts.init()
    with app.db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS team_policy(id INTEGER PRIMARY KEY CHECK(id=1),only_owner INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS invitations(email TEXT PRIMARY KEY,role TEXT,token_hash TEXT UNIQUE,expires INTEGER);
        CREATE TABLE IF NOT EXISTS mailboxes(email TEXT PRIMARY KEY,sealed BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS connection_checks(name TEXT PRIMARY KEY,ok INTEGER,checked INTEGER,detail TEXT);
        CREATE TABLE IF NOT EXISTS ai_settings(id INTEGER PRIMARY KEY CHECK(id=1),sealed BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS users(email TEXT PRIMARY KEY,role TEXT,keyhash TEXT,
          active INTEGER DEFAULT 1,otp BLOB,last_step INTEGER DEFAULT 0,recovery TEXT DEFAULT '[]',
          cred TEXT UNIQUE, pub BLOB, counter INTEGER DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,email TEXT,started INTEGER,
          seen INTEGER,verified INTEGER,ip TEXT,device TEXT);
        CREATE TABLE IF NOT EXISTS intake_key(id INTEGER PRIMARY KEY CHECK(id=1),sealed BLOB NOT NULL);
        CREATE TABLE IF NOT EXISTS passkeys(cred TEXT PRIMARY KEY,email TEXT,pub BLOB,counter INTEGER);
        CREATE TABLE IF NOT EXISTS shared_password(id INTEGER PRIMARY KEY CHECK(id=1),email TEXT,hash TEXT);
        CREATE TABLE IF NOT EXISTS team_login(id INTEGER PRIMARY KEY CHECK(id=1),email TEXT,hash TEXT);
        CREATE TABLE IF NOT EXISTS links(name TEXT PRIMARY KEY,token_hash TEXT UNIQUE,expires INTEGER);
        CREATE TABLE IF NOT EXISTS events(ts INTEGER,email TEXT,event TEXT,ip TEXT,device TEXT);
        CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY,value BLOB,expires INTEGER,purpose TEXT);
        """)
        c.execute('INSERT OR IGNORE INTO team_login VALUES(1,?,?)',(SHARED_EMAIL,SHARED_HASH or None))
        # Several people share the main account. An empty person is the owner.
        for table in ('passkeys','sessions'):
            if 'person' not in [r['name'] for r in c.execute(f'PRAGMA table_info({table})')]:
                c.execute(f"ALTER TABLE {table} ADD COLUMN person TEXT NOT NULL DEFAULT ''")
        created=c.execute('INSERT OR IGNORE INTO team_policy VALUES(1,?)',(int(initial_only),)).rowcount
        if created and initial_only:
            c.execute('UPDATE users SET active=0 WHERE email<>?',(owner,))
        c.execute("INSERT OR IGNORE INTO users(email,role,keyhash) VALUES(?, 'owner',?)",
                  (owner, json.loads(os.environ['KEY_DIGESTS'])[owner]))
        import staff_permissions
        staff_permissions.migrate(c, owner)
        c.execute('DELETE FROM invitations')  # replaced by links
        c.execute('INSERT OR IGNORE INTO passkeys(cred,email,pub,counter) SELECT cred,email,pub,counter FROM users WHERE cred IS NOT NULL')
        c.execute('DELETE FROM sessions')
        c.execute('DELETE FROM challenges')

    def alert(subject, message):
        if not all(os.getenv(k) for k in ('SMTP_USER','SMTP_HOST','SMTP_PASSWORD')):
            return
        def deliver():
            try:
                mail = EmailMessage()
                mail['From'] = os.getenv('SMTP_FROM') or os.environ['SMTP_USER']
                mail['To'], mail['Subject'] = owner, 'Outreach security · '+subject
                mail.set_content(message)
                with smtplib.SMTP_SSL(os.environ['SMTP_HOST'],int(os.getenv('SMTP_PORT','465')),
                                      timeout=10,context=ssl.create_default_context()) as smtp:
                    smtp.login(os.environ['SMTP_USER'],os.environ['SMTP_PASSWORD'])
                    smtp.send_message(mail)
            except Exception:
                web.logger.warning('Security email unavailable')
        threading.Thread(target=deliver,daemon=True).start()

    def actor(email,person=''):
        return f'{person} · {email}' if person else email

    def log(c,event,email=None,person=''):
        if email is None:
            email,person = g.email,g.person
        c.execute('INSERT INTO events VALUES(?,?,?,?,?)',
                  (g.now,actor(email,person),event,request.remote_addr,g.device))
        if event.startswith('send '):
            return  # counted in the sending summary
        who = {'Agreed to marketing':'A contact','Failed login':'Someone'}.get(event) or person or email.split('@')[0]
        if event.startswith('Login '):
            event = 'signed in with '+{'key':'an access key','password':'the shared password','join':'a new link'}.get(event[6:],'a passkey')
        place = f' from {request.remote_addr}' if event in ('Failed login','New device or network') or event.startswith('signed in') else ''
        github_alerts.add(c,f'{who}: {event}{place}')

    def seats(c,skip):
        """People who can sign in or hold an open link, without the one given."""
        return c.execute('''SELECT COUNT(*) FROM (SELECT email AS who FROM users WHERE active=1
            UNION SELECT 'name:'||person FROM passkeys WHERE person<>''
            UNION SELECT 'name:'||name FROM links WHERE expires>?) WHERE who<>?''',(g.now,skip)).fetchone()[0]

    def known_name(c,value):
        """A short plain name, in the spelling already used for that person."""
        name = ' '.join(value.split()) if isinstance(value,str) else ''
        if not 1<=len(name)<=40 or not name.isprintable() or '@' in name or name.casefold()==SHARED.casefold():
            return ''
        names = [r[0] for r in c.execute("SELECT person FROM passkeys WHERE person<>'' UNION SELECT name FROM links")]
        return next((x for x in names if x.casefold()==name.casefold()),name)

    def owner_only(c):
        return bool(c.execute('SELECT only_owner FROM team_policy WHERE id=1').fetchone()[0])

    def allowed(c,user):
        return user and user['active'] and (user['email']==owner or not owner_only(c))

    @web.before_request
    def gate():
        if request.host != host or not request.is_secure:
            abort(403)
        g.now = int(time.time())
        g.device = request.user_agent.string[:180]
        g.email = g.person = ''
        if request.endpoint in ('unsubscribe','agree','intake','website'):
            return  # signed link, signed by Upkip, or the public form, instead of a user session
        if request.method == 'POST' and (request.headers.get('Origin') != origin or not request.is_json):
            abort(403)
        if request.endpoint in ('signin','auth','version','static'):
            return
        g.sid = digest(session.get('sid',''))
        with app.db() as c:
            row = c.execute("""SELECT s.*,u.role,u.active FROM sessions s JOIN users u USING(email)
                WHERE id=? AND started>? AND seen>?""",(g.sid,g.now-LONGEST,g.now-IDLE)).fetchone()
            if not allowed(c,row):
                if request.path == '/ai':
                    return redirect('/login?next=ai')
                if request.path=='/security':
                    return redirect('/login?next=security')
                if request.path=='/':
                    return redirect('/login')
                abort(401)
            g.person = row['person']
            g.email,g.role,g.fresh = row['email'],row['role'],row['verified']>g.now-300
            g.role = 'owner' if g.person == SHARED else staff_permissions.effective(c, owner, g.email, g.person, g.role)
            g.token = session['csrf']
            if request.method=='POST' and request.headers.get('X-App-Token') != g.token:
                abort(403)
            if request.endpoint not in ('progress','request_feed','chat_feed'):  # Polling is not activity.
                c.execute('UPDATE sessions SET seen=? WHERE id=?',(g.now,g.sid))
        if g.role != 'owner':
            safe = ('dashboard', 'request_feed', 'state', 'security', 'manage')
            if request.endpoint not in safe and not (request.endpoint == 'action' and
                    request.view_args.get('op') == 'request-status' and g.role == 'operations'):
                abort(403)

    @web.after_request
    def headers(r):
        r.headers.update({'Cache-Control':'no-store','X-Frame-Options':'DENY',
            'X-Content-Type-Options':'nosniff','X-Robots-Tag':'noindex, nofollow, noarchive','Referrer-Policy':'no-referrer',
            'Content-Security-Policy':"default-src 'self'; script-src 'nonce-"+g.get('nonce','none')+
            "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"+(' https://github.com' if request.endpoint=='dashboard' else '')})
        if request.endpoint == 'website':
            r.headers['Access-Control-Allow-Origin'] = '*'  # public and without cookies, from any address the site uses
        return r

    def page(name):
        g.nonce = secrets.token_urlsafe()
        html=(app.ROOT/name).read_text()
        if name != 'signin.html':
            html += '''<script>
            (()=>{
              let until=Date.now()+900000;
              const send=window.fetch.bind(window);
              window.fetch=async (...args)=>{
                const response=await send(...args);
                if(response.status===401)location.replace('/login');
                if(response.ok&&!response.headers.has('X-Background'))until=Date.now()+900000;
                return response
              };
              function lock(){if(Date.now()>=until)location.replace('/login')}
              setInterval(lock,1000);
              document.addEventListener('visibilitychange',lock);
              window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
            })()
            </script>'''.replace('900000',str(IDLE*1000))
        return html.replace('<script>',f'<script nonce="{g.nonce}">').replace('__TOKEN__',g.get('token',''))

    @web.errorhandler(401)
    @web.errorhandler(403)
    @web.errorhandler(429)
    def denied(e):
        return {'error':{401:'Sign in again.',403:'Access denied. Check credentials and permissions.',
                         429:'Too many attempts. Wait 10 minutes.'}[e.code]},e.code

    @web.get('/version')
    def version():
        return {'revision':os.getenv('OUTREACH_REVISION','development')}

    def intake_secret():
        """The server setting wins over a key created in Connections."""
        if os.getenv('INTAKE_SECRET'):
            return os.environ['INTAKE_SECRET']
        with app.db() as c:
            row = c.execute('SELECT sealed FROM intake_key WHERE id=1').fetchone()
        return cipher.decrypt(row[0]).decode() if row else ''

    @web.post('/api/intake-key')
    def create_intake_key():
        require_owner()
        if not g.fresh:
            return {'error':'Sign in again before changing the Upkip connection.'},428
        if os.getenv('INTAKE_SECRET'):
            return {'error':'The key is managed on the server in vps.env.'},400
        key = secrets.token_hex(32)
        with app.db() as c:
            c.execute('INSERT OR REPLACE INTO intake_key VALUES(1,?)',(cipher.encrypt(key.encode()),))
            log(c,'Upkip key created')
        return {'url':origin+'/intake/requests','key':key}

    @web.post('/intake/requests')
    def intake():
        secret = intake_secret()
        if len(secret) < 32:
            return {'error':'Intake is not configured.'},503
        if (request.content_length or 0) > 262_144:
            return {'error':'Too large.'},413
        raw = request.get_data()
        if len(raw) > 262_144:
            return {'error':'Too large.'},413
        stamp = request.headers.get('X-Upkip-Timestamp','')
        expected = hmac.new(secret.encode(),stamp.encode()+b'.'+raw,hashlib.sha256).hexdigest()
        fresh = stamp.isascii() and stamp.isdecimal() and len(stamp) < 12 and abs(g.now-int(stamp)) <= 300
        if not fresh or not hmac.compare_digest(expected.encode(),request.headers.get('X-Upkip-Signature','').encode()):
            return {'error':'Invalid signature.'},401
        try:
            message = json.loads(raw)
            result, status = client_requests.receive(message)
            if status == 201:
                with app.db() as c:
                    github_alerts.add(c,'New request '+str(message['request']['ref']))
            return result, status
        except ValueError as exc:
            return {'error':'Invalid JSON.' if isinstance(exc,(json.JSONDecodeError,UnicodeDecodeError)) else str(exc)},422


    recent = []  # (time, address) of website requests in the last day
    recent_lock = threading.Lock()

    def tell_owner(ref, r):
        """Best effort. The request is already saved, so a mail problem never loses it."""
        item, person = r['items'][0], r['contact']
        body = '\n'.join([f"{item['quantity']} x {item['description']}, to {r['destination']['city']}", '',
                          f"Name: {person['name']}", f"Phone: {person['phone'] or '-'}", f"Email: {person['email'] or '-'}",
                          f"Details: {r['details'] or '-'}", '', f'{origin}/#requests'])
        def deliver():
            for account in smtp_accounts():
                try:
                    mail = EmailMessage()
                    mail['From'], mail['To'], mail['Subject'] = account['email'], owner, f'New website request {ref}'
                    if person['email']:
                        mail['Reply-To'] = person['email']
                    mail.set_content(body)
                    with delivery.connect(account) as smtp:
                        smtp.send_message(mail)
                    return
                except Exception:
                    web.logger.warning('New request email failed from one account')
        threading.Thread(target=deliver,daemon=True).start()

    def area(place):
        """Town and country for an alert. A full address stays in the app."""
        short = ', '.join(place.split(',')[-2:] if place.count(',')>1 else [place]).strip()
        return 'an address in the app' if len(short)>60 or any(x.isdecimal() for x in short) else ' '.join(short.split())

    @web.post('/website/requests')
    def website():
        request.max_content_length = 20_000
        def reply(status, message, **data):
            if 'application/json' in request.headers.get('Accept',''):
                return ({'error':message} if status >= 400 else data), status
            # Browsers without JavaScript land here.
            return (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
                    f'<title>Upkip</title><body style="font:18px/1.5 system-ui;max-width:32em;margin:15vh auto;padding:0 1em">'
                    f'<h1>{"Please check your answers" if status >= 400 else "We have your request"}</h1><p>{message}</p>'), status
        form = request.form
        with recent_lock:
            recent[:] = [x for x in recent if x[0] > g.now-86400]
            # Generous: many people in one town can share one mobile address.
            if len(recent) >= 1000 or sum(t > g.now-3600 and a == request.remote_addr for t,a in recent) >= 40:
                return reply(429,'Too many requests from this connection. Try again later.')
        try:
            ref, details = client_requests.from_website(form)
        except ValueError as exc:
            return reply(422,str(exc))
        if details is not None:
            with recent_lock:
                recent.append((g.now,request.remote_addr))
            if details:
                tell_owner(ref,details)
                item = details['items'][0]  # never the client's name or contact details
                with app.db() as c:
                    github_alerts.add(c,f"New website request {ref}: {item['quantity'][:20]} x {item['description'][:80]}, to {area(details['destination']['city'])}")
        return reply(201 if details is not None else 200,f'Your reference is {ref}. We will contact you soon.',ref=ref)

    @web.get('/login')
    def signin():
        with app.db() as c:
            row = c.execute('SELECT last_step,cred FROM users WHERE email=?',(owner,)).fetchone()
            has_key=c.execute('SELECT 1 FROM passkeys JOIN users USING(email) WHERE active=1 AND (email=? OR ?=0)',(owner,owner_only(c))).fetchone()
            shared=c.execute('SELECT hash FROM team_login').fetchone()[0]
        pairing = not row['last_step']
        return (page('signin.html')
                .replace('__PAIRING__', 'true' if pairing else 'false')
                .replace('__SHARED__', '' if shared else 'hidden').replace('__OTHER__', 'hidden' if shared else '')
                .replace('__PASSKEY__', '' if has_key else 'hidden'))

    def challenge(c,purpose,opt):
        ident = secrets.token_urlsafe()
        session['challenge'] = ident
        c.execute('DELETE FROM challenges WHERE expires<=?',(g.now,))
        c.execute('INSERT INTO challenges VALUES(?,?,?,?)',(ident,opt.challenge,g.now+120,purpose))
        return json.loads(wa.options_to_json(opt))

    def verify(c,purpose):
        item = c.execute('DELETE FROM challenges WHERE id=? AND expires>? AND purpose=? RETURNING value',
                         (session.pop('challenge',''),g.now,purpose)).fetchone()
        if not item:
            raise ValueError()
        return dict(expected_challenge=item[0],expected_origin=origin,expected_rp_id=host,
                    require_user_verification=True)

    def registration_options(email,person=''):
        from webauthn.helpers.structs import ResidentKeyRequirement
        return wa.generate_registration_options(
            rp_id=host,rp_name='Outreach AI',user_name=person or email,user_id=hashlib.sha256(actor(email,person).encode()).digest(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED))

    def register(c,p,purpose):
        result=wa.verify_registration_response(credential=p['credential'],**verify(c,purpose))
        credential=base64.urlsafe_b64encode(result.credential_id).decode().rstrip('=')
        return credential,result.credential_public_key,result.sign_count

    def save_key(c,email,cred,pub,count,person=''):
        c.execute('INSERT INTO passkeys(cred,email,pub,counter,person) VALUES(?,?,?,?,?)',(cred,email,pub,count,person))
        if not person:
            c.execute('UPDATE users SET cred=?,pub=?,counter=? WHERE email=?',(cred,pub,count,email))

    def accept_link(c,op,p):
        """A single-use link adds one named person, or another device of theirs, to the main account."""
        token_hash=digest(p['invite'])
        link=c.execute("SELECT l.name,COALESCE(r.role,'readonly') AS role FROM links l LEFT JOIN staff_link_roles r USING(token_hash) WHERE l.token_hash=? AND l.expires>?",(token_hash,g.now)).fetchone()
        if not link or seats(c,'name:'+link['name'])>=MAX_PEOPLE:
            raise ValueError()
        person,purpose=link['name'],'invite-'+token_hash
        if op=='join-options':
            return challenge(c,purpose,registration_options(owner,person))
        cred,pub,count=register(c,p,purpose)
        save_key(c,owner,cred,pub,count,person)
        c.execute('INSERT OR IGNORE INTO staff_access(email,person,role) VALUES(?,?,?)',
                  (owner,person,link['role'] if link['role'] in staff_permissions.ROLES else 'readonly'))
        c.execute('DELETE FROM links WHERE name=?',(person,))
        log(c,'Access link used',owner,person)
        return dict(email=owner,person=person,last_step=1)

    def authenticate(c,op,p):
        if op=='options':
            return challenge(c,'login',wa.generate_authentication_options(
                rp_id=host,user_verification=UserVerificationRequirement.REQUIRED))
        if op in ('join-options','join'):
            user=accept_link(c,op,p)
            if op=='join-options':
                return user
        elif op=='passkey':
            cred = p['credential']
            user = c.execute('SELECT u.email,u.active,u.last_step,k.pub,k.counter,k.person FROM passkeys k JOIN users u USING(email) WHERE k.cred=?',(cred['id'],)).fetchone()
            if not allowed(c,user):
                raise ValueError()
            result = wa.verify_authentication_response(credential=cred,credential_public_key=user['pub'],
                credential_current_sign_count=user['counter'],**verify(c,'login'))
            c.execute('UPDATE passkeys SET counter=? WHERE cred=?',(result.new_sign_count,cred['id']))
        elif op=='password':
            # One simple sign-in for the whole team, with full control. The owner asked for this.
            saved = c.execute('SELECT email,hash FROM team_login').fetchone()
            password = p['password'].strip()
            if not saved['hash'] or len(password)>200:
                raise ValueError()
            good = secrets.compare_digest(saved['hash'],scramble(password,bytes.fromhex(saved['hash'].split('.')[0])))
            if not good or p['email'].strip().lower()!=saved['email']:
                raise ValueError()
            user = dict(email=owner,person=SHARED)
        elif op=='key':
            email = p['email'].lower().strip()
            user = c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()
            if not allowed(c,user) or not secrets.compare_digest(user['keyhash'],digest(p['key'].strip())):
                raise ValueError()
            if not user['otp']:
                if email==owner and not secrets.compare_digest(digest(p.get('setup','').strip()),os.environ['SETUP_HASH']):
                    raise ValueError()
                seed = pyotp.random_base32()
                c.execute('UPDATE users SET otp=? WHERE email=?',(cipher.encrypt(seed.encode()),email))
            else:
                seed = cipher.decrypt(user['otp']).decode()
            if not user['last_step'] and email==owner and digest(p.get('setup','').strip())!=os.environ['SETUP_HASH']:
                raise ValueError()
            otp = pyotp.TOTP(seed)
            code = p.get('code','').strip()
            if not user['last_step'] and not code:
                buf = io.BytesIO()
                qrcode.make(otp.provisioning_uri(email,issuer_name='Outreach AI'),
                            image_factory=SvgPathImage).save(buf)
                return dict(qr=base64.b64encode(buf.getvalue()).decode(),seed=seed)
            step = g.now//30
            recovery = json.loads(user['recovery'])
            if digest(code) in recovery:
                recovery.remove(digest(code))
                c.execute('UPDATE users SET recovery=? WHERE email=?',(json.dumps(recovery),email))
                log(c,'Recovery code used',email)
            elif not otp.verify(code,for_time=g.now) or step<=user['last_step']:
                raise ValueError()
            else:
                c.execute('UPDATE users SET last_step=? WHERE email=?',(step,email))
        else:
            raise ValueError()
        email,person = user['email'],user['person'] if 'person' in user.keys() else ''
        session.clear()
        session.update(sid=secrets.token_urlsafe(),csrf=secrets.token_urlsafe())
        c.execute('DELETE FROM sessions WHERE seen<=? OR started<=?',(g.now-IDLE,g.now-LONGEST))
        c.execute('INSERT INTO sessions(id,email,started,seen,verified,ip,device,person) VALUES(?,?,?,?,?,?,?,?)',
                  (digest(session['sid']),email,g.now,g.now,g.now,request.remote_addr,g.device,person))
        new = not c.execute("SELECT 1 FROM events WHERE email=? AND device=? AND ip=? AND event LIKE 'Login %'",
                            (actor(email,person),g.device,request.remote_addr)).fetchone()
        log(c,'Login '+op,email,person)
        if new:
            log(c,'New device or network',email,person)
            alert('New sign-in',f'{actor(email,person)} · {request.remote_addr} · {g.device}')
        return {'next':'/security' if op=='key' and not user['last_step'] else '/'}

    @web.post('/auth/<op>')
    def auth(op):
        if request.content_length is None or request.content_length>65536:
            abort(403)
        p = request.get_json()
        with app.db() as c:
            c.execute('BEGIN IMMEDIATE')
            n = c.execute("SELECT count(*) FROM events WHERE ts>? AND ip=? AND event='Failed login'",
                          (g.now-600,request.remote_addr)).fetchone()[0]
            if n>=6:
                abort(429)
            try:
                return authenticate(c,op,p)
            except Exception:
                c.rollback()
                log(c,'Failed login','unknown')
                if n==5:
                    alert('Repeated login failures',request.remote_addr)
                if op in ('join-options','join'):
                    return {'error':'This link was already used or has expired. Ask for a new one.'},403
                if op=='password':
                    return {'error':'Wrong email or password.'},403
                if op=='passkey':
                    return {'error':'Passkey sign-in failed. Try a registered device or use your other sign-in method.'},403
                return {'error':'Check your credentials. Use a fresh authenticator code.'},403

    def active_ai():
        with app.db() as c:
            row = c.execute('SELECT sealed FROM ai_settings WHERE id=1').fetchone()
        if not row:
            return app.ai_defaults()
        return json.loads(cipher.decrypt(row['sealed']))['config']

    def smtp_accounts():
        with app.db() as c:
            accounts=[json.loads(cipher.decrypt(r[0])) for r in c.execute(
                'SELECT sealed FROM mailboxes ORDER BY email')]
        fallback=delivery.environment()
        if fallback and not any(a['email']==fallback['email'] for a in accounts):
            accounts.append(fallback)
        return accounts

    def account_for(email):
        for account in smtp_accounts():
            if account['email']==email:
                return account
        raise ValueError('Choose a connected sender.')

    def mark(name,ok,detail=''):
        with app.db() as c:
            c.execute('INSERT OR REPLACE INTO connection_checks VALUES(?,?,?,?)',
                      (name,int(ok),int(time.time()),detail))

    def smtp_check(account):
        try:
            with delivery.connect(account):
                pass
        except smtplib.SMTPAuthenticationError:
            raise ValueError('SMTP login rejected. Check the username, app password and SMTP permissions.') from None
        except Exception:
            raise ValueError('Secure SMTP connection failed. Check the provider and outbound port.') from None

    @web.post('/api/mail/<operation>')
    def mailbox(operation):
        require_owner()
        if not g.fresh:
            return {'error':'Sign in again before changing mailboxes.'},428
        if not request.content_length or request.content_length>4096:
            abort(403)
        body=request.get_json()
        if not isinstance(body,dict) or not isinstance(body.get('email'),str):
            abort(400)
        email=body['email'].strip().lower()
        if not app.EMAIL.fullmatch(email) or len(email)>254 or any(x in email for x in ',;:'):
            return {'error':'Enter one sender address.'},400
        try:
            if operation=='connect':
                provider=body.get('provider')
                if not isinstance(provider,str) or provider not in delivery.SERVICES:
                    raise ValueError('Select a supported SMTP service.')
                host,port=delivery.SERVICES[provider]
                username=body.get('username') or email
                password=body.get('password')
                if not all(isinstance(x,str) and x.strip() and x.isprintable() for x in (username,password)):
                    raise ValueError('Enter your SMTP credentials.')
                account=dict(email=email,provider=provider,host=host,port=port,
                             username=username.strip(),password=password)
                smtp_check(account)
                sealed=cipher.encrypt(json.dumps(account).encode())
                with app.db() as c:
                    c.execute('INSERT OR REPLACE INTO mailboxes VALUES(?,?)',(email,sealed))
                mark(email,True)
            elif operation=='check':
                account=account_for(email)
                try:
                    smtp_check(account)
                except ValueError as exc:
                    mark(email,False,str(exc))
                    raise
                mark(email,True)
            elif operation=='remove':
                with app.LOCK,app.db() as c:
                    if not c.execute('DELETE FROM mailboxes WHERE email=?',(email,)).rowcount:
                        raise ValueError('Server accounts are managed outside the app.')
                    c.execute('DELETE FROM connection_checks WHERE name=?',(email,))
            else:
                abort(404)
        except ValueError as exc:
            return {'error':str(exc)},400
        with app.db() as c:
            log(c,'SMTP '+operation+' '+email)
        return {'ok':True}

    alerts=web.alerts=github_alerts.Sender(cipher,mark)
    creating = {}  # one GitHub setup at a time, tied to the session that began it

    @web.post('/api/github/<operation>')
    def github_settings(operation):
        require_owner()
        if not g.fresh:
            return {'error':'Sign in again before changing GitHub alerts.'},428
        if operation=='start':
            state=secrets.token_urlsafe(32)
            creating.clear()
            creating.update(state=state,sid=g.sid,expires=g.now+3600)
            return {'url':'https://github.com/settings/apps/new?state='+state,'manifest':json.dumps(github_alerts.manifest(origin))}
        if operation=='test':
            try:
                alerts.test()
            except ValueError as exc:
                mark('github',False,str(exc))
                return {'error':str(exc)},400
            mark('github',True)
            alerts.wake.set()
        elif operation=='remove':
            farewell('turned off')
        else:
            abort(404)
        with app.db() as c:
            log(c,'GitHub alerts '+operation)
            if operation=='remove':
                alerts.disconnect(c)
                c.execute("DELETE FROM connection_checks WHERE name='github'")
        return {'ok':True}

    def farewell(change):
        if alerts.settings():
            text=f"GitHub alerts were {change} by {g.person or g.email.split('@')[0]}"
            alerts.farewell(text)
            alert(text,actor(g.email,g.person))

    @web.get('/github/created')
    def github_created():
        require_owner()
        state=creating.get('state','')
        if (not state or creating['sid']!=g.sid or creating['expires']<=g.now
                or not secrets.compare_digest(state.encode(),request.args.get('state','').encode())):
            abort(403)
        creating.clear()
        farewell('moved')
        try:
            slug=alerts.create(request.args.get('code',''))
        except ValueError as exc:
            mark('github',False,str(exc))
            return redirect('/#connections')
        mark('github',False,'Install the app on one private repository to finish.')
        with app.db() as c:
            log(c,'GitHub alerts created')
        return redirect(f'https://github.com/apps/{slug}/installations/new')

    @web.get('/github/installed')
    def github_installed():
        require_owner()
        try:
            alerts.attach()
            mark('github',True)
            alerts.wake.set()
        except ValueError as exc:
            mark('github',False,str(exc))
        return redirect('/#connections')

    # Signed opt-out links work without an account.
    def signature(email,purpose='unsubscribe'):
        return hmac.new(os.environ['FACTOR_KEY'].encode(),purpose.encode()+b':'+email.encode(),hashlib.sha256).hexdigest()[:32]

    def signed_token(email,purpose='unsubscribe'):
        return base64.urlsafe_b64encode(email.encode()).decode().rstrip('=')+'.'+signature(email,purpose)

    def read_token(token,purpose):
        try:
            name,sig=token.split('.')
            email=base64.urlsafe_b64decode(name+'='*(-len(name)%4)).decode()
        except ValueError:
            abort(404)
        if not hmac.compare_digest(sig.encode(),signature(email,purpose).encode()):
            abort(404)
        return email

    def opt_out_link(email):
        return origin+'/u/'+signed_token(email)

    def agree_link(email):
        return origin+'/y/'+signed_token(email,'agree')

    public_page='''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Email preferences</title><link rel="stylesheet" href="/carbon/system.css"><link rel="stylesheet" href="/carbon/ui.css">
<body class="signin"><form method="post">%s</form></html>'''

    @web.route('/y/<token>',methods=['GET','POST'])
    def agree(token):
        email=read_token(token,'agree')
        if request.method=='GET':  # Mail scanners open links, so agreeing takes a click.
            return public_page % '<h1>Hear from us</h1><p>Agree to receive marketing emails from us at this address. You can unsubscribe at any time.</p><button>Yes, email me</button>'
        with app.db() as c:
            row=c.execute('SELECT id,permission FROM contacts WHERE email=?',(email,)).fetchone()
            if not row:
                abort(404)
            c.execute('DELETE FROM suppression WHERE email=?',(email,))
            c.execute("UPDATE contacts SET permission='opt_in',agreed=? WHERE id=?",(g.now,row['id']))
            c.execute("INSERT OR IGNORE INTO lists VALUES('Said yes',?)",(row['id'],))
            log(c,'Agreed to marketing',email)
        return public_page % '<h1>Thank you</h1><p>We will be in touch.</p>'

    @web.route('/u/<token>',methods=['GET','POST'])
    def unsubscribe(token):
        email=read_token(token,'unsubscribe')
        shell=public_page
        if request.method=='GET':  # Mail scanners open links, so opting out takes a click.
            return shell % '<h1>Unsubscribe</h1><p>Stop all further emails to this address.</p><button>Unsubscribe</button>'
        app.action('/api/suppress',{'email':email})
        with app.db() as c:
            github_alerts.add(c,'A contact unsubscribed')
        return shell % '<h1>You are unsubscribed</h1><p>We will not email this address again.</p>'

    def notify(subject,message):
        """Tell every owner, using the first sending account that works."""
        with app.db() as c:
            github_alerts.add(c,message)
            people=[r[0] for r in c.execute('SELECT email,active FROM users') if r[1] and (r[0]==owner or not owner_only(c))]
        def deliver():
            for account in smtp_accounts():
                try:
                    with delivery.connect(account) as smtp:
                        for person in people:
                            mail=EmailMessage()
                            mail['From'],mail['To'],mail['Subject']=account['email'],person,'Outreach · '+subject
                            mail.set_content(message+'\n\n'+origin+'/#campaigns')
                            smtp.send_message(mail)
                    return
                except Exception:
                    web.logger.warning('Campaign notice not sent from one account')
        threading.Thread(target=deliver,daemon=True).start()

    engine=web.autopilot=autopilot.Engine(active_ai,smtp_accounts,mark,opt_out_link,int(os.getenv('DAILY_LIMIT','50')),notify,agree_link)

    def search_key():
        provider,_,key=active_ai()
        return key if provider=='deepseek' else os.getenv('DEEPSEEK_API_KEY','')

    def known_lists():
        with app.db() as c:
            return [dict(r) for r in c.execute('''SELECT l.name,COUNT(*) AS size,SUM(t.permission='public_business') AS online
                FROM lists l JOIN contacts t ON t.id=l.contact_id GROUP BY l.name ORDER BY l.name''')]

    STYLES=('Short and direct, under 80 words.','Warm and conversational, under 120 words.','Professional and more detailed, under 170 words.')

    def suggest(goal,name='',now=''):
        lists=known_lists()
        chosen=[x for x in lists if x['name']==name]
        options=[]
        for style in STYLES:
            offered=[dict(name=x['name'],size=x['size']) for x in chosen or lists]
            intro=bool(chosen and chosen[0]['online'])
            draft=app.compose(dict(instruction=(goal[:2300]+'\nStyle: '+style),now=now),active_ai(),offered,intro)
            if chosen:
                draft['list']=name
            draft['intro']=any(x['online'] for x in lists if x['name']==draft['list'])
            options.append(draft)
        return options

    def search_done(text):
        with app.db() as c:
            github_alerts.add(c,text)

    finder=web.finder=leads.Finder(active_ai,search_key,suggest,search_done)

    @web.get('/api/chat')
    def chat_feed():
        with app.db() as c:
            rows=[dict(r) for r in c.execute('SELECT * FROM (SELECT * FROM chat ORDER BY id DESC LIMIT 60) ORDER BY id')]
        for r in rows:
            r['card']=json.loads(r['card']) if r['card'] else None
        return {'messages':rows,'searches':finder.listing()},200,{'X-Background':'1'}

    @web.get('/api/leads')
    def lead_list():
        with app.db() as c:
            return {'leads':[dict(r) for r in c.execute('''SELECT t.company,t.first_name,t.email,t.category,t.source FROM leads l
                JOIN contacts t ON t.id=l.contact_id WHERE l.search_id=? ORDER BY t.category,t.company''',(request.args.get('search',0,int),))]}

    CHAT='''You run Outreach, an email marketing app, for its owners. Decide what the latest message asks for and return only JSON
{"reply":"short plain answer","action":"none or one action name","args":{}}. Actions:
find_businesses {"what":"kind of business","place":"area and country","queries":["4 to 6 varied web searches that surface the businesses' own websites and contact pages"],"words":["lowercase words found in such business names or types"],"categories":["2 to 6 useful categories for sorting them"]}: use when asked to find, scrape, look up or email a kind of business in a place. Templates follow by themselves.
write_templates {"list":"exact list name or empty for everyone"}: use when asked to email or campaign to people already in lists. Offers three templates.
pause_campaign {"campaign_id":1}
resume_campaign {"campaign_id":1}
stop_search {"search_id":1}
block_address {"email":"address"}: never email this address again.
Only state facts given in app_state. You cannot send by yourself: the person picks a template and selects Launch. Never claim something is sent, found or finished unless app_state says so. Never write email addresses you were not given. If a place or business type is missing, ask, with action none. Businesses found online get one introduction that asks permission; those who agree appear in the list "Said yes" and can then receive offers.'''

    @web.post('/api/chat')
    def chat():
        require_owner()
        body=request.get_json()
        text=body.get('text') if isinstance(body,dict) else None
        if not isinstance(text,str) or not 1<=len(text.strip())<=2300:
            return {'error':'Write a message of up to 2,300 characters.'},400
        text,now=text.strip(),str(body.get('now') or '')[:40]
        with app.db() as c:
            history=[dict(role='assistant' if r['author']=='ai' else 'user',text=r['content'][:1000]) for r in c.execute('SELECT * FROM (SELECT * FROM chat ORDER BY id DESC LIMIT 10) ORDER BY id')]
            names={r['id']:r['name'] for r in c.execute('SELECT id,name FROM campaigns')}
        leads.say(g.email,text)
        done=engine.progress()
        facts=dict(now=now,lists=known_lists()[:60],searches=finder.listing()[:5],sending_accounts=len(smtp_accounts()),web_search_connected=bool(search_key()),
                   campaigns=[dict(id=r['campaign_id'],name=names.get(r['campaign_id']),status=r['status'],problem=r['error'],still_to_write=r['remaining'],
                                   counts=done['counts'].get(r['campaign_id'],{})) for r in done['runs'][-15:]])
        card=None
        try:
            answer=app.ai_json(CHAT,dict(app_state=facts,conversation=history,latest_message=text),active_ai(),900)
            reply,op,args=answer.get('reply'),answer.get('action'),answer.get('args')
            reply=reply.strip() if isinstance(reply,str) else ''
            args=args if isinstance(args,dict) else {}
            if op=='find_businesses':
                card=dict(type='search',id=finder.create(args,text))
            elif op=='write_templates':
                name=args.get('list') or ''
                if name and name not in {x['name'] for x in known_lists()}:
                    raise ValueError('I could not find that list. Tell me its exact name.')
                card=dict(type='templates',options=suggest(text,name,now))
            elif op=='pause_campaign':
                engine.pause(int(args['campaign_id']))
            elif op=='resume_campaign':
                engine.resume(int(args['campaign_id']))
            elif op=='stop_search':
                finder.stop(int(args['search_id']))
            elif op=='block_address':
                target=str(args.get('email','')).strip().lower()
                if target not in text.lower():
                    raise ValueError('Type the exact address to block.')
                app.action('/api/suppress',{'email':target})
            if op and op!='none':
                with app.db() as c:
                    log(c,'Chat '+str(op)[:30])
            leads.say('ai',reply or 'Done.',card)
        except ValueError as exc:
            leads.say('ai',str(exc) if not isinstance(exc,(json.JSONDecodeError,UnicodeError)) else 'I could not do that. Try saying it another way.')
        except (KeyError,TypeError):
            leads.say('ai','I could not do that. Try saying it another way.')
        return {'ok':True}

    @web.get('/api/progress')
    def progress():
        return engine.progress(),200,{'X-Background':'1'}

    @web.get('/api/messages')
    def messages():
        a=request.args
        cid,offset=a.get('campaign',0,int),max(0,a.get('offset',0,int))
        like='%'+a.get('q','').strip().replace('!','!!').replace('%','!%').replace('_','!_')+'%'
        where=''' FROM messages m JOIN contacts t ON t.id=m.contact_id WHERE (?='' OR m.status=?) AND (?=0 OR m.campaign_id=?)
            AND (t.email||' '||COALESCE(t.company,'')||' '||m.subject) LIKE ? ESCAPE '!' '''
        args=(a.get('status',''),a.get('status',''),cid,cid,like)
        with app.db() as c:
            return dict(total=c.execute('SELECT COUNT(*)'+where,args).fetchone()[0],
                        rows=[dict(r) for r in c.execute('SELECT m.*,t.email,t.company'+where+'ORDER BY m.id DESC LIMIT 50 OFFSET ?',(*args,offset))])

    @web.get('/api/audience')
    def audience():
        a=request.args
        return {'eligible':engine.eligible(a.get('campaign',0,int),a.get('list',''),max(1,a.get('days',30,int)))}

    @web.post('/api/run/<op>')
    def run(op):
        require_owner()
        p=request.get_json()
        try:
            result={'ok':True}
            if op=='limit':
                require_owner()
                account_for(p['email'])
                daily=int(p['daily'])
                if not 1<=daily<=20000:
                    raise ValueError('Enter a daily limit from 1 to 20,000.')
                with app.db() as c:
                    c.execute('INSERT OR REPLACE INTO sender_limits VALUES(?,?)',(p['email'],daily))
                    log(c,f"Daily limit {p['email']} {daily}")
                return result
            cid=int(p['campaign_id'])
            if op=='preview':
                return {'drafts':engine.preview(cid,str(p.get('list') or ''),max(1,int(p.get('days',30))))}
            if op=='launch':
                engine.launch(cid,p)
            elif op=='pause':
                engine.pause(cid)
            elif op=='resume':
                engine.resume(cid)
            elif op=='approve':
                with app.db() as c:
                    result['approved']=c.execute("UPDATE messages SET status='approved' WHERE campaign_id=? AND status='review'",(cid,)).rowcount
            else:
                abort(404)
        except ValueError as exc:
            return {'error':str(exc)},400
        except (KeyError,TypeError,AttributeError):
            return {'error':'Invalid request.'},400
        with app.db() as c:
            log(c,f'Campaign {op} {cid}')
        return result

    @web.post('/api/connection-check')
    def check_active_ai():
        require_owner()
        config=active_ai()
        if not config[2]:
            return {'error':'Connect an AI provider first.'},400
        try:
            app.ai_reason(dict(company='Example',role='Buyer',notes='Requested a demo'),
                          dict(sender_company='Example Studio',objective='Arrange a demo'),config)
        except ValueError as exc:
            mark('ai',False,str(exc))
            return {'error':str(exc)},400
        mark('ai',True)
        return {'ok':True}

    def require_owner():
        if g.role != 'owner':
            abort(403)

    # Only one pending owner change. Keep the key off the client and out of logs.
    pending = {}
    pending_lock = threading.Lock()

    @web.get('/api/ai/status')
    def ai_status():
        require_owner()
        provider,model,key=active_ai()
        return {'active':bool(key),'model':model,
                'provider':'OpenCode Go' if provider=='opencode-go' else 'DeepSeek'}

    @web.post('/api/ai/<operation>')
    def ai_settings(operation):
        require_owner()
        if not g.fresh:
            return {'error':'Sign in again to manage AI settings.'},428
        if not request.content_length or request.content_length > 8192:
            abort(403)
        body = request.get_json()
        if not isinstance(body,dict):
            abort(403)
        if operation == 'test':
            provider = body.get('provider')
            models = {'deepseek':'deepseek-flash','opencode-go':app.GO_MODEL}
            if not isinstance(provider,str) or provider not in models:
                return {'error':'Choose a supported provider.'},400
            if provider=='opencode-go' and body.get('confirmed') is not True:
                return {'error':'Confirm your subscription permits this use.'},400
            key = body.get('key')
            if not isinstance(key,str) or not 12 <= len(key) <= 512 or not key.isascii() or not key.isprintable() or ' ' in key:
                return {'error':'Enter a valid API key.'},400
            config = [provider,models[provider],key]
            try:
                app.ai_reason(dict(company='Example',role='Buyer',notes='Requested a demo'),
                              dict(sender_company='Example Studio',objective='Arrange a demo'),config)
            except ValueError as exc:
                return {'error':str(exc)},400
            with app.db() as c:
                log(c,'AI connection tested '+provider)
            ticket = secrets.token_urlsafe()
            sealed = cipher.encrypt(json.dumps(dict(config=config)).encode())
            with pending_lock:
                pending.clear()
                pending.update(ticket=ticket,sid=g.sid,sealed=sealed,expires=g.now+300,provider=provider)
            return {'ticket':ticket}
        if operation != 'activate':
            abort(404)
        with pending_lock:
            if (not pending or pending['sid']!=g.sid or pending['expires']<=g.now
                    or body.get('ticket')!=pending['ticket']):
                return {'error':'Test the connection again.'},400
            sealed,provider = pending['sealed'],pending['provider']
            pending.clear()
        with app.db() as c:
            c.execute('INSERT OR REPLACE INTO ai_settings(id,sealed) VALUES(1,?)',(sealed,))
            log(c,'AI provider activated '+provider)
        mark('ai',True)
        return {'active':True}

    def ai_panel():
        return (app.ROOT/'ai-panel.html').read_text().replace('<script>',f'<script nonce="{g.nonce}">')

    @web.get('/ai')
    def ai_page():
        require_owner()
        if not g.fresh:
            return redirect('/login?next=ai')
        return page('ai.html').replace('<!--OWNER_AI-->',ai_panel())

    @web.get('/')
    def dashboard():
        html=page('workspace.html' if g.role=='owner' else 'operations.html')
        if g.role=='owner':
            html=html.replace('<!--OWNER-->',(app.ROOT/'mail-settings.html').read_text())
        return html

    @web.get('/api/requests')
    def request_feed():
        return {'requests':client_requests.listing()},200,{'X-Background':'1'}

    @web.get('/api/state')
    def state():
        if g.role != 'owner':
            return {'role':g.role,'requests':client_requests.listing()}
        config=active_ai()
        data=app.state(config,light=True)
        data.update(engine.progress())
        owner_view=g.role=='owner'
        data.update(role=g.role)
        with app.db() as c:
            data['lists']=[dict(r) for r in c.execute('SELECT name,COUNT(*) AS size FROM lists GROUP BY name ORDER BY name')]
            data['has_passkey']=g.person==SHARED or bool(c.execute('SELECT 1 FROM passkeys WHERE email=? AND person=?',(g.email,g.person)).fetchone())
            checks={r['name']:dict(r) for r in c.execute('SELECT * FROM connection_checks')}
        data['configured'].update(model=config[1],vendor='OpenCode Go' if config[0]=='opencode-go' else 'DeepSeek',
                                  check=checks.get('ai'))
        data['requests']=client_requests.listing()
        data['search']=bool(search_key())
        data['intake']={'ready':len(intake_secret())>=32,'server':bool(os.getenv('INTAKE_SECRET'))}
        data['github']={'connected':'repo' in (linked:=alerts.settings()),'started':bool(linked),'repo':linked.get('repo'),'check':checks.get('github')}
        data['mailboxes']=[]
        for account in smtp_accounts():
            email=account['email']
            item=dict(email=email,provider=account['provider'],check=checks.get(email),
                      limit=engine.limit(email),used=engine.usage(email)[0])
            if owner_view:
                item.update(host=account['host'],port=account['port'])
            data['mailboxes'].append(item)
        data['configured']['smtp']=bool(data['mailboxes'])
        if owner_view:
            data['services']=delivery.SERVICES
        return data

    @web.post('/api/<op>')
    def action(op):
        if not (op=='request-status' and g.role=='operations'):
            require_owner()
        payload=request.get_json()
        if not isinstance(payload,dict):
            abort(400)
        try:
            if op=='send':
                account=account_for(payload.get('email'))
                with app.db() as c:
                    row=c.execute('SELECT r.address,r.days FROM messages m JOIN runs r USING(campaign_id) WHERE m.id=?',(int(payload['id']),)).fetchone()
                result=app.send(int(payload['id']),account,limit=engine.limit(account['email']),link=opt_out_link,agree=agree_link,
                                address=row['address'] if row else '',days=row['days'] if row else None)
                mark(account['email'],True)
            elif op=='request-status':
                result=client_requests.set_handling(payload.get('id'),payload.get('handling'))
            elif op=='compose' and payload.get('plan') is True:
                with app.db() as c:
                    lists=[dict(r) for r in c.execute('SELECT name,COUNT(*) AS size FROM lists GROUP BY name ORDER BY name')]
                result=app.compose(payload,active_ai(),lists)
                mark('ai',True)
            else:
                result=app.action(request.path,payload,active_ai() if op in ('generate','compose') else None)
                if op=='compose':
                    mark('ai',True)
        except app.SenderError as exc:
            mark(account['email'],False,str(exc))
            return {'error':str(exc)},400
        except ValueError as exc:
            if op in ('generate','compose') and str(exc).startswith(('DeepSeek HTTP','OpenCode Go','AI response','Unable to verify','DeepSeek rate')):
                mark('ai',False,str(exc))
            if op=='send' and str(exc).startswith('SMTP attempt'):
                mark(account['email'],False,'Delivery uncertain. Reconcile with the provider before retrying.')
            return {'error':str(exc)},400
        except Exception:
            return {'error':'Operation failed. Refresh before retrying.'},400
        with app.db() as c:
            log(c,op+' '+str(payload.get('id',''))[:20])
        return result

    @web.get('/security')
    def security():
        return page('security.html')

    @web.post('/security/<op>')
    def manage(op):
        p=request.get_json()
        with app.db() as c:
            c.execute('BEGIN IMMEDIATE')
            if not c.execute('SELECT 1 FROM sessions WHERE id=? AND email=?',(g.sid,g.email)).fetchone():
                abort(401)
            if op=='logout':
                c.execute('DELETE FROM sessions WHERE id=?',(g.sid,))
                session.clear()
                log(c,op)
                return {'next':'/login'}
            if op=='list':
                c.execute("DELETE FROM sessions WHERE seen<=? OR started<=?",(g.now-IDLE,g.now-LONGEST))
                def rows(sql,*args):
                    return [dict(r) for r in c.execute(sql,args)]
                if g.role != 'owner':
                    return dict(current=g.sid,owner=False,main=owner,only=owner_only(c),email=g.email,
                        person=g.person,role=g.role,limit=MAX_PEOPLE,shared={'active':False,'email':''},
                        links=[],people=[],accounts=[dict(email=g.email,role=g.role,active=1,
                        passkey=bool(c.execute('SELECT 1 FROM passkeys WHERE email=? AND person=?',(g.email,g.person)).fetchone()),fallback=False)],
                        sessions=rows('SELECT id,email,person,ip,device,seen FROM sessions WHERE email=? AND person=?',g.email,g.person),
                        events=[])
                return dict(current=g.sid,owner=g.role=='owner',main=owner,only=owner_only(c),email=g.email,
                    person=g.person,limit=MAX_PEOPLE,
                    shared=rows('SELECT email,hash IS NOT NULL AS active FROM team_login')[0],
                    links=rows("SELECT l.name,l.expires,COALESCE(r.role,'readonly') AS role FROM links l LEFT JOIN staff_link_roles r USING(token_hash)"),
                    people=rows("SELECT k.person AS name,COUNT(*) AS devices,COALESCE(a.role,'readonly') AS role FROM passkeys k LEFT JOIN staff_access a ON a.email=k.email AND a.person=k.person WHERE k.person<>'' GROUP BY k.email,k.person ORDER BY k.person"),
                    accounts=rows('SELECT email,role,active,EXISTS(SELECT 1 FROM passkeys k WHERE k.email=users.email AND (k.email<>? OR k.person=?)) AS passkey,last_step>0 AS fallback FROM users',g.email,g.person),
                    sessions=rows('SELECT id,email,person,ip,device,seen FROM sessions'),
                    events=rows('SELECT * FROM events ORDER BY rowid DESC LIMIT 100'))
            if not g.fresh:
                return {'error':'Sign in again to confirm this change.'},428
            result={}
            target=p.get('email','').lower().strip()
            if op in ('register','finish') and g.person==SHARED:  # It would keep working after the password changes.
                return {'error':'The team sign-in uses a password only.'},400
            if op=='register':
                return challenge(c,g.sid,registration_options(g.email,g.person))
            if op in ('codes','remove-passkey') and (g.person or not c.execute(
                    'SELECT last_step FROM users WHERE email=?',(g.email,)).fetchone()[0]):
                abort(403)  # Only the owner has another way in.
            if op in ('codes','remove-passkey'):
                require_owner()
            if op=='finish':
                try:
                    cred,pub,count=register(c,p,g.sid)
                except Exception:
                    abort(403)
                save_key(c,g.email,cred,pub,count,g.person)
            elif op=='codes':
                codes=[secrets.token_hex(10) for _ in range(8)]
                c.execute('UPDATE users SET recovery=? WHERE email=?',(json.dumps(list(map(digest,codes))),g.email))
                result={'secret':'\n'.join(codes)}
            elif op=='remove-passkey':
                c.execute('UPDATE users SET cred=NULL,pub=NULL WHERE email=?',(g.email,))
                c.execute("DELETE FROM passkeys WHERE email=? AND person=''",(g.email,))
            elif op=='revoke':
                c.execute('DELETE FROM sessions WHERE id=? AND ((email=? AND person=?) OR ?="owner")',(p['id'],g.email,g.person,g.role))
            elif op=='all':
                c.execute('DELETE FROM sessions WHERE email=? AND person=?',(g.email,g.person))
                session.clear()
                result={'next':'/login'}
            elif op in ('new-password','password-off'):
                require_owner()
                password='-'.join(''.join(secrets.choice(LETTERS) for _ in range(4)) for _ in range(5)) if op=='new-password' else ''
                c.execute('UPDATE team_login SET hash=?',(scramble(password) if password else None,))
                c.execute('DELETE FROM sessions WHERE person=? AND id<>?',(SHARED,g.sid if password else ''))
                result={'secret':password} if password else {}
            elif op in ('invite','cancel','remove-person'):
                require_owner()
                target=known_name(c,p.get('name'))
                if not target:
                    return {'error':'Enter a name of up to 40 characters.'},400
                if op=='invite':
                    role=p.get('role','owner')
                    if role not in staff_permissions.ROLES:
                        return {'error':'Choose full control, operations or read-only.'},400
                    if seats(c,'name:'+target)>=MAX_PEOPLE:
                        return {'error':FULL},409
                    key=secrets.token_urlsafe(32)
                    c.execute('INSERT OR REPLACE INTO links(name,token_hash,expires) VALUES(?,?,?)',(target,digest(key),g.now+86400))
                    c.execute('INSERT OR REPLACE INTO staff_link_roles VALUES(?,?)',(digest(key),role))
                    result={'secret':origin+'/login#invite='+key,'name':target}
                else:
                    c.execute('DELETE FROM links WHERE name=?',(target,))
                    if op=='remove-person':
                        c.execute('DELETE FROM passkeys WHERE person=?',(target,))
                        c.execute('DELETE FROM sessions WHERE person=?',(target,))
                        c.execute('DELETE FROM staff_access WHERE person=?',(target,))
            elif op=='staff-role':
                require_owner()
                target=known_name(c,p.get('name'))
                role=p.get('role')
                if not target or role not in staff_permissions.ROLES:
                    return {'error':'Choose a named staff member and a valid role.'},400
                if not c.execute('UPDATE staff_access SET role=? WHERE email=? AND person=?',(role,owner,target)).rowcount:
                    return {'error':'Staff member not found.'},404
                c.execute('DELETE FROM sessions WHERE email=? AND person=?',(owner,target))
                log(c,'Staff role '+role+' for '+target)
            elif g.role=='owner' and target not in (owner,g.email) and app.EMAIL.fullmatch(target):
                if op in ('suspend','enable'):
                    if op=='enable' and seats(c,target)>=MAX_PEOPLE:
                        return {'error':FULL},409
                    if op=='enable' and owner_only(c):
                        if p.get('enable_team') is not True:
                            abort(403)
                        c.execute('UPDATE team_policy SET only_owner=0')
                    c.execute('UPDATE users SET active=? WHERE email=?',(op=='enable',target))
                elif op=='remove':
                    c.execute('DELETE FROM users WHERE email=?',(target,))
                    c.execute('DELETE FROM passkeys WHERE email=?',(target,))
                else:
                    abort(403)
                c.execute('DELETE FROM sessions WHERE email=?',(target,))
            else:
                abort(403)
            log(c,{'invite':'Access link created for','cancel':'Access link cancelled for','remove-person':'Access removed for',
                   'new-password':'Shared password changed','password-off':'Shared password turned off'}.get(op,op)+' '+target)
            return result
    return web
