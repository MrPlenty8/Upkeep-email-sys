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
import client_requests
import delivery


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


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
        CREATE TABLE IF NOT EXISTS events(ts INTEGER,email TEXT,event TEXT,ip TEXT,device TEXT);
        CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY,value BLOB,expires INTEGER,purpose TEXT);
        """)
        created=c.execute('INSERT OR IGNORE INTO team_policy VALUES(1,?)',(int(initial_only),)).rowcount
        if created and initial_only:
            c.execute('UPDATE users SET active=0 WHERE email<>?',(owner,))
        c.execute("INSERT OR IGNORE INTO users(email,role,keyhash) VALUES(?, 'owner',?)",
                  (owner, json.loads(os.environ['KEY_DIGESTS'])[owner]))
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

    def log(c,event,email=None):
        c.execute('INSERT INTO events VALUES(?,?,?,?,?)',
                  (g.now,email or g.email,event,request.remote_addr,g.device))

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
        g.email = ''
        if request.endpoint == 'intake':
            return  # signed by Upkip instead of a user session
        if request.method == 'POST' and (request.headers.get('Origin') != origin or not request.is_json):
            abort(403)
        if request.endpoint in ('signin','auth','version','static'):
            return
        g.sid = digest(session.get('sid',''))
        with app.db() as c:
            row = c.execute("""SELECT s.*,u.role,u.active FROM sessions s JOIN users u USING(email)
                WHERE id=? AND started>? AND seen>?""",(g.sid,g.now-28800,g.now-900)).fetchone()
            if not allowed(c,row):
                if request.path == '/ai':
                    return redirect('/login?next=ai')
                if request.path=='/security':
                    return redirect('/login?next=security')
                if request.path=='/':
                    return redirect('/login')
                abort(401)
            g.email,g.role,g.fresh = row['email'],row['role'],row['verified']>g.now-300
            g.token = session['csrf']
            if request.method=='POST' and request.headers.get('X-App-Token') != g.token:
                abort(403)
            if request.endpoint != 'request_feed':  # Background refresh is not activity.
                c.execute('UPDATE sessions SET seen=? WHERE id=?',(g.now,g.sid))

    @web.after_request
    def headers(r):
        r.headers.update({'Cache-Control':'no-store','X-Frame-Options':'DENY',
            'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
            'Content-Security-Policy':"default-src 'self'; script-src 'nonce-"+g.get('nonce','none')+
            "'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"})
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
            </script>'''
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

    @web.post('/intake/requests')
    def intake():
        secret = os.getenv('INTAKE_SECRET','')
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
            return client_requests.receive(json.loads(raw))
        except ValueError as exc:
            return {'error':'Invalid JSON.' if isinstance(exc,(json.JSONDecodeError,UnicodeDecodeError)) else str(exc)},422

    @web.get('/login')
    def signin():
        with app.db() as c:
            row = c.execute('SELECT last_step,cred FROM users WHERE email=?',(owner,)).fetchone()
            has_key=c.execute('SELECT 1 FROM users WHERE active=1 AND cred IS NOT NULL AND (email=? OR ?=0)',(owner,owner_only(c))).fetchone()
        pairing = not row['last_step']
        return (page('signin.html')
                .replace('__PAIRING__', 'true' if pairing else 'false')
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

    def registration_options(email):
        from webauthn.helpers.structs import ResidentKeyRequirement
        return wa.generate_registration_options(
            rp_id=host,rp_name='Outreach AI',user_name=email,user_id=hashlib.sha256(email.encode()).digest(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,user_verification=UserVerificationRequirement.REQUIRED))

    def register(c,p,purpose):
        result=wa.verify_registration_response(credential=p['credential'],**verify(c,purpose))
        credential=base64.urlsafe_b64encode(result.credential_id).decode().rstrip('=')
        return credential,result.credential_public_key,result.sign_count

    def accept_invitation(c,op,p):
        email=p['email'].strip().lower()
        token_hash=digest(p['invite'])
        invite=c.execute('SELECT role FROM invitations WHERE email=? AND token_hash=? AND expires>?',
                         (email,token_hash,g.now)).fetchone()
        if owner_only(c) or not invite or email==owner:
            raise ValueError()
        purpose='invite-'+token_hash
        if op=='join-options':
            return challenge(c,purpose,registration_options(email))
        cred,pub,count=register(c,p,purpose)
        c.execute('INSERT INTO users(email,role,keyhash,cred,pub,counter) VALUES(?,?,?,?,?,?)',
                  (email,invite['role'],digest(secrets.token_urlsafe(32)),cred,pub,count))
        c.execute('DELETE FROM invitations WHERE email=?',(email,))
        log(c,'Invitation accepted',email)
        return c.execute('SELECT * FROM users WHERE email=?',(email,)).fetchone()

    def authenticate(c,op,p):
        if op=='options':
            return challenge(c,'login',wa.generate_authentication_options(
                rp_id=host,user_verification=UserVerificationRequirement.REQUIRED))
        if op in ('join-options','join'):
            user=accept_invitation(c,op,p)
            if op=='join-options':
                return user
        elif op=='passkey':
            cred = p['credential']
            user = c.execute('SELECT * FROM users WHERE cred=?',(cred['id'],)).fetchone()
            if not allowed(c,user):
                raise ValueError()
            result = wa.verify_authentication_response(credential=cred,credential_public_key=user['pub'],
                credential_current_sign_count=user['counter'],**verify(c,'login'))
            c.execute('UPDATE users SET counter=? WHERE email=?',(result.new_sign_count,user['email']))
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
        email = user['email']
        session.clear()
        session.update(sid=secrets.token_urlsafe(),csrf=secrets.token_urlsafe())
        c.execute('DELETE FROM sessions WHERE seen<=? OR started<=?',(g.now-900,g.now-28800))
        c.execute('INSERT INTO sessions VALUES(?,?,?,?,?,?,?)',
                  (digest(session['sid']),email,g.now,g.now,g.now,request.remote_addr,g.device))
        new = not c.execute("SELECT 1 FROM events WHERE email=? AND device=? AND ip=? AND event LIKE 'Login %'",
                            (email,g.device,request.remote_addr)).fetchone()
        log(c,'Login '+op,email)
        if new:
            log(c,'New device or network',email)
            alert('New sign-in',f'{email} · {request.remote_addr} · {g.device}')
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
                    return {'error':'Check your invited email and link. Ask the owner for a new link if it expired.'},403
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
        if g.role != 'owner' or g.email != owner:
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
        html=page('workspace.html')
        if g.role=='owner' and g.email==owner:
            html=html.replace('<!--OWNER-->',(app.ROOT/'mail-settings.html').read_text())
        return html

    @web.get('/api/requests')
    def request_feed():
        return {'requests':client_requests.listing()},200,{'X-Background':'1'}

    @web.get('/api/state')
    def state():
        config=active_ai()
        data=app.state(config)
        owner_view=g.role=='owner' and g.email==owner
        data.update(role=g.role,limit=int(os.getenv('DAILY_LIMIT','50')))
        with app.db() as c:
            data['has_passkey']=bool(c.execute('SELECT cred FROM users WHERE email=?',(g.email,)).fetchone()[0])
            checks={r['name']:dict(r) for r in c.execute('SELECT * FROM connection_checks')}
        data['configured'].update(model=config[1],vendor='OpenCode Go' if config[0]=='opencode-go' else 'DeepSeek',
                                  check=checks.get('ai'))
        data['requests']=client_requests.listing()
        data['mailboxes']=[]
        for account in smtp_accounts():
            email=account['email']
            item=dict(email=email,provider=account['provider'],check=checks.get(email))
            if owner_view:
                item.update(host=account['host'],port=account['port'])
            data['mailboxes'].append(item)
        data['configured']['smtp']=bool(data['mailboxes'])
        if owner_view:
            data['services']=delivery.SERVICES
        return data

    @web.post('/api/<op>')
    def action(op):
        if g.role=='viewer' or (g.role=='staff' and op not in ('campaign','import','generate','compose','request-status')):
            abort(403)
        if op in ('send','approve','suppress') and not g.fresh:
            return {'error':'Sign in again before this action.'},428
        payload=request.get_json()
        if not isinstance(payload,dict):
            abort(400)
        try:
            if op=='send':
                account=account_for(payload.get('email'))
                result=app.send(int(payload['id']),account)
                mark(account['email'],True)
            elif op=='request-status':
                result=client_requests.set_handling(payload.get('id'),payload.get('handling'))
            else:
                result=app.action(request.path,payload,active_ai() if op in ('generate','compose') else None)
                if op=='compose':
                    mark('ai',True)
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
                c.execute("DELETE FROM sessions WHERE seen<=? OR started<=?",(g.now-900,g.now-28800))
                scope = () if g.role=='owner' else (g.email,)
                where = '' if not scope else ' WHERE email=?'
                def rows(sql):
                    return [dict(r) for r in c.execute(sql,scope)]
                return dict(current=g.sid,owner=g.role=='owner',only=owner_only(c),email=g.email,
                    invitations=rows('SELECT email,role,expires FROM invitations') if g.role=='owner' else [],
                    accounts=rows('SELECT email,role,active,cred IS NOT NULL AS passkey,last_step>0 AS fallback FROM users'+where),
                    sessions=rows('SELECT id,email,ip,device,seen FROM sessions'+where),
                    events=rows('SELECT * FROM events'+where+' ORDER BY rowid DESC LIMIT 100'))
            if not g.fresh:
                return {'error':'Sign in again to confirm this change.'},428
            result={}
            target=p.get('email','').lower().strip()
            if op=='register':
                return challenge(c,g.sid,registration_options(g.email))
            if op in ('codes','remove-passkey') and not c.execute(
                    'SELECT last_step FROM users WHERE email=?',(g.email,)).fetchone()[0]:
                abort(403)
            if op=='finish':
                try:
                    cred,pub,count=register(c,p,g.sid)
                except Exception:
                    abort(403)
                c.execute('UPDATE users SET cred=?,pub=?,counter=? WHERE email=?',(cred,pub,count,g.email))
            elif op=='codes':
                codes=[secrets.token_hex(10) for _ in range(8)]
                c.execute('UPDATE users SET recovery=? WHERE email=?',(json.dumps(list(map(digest,codes))),g.email))
                result={'secret':'\n'.join(codes)}
            elif op=='remove-passkey':
                c.execute('UPDATE users SET cred=NULL,pub=NULL WHERE email=?',(g.email,))
            elif op=='revoke':
                c.execute('DELETE FROM sessions WHERE id=? AND (email=? OR ?="owner")',(p['id'],g.email,g.role))
            elif op=='all':
                if g.role=='owner':
                    c.execute('DELETE FROM sessions')
                else:
                    c.execute('DELETE FROM sessions WHERE email=?',(g.email,))
                session.clear()
                result={'next':'/login'}
            elif op=='owner-only':
                require_owner()
                c.execute('UPDATE team_policy SET only_owner=1')
                c.execute('DELETE FROM invitations')
                c.execute('UPDATE users SET active=0 WHERE email<>?',(owner,))
                c.execute('DELETE FROM sessions WHERE email<>?',(owner,))
            elif g.role=='owner' and g.email==owner and target!=owner and app.EMAIL.fullmatch(target):
                if op=='invite':
                    if owner_only(c) and p.get('enable_team') is not True:
                        abort(403)
                    if p.get('role') not in ('admin','staff','viewer') or len(target)>254:
                        abort(403)
                    if c.execute('SELECT 1 FROM users WHERE email=?',(target,)).fetchone():
                        return {'error':'Account already exists. Manage it in Accounts.'},409
                    c.execute('UPDATE team_policy SET only_owner=0')
                    key=secrets.token_urlsafe(32)
                    c.execute('INSERT OR REPLACE INTO invitations VALUES(?,?,?,?)',
                              (target,p['role'],digest(key),g.now+86400))
                    result={'secret':origin+'/login#invite='+key}
                elif op=='cancel':
                    c.execute('DELETE FROM invitations WHERE email=?',(target,))
                elif op in ('suspend','enable'):
                    if op=='enable' and owner_only(c):
                        if p.get('enable_team') is not True:
                            abort(403)
                        c.execute('UPDATE team_policy SET only_owner=0')
                    c.execute('UPDATE users SET active=? WHERE email=?',(op=='enable',target))
                elif op=='remove':
                    c.execute('DELETE FROM users WHERE email=?',(target,))
                    c.execute('DELETE FROM invitations WHERE email=?',(target,))
                else:
                    abort(403)
                c.execute('DELETE FROM sessions WHERE email=?',(target,))
            else:
                abort(403)
            log(c,op+' '+target)
            return result
    return web
