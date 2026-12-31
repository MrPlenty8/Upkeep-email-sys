"""Private origin. Keep behind HTTPS, with one threaded worker."""
import hashlib
import hmac
import os
import re
import secrets

import json
import threading
import time
import jwt
from flask import Flask, abort, g, request, session, redirect

import app


def create_app():
    if os.getenv("AUTH_MODE") == "secure":
        from secure import build
        web = build()
        web.autopilot.start()
        web.finder.start()
        web.alerts.start()
        return web
    web = Flask(__name__, static_folder='carbon', static_url_path='/carbon')
    web.config['MAX_CONTENT_LENGTH'] = 20_000_000
    local = os.getenv('AUTH_MODE') == 'access-key'
    if local:
        sessions = {}
        lock = threading.Lock()
        accounts = json.loads(os.environ['KEY_DIGESTS'])
        web.config.update(SECRET_KEY=secrets.token_bytes(32), SESSION_COOKIE_SECURE=True,
                          SESSION_COOKIE_NAME='__Host-upkeep', SESSION_COOKIE_SAMESITE='Lax',
                          PERMANENT_SESSION_LIFETIME=28800)
    else:
        team = os.environ['ACCESS_TEAM']
        audience = os.environ['ACCESS_AUD']
        if not re.fullmatch('[a-z0-9-]+', team) or not audience.strip():
            raise ValueError('Set Cloudflare team slug and application audience')
        issuer = f'https://{team}.cloudflareaccess.com'
        keys = jwt.PyJWKClient(issuer + '/cdn-cgi/access/certs', timeout=5)
    secret = secrets.token_bytes(32)

    def addresses(key):
        return {v.strip().lower() for v in os.getenv(key, '').split(',') if v.strip()}

    editors, viewers = addresses('EDITORS'), addresses('VIEWERS')
    if not editors or editors & viewers or any(not app.EMAIL.fullmatch(x) for x in editors | viewers):
        raise ValueError('Specify editor emails and a separate optional viewer list')
    app.init()

    if local:
        @web.route('/login', methods=['GET','POST'])
        def login():
            if request.method == 'GET':
                session['nonce'] = secrets.token_urlsafe()
                return (app.ROOT/'login.html').read_text().replace('__NONCE__', session['nonce'])
            if not session.get('nonce') or request.form.get('nonce') != session['nonce']:
                abort(403)
            email = request.form['email'].lower().strip()
            digest = hashlib.sha256(request.form['key'].strip().encode()).hexdigest()
            if email not in accounts or not secrets.compare_digest(accounts[email], digest):
                return 'Invalid email or access key. <a href="/login">Try again</a>', 401
            session.clear()
            session.permanent = True
            sid = secrets.token_urlsafe()
            with lock:
                now = time.monotonic()
                for old in [s for s, (_, end) in sessions.items() if end <= now]:
                    sessions.pop(old)
                sessions[sid] = (email, now + 28800)
            session['sid'] = sid
            return redirect('/')

        @web.get('/logout')
        def logout():
            with lock:
                sessions.pop(session.get('sid'), None)
            session.clear()
            return redirect('/login')

    @web.before_request
    def authorize():
        if request.endpoint=='static':
            return
        if local:
            if request.endpoint in ('login','logout'):
                return
            with lock:
                email, expiry = sessions.get(session.get('sid'), (None, 0))
            if expiry <= time.monotonic():
                email = None
            if not email and request.path == '/':
                return redirect('/login')
        else:
            token = request.headers.get('Cf-Access-Jwt-Assertion')
            if not token:
                abort(403)
            try:
                key = keys.get_signing_key_from_jwt(token).key
                claims = jwt.decode(token, key, algorithms=['RS256'], audience=audience,
                                    issuer=issuer, options={'require': ['exp', 'email']})
            except (jwt.PyJWTError, ValueError):
                abort(403)
            email = str(claims['email']).lower()
        if email not in editors | viewers:
            abort(403)
        g.viewer = email in viewers
        g.token = hmac.new(secret, email.encode(), hashlib.sha256).hexdigest()
        if request.path != '/' and request.headers.get('X-App-Token') != g.token:
            abort(403)
        if request.method == 'POST' and g.viewer:
            abort(403)

    @web.after_request
    def protect(response):
        response.headers.update({'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY',
                                 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer'})
        return response

    @web.errorhandler(403)
    def denied(error):
        return {'error': 'Access denied. Check permissions or reload to sign in.'}, 403

    @web.get('/')
    def dashboard():
        page = (app.ROOT/'index.html').read_text().replace('__TOKEN__', g.token)
        role = 'Read only' if g.viewer else 'Editor'
        if g.viewer:
            page = page.replace('</style>', 'section button{display:none}</style>')
        logout_url = "/logout" if local else "/cdn-cgi/access/logout"
        return page.replace('</header>', f'<span>{role} · <a style="color:white" href="{logout_url}">Sign out</a></span></header>')

    @web.get('/api/state')
    def state():
        return app.state()

    @web.post('/api/<operation>')
    def action(operation):
        payload = request.get_json()
        try:
            return app.action(request.path, payload)
        except ValueError as exc:
            return {'error': str(exc)}, 400
        except (TypeError, KeyError, AttributeError):
            return {'error': 'Invalid request.'}, 400
        except Exception:
            return {'error': 'Operation failed. Refresh delivery status before retrying.'}, 500

    return web
