"""One-time owner pairing inside the app container, from the VPS console."""
import getpass
import os
import secrets
import shutil
import sys
import time

import pyotp
import qrcode
from cryptography.fernet import Fernet
import app


def render(uri):
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_L, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    rows = qr.get_matrix()
    width = len(rows)
    if shutil.get_terminal_size().lines < (width+1)//2+2:
        raise SystemExit("Maximize the VPS terminal or zoom out, then run again.")
    if width >= shutil.get_terminal_size().columns:
        raise SystemExit(f'Widen the terminal to at least {width+1} columns and run again.')
    rows.append([False]*width)
    print('\033[?1049h\033[2J\033[H', end='')
    try:
        print('Google Authenticator  +  Scan a QR code')
        for top,bottom in zip(rows[::2],rows[1::2]):
            print('\033[30;107m'+''.join(' ▀▄█'[int(a)+2*int(b)] for a,b in zip(top,bottom))+'\033[0m')
        return getpass.getpass('Enter the six-digit code (hidden): ').strip()
    finally:
        print('\033[0m\033[?1049l',end='',flush=True)


def pair():
    email = os.environ['EDITORS'].strip().lower()
    cipher = Fernet(os.environ['FACTOR_KEY'].encode())
    with app.db() as c:
        user = c.execute("SELECT * FROM users WHERE email=? AND role='owner' AND active=1",(email,)).fetchone()
    if not user or user['last_step'] or user['cred']:
        raise SystemExit('Pairing unavailable. Existing credentials were left unchanged.')
    original = user['otp']
    seed = cipher.decrypt(original).decode() if original else pyotp.random_base32()
    otp = pyotp.TOTP(seed)
    code = render(otp.provisioning_uri(email,issuer_name='Outreach AI'))
    now = int(time.time())
    if not code.isascii() or not code.isdigit() or not secrets.compare_digest(otp.at(now),code):
        raise SystemExit('Code did not match. Run again and scan the newly displayed QR.')
    with app.db() as c:
        changed = c.execute("""UPDATE users SET otp=?,last_step=? WHERE email=? AND active=1
            AND role='owner' AND last_step=0 AND otp IS ? AND cred IS NULL""",
            (cipher.encrypt(seed.encode()),now//30,email,original)).rowcount
        if changed != 1:
            raise SystemExit('Account changed during setup. No changes saved.')
        c.execute("UPDATE events SET event='Failed login before owner enrollment' WHERE event='Failed login' AND ts>?",(now-600,))
        c.execute("INSERT INTO events VALUES(?,?,?,?,?)",(now,email,'Authenticator paired','local','VPS console'))
    print('Paired. Refresh the login page. Use your email, access key and the NEXT six-digit code.')
    print('To see your access key privately: cat /opt/upkeep-outreach/owner.key')


if __name__=='__main__':
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise SystemExit('Use an interactive terminal.')
    pair()
