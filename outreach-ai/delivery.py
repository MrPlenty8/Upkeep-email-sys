"""Outbound accounts. Only preset SMTP endpoints accept UI credentials."""
import os
import smtplib
import ssl
from contextlib import contextmanager

SERVICES = {
    'Hostinger': ('smtp.hostinger.com',465),
    'Gmail / Google Workspace': ('smtp.gmail.com',465),
    'Microsoft 365': ('smtp.office365.com',587),
    'Yahoo': ('smtp.mail.yahoo.com',465),
    'Zoho US': ('smtp.zoho.com',465),
    'Fastmail': ('smtp.fastmail.com',465),
    'Brevo': ('smtp-relay.brevo.com',587),
}


def environment():
    user=os.getenv('SMTP_USER')
    host=os.getenv('SMTP_HOST')
    password=os.getenv('SMTP_PASSWORD')
    if not (user and host and password):
        return None
    return dict(provider='Server',host=host,port=int(os.getenv('SMTP_PORT','465')),
                email=os.getenv('SMTP_FROM') or user,username=user,password=password)


@contextmanager
def connect(account):
    tls=ssl.create_default_context()
    port=account['port']
    if port==587:
        smtp=smtplib.SMTP(account['host'],port,timeout=15)
    else:
        smtp=smtplib.SMTP_SSL(account['host'],port,context=tls,timeout=15)
    with smtp as server:
        if port==587:
            server.starttls(context=tls)
        server.login(account['username'],account['password'])
        yield server
