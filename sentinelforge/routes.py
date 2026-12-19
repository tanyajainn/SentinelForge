"""Opt-in secondary delivery with minimal structured summaries and independent leases."""
import hashlib
import hmac
import json
import os
import re
import smtplib
import ssl
import sys
import time
from email.message import EmailMessage
from http.client import HTTPSConnection
from urllib.parse import urlsplit


def summary(alert, ident):
    info=(alert.evidence or [{}])[0]
    rule=alert.rule if re.fullmatch('[a-z0-9-]{1,80}', alert.rule) else 'unknown'
    attack=info.get('attack_id','')
    return {'event.id':str(ident),'rule.id':rule,'event.severity':alert.severity,
            'event.code':info.get('event_id') if type(info.get('event_id')) is int else None,
            'winlog.record_id':info.get('record_id') if type(info.get('record_id')) is int else None,
            'threat.technique.id':attack if isinstance(attack,str) and re.fullmatch(r'T\d{4}(?:\.\d{3})?',attack) else None,
            'action':'Review the local record against approved changes. Escalate unexplained activity to IT.'}


def post(kind,record,env):
    uri=urlsplit(env['SF_'+kind.upper()+'_URL'])
    if uri.scheme!='https' or not uri.hostname or uri.username is not None or uri.fragment:
        raise ValueError('invalid destination')
    body=json.dumps(record,sort_keys=True).encode()
    headers={'Content-Type':'application/json'}
    if kind=='webhook':
        key=env['SF_WEBHOOK_KEY'].encode()
        if len(key)<32:
            raise ValueError('short key')
        stamp=str(int(time.time()))
        headers['X-SF-Time']=stamp
        headers['X-SF-Signature']=hmac.new(key,stamp.encode()+b'.'+body,hashlib.sha256).hexdigest()
    else:
        body=json.dumps({'text':body.decode()}).encode()
    conn=HTTPSConnection(uri.hostname,uri.port or 443,timeout=10,context=ssl.create_default_context())
    try:
        conn.request('POST',(uri.path or '/')+('?' + uri.query if uri.query else ''),body,headers)
        if not 200<=conn.getresponse().status<300:
            raise OSError('remote rejection')
    finally:
        conn.close()


def smtp(record,env):
    msg=EmailMessage()
    sender=env['SF_SMTP_USER']
    msg['From']=sender
    msg['To']=env['SF_SMTP_TO']
    msg['Subject']='SentinelForge '+record['rule.id']
    msg.set_content(json.dumps(record,indent=2))
    ctx=ssl.create_default_context()
    port=int(env.get('SF_SMTP_PORT','465'))
    if port not in (465,587):
        raise ValueError('unsupported submission port')
    factory=smtplib.SMTP_SSL if port==465 else smtplib.SMTP
    with factory(env['SF_SMTP_HOST'],port,timeout=15,**({'context':ctx} if port==465 else {})) as server:
        if port==587:
            server.starttls(context=ctx)
        if env.get('SF_SMTP_OAUTH'):
            import base64
            token=('user='+sender+'\x01auth=Bearer '+env['SF_SMTP_OAUTH']+'\x01\x01').encode()
            code,_=server.docmd('AUTH','XOAUTH2 '+base64.b64encode(token).decode())
            if code!=235:
                raise OSError('OAuth rejected')
        else:
            server.login(sender,env['SF_SMTP_PASSWORD'])
        server.send_message(msg)


def tick(store,env=None):
    env=os.environ if env is None else env
    if not store.is_baselined():
        return
    for route in set(env.get('SF_ROUTES','').split(',')) & {'webhook','slack','teams','smtp'}:
        channel='route-'+route
        claim=store.claim_notification(channel)
        if not claim:
            continue
        ident,alert,token=claim
        try:
            if alert.severity in env.get('SF_'+route.upper()+'_LEVELS','high,critical').split(','):
                record=summary(alert,ident)
                if route=='smtp':
                    smtp(record,env)
                else:
                    post(route,record,env)
            else:
                with store.db:
                    store.db.execute("UPDATE notification_state SET status='grouped' WHERE alert_id=? AND channel=? AND lease_owner=?",(ident,channel,token))
                continue
        except Exception as exc:
            store.finish_notification(ident,channel,token,type(exc).__name__,retry_after=time.time()+300)
        else:
            store.finish_notification(ident,channel,token)
