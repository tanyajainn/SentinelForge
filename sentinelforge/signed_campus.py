"""Optional authenticated campus snapshot transport. One private key per device."""
import hashlib
import hmac
import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from .campus import atomic, read_bounded_json, safe_endpoint, render, LABEL


def mac(body,key):
    if not isinstance(key,bytes) or len(key)<32:
        raise ValueError('device key must contain at least 32 bytes')
    return hmac.new(key,json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode(),hashlib.sha256).hexdigest()


def publish(db,root,alias,key):
    folder=safe_endpoint(root,alias)
    with closing(sqlite3.connect(db.resolve().as_uri()+'?mode=ro',uri=True)) as con:
        rows=con.execute('SELECT id,timestamp,severity,rule FROM alerts ORDER BY id DESC LIMIT 100').fetchall()[::-1]
        health=con.execute('SELECT channel,checked_at,error IS NULL FROM channel_health').fetchall()
    body=dict(version=1,alias=alias,stamp=time.time_ns(),rows=rows,channels=[(a,b,bool(c)) for a,b,c in health])
    atomic(folder/'signed.json',json.dumps(dict(body=body,signature=mac(body,key))))


def receive(root,cache,alias,key,now=None):
    packet=read_bounded_json(safe_endpoint(root,alias)/'signed.json')
    if not isinstance(packet,dict) or not isinstance(packet.get('body'),dict):
        raise ValueError('invalid envelope')
    body=packet['body']
    if not isinstance(packet.get('signature'),str) or not hmac.compare_digest(mac(body,key),packet['signature']):
        raise ValueError('bad signature')
    if body.get('version')!=1 or body.get('alias')!=alias or type(body.get('stamp')) is not int:
        raise ValueError('wrong schema or endpoint')
    stamp=body['stamp']
    age=((time.time_ns() if now is None else now)-stamp)/1e9
    if not -30<=age<=90:
        raise ValueError('stale or future heartbeat')
    rows=body['rows']
    if not isinstance(rows,list) or len(rows)>100 or not isinstance(body['channels'],list):
        raise ValueError('invalid rows')
    folder=safe_endpoint(cache,alias)
    previous=folder/'heartbeat.json'
    if previous.exists() and read_bounded_json(previous)['stamp']>=stamp:
        raise ValueError('duplicate or older heartbeat')
    atomic(folder/'batch-00000000000000000001.json',json.dumps(rows))
    atomic(previous,json.dumps(dict(time=stamp/1e9,stamp=stamp,channels=body['channels'])))


def main():
    import argparse
    p=argparse.ArgumentParser()
    p.add_argument('mode',choices=['publish','view'])
    p.add_argument('root',type=Path)
    p.add_argument('alias',nargs='+')
    p.add_argument('--db',type=Path)
    p.add_argument('--cache',type=Path)
    a=p.parse_args()
    if any(not LABEL.fullmatch(x) for x in a.alias):
        p.error('invalid alias')
    if a.mode=='publish' and (len(a.alias)!=1 or not a.db):
        p.error('publish requires one alias and --db')
    if a.mode=='view' and (not a.cache or a.cache.resolve()==a.root.resolve()):
        p.error('view requires a separate trusted local --cache')
    while True:
        for alias in a.alias:
            key=bytes.fromhex(os.environ['SF_CAMPUS_'+alias])
            try:
                if a.mode=='publish':
                    publish(a.db,a.root,alias,key)
                else:
                    receive(a.root,a.cache,alias,key)
            except (OSError,ValueError,TypeError,KeyError,sqlite3.Error,OverflowError,RecursionError) as exc:
                print(alias,'snapshot rejected or unavailable',type(exc).__name__,flush=True)
        if a.mode=='view':
            atomic(a.cache/'dashboard.html',render(a.cache,a.alias))
        time.sleep(15)


if __name__=='__main__':
    main()
