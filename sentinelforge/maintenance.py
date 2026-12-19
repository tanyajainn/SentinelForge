"""Bounded diagnostic logs and opt-in SQLite snapshots."""
import os
import sqlite3
import tempfile
import time
from pathlib import Path


def rotate(path,limit=2097152,keep=3):
    if not 1<=keep<=30 or limit<1024:
        raise ValueError('invalid rotation policy')
    if path.exists() and path.stat().st_size>=limit:
        for n in range(keep,0,-1):
            old=path if n==1 else Path(str(path)+'.'+str(n-1))
            if old.exists():
                os.replace(old,str(path)+'.'+str(n))


def snapshot(db,folder,keep=3):
    if not 1<=keep<=30:
        raise ValueError('invalid retention')
    folder.mkdir(mode=0o700,parents=True,exist_ok=True)
    name=folder/f'snapshot-{time.time_ns()}.sqlite3'
    fd,tmp=tempfile.mkstemp(dir=folder)
    os.close(fd)
    try:
        copy=sqlite3.connect(tmp)
        try:
            db.backup(copy)
            copy.execute('VACUUM')
            if copy.execute('PRAGMA quick_check').fetchone()!=('ok',):
                raise ValueError('backup failed integrity check')
        finally:
            copy.close()
        os.replace(tmp,name)
        for old in sorted(folder.glob('snapshot-*.sqlite3'),reverse=True)[keep:]:
            if old.stem[9:].isdigit():
                old.unlink()
        return name
    finally:
        Path(tmp).unlink(missing_ok=True)
