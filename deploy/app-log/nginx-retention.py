#!/usr/bin/python3
"""Remove closed, acknowledged Nginx segments before their first entry turns one day old."""
from pathlib import Path
import datetime as dt
import gzip
import hashlib
import re
import sqlite3
import time
import os

state=Path('/var/lib/anytoken-log-stream-nginx/offsets.sqlite')
root=Path('/var/log/nginx')
if not state.exists():
    raise SystemExit('Nginx shipper has no checkpoint')
db=sqlite3.connect('file:'+str(state)+'?mode=ro',uri=True)
cut=time.time()-22*3600
opened=set()
for proc in Path('/proc').iterdir():
    if not proc.name.isdigit():continue
    try:
        if (proc/'comm').read_text().strip()!='nginx':continue
        for fd in (proc/'fd').iterdir():
            try:s=fd.stat();opened.add((s.st_dev,s.st_ino))
            except FileNotFoundError:pass
    except FileNotFoundError:pass
removed=0
for p in root.iterdir():
    m=re.fullmatch(r'(access|error)\.log\.\d+(?:\.gz)?',p.name)
    if not m or p.is_symlink():continue
    st=p.stat()
    if (st.st_dev,st.st_ino) in opened or time.time()-st.st_mtime<60:continue
    if st.st_size == 0:
        if st.st_mtime <= cut:
            p.unlink();removed+=1
        continue
    # Receipt is recorded only after all complete records in this segment were accepted.
    ack=db.execute('select mtime_ns,size from finished where name=?',(str(p),)).fetchone()
    if ack!=(st.st_mtime_ns,st.st_size):continue
    with (gzip.open(p,'rb') if p.suffix=='.gz' else p.open('rb')) as f:
        head=f.readline()
    if not head:continue
    identity=m[1]+'.log-'+hashlib.sha256(head).hexdigest()
    off=db.execute('select pos from offsets where source=?',(identity,)).fetchone()
    if not off:continue
    if p.suffix!='.gz' and int(off[0])!=st.st_size:continue
    age=st.st_mtime
    a=re.search(rb'\[(\d{2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]',head)
    if a:age=dt.datetime.strptime(a[1].decode(),'%d/%b/%Y:%H:%M:%S %z').timestamp()
    elif re.match(rb'^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d',head):age=dt.datetime.strptime(head[:19].decode(),'%Y/%m/%d %H:%M:%S').timestamp()
    if age>cut:continue
    current=p.stat()
    if (current.st_ino,current.st_mtime_ns,current.st_size)!=(st.st_ino,st.st_mtime_ns,st.st_size):continue
    p.unlink();removed+=1
print('nginx archived segments removed',removed)
