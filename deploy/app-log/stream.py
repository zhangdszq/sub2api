#!/usr/bin/python3
"""Ship application journals and rotating Nginx files; persist only acknowledged offsets."""
import datetime as dt
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import sys
import time

HOST = socket.gethostname()
UNIT = 'anytoken-pool-api' if HOST == 'master' else 'sub2api'
KIND = sys.argv[1]
TOPIC = KIND + '-' + HOST
STATE = Path(os.environ['STATE_DIRECTORY'])
START = int(time.time()) - 30 * 86400
ACCESS_TIME = re.compile(rb'\[(\d{2}/[A-Z][a-z]{2}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]')
ERROR_TIME = re.compile(rb'^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)')
GATEWAY = re.compile(r'^(\S+)\s+(DEBUG|INFO|WARN|WARNING|ERROR|FATAL|PANIC|DPANIC)\s+([^\s]+)\s+(.*)$', re.S)
JAVA = re.compile(r'^\S+\s+(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\s+')
NGINX_LEVEL = re.compile(r'\[(debug|info|notice|warn|error|crit|alert|emerg)\]')
FIELDS = ('service','level','component','request_id','client_request_id','user_id','account_id','api_key_id','platform','model','logger')
db = sqlite3.connect(STATE / 'offsets.sqlite')
db.execute('CREATE TABLE IF NOT EXISTS offsets (source TEXT PRIMARY KEY, pos TEXT NOT NULL, total INTEGER NOT NULL DEFAULT 0)')
db.execute('CREATE TABLE IF NOT EXISTS finished (name TEXT PRIMARY KEY, mtime_ns INTEGER, size INTEGER)')
pipe = subprocess.Popen(['/opt/anytoken-log-archive/archive','pipe'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

def digest(s):
    return hashlib.sha256(s).hexdigest()

def position(key):
    row = db.execute('SELECT pos FROM offsets WHERE source=?',(key,)).fetchone()
    return row[0] if row else None

def send(key, events, pos):
    if events:
        packet=json.dumps({'topic':TOPIC,'events':events},ensure_ascii=False,separators=(',',':')).encode()
        pipe.stdin.write(packet+b'\n')
        pipe.stdin.flush()
        if pipe.stdout.readline().strip() != ('ok %d'%len(events)).encode():
            raise RuntimeError('SLS did not acknowledge batch')
    db.execute('INSERT INTO offsets(source,pos,total) VALUES (?,?,?) ON CONFLICT(source) DO UPDATE SET pos=excluded.pos,total=offsets.total+excluded.total',(key,str(pos),len(events)))
    db.commit()

def event(us, key, fields):
    fields.update(host=HOST,ops_visible='0',source_kind=KIND,event_us=str(us),event_id=digest((TOPIC+'|'+key).encode()))
    return {'time':us//1000000,'fields':fields}

def journal():
    key=UNIT
    cmd=['journalctl','--namespace=*','--no-pager','-q','--all','-u',UNIT,'-o','json','--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER']
    cursor=position(key)
    cmd.append('--after-cursor='+cursor if cursor else '--since=@'+str(START))
    buf=[]; size=0; last=None
    with subprocess.Popen(cmd,stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            row=json.loads(line)
            last=row['__CURSOR']
            raw=row.get('MESSAGE','')
            if isinstance(raw,list):raw=bytes(raw).decode('utf-8','replace')
            f={'service':UNIT,'message':raw,'level':['emerg','alert','critical','error','warn','notice','info','debug'][int(row.get('PRIORITY','6'))]}
            match=GATEWAY.match(raw)
            if match:f['level']=match.group(2).lower()
            else:
                code=JAVA.match(raw)
                if code:f['level']=code.group(1).lower()
            # A gateway console record ends in a structured JSON object.
            at=raw.rfind('\t{')
            block=raw[at+1:] if at>=0 else raw
            if block.startswith('{'):
                try:
                    doc=json.loads(block)
                    if isinstance(doc,dict):
                        for field in FIELDS:
                            value=doc.get(field)
                            if isinstance(value,(int,str)) and value!='':f[field]=str(value)
                except ValueError:pass
            buf.append(event(int(row['__REALTIME_TIMESTAMP']),last,f));size+=len(line)
            if len(buf)>=350 or size>=700000:
                send(key,buf,last);buf=[];size=0
        if proc.wait()!=0:raise RuntimeError('journal reader failed')
    if buf:send(key,buf,last)

def stamp(line, previous):
    a=ACCESS_TIME.search(line)
    if a:return int(dt.datetime.strptime(a[1].decode(),'%d/%b/%Y:%H:%M:%S %z').timestamp())
    a=ERROR_TIME.match(line)
    if a:return int(dt.datetime.strptime(a[1].decode(),'%Y/%m/%d %H:%M:%S').timestamp())
    return previous

def nginx():
    root=Path('/var/log/nginx')
    for kind in ['access','error']:
        base=kind+'.log'
        def number(p):
            match=re.fullmatch(re.escape(base)+r'(?:\.(\d+)(?:\.gz)?)?',p.name)
            return int(match[1] or 0) if match else -1
        for path in sorted((p for p in root.glob(base+'*') if number(p)>=0),key=number,reverse=True):
            try:st=path.stat()
            except FileNotFoundError:continue
            if st.st_size==0:continue
            cached=db.execute('SELECT mtime_ns,size FROM finished WHERE name=?',(str(path),)).fetchone()
            if cached==(st.st_mtime_ns,st.st_size):continue
            opener=gzip.open if path.suffix=='.gz' else open
            try:src=opener(path,'rb')
            except FileNotFoundError:continue
            with src:
                head=src.readline()
                if not head.endswith(b'\n'):continue
                # Identity survives rename and gzip compression after rotation.
                key=base+'-'+digest(head)
                offset=int(position(key) or 0)
                src.seek(offset)
                buf=[];size=0;end=offset;previous=stamp(head,int(st.st_mtime));complete=True
                while True:
                    line=src.readline()
                    if not line:break
                    if not line.endswith(b'\n') and path.name==base:
                        complete=False;break
                    previous=stamp(line,previous)
                    if previous>=START:
                        raw=line.rstrip(b'\r\n').decode('utf-8','replace')
                        level=NGINX_LEVEL.search(raw) if kind=='error' else None
                        f={'message':raw,'service':'nginx','component':kind,'level':level.group(1) if level else ('error' if kind=='error' else 'info')}
                        buf.append(event(previous*1000000,key+'-'+str(end),f));size+=len(line)
                    end+=len(line)
                    if len(buf)>=350 or size>=700000:
                        send(key,buf,end);buf=[];size=0
                if buf or end!=offset:send(key,buf,end)
            if complete:
                db.execute('INSERT OR REPLACE INTO finished VALUES(?,?,?)',(str(path),st.st_mtime_ns,st.st_size));db.commit()

while True:
    if KIND=='journal':journal()
    elif KIND=='nginx':nginx()
    else:raise ValueError('unknown log source')
    time.sleep(5)
