#!/usr/bin/python3
"""Install hourly, acknowledgement-gated rotation for Nginx and for the app namespace."""
from pathlib import Path
import os, subprocess, shutil
def run(*args):subprocess.run(args,check=True)
base=Path('/opt/anytoken-log-archive')
cfg=Path('/etc/anytoken-log-archive')
cfg.mkdir(mode=0o755,exist_ok=True)
orig=Path('/etc/logrotate.d/nginx')
backup=cfg/'nginx.logrotate.before'
if not backup.exists():shutil.copy2(orig,backup)
original=backup.read_text()
marker='# Rotation is managed by anytoken-log-retention.timer\n'
if orig.read_text() not in (original,marker):raise RuntimeError('Nginx logrotate modified since inventory')
desired=original
for a,b in [('\tdaily\n','\thourly\n'),('\trotate 14\n','\trotate -1\n'),('\tcompress\n','\tnocompress\n'),('\tdelaycompress\n',''),('\tnotifempty\n','\tifempty\n')]:
    if a not in desired:raise RuntimeError('unexpected Nginx rotation configuration')
    desired=desired.replace(a,b)
rotation=cfg/'nginx.rotate'
rotation.write_text(desired)
run('logrotate','--debug',str(rotation))
for name in ('anytoken-log-retention.service','anytoken-log-retention.timer'):
    shutil.copy2(base/name,Path('/etc/systemd/system')/name)
run('systemctl','daemon-reload')
tmp=orig.with_name('.nginx-applog')
tmp.write_text(marker);os.replace(tmp,orig)
run('install','-d','-m','0700','/var/lib/anytoken-log-rotation')
# The first rotation closes the historical active segment. It never deletes a segment.
once=cfg/'nginx-first-rotation'
if not once.exists():
    run('logrotate','--force','--state','/var/lib/anytoken-log-rotation/state',str(rotation))
    once.touch()
run('systemctl','enable','--now','anytoken-log-retention.timer')
run('systemctl','start','anytoken-log-retention.service')
