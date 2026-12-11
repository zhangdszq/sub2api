#!/usr/bin/python3
"""Trim expired events from closed general syslogs, including the initial weekly segments."""
import datetime as dt
import gzip
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

LOG_DIR = Path('/var/log')
ARCHIVE = re.compile(r'syslog\.\d+(?:\.gz)?')
# The timer runs every ten minutes. Leave room for its scheduling window.
RETENTION_SECONDS = (23 * 60 + 47) * 60


def events(stream):
    stamp = None
    for line in stream:
        if re.match(rb'\d{4}-\d\d-\d\dT', line):
            stamp = dt.datetime.fromisoformat(line.split(b' ', 1)[0].decode('ascii')).timestamp()
        elif stamp is None:
            raise ValueError('unrecognized syslog timestamp at start of segment')
        yield stamp, line


def open_log(path, mode):
    return gzip.open(path, mode) if path.suffix == '.gz' else path.open(mode)


def trim(path, cutoff, open_files):
    original = path.stat()
    if (original.st_dev, original.st_ino) in open_files:
        raise RuntimeError('rsyslog still holds a rotated segment')
    with open_log(path, 'rb') as src:
        if not any(stamp < cutoff for stamp, _ in events(src)):
            return 0

    with tempfile.NamedTemporaryFile(dir=LOG_DIR, prefix='.syslog-retention-', delete=False) as tmp:
        staged = Path(tmp.name)
    removed = retained = 0
    try:
        with open_log(path, 'rb') as src, (gzip.open(staged, 'wb') if path.suffix == '.gz' else staged.open('wb')) as dst:
            for stamp, line in events(src):
                if stamp < cutoff:
                    removed += 1
                else:
                    dst.write(line)
                    retained += 1
        current = path.stat()
        if (current.st_ino, current.st_size, current.st_mtime_ns) != (original.st_ino, original.st_size, original.st_mtime_ns):
            raise RuntimeError('rotated syslog changed during retention')
        if retained:
            os.chown(staged, original.st_uid, original.st_gid)
            shutil.copystat(path, staged)
            with staged.open('rb') as stream:
                os.fsync(stream.fileno())
            os.replace(staged, path)
        else:
            path.unlink()
        return removed
    finally:
        staged.unlink(missing_ok=True)


def main():
    pid = subprocess.check_output(['systemctl', 'show', 'rsyslog', '-p', 'MainPID', '--value'], text=True).strip()
    if not pid.isdecimal() or pid == '0':
        raise RuntimeError('rsyslog is not running')
    open_files = set()
    for fd in (Path('/proc') / pid / 'fd').iterdir():
        try:
            st = fd.stat()
            open_files.add((st.st_dev, st.st_ino))
        except FileNotFoundError:
            pass
    cutoff = time.time() - RETENTION_SECONDS
    total = 0
    for path in LOG_DIR.glob('syslog.*'):
        if ARCHIVE.fullmatch(path.name) and not path.is_symlink():
            total += trim(path, cutoff, open_files)
    print('expired syslog lines removed:', total)


if __name__ == '__main__':
    main()
