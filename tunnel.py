"""Explicitly authorized Cloudflare development process lifecycle.

No network is opened by importing this module. Never record child output or tokens.
"""
import os
import re
import shutil
import stat
import subprocess  # nosec B404: fixed argument list, never a shell
import threading
from pathlib import Path
from connectivity import AccessConfig

QUICK_URL = re.compile(r'https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com)(?![a-zA-Z0-9./:-])')


class Tunnel:
    def __init__(self, launch=subprocess.Popen, locate=shutil.which):
        self._launch, self._locate = launch, locate
        self._lock = threading.RLock()
        self._child = None
        self._reader = None
        self._mode, self._host = 'local', None

    def start(self, mode, port, approved=False, config=None, token_file=None):
        if approved is not True:
            raise ValueError('Explicit local approval required')
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError('Invalid port')
        with self._lock:
            if self._child and self._child.poll() is None:
                raise ValueError('Tunnel already running')
            executable = self._locate('cloudflared')
            if not executable or not Path(executable).is_absolute():
                raise ValueError('Install cloudflared from an official source first')
            if mode == 'quick':
                command = [executable, 'tunnel', '--no-autoupdate', '--url', f'http://127.0.0.1:{port}']
                host = None
            elif mode == 'named':
                if not isinstance(config, AccessConfig) or config.port != port:
                    raise ValueError('Named tunnel requires matching Cloudflare Access configuration')
                if token_file is None:
                    raise ValueError('Owner-protected tunnel token file required')
                p = Path(token_file)
                if p.is_symlink() or not p.is_file() or not p.is_absolute():
                    raise ValueError('Invalid token file')
                info = p.stat()
                if not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= 16384:
                    raise ValueError('Invalid token file')
                if os.name != 'nt' and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
                    raise ValueError('Token file must be owned by this account and private (0600)')
                command = [executable, 'tunnel', '--no-autoupdate', 'run', '--token-file', str(p)]
                host = config.domain
            else:
                raise ValueError('Invalid tunnel mode')
            # Avoid inheriting alternate tunnel credentials or Cloudflare options.
            env = {k:v for k,v in os.environ.items() if not k.upper().startswith(('TUNNEL_', 'CF_'))}
            child = self._launch(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                                 errors='replace', env=env, shell=False)  # nosec B603: fixed arguments
            self._child, self._mode, self._host = child, mode, host
            self._reader = threading.Thread(target=self._drain, args=(child,), daemon=True)
            self._reader.start()
            return self.status()

    def _drain(self, child):
        try:
            for line in child.stdout:
                match = QUICK_URL.search(line)
                with self._lock:
                    if child is self._child and self._mode == 'quick' and match and self._host is None:
                        self._host = match.group(1)
        finally:
            if child.stdout:
                child.stdout.close()

    def quick_host(self):
        with self._lock:
            if self._mode == 'quick' and self._child and self._child.poll() is None:
                return self._host
            return None

    def status(self):
        with self._lock:
            alive = bool(self._child and self._child.poll() is None)
            return {'mode': self._mode, 'process_running': alive,
                    'public_url': 'https://'+self._host if alive and self._host else None,
                    'network_verified': False}

    def stop(self):
        with self._lock:
            child, reader = self._child, self._reader
            # Fail closed immediately, before waiting on the subprocess.
            self._host = None
            if child and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    try:
                        child.wait(timeout=5)
                    except subprocess.TimeoutExpired as exc:
                        raise OSError('Managed tunnel did not stop') from exc
            self._child, self._reader, self._mode = None, None, 'local'
        if reader:
            reader.join(timeout=2)
