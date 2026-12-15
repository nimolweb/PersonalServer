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
from privatefs import plain_path, windows_private

QUICK_URL = re.compile(r'(?:^|[\s|])https://([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.trycloudflare\.com)(?=$|[\s|])')


def validate_token_file(path):
    """Reject unsafe token paths without reading or logging credential bytes."""
    p = Path(path)
    if not p.is_absolute():
        raise ValueError('Invalid token file')
    plain_path(p)
    info = p.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or not 1 <= info.st_size <= 16384:
        raise ValueError('Invalid token file')
    if os.name != 'nt' and (info.st_mode & 0o077 or info.st_uid != os.getuid()):
        raise ValueError('Token file must be owned by this account and private (0600)')
    windows_private(p)
    return p


class Tunnel:
    def __init__(self, launch=subprocess.Popen, locate=shutil.which):
        self._launch, self._locate = launch, locate
        self._lock = threading.RLock()
        self._child = None
        self._reader = None
        self._mode, self._host = 'local', None
        self._cancel = threading.Event()
        self._watcher = None
        self._retrying = False
        self._retries_used = 0
        self._origin_alive = None
        self._failure = None

    def _origin_available(self):
        try:
            return self._origin_alive is None or bool(self._origin_alive())
        except Exception:
            return False

    def start(self, mode, port, approved=False, config=None, token_file=None, retries=0, origin_alive=None):
        if approved is not True:
            raise ValueError('Explicit local approval required')
        if type(retries) is not int or not 0 <= retries <= 3 or (origin_alive is not None and not callable(origin_alive)) or (retries and origin_alive is None):
            raise ValueError('Invalid retry policy')
        if type(port) is not int or not 1024 <= port <= 65535:
            raise ValueError('Invalid port')
        with self._lock:
            if self._watcher and self._watcher.is_alive():
                raise ValueError('Tunnel retry supervisor already running')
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
                try:
                    p = validate_token_file(token_file)
                except OSError as exc:
                    raise ValueError('Invalid token file') from exc
                command = [executable, 'tunnel', '--no-autoupdate', 'run', '--token-file', str(p)]
                host = config.domain
            else:
                raise ValueError('Invalid tunnel mode')
            # Avoid inheriting alternate tunnel credentials or Cloudflare options.
            env = {k:v for k,v in os.environ.items() if not k.upper().startswith(('TUNNEL_', 'CF_', 'CLOUDFLARED_'))}
            self._origin_alive = origin_alive
            if not self._origin_available():
                raise ValueError('Local origin is unavailable')
            self._cancel = threading.Event()
            self._retries_used = 0
            self._failure = None
            self._retrying = False
            self._spawn(command, env, mode, host)
            if origin_alive is not None:
                self._watcher = threading.Thread(target=self._supervise,
                    args=(command,env,mode,host,retries,origin_alive,self._cancel), daemon=True)
                self._watcher.start()
            return self.status()

    def _spawn(self, command, env, mode, host):
        # Re-check on every attempt, including automatic reconnect.
        if mode == 'named':
            validate_token_file(command[-1])
        if not self._origin_available():
            raise ValueError('Local origin is unavailable')
        child = self._launch(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, encoding='utf-8',
                             errors='replace', env=env, shell=False)  # nosec B603: fixed arguments
        self._child, self._mode, self._host = child, mode, host
        self._reader = threading.Thread(target=self._drain, args=(child,), daemon=True)
        self._reader.start()

    def _supervise(self, command, env, mode, host, retries, origin_alive, cancel):
        # cloudflared handles transient network reconnects itself. Restart only
        # on process exit, at most three times, never after stop or origin loss.
        while not cancel.wait(0.25):
            with self._lock:
                if cancel.is_set(): return
                if not self._origin_available():
                    self._host = None
                    self._failure = 'origin_unavailable'
                    self._retrying = False
                    cancel.set()
                    child=self._child
                    if child and child.poll() is None:
                        try:
                            child.terminate()
                            try: child.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                child.kill(); child.wait(timeout=5)
                        except (OSError,subprocess.TimeoutExpired): pass
                    return
                if self._child and self._child.poll() is None:
                    continue
                self._host = None
                if self._retries_used >= retries:
                    self._failure = 'process_exited'
                    self._retrying = False
                    return
                self._retries_used += 1
                self._retrying = True
                delay = 2 ** self._retries_used
            if cancel.wait(delay):
                return
            with self._lock:
                if cancel.is_set():
                    self._retrying = False
                    return
                if not self._origin_available():
                    self._host = None
                    self._failure = 'origin_unavailable'
                    self._retrying = False
                    cancel.set()
                    return
                try:
                    self._spawn(command,env,mode,host)
                except (OSError, ValueError):
                    # Changed/missing credentials or launch failure require a
                    # new explicit approval, not repeated credential attempts.
                    self._host = None
                    self._failure = 'reconnect_failed'
                    cancel.set()
                    return
                finally:
                    self._retrying = False

    def active(self):
        with self._lock:
            return bool(not self._cancel.is_set() and self._origin_available() and self._child and self._child.poll() is None)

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
            if self._mode == 'quick' and self.active():
                return self._host
            return None

    def status(self):
        with self._lock:
            alive = self.active()
            physical = bool(self._child and self._child.poll() is None)
            return {'mode': self._mode, 'process_running': physical,
                    'public_url': 'https://'+self._host if alive and self._host else None,
                    'network_verified': False, 'failure': self._failure, 'retrying': self._retrying, 'retries_used': self._retries_used}

    def stop(self):
        with self._lock:
            self._cancel.set()
            self._retrying = False
            child, reader, watcher = self._child, self._reader, self._watcher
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
            self._watcher = None
            self._origin_alive = None
            self._failure = None
            self._retries_used = 0
        if reader:
            reader.join(timeout=2)
        if watcher and watcher is not threading.current_thread():
            watcher.join(timeout=2)
