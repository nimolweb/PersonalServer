"""Real Chromium browser acceptance via the runner's preinstalled ChromeDriver.

No browser automation dependency enters the application runtime or lockfiles.
All application traffic is local and all data is disposable.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, build_opener, ProxyHandler

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from manager import Manager
from backup import export_backup, restore_backup
from database import Database
from cryptography.fernet import InvalidToken
import pyotp

PASSWORD = "disposable acceptance password"
BACKUP_PASSWORD = "disposable encrypted backup password"
PAYLOAD = b"%PDF-1.4\nDisposable browser acceptance fixture\n"
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"


def require(condition, label):
    if not condition:
        raise RuntimeError(label)


def wait(predicate, label, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.15)
    raise RuntimeError("Timed out: " + label)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def chrome_driver():
    name = "chromedriver.exe" if os.name == "nt" else "chromedriver"
    configured = os.environ.get("CHROMEWEBDRIVER")
    candidates = [shutil.which(name)]
    if configured:
        path = Path(configured)
        candidates.extend([path / name, path])
    for path in candidates:
        if path and Path(path).is_file():
            return str(path)
    raise RuntimeError("Runner ChromeDriver not found; browser acceptance cannot be skipped")


class Browser:
    def __init__(self, root):
        self.root = root
        self.port = free_port()
        self.origin = f"http://127.0.0.1:{self.port}"
        self.session = None
        self.process = None
        self.log = None
        self.opener = build_opener(ProxyHandler({}))

    def call(self, method, path, data=None):
        request = Request(self.origin + path, method=method,
                          data=None if data is None else json.dumps(data).encode(),
                          headers={"Content-Type": "application/json"})
        try:
            with self.opener.open(request, timeout=40) as response:
                return json.load(response)["value"]
        except HTTPError as exc:
            raise RuntimeError(f"ChromeDriver {method} {path}: HTTP {exc.code}") from exc

    def __enter__(self):
        self.log = (self.root / "chromedriver.log").open("wb")
        try:
            self.process = subprocess.Popen([chrome_driver(), "--port=" + str(self.port)],
                                            stdout=self.log, stderr=subprocess.STDOUT)
            def ready():
                try:
                    return self.call("GET", "/status").get("ready", False)
                except (URLError, RuntimeError, OSError):
                    if self.process.poll() is not None:
                        raise RuntimeError("ChromeDriver exited before startup")
                    return False
            wait(ready, "ChromeDriver startup")
            options = {"args": ["--headless=new", "--disable-dev-shm-usage",
                       "--disable-background-networking", "--no-first-run",
                       "--no-default-browser-check", "--window-size=1280,900",
                       "--user-data-dir=" + str(self.root / "chrome-profile")]}
            chrome = os.environ.get("CHROME_BIN")
            if chrome and Path(chrome).is_file():
                options["binary"] = chrome
            value = self.call("POST", "/session", {"capabilities": {"alwaysMatch": {
                "browserName": "chrome", "goog:chromeOptions": options,
                "timeouts": {"implicit": 0, "pageLoad": 30000, "script": 30000}}}})
            self.session = value["sessionId"]
            print("Real browser:", value["capabilities"].get("browserVersion"), flush=True)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        try:
            if self.session:
                self.call("DELETE", "/session/" + self.session)
        finally:
            if self.process:
                self.process.terminate()
                try:
                    self.process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=10)
            if self.log:
                self.log.close()

    def command(self, method, path, data=None):
        return self.call(method, "/session/" + self.session + path, data)

    def js(self, script, *args):
        return self.command("POST", "/execute/sync", {"script": script, "args": list(args)})

    def async_js(self, script, *args):
        return self.command("POST", "/execute/async", {"script": script, "args": list(args)})

    def element(self, selector):
        return self.command("POST", "/element", {"using": "css selector", "value": selector})[ELEMENT]

    def click(self, selector):
        self.command("POST", "/element/" + self.element(selector) + "/click", {})

    def fill(self, selector, value, clear=True):
        ident = "/element/" + self.element(selector)
        if clear:
            self.command("POST", ident + "/clear", {})
        self.command("POST", ident + "/value", {"text": str(value), "value": list(str(value))})

    def navigate(self, url):
        self.command("POST", "/url", {"url": url})
        wait(lambda: self.js("return typeof csrf !== 'undefined' && csrf.length > 0"), "session initialization")

    def sign_in(self, name, password, expected=True):
        self.fill("#name", name)
        self.fill("#password", password)
        self.click("#loginform button")
        if expected:
            wait(lambda: self.js("return !document.querySelector('#account').hidden && document.querySelector('#identity').textContent.startsWith(arguments[0]+' · ')", name), "sign in")
            wait(lambda: self.js("return document.querySelector('#password').value === ''"), "password cleared")
        else:
            wait(lambda: self.js("return document.querySelector('#message').textContent.includes('(401)')"), "wrong password rejected")

    def sign_out(self):
        self.click("#logout")
        wait(lambda: self.js("return !document.querySelector('#login').hidden"), "sign out")

    def status(self, path):
        return self.async_js("const done=arguments[arguments.length-1]; fetch(arguments[0]).then(r=>done(r.status),()=>done(-1));", path)


def run_acceptance(root):
    manager = Manager(root / "private", exclusive=True)
    try:
        require(manager.start(8000).get("error"), "Owner-less start allowed")
        secret = manager.begin_setup()["key"]
        code = pyotp.TOTP(secret).now()
        require(manager.finish_setup("testowner", PASSWORD, code, "mismatch").get("error"), "Mismatched password accepted")
        require(manager.finish_setup("testowner", PASSWORD, code, PASSWORD).get("ok"), "Owner MFA enrollment failed")
        require(manager.create_member("alice", PASSWORD, "Member").get("ok"), "Member creation")
        require(manager.create_member("viewer", PASSWORD, "Viewer").get("ok"), "Viewer creation")
        require(manager.create_member("adminbad", PASSWORD, "Administrator").get("error"), "MFA bypass")
        require(manager.save_settings(8088, "dark", 32).get("ok"), "Settings")
        port = free_port()
        require(manager.start(port).get("running"), "Local listener start")
        url = f"http://127.0.0.1:{port}"
        sample = root / "acceptance.pdf"
        sample.write_bytes(PAYLOAD)
        with Browser(root) as browser:
            browser.navigate(url)
            require(browser.status("/api/files") == 401, "Guest file access")
            browser.sign_in("alice", "incorrect password", expected=False)
            browser.sign_in("alice", PASSWORD)
            wait(lambda: browser.js("return !document.querySelector('#upload').hidden"), "Member upload form")
            bad = browser.async_js("const done=arguments[arguments.length-1];fetch('/api/logout',{method:'POST'}).then(r=>done(r.status),()=>done(-1));")
            require(bad == 403, "Missing CSRF accepted")
            browser.fill('#upload input[type="file"]', sample, clear=False)
            browser.click("#upload button")
            wait(lambda: browser.js("return document.querySelector('#files a')?.textContent === 'acceptance.pdf'"), "Browser upload")
            path = browser.js("return document.querySelector('#files a').getAttribute('href')")
            payload = browser.async_js("const done=arguments[arguments.length-1];fetch(arguments[0]).then(async r=>done(r.ok?Array.from(new Uint8Array(await r.arrayBuffer())):null),()=>done(null));", path)
            require(bytes(payload or []) == PAYLOAD, "Downloaded bytes differ")
            browser.sign_out()
            browser.sign_in("viewer", PASSWORD)
            require(browser.status(path) == 404, "Unshared file exposed")
            require(browser.js("return document.querySelector('#upload').hidden"), "Viewer upload UI exposed")
            browser.sign_out()
            browser.sign_in("alice", PASSWORD)
            wait(lambda: browser.js("return !!document.querySelector('#files form input')"), "Share form")
            browser.fill("#files form input", "viewer")
            browser.click("#files form button:first-of-type")
            wait(lambda: browser.js("return document.querySelector('#message').textContent==='File access updated.'"), "Share operation")
            browser.sign_out()
            browser.sign_in("viewer", PASSWORD)
            require(browser.status(path) == 200, "Shared file denied")
            browser.sign_out()
            browser.sign_in("alice", PASSWORD)
            wait(lambda: browser.js("return !!document.querySelector('#files form input')"), "Revoke form")
            browser.fill("#files form input", "viewer")
            browser.click("#files form button:last-of-type")
            wait(lambda: browser.js("return document.querySelector('#message').textContent==='File access updated.'"), "Revoke operation")
            browser.sign_out()
            browser.sign_in("viewer", PASSWORD)
            require(browser.status(path) == 404, "Revoked file exposed")
            print("Browser: login, guest/CSRF denial, upload/download, role isolation, share/revoke passed", flush=True)
        require(manager.storage()["used"] >= len(PAYLOAD), "Storage usage not updated")
        require(not manager.stop()["running"], "Local listener shutdown")
        original = manager._store
        exported = root / "acceptance.psb"
        export_backup(original.root, exported, BACKUP_PASSWORD)
        require(PAYLOAD not in exported.read_bytes(), "Plaintext backup payload")
        try:
            restore_backup(exported, root / "wrong", "incorrect backup password")
        except InvalidToken:
            pass
        else:
            raise RuntimeError("Wrong backup password accepted")
        restored_path = root / "restored"
        restore_backup(exported, restored_path, BACKUP_PASSWORD)
        restored = Database(restored_path)
        row = restored.one("SELECT id FROM files WHERE name=?", ("acceptance.pdf",))
        require(row and (restored.files / row["id"]).read_bytes() == PAYLOAD, "Backup file content")
        require((original.files / row["id"]).read_bytes() == PAYLOAD, "Original file not preserved")
        require(restored.one("SELECT COUNT(*) AS n FROM sessions")["n"] == 0, "Restored live sessions")
        print("Authentication, settings, storage accounting, encrypted backup and restore passed", flush=True)
    finally:
        manager.stop()
        manager._lease.release()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ps-browser-acceptance-") as tmp:
        run_acceptance(Path(tmp))
