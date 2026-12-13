"""Acceptance of the actual packaged artifacts, on disposable CI runners only."""
import hashlib
import os
import platform
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

PREFIX = "PersonalServer-v1.0.0-"


def run(*args, timeout=180, env=None):
    subprocess.run([str(a) for a in args], check=True, timeout=timeout, env=env)


def package(root, name):
    p = root / (PREFIX + name)
    entries = {}
    for line in (root / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        digest, filename = line.split("  ", 1)
        if filename in entries:
            raise ValueError("Duplicate checksum")
        entries[filename] = digest
    with p.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    if entries.get(p.name) != actual:
        raise ValueError("Package checksum mismatch: " + p.name)
    print("Verified packaged bytes:", p.name, actual, flush=True)
    return p


def exercise(executable):
    if not executable.is_file():
        raise FileNotFoundError(executable)
    env = os.environ.copy()
    prefix = []
    if platform.system() == "Linux":
        env.update(GDK_BACKEND="x11", WEBKIT_DISABLE_COMPOSITING_MODE="1",
                   WEBKIT_DISABLE_DMABUF_RENDERER="1", PYWEBVIEW_GUI="gtk")
        prefix = ["xvfb-run", "-a", "dbus-run-session", "--"]
    run(executable, "--self-test", env=env)
    run(*prefix, executable, "--gui-test", env=env)
    print("Installed/extracted executable self-test and native GUI passed", flush=True)


def windows(root, temp):
    portable = temp / "portable"
    portable.mkdir()
    with zipfile.ZipFile(package(root, "Windows-x64-Portable.zip")) as z:
        for member in z.infolist():
            if not (portable / member.filename).resolve().is_relative_to(portable.resolve()):
                raise ValueError("Unsafe ZIP entry")
        z.extractall(portable)
    exercise(portable / "PersonalServer.exe")
    install = temp / "installed"
    installer = package(root, "Windows-x64-Setup.exe")
    run(installer, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-",
        "/DIR=" + str(install), "/LOG=" + str(temp / "setup.log"))
    try:
        exercise(install / "PersonalServer.exe")
    finally:
        uninstallers = sorted(install.glob("unins*.exe"))
        if len(uninstallers) != 1:
            raise RuntimeError("Expected exactly one installer uninstaller")
        run(uninstallers[0], "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART")
        if (install / "PersonalServer.exe").exists():
            raise RuntimeError("Uninstall left the installed executable")
    print("Windows installer, portable ZIP and uninstall passed", flush=True)


def macos(root, temp):
    arch = "ARM64" if platform.machine().lower() == "arm64" else "x64"
    dmg = package(root, "macOS-" + arch + ".dmg")
    mount = temp / "mounted"
    mount.mkdir()
    run("hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, dmg)
    try:
        source = mount / "PersonalServer.app"
        if not source.is_dir() and (mount / "Contents" / "MacOS" / "PersonalServer").is_file():
            source = mount
        installed = temp / "PersonalServer.app"
        run("ditto", source, installed)
    finally:
        run("hdiutil", "detach", mount)
    # Do not alter quarantine, code signing, Gatekeeper or system policy.
    # This tests the copied binary, not Finder's trust prompt for a web download.
    exercise(installed / "Contents" / "MacOS" / "PersonalServer")
    print("macOS DMG attach, copy, detach and native GUI passed", flush=True)


def linux(root, temp):
    archive = package(root, "Linux-x64.tar.gz")
    with tarfile.open(archive, "r:gz") as tar:
        tar.extractall(temp, filter="data")
    exercise(temp / "PersonalServer" / "PersonalServer")
    print("Linux archive extraction and GTK GUI passed", flush=True)


def main():
    root = Path("artifacts").resolve()
    with tempfile.TemporaryDirectory(prefix="ps-package-acceptance-") as tmp:
        temp = Path(tmp)
        system = platform.system()
        {"Windows": windows, "Darwin": macos, "Linux": linux}[system](root, temp)


if __name__ == "__main__":
    main()
