#!/usr/bin/env python3
"""
One-click start for Windows, Linux and macOS.

    Windows:      python start.py      (or double-click it)
    Linux / Mac:  python3 start.py

Keep this file in the project root, next to the "backend" and "frontend"
folders. Press Ctrl+C to stop both servers. Uses only the Python standard library.
"""
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"
FRONTEND = ROOT / "frontend"
LOGS = ROOT / "logs"
BACKEND_URL = "http://127.0.0.1:8000/health"
FRONTEND_URL = "http://127.0.0.1:5173"
IS_WINDOWS = os.name == "nt"
WAIT_SECONDS = 600


def fail(msg):
    print(f"\nERROR: {msg}")
    if IS_WINDOWS and sys.stdin and sys.stdin.isatty():
        input("\nPress Enter to close...")
    sys.exit(1)


def is_up(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as r:
            return 200 <= r.status < 400
    except Exception:
        return False


def same_file(a: Path, b: Path):
    return a.exists() and b.exists() and a.read_bytes() == b.read_bytes()


def run(cmd, cwd):
    return subprocess.run(cmd, cwd=str(cwd)).returncode == 0


def start_process(cmd, cwd, log_name):
    LOGS.mkdir(exist_ok=True)
    log = open(LOGS / log_name, "w", encoding="utf-8", errors="replace")
    kwargs = {}
    if IS_WINDOWS:
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return subprocess.Popen(cmd, cwd=str(cwd), stdout=log, stderr=subprocess.STDOUT, **kwargs)


def stop_process(p):
    if p.poll() is not None:
        return
    try:
        if IS_WINDOWS:  # kill the whole tree (npm spawns child processes)
            subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            os.killpg(os.getpgid(p.pid), signal.SIGTERM)
        p.wait(timeout=10)
    except Exception:
        try:
            p.kill()
        except Exception:
            pass


def tail(log_name, n=15):
    try:
        lines = (LOGS / log_name).read_text(encoding="utf-8", errors="replace").splitlines()
        return "\n".join(lines[-n:])
    except Exception:
        return ""


def setup_backend():
    if not BACKEND.is_dir():
        fail("'backend' folder not found. Put start.py in the project root.")
    venv = BACKEND / "venv"
    py = venv / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")
    if not py.exists():
        print("Creating Python virtual environment...")
        if not run([sys.executable, "-m", "venv", "venv"], BACKEND):
            fail("Could not create the virtual environment. "
                 "On Debian/Ubuntu run: sudo apt install python3-venv")
    req = BACKEND / "requirements.txt"
    marker = venv / ".requirements.installed"
    if req.exists() and not same_file(req, marker):
        print("Installing backend packages...")
        if not run([str(py), "-m", "pip", "install", "-r", "requirements.txt"], BACKEND):
            fail("Backend package installation failed.")
        shutil.copyfile(req, marker)
    return py


def setup_frontend(npm):
    if not FRONTEND.is_dir():
        fail("'frontend' folder not found. Put start.py in the project root.")
    lock = FRONTEND / "package-lock.json"
    marker = FRONTEND / "node_modules" / ".lock-installed"
    src = lock if lock.exists() else FRONTEND / "package.json"
    if not same_file(src, marker):
        print("Installing frontend packages...")
        if not run([npm, "install"], FRONTEND):
            fail("npm install failed.")
        (FRONTEND / "node_modules").mkdir(exist_ok=True)
        shutil.copyfile(src, marker)


def main():
    print("AWS IAM Misconfiguration Analyzer\n")
    if sys.version_info < (3, 9):
        fail("Python 3.9 or newer is required.")
    node, npm = shutil.which("node"), shutil.which("npm")
    if not node or not npm:
        fail("Node.js / npm not found. Install the Node.js LTS version from https://nodejs.org")

    procs = []
    try:
        if is_up(BACKEND_URL):
            print("Backend is already running.")
        else:
            py = setup_backend()
            print("Starting backend at http://127.0.0.1:8000")
            procs.append(("backend.log", start_process(
                [str(py), "-m", "uvicorn", "app.main:app", "--reload",
                 "--host", "127.0.0.1", "--port", "8000"], BACKEND, "backend.log")))

        if is_up(FRONTEND_URL):
            print("Frontend is already running.")
        else:
            setup_frontend(npm)
            print(f"Starting frontend at {FRONTEND_URL}")
            procs.append(("frontend.log", start_process(
                [npm, "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173",
                 "--strictPort"], FRONTEND, "frontend.log")))

        print("Waiting for both servers (the first run can take a few minutes)...")
        deadline = time.time() + WAIT_SECONDS
        while time.time() < deadline:
            for log_name, p in procs:
                if p.poll() is not None:
                    fail(f"A server stopped unexpectedly ({log_name}):\n{tail(log_name)}")
            if is_up(BACKEND_URL) and is_up(FRONTEND_URL):
                break
            time.sleep(2)
        else:
            fail(f"The servers did not start in time. See the files in {LOGS}")

        webbrowser.open(FRONTEND_URL)
        print(f"\nReady: {FRONTEND_URL}")
        print(f"Logs: {LOGS}")
        print("Press Ctrl+C to stop.")
        while True:
            for log_name, p in procs:
                if p.poll() is not None:
                    fail(f"A server stopped ({log_name}):\n{tail(log_name)}")
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping servers...")
    finally:
        for _, p in procs:
            stop_process(p)


if __name__ == "__main__":
    main()