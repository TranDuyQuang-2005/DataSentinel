# Quick start

Status: `PROJECT_DESIGN`, checked against the accepted Runnable RC v2.1 package.

Supported local setup: Windows/PowerShell, Python 3.10, Docker Engine for the disposable PostgreSQL fixture, and a package index or dependency cache. Chromium is needed only for browser acceptance. This package is not claimed to be fully offline-installable.

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install --disable-pip-version-check -r requirements-final-rc-runtime.lock
.venv\Scripts\python.exe -m playwright install chromium
.venv\Scripts\python.exe scripts\datasentinel_monitor.py setup
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start
.venv\Scripts\python.exe scripts\datasentinel_monitor.py start-worker --interval 1
.venv\Scripts\python.exe scripts\datasentinel_monitor.py status
.venv\Scripts\python.exe scripts\datasentinel_monitor.py smoke
```

Open `http://127.0.0.1:18109`. Stop the app and worker with `scripts\datasentinel_monitor.py stop`. The application is loopback-only. Do not put passwords or DSNs in browser requests.

For the Vietnamese operational procedure, see [FINAL_QUICKSTART_VI.md](operational/FINAL_QUICKSTART_VI.md).
