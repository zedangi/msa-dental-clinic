# MSA Dental Clinic Mobile App & Website (PWA)

## Run locally (needs only Python 3.9+, nothing to install)
    python3 server.py
Open http://localhost:8000 . On first run the admin password is printed in the terminal (save it).

## Install as a Mobile App (Android & iPhone)
Once hosted online with HTTPS (e.g. Render.com, PythonAnywhere, or university server):
1. Anyone opens the link on their phone browser (Chrome on Android, Safari on iPhone).
2. Tap **"Install"** (or **Share → Add to Home Screen** on iPhone).
3. It installs to the phone's home screen with its own icon and full-screen bottom navigation bar for **Home**, **Book**, **Student**, and **Admin**.

## Files
- server.py             backend + REST API + SQLite database
- reset_admin.py        resets admin password to admin123
- static/index.html     patient mobile app & site (English/Arabic, booking form)
- static/student.html   student portal (camera capture + case upload without login)
- static/admin.html     admin dashboard (appointments, student cases, add admins, block users/patients)
- static/manifest.json  mobile app manifest
- static/sw.js          service worker for offline shell caching
- static/app.js         install prompt & service worker registration
- static/icon-192.svg & icon-512.svg  home-screen app icons
