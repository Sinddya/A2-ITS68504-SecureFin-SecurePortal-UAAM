# SecureFin Sdn. Bhd. — User Authentication & Authorisation Module (UAAM)

**Course:** Secured Software Systems (ITS68504) — Assessment 2
**Stack:** Python 3, Flask, SQLite3, Werkzeug

Prototype of a secure User Authentication & Authorisation module for SecureFin's online customer portal.

## Planned features
- Customer registration with password complexity rules
- Login with lockout and a second verification step
- Role-based access control (Customer, Support_Staff, System_Admin)
- Re-authentication before sensitive actions
- Audit logging

## Setup
1. `pip install -r requirements.txt`
2. Copy `.env.example` to `.env` and set `SECRET_KEY`
3. `python app.py`, then open http://127.0.0.1:5001

*(Work in progress — features are added in stages.)*
