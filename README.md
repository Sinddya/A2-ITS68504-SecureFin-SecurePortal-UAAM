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
3. `python app.py`, then open http://127.0.0.1:5000

*(Work in progress — features are added in stages.)*

## Setup
1. Get the files; on the Github repo, click code then download the zip file. Once downloaded, unzip it.
2. Install Spyder to your device (laptop or computer)
3. After installation. Now, in Spyder's Python console, run `%pip install -r requirements.txt`
4.  Then set up `.env.`. Proceeding this, copy `.env.example` to `.env.`. On Windows OS use `copy .env.example .env` in Command Prompt.
5.  Lastly, how to run. Open `app.py` in Spyder, then, press the run button. Once done, proceed to click the link http://127.0.0.1:5000 on your own device.
