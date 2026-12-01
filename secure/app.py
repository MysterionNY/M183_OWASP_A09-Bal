
import hashlib
import json
import logging
import sys
import time

from collections import defaultdict, deque
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import Lock

from flask import Flask, render_template, request


# --------------------------------------------------
# 1. Flask-Konfiguration
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = BASE_DIR / "templates"
LOG_DIR = BASE_DIR / "logs"

app = Flask(__name__, template_folder=str(TEMPLATE_DIR))

# Nur lokale Test-Zugangsdaten!
DEMO_USERNAME = "admin"
DEMO_PASSWORD = "admin123"


# --------------------------------------------------
# 2. Security-Logging konfigurieren
# --------------------------------------------------

LOG_DIR.mkdir(parents=True, exist_ok=True)

logger = logging.getLogger("security")
logger.setLevel(logging.INFO)
logger.propagate = False

if not logger.handlers:
    formatter = logging.Formatter("%(message)s")

    # Security-Events dauerhaft in Datei schreiben
    file_handler = RotatingFileHandler(
        LOG_DIR / "security.log",
        maxBytes=1_000_000,
        backupCount=3,
        encoding="utf-8"
    )
    file_handler.setFormatter(formatter)

    # Security-Events zusätzlich im Terminal anzeigen
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)


def log_event(level, event, **details):
    """Sicherheitsereignis strukturiert protokollieren."""

    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **details
    }

    logger.log(level, json.dumps(entry, ensure_ascii=False))


def user_identifier(username):
    """
    Benutzerkennung für die Logdatei pseudonymisieren.
    Keine Passwörter oder vollständigen Eingaben loggen.
    """

    normalized = username.strip().lower()

    return hashlib.sha256(
        normalized.encode("utf-8")
    ).hexdigest()[:12]


# --------------------------------------------------
# 3. Monitoring konfigurieren
# --------------------------------------------------

MAX_FAILED_ATTEMPTS = 5
TIME_WINDOW_SECONDS = 120

# Fehlversuche je Quell-IP im Arbeitsspeicher
failed_attempts = defaultdict(deque)

# Zeitpunkt der letzten Alarmierung je IP
last_alert = {}

# Synchronisierung paralleler Anfragen
monitor_lock = Lock()


def monitor_failed_login(ip_address):
    """
    Fehlversuche innerhalb der letzten 120 Sekunden
    zählen und gegebenenfalls Alarm auslösen.
    """

    now = time.monotonic()

    with monitor_lock:
        attempts = failed_attempts[ip_address]

        # Alte Fehlversuche aus dem Zeitfenster entfernen
        while attempts and now - attempts[0] > TIME_WINDOW_SECONDS:
            attempts.popleft()

        # Aktuellen Fehlversuch hinzufügen
        attempts.append(now)

        count = len(attempts)

        # Nur einmal pro Zeitfenster alarmieren
        previous_alert = last_alert.get(
            ip_address,
            float("-inf")
        )

        should_alert = (
            count >= MAX_FAILED_ATTEMPTS
            and now - previous_alert >= TIME_WINDOW_SECONDS
        )

        if should_alert:
            last_alert[ip_address] = now

    return count, should_alert


# --------------------------------------------------
# 4. Login-Seite anzeigen
# --------------------------------------------------

@app.get("/")
def index():
    return render_template(
        "login.html",
        version="secure"
    )


# --------------------------------------------------
# 5. Login mit Sicherheitsüberwachung
# --------------------------------------------------

@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # Nur die direkt verbundene IP verwenden.
    # Keine ungeprüften X-Forwarded-For-Header!
    ip_address = request.remote_addr or "unknown"

    user_id = user_identifier(username)

    # Erfolgreiche Anmeldung
    if (
        username == DEMO_USERNAME
        and password == DEMO_PASSWORD
    ):
        log_event(
            logging.INFO,
            "LOGIN_SUCCESS",
            user_id=user_id,
            source_ip=ip_address
        )

        return render_template(
            "login.html",
            version="secure",
            success="Login erfolgreich! Willkommen, admin."
        )

    # Fehlgeschlagene Anmeldung überwachen
    count, should_alert = monitor_failed_login(ip_address)

    # Fehlversuch protokollieren
    log_event(
        logging.WARNING,
        "LOGIN_FAILED",
        user_id=user_id,
        source_ip=ip_address,
        failed_attempts=count
    )

    # Alarm bei verdächtiger Häufung
    if should_alert:
        log_event(
            logging.ERROR,
            "BRUTE_FORCE_SUSPECTED",
            source_ip=ip_address,
            failed_attempts=count,
            window_seconds=TIME_WINDOW_SECONDS,
            message="Mehrere fehlgeschlagene Anmeldungen erkannt"
        )

    return render_template(
        "login.html",
        version="secure",
        error="Benutzername oder Passwort ist falsch."
    ), 401


# --------------------------------------------------
# 6. Anwendung starten
# --------------------------------------------------

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
