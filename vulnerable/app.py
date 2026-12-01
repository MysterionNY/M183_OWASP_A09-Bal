
from pathlib import Path

from flask import Flask, render_template, request

# Gemeinsamen Template-Ordner verwenden
BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATE_DIR = BASE_DIR / "templates"

app = Flask(__name__, template_folder=str(TEMPLATE_DIR))

# Ausschliesslich Test-Zugangsdaten!
DEMO_USERNAME = "admin"
DEMO_PASSWORD = "admin123"


@app.get("/")
def index():
    return render_template("login.html")


@app.post("/login")
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    if username == DEMO_USERNAME and password == DEMO_PASSWORD:
        # Kein Security-Logging bei erfolgreichem Login
        return render_template(
            "login.html",
            success="Login erfolgreich! Willkommen, admin."
        )

    # SICHERHEITSLÜCKE (OWASP A09):
    # Fehlgeschlagene Loginversuche werden nicht
    # als Sicherheitsereignisse gespeichert.
    #
    # Keine Speicherung von:
    # - Zeitpunkt des fehlgeschlagenen Logins
    # - betroffenem Benutzernamen
    # - Anzahl fehlgeschlagener Versuche
    #
    # Keine Überwachung und keine Alarmierung!

    return render_template(
        "login.html",
        error="Benutzername oder Passwort ist falsch."
    ), 401


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
