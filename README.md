
# M183 – OWASP A09:2021

## Projektbeschreibung

Demonstration der OWASP-Sicherheitskategorie
A09:2021 – Security Logging and Monitoring Failures.

Das Projekt enthält zwei Versionen einer Login-Anwendung:

- vulnerable: Fehlende Sicherheitsprotokollierung
- secure: Sicherheitslogging und Monitoring (folgt)

## Voraussetzungen

- Python 3.10 oder neuer
- pip

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Unsichere Version starten

```bash
python3 vulnerable/app.py
```

Anschliessend im Browser öffnen:

http://127.0.0.1:5000

## Testzugang

- Benutzername: admin
- Passwort: admin123

## Schwachstelle

Fehlgeschlagene Loginversuche werden nicht als
Sicherheitsereignisse protokolliert.

Es gibt keine Überwachung und keine Alarmierung
bei auffälligen Anmeldeversuchen.

## Testablauf

1. Anwendung lokal starten.
2. Login-Seite im Browser öffnen.
3. Mehrmals ein falsches Passwort eingeben.
4. Fehlendes anwendungsspezifisches Logging prüfen.
5. Anschliessend mit korrektem Passwort anmelden.

## Sicherheitshinweis

Diese Anwendung ist ausschliesslich für lokale
Schulungszwecke vorgesehen.

Sie darf nicht öffentlich bereitgestellt oder
mit echten Zugangsdaten verwendet werden.
