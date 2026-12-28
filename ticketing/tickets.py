#!/usr/bin/env python3
"""Registre local du SOC, Python 3.10+, bibliothèque standard."""
import argparse
import hashlib
import time
from getpass import getpass
from http.cookies import SimpleCookie, CookieError
from soc_ui import render, login_page
from soc_pdf import report
import json
import os
import secrets
import sqlite3
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

DB = Path('/var/lib/pfa-tickets/tickets.db')
LOG = Path('/var/ossec/logs/alerts/alerts.json')
RULES = {'100001': 'Proxmox', '100008': 'Garage S3', '100009': 'Garage S3'}
FIELDS = ('srcip', 'dstuser', 'pfa_src_ip', 'pfa_path', 'pfa_status', 'pfa_bucket',
          'pfa_request_id', 'pfa_volume_bytes', 'pfa_window_start', 'pfa_request_count')
STATES = ('Ouvert', 'En analyse', 'En attente', 'Résolu')
KINDS = ('Analyse', 'Décision', 'Action', 'Restauration', 'Échec', 'Clôture')
TOKEN = secrets.token_hex(32)
HOST = '127.0.0.1:8787'
DEMO = {'id': 'demo-001', 'timestamp': 'Simulation', 'agent': {'name': 'démo'},
        'rule': {'id': '100008', 'level': 8, 'description': 'Exercice • Lecture du document leurre'},
        'data': {'pfa_src_ip': '192.0.2.10', 'pfa_path': '/pfa-lab/document-leurre.txt'}}


def connect():
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    db.executescript("""
    CREATE TABLE IF NOT EXISTS tickets(
      id INTEGER PRIMARY KEY, origine TEXT NOT NULL, alerte TEXT NOT NULL,
      horodatage TEXT NOT NULL, regle TEXT NOT NULL, niveau INTEGER NOT NULL,
      agent TEXT NOT NULL, description TEXT NOT NULL, preuves TEXT NOT NULL,
      statut TEXT NOT NULL DEFAULT 'Ouvert', creation TEXT DEFAULT CURRENT_TIMESTAMP,
      UNIQUE(origine,alerte));
    CREATE TABLE IF NOT EXISTS historique(
      id INTEGER PRIMARY KEY, ticket INTEGER REFERENCES tickets(id),
      date_utc TEXT DEFAULT CURRENT_TIMESTAMP, etape TEXT, statut TEXT, note TEXT);
    CREATE TABLE IF NOT EXISTS compte(
      id INTEGER PRIMARY KEY CHECK(id=1), sel BLOB, empreinte BLOB, echecs INTEGER, attente INTEGER);
    CREATE TABLE IF NOT EXISTS sessions(
      cle TEXT PRIMARY KEY, expiration INTEGER, csrf TEXT);
    CREATE TABLE IF NOT EXISTS curseur(
      id INTEGER PRIMARY KEY, fichier TEXT, position INTEGER);
    """)
    return db


def add(db, event, origin='Wazuh'):
    if not isinstance(event, dict) or not isinstance(event.get('rule'), dict):
        return 0
    rule = event['rule']
    rid = str(rule.get('id'))
    if rid not in RULES or not event.get('id'):
        return 0
    data = event.get('data')
    evidence = {k: data[k] for k in FIELDS if isinstance(data, dict) and k in data}
    agent = event.get('agent')
    name = agent.get('name', '?') if isinstance(agent, dict) else '?'
    cur = db.execute("""INSERT INTO tickets
      (origine,alerte,horodatage,regle,niveau,agent,description,preuves)
      VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(origine,alerte) DO NOTHING""",
      (origin, str(event['id']), str(event.get('timestamp', '')), rid,
       str(rule.get('level', '?')), str(name), str(rule.get('description', ''))[:500],
       json.dumps(evidence, ensure_ascii=False)))
    if cur.rowcount:
        db.execute("INSERT INTO historique(ticket,etape,statut,note) VALUES(?,?,?,?)",
                   (cur.lastrowid, 'Création', 'Ouvert', origin + ' • ' + rid))
    return cur.rowcount


def collect(db):
    # Lire le fichier courant au premier lancement, puis uniquement les lignes complètes nouvelles.
    with LOG.open('rb') as stream, db:
        db.execute('BEGIN IMMEDIATE')
        stat = os.fstat(stream.fileno())
        key = f'{stat.st_dev}:{stat.st_ino}'
        row = db.execute('SELECT * FROM curseur WHERE id=1').fetchone()
        if row and row['fichier'] == key and row['position'] <= stat.st_size:
            stream.seek(row['position'])
        count = 0
        pos = stream.tell()
        for _ in range(10000):
            line = stream.readline()
            if not line.endswith(b'\n'):
                break
            pos = stream.tell()
            try:
                count += add(db, json.loads(line))
            except (json.JSONDecodeError, UnicodeDecodeError):
                print(f'Ligne JSON invalide ignorée à la position {pos}')
        db.execute('INSERT OR REPLACE INTO curseur VALUES(1,?,?)', (key, pos))
    return count


def update(db, form):
    tid = int(form['ticket'])
    status, kind, note = form['statut'], form['etape'], form['note'].strip()
    if status not in STATES or kind not in KINDS or not 1 <= len(note) <= 1500:
        raise ValueError
    with db:
        if not db.execute('UPDATE tickets SET statut=? WHERE id=?', (status, tid)).rowcount:
            raise ValueError
        db.execute('INSERT INTO historique(ticket,etape,statut,note) VALUES(?,?,?,?)',
                   (tid, kind, status, note))
    return tid


def page(db, tid=0, state=''):
    params = {'id':tid} if tid else {}
    if state:
        params['s'] = STATES.index(state)
    return render(db, params, TOKEN, KINDS)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def password_hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 600000)


MIN_PASSWORD_LENGTH = 9


def set_password(db, password):
    if not MIN_PASSWORD_LENGTH <= len(password) <= 256 or not password.strip():
        raise ValueError(f'Choisis un mot de passe de {MIN_PASSWORD_LENGTH} à 256 caractères.')
    salt = secrets.token_bytes(16)
    with db:
        db.execute('INSERT OR REPLACE INTO compte VALUES(1,?,?,0,0)',
                   (salt, password_hash(password, salt)))
        db.execute('DELETE FROM sessions')


def sign_in(db, username, password):
    now = int(time.time())
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT * FROM compte WHERE id=1').fetchone()
        if not row or row['attente'] > now:
            return None
        valid = secrets.compare_digest(password_hash(password, row['sel']), row['empreinte'])
        if not valid or username != 'analyste':
            failures = row['echecs'] + 1
            db.execute('UPDATE compte SET echecs=?, attente=? WHERE id=1',
                       (failures % 5, now + 60 if failures >= 5 else 0))
            return None
        sid = secrets.token_urlsafe(32)
        db.execute('UPDATE compte SET echecs=0, attente=0 WHERE id=1')
        db.execute('DELETE FROM sessions WHERE expiration<=?', (now,))
        db.execute('INSERT INTO sessions VALUES(?,?,?)',
                   (digest(sid), now + 28800, secrets.token_hex(32)))
        return sid


class Handler(BaseHTTPRequestHandler):
    timeout = 10

    def session(self, db):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie', ''))
        except CookieError:
            return None
        if 'pfa_session' in cookies:
            return db.execute('SELECT * FROM sessions WHERE cle=? AND expiration>?',
                (digest(cookies['pfa_session'].value), time.time())).fetchone()
        return None

    def reply(self, data=b'', code=200, location=None, cookie=None, pdf=None):
        self.send_response(code)
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        # Preserve the Origin of same-site form submissions for the POST check.
        self.send_header('Referrer-Policy','same-origin')
        self.send_header('Content-Security-Policy', "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
        if location:
            self.send_header('Location', location)
        if cookie is not None:
            self.send_header('Set-Cookie', f'pfa_session={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={28800 if cookie else 0}')
        if pdf:
            self.send_header('Content-Type','application/pdf')
            self.send_header('Content-Disposition', f'attachment; filename="INC-{pdf:04d}.pdf"')
        else:
            self.send_header('Content-Type','text/html; charset=utf-8')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get('Host') != HOST:
            return self.send_error(404)
        try:
            url = urlsplit(self.path)
            if url.path == '/favicon.ico':
                return self.reply(code=204)
            params = {k:v[0] for k,v in parse_qs(url.query).items()}
            with closing(connect()) as db:
                session = self.session(db)
                if not session:
                    if url.path != '/connexion':
                        return self.reply(code=303,location='/connexion')
                    return self.reply(login_page(TOKEN))
                if url.path == '/connexion':
                    return self.reply(code=303,location='/')
                if url.path == '/rapport.pdf':
                    tid = int(params.get('id',0))
                    db.execute('BEGIN')
                    row = db.execute('SELECT * FROM tickets WHERE id=?',(tid,)).fetchone()
                    if not row:
                        return self.send_error(404)
                    entries = db.execute('SELECT * FROM historique WHERE ticket=? ORDER BY id',(tid,)).fetchall()
                    return self.reply(report(row,entries),pdf=tid)
                if url.path != '/':
                    return self.send_error(404)
                return self.reply(render(db, params, session['csrf'], KINDS))
        except (ValueError, IndexError, OverflowError):
            return self.send_error(400)

    def do_POST(self):
        if self.headers.get('Host') != HOST or self.headers.get('Origin', 'http://'+HOST) != 'http://'+HOST:
            return self.send_error(403)
        try:
            length = int(self.headers.get('Content-Length','0'))
            if not 0 < length <= 30000 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                raise ValueError
            form = {k:v[0] for k,v in parse_qs(self.rfile.read(length).decode(),keep_blank_values=True).items()}
            with closing(connect()) as db:
                if self.path == '/connexion':
                    if not secrets.compare_digest(form['csrf'],TOKEN):
                        return self.send_error(403)
                    sid = sign_in(db,form['utilisateur'],form['password'])
                    if not sid:
                        return self.reply(login_page(TOKEN,True),401)
                    return self.reply(code=303,location='/',cookie=sid)
                session = self.session(db)
                if not session:
                    return self.reply(code=303,location='/connexion')
                if not secrets.compare_digest(form['csrf'],session['csrf']):
                    return self.send_error(403)
                if self.path == '/deconnexion':
                    with db:
                        db.execute('DELETE FROM sessions WHERE cle=?',(session['cle'],))
                    return self.reply(code=303,location='/connexion',cookie='')
                if self.path != '/suivi':
                    return self.send_error(404)
                tid = update(db,form)
                return self.reply(code=303,location=f'/?id={tid}')
        except (KeyError, ValueError, TypeError, OverflowError):
            return self.send_error(400)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('cmd', choices=('web', 'collect', 'demo', 'list', 'passwd'))
    cmd = parser.parse_args().cmd
    with closing(connect()) as db:
        if cmd == 'passwd':
            import sys
            if not sys.stdin.isatty():
                raise SystemExit("Utilise un terminal SSH interactif.")
            password = getpass(f'Nouveau mot de passe pour analyste ({MIN_PASSWORD_LENGTH} à 256 caractères) : ')
            if password != getpass('Confirmer le mot de passe : '):
                raise SystemExit('Les saisies diffèrent.')
            try:
                set_password(db,password)
            except ValueError as exc:
                raise SystemExit(str(exc))
            print('Compte analyste configuré. Les anciennes sessions sont fermées.')
        elif cmd == 'collect':
            n = collect(db)
            if n:
                print(f'{n} nouveau(x) ticket(s) Wazuh')
        elif cmd == 'demo':
            with db:
                print('Nouveaux tickets de démonstration :', add(db, DEMO, 'Démo'))
        elif cmd == 'list':
            for row in db.execute('SELECT id,origine,regle,agent,statut,creation FROM tickets ORDER BY id DESC LIMIT 20'):
                print(*row, sep=' | ')
    if cmd == 'web':
        ThreadingHTTPServer(('127.0.0.1', 8787), Handler).serve_forever()
