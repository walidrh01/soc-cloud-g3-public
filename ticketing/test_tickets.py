import json
import tempfile
import unittest
import threading
from http.client import HTTPConnection
from urllib.parse import urlencode
from pathlib import Path
from unittest.mock import patch
import tickets as t


class TestTickets(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder = Path(tmp.name)
        paths = patch.multiple(t, DB=folder/'test.db', LOG=folder/'alerts.json')
        paths.start()
        self.addCleanup(paths.stop)
        self.db = t.connect()
        self.addCleanup(self.db.close)

    def test_import(self):
        events = [dict(t.DEMO, id=rid, rule={'id': rid}) for rid in
                  ['100001', '100008', '100009', '100005', '100008']]
        t.LOG.write_bytes(b''.join(json.dumps(e).encode()+b'\n' for e in events))
        self.assertEqual(t.collect(self.db), 3)
        self.assertEqual(t.collect(self.db), 0)
        with t.LOG.open('ab') as f:
            f.write(json.dumps(t.DEMO).encode())
        self.assertEqual(t.collect(self.db), 0)
        with t.LOG.open('ab') as f:
            f.write(b'\n')
        self.assertEqual(t.collect(self.db), 1)
        t.LOG.rename(t.LOG.with_suffix('.old'))
        t.LOG.write_bytes(json.dumps(dict(t.DEMO,id='new')).encode()+b'\n')
        self.assertEqual(t.collect(self.db), 1)

    def test_tableau_et_filtres(self):
        with self.db:
            t.add(self.db,t.DEMO,'Démo')
        def view(**params):
            return t.render(self.db,params,t.TOKEN,t.KINDS).decode()
        self.assertIn('Origine des tickets',view())
        self.assertIn('INC-0001',view(view='tickets',q='192.0.2.10',s='0'))
        self.assertNotIn('INC-0001',view(view='tickets',origin='Wazuh'))
        self.assertNotIn('INC-0001',view(view='tickets',s='3'))
        self.assertIn('Création',view(view='history'))
        self.assertIn('demo-001',view(id='1'))
        self.assertNotIn('<script>',view(view='tickets',q='<script>'))

    def test_suivi(self):
        with self.db:
            self.assertEqual(t.add(self.db,t.DEMO,'Démo'),1)
            self.assertEqual(t.add(self.db,t.DEMO,'Démo'),0)
        form = dict(ticket='1', statut='En analyse', etape='Décision', note='<test>')
        t.update(self.db,form)
        self.assertIn('En analyse', t.page(self.db).decode())
        self.assertIn(b'&lt;test&gt;', t.page(self.db,1))
        self.assertEqual(self.db.execute('SELECT count(*) FROM historique').fetchone()[0],2)
        with self.assertRaises(ValueError):
            t.update(self.db,dict(form, note=' '))

    def test_longueur_mot_de_passe(self):
        password = t.secrets.token_hex(5)[:9]
        with self.assertRaises(ValueError):
            t.set_password(self.db, password[:8])
        t.set_password(self.db, password)
        self.assertIsNotNone(t.sign_in(self.db, 'analyste', password))

    def test_auth_et_rapport(self):
        password = t.secrets.token_urlsafe(24)
        with self.db:
            t.add(self.db,t.DEMO,'Démo')
        t.set_password(self.db,password)
        server = t.ThreadingHTTPServer(('127.0.0.1',0),t.Handler)
        self.addCleanup(server.server_close)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.shutdown)
        cookie = ''
        def request(path, status, form=None, origin='http://'+t.HOST):
            conn = HTTPConnection(*server.server_address,timeout=10)
            conn.request('POST' if form else 'GET',path,urlencode(form) if form else None,
                         {'Host':t.HOST,'Origin':origin,'Cookie':cookie,'Content-Type':'application/x-www-form-urlencoded'})
            response = conn.getresponse()
            data = response.read()
            conn.close()
            self.assertEqual(response.status,status)
            return data,response.headers
        url = '/rapport.pdf?id=1'
        self.assertEqual(request(url,303)[1]['Location'],'/connexion')
        page, headers = request('/connexion',200)
        self.assertIn(b'Se connecter',page)
        self.assertEqual(headers['Referrer-Policy'],'same-origin')
        login = dict(utilisateur='analyste',password=password,csrf=t.TOKEN)
        request('/connexion',403,login,origin='null')
        headers = request('/connexion',303,login)[1]
        cookie = headers['Set-Cookie'].split(';')[0]
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn(b'rapport.pdf',request('/?id=1',200)[0])
        data,headers = request(url,200)
        self.assertEqual(headers['Content-Type'],'application/pdf')
        self.assertTrue(data.startswith(b'%PDF-'))
        request('/rapport.pdf?id=999',404)
        csrf = self.db.execute('SELECT csrf FROM sessions').fetchone()[0]
        request('/suivi',403,dict(csrf=''))
        request('/suivi',303,dict(ticket=1,statut='En analyse',etape='Analyse',note='Essai',csrf=csrf))
        request('/deconnexion',303,dict(csrf=csrf))
        request(url,303)
