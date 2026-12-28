"""Interface SOC Cloud – sans CDN ni dépendance externe."""
from datetime import datetime, timezone, timedelta
from html import escape
from urllib.parse import urlencode
import json

PATHS = {
 'download':'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
 'logout':'M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5',
 'shield':'M12 2 3 6v6c0 5 5 9 9 10 4-1 9-5 9-10V6z M7 12h3l2-4 2 8 2-4h2',
 'grid':'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 'ticket':'M2 5h20v5a2 2 0 0 0 0 4v5H2v-5a2 2 0 0 0 0-4z M15 5v2m0 4v2m0 4v2',
 'time':'M3 12a9 9 0 1 1 9 9 9 9 0 0 1-9-9 M12 7v5l3 2',
 'log':'M3 12h4l3-8 4 16 3-8h4',
 'search':'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6',
 'arrow':'M4 12h16m-6-6 6 6-6 6',
 'back':'M20 12H4m6-6-6 6 6 6',
 'done':'M21 11v1a9 9 0 1 1-5-8M9 11l3 3 9-10',
 'open':'M3 12a9 9 0 1 1 9 9 9 9 0 0 1-9-9 M12 7v6m0 3v.2',
 'server':'M3 4h18v6H3z M3 14h18v6H3z M6 7h1m-1 10h1',
 'refresh':'M20 10a8 8 0 0 0-14-4L3 9m0-6v6h6m-5 5a8 8 0 0 0 14 4l3-3m0 6v-6h-6',
 'db':'M3 6a9 3 0 1 0 18 0 9 3 0 1 0-18 0v12a9 3 0 1 0 18 0V6M3 12a9 3 0 1 0 18 0',
 'edit':'M14 5l5 5M4 15 17 2l5 5L9 20l-6 1z',
 'filter':'M3 7h4m4 0h10M3 17h10m4 0h4M7 5h4v4H7zM13 15h4v4h-4z',
 'plus':'M12 5v14M5 12h14',
 'user':'M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0M4 21v-2c0-6 16-6 16 0v2',
}
STATES = ('Ouvert','En analyse','En attente','Résolu')
LABELS = ('Ouverts','En analyse','En attente','Résolus')
SYMBOLS = ('open','search','time','done')
KEYS = dict(srcip='IP source', dstuser='Compte visé', pfa_src_ip='IP source',
            pfa_path='Objet', pfa_status='Code HTTP', pfa_bucket='Bucket',
            pfa_request_id='ID de requête', pfa_volume_bytes='Volume (octets)',
            pfa_window_start='Début de fenêtre', pfa_request_count='Requêtes')


def icon(key):
    return f'<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="{PATHS[key]}"/></svg>'


def e(value):
    return escape(str(value))


def badge(state):
    return f'<span class="pill c{STATES.index(state)}"><i></i>{e(state)}</span>'


def opts(values, selected):
    return ''.join('<option' + (' selected' if v == selected else '') + '>' + e(v) + '</option>' for v in values)


def stamp(s):
    return datetime.strptime(s,'%Y-%m-%d %H:%M:%S').strftime('%d/%m/%Y · %H:%M:%S')


def ref(i):
    return f'INC-{i:04d}'


def source(row):
    return 'Proxmox' if row['regle']=='100001' else 'Garage S3'


def ticket_list(rows):
    out = ''
    for r in rows:
        ident = r['id']
        demo = '<em>Démo</em>' if r['origine']=='Démo' else ''
        out += f"""<a class="item" href="/?id={ident}">
        <div class="subject"><small>{ref(ident)} {demo}</small><b>{e(r['description'])}</b></div>
        <div class="origin">{icon('server' if source(r)=='Proxmox' else 'db')} {source(r)}</div>
        <div class="lvl">Niv. {e(r['niveau'])}</div>{badge(r['statut'])}
        <small>{stamp(r['creation'])}</small>{icon('arrow')}</a>"""
    return ("""<div class="item head"><span>Incident</span><span>Source</span><span>Niveau</span>
        <span>Statut</span><span>Création · UTC</span></div>""" + out if out else
        '<div class="empty">Aucun ticket pour cette sélection.</div>')


def history(rows, all_tickets=False):
    out = ''
    for h in rows:
        tid = h['ticket']
        link = f'<a class="link" href="/?id={tid}">{ref(tid)}</a> · ' if all_tickets else ''
        sym = {'Création':'plus','Clôture':'done','Échec':'open','Restauration':'refresh'}.get(h['etape'],'edit')
        out += f"""<div class="event"><span class="tile c{STATES.index(h['statut'])}">{icon(sym)}</span>
        <div><div class="line"><b>{link}{e(h['etape'])}</b>{badge(h['statut'])}
        <small>{stamp(h['date_utc'])} UTC</small></div><p>{e(h['note'])}</p></div></div>"""
    return out or '<p>Aucune activité enregistrée.</p>'


def detail(db,r,token,kinds):
    fields = [('Source',source(r)),('Règle Wazuh',r['regle']),('Niveau',r['niveau']),
              ('Agent',r['agent']),('Alerte',r['alerte']),('Horodatage',r['horodatage'])]
    proof = [(KEYS.get(k,k),v) for k,v in json.loads(r['preuves']).items()]
    def pairs(values):
        return ''.join(f'<dt>{e(k)}</dt><dd>{e(v)}</dd>' for k,v in values)
    logs = db.execute('SELECT * FROM historique WHERE ticket=? ORDER BY id DESC',(r['id'],)).fetchall()
    demo = '<em>Démo</em>' if r['origine']=='Démo' else ''
    return f"""<div class="line end"><a class="link line" href="/?view=tickets">{icon('back')} Tous les tickets</a>
    <a class="btn" href="/rapport.pdf?id={r['id']}">{icon('download')} Télécharger le rapport PDF</a></div>
    <div class="title detail"><div class="line"><b>{ref(r['id'])}</b>{demo}{badge(r['statut'])}</div>
    <h1>{e(r['description'])}</h1><small>Créé le {stamp(r['creation'])} UTC</small></div>
    <div class="split"><div class="stack">
    <form class="box pad" method="post" action="/suivi">
    <h2>{icon('edit')} Mettre à jour le ticket</h2>
    <input type="hidden" name="csrf" value="{token}"><input type="hidden" name="ticket" value="{r['id']}">
    <div class="duo"><label>Étape<select name="etape">{opts(kinds,'Analyse')}</select></label>
    <label>Statut<select name="statut">{opts(STATES,r['statut'])}</select></label></div>
    <label>Note de suivi<textarea required maxlength="1500" name="note" placeholder="Décrire le constat ou la décision, sans inclure de secret…"></textarea></label>
    <div class="line end"><small>Journal uniquement · Aucune action distante</small>
    <button>{icon('done')} Enregistrer</button></div></form>
    <section class="box pad"><h2>{icon('log')} Historique <span class="count">{len(logs)}</span></h2>{history(logs)}</section></div>
    <div class="stack"><section class="box pad"><h2>{icon('shield')} Détails de l’alerte</h2><dl>{pairs(fields)}</dl></section>
    <section class="box pad"><h2>{icon('db')} Données collectées</h2><dl class="proof">{pairs(proof)}</dl></section></div></div>"""


def overview(db, counts, now):
    total = sum(counts)
    cards = ''.join(f"""<a class="box metric" href="/?view=tickets&amp;s={i}">
        <span class="tile c{i}">{icon(SYMBOLS[i])}</span><div>{LABELS[i]}<b>{n}</b></div></a>"""
        for i,n in enumerate(counts))
    days = [now.date()-timedelta(days=i) for i in reversed(range(7))]
    numbers = dict(db.execute("SELECT date(creation), count(*) FROM tickets WHERE creation>=? GROUP BY 1",(str(days[0]),)))
    peak = max([1,*numbers.values()])
    bars = ''
    for day in days:
        n = numbers.get(day.isoformat(),0)
        bars += f'<div><b>{n or ""}</b><i style="height:{max(2,88*n/peak)}px"></i><small>{day:%d/%m}</small></div>'
    real = db.execute("SELECT count(*) FROM tickets WHERE origine='Wazuh'").fetchone()[0]
    pct = 100*real/total if total else 0
    recent = db.execute('SELECT * FROM tickets ORDER BY id DESC LIMIT 5')
    return f"""<div class="title line end"><div><h1>Vue d’ensemble</h1>
      <small>Suivi des incidents Proxmox et Garage S3 · Toutes origines</small></div>
      <a class="btn" href="/">{icon('refresh')} Actualiser</a></div>
      <div class="metrics">{cards}</div>
      <div class="charts"><section class="box pad"><div class="line end"><h2>{icon('log')} Tickets créés</h2><small>7 derniers jours · UTC</small></div>
      <div class="bars">{bars}</div></section>
      <section class="box pad"><h2>{icon('grid')} Origine des tickets</h2>
      <div class="breakdown"><div class="ring" style="--pct:{pct}%;--rest:{'#b8abff' if total else '#e8edf5'}"><div><b>{total}</b>Total</div></div>
      <div class="legend"><div><i></i>Wazuh <b>{real}</b></div><div><i></i>Démo <b>{total-real}</b></div></div></div></section></div>
      <section class="box"><div class="line end pad"><h2>Derniers tickets</h2>
      <a class="link line" href="/?view=tickets">Voir tous les tickets {icon('arrow')}</a></div>{ticket_list(recent)}</section>"""


def pager(params, offset, more):
    def jump(n, title):
        url = urlencode(dict(params,offset=n))
        return f'<a class="link" href="/?{e(url)}">{title}</a>'
    if not offset and not more:
        return ''
    return '<div class="pad line end">'+(jump(max(0,offset-25),'← Précédent') if offset else '<span></span>')+(jump(offset+25,'Suivant →') if more else '')+'</div>'


def render(db,params,token,kinds):
    now = datetime.now(timezone.utc)
    tid = int(params.get('id',0))
    view = 'tickets' if tid or 's' in params else params.get('view','home')
    states = dict(db.execute('SELECT statut, count(*) FROM tickets GROUP BY statut'))
    counts = [states.get(s,0) for s in STATES]
    links = {'home':('grid','Vue d’ensemble'),'tickets':('ticket','Tickets'),'history':('log','Historique')}
    if view not in links:
        raise ValueError
    nav = ''
    for key,(symbol,label) in links.items():
        active = 'current' if view==key else ''
        number = f'<span>{sum(counts[:3])}</span>' if key=='tickets' else ''
        nav += f'<a class="{active}" href="/?view={key}">{icon(symbol)}{label}{number}</a>'
    offset = max(0,int(params.get('offset','0')))
    if tid:
        row = db.execute('SELECT * FROM tickets WHERE id=?',(tid,)).fetchone()
        if not row:
            raise ValueError
        content = detail(db,row,token,kinds)
    elif view=='tickets':
        query = params.get('q','').strip()[:120]
        state = STATES[int(params['s'])] if params.get('s','') else ''
        origin = params.get('origin','')
        rows = db.execute("""SELECT * FROM tickets WHERE (?='' OR statut=?)
          AND (?='' OR origine=?) AND instr(lower(printf('INC-%04d',id)||' '||description||' '||
          alerte||' '||regle||' '||agent||' '||preuves),lower(?))>0 ORDER BY id DESC LIMIT 26 OFFSET ?""",
          (state,state,origin,origin,query,offset)).fetchall()
        select = ''.join(f'<option value="{i}" {"selected" if state==s else ""}>{s}</option>' for i,s in enumerate(STATES))
        content = f"""<div class="title"><h1>Tickets</h1><small>Rechercher un incident, une règle ou une adresse IP</small></div>
        <section class="box"><form class="filters pad" action="/" method="get"><input type="hidden" name="view" value="tickets">
        <input type="search" name="q" aria-label="Recherche" placeholder="Rechercher…" maxlength="120" value="{e(query)}">
        <select aria-label="Statut" name="s"><option value="">Tous les statuts</option>{select}</select>
        <select aria-label="Origine" name="origin"><option value="">Toutes les origines</option>{opts(['Wazuh','Démo'],origin)}</select>
        <button>{icon('filter')} Filtrer</button><a class="link" href="/?view=tickets">Réinitialiser</a></form>
        {ticket_list(rows[:25])}{pager(params,offset,len(rows)>25)}</section>"""
    elif view=='history':
        rows = db.execute('SELECT * FROM historique ORDER BY id DESC LIMIT 26 OFFSET ?', (offset,)).fetchall()
        content = f'<div class="title"><h1>Historique</h1><small>Journal de suivi de tous les tickets · UTC</small></div><section class="box pad">{history(rows[:25],True)}{pager(params,offset,len(rows)>25)}</section>'
    else:
        content = overview(db,counts,now)
    title = links[view][1] + (f' &nbsp; / &nbsp; {ref(tid)}' if tid else '')
    return f"""<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{title} · SOC Cloud</title><style>{CSS}</style></head><body>
    <aside><a class="brand" href="/"><span>{icon('shield')}</span>SOC Cloud</a>
    <div class="caption">Supervision</div><nav>{nav}</nav>
    <form action="/deconnexion" method="post" class="signout">
    <input type="hidden" name="csrf" value="{token}"><button>{icon('logout')} Déconnexion</button></form>
    <div class="asidefoot">{icon('server')}<div>Laboratoire G3<small>Serveur soc · SQLite</small></div></div></aside>
    <main><header><div class="line"><span>Centre de sécurité</span> / <b>{title}</b></div>
    <div class="line"><small>{now:%d/%m/%Y · %H:%M} UTC</small><span class="avatar">{icon('user')}</span>Analyste</div></header>
    <div class="wrap">{content}</div></main></body></html>""".encode()

def login_page(token, failed=False):
    error = '<p role="alert">Connexion refusée. Vérifiez vos identifiants ou réessayez dans une minute.</p>' if failed else ''
    return f"""<!doctype html><html lang="fr"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>Connexion · SOC Cloud</title><style>{CSS}</style></head>
    <body class="access"><section><div class="brand"><span>{icon('shield')}</span>SOC Cloud</div>
    <form method="post" action="/connexion" class="box">
    <div class="line">{icon('shield')} LABORATOIRE G3</div><h1>Connexion</h1>
    <p>Accédez à votre espace de gestion des incidents.</p>
    <input type="hidden" name="csrf" value="{token}">
    <label>Identifiant<input name="utilisateur" required autocomplete="username" autofocus maxlength="64"></label>
    <label>Mot de passe<input name="password" type="password" required autocomplete="current-password" maxlength="256"></label>
    {error}<button>Se connecter {icon('arrow')}</button></form>
    <footer>Accès réservé aux analystes du SOC</footer></section></body></html>""".encode()


CSS = """
*{box-sizing:border-box}
:root{--ink:#142440;--muted:#62728e;--line:#e2e8f1;--accent:#315af0;--nav:#101e39}
body{margin:0;font:14px/1.5 'Segoe UI',system-ui,sans-serif;color:var(--ink);background:#f4f7fc}
a{color:inherit;text-decoration:none}svg{flex-shrink:0}small{font-size:13px;color:var(--muted)}
aside{width:234px;background:var(--nav);color:white;position:fixed;inset:0 auto 0 0;padding:0 16px;display:flex;flex-direction:column}
.brand,.line,h2,nav a,.asidefoot,.origin,.btn,button,.filters,.metric,.breakdown,.legend div,header{display:flex;align-items:center;gap:10px}
.brand{font-size:22px;font-weight:700;letter-spacing:-.8px;margin:26px 9px 46px}
.brand span,.avatar,.tile,.count{display:grid;place-items:center}
.brand span{background:linear-gradient(145deg,#4e91ff,#4352ff);border-radius:12px;width:39px;height:39px}
.brand svg{width:26px;height:26px}
.caption{color:#90a1c1;text-transform:uppercase;font-size:10.5px;font-weight:650;letter-spacing:1.6px;margin:0 14px 14px}
nav a{padding:13px 14px;border-radius:9px;margin-bottom:6px;color:#c4cfe2;font-weight:500;gap:13px}
nav a:hover{background:#213155}nav .current{background:#315af0;color:#fff}
nav span{margin-left:auto;background:#ffffff21;padding:1px 7px;border-radius:6px;color:white;font-size:12px}
.asidefoot{margin-top:auto;padding:24px 8px;border-top:1px solid #2e3b55;font-weight:600}
.asidefoot small{color:#a2b3d4;display:block;font-weight:400;font-size:12px}
.asidefoot svg{color:#88a6ec}
main{margin-left:234px}
header{padding:0 3.8%;height:68px;justify-content:space-between;background:white;border-bottom:1px solid var(--line);font-size:13px;color:var(--muted)}
header b{color:var(--ink);font-weight:600}.avatar{width:34px;height:34px;border-radius:50%;background:#e6edff;color:var(--accent);margin-left:10px}
.wrap{max-width:1490px;padding:32px 3.8% 56px;margin:auto}
h1,h2,p,dl,dd{margin:0}h1{font-size:30px;line-height:1.25;letter-spacing:-1px;margin-bottom:6px}
h2{font-size:17px;letter-spacing:-.35px}h2 svg{color:var(--accent);width:20px;height:20px}
.title{margin-bottom:24px}.title small{font-size:14px}.end{justify-content:space-between}.line{flex-wrap:wrap}
.link{color:var(--accent);font-weight:600;font-size:13px;width:fit-content}.link:hover{text-decoration:underline}
.btn,button{border:1px solid var(--accent);color:white;background:var(--accent);padding:10px 16px;border-radius:8px;font:600 14px 'Segoe UI',sans-serif;cursor:pointer;justify-content:center}
.btn:hover,button:hover{background:#1c42cc}.btn svg{width:16px}
.box{background:white;border:1px solid var(--line);border-radius:15px;box-shadow:0 2px 4px #12265704;min-width:0}
.pad{padding:22px 24px}
.metrics,.charts,.split,.duo,.stack{display:grid;gap:20px;align-items:start}
.metrics,.charts{margin-bottom:22px;align-items:stretch}
.metrics{grid-template-columns:repeat(4,1fr);gap:16px}
.metric{padding:20px;gap:15px;color:var(--muted);font-weight:500}
.metric:hover{border-color:#91acff;box-shadow:0 4px 14px #2156d312}
.metric b{display:block;color:var(--ink);font-size:29px;line-height:1.2;margin-top:3px}
.tile{width:44px;height:44px;border-radius:13px}.tile svg{height:22px;width:22px}
.c0{color:#c44646;background:#ffeded}.c1{color:#2956d5;background:#eaf1ff}
.c2{color:#a7670b;background:#fff4db}.c3{color:#08795d;background:#dcf8ef}
.charts{grid-template-columns:1.55fr 1fr}
.bars{display:flex;justify-content:space-around;height:142px;margin-top:14px;background:repeating-linear-gradient(to top,transparent 0 34px,#eef1f9 34px 35px);background-position:0 -27px}
.bars div{display:flex;flex-direction:column;align-items:center;justify-content:end;flex:1}
.bars i{width:44%;max-width:42px;border-radius:6px 6px 1px 1px;background:linear-gradient(#6c95ff,#345cf5)}
.bars small{margin-top:9px;font-size:12px}.bars b{font-size:12px;margin-bottom:3px}
.breakdown{gap:10%;justify-content:center;margin-top:20px;height:136px}
.ring{width:126px;height:126px;border-radius:50%;background:conic-gradient(var(--accent) var(--pct),var(--rest) 0);display:grid;place-items:center}
.ring div{background:white;width:98px;height:98px;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;color:var(--muted);font-size:12px}
.ring b{font-size:29px;line-height:1.2;color:var(--ink)}
.legend{width:40%}.legend div{margin:15px 0}.legend b{margin-left:auto}
.legend i,.pill i{display:inline-block;border-radius:50%;width:9px;height:9px;background:var(--accent)}
.legend div+div i{background:#b8abff}
.item{display:grid;align-items:center;grid-template-columns:minmax(170px,2.2fr) 1fr .65fr .95fr 1.25fr 18px;padding:18px 24px;gap:12px;border-top:1px solid var(--line);font-size:13px}
.item:hover{background:#f8faff}.item:last-child{border-radius:0 0 15px 15px}
.head{background:#f8faff;color:#526585;font-size:12px;font-weight:600;padding-block:12px}
.subject{overflow-wrap:anywhere}.subject small{color:var(--accent);font-weight:600}.subject b{font-size:14px;display:block;margin-top:4px}
em,.pill,.lvl{display:inline-flex;align-items:center;gap:6px;border-radius:7px;padding:4px 9px;font-size:12px;font-weight:600;width:max-content}
em{font-style:normal;color:#6a45b1;background:#f0ebff;padding:2px 7px;margin-left:5px}
.pill{border-radius:30px}.pill i{background:currentColor;width:6px;height:6px}
.lvl{background:#f0f3fa}.origin svg,.item>svg{color:#788cae}
.empty{padding:35px;text-align:center;color:var(--muted)}
.detail{margin-top:22px}.detail h1{margin-top:10px;overflow-wrap:anywhere;font-size:27px}
.detail b{color:var(--accent)}.split{grid-template-columns:minmax(0,1.8fr) minmax(314px,1fr)}
.stack{min-width:0}.duo{grid-template-columns:1fr 1fr;margin:20px 0 14px}
input,select,textarea{font:14px 'Segoe UI',system-ui,sans-serif;border-radius:8px;padding:11px;border:1px solid #d5deeb;color:var(--ink);background:white;min-width:0}
:focus-visible{outline:3px solid #91b5ff;outline-offset:2px}
label{font-size:13px;color:#455876;font-weight:600}label select,textarea{display:block;width:100%;margin-top:6px}
textarea{margin-bottom:16px;resize:vertical;min-height:93px}
.filters{flex-wrap:wrap}.filters input{flex:1;min-width:160px}.filters .link{margin-left:4px}
dl{display:grid;grid-template-columns:auto 1fr;gap:13px;margin-top:20px;border-top:1px solid var(--line);padding-top:16px;font-size:13px}
dt{color:var(--muted)}dd{min-width:0;overflow-wrap:anywhere;text-align:right;font-weight:600}
.proof{display:block}.proof dd{text-align:left;background:#f4f7fc;color:#345077;border-radius:6px;padding:9px;margin:5px 0 12px;font:13px/1.5 Consolas,monospace}
.count{font-size:12px;background:#edf2fb;padding:2px 8px;border-radius:8px}
.event{position:relative;display:grid;grid-template-columns:36px 1fr;gap:12px;padding-top:22px}
.event .tile{width:34px;height:34px;border-radius:50%;z-index:1}.event svg{width:16px}
.event:not(:last-child):after{content:"";position:absolute;left:16px;top:50px;bottom:-25px;border-left:2px solid #e6ecf7}
.event small{margin-left:auto;font-size:12px}.event p{white-space:pre-wrap;overflow-wrap:anywhere;color:#536581;margin-top:6px}
@media(max-width:1160px){aside{width:200px;padding:0 10px}main{margin-left:200px}.metric{padding:14px;gap:9px}.item{padding-inline:14px;gap:7px}.charts{grid-template-columns:1.25fr 1fr}.pad{padding:19px}.split{grid-template-columns:minmax(0,1fr) 290px}}
@media(max-width:980px){aside{position:static;width:auto;padding:12px 3%;flex-direction:row;align-items:center;justify-content:space-between}.brand{margin:0;font-size:19px}.caption,.asidefoot,header{display:none}main{margin:0}nav{display:flex}nav a{margin:0;padding:10px}.wrap{padding:24px 3%}.item{grid-template-columns:2fr 1fr 1fr 1fr 18px}.item>:nth-child(5){display:none}}
@media(max-width:760px){.metrics,.charts,.stack,.split{gap:12px}.metrics{grid-template-columns:1fr 1fr}.charts,.split{grid-template-columns:1fr}.item{grid-template-columns:1fr auto}.head,.item>svg,.item .lvl{display:none}.subject{grid-column:1/-1}.item>:nth-child(5){display:block;grid-column:1/-1}.title h1{font-size:24px}.pad{padding:17px}.metric b{font-size:24px}.metric{font-size:13px}.tile{width:34px;height:34px}.event small{width:100%}aside{flex-direction:column;gap:13px}.brand span{width:31px;height:31px}nav a{font-size:13px;gap:6px;padding:9px}nav svg,nav span{display:none}.duo{gap:10px}.filters>*{width:100%}.filters .link{text-align:center}.legend{width:35%}.title .btn{font-size:13px}.bars small{font-size:11px}}
.duo label,.event>div,.stack>*{min-width:0}
.signout button{background:transparent;color:#ccd7ef;border:0;padding:12px 14px;font-weight:500}
.signout button:hover{background:#26395c}
.access{display:grid;place-items:center;min-height:100vh;padding:26px 16px;background:radial-gradient(ellipse at 75% 4%,#254488,transparent 55%),linear-gradient(145deg,#0d182f,#12284b)}
.access section{width:min(100%,430px)}.access .brand{justify-content:center;color:white;margin:0 0 24px;font-size:26px}
.access .box{padding:clamp(22px,5vw,38px);box-shadow:0 25px 80px #040c244d;border-radius:20px}
.access .line{font-size:11px;font-weight:700;color:var(--accent);letter-spacing:1.6px;margin-bottom:13px}
.access p{color:var(--muted);margin-bottom:22px}.access input,.access label{display:block;width:100%}
.access input{margin:6px 0 18px;padding:12px}.access button{width:100%;padding:14px;margin-top:24px}
.access footer{text-align:center;color:#bfceeb;margin-top:20px;font-size:13px}
.access [role=alert]{color:#a52424;margin:0}.access input:focus{outline:2px solid #4f7aff}
@media(max-width:980px){aside{flex-wrap:wrap}.signout button{font-size:13px;padding:6px}}
@media(max-width:430px){.duo{grid-template-columns:1fr}.pad{padding:15px}.metric{padding:12px 10px}.metric .tile{width:29px;height:29px}.event .line{gap:6px}.breakdown{gap:6%}.legend div{gap:5px}.detail h1{font-size:22px}}
"""
