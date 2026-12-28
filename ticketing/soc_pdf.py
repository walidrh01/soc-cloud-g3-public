"""Rapports PDF A4 générés en mémoire à partir du ticket et de son historique."""
from datetime import datetime, timezone
from io import BytesIO
import json
from pathlib import Path
import threading

from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.colors import HexColor
from soc_ui import KEYS, ref, source, stamp

LOCK = threading.Lock()
INK, BLUE, MUTED = '#122342', '#315af0', '#516482'
W, H = A4


def report(row, entries):
    # Les polices TrueType de ReportLab ne sont pas partagées entre deux rendus simultanés.
    with LOCK:
        return _report(row, entries)


def _report(r, entries):
    font_dir = Path('/usr/share/fonts/truetype/dejavu')
    regular, bold = 'Helvetica', 'Helvetica-Bold'
    if (font_dir / 'DejaVuSans.ttf').exists():
        if 'SocText' not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont('SocText',str(font_dir/'DejaVuSans.ttf')))
            if (font_dir/'DejaVuSans-Bold.ttf').exists():
                pdfmetrics.registerFont(TTFont('SocBold',str(font_dir/'DejaVuSans-Bold.ttf')))
        regular = 'SocText'
        if 'SocBold' in pdfmetrics.getRegisteredFontNames():
            bold = 'SocBold'
    buf = BytesIO()
    c = Canvas(buf,pagesize=A4)
    ident = ref(r['id'])
    c.setTitle(f'SOC Cloud - Rapport {ident}')
    c.setAuthor('SOC Cloud - G3')
    exported = datetime.now(timezone.utc).strftime('%d/%m/%Y à %H:%M:%S UTC')

    def text(x,y,value,size=10,font=None,color=INK,right=False):
        c.setFillColor(HexColor(color))
        c.setFont(font or regular,size)
        (c.drawRightString if right else c.drawString)(x,y,str(value))

    def rect(x,y,w,h,color):
        c.setFillColor(HexColor(color))
        c.rect(x,y,w,h,stroke=0,fill=1)

    def start():
        rect(0,H-62,W,62,INK)
        rect(0,H-65,W,3,BLUE)
        text(42,H-37,'SOC Cloud',17,bold,'#ffffff')
        text(W-42,H-36,ident+'   /   '+r['origine'],11,bold,'#dce5ff',True)
        rect(42,50,W-84,1,'#dce5ef')
        text(42,32,'Laboratoire G3   /   Export du '+exported,8,regular,MUTED)
        text(W-42,32,'Page '+str(c.getPageNumber()),8,bold,MUTED,True)
        return H-97

    y = start()
    section = ''

    def space(height):
        nonlocal y
        if y-height < 57:
            c.showPage()
            y = start()
            if section:
                text(42,y,section+' (suite)',12,bold,BLUE)
                y -= 25

    def lines(value,width,size,font):
        for paragraph in str(value).splitlines() or ['']:
            line = ''
            for word in paragraph.split():
                joined = (line+' '+word).strip()
                if pdfmetrics.stringWidth(joined,font,size) <= width:
                    line = joined
                    continue
                if line:
                    yield line
                line = ''
                for char in word:
                    if pdfmetrics.stringWidth(line+char,font,size)>width:
                        yield line
                        line = ''
                    line += char
            yield line

    def heading(title):
        nonlocal y,section
        section = ''
        space(75)
        section = title
        y -= 10
        text(42,y,title,12,bold,BLUE)
        y -= 24

    def field(label,value):
        nonlocal y
        for i,line in enumerate(lines(value,W-224,9.5,regular)):
            space(16)
            if not i:
                text(42,y,label,9,regular,MUTED)
            text(180,y,line,9.5)
            y -= 15
        y -= 4

    text(42,y,'Rapport d’incident',22,bold)
    y -= 26
    for line in lines(r['description'],W-84,11,regular):
        space(18)
        text(42,y,line,11)
        y -= 17
    space(75)
    rect(42,y-51,W-84,48,'#eff4ff')
    for x,k,v in [(54,'STATUT',r['statut']),(211,'SOURCE',source(r)),(338,'RÈGLE',r['regle']),(460,'NIVEAU',r['niveau'])]:
        text(x,y-20,k,8,bold,MUTED)
        text(x,y-39,str(v)[:12],11,bold)
    y -= 70
    heading('01   Détails de l’alerte')
    for k,v in [('Création du ticket',stamp(r['creation'])+' UTC'),('Agent',r['agent']),
                ('Identifiant d’alerte',r['alerte']),('Horodatage source',r['horodatage'])]:
        field(k,v)
    heading('02   Données collectées')
    data = json.loads(r['preuves'])
    if not data:
        field('Données','Aucun champ complémentaire')
    for k,v in data.items():
        field(KEYS.get(k,k),v)
    heading('03   Historique du ticket')
    for h in entries:
        space(45)
        rect(42,y-2,3,12,BLUE)
        text(53,y,h['etape']+'  /  '+h['statut'],10,bold)
        text(W-42,y,stamp(h['date_utc'])+' UTC',9,regular,MUTED,True)
        y -= 17
        for line in lines(h['note'],W-98,9.5,regular):
            space(16)
            text(53,y,line,9.5,regular,MUTED)
            y -= 15
        y -= 13
    c.save()
    return buf.getvalue()
