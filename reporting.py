"""Report serialization for local, uploaded records."""
import csv
import io
import json
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import landscape, A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, LongTable, TableStyle
from nmap_parser import COLUMNS

def csv_safe(value):
    if isinstance(value,str) and value.lstrip().startswith(('=','+','-','@','\t','\r')):
        return "'"+value
    return value

def csv_bytes(rows, columns=COLUMNS):
    stream=io.StringIO(newline='')
    writer=csv.DictWriter(stream,fieldnames=columns,extrasaction='ignore')
    writer.writeheader()
    for row in rows: writer.writerow({k:csv_safe(v) for k,v in row.items()})
    return stream.getvalue().encode('utf-8-sig')

def json_bytes(rows):
    return json.dumps(rows,ensure_ascii=False,indent=2).encode('utf-8')

def pdf_bytes(rows, source):
    out=io.BytesIO()
    doc=SimpleDocTemplate(out,pagesize=landscape(A4),leftMargin=28,rightMargin=28,topMargin=32,bottomMargin=32,title='Nmap report')
    styles=getSampleStyleSheet()
    small=ParagraphStyle('table',fontName='Helvetica',fontSize=8,leading=11,splitLongWords=True)
    def p(v): return Paragraph(escape(str(v))[:3000],small)
    states={s:sum(r['state']==s for r in rows) for s in ('open','closed','filtered')}
    flagged=sum(bool(r['risk']) for r in rows)
    story=[Paragraph('Nmap Output Analysis Report',styles['Title']),Paragraph('Source: '+escape(source),styles['Normal']),Spacer(1,10),Paragraph(f"Rows: {len(rows)} | Hosts: {len({r['host'] for r in rows})} | Open: {states['open']} | Closed: {states['closed']} | Filtered: {states['filtered']} | Watch-list matches: {flagged}",styles['Normal']),Spacer(1,8),Paragraph('Watch-list matches are review hints, not confirmed vulnerabilities. Counts include only individual reported port rows.',styles['Normal']),Spacer(1,12)]
    data=[[p(c.title()) for c in COLUMNS]]+[[p(str(r.get(c,''))[:600]) for c in COLUMNS] for r in rows]
    t=LongTable(data,colWidths=[112,42,58,72,92,170,230],repeatRows=1)
    t.setStyle(TableStyle([('BACKGROUND',(0,0),(-1,0),colors.HexColor('#CBD5E1')),('VALIGN',(0,0),(-1,-1),'TOP'),('ROWBACKGROUNDS',(0,1),(-1,-1),[colors.white,colors.HexColor('#F1F5F9')]),('BOTTOMPADDING',(0,0),(-1,-1),6),('TOPPADDING',(0,0),(-1,-1),6),('GRID',(0,0),(-1,-1),0.25,colors.HexColor('#CBD5E1'))]))
    story.append(t)
    def footer(canvas, doc):
        canvas.setFont('Helvetica',8); canvas.setFillColor(colors.HexColor('#475569')); canvas.drawString(28,16,'Offline report | Authorized analysis only'); canvas.drawRightString(814,16,f'Page {doc.page}')
    doc.build(story,onFirstPage=footer,onLaterPages=footer)
    return out.getvalue()
