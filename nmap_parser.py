"""Offline parser for saved, authorized scan reports; no network activity."""
import re
from pathlib import Path
from defusedxml import ElementTree

COLUMNS = ['host','port','protocol','state','service','version','risk']
MAX_BYTES = 5 * 1024 * 1024
MAX_ROWS = 50000
PORT = re.compile(r'^\s*(\d+)/(tcp|udp|sctp)\s+(\S+)\s+(\S+)(?:\s+(.*?))?\s*$', re.I)
HOST = re.compile(r'^\s*Nmap scan report for\s+(.+?)\s*$')
RISKY_PORTS = {21:'FTP - review configuration', 23:'Telnet - unencrypted service'}
WATCH_VERSIONS = ['vsftpd 2.3.4','OpenSSH 7.2']

def record(host, port, protocol, state, service, version=''):
    port = int(port)
    if not 0 <= port <= 65535:
        raise ValueError('Port number outside valid range')
    state = state.lower()
    risks = []
    if state == 'open':
        if port in RISKY_PORTS: risks.append(RISKY_PORTS[port])
        for watched in WATCH_VERSIONS:
            if watched.lower() in version.lower(): risks.append('Watch-list version: ' + watched)
    return dict(zip(COLUMNS, [host,port,protocol.lower(),state,service,version,'; '.join(risks)]))

def parse_bytes(data, filename='scan.txt'):
    if len(data) > MAX_BYTES: raise ValueError('File exceeds 5 MB limit.')
    if not data.strip(): raise ValueError('File is empty.')
    rows = []
    def add(row):
        if len(rows) >= MAX_ROWS: raise ValueError('Report exceeds 50,000 port rows.')
        rows.append(row)
    if filename.lower().endswith('.xml') or data.lstrip(b'\xef\xbb\xbf \r\n\t').startswith(b'<'):
        root = ElementTree.fromstring(data, forbid_entities=True, forbid_external=True)
        if root.tag != 'nmaprun': raise ValueError('Expected an Nmap XML document.')
        for node in root.findall('host'):
            addresses = node.findall('address')
            host = next((a.get('addr') for a in addresses if a.get('addrtype') in ('ipv4','ipv6') and a.get('addr')), 'Unknown host')
            for p in node.findall('./ports/port'):
                state = p.find('state'); service = p.find('service')
                if state is None: continue
                meta = service.attrib if service is not None else {}
                add(record(host, p.get('portid',''), p.get('protocol','unknown'), state.get('state','unknown'),meta.get('name','unknown'),' '.join(meta.get(k,'') for k in ('product','version','extrainfo')).strip()))
    else:
        host = 'Unspecified host'
        for line in data.decode('utf-8-sig',errors='replace').splitlines():
            h = HOST.match(line)
            if h:
                label = h.group(1)
                host = label.rsplit(' (',1)[-1][:-1] if ' (' in label and label.endswith(')') else label
                continue
            match = PORT.match(line)
            if match:
                port, proto, state, service, version = match.groups()
                add(record(host,port,proto,state,service,(version or '').strip()))
    if not rows: raise ValueError('No individual port rows found. Summary-only reports are not supported.')
    return rows

def parse_scan_file(path):
    path = Path(path)
    with path.open('rb') as f: return parse_bytes(f.read(MAX_BYTES+1), path.name)

def compare_records(before, after):
    def index(rows):
        return {(r['host'],r['protocol'],r['port']):r for r in rows}
    old,new = index(before),index(after)
    changes=[]
    for key in sorted(old.keys() | new.keys()):
        a,b=old.get(key),new.get(key)
        def desc(r):
            return ' | '.join(r[k] for k in ('state','service','version') if r[k]) if r else 'Not listed'
        if a is None: kind='Added to report'
        elif b is None: kind='Removed from report'
        elif any(a[k]!=b[k] for k in ('state','service','version')): kind='Changed'
        else: continue
        changes.append({'host':key[0],'protocol':key[1],'port':key[2],'change':kind,'before':desc(a),'after':desc(b)})
    return changes
