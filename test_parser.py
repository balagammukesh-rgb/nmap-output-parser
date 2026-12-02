import unittest
from pathlib import Path
from nmap_parser import parse_bytes, compare_records
from reporting import csv_bytes, json_bytes, pdf_bytes

BASE=Path(__file__).parent
class ParserTests(unittest.TestCase):
    def test_demo(self):
        rows=parse_bytes((BASE/'demo.txt').read_bytes())
        self.assertEqual(len(rows),8)
        self.assertEqual(len({r['host'] for r in rows}),2)
        self.assertEqual(sum(bool(r['risk']) for r in rows),1)
        delta=compare_records(rows,parse_bytes((BASE/'demo_second.txt').read_bytes()))
        self.assertEqual(len(delta),3)
        self.assertTrue(pdf_bytes(rows,'demo.txt').startswith(b'%PDF'))
        self.assertIn(b'host,port',csv_bytes(rows))
        self.assertIn(b'192.0.2.10',json_bytes(rows))
    def test_xml(self):
        data=b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host><address addr="192.0.2.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>'
        self.assertEqual(parse_bytes(data,'demo.xml')[0]['port'],80)
    def test_invalid(self):
        for data in (b'',b'no port rows',b'70000/tcp open demo'):
            with self.assertRaises(ValueError): parse_bytes(data)
    def test_xml_entity(self):
        with self.assertRaises(Exception): parse_bytes(b'<!DOCTYPE nmaprun [<!ENTITY a "test">]><nmaprun>&a;</nmaprun>','bad.xml')
if __name__=='__main__': unittest.main()
