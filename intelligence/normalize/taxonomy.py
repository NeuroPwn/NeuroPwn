"""Parse explicit CWE catalogue relationships without inferring new mappings."""
from __future__ import annotations
from typing import Any
from defusedxml.ElementTree import fromstring
import xml.etree.ElementTree as ET

def parse_catalog(data: bytes) -> tuple[str,dict[str,Any]]:
 if len(data)>64*1024**2:raise ValueError('CWE catalogue size limit')
 root=fromstring(data);namespace=root.tag.partition('}')[0].removeprefix('{')
 if not namespace.startswith('http://cwe.mitre.org/cwe-') or not root.attrib.get('Version'):raise ValueError('Unknown CWE catalogue identity')
 ns={'c':namespace};weaknesses={}
 for w in root.findall('.//c:Weakness',ns):
  edges=[{'nature':r.attrib['Nature'],'target':'CWE-'+r.attrib['CWE_ID'],'view':r.attrib.get('View_ID',''),'source_xml':ET.tostring(r,encoding='unicode')} for r in w.findall('c:Related_Weaknesses/c:Related_Weakness',ns)]
  aliases=[' '.join(t.itertext()).strip() for t in w.findall('c:Alternate_Terms/c:Alternate_Term/c:Term',ns)]
  weaknesses['CWE-'+w.attrib['ID']]={'name':w.attrib['Name'],'relationships':edges,'authoritative_alternate_terms':aliases}
 if not weaknesses or not any(w['relationships'] for w in weaknesses.values()):raise ValueError('Empty CWE catalogue or relationship projection')
 return root.attrib['Version'],weaknesses
