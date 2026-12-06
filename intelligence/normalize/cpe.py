"""Bounded CPE 2.3 formatted/URI binding parser; naming is not matching."""
from __future__ import annotations
from dataclasses import dataclass
import re

ATTRIBUTES=('part','vendor','product','version','update','edition','language','sw_edition','target_sw','target_hw','other')

@dataclass(frozen=True)
class Component:
    kind: str
    value: str | None
    formatted: str

    @property
    def literal(self) -> str | None:
        return self.value if self.kind=='literal' else None

@dataclass(frozen=True)
class CPEName:
    components: tuple[Component,...]
    raw: str
    binding: str

    def __getitem__(self,name: str) -> Component:
        return self.components[ATTRIBUTES.index(name)]

    def formatted_string(self) -> str:
        return 'cpe:2.3:'+':'.join(c.formatted for c in self.components)

def _split(value: str) -> list[str]:
    parts=[];current=[];escaped=False
    for char in value:
        if escaped:
            current.extend(('\\',char));escaped=False
        elif char=='\\':escaped=True
        elif char==':':parts.append(''.join(current));current=[]
        else:current.append(char)
    if escaped:raise ValueError('CPE trailing escape')
    parts.append(''.join(current));return parts

def _formatted(raw: str) -> Component:
    if raw=='*':return Component('any',None,'*')
    if raw=='-':return Component('na',None,'-')
    if not raw or len(raw)>1024:raise ValueError('CPE empty/oversized component')
    value=[];pattern=False;i=0;grammar=[]
    while i<len(raw):
        char=raw[i]
        if char=='\\':
            i+=1
            if i==len(raw) or not 32<=ord(raw[i])<=126 or raw[i].isalnum():
                raise ValueError('Invalid CPE component escape')
            value.append(raw[i])
            grammar.append('A')
        elif char in '*?':value.append(char);pattern=True;grammar.append(char)
        elif char.isascii() and (char.isalnum() or char in '_.-'):value.append(char);grammar.append('A')
        else:raise ValueError('Unescaped CPE component character')
        i+=1
    if pattern and not re.fullmatch(r'(?:\*|\?+)?A+(?:\*|\?+)?', ''.join(grammar)):
        raise ValueError('Unsupported CPE wildcard position')
    return Component('pattern' if pattern else 'literal',''.join(value),raw)

def _uri(raw: str) -> Component:
    if raw=='':return Component('any',None,'*')
    if raw=='-':return Component('na',None,'-')
    if len(raw)>3072:raise ValueError('CPE URI component limit')
    result=[];i=0;wildcard=False
    while i<len(raw):
        char=raw[i]
        if char=='%':
            if i+2>=len(raw) or not re.fullmatch('[0-9A-Fa-f]{2}',raw[i+1:i+3]):
                raise ValueError('Malformed CPE percent escape')
            code=int(raw[i+1:i+3],16);i+=3
            if code in (1,2):result.append('?' if code==1 else '*');wildcard=True;continue
            char=chr(code)
            if not 32<=code<=126:raise ValueError('Unsupported CPE URI character')
        else:
            if not char.isascii() or not (char.isalnum() or char in '_.-~'):
                raise ValueError('Unencoded CPE URI character')
            i+=1
        result.append(char if char.isalnum() or char in '_.-' else '\\'+char)
    formatted=''.join(result)
    if formatted=='*' and wildcard:
        raise ValueError('Ambiguous standalone CPE URI wildcard')
    if formatted in ('-','*'):formatted='\\'+formatted
    return _formatted(formatted)

def parse_cpe(value: str) -> CPEName:
    if not isinstance(value,str) or len(value)>16384:raise ValueError('CPE string limit')
    if value.startswith('cpe:2.3:'):
        fields=_split(value[8:])
        if len(fields)!=11:raise ValueError('CPE 2.3 requires eleven attributes')
        components=tuple(_formatted(field) for field in fields);binding='formatted'
    elif value.startswith('cpe:/'):
        fields=value[5:].split(':')
        if len(fields)>7:raise ValueError('Too many CPE URI attributes')
        fields+=['']*(7-len(fields));extra=['']*4
        if fields[5].startswith('~'):
            packed=fields[5].split('~')
            if len(packed)!=6:raise ValueError('Invalid packed CPE edition')
            fields[5]=packed[1];extra=packed[2:]
        components=tuple(_uri(field) for field in fields+extra);binding='uri'
    else:raise ValueError('Unsupported CPE binding')
    if components[0].kind!='any' and components[0].literal not in ('a','h','o'):
        raise ValueError('Invalid CPE part')
    language=components[6]
    if language.kind=='literal' and not re.fullmatch('[A-Za-z]{2,3}(?:-[A-Za-z]{2}|-[0-9]{3})?',language.value or ''):
        raise ValueError('Invalid CPE language')
    return CPEName(components,value,binding)
