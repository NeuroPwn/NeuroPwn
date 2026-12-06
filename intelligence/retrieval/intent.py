"""Bounded discovery intent; candidates never imply applicability or exposure."""
from __future__ import annotations

import re


def discovery_intent(text: str, products: set[str]) -> bool:
    """Discover requested advisories or named-product technical security symptoms."""
    request = bool(re.search(r"\b(?:find|list|discover|identify|show|search)\b", text, re.I))
    if request and re.search(r"\b(?:advisories|security bulletins|vulnerability records)\b", text, re.I):
        return True
    atoms = {w.strip('.').casefold() for w in re.findall(r"[\w@./:+-]+", text)}
    atoms |= {w.replace('-', '_') for w in atoms} | {w.replace('_', '-') for w in atoms}
    words = [w.strip('.').casefold() for w in re.findall(r'[\w@./:+-]+', text)]
    phrases = {' '.join(words[i:i+n]) for n in range(2, 5) for i in range(len(words)-n+1)}
    generic = {"server", "client", "web", "application", "service", "api", "http", "tls", "sql", "code", "memory", "security", "authentication", "session", "buffer", "certificate"}
    named = bool(((atoms - generic) | phrases) & products)
    symptom = bool(re.search(r"\b(?:path[- ]traversal|command[- ]injection|authentication[- ]bypass|information[- ]disclosure|remote[- ]code[- ]execution|malicious[- ]code|unauthenticated[- ]access|backdoor)\b", text, re.I))
    return named and symptom

