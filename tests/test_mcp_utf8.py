"""Subprocess regressions with a controlled backend, never a live model/API."""

import json
import locale
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(
    os.environ.get(
        "NEUROPWN_REGRESSION_SOURCE_ROOT", Path(__file__).resolve().parents[1]
    )
)
TEXT = "أمان 日本語 ≤ 2.0"
QUERY = "معلومات عن CVE-2021-41773"
CALL = {
    "tool": "cve_rag_search",
    "arguments": {"technology": "CVE-2021-41773", "query": QUERY},
}
HARNESS = r"""
import json,runpy,sys
root,module,kind,arguments=sys.argv[1:]
sys.path.insert(0,root)
print(json.dumps({'initial_stdin':sys.stdin.encoding,'initial_stdout':sys.stdout.encoding}),file=sys.stderr)
from memory.rag import remote_client
from memory.rag.contracts import validate_tool_call
def controlled(call,db_path=None):
    args=validate_tool_call(call)['arguments']
    row={'cve_id':'CVE-2021-41773','title':'controlled fixture','description':'\u0623\u0645\u0627\u0646 \u65e5\u672c\u8a9e \u2264 2.0','version_match':None}
    return {'tool':'cve_rag_search','status':'success','result':{'vulnerabilities':[row],'exploits':[]},'meta':{'query':args['query'],'request_signature':'controlled fixture','result_limit':5,'total_vulnerabilities':1,'total_exploits':0}}
remote_client.execute_tool_call=controlled
sys.argv=[module,*json.loads(arguments)]
if kind=='script':runpy.run_path(root+'/'+module.replace('.','/')+'.py',run_name='__main__')
else:runpy.run_module(module,run_name='__main__')
"""
ENTRIES = [
    ("memory.rag.neuropwn_mcp_adapter", "module"),
    ("memory.rag.server", "module"),
    ("memory.rag.neuropwn_mcp_adapter", "script"),
]


def child(entry, mode, arguments, wire=b""):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="0")
    for key in (
        "PYTHONIOENCODING",
        "PYTHONPATH",
        "RAG_API_KEY",
        "RAG_API_URL",
        "NEUROPWN_RAG_CONFIG",
    ):
        env.pop(key, None)
    result = subprocess.run(
        [
            sys.executable,
            "-I",
            "-B",
            "-X",
            mode,
            "-c",
            HARNESS,
            str(ROOT),
            *entry,
            json.dumps(arguments),
        ],
        input=wire,
        capture_output=True,
        env=env,
        cwd=ROOT,
        timeout=20,
    )
    assert result.returncode == 0, result.stderr.decode("utf-8", errors="replace")
    initial = json.loads(result.stderr.splitlines()[0])
    observed = initial["initial_stdout"].lower().replace("-", "")
    if mode == "utf8=0":
        # With UTF-8 mode off, streams follow the platform locale codec
        # (cp1252 on the Windows dev hosts, UTF-8 on C.UTF-8 Linux hosts).
        expected = locale.getencoding().lower().replace("-", "").replace(":", "")
    else:
        expected = "utf8"
    assert observed == expected
    return result.stdout.decode("utf-8")


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("mode", ["utf8=0", "utf8"])
@pytest.mark.parametrize("escaped", [True, False])
def test_stdio_unicode_semantics(entry, mode, escaped):
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": CALL["tool"], "arguments": CALL["arguments"]},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "not_a_tool"},
        },
        {"jsonrpc": "2.0", "id": 5, "method": "shutdown"},
    ]
    wire = "".join(json.dumps(m, ensure_ascii=escaped) + "\n" for m in messages).encode(
        "utf-8"
    )
    rows = [
        json.loads(line) for line in child(entry, mode, ["--serve"], wire).splitlines()
    ]
    assert [r["id"] for r in rows] == [1, 2, 3, 4, 5]
    assert [t["name"] for t in rows[1]["result"]["tools"]] == ["cve_rag_search"]
    output = json.loads(rows[2]["result"]["content"][0]["text"])
    assert output["meta"]["query"] == QUERY.lower()
    assert output["result"]["vulnerabilities"][0]["description"] == TEXT
    assert rows[2]["result"]["isError"] is False
    assert rows[3]["error"]["code"] == -32602
    assert rows[4]["result"] is None


@pytest.mark.parametrize("entry", ENTRIES)
@pytest.mark.parametrize("mode", ["utf8=0", "utf8"])
def test_call_cli_unicode_output(entry, mode):
    output = json.loads(child(entry, mode, ["--call", json.dumps(CALL)]))
    assert output["meta"]["query"] == QUERY.lower()
    assert output["result"]["vulnerabilities"][0]["description"] == TEXT


@pytest.mark.parametrize("kind", ["module", "script"])
@pytest.mark.parametrize("mode", ["utf8=0", "utf8"])
def test_agent_cli_unicode_output(kind, mode):
    output = json.loads(
        child(
            ("memory.rag.neuropwn_agent_adapter", kind),
            mode,
            ["--target", "CVE-2021-41773", "--llm", "mock"],
        )
    )
    assert output["status"] == "completed"
    assert output["findings"][0]["summary"] == TEXT
    assert output["findings"][0]["version_match"] is None
