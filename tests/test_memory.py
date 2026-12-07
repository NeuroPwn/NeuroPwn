import hashlib
import inspect
import json
import os
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from memory.audit_log import AuditLog
from memory import db_manager, lead_board
from memory.db_manager import (
    DatabaseManager,
    MemoryValidationError,
    arguments_hash,
    dispatch_memory_tool,
    query_findings,
)
from memory.lead_board import LeadBoard

ROOT = Path(__file__).resolve().parents[1]
TEMP_ROOT = (
    Path(os.environ.get("NEUROPWN_TEST_TMP", tempfile.gettempdir()))
    / "neuropwn-memory-tests"
)
CONTRACT = json.loads(
    (ROOT / "config/internal_tool_schemas.json").read_text(encoding="utf-8")
)


class MemoryTests(unittest.TestCase):
    def setUp(self):
        TEMP_ROOT.mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(dir=TEMP_ROOT)
        if not Path(self.temp.name).resolve().is_relative_to(TEMP_ROOT.resolve()):
            raise RuntimeError("Test directory escaped the intended workspace")
        self.path = Path(self.temp.name) / "findings.db"
        self.db = DatabaseManager(self.path)
        self.db.initialize()
        self.board = LeadBoard(self.path)
        self.audit = AuditLog(self.path)

    def tearDown(self):
        self.temp.cleanup()

    def execution(self, target="example.test", tool="run_test", **kwargs):
        return self.db.record_execution(
            target, tool, {"target": target}, "Observed test result", **kwargs
        )

    def lead(self, target="example.test", title="Observed test lead"):
        return {
            "target": target,
            "title": title,
            "priority": "medium",
            "suggested_agent": "web_pentest_agent",
        }

    def test_initialize_idempotent_preserves_data(self):
        self.execution()
        before = self.audit.read_events()
        self.db.initialize()
        self.assertTrue(self.db.query_findings_db("example.test")["already_executed"])
        self.assertEqual(before, self.audit.read_events())

    def test_foreign_database_is_refused_without_changes(self):
        foreign = Path(self.temp.name) / "knowledge.sqlite"
        conn = sqlite3.connect(foreign)
        try:
            conn.execute("CREATE TABLE knowledge(content TEXT)")
            conn.execute("INSERT INTO knowledge VALUES ('retain')")
            conn.commit()
        finally:
            conn.close()
        digest = hashlib.sha256(foreign.read_bytes()).digest()
        with self.assertRaises(MemoryValidationError):
            DatabaseManager(foreign).initialize()
        self.assertEqual(digest, hashlib.sha256(foreign.read_bytes()).digest())
        self.assertEqual(
            "error", DatabaseManager(foreign).query_findings_db("x")["status"]
        )

    def test_missing_read_does_not_create_database_or_directory(self):
        path = Path(self.temp.name) / "absent" / "findings.db"
        out = DatabaseManager(path).query_findings_db("x")
        self.assertEqual("error", out["status"])
        self.assertFalse(path.parent.exists())

    def test_arguments_hash_is_canonical_and_not_raw_storage(self):
        self.assertEqual(
            arguments_hash({"b": 2, "a": 1}), arguments_hash({"a": 1, "b": 2})
        )
        self.db.record_execution(
            "x", "t", {"api_key": "synthetic-sensitive-value"}, "result"
        )
        self.assertNotIn(b"synthetic-sensitive-value", self.path.read_bytes())
        with self.assertRaises(MemoryValidationError):
            arguments_hash({"x": float("nan")})

    def test_no_findings_execution_is_still_already_executed(self):
        self.execution()
        out = self.db.query_findings_db("example.test", tool_name="run_test")
        self.assertEqual("success", out["status"])
        self.assertTrue(out["already_executed"])
        self.assertIsNone(out["records"][0]["finding_id"])
        self.assertIsNone(out["records"][0]["verdict"])

    def test_orchestrator_query_empty_finding_ids_match_fallback(self):
        first = self.execution(tool="first")
        second = self.execution(tool="second")
        self.db.record_finding(first, finding_id="fa")
        self.db.record_finding(second, finding_id="fb")

        previous_path = db_manager._CONFIGURED_DB_PATH
        self.addCleanup(setattr, db_manager, "_CONFIGURED_DB_PATH", previous_path)
        db_manager.init_db(self.path)

        unfiltered = query_findings("example.test")
        empty_list = query_findings("example.test", finding_ids=[])
        empty_tuple = query_findings("example.test", finding_ids=())
        self.assertEqual("success", empty_list["status"])
        self.assertEqual(unfiltered["records"], empty_list["records"])
        self.assertEqual(unfiltered["records"], empty_tuple["records"])
        self.assertEqual(
            ["fa"],
            [record["finding_id"] for record in query_findings(
                "example.test", finding_ids=["fa"]
            )["records"]],
        )
        self.assertEqual(
            ["fb"],
            [record["finding_id"] for record in query_findings(
                "example.test", finding_ids=("fb",)
            )["records"]],
        )

    def test_nonexecuted_statuses_never_become_scan_history(self):
        for status in ("approval_required", "denied", "busy", "invalid_input", "error"):
            with self.subTest(status=status):
                with self.assertRaises(MemoryValidationError):
                    self.execution(tool_status=status)
        self.assertEqual([], self.db.query_findings_db("example.test")["records"])

    def test_ran_failure_retains_attempt_history(self):
        self.execution(tool_status="timeout")
        self.assertTrue(self.db.query_findings_db("example.test")["already_executed"])

    def test_execution_id_replay_is_idempotent_but_conflict_fails(self):
        self.execution(execution_id="execution-1")
        self.execution(execution_id="execution-1")
        self.assertEqual(1, len(self.db.query_findings_db("example.test")["records"]))
        with self.assertRaises(MemoryValidationError):
            self.db.record_execution(
                "example.test", "run_test", {}, "changed", execution_id="execution-1"
            )

    def test_target_tool_since_and_id_filters_do_not_cross_scope(self):
        first = self.execution("alpha", "a", executed_at="2026-12-05T10:00:00Z")
        second = self.execution("beta", "b", executed_at="2026-12-05T10:00:00Z")
        self.db.record_finding(first, finding_id="fa")
        self.db.record_finding(second, finding_id="fb")
        self.assertEqual(
            [], self.db.query_findings_db("alpha", finding_ids=["fb"])["records"]
        )
        self.assertFalse(
            self.db.query_findings_db("alpha", tool_name="b")["already_executed"]
        )
        self.assertFalse(
            self.db.query_findings_db("alpha", since="2026-12-05T13:00:01+03:00")[
                "already_executed"
            ]
        )
        self.assertEqual(
            "fa",
            self.db.query_findings_db("alpha", since="2026-12-05T13:00:00+03:00")[
                "records"
            ][0]["finding_id"],
        )

    def test_sql_input_is_data_and_read_tool_does_not_write(self):
        self.execution()
        before = hashlib.sha256(self.path.read_bytes()).digest()
        out = self.db.query_findings_db("x' OR 1=1 --")
        self.assertEqual([], out["records"])
        self.db.query_findings_db("example.test")
        self.assertEqual(before, hashlib.sha256(self.path.read_bytes()).digest())
        with self.db.connection() as conn:
            with self.assertRaises(sqlite3.OperationalError):
                conn.execute("DELETE FROM leads")

    def test_finding_unknowns_and_paths_are_preserved(self):
        action = self.execution()
        self.db.record_finding(
            action, finding_id="f1", poc_bundle_path="bundles/provided-only"
        )
        record = self.db.query_findings_db("example.test")["records"][0]
        self.assertIsNone(record["cve_rag_data"])
        self.assertIsNone(record["verdict"])
        self.assertEqual("bundles/provided-only", record["poc_bundle_path"])

    def test_explicit_annotations_do_not_infer_year_or_replace_evidence(self):
        action = self.execution()
        self.db.record_finding(action, finding_id="f1")
        self.db.annotate_finding(
            "f1",
            verdict="UNPROVEN",
            cve_rag_data={"cve_id": "CVE-2021-41773", "cvss": None},
            remediation="Recorded recommendation",
        )
        out = self.db.query_findings_db("example.test")
        self.assertEqual("UNPROVEN", out["records"][0]["verdict"])
        self.assertIsNone(out["records"][0]["cve_rag_data"]["cvss"])
        with self.db.connection() as conn:
            self.assertIsNone(
                conn.execute("SELECT cve_year FROM findings").fetchone()[0]
            )
        self.db.record_finding(action, finding_id="f1")
        self.assertEqual(
            "UNPROVEN",
            self.db.query_findings_db("example.test")["records"][0]["verdict"],
        )
        self.assertTrue(
            any(e["action"] == "finding.annotated" for e in self.audit.read_events())
        )

    def test_findings_require_real_execution_and_valid_verdict(self):
        with self.assertRaises(MemoryValidationError):
            self.db.record_finding("missing")
        action = self.execution()
        with self.assertRaises(MemoryValidationError):
            self.db.record_finding(action, verdict="confirmed")
        with self.assertRaises(MemoryValidationError):
            self.db.record_finding(action, cve_year=True)

    def test_audit_and_execution_rows_are_immutable(self):
        action = self.execution()
        for statement in (
            "UPDATE audit_log SET actor='changed'",
            "DELETE FROM audit_log",
            "UPDATE executed_actions SET result_summary='changed'",
            "DELETE FROM executed_actions",
        ):
            with self.db.connection(write=True) as conn:
                with self.assertRaises(sqlite3.IntegrityError):
                    conn.execute(statement)
        self.assertEqual(
            action, self.audit.read_events()[-1]["details"]["execution_id"]
        )

    def test_nested_audit_secrets_are_redacted(self):
        self.audit.append(
            "test.event",
            {
                "headers": {
                    "Authorization": "Bearer synthetic-token",
                    "Cookie": "sid=synthetic-cookie",
                },
                "password": "synthetic-password",
                "nested": [
                    {
                        "url": "https://testuser:testpass@example.test/x?token=synthetic-query"
                    }
                ],
                "message": "Bearer synthetic-inline password=synthetic-password",
            },
        )
        encoded = json.dumps(self.audit.read_events()[-1])
        for secret in (
            "synthetic-token",
            "synthetic-cookie",
            "synthetic-password",
            "testuser",
            "testpass",
            "synthetic-query",
            "synthetic-inline",
        ):
            self.assertNotIn(secret, encoded)

    def test_cookie_header_prose_redacts_entire_header(self):
        self.audit.append(
            "test.event",
            {"message": "Cookie: a=first-secret; b=second-secret\nsafe detail"},
        )
        event = json.dumps(self.audit.read_events()[-1])
        self.assertNotIn("first-secret", event)
        self.assertNotIn("second-secret", event)
        self.assertIn("safe detail", event)

    def test_audit_failure_rolls_back_business_write(self):
        original = self.db._audit
        self.db._audit = lambda *args, **kwargs: (_ for _ in ()).throw(
            RuntimeError("synthetic audit failure")
        )
        with self.assertRaises(RuntimeError):
            self.execution()
        self.db._audit = original
        self.assertEqual([], self.db.query_findings_db("example.test")["records"])

    def test_leads_created_open_from_final_answer_and_deduplicated(self):
        ids = self.board.ingest_agent_response(
            {"agent": "recon_agent", "leads": [self.lead()]}
        )
        duplicates = self.board.ingest_leads("web_pentest_agent", [self.lead()])
        self.assertEqual(ids, duplicates)
        lead = self.board.get_leads("example.test")["leads"][0]
        self.assertEqual("open", lead["status"])
        self.assertEqual("recon_agent", lead["source_agent"])
        self.assertEqual(
            [], self.board.ingest_agent_response({"agent": "vuln_scanner_agent"})
        )

    def test_lead_batch_validates_before_partial_writes(self):
        with self.assertRaises(MemoryValidationError):
            self.board.ingest_leads("recon_agent", [self.lead(), {"title": "bad"}])
        self.assertEqual([], self.board.get_leads("example.test")["leads"])

    def test_terminal_status_cannot_reopen_and_killed_needs_reason(self):
        lead_id = self.board.ingest_leads("recon_agent", [self.lead()])[0]
        self.assertEqual(
            "error", self.board.update_lead_status(lead_id, "killed")["status"]
        )
        self.assertEqual(
            "success", self.board.update_lead_status(lead_id, "investigating")["status"]
        )
        self.assertEqual(
            "success",
            self.board.update_lead_status(
                lead_id, "killed", "Refuted by recorded evidence"
            )["status"],
        )
        before = self.audit.read_events()
        self.assertEqual(
            "success",
            self.board.update_lead_status(
                lead_id, "killed", "Refuted by recorded evidence"
            )["status"],
        )
        self.assertEqual(before, self.audit.read_events())
        for status in ("open", "investigating", "reported", "verified", "rejected"):
            self.assertEqual(
                "error", self.board.update_lead_status(lead_id, status)["status"]
            )

    def test_lead_forward_bridge_transitions_match_orchestrator_contract(self):
        from core.orchestrator import LeadBoardBridge, MemoryBridge

        previous_path = db_manager._CONFIGURED_DB_PATH
        self.addCleanup(setattr, db_manager, "_CONFIGURED_DB_PATH", previous_path)
        memory_bridge = MemoryBridge(self.path)
        lead_bridge = LeadBoardBridge(self.path)
        self.assertIs(memory_bridge._impl, db_manager)
        self.assertIs(lead_bridge._impl, lead_board)

        reported_id = lead_bridge.add_lead(
            "example.test", "recon_agent", "Forward report flow"
        )
        self.assertEqual(
            "success", lead_bridge.update_lead_status(reported_id, "investigating")["status"]
        )
        self.assertEqual(
            "success", lead_bridge.update_lead_status(reported_id, "reported")["status"]
        )
        self.assertEqual(
            "error", lead_bridge.update_lead_status(reported_id, "investigating")["status"]
        )

        killed_id = lead_bridge.add_lead(
            "example.test", "web_pentest_agent", "Forward kill flow"
        )
        self.assertEqual(
            "error", lead_bridge.update_lead_status(killed_id, "killed")["status"]
        )
        self.assertEqual(
            "success",
            lead_bridge.update_lead_status(
                killed_id, "killed", "Refuted by recorded evidence"
            )["status"],
        )

    def test_lead_filter_and_contract_projection(self):
        ids = self.board.ingest_leads(
            "recon_agent", [self.lead(title="one"), self.lead(title="two")]
        )
        self.board.update_lead_status(ids[0], "reported")
        out = self.board.get_leads("example.test", "reported")
        expected = set(
            CONTRACT["tools"]["get_leads"]["response"]["properties"]["leads"][0]
        )
        self.assertEqual(expected, set(out["leads"][0]))
        self.assertEqual([ids[0]], [r["lead_id"] for r in out["leads"]])
        self.assertEqual(
            1, len(self.board.get_leads("example.test", max_results=1)["leads"])
        )

    def test_invalid_json_types_produce_tool_errors(self):
        for value in ([], {}, True, 4):
            with self.subTest(value=value):
                self.assertEqual("error", self.board.get_leads("x", value)["status"])
                self.assertEqual(
                    "error", self.board.update_lead_status("x", value)["status"]
                )
        out = dispatch_memory_tool(
            {"tool": [], "arguments": {}}, caller_agent="operator", db_path=self.path
        )
        self.assertEqual("error", out["status"])

    def test_invalid_unicode_is_rejected_before_storage(self):
        malformed = "\ud800"
        result = self.db.query_findings_db(malformed)
        self.assertEqual(["invalid_target"], result["errors"])
        with self.assertRaises(MemoryValidationError):
            self.db.record_execution("x", "test", {}, malformed)
        with self.assertRaises(MemoryValidationError):
            arguments_hash({"value": malformed})
        lead_result = self.board.update_lead_status(malformed, "investigating")
        self.assertEqual("", lead_result["lead_id"])
        self.assertEqual(["invalid_lead_id"], lead_result["errors"])
        self.assertEqual([], self.db.query_findings_db("x")["records"])

    def test_timestamp_utc_overflow_is_a_validation_error(self):
        result = self.db.query_findings_db("x", since="9999-12-31T23:59:59-23:59")
        self.assertEqual(["invalid_timestamp"], result["errors"])

    def test_status_audit_retains_trusted_caller_identity(self):
        lead_id = self.board.ingest_leads("recon_agent", [self.lead()])[0]
        result = dispatch_memory_tool(
            {
                "tool": "update_lead_status",
                "arguments": {"lead_id": lead_id, "new_status": "reported"},
            },
            caller_agent="verifier_agent",
            db_path=self.path,
        )
        self.assertEqual("success", result["status"])
        self.assertEqual("verifier_agent", self.audit.read_events()[-1]["actor"])

    def test_callable_arguments_match_pinned_contract(self):
        from memory.db_manager import query_findings_db
        from memory.lead_board import get_leads, update_lead_status

        for function in (query_findings_db, get_leads, update_lead_status):
            specification = CONTRACT["tools"][function.__name__]["request"]
            parameters = inspect.signature(function).parameters
            public = {
                name: parameter
                for name, parameter in parameters.items()
                if name not in {"db_path", "actor"}
            }
            required = {
                name
                for name, parameter in public.items()
                if parameter.default is inspect.Parameter.empty
            }
            self.assertEqual(set(specification["properties"]), set(public))
            self.assertEqual(set(specification["required"]), required)

    def test_internal_tool_roles_match_latest_contract(self):
        calls = {
            "query_findings_db": {"target": "x"},
            "get_leads": {"target": "x"},
            "update_lead_status": {"lead_id": "missing", "new_status": "investigating"},
        }
        for tool, args in calls.items():
            allowed = CONTRACT["tools"][tool]["callable_by"]
            for agent in (
                "operator",
                "recon_agent",
                "vuln_scanner_agent",
                "web_pentest_agent",
                "api_security_agent",
                "cve_rag_agent",
                "verifier_agent",
                "report_agent",
            ):
                result = dispatch_memory_tool(
                    {"tool": tool, "arguments": args},
                    caller_agent=agent,
                    db_path=self.path,
                )
                self.assertEqual(
                    agent not in allowed, "memory_tool_not_allowed" in result["errors"]
                )

    def test_query_contract_rows_and_unsupported_argument(self):
        self.execution()
        out = self.db.query_findings_db("example.test")
        expected = set(
            CONTRACT["tools"]["query_findings_db"]["response"]["properties"]["records"][
                0
            ]
        )
        self.assertEqual(expected, set(out["records"][0]))
        self.assertEqual(
            "error",
            dispatch_memory_tool(
                {
                    "tool": "query_findings_db",
                    "arguments": {"target": "x", "sql": "SELECT * FROM findings"},
                },
                caller_agent="operator",
                db_path=self.path,
            )["status"],
        )

    def test_concurrent_writers_and_duplicate_lead_ingestion(self):
        def write(index):
            self.db.record_execution(
                "concurrent",
                "test",
                {"n": index},
                "result",
                execution_id=f"execution-{index}",
            )
            return self.board.ingest_leads("recon_agent", [self.lead("concurrent")])[0]

        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(write, range(12)))
        self.assertEqual(1, len(set(ids)))
        self.assertEqual(12, len(self.db.query_findings_db("concurrent")["records"]))
        self.assertEqual(1, len(self.board.get_leads("concurrent")["leads"]))

    def test_reopen_in_new_manager_preserves_state(self):
        action = self.execution()
        self.db.record_finding(action, finding_id="retained")
        lead_id = self.board.ingest_leads("recon_agent", [self.lead()])[0]
        self.board.update_lead_status(lead_id, "reported")
        self.assertEqual(
            "retained",
            DatabaseManager(self.path).query_findings_db("example.test")["records"][0][
                "finding_id"
            ],
        )
        self.assertEqual(
            "reported",
            LeadBoard(self.path).get_leads("example.test")["leads"][0]["status"],
        )

    def test_lead_bridge_max_results_above_1000_matches_fallback(self):
        from core.orchestrator import LeadBoardBridge, MemoryBridge

        previous_path = db_manager._CONFIGURED_DB_PATH
        self.addCleanup(setattr, db_manager, "_CONFIGURED_DB_PATH", previous_path)
        memory_bridge = MemoryBridge(self.path)
        lead_bridge = LeadBoardBridge(self.path)
        self.assertIs(memory_bridge._impl, db_manager)
        self.assertIs(lead_bridge._impl, lead_board)

        with self.board.db.connection(write=True) as conn:
            for index in range(1001):
                self.board._insert_lead_row(
                    conn,
                    target="many.example",
                    source_agent="recon_agent",
                    summary=f"Lead {index:04d}",
                    priority="medium",
                    suggested_agent=None,
                )

        result = lead_bridge.get_leads("many.example", max_results=1001)
        self.assertEqual("success", result["status"])
        self.assertEqual(1001, len(result["leads"]))

    def test_orchestrator_bridges_persist_to_sqlite(self):
        from core.orchestrator import LeadBoardBridge, MemoryBridge
        from memory import db_manager, lead_board

        previous_db = db_manager._CONFIGURED_DB_PATH
        self.addCleanup(
            setattr, db_manager, "_CONFIGURED_DB_PATH", previous_db
        )
        bridge_path = Path(self.temp.name) / "orchestrator_bridge.db"
        memory_bridge = MemoryBridge(bridge_path)
        lead_bridge = LeadBoardBridge(bridge_path)
        self.assertIs(memory_bridge._impl, db_manager)
        self.assertIs(lead_bridge._impl, lead_board)

        memory_bridge.record_execution("example.test", "run_httpx", "")
        memory_bridge.record_execution(
            "example.test",
            "run_nuclei",
            "Matched template",
            finding_id="FIND-1",
            verdict="UNPROVEN",
            cve_rag_data={"cve_id": "CVE-2021-41773"},
            poc_bundle_path="bundles/poc-1",
        )
        found = memory_bridge.query_findings(
            "example.test", finding_ids=("FIND-1",)
        )
        self.assertEqual("success", found["status"])
        self.assertTrue(found["already_executed"])
        self.assertEqual(1, len(found["records"]))
        self.assertEqual("UNPROVEN", found["records"][0]["verdict"])
        self.assertEqual("bundles/poc-1", found["records"][0]["poc_bundle_path"])

        first_lead = lead_bridge.add_lead(
            "example.test", "operator", "Investigate exposed endpoint"
        )
        duplicate_lead = lead_bridge.add_lead(
            "example.test", "recon_agent", "Investigate exposed endpoint"
        )
        self.assertEqual(first_lead, duplicate_lead)
        leads_out = lead_bridge.get_leads("example.test")
        self.assertEqual("success", leads_out["status"])
        self.assertEqual(1, len(leads_out["leads"]))
        self.assertEqual(first_lead, leads_out["leads"][0]["lead_id"])
        self.assertEqual(
            "success",
            lead_bridge.update_lead_status(first_lead, "investigating")["status"],
        )
        reopened = LeadBoard(bridge_path).get_leads("example.test", "investigating")
        self.assertEqual(1, len(reopened["leads"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
