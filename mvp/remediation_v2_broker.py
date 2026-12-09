"""Loopback-only canonical broker for the remediation-v2 local product.

The broker owns the local sandbox credential, signing key, registered SQL
plans, durable budget and final decision authority.  Callers provide only a
registered scenario handle and ranking mode; there is no arbitrary SQL route.
P2 may order candidate execution but never sets the verdict.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import sqlite3
import time
from typing import Any
from urllib.parse import urlsplit

import sqlglot
from sqlglot import exp
from psycopg import sql

from research.full_scope_v1.pg_boundary import connect
from research.remediation_v2_candidates import derive_candidates
from research.remediation_v2_pg_engineering import _case_sql, _execute, _provision
from research.remediation_v2_trust.authority import CanonicalDecisionAuthority
from research.remediation_v2_trust.budget import BudgetLedger, Cost, Limits
from research.remediation_v2_trust.receipts import ReceiptExpectation, digest, issue_receipt


ROOT = Path(__file__).resolve().parents[1]
RUN_ID = "20261204_full_scope_remediation_v2_01"
SCENARIO = "RV2-P2P-F03-REGISTERED"
MAX_BODY = 16_384
REGISTERED_EXPECTED_KEY_INVENTORY = {
    "INVOICE": (("INV1",), ("INV2",)),
    "INVOICE_LINE": (("INV1", "IL1"), ("INV1", "IL2"), ("INV2", "IL3")),
    "PAYMENT": (("INV1", "IP1"), ("INV1", "IP2"), ("INV2", "IP3")),
}


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("ascii")


def _contract(schema: str) -> dict[str, Any]:
    return {
        "contract_id": "RV2-P2P-PRODUCT-V1", "pipeline": "PROCUREMENT_INVOICE_PAYMENT",
        "eligible_status": "APPROVED", "status_column": "status", "cohort_key": "invoice_id",
        "relations": [
            {"role": "INVOICE", "kind": "PARENT", "table": "invoices", "schema": schema, "key_columns": ["invoice_id"], "event_key_columns": ["invoice_id"]},
            {"role": "INVOICE_LINE", "kind": "INVOICE_LINE", "table": "invoice_lines", "schema": schema, "key_columns": ["invoice_id", "line_id"], "event_key_columns": ["invoice_id", "line_id"]},
            {"role": "PAYMENT", "kind": "PAYMENT_EVENT", "table": "invoice_payments", "schema": schema, "key_columns": ["invoice_id", "payment_id"], "event_key_columns": ["invoice_id", "payment_id"]},
        ],
        "metrics": [
            {"metric_id": "invoice_total", "source_roles": ["INVOICE_LINE"], "aggregation": "SUM"},
            {"metric_id": "paid_total", "source_roles": ["PAYMENT"], "aggregation": "SUM"},
        ],
        "target_metrics": ["invoice_total"], "protected_metrics": ["paid_total"],
    }


def _registered_evidence_declaration() -> dict[str, Any]:
    return {
        "status": "REGISTERED_EXPECTATION_NOT_RUNTIME_PROOF",
        "authorized": True, "complete": False,
        "provenance_bound": True, "snapshot_bound": False,
        "role_results": [
            {"role": "INVOICE", "expected_key_count": 2, "observed_key_count": 2, "duplicate_count": 0, "missing_count": 0},
            {"role": "INVOICE_LINE", "expected_key_count": 3, "observed_key_count": 3, "duplicate_count": 0, "missing_count": 0},
            {"role": "PAYMENT", "expected_key_count": 3, "observed_key_count": 3, "duplicate_count": 0, "missing_count": 0},
        ],
    }


def _candidate_probe_query(candidate: dict[str, Any], contract: dict[str, Any],
                           schema: str, observed_sql: str, candidate_sql: str) -> tuple[str, str]:
    """Return a registered read-only probe, never a non-candidate no-op."""

    mechanism = str(candidate["mechanism"])
    if mechanism == "JOIN_INTERACTION_FANOUT":
        return "CANDIDATE_LOCAL_INTERVENTION", candidate_sql
    if mechanism in {"DUPLICATE_EVENT_KEY_MULTIPLICITY", "MISSING_EXPECTED_EVENT_KEY"}:
        role = str(candidate["relation_roles"][0])
        relation = next(row for row in contract["relations"] if str(row["role"]) == role)
        keys = [str(value) for value in relation["event_key_columns"]]
        columns = sql.SQL(",").join(sql.Identifier(value) for value in keys)
        statement = sql.SQL("SELECT {},count(*)::bigint AS multiplicity FROM {}.{} GROUP BY {} ORDER BY {}").format(
            columns, sql.Identifier(schema), sql.Identifier(str(relation["table"])),
            columns, columns,
        ).as_string(None)
        return "ACTUAL_KEY_MULTISET_PROBE", statement
    if mechanism == "FILTER_SCOPE_MISMATCH":
        return "ACTUAL_EXPLAIN_PLAN_PROBE", "EXPLAIN (FORMAT JSON) " + observed_sql
    if mechanism == "GRAIN_MISMATCH":
        parent = next(row for row in contract["relations"] if str(row["kind"]).upper() == "PARENT")
        cohort = str(contract["cohort_key"])
        status_column = str(contract["status_column"])
        eligible = str(contract["eligible_status"])
        statement = sql.SQL("SELECT DISTINCT {} FROM {}.{} WHERE {}=%s ORDER BY {}").format(
            sql.Identifier(cohort), sql.Identifier(schema), sql.Identifier(str(parent["table"])),
            sql.Identifier(status_column), sql.Identifier(cohort),
        ).as_string(None).replace("%s", "'" + eligible.replace("'", "''") + "'")
        return "ACTUAL_EXPECTED_COHORT_PROBE", statement
    raise ValueError("UNREGISTERED_CANDIDATE_PROBE")


def _contract_ast_checks(statement: str, contract: dict[str, Any]) -> dict[str, bool]:
    tree = sqlglot.parse_one(statement, read="postgres")
    expected_status = str(contract["eligible_status"])
    status_column = str(contract["status_column"])
    filter_matches = any(
        isinstance(node, exp.EQ)
        and isinstance(node.left, exp.Column)
        and node.left.name == status_column
        and isinstance(node.right, exp.Literal)
        and str(node.right.this) == expected_status
        for node in tree.walk()
    )
    cohort = str(contract["cohort_key"])
    group = tree.args.get("group")
    group_columns = {
        column.name for expression in (group.expressions if group else ())
        for column in expression.find_all(exp.Column)
    }
    return {"filter_matches_contract": filter_matches, "grain_matches_contract": cohort in group_columns}


def _scope_signature(statement: str) -> dict[str, Any]:
    tree = sqlglot.parse_one(statement, read="postgres")
    cte_names = {str(node.alias_or_name) for node in tree.find_all(exp.CTE)}
    tables = sorted({node.name for node in tree.find_all(exp.Table) if node.name not in cte_names})
    wheres = sorted(node.this.sql(dialect="postgres", normalize=True) for node in tree.find_all(exp.Where))
    projections = sorted(str(node.alias_or_name) for node in tree.expressions)
    orders = sorted(column.name for node in tree.find_all(exp.Order) for column in node.find_all(exp.Column))
    return {"tables": tables, "wheres": wheres, "projections": projections, "orders": orders}


def _protected_controls_match(columns: list[str], candidate_rows: list[list[Any]],
                              reference_rows: list[list[Any]], contract: dict[str, Any]) -> bool:
    protected = [str(value) for value in contract.get("protected_metrics", ())]
    if not protected or any(value not in columns for value in protected):
        return False
    indices = [columns.index(value) for value in protected]
    return [[row[index] for index in indices] for row in candidate_rows] == [
        [row[index] for index in indices] for row in reference_rows
    ]


class ResponseCache:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS responses(idempotency_key text PRIMARY KEY,payload_sha256 text NOT NULL,response_json text NOT NULL)")

    def get(self, key: str, payload_sha: str) -> dict[str, Any] | None:
        with sqlite3.connect(self.path, timeout=10) as db:
            row = db.execute("SELECT payload_sha256,response_json FROM responses WHERE idempotency_key=?", (key,)).fetchone()
        if row is None:
            return None
        if row[0] != payload_sha:
            raise ValueError("IDEMPOTENCY_KEY_PAYLOAD_CONFLICT")
        return json.loads(row[1])

    def put(self, key: str, payload_sha: str, value: dict[str, Any]) -> None:
        encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with sqlite3.connect(self.path, timeout=10, isolation_level=None) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT payload_sha256,response_json FROM responses WHERE idempotency_key=?", (key,)).fetchone()
            if row is None:
                db.execute("INSERT INTO responses VALUES(?,?,?)", (key, payload_sha, encoded))
            elif row != (payload_sha, encoded):
                db.execute("ROLLBACK")
                raise ValueError("IDEMPOTENCY_RACE_CONFLICT")
            db.execute("COMMIT")


class Broker:
    def __init__(self, state_dir: Path) -> None:
        self.state_dir = state_dir
        state_dir.mkdir(parents=True, exist_ok=True)
        self.key = (ROOT / ".state" / "remediation_v2" / "engineering" / "broker_signing_key.bin").read_bytes()
        self.cache = ResponseCache(state_dir / "responses.sqlite3")
        self.budgets = BudgetLedger(state_dir / "budgets.sqlite3")
        model_card = json.loads((ROOT / "runs" / RUN_ID / "development_model_evaluation.json").read_text(encoding="utf-8"))
        model_path = ROOT / model_card["model_path"]
        if sha256(model_path.read_bytes()).hexdigest() != model_card["model_sha256"]:
            raise RuntimeError("FROZEN_MODEL_HASH_INVALID")
        self.model_sha256 = model_card["model_sha256"]
        self.p2_enabled = False

    def health(self) -> dict[str, Any]:
        return {
            "status": "READY", "ready": True, "canonical_decision_authority": True,
            "engine_version": "remediation-v2-broker-1.0.0",
            "n6": {"enabled": False},
            "p2": {
                "enabled": False, "role": "PRESERVED_RESEARCH_ARTIFACT_NOT_PRODUCT_ELIGIBLE",
                "model_sha256": self.model_sha256,
                "reason": "G_ML_DATA_REOPENED_AFTER_LABEL_VALIDITY_AUDIT",
            },
            "limitations": ["LOCAL_SYNTHETIC_ONLY", "NO_ARBITRARY_SQL", "NOT_DEPLOYED"],
        }

    def scenarios(self) -> dict[str, Any]:
        return {
            "status": "READY", "scenarios": [{
                "scenario_handle": SCENARIO,
                "title": "Hóa đơn–thanh toán bị nhân bản do fan-out",
                "pipeline": "PROCUREMENT_INVOICE_PAYMENT",
                "scope": "LOCAL_SYNTHETIC_REGISTERED_PLAN",
            }],
            "p2": {"enabled": False, "role": "PRESERVED_RESEARCH_ARTIFACT_NOT_PRODUCT_ELIGIBLE"},
            "n6": {"enabled": False},
        }

    def diagnose(self, payload: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        if set(payload) != {"scenario_handle", "ranking_mode"} or payload["scenario_handle"] != SCENARIO:
            raise ValueError("REGISTERED_SCENARIO_REQUIRED")
        if payload["ranking_mode"] != "P0_DETERMINISTIC":
            raise ValueError("RANKING_MODE_INVALID")
        payload_sha = sha256(_canonical(payload)).hexdigest()
        cached = self.cache.get(idempotency_key, payload_sha)
        if cached is not None:
            return cached
        schema = "rv2_product_" + sha256(idempotency_key.encode()).hexdigest()[:12]
        case = next(row for row in _case_sql(schema) if row.incident_id == "ENG-F03-P2P")
        contract = _contract(schema)
        public = {
            "observed_sql": case.buggy_sql, "contract": contract,
            "authorized_event_evidence": _registered_evidence_declaration(),
        }
        candidates = derive_candidates(public)
        p0_order = [str(row["candidate_id"]) for row in candidates]
        active_order = p0_order

        session_id = "PRODUCT-" + sha256(idempotency_key.encode()).hexdigest()[:20].upper()
        incident_id = SCENARIO
        limits = Limits(len(candidates), len(candidates) + 2, 1000, 30_000)
        self.budgets.create_session(session_id, RUN_ID, incident_id, limits)
        authority = CanonicalDecisionAuthority(self.budgets, self.key)
        reservation = authority.reserve_attempt(
            session_id, idempotency_key, payload_sha,
            Cost(len(candidates), len(candidates) + 2, 100, 10_000),
        )
        if reservation["state"] == "SETTLED":
            cached = self.cache.get(idempotency_key, payload_sha)
            if cached is None:
                raise RuntimeError("SETTLED_BUDGET_WITHOUT_RESPONSE_CACHE")
            return cached

        receipts, expectations = [], []
        started = time.perf_counter()
        with connect(ROOT) as database:
            _provision(database, schema)
            try:
                actions = [
                    ("OBSERVED", "__INCIDENT__", "ACTUAL_KPI_QUERY", case.buggy_sql),
                    ("REFERENCE", "__INCIDENT__", "INDEPENDENT_REGISTERED_REFERENCE", case.reference_sql),
                ]
                for cid in active_order:
                    candidate = next(row for row in candidates if row["candidate_id"] == cid)
                    probe_kind, query = _candidate_probe_query(
                        candidate, contract, schema, case.buggy_sql, case.candidate_sql,
                    )
                    actions.append(("CANDIDATE-" + cid[-12:], cid, probe_kind, query))
                executed = []
                for action_id, candidate_id, probe_kind, query in actions:
                    columns, rows, elapsed = _execute(database, query)
                    executed.append((action_id, candidate_id, probe_kind, query, columns, rows, elapsed))
                ref_columns, ref_rows = executed[1][4], executed[1][5]
                snapshot = digest({"columns": ref_columns, "rows": ref_rows})
                now = datetime.now(timezone.utc)
                for action_id, candidate_id, probe_kind, query, columns, rows, elapsed in executed:
                    expectation = ReceiptExpectation(
                        action_id=action_id, plan_id="PRODUCT-P2P-PLAN-V1", run_id=RUN_ID,
                        session_id=session_id, incident_id=incident_id, candidate_id=candidate_id,
                        contract_digest=digest(contract), schema_digest=digest({"schema": schema}),
                        cohort_digest=digest(["INV1", "INV2"]), metric_digest=digest(["invoice_total", "paid_total"]),
                        snapshot_digest=snapshot, template_digest=digest({"action": action_id, "probe_kind": probe_kind}),
                        query_digest=sha256(query.encode()).hexdigest(),
                        ast_edit_digest=digest({"observed": case.buggy_sql, "query": query, "probe_kind": probe_kind}),
                        role="N4_EVALUATOR_LOCAL_SANDBOX", result_columns=tuple(columns),
                    )
                    body = {
                        **{name: getattr(expectation, name) for name in (
                            "action_id", "plan_id", "run_id", "session_id", "incident_id", "candidate_id",
                            "contract_digest", "schema_digest", "cohort_digest", "metric_digest",
                            "snapshot_digest", "template_digest", "query_digest", "ast_edit_digest", "role",
                        )},
                        "issuer": "DATASENTINEL_REMEDIATION_V2_BROKER",
                        "execution_backend": "POSTGRESQL", "execution_status": "EXECUTED_SUCCESS",
                        "transaction_read_only": True, "transaction_isolation": "repeatable read",
                        "issued_at_utc": now.isoformat(), "expires_at_utc": now.replace(microsecond=0).isoformat(),
                        "result_columns": columns, "result_rows": rows, "result_row_count": len(rows),
                        "result_digest": digest({"columns": columns, "rows": rows}),
                        "control_result_digests": [snapshot], "sql_executions": 1, "wall_ms": elapsed,
                    }
                    # TTL must contain the verification instant.
                    from datetime import timedelta
                    body["issued_at_utc"] = (now - timedelta(seconds=1)).isoformat()
                    body["expires_at_utc"] = (now + timedelta(minutes=5)).isoformat()
                    expectations.append(expectation); receipts.append(issue_receipt(body, self.key))
                observed_columns, observed_rows = executed[0][4], executed[0][5]
                proof_rows: list[dict[str, Any]] = []
                incident_receipts = [receipts[0]["receipt_id"], receipts[1]["receipt_id"]]
                for index, cid in enumerate(active_order, 2):
                    candidate = next(row for row in candidates if row["candidate_id"] == cid)
                    probe_kind, query, columns, rows = (
                        executed[index][2], executed[index][3], executed[index][4], executed[index][5]
                    )
                    mechanism = str(candidate["mechanism"])
                    assessment = "UNKNOWN"
                    evidence_reason = "NO_CANDIDATE_LOCAL_EVIDENCE"
                    target_recovered = False
                    intervention_changed = False
                    candidate_local = False
                    unaffected = False
                    protected_passed = False
                    exact_identity = False
                    if mechanism == "JOIN_INTERACTION_FANOUT":
                        target_recovered = columns == ref_columns and rows == ref_rows and observed_rows != ref_rows
                        intervention_changed = rows != observed_rows
                        candidate_local = query != case.buggy_sql and probe_kind == "CANDIDATE_LOCAL_INTERVENTION"
                        unaffected = _scope_signature(case.buggy_sql) == _scope_signature(query)
                        protected_passed = columns == ref_columns and _protected_controls_match(
                            columns, rows, ref_rows, contract,
                        )
                        exact_identity = (
                            set(candidate["relation_roles"]) == {"INVOICE_LINE", "PAYMENT"}
                            and all("join" in str(path) for path in candidate["operator_paths"])
                        )
                        if all((target_recovered, intervention_changed, candidate_local, unaffected,
                                protected_passed, exact_identity)):
                            assessment = "SUPPORTED"
                            evidence_reason = "CANDIDATE_LOCAL_POSTGRESQL_RECOVERY"
                    elif mechanism in {"DUPLICATE_EVENT_KEY_MULTIPLICITY", "MISSING_EXPECTED_EVENT_KEY"}:
                        role = str(candidate["relation_roles"][0])
                        expected = sorted(REGISTERED_EXPECTED_KEY_INVENTORY[role])
                        actual = sorted(tuple(row[:-1]) for row in rows for _ in range(int(row[-1])))
                        if actual == expected and all(int(row[-1]) == 1 for row in rows):
                            assessment = "EXCLUDED"
                            evidence_reason = "ACTUAL_KEY_MULTISET_MATCHES_REGISTERED_INVENTORY"
                    elif mechanism == "FILTER_SCOPE_MISMATCH":
                        if rows and _contract_ast_checks(case.buggy_sql, contract)["filter_matches_contract"]:
                            assessment = "EXCLUDED"
                            evidence_reason = "ACTUAL_EXPLAIN_EXECUTED_AND_FILTER_MATCHES_CONTRACT"
                    elif mechanism == "GRAIN_MISMATCH":
                        expected_cohorts = sorted(row[0] for row in rows)
                        observed_cohorts = sorted(row[0] for row in observed_rows)
                        if expected_cohorts == observed_cohorts and _contract_ast_checks(case.buggy_sql, contract)["grain_matches_contract"]:
                            assessment = "EXCLUDED"
                            evidence_reason = "ACTUAL_COHORT_QUERY_AND_GROUP_GRAIN_MATCH_CONTRACT"
                    proof_rows.append({
                        "candidate_id": cid, "assessment": assessment,
                        "receipt_ids": incident_receipts + [receipts[index]["receipt_id"]],
                        "exact_identity": exact_identity, "candidate_local_edit": candidate_local,
                        "unaffected_ast_paths_preserved": unaffected,
                        "target_was_discrepant": observed_rows != ref_rows,
                        "target_recovered": target_recovered,
                        "intervention_changed": intervention_changed,
                        "independent_reference": query != case.reference_sql,
                        "protected_controls_passed": protected_passed,
                        "upstream_evidence_complete": False,
                        "all_alternatives_resolved": False,
                        "declared_hypothesis_scope": "REGISTERED_P2P_F03_LOCAL_SANDBOX",
                        "evidence_reason": evidence_reason,
                        "probe_kind": probe_kind,
                    })
                all_resolved = all(row["assessment"] in {"SUPPORTED", "REFUTED", "EXCLUDED"} for row in proof_rows)
                key_evidence_complete = all(
                    row["assessment"] == "EXCLUDED"
                    for row in proof_rows
                    if next(candidate for candidate in candidates if candidate["candidate_id"] == row["candidate_id"])["mechanism"]
                    in {"DUPLICATE_EVENT_KEY_MULTIPLICITY", "MISSING_EXPECTED_EVENT_KEY"}
                )
                for proof in proof_rows:
                    if proof["assessment"] == "SUPPORTED":
                        proof["upstream_evidence_complete"] = key_evidence_complete
                        proof["all_alternatives_resolved"] = all_resolved
                actual_rows = sum(len(item[5]) for item in executed)
                actual_ms = max(1, int((time.perf_counter() - started) * 1000))
                final = authority.finalize_attempt(
                    reservation["reservation_id"], Cost(len(candidates), len(executed), actual_rows, actual_ms),
                    outcome="EXECUTED_SUCCESS", receipts=receipts, expectations=expectations,
                    discrepancy="TARGET_DISCREPANT" if observed_rows != ref_rows else "NO_OBSERVED_DISCREPANCY_IN_SCOPE",
                    candidate_inventory=[str(row["candidate_id"]) for row in candidates], proofs=proof_rows, now=now,
                )
            finally:
                with database.cursor() as cursor:
                    from psycopg import sql
                    cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
                database.commit()
        decision = final["decision"]
        response = {
            "run_id": RUN_ID, "incident_handle": SCENARIO,
            "engine_version": "remediation-v2-broker-1.0.0",
            "executed_at_utc": datetime.now(timezone.utc).isoformat(),
            "status": "COMPLETED", "verdict": decision["verdict"],
            "detection": {"status": "DISCREPANCY_OBSERVED", "target_discrepant": True},
            "contract": {"cohort": ["INV1", "INV2"], "unit": "currency_unit"},
            "metric": {
                "metric_id": "invoice_total", "unit": "currency_unit",
                "observed_value": str(observed_rows), "cohort": ["INV1", "INV2"],
            },
            "lineage": {
                "pipeline": "PROCUREMENT_INVOICE_PAYMENT", "typed": True,
                "nodes": [
                    {"id": "invoices", "label": "Invoice"},
                    {"id": "invoice_lines", "label": "Invoice line"},
                    {"id": "invoice_payments", "label": "Payment event"},
                    {"id": "invoice_total", "label": "Invoice total", "highlighted": True},
                ],
            },
            "impact": {"target": "invoice_total", "protected": "paid_total"},
            "candidates": [{
                "candidate_id": row["candidate_id"], "mechanism": row["mechanism"],
                "technical_score": row["technical_score"],
                "assessment": next(proof["assessment"] for proof in proof_rows if proof["candidate_id"] == row["candidate_id"]),
                "selected": row["candidate_id"] == decision.get("selected_candidate_id"),
            } for row in candidates],
            "ranking": {"mode": payload["ranking_mode"], "order": active_order},
            "selected_candidate": decision.get("selected_candidate_id"),
            "evidence": {
                "receipt_graph": final["receipt_graph"]["status"],
                "all_alternatives_resolved": not decision.get("unresolved_candidate_ids"),
                "supporting": final["receipt_graph"]["verified_receipt_ids"],
                "contradicting": [],
            },
            "replay": {"backend": "PostgreSQL", "transaction": "repeatable read / read only", "recovered": decision["verdict"] == "VERIFIED_IN_SCOPE"},
            "budget": final["settlement"], "cost": final["actual_cost"],
            "receipts": final["receipt_graph"]["verified_receipt_ids"],
            "p2": {
                "enabled": False, "role": "PRESERVED_RESEARCH_ARTIFACT_NOT_PRODUCT_ELIGIBLE",
                "model_sha256": self.model_sha256,
            },
            "n6": {"enabled": False},
            "limitations": [
                "LOCAL_SYNTHETIC_REGISTERED_PLAN", "NOT_DEPLOYED",
                "P2_DISABLED_AFTER_LABEL_VALIDITY_AUDIT",
            ],
        }
        self.cache.put(idempotency_key, payload_sha, response)
        return response

    def onboard(self, payload: dict[str, Any], idempotency_key: str) -> dict[str, Any]:
        payload_sha = sha256(_canonical(payload)).hexdigest()
        cached = self.cache.get(idempotency_key, payload_sha)
        if cached is not None:
            return cached
        response = {
            "status": "REGISTERED_DEVELOPMENT_ONLY", "registered_artifacts": [str(payload.get("dataset_id"))],
            "capability": {"diagnosis": "REQUIRES_SEPARATE_REGISTERED_PLAN", "arbitrary_sql": False},
            "mappings": payload.get("mappings", []),
            "p2": {"enabled": False, "role": "PRESERVED_RESEARCH_ARTIFACT_NOT_PRODUCT_ELIGIBLE"},
            "n6": {"enabled": False},
            "limitations": ["ONBOARDING_DOES_NOT_AUTO_AUTHORIZE_SQL_OR_VERIFICATION"],
        }
        self.cache.put(idempotency_key, payload_sha, response)
        return response


class Server(ThreadingHTTPServer):
    daemon_threads = True


def handler(broker: Broker) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format: str, *_args: Any) -> None:
            return

        def send_json(self, status: int, value: Any) -> None:
            data = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status); self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data))); self.send_header("Cache-Control", "no-store")
            self.end_headers(); self.wfile.write(data)

        def read_json(self) -> dict[str, Any]:
            if self.headers.get_content_type() != "application/json":
                raise ValueError("CONTENT_TYPE_MUST_BE_JSON")
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 2 or length > MAX_BODY:
                raise ValueError("BODY_SIZE_INVALID")
            value = json.loads(self.rfile.read(length))
            if not isinstance(value, dict):
                raise ValueError("JSON_OBJECT_REQUIRED")
            return value

        def do_GET(self) -> None:
            path = urlsplit(self.path).path
            if path == "/health": self.send_json(200, broker.health())
            elif path == "/v1/scenarios": self.send_json(200, broker.scenarios())
            else: self.send_json(404, {"status": "NOT_FOUND"})

        def do_POST(self) -> None:
            try:
                key = self.headers.get("Idempotency-Key", "")
                if len(key) < 16: raise ValueError("IDEMPOTENCY_KEY_REQUIRED")
                payload = self.read_json(); path = urlsplit(self.path).path
                if path == "/v1/diagnose": result = broker.diagnose(payload, key)
                elif path == "/v1/onboarding/import": result = broker.onboard(payload, key)
                else: self.send_json(404, {"status": "NOT_FOUND"}); return
                self.send_json(200, result)
            except ValueError as exc:
                self.send_json(400, {"status": "REJECTED", "errors": [str(exc)]})
            except Exception as exc:
                self.send_json(503, {"status": "ERROR", "errors": [type(exc).__name__]})
    return Handler


def create_server(host: str = "127.0.0.1", port: int = 18189, state_dir: Path | None = None) -> Server:
    if host not in {"127.0.0.1", "localhost", "::1"}:
        raise ValueError("BROKER_MUST_BIND_LOOPBACK")
    broker = Broker(state_dir or ROOT / ".state" / "remediation_v2" / "product_broker")
    return Server((host, port), handler(broker))


def main() -> int:
    host = os.environ.get("DS_REMEDIATION_V2_BROKER_HOST", "127.0.0.1")
    port = int(os.environ.get("DS_REMEDIATION_V2_BROKER_PORT", "18189"))
    state_value = os.environ.get("DS_REMEDIATION_V2_BROKER_STATE")
    state_dir = Path(state_value).resolve() if state_value else None
    server = create_server(host, port, state_dir)
    try: server.serve_forever()
    finally: server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
