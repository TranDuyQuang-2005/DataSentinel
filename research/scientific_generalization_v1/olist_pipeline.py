"""Local Olist research pipeline with controlled, provenance-bound faults.

Raw source rows remain outside Git and handover packages.  The module derives
five disposable PostgreSQL development incidents from an already acquired and
hash-audited snapshot.  These are real-data-based *injected* incidents, never
naturally occurring business incidents.
"""

from __future__ import annotations

from collections import defaultdict
import csv
from dataclasses import dataclass
from decimal import Decimal, ROUND_HALF_UP
from hashlib import sha256
import json
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

from research.independent_engine_v1.public import digest


ROOT = Path(__file__).resolve().parents[2]
RAW_ROOT = ROOT / "data/raw/olist"
MANIFEST = ROOT / "data/manifests/olist_r1_audit.json"
FAMILIES = ("F01", "F02", "F03", "F04", "F05")


def file_sha256(path: Path) -> str:
    value = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def cents(value: str) -> int:
    return int((Decimal(value) * 100).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


@dataclass(frozen=True)
class OlistCohort:
    orders: tuple[tuple[str, str, str, str], ...]
    customers: tuple[tuple[str, str], ...]
    items: tuple[tuple[str, int, str, str, int, int], ...]
    payments: tuple[tuple[str, int, str, int], ...]
    source_file_hashes: Mapping[str, str]

    @property
    def order_ids(self) -> tuple[str, ...]:
        return tuple(row[0] for row in self.orders)

    def public_profile(self) -> dict[str, Any]:
        state_counts: dict[str, int] = defaultdict(int)
        customer_state = dict(self.customers)
        for _, customer_id, _, _ in self.orders:
            state_counts[customer_state[customer_id]] += 1
        return {
            "claim_status": "MEASURED",
            "classification": "REAL_SOURCE_ROWS_LOCAL_ACADEMIC_CONTROLLED_INJECTION",
            "raw_rows_exported": False,
            "order_count": len(self.orders),
            "customer_count": len(self.customers),
            "item_count": len(self.items),
            "payment_count": len(self.payments),
            "state_count": len(state_counts),
            "orders_per_state": dict(sorted(state_counts.items())),
            "source_file_hashes": dict(sorted(self.source_file_hashes.items())),
            "cohort_commitment": digest({
                "orders": self.orders,
                "customers": self.customers,
                "items": self.items,
                "payments": self.payments,
            }),
        }


def verify_source_snapshot() -> dict[str, Any]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rows = []
    for entry in manifest["files"]:
        path = RAW_ROOT / entry["file_name"]
        actual_hash = file_sha256(path) if path.is_file() else None
        rows.append({
            "file_name": entry["file_name"],
            "exists": path.is_file(),
            "expected_bytes": int(entry["bytes"]),
            "actual_bytes": path.stat().st_size if path.is_file() else None,
            "expected_sha256": entry["sha256"],
            "actual_sha256": actual_hash,
            "matches": bool(
                path.is_file()
                and path.stat().st_size == int(entry["bytes"])
                and actual_hash == entry["sha256"]
            ),
        })
    return {
        "claim_status": "MEASURED",
        "source_id": manifest["source_id"],
        "manifest_sha256": file_sha256(MANIFEST),
        "license_published": manifest["license_published"],
        "permitted_use_assessment": manifest["permitted_use_assessment"],
        "files": rows,
        "all_files_match": all(row["matches"] for row in rows),
        "rights_decision": "LOCAL_ACADEMIC_RESEARCH_ONLY_NO_RAW_OR_DERIVED_REDISTRIBUTION",
    }


def _read_csv(name: str) -> Iterable[dict[str, str]]:
    with (RAW_ROOT / name).open("r", encoding="utf-8-sig", newline="") as handle:
        yield from csv.DictReader(handle)


def load_cohort(limit: int = 120, *, offset: int = 0) -> OlistCohort:
    """Select a deterministic relational cohort without using outcome labels."""

    if limit < 40 or limit > 500:
        raise ValueError("OLIST_COHORT_LIMIT_OUT_OF_RANGE")
    if offset < 0 or offset + limit > 5000:
        raise ValueError("OLIST_COHORT_OFFSET_OUT_OF_RANGE")
    source = verify_source_snapshot()
    if not source["all_files_match"]:
        raise RuntimeError("OLIST_SOURCE_SNAPSHOT_MISMATCH")

    customers_all = {
        row["customer_id"]: row["customer_state"]
        for row in _read_csv("olist_customers_dataset.csv")
    }
    items_by_order: dict[str, list[tuple[str, int, str, str, int, int]]] = defaultdict(list)
    for row in _read_csv("olist_order_items_dataset.csv"):
        items_by_order[row["order_id"]].append((
            row["order_id"], int(row["order_item_id"]), row["product_id"],
            row["seller_id"], cents(row["price"]), cents(row["freight_value"]),
        ))
    payments_by_order: dict[str, list[tuple[str, int, str, int]]] = defaultdict(list)
    for row in _read_csv("olist_order_payments_dataset.csv"):
        payments_by_order[row["order_id"]].append((
            row["order_id"], int(row["payment_sequential"]),
            row["payment_type"], cents(row["payment_value"]),
        ))

    eligible: list[tuple[str, str, str, str]] = []
    for row in _read_csv("olist_orders_dataset.csv"):
        order_id = row["order_id"]
        customer_id = row["customer_id"]
        if order_id not in items_by_order or order_id not in payments_by_order:
            continue
        if customer_id not in customers_all:
            continue
        eligible.append((
            order_id, customer_id, row["order_status"],
            row["order_purchase_timestamp"][:7],
        ))
    # Hash ordering is stable and outcome-blind while avoiding a lexical slice
    # tied to source file order.
    eligible.sort(key=lambda row: sha256(row[0].encode("ascii")).hexdigest())
    chosen = tuple(eligible[offset:offset + limit])
    chosen_ids = {row[0] for row in chosen}
    customer_ids = {row[1] for row in chosen}
    customers = tuple(sorted((key, customers_all[key]) for key in customer_ids))
    items = tuple(sorted(item for key in chosen_ids for item in items_by_order[key]))
    payments = tuple(sorted(item for key in chosen_ids for item in payments_by_order[key]))
    used = {
        name: next(row["actual_sha256"] for row in source["files"] if row["file_name"] == name)
        for name in (
            "olist_customers_dataset.csv", "olist_orders_dataset.csv",
            "olist_order_items_dataset.csv", "olist_order_payments_dataset.csv",
        )
    }
    return OlistCohort(chosen, customers, items, payments, used)


def query_document(cursor: Any, statement: str) -> dict[str, Any]:
    cursor.execute(statement)
    return {
        "columns": [str(item.name) for item in cursor.description or ()],
        "rows": [list(row) for row in cursor.fetchall()],
    }


def contract(
    contract_id: str, pipeline: str, relations: Sequence[Mapping[str, Any]],
    metrics: Sequence[Mapping[str, Any]], *, required_group_by: Sequence[str],
    required_predicates: Sequence[Mapping[str, Any]], protected_metrics: Sequence[str],
) -> dict[str, Any]:
    return {
        "contract_id": contract_id,
        "pipeline": pipeline,
        "relations": list(relations),
        "metrics": list(metrics),
        "required_group_by": list(required_group_by),
        "required_predicates": list(required_predicates),
        "protected_metrics": list(protected_metrics),
        "candidate_scope_complete": True,
        "hypothesis_scope_id": contract_id + ":REGISTERED_F01_F05_SCOPE",
        "cohort_scope": "DETERMINISTIC_120_ORDER_LOCAL_RESEARCH_COHORT",
        "source_semantics": "OLIST_PUBLIC_DATA_CONTROLLED_LOCAL_INJECTION_NOT_NATURAL_INCIDENT",
        "report_mappings": [pipeline + ":KPI", pipeline + ":PROTECTED"],
    }


def relation(
    role: str, table: str, kind: str, key_columns: Sequence[str],
    event_key_columns: Sequence[str] = (), parent_key_columns: Sequence[str] = (),
) -> dict[str, Any]:
    return {
        "role": role, "table": table, "kind": kind,
        "key_columns": list(key_columns),
        "event_key_columns": list(event_key_columns),
        "parent_key_columns": list(parent_key_columns),
    }


def metric(metric_id: str, unit: str, grain: str, role: str, source: str, aggregation: str) -> dict[str, Any]:
    return {
        "metric_id": metric_id, "unit": unit, "grain": grain,
        "source_roles": [role], "sources": [source], "aggregation": aggregation,
    }
