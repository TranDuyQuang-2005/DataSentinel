"""Browser-only configuration-to-RCA acceptance for Final RC Closure.

The script interacts with the normal product forms.  It does not call the
business-configuration endpoint directly and does not inject private contract
fields after the wizard submits the configuration.
"""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
import sys
import time
from typing import Any

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts import datasentinel_monitor as runtime


DOCS = ROOT / "docs/research/final_rc_closure"
OUT = DOCS / "FINAL_BEFORE_AFTER_SCREENSHOTS/after"
RESULT = DOCS / "ACTUAL_CONFIGURATION_WIZARD_BROWSER_RESULTS.json"
SOURCE_NAME = "Nguồn bán hàng xác minh RC"
SOURCE_ID = "SRC-NGUON-BAN-HANG-XAC-MINH-RC"
RULE_NAME = "Đối soát bán hàng và thanh toán RC"
POLICY_NAME = "Đối soát RC mỗi phút"


def digest(path: Path) -> str:
    value = sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def api(page: Any, path: str) -> Any:
    return page.evaluate(
        """async path => {
          const response = await fetch(path, {headers:{'X-DataSentinel-Session': token}});
          const value = await response.json();
          if (!response.ok) throw new Error(value.error || response.status);
          return value;
        }""",
        path,
    )


def screenshot(page: Any, name: str) -> dict[str, Any]:
    path = OUT / name
    page.screenshot(path=str(path), full_page=True)
    return {
        "path": path.relative_to(ROOT).as_posix(),
        "bytes": path.stat().st_size,
        "sha256": digest(path),
    }


def wait_for_job(page: Any, job_id: str, timeout_seconds: float = 45.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        jobs = api(page, "/api/jobs")["jobs"]
        current = next((row for row in jobs if row["job_id"] == job_id), None)
        if current and current["status"] in {
            "SUCCEEDED", "FAILED", "BLOCKED", "CANCELLED", "TIMED_OUT",
        }:
            return current
        page.wait_for_timeout(250)
    raise RuntimeError("BROWSER_JOB_TIMEOUT")


def main() -> int:
    app = runtime.runtime_status(runtime.APP_RUNTIME, "application")
    worker = runtime.runtime_status(runtime.WORKER_RUNTIME, "worker")
    if app["status"] != "RUNNING" or worker["status"] != "RUNNING":
        raise RuntimeError("APPLICATION_AND_WORKER_MUST_BE_RUNNING")
    source_path = Path(json.loads(runtime.phase09a.CONFIG.read_text(encoding="utf-8"))["duckdb_path"])
    if not source_path.is_file():
        raise RuntimeError("AUTHORIZED_DUCKDB_FIXTURE_MISSING")

    OUT.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    http_errors: list[str] = []
    checks: dict[str, bool] = {}
    tasks: dict[str, str] = {}
    screenshots: list[dict[str, Any]] = []
    created: dict[str, str] = {}

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": 1440, "height": 1000}, locale="vi-VN", accept_downloads=True,
        )
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append("PAGE:" + str(error)))
        page.on(
            "console",
            lambda message: errors.append("CONSOLE:" + message.text)
            if message.type == "error" else None,
        )
        page.on("requestfailed", lambda request: errors.append("REQUEST:" + request.url))
        page.on(
            "response",
            lambda response: http_errors.append(
                f"HTTP:{response.status}:{response.url}:{response.text()}:POST={response.request.post_data}"
            ) if response.status >= 400 else None,
        )
        page.goto(app["url"], wait_until="networkidle")

        # 1-2. Register a separately named authorized source and discover the
        # actual catalog through the normal source form.
        page.locator('.nav button[data-page="sources"]').click()
        existing_sources = api(page, "/api/sources")["sources"]
        if not any(row["source_id"] == SOURCE_ID for row in existing_sources):
            form = page.locator("#sourceForm")
            form.locator('[name="source_type"]').select_option("DUCKDB")
            form.locator('[name="display_name"]').fill(SOURCE_NAME)
            form.locator('[name="database_path"]').fill(str(source_path))
            form.locator('[name="allowed_schemas"]').fill("ds_phase06_relational")
            form.locator('[name="allowed_relations"]').fill(
                "ds_phase06_relational.sales, "
                "ds_phase06_relational.sale_lines, "
                "ds_phase06_relational.cash_entries"
            )
            form.get_by_role("button", name="Kiểm tra và thêm nguồn").click()
            page.locator("#sourceMsg.success").wait_for(timeout=15000)
        sources = api(page, "/api/sources")["sources"]
        source = next(row for row in sources if row["source_id"] == SOURCE_ID)
        checks["source_registered_through_browser"] = source["status"] == "ACTIVE"
        checks["actual_catalog_discovered"] = all(
            name in {row["schema"] + "." + row["table"] for row in source["catalog"]["tables"]}
            for name in (
                "ds_phase06_relational.sales",
                "ds_phase06_relational.sale_lines",
                "ds_phase06_relational.cash_entries",
            )
        )
        tasks["register_source"] = "PASS"
        screenshots.append(screenshot(page, "01_source_registered_1440x1000.png"))

        # 3-7. The only configuration input is the visible business wizard.
        page.locator('.nav button[data-page="rules"]').click()
        before_contracts = {row["contract_id"] for row in api(page, "/api/contracts")["contracts"]}
        form = page.locator("#ruleForm")
        form.locator('[name="source_id"]').select_option(SOURCE_ID)
        form.locator('[name="display_name"]').fill(RULE_NAME)
        form.locator('[name="table"]').select_option("ds_phase06_relational.sales")
        form.locator('[name="second_table"]').select_option("ds_phase06_relational.sale_lines")
        form.locator('[name="third_table"]').select_option("ds_phase06_relational.cash_entries")
        form.locator('[name="parent_key"]').select_option("sale_id")
        form.locator('[name="group_column"]').select_option("")
        form.locator('[name="right_key"]').select_option("sale_id")
        form.locator('[name="second_business_key"]').select_option("line_id")
        form.locator('[name="third_right_key"]').select_option("sale_id")
        form.locator('[name="third_business_key"]').select_option("cash_id")
        form.locator('[name="metric_column"]').select_option("u.amount")
        form.locator('[name="protected_metric_column"]').select_option("v.amount")
        form.locator('[name="expected_value"]').fill("250")
        form.locator('[name="expected_protected_value"]').fill("250")
        form.locator('[name="valid_until"]').fill("2099-01-01T00:00")
        form.get_by_role("button", name="Kiểm tra và kích hoạt").click()
        for _ in range(60):
            if not page.locator("#ruleMsg").inner_text().strip().startswith("Đang"):
                break
            page.wait_for_timeout(250)
        else:
            raise RuntimeError("WIZARD_CONFIGURATION_RESPONSE_TIMEOUT")
        if "success" not in (page.locator("#ruleMsg").get_attribute("class") or ""):
            raise RuntimeError(
                "WIZARD_CONFIGURATION_REJECTED:"
                + page.locator("#ruleMsg").inner_text()
                + ":" + "|".join(http_errors[-3:])
            )
        checks["wizard_reports_rca_capability"] = (
            "có thể kiểm tra và điều tra" in page.locator("#ruleMsg").inner_text().lower()
        )
        contracts = api(page, "/api/contracts")["contracts"]
        created_contracts = [
            row for row in contracts
            if row["contract_id"] not in before_contracts and row["source_id"] == SOURCE_ID
        ]
        if len(created_contracts) != 1:
            raise RuntimeError("WIZARD_CONTRACT_IDENTITY_AMBIGUOUS")
        contract = created_contracts[0]
        created["contract_id"] = contract["contract_id"]
        checks["rca_eligibility_derived_not_asserted"] = (
            contract["canonical_contract"]["candidate_scope_complete"] is True
            and contract["allowed_families"] == ["F03"]
            and contract["canonical_contract"]["protected_metrics"] == ["chi_so_bao_toan"]
        )
        tasks["create_rca_configuration"] = "PASS"
        screenshots.append(screenshot(page, "02_rca_configuration_1440x1000.png"))

        references = api(page, "/api/references")["references"]
        reference = next(
            row for row in references
            if row["source_id"] == SOURCE_ID
            and row["contract_id"] == contract["contract_id"]
        )
        created["reference_key"] = reference["reference_key"]

        # 8-9. Activate monitoring in the visible form, then explicitly run
        # detection-only and detection-and-RCA.  The worker executes real SQL.
        page.locator('.nav button[data-page="monitoring"]').click()
        policy_form = page.locator("#policyForm")
        policy_form.locator('[name="policy_id"]').fill(POLICY_NAME)
        policy_form.locator('[name="contract_key"]').select_option(
            SOURCE_ID + "|" + contract["contract_id"] + "|" + contract["version"]
        )
        policy_form.locator('[name="reference_key"]').select_option(reference["reference_key"])
        policy_form.locator('[name="interval_seconds"]').fill("60")
        policy_form.locator('[name="automatic_rca"]').check()
        policy_form.get_by_role("button", name="Kích hoạt").click()
        page.locator("#policyMsg.success").wait_for(timeout=15000)
        policies = api(page, "/api/policies")["policies"]
        policy = next(row for row in policies if row["document"]["policy_id"] == POLICY_NAME)
        created["policy_key"] = policy["policy_key"]
        tasks["create_monitoring_policy"] = "PASS"

        page.locator('.nav button[data-page="manual"]').click()
        manual = page.locator("#manualForm")
        manual.locator('[name="policy_key"]').select_option(policy["policy_key"])
        jobs_before = {row["job_id"] for row in api(page, "/api/jobs")["jobs"]}
        manual.locator('[name="mode"]').select_option("DETECTION_ONLY")
        manual.get_by_role("button", name="Kiểm tra", exact=True).click()
        page.locator("#manualMsg.success").wait_for(timeout=10000)
        detection_job_id = next(
            row["job_id"] for row in api(page, "/api/jobs")["jobs"]
            if row["job_id"] not in jobs_before
        )
        detection_job = wait_for_job(page, detection_job_id)
        detection_result = json.loads(detection_job["result_json"])
        checks["manual_detection_only_enforced"] = (
            detection_job["requested_mode"] == detection_job["effective_mode"] == "DETECTION_ONLY"
            and "investigation" not in detection_result
            and detection_result["detection_state"] == "TARGET_DISCREPANT"
        )

        manual.locator('[name="policy_key"]').select_option(policy["policy_key"])
        jobs_before = {row["job_id"] for row in api(page, "/api/jobs")["jobs"]}
        manual.locator('[name="mode"]').select_option("DETECTION_AND_RCA")
        manual.get_by_role("button", name="Kiểm tra", exact=True).click()
        page.locator("#manualMsg.success").wait_for(timeout=10000)
        rca_job_id = next(
            row["job_id"] for row in api(page, "/api/jobs")["jobs"]
            if row["job_id"] not in jobs_before
        )
        rca_job = wait_for_job(page, rca_job_id)
        rca_result = json.loads(rca_job["result_json"])
        investigation = rca_result.get("investigation", {})
        checks["manual_rca_mode_enforced"] = (
            rca_job["requested_mode"] == rca_job["effective_mode"] == "DETECTION_AND_RCA"
            and investigation.get("verification", {}).get("verdict") == "VERIFIED_IN_SCOPE"
        )
        checks["canonical_p0_remains_authority"] = (
            investigation.get("verification_authority") == "P0_BCRV"
        )
        tasks["manual_detection_only"] = "PASS" if checks["manual_detection_only_enforced"] else "FAIL"
        tasks["manual_detection_and_rca"] = "PASS" if checks["manual_rca_mode_enforced"] else "FAIL"

        # 10-11. Open the actual incident and render the generated operator
        # graph.  The visual assertions use the live DOM, not a recorded JSON.
        page.reload(wait_until="networkidle")
        page.locator('.nav button[data-page="incidents"]').click()
        page.wait_for_timeout(500)
        incidents = api(page, "/api/incidents")["incidents"]
        incident = next(
            row for row in incidents
            if row["policy_key"] == policy["policy_key"] and row["latest_investigation_json"]
        )
        created["incident_id"] = incident["incident_id"]
        page.locator(
            f'#incidentList button[onclick*="{incident["incident_id"]}"]'
        ).click()
        page.get_by_role("button", name="Xem bằng chứng").click()
        page.wait_for_timeout(300)
        checks["operator_level_graph_rendered"] = (
            page.locator("#evidenceView svg line.edge").count() >= 4
            and page.locator("#evidenceView svg g.node").count() >= 6
        )
        join_nodes = [
            row for row in investigation.get("diagnostic_graph", {}).get("nodes", [])
            if row.get("type") == "JOIN_OPERATOR"
        ]
        checks["composite_join_mechanism_rendered"] = len(join_nodes) >= 2 and any(
            row.get("status") == "VERIFIED" for row in join_nodes
        )
        expected_verified = [
            row for row in investigation.get("diagnostic_graph", {}).get("nodes", [])
            if row.get("status") == "VERIFIED"
        ]
        checks["exact_operator_identity_highlighting"] = (
            len(expected_verified) == 2
            and all(row.get("type") == "JOIN_OPERATOR" for row in expected_verified)
            and page.locator("#evidenceView svg g.node.verified").count() == len(expected_verified)
        )
        headers = [
            value.strip().lower()
            for value in page.locator("#evidenceView th").all_inner_texts()
        ]
        evidence_text = page.locator("#evidenceView").inner_text().lower()
        checks["controlled_intervention_values_rendered"] = (
            "sau can thiệp thử" in headers
            and "sai lệch còn lại" in headers
            and "chưa thực hiện kiểm chứng" not in evidence_text
        )
        checks["source_recheck_not_conflated_with_test_intervention"] = (
            "sự cố chỉ được đóng sau một lượt kiểm tra lại dữ liệu nguồn hợp lệ" in evidence_text
        )
        checks["synthetic_fixture_labeled"] = "dữ liệu minh họa" in evidence_text
        if page.locator("#evidenceView svg g.node").count():
            page.locator("#evidenceView svg g.node").first.click()
        checks["graph_node_detail_interactive"] = (
            "Chọn một thành phần" not in page.locator("#graphNodeDetail").inner_text()
        )
        screenshots.append(screenshot(page, "03_actual_rca_evidence_1440x1000.png"))
        tasks["render_actual_evidence"] = "PASS"

        # Visible-language and responsive checks cover the default surface.
        default_text = ""
        for section in (
            "overview", "sources", "rules", "manual", "monitoring",
            "incidents", "reports", "notifications", "settings",
        ):
            page.locator(f'.nav button[data-page="{section}"]').click()
            default_text += "\n" + page.locator(f"#{section}").inner_text()
        denied = (
            "ACTIVE_RCA_CAPABLE_IN_SCOPE", "ACTIVE_DETECTION_ONLY", "USER_CONFIGURED",
            "DECLARED_UNIT", "metric_value", "Potential impact", "measured impact",
            "proof obligations", "Dữ liệu được lấy từ", "Dữ liệu được tải từ",
        )
        findings = [value for value in denied if value.lower() in default_text.lower()]
        checks["default_visible_language_clean"] = not findings
        checks["no_browser_errors"] = not errors
        screenshots.append(screenshot(page, "04_final_overview_1440x1000.png"))

        context.close()
        responsive: dict[str, bool] = {}
        for width, height in ((1280, 800), (1024, 768), (390, 844)):
            ctx = browser.new_context(viewport={"width": width, "height": height}, locale="vi-VN")
            view = ctx.new_page()
            view.goto(app["url"], wait_until="networkidle")
            responsive[str(width)] = bool(
                view.locator("body").evaluate("el => el.scrollWidth <= el.clientWidth + 2")
            )
            path = OUT / f"responsive_{width}x{height}.png"
            view.screenshot(path=str(path), full_page=True)
            screenshots.append({
                "path": path.relative_to(ROOT).as_posix(), "bytes": path.stat().st_size,
                "sha256": digest(path),
            })
            ctx.close()
        checks["responsive_1280_1024_390"] = all(responsive.values())
        browser.close()

    result = {
        "schema_version": "datasentinel-final-rc-browser-acceptance-v1",
        "claim_status": "MEASURED",
        "execution_id": "20261211_final_rc_browser_01",
        "status": "PASS_IN_SCOPE" if all(checks.values()) else "FAIL_TECHNICAL",
        "normal_product_forms_only": True,
        "hidden_configuration_injection": False,
        "source_fixture": {
            "path": str(source_path), "sha256": digest(source_path),
            "scope": "EXPOSED_DISPOSABLE_DEVELOPMENT_FIXTURE",
        },
        "created": created,
        "checks": checks,
        "tasks": tasks,
        "visible_text_findings": findings,
        "browser_errors": errors,
        "screenshots": screenshots,
        "scientific_causal_correctness": "NOT_ESTABLISHED_BY_PRODUCT_ACCEPTANCE",
        "human_usability": "NOT_VERIFIED",
        "independent_review": "NOT_PERFORMED",
    }
    RESULT.write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps({
        "status": result["status"], "checks": checks, "tasks": tasks,
        "visible_text_findings": findings, "browser_errors": errors,
    }, ensure_ascii=False))
    return 0 if result["status"] == "PASS_IN_SCOPE" else 1


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
