"""Loopback-only product shell for the contract-driven independent engine v1."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
from typing import Any, Mapping
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from psycopg import sql

from research.full_scope_v1.pg_boundary import connect
from research.independent_engine_v1.broker import ConnectorRegistry, IndependentEngineBroker
from research.independent_engine_v1.engineering import (
    SCHEMA, engineering_cases, provision, public_incident, snapshot_attestation,
)
from research.gate_authority_v1 import require_model_authorization
from research.frozen_ranker_v1 import FrozenRankingService
from research.independent_engine_v1.public import derive_public_candidates, digest
from research.remediation_v2_trust.receipts import canonical_bytes


MAX_BODY = 65536
SESSION_TTL_SECONDS = 30 * 60
IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
FORBIDDEN = {
    "sql", "query", "dsn", "password", "credential", "gold", "private_label",
    "reference_sql", "correct_sql", "enable_n6", "signing_key", "connection_string",
}


HTML = """<!doctype html><html lang="vi"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DataSentinel — RCA Engine v1</title>
<style>
:root{--ink:#14213d;--muted:#526079;--line:#d9e2ef;--paper:#fff;--bg:#f4f7fb;--navy:#102a43;--blue:#1769aa;--green:#12705d;--amber:#8a4b00;--red:#a02d2d;--soft:#edf4fb}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:var(--bg);color:var(--ink)}
header{background:linear-gradient(125deg,#0b233d,#174f78);color:#fff;padding:30px 20px}header>div{max-width:1180px;margin:auto}h1{margin:0 0 6px;font-size:clamp(25px,4vw,40px);letter-spacing:-.03em}h2{margin:0 0 12px;font-size:19px}h3{margin:0 0 7px;font-size:15px}.subtitle{max-width:760px;color:#dcecff}.badge{display:inline-flex;align-items:center;border:1px solid #b9cce0;border-radius:999px;padding:4px 9px;font-size:12px;background:#fff;color:var(--navy);margin:3px}.badge.ok{color:var(--green);border-color:#92cbbd}.badge.block{color:var(--red);border-color:#deb0b0}.badge.warn{color:var(--amber);border-color:#e2bf88}
main{max-width:1180px;margin:18px auto 44px;padding:0 16px}.grid{display:grid;grid-template-columns:repeat(12,1fr);gap:14px}.card{grid-column:span 12;background:var(--paper);border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:0 5px 18px #19324b0d}.half{grid-column:span 6}.third{grid-column:span 4}.muted{color:var(--muted)}.notice{border-left:4px solid var(--amber);padding:10px 12px;background:#fff8eb;color:#5b3a06}.controls{display:flex;gap:9px;align-items:center;flex-wrap:wrap}button,select{font:inherit;padding:10px 12px;border-radius:9px;border:1px solid #afbdd0;background:#fff;color:var(--ink)}button{background:var(--blue);color:#fff;border-color:var(--blue);font-weight:650;cursor:pointer}button.secondary{background:#fff;color:var(--blue)}button:disabled{opacity:.55;cursor:not-allowed}select{min-width:min(100%,430px)}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:8px}.step{background:var(--soft);border-radius:9px;padding:10px;font-size:13px}.step strong{display:block;color:var(--blue)}.kv{display:grid;grid-template-columns:minmax(130px,.5fr) 1fr;gap:5px 12px}.kv div:nth-child(odd){color:var(--muted)}table{width:100%;border-collapse:collapse;font-size:13px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:8px;vertical-align:top}th{background:#f7f9fc;color:#42506a}.table-wrap{overflow:auto}.candidate{border:1px solid var(--line);border-radius:10px;padding:12px;margin:8px 0}.candidate header{background:none;color:inherit;padding:0;display:flex;justify-content:space-between;gap:10px}.pill{font-size:11px;font-weight:700;border-radius:999px;padding:3px 8px;background:#edf2f7}.SUPPORTED{background:#dff4ec;color:#0d5d4e}.EXCLUDED{background:#edf2f7;color:#40506a}.UNKNOWN,.UNSUPPORTED{background:#fff0d6;color:#794600}.statusline{font-size:22px;font-weight:750}.statusline small{display:block;font-size:13px;font-weight:400;color:var(--muted)}code{word-break:break-all}details{margin-top:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#0d1726;color:#d9e7ff;padding:12px;border-radius:8px;max-height:430px;overflow:auto}.error{color:var(--red);font-weight:650}.empty{color:var(--muted);font-style:italic}.magnitude{font-size:25px;font-weight:750;color:var(--blue)}
@media(max-width:760px){header{padding:22px 16px}.half,.third{grid-column:span 12}.steps{grid-template-columns:1fr 1fr}.card{padding:14px}.kv{grid-template-columns:1fr}.kv div:nth-child(odd){font-weight:700;margin-top:5px}button,select{width:100%}}
</style></head><body>
<header><div><h1>DataSentinel</h1><div class="subtitle">Chẩn đoán nguyên nhân sai lệch KPI bằng contract, lineage và PostgreSQL replay có receipt. Phạm vi hiện tại chỉ là synthetic engineering đã lộ.</div><div><span class="badge">P0/BCRV quyết định verification</span><span class="badge warn">P2 development, chưa kích hoạt sản phẩm</span><span class="badge block">N6 tắt</span></div></div></header>
<main class="grid">
<section class="card"><h2>Tổng quan kiểm soát</h2><div id="health" class="statusline">Đang tải…</div><div id="gateBadges"></div><p class="notice">Không phải pilot độc lập, R4 hay triển khai production. Reviewer người thật hiện bằng 0.</p></section>
<section class="card"><h2>Chuỗi giá trị chẩn đoán</h2><div class="steps"><div class="step"><strong>1 · Phát hiện</strong>So KPI quan sát với contract công khai.</div><div class="step"><strong>2 · Định vị</strong>Sinh candidate từ SQL AST và lineage.</div><div class="step"><strong>3 · Kiểm chứng</strong>Chạy candidate-local probe trong cùng snapshot.</div><div class="step"><strong>4 · Quyết định</strong>P0/BCRV xét ràng buộc và bằng chứng cạnh tranh.</div></div></section>
<section class="card"><h2>Chọn nguồn và incident đã đăng ký</h2><div class="controls"><select id="incident" aria-label="Incident đã đăng ký"></select><select id="method" aria-label="Phương pháp xếp hạng"><option value="P0">P0 deterministic</option></select><button id="run">Chạy chẩn đoán</button><button id="replay" class="secondary" disabled>Phát lại idempotent</button></div><p id="caseScope" class="muted">Đang nạp contract…</p><div id="error" class="error" role="alert"></div></section>
<section class="card half"><h2>Incident và contract</h2><div id="overview" class="empty">Chọn một incident.</div></section>
<section class="card half"><h2>Lineage và KPI nghi vấn</h2><div id="lineage" class="empty">Chưa có dữ liệu.</div></section>
<section class="card"><h2>KPI kỳ vọng và quan sát</h2><div id="kpis" class="empty">Chạy P0 để lấy PostgreSQL baseline thực tế.</div></section>
<section class="card half"><h2>Candidate theo thứ tự P0</h2><div id="candidates" class="empty">Chưa chạy.</div></section>
<section class="card half"><h2>Quyết định và lý do abstain</h2><div id="decision" class="empty">Chưa chạy.</div></section>
<section class="card"><h2>Trace PostgreSQL và receipt graph</h2><div id="trace" class="empty">Chưa chạy.</div></section>
<section class="card half"><h2>Ràng buộc nghiệp vụ</h2><div id="constraints" class="empty">Chưa chạy.</div></section>
<section class="card half"><h2>Impact có bằng chứng</h2><div id="impact" class="empty">Chưa chạy.</div></section>
<section class="card"><details><summary>JSON kỹ thuật đã lọc (không credential/private label)</summary><pre id="result">Chưa chạy.</pre></details></section>
</main>
<script>
const $=id=>document.getElementById(id);let lastPayload=null,lastCase=null,viewGeneration=0,activeController=null,sessionId='',sessionToken='';
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function j(u,o){let r=await fetch(u,o);let x=await r.json();if(!r.ok){let e=Error(x.error||JSON.stringify(x));e.payload=x;e.status=r.status;throw e}return x}
function table(columns,rows){return `<div class="table-wrap"><table><thead><tr>${columns.map(x=>`<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr>${r.map(x=>`<td>${esc(x)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`}
function kv(rows){return `<div class="kv">${rows.map(([a,b])=>`<div>${esc(a)}</div><div>${b}</div>`).join('')}</div>`}
function resultMap(doc){let out={};if(!doc)return out;(doc.rows||[]).forEach(r=>{let key=String(r[0]);out[key]={};(doc.columns||[]).forEach((c,i)=>out[key][c]=r[i])});return out}
function renderKpis(expected,observed){if(!expected||!observed){$('kpis').innerHTML='<span class="empty">Thiếu một vế so sánh.</span>';return}let e=resultMap(expected),o=resultMap(observed),keys=[...new Set([...Object.keys(e),...Object.keys(o)])],metrics=[...new Set([...(expected.columns||[]).slice(1),...(observed.columns||[]).slice(1)])];let rows=[];keys.forEach(k=>metrics.forEach(m=>{let ev=e[k]?.[m],ov=o[k]?.[m],delta=(typeof ev==='number'&&typeof ov==='number')?ov-ev:'—';rows.push([k,m,ev??'MISSING',ov??'MISSING',delta])}));$('kpis').innerHTML=table(['Cohort/key','KPI','Kỳ vọng','Quan sát','Sai lệch'],rows)}
function resetDependentState(){lastPayload=null;lastCase=null;$('replay').disabled=true;$('error').textContent='';for(let id of ['candidates','decision','trace','impact'])$(id).innerHTML='<span class="empty">Chưa chạy cho incident đang chọn.</span>';$('result').textContent='Chưa chạy.';$('kpis').innerHTML='<span class="empty">Chạy P0 để lấy PostgreSQL baseline thực tế.</span>'}
function resetMethodState(){lastPayload=null;$('replay').disabled=true;$('error').textContent='';for(let id of ['candidates','decision','trace','impact'])$(id).innerHTML='<span class="empty">Chưa chạy cho phương pháp đang chọn.</span>';$('result').textContent='Chưa chạy.'}
async function showCase(){let generation=++viewGeneration,id=$('incident').value;if(activeController)activeController.abort();activeController=new AbortController();resetDependentState();let loaded=await j('/api/incidents/'+encodeURIComponent(id),{signal:activeController.signal});if(generation!==viewGeneration||id!==$('incident').value)return;lastCase=loaded;$('caseScope').textContent=`Nguồn ${lastCase.source.connector_id} · ${lastCase.source.source_type} · snapshot ${lastCase.source.snapshot_id}`;$('overview').innerHTML=kv([['Incident',`<code>${esc(lastCase.incident_id)}</code>`],['Cấu trúc',esc(lastCase.structure)],['Pipeline nghi vấn',esc(lastCase.contract.pipeline)],['Contract',`<code>${esc(lastCase.contract.contract_id)}</code>`],['Trạng thái KPI',esc(lastCase.symptom.state)],['Target metric',esc(lastCase.symptom.target_metric)],['SQL đã đăng ký',`<details><summary>Xem SQL read-only</summary><code>${esc(lastCase.registered_sql)}</code></details>`]]);let rel=(lastCase.contract.relations||[]).map(r=>[r.role,r.kind,r.table,(r.key_columns||[]).join(', ')]);let mets=(lastCase.contract.metrics||[]).map(m=>`${m.metric_id} ← ${m.source_roles?.join('+')}.${m.sources?.join('+')} @ ${m.grain}`);$('lineage').innerHTML=table(['Role','Loại','Object','Key'],rel)+`<p><strong>Luồng metric:</strong> ${mets.map(esc).join(' · ')}</p>`;$('constraints').innerHTML=kv([['Protected KPI',esc((lastCase.contract.protected_metrics||[]).join(', ')||'Không khai báo')],['Grain bắt buộc',esc((lastCase.contract.required_group_by||[]).join(', '))],['Predicate bắt buộc',esc((lastCase.contract.required_predicates||[]).map(x=>x.predicate_sql).join(' · ')||'Không có')],['Candidate scope',lastCase.contract.candidate_scope_complete?'Đã khai báo complete trong exposed scope':'Chưa complete']])}
function renderResult(x){$('result').textContent=JSON.stringify(x,null,2);$('decision').innerHTML=`<div class="statusline">${esc(x.verdict)}<small>${(x.reasons||[]).map(esc).join(' · ')||'Không có reason bổ sung'}</small></div><p>${x.verdict==='VERIFIED_IN_SCOPE'?'Một candidate được support và các giả thuyết cạnh tranh trong scope đã được giải quyết.':'Hệ thống không ép kết luận: đây là abstention/unsupported/clean theo evidence hiện có.'}</p><div>${x.idempotent_replay?'<span class="badge ok">Idempotent replay</span>':'<span class="badge">Lần thực thi đầu</span>'}<span class="badge ${x.receipt_graph_valid?'ok':'block'}">Receipt graph ${x.receipt_graph_valid?'hợp lệ':'không hợp lệ'}</span></div>`;let proofs=new Map((x.assessments||[]).map(v=>[v.candidate_id,v]));$('candidates').innerHTML=(x.candidates||[]).map((c,i)=>{let p=proofs.get(c.candidate_id)||{};return `<article class="candidate"><header><strong>#${i+1} · ${esc(c.family)} — ${esc(c.mechanism)}</strong><span class="pill ${esc(p.assessment)}">${esc(p.assessment||'CHƯA ĐO')}</span></header><code>${esc(c.candidate_id)}</code><p>${esc(c.operator_path)}</p><small>${esc(p.reason||p.compile_reason||'Candidate-local evidence đã được kiểm tra.')}</small></article>`}).join('')||'<span class="empty">Không có candidate.</span>';renderKpis(x.expected_result,x.observed_result);let receipts=x.trace||[];$('trace').innerHTML=kv([['Backend',esc(x.backend||'POSTGRESQL')],['Receipt',String(x.receipt_count)],['Source write',String(x.source_write_attempts)],['Snapshot chung',esc(x.transaction_snapshot_id||'NOT_AVAILABLE')]])+table(['#','Role','Candidate','Trạng thái','Rows','Receipt'],receipts.map((r,i)=>[i+1,r.role,r.candidate_id,r.execution_status,r.result_row_count,r.receipt_id]));let impact=x.impact||{};$('impact').innerHTML=kv([['Report có thể liên quan',esc((impact.potential_reports||[]).join(', ')||'Không có')],['Report quan sát thay đổi',esc((impact.observed_reports||[]).join(', ')||impact.observed_state||'NOT_MEASURED')],['Phạm vi đo',esc(impact.measurement_scope||'NOT_MEASURED')],['Độ đầy đủ',impact.measurement_complete?'Đầy đủ trong scope':'Chưa đủ/không đo'],['Giới hạn','Không suy verdict thành downstream/financial impact']])}
async function diagnose(reuse){let generation=viewGeneration,incident=$('incident').value,caseAtStart=lastCase,method=$('method').value;$('error').textContent='';$('run').disabled=true;$('replay').disabled=true;$('decision').innerHTML='<span class="empty">Đang chạy PostgreSQL trong sandbox…</span>';try{if(!caseAtStart||caseAtStart.incident_id!==incident)throw Error('CASE_BINDING_NOT_READY');if(!sessionId||!sessionToken)throw Error('SESSION_NOT_READY');if(!reuse||!lastPayload)lastPayload={incident_id:incident,request_id:crypto.randomUUID(),source_snapshot_id:caseAtStart.source.snapshot_id,contract_version:caseAtStart.contract.contract_id,plan_version:caseAtStart.registration.plan_id,method};if(lastPayload.incident_id!==incident||lastPayload.method!==method)throw Error('STALE_REPLAY_BINDING');let x=await j('/api/diagnose',{method:'POST',headers:{'content-type':'application/json','X-DataSentinel-Session':sessionId,'X-DataSentinel-Token':sessionToken},body:JSON.stringify(lastPayload)});if(generation!==viewGeneration||incident!==$('incident').value)return;renderResult(x);$('replay').disabled=false}catch(e){if(generation!==viewGeneration||e.name==='AbortError')return;$('error').textContent=`HTTP ${e.status||'ERR'} · ${e.message}`;$('decision').innerHTML='<span class="error">Yêu cầu bị từ chối; không có verdict được tạo.</span>'}finally{if(generation===viewGeneration)$('run').disabled=false}}
async function init(){try{let s=await j('/api/session',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});sessionId=s.session_id;sessionToken=s.session_token;let h=await j('/api/health');$('health').innerHTML=`${esc(h.status)}<small>${esc(h.backend)} · reviewer ${h.human_reviewer_count}</small>`;$('gateBadges').innerHTML=Object.entries(h.gates).map(([k,v])=>`<span class="badge ${String(v).startsWith('PASS')?'ok':'block'}">Gate ${esc(k)} · ${esc(v)}</span>`).join('');for(let m of ['P1','P2'])if(h.p1_p2_status?.[m]?.available)$('method').add(new Option(`${m} frozen · ranking only`,m));let x=await j('/api/incidents');x.incidents.forEach(v=>$('incident').add(new Option(`${v.incident_id} — ${v.structure}`,v.incident_id)));await showCase()}catch(e){$('error').textContent=e.message}}
$('incident').onchange=()=>showCase().then(()=>{if(lastCase&&lastCase.incident_id===$('incident').value)$('run').disabled=false}).catch(e=>{if(e.name!=='AbortError')$('error').textContent=e.message});$('method').onchange=resetMethodState;$('run').onclick=()=>diagnose(false);$('replay').onclick=()=>diagnose(true);init();
</script></body></html>"""


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def _forbidden_paths(value: Any, prefix: str = "") -> list[str]:
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            name = str(key).lower()
            path = f"{prefix}.{name}" if prefix else name
            if name in FORBIDDEN:
                found.append(path)
            found.extend(_forbidden_paths(item, path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(_forbidden_paths(item, f"{prefix}[{index}]"))
    return found


def _load_or_create_local_key(path: Path) -> bytes:
    """Load a persistent local key without ever placing it in a public artefact."""

    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(secrets.token_bytes(32))
    value = path.read_bytes()
    if len(value) != 32:
        raise RuntimeError("LOCAL_KEY_LENGTH_INVALID")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return value


class Store:
    def __init__(self, path: Path, integrity_key: bytes | None = None) -> None:
        self.path = path
        self._integrity_key = integrity_key or secrets.token_bytes(32)
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS durable_results_v2(
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    contract_version TEXT NOT NULL,
                    plan_version TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    response_json TEXT NOT NULL,
                    response_sha256 TEXT NOT NULL,
                    receipt_commitment_sha256 TEXT NOT NULL,
                    issuer_identity TEXT NOT NULL,
                    completed_at_utc TEXT NOT NULL,
                    integrity_hmac_sha256 TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS durable_attempts_v3(
                    request_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    snapshot_id TEXT NOT NULL,
                    contract_version TEXT NOT NULL,
                    plan_version TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    state TEXT NOT NULL,
                    started_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT,
                    response_sha256 TEXT,
                    receipt_commitment_sha256 TEXT,
                    issuer_identity TEXT,
                    integrity_hmac_sha256 TEXT NOT NULL
                )
            """)
        self.lock = threading.Lock()

    def _integrity(self, row: Mapping[str, Any]) -> str:
        return hmac.new(self._integrity_key, canonical_bytes(dict(row)), sha256).hexdigest()

    @staticmethod
    def _validate_binding(binding: Mapping[str, Any]) -> dict[str, str]:
        required = {
            "request_id", "session_id", "incident_id", "snapshot_id",
            "contract_version", "plan_version",
        }
        if set(binding) != required:
            raise ValueError("STORE_BINDING_FIELDS_INVALID")
        normalized = {key: str(binding[key]) for key in required}
        if any(not IDENTIFIER.fullmatch(value) for value in normalized.values()):
            raise ValueError("STORE_BINDING_IDENTIFIER_INVALID")
        return normalized

    def _read_row(self, connection: sqlite3.Connection, request_id: str) -> dict[str, Any] | None:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM durable_results_v2 WHERE request_id=?", (request_id,)
        ).fetchone()
        if row is None:
            return None
        value = dict(row)
        signature = str(value.pop("integrity_hmac_sha256"))
        if not hmac.compare_digest(signature, self._integrity(value)):
            raise ValueError("DURABLE_RECORD_INTEGRITY_INVALID")
        response = json.loads(str(value["response_json"]))
        if sha256(_canonical(response).encode("ascii")).hexdigest() != value["response_sha256"]:
            raise ValueError("DURABLE_RESPONSE_DIGEST_INVALID")
        receipts = response.get("trace", [])
        if sha256(_canonical(receipts).encode("ascii")).hexdigest() != value["receipt_commitment_sha256"]:
            raise ValueError("DURABLE_RECEIPT_COMMITMENT_INVALID")
        value["response"] = response
        return value

    def _read_attempt(
        self, connection: sqlite3.Connection, request_id: str,
    ) -> dict[str, Any] | None:
        connection.row_factory = sqlite3.Row
        row = connection.execute(
            "SELECT * FROM durable_attempts_v3 WHERE request_id=?", (request_id,)
        ).fetchone()
        if row is None:
            return None
        value = dict(row)
        signature = str(value.pop("integrity_hmac_sha256"))
        if not hmac.compare_digest(signature, self._integrity(value)):
            raise ValueError("DURABLE_ATTEMPT_INTEGRITY_INVALID")
        if value["state"] not in {"PENDING", "COMPLETED"}:
            raise ValueError("DURABLE_ATTEMPT_STATE_INVALID")
        return value

    @staticmethod
    def _verify_attempt_binding(
        attempt: Mapping[str, Any], resolved: Mapping[str, str], payload_hash: str,
    ) -> None:
        if attempt["payload_sha256"] != payload_hash:
            raise ValueError("IDEMPOTENCY_CONFLICT")
        for name in ("session_id", "incident_id", "snapshot_id", "contract_version", "plan_version"):
            if attempt[name] != resolved[name]:
                raise ValueError("DURABLE_BINDING_CONFLICT:" + name.upper())

    def run_once(
        self, request_id: str, payload: Mapping[str, Any], callback: Any,
        *, binding: Mapping[str, Any] | None = None,
    ) -> tuple[dict[str, Any], bool]:
        resolved = self._validate_binding(binding or {
            "request_id": request_id,
            "session_id": "LEGACY-TEST-SESSION",
            "incident_id": str(payload.get("incident_id", "LEGACY-TEST-INCIDENT")),
            "snapshot_id": "LEGACY-TEST-SNAPSHOT",
            "contract_version": "LEGACY-TEST-CONTRACT",
            "plan_version": "LEGACY-TEST-PLAN",
        })
        if resolved["request_id"] != request_id:
            raise ValueError("STORE_REQUEST_ID_BINDING_INVALID")
        payload_hash = sha256(_canonical(payload).encode("ascii")).hexdigest()
        with self.lock, sqlite3.connect(self.path) as connection:
            row = self._read_row(connection, request_id)
            if row is not None:
                if row["payload_sha256"] != payload_hash:
                    raise ValueError("IDEMPOTENCY_CONFLICT")
                for name in ("session_id", "incident_id", "snapshot_id", "contract_version", "plan_version"):
                    if row[name] != resolved[name]:
                        raise ValueError("DURABLE_BINDING_CONFLICT:" + name.upper())
                return dict(row["response"]), True
            attempt = self._read_attempt(connection, request_id)
            if attempt is not None:
                self._verify_attempt_binding(attempt, resolved, payload_hash)
                if attempt["state"] == "PENDING":
                    raise ValueError("INDETERMINATE_PREVIOUS_ATTEMPT_FAIL_CLOSED")
                raise ValueError("DURABLE_COMPLETION_RECORD_MISSING")
            pending = {
                **resolved,
                "payload_sha256": payload_hash,
                "state": "PENDING",
                "started_at_utc": datetime.now(timezone.utc).isoformat(),
                "completed_at_utc": None,
                "response_sha256": None,
                "receipt_commitment_sha256": None,
                "issuer_identity": None,
            }
            connection.execute(
                "INSERT INTO durable_attempts_v3 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*[pending[key] for key in (
                    "request_id", "session_id", "incident_id", "snapshot_id",
                    "contract_version", "plan_version", "payload_sha256", "state",
                    "started_at_utc", "completed_at_utc", "response_sha256",
                    "receipt_commitment_sha256", "issuer_identity",
                )], self._integrity(pending)),
            )

        # The callback may cross the PostgreSQL broker boundary.  A durable
        # PENDING marker is committed first, so an interrupted or concurrent
        # retry cannot silently execute the same request a second time.
        response = callback()
        with self.lock, sqlite3.connect(self.path) as connection:
            attempt = self._read_attempt(connection, request_id)
            if attempt is None:
                raise ValueError("DURABLE_ATTEMPT_RECORD_MISSING")
            self._verify_attempt_binding(attempt, resolved, payload_hash)
            if attempt["state"] != "PENDING":
                raise ValueError("DURABLE_ATTEMPT_STATE_INVALID")
            response_json = _canonical(response)
            unsigned = {
                **resolved,
                "payload_sha256": payload_hash,
                "response_json": response_json,
                "response_sha256": sha256(response_json.encode("ascii")).hexdigest(),
                "receipt_commitment_sha256": sha256(
                    _canonical(response.get("trace", [])).encode("ascii")
                ).hexdigest(),
                "issuer_identity": str(response.get("receipt_issuer_identity", "NOT_AVAILABLE")),
                "completed_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            connection.execute(
                "INSERT INTO durable_results_v2 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (*[unsigned[key] for key in (
                    "request_id", "session_id", "incident_id", "snapshot_id",
                    "contract_version", "plan_version", "payload_sha256", "response_json",
                    "response_sha256", "receipt_commitment_sha256", "issuer_identity",
                    "completed_at_utc",
                )], self._integrity(unsigned)),
            )
            completed = {
                **resolved,
                "payload_sha256": payload_hash,
                "state": "COMPLETED",
                "started_at_utc": attempt["started_at_utc"],
                "completed_at_utc": unsigned["completed_at_utc"],
                "response_sha256": unsigned["response_sha256"],
                "receipt_commitment_sha256": unsigned["receipt_commitment_sha256"],
                "issuer_identity": unsigned["issuer_identity"],
            }
            connection.execute(
                """UPDATE durable_attempts_v3 SET state=?, completed_at_utc=?,
                response_sha256=?, receipt_commitment_sha256=?, issuer_identity=?,
                integrity_hmac_sha256=? WHERE request_id=?""",
                (
                    completed["state"], completed["completed_at_utc"],
                    completed["response_sha256"], completed["receipt_commitment_sha256"],
                    completed["issuer_identity"], self._integrity(completed), request_id,
                ),
            )
            return response, False

    def get(self, incident_id: str, *, session_id: str) -> dict[str, Any] | None:
        if not IDENTIFIER.fullmatch(incident_id) or not IDENTIFIER.fullmatch(session_id):
            raise ValueError("DURABLE_LOOKUP_IDENTIFIER_INVALID")
        with self.lock, sqlite3.connect(self.path) as connection:
            row = connection.execute(
                "SELECT request_id FROM durable_results_v2 WHERE incident_id=? AND session_id=? ORDER BY completed_at_utc DESC LIMIT 1",
                (incident_id, session_id),
            ).fetchone()
            if row is None:
                return None
            value = self._read_row(connection, str(row[0]))
            assert value is not None
            return {
                **dict(value["response"]),
                "durable_state": "HISTORICAL_INTEGRITY_VERIFIED",
                "completed_at_utc": value["completed_at_utc"],
                "request_id": value["request_id"],
                "session_id": value["session_id"],
                "snapshot_id": value["snapshot_id"],
                "contract_version": value["contract_version"],
                "plan_version": value["plan_version"],
                "receipt_commitment_sha256": value["receipt_commitment_sha256"],
                "issuer_identity": value["issuer_identity"],
            }


class SessionManager:
    """Server-issued, expiring loopback sessions with token digests at rest."""

    def __init__(self, path: Path, *, ttl_seconds: int = SESSION_TTL_SECONDS) -> None:
        if ttl_seconds < 60:
            raise ValueError("SESSION_TTL_TOO_SHORT")
        self.path = path
        self.ttl_seconds = ttl_seconds
        path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(path) as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS product_sessions_v1(
                    session_id TEXT PRIMARY KEY,
                    token_sha256 TEXT NOT NULL,
                    issued_at_utc TEXT NOT NULL,
                    expires_at_utc TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                )
            """)
        self.lock = threading.Lock()

    def issue(self) -> dict[str, Any]:
        issued = datetime.now(timezone.utc)
        expires = issued + timedelta(seconds=self.ttl_seconds)
        session_id = "DSPROD-" + secrets.token_hex(16).upper()
        token = secrets.token_urlsafe(32)
        with self.lock, sqlite3.connect(self.path) as connection:
            connection.execute(
                "INSERT INTO product_sessions_v1 VALUES(?,?,?,?,0)",
                (
                    session_id, sha256(token.encode("ascii")).hexdigest(),
                    issued.isoformat(), expires.isoformat(),
                ),
            )
        return {
            "session_id": session_id,
            "session_token": token,
            "issued_at_utc": issued.isoformat(),
            "expires_at_utc": expires.isoformat(),
            "ttl_seconds": self.ttl_seconds,
        }

    def validate(self, session_id: str, token: str) -> None:
        if not IDENTIFIER.fullmatch(session_id) or len(token) < 32 or len(token) > 256:
            raise ValueError("SESSION_AUTHENTICATION_INVALID")
        with self.lock, sqlite3.connect(self.path) as connection:
            row = connection.execute(
                "SELECT token_sha256,expires_at_utc,revoked FROM product_sessions_v1 WHERE session_id=?",
                (session_id,),
            ).fetchone()
        if row is None or bool(row[2]):
            raise ValueError("SESSION_AUTHENTICATION_INVALID")
        expected = str(row[0])
        actual = sha256(token.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(expected, actual):
            raise ValueError("SESSION_AUTHENTICATION_INVALID")
        expires = datetime.fromisoformat(str(row[1]))
        if expires.tzinfo is None or datetime.now(timezone.utc) >= expires:
            raise ValueError("SESSION_EXPIRED")


class ProductApp:
    def __init__(self, *, enable_frozen_rankers: bool = False) -> None:
        self.enable_frozen_rankers = bool(enable_frozen_rankers)
        with connect(ROOT) as connection:
            self.provision = provision(connection)
            self.attestation = snapshot_attestation(connection)
            cases = engineering_cases()
            self.incidents = {case.case_id: public_incident(case, self.attestation, connection) for case in cases}
            self.case_profiles = {case.case_id: case for case in cases}
            from research.final_validity_v1.controls import final_control_cases

            onboarding_cases = final_control_cases(SCHEMA)["PRODUCT"]
            self.onboarding_incidents = {
                case.case_id: public_incident(case, self.attestation, connection)
                for case in onboarding_cases
            }
            self.onboarding_case_profiles = {
                case.case_id: case for case in onboarding_cases
            }
        registry = ConnectorRegistry()
        registry.register(
            connector_id="IE1-ENGINEERING", snapshot_id=str(self.attestation["snapshot_id"]),
            snapshot_digest=str(self.attestation["snapshot_digest"]), catalog_digest=str(self.attestation["catalog_digest"]),
            source_type="SYNTHETIC_LOCAL", connection_factory=lambda: connect(ROOT),
        )
        self.registry = registry
        state = ROOT / ".state/independent_engine_v1"
        state.mkdir(parents=True, exist_ok=True)
        self.broker = IndependentEngineBroker(
            registry, _load_or_create_local_key(state / "product_broker_signing_key.bin"),
            state / "product_budget.sqlite3",
        )
        self.store = Store(
            state / "product_results.sqlite3",
            _load_or_create_local_key(state / "product_store_integrity_key.bin"),
        )
        self.sessions = SessionManager(state / "product_sessions.sqlite3")
        self.ranking = FrozenRankingService() if self.enable_frozen_rankers else None
        self._onboarded_incident_ids: set[str] = set()
        self.onboarding_profiles = {
            "ONBOARD-EVENT-MULTISET-V1": {
                "structure": "VENDOR_INVOICE_EVENT_MULTISET",
                "incident_id": "PROD-ONBOARD-EVENT",
                "contract_id": "FV-ONBOARD-INVOICE-V1",
            },
            "ONBOARD-COMPOSITE-KEY-V1": {
                "structure": "SERVICE_COMPOSITE_TWO_CHILD",
                "incident_id": "PROD-ONBOARD-COMPOSITE",
                "contract_id": "FV-ONBOARD-SERVICE-V1",
            },
        }

    def onboard(self, profile_id: str) -> dict[str, Any]:
        """Validate a server-reviewed contract profile; never accept caller SQL."""

        profile = self.onboarding_profiles.get(str(profile_id))
        if profile is None:
            raise ValueError("ONBOARDING_PROFILE_NOT_FOUND")
        case = self.onboarding_case_profiles[str(profile["incident_id"])]
        required_tables = sorted({
            str(row["table"]) for row in case.contract.get("relations", [])
        })
        role_to_table = {
            str(row["role"]): str(row["table"])
            for row in case.contract.get("relations", [])
        }
        expected_columns: dict[str, set[str]] = {table: set() for table in required_tables}
        for relation in case.contract.get("relations", []):
            table = str(relation["table"])
            for field in ("key_columns", "event_key_columns", "parent_key_columns"):
                expected_columns[table].update(map(str, relation.get(field, [])))
        for metric in case.contract.get("metrics", []):
            for role in metric.get("source_roles", []):
                table = role_to_table.get(str(role))
                if table:
                    expected_columns[table].update(map(str, metric.get("sources", [])))
        with connect(ROOT) as connection:
            rows = connection.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema=%s AND table_name=ANY(%s) ORDER BY table_name",
                (SCHEMA, required_tables),
            ).fetchall()
            column_rows = connection.execute(
                "SELECT table_name,column_name FROM information_schema.columns "
                "WHERE table_schema=%s AND table_name=ANY(%s) "
                "ORDER BY table_name,ordinal_position",
                (SCHEMA, required_tables),
            ).fetchall()
        observed_tables = [str(row[0]) for row in rows]
        if observed_tables != required_tables:
            raise ValueError("ONBOARDING_CATALOG_MISMATCH")
        observed_columns: dict[str, list[str]] = {table: [] for table in required_tables}
        for table, column in column_rows:
            observed_columns[str(table)].append(str(column))
        if any(
            not expected_columns[table].issubset(set(observed_columns[table]))
            for table in required_tables
        ):
            raise ValueError("ONBOARDING_COLUMN_CONTRACT_MISMATCH")
        self._onboarded_incident_ids.add(str(profile["incident_id"]))
        return {
            "status": "ONBOARDED_VALIDATED",
            "profile_id": profile_id,
            "structure": profile["structure"],
            "incident_id": profile["incident_id"],
            "connector_id": "IE1-ENGINEERING",
            "snapshot_id": self.attestation["snapshot_id"],
            "required_tables": required_tables,
            "observed_tables": observed_tables,
            "expected_key_and_metric_columns": {
                table: sorted(expected_columns[table]) for table in required_tables
            },
            "observed_columns": observed_columns,
            "contract_id": case.contract["contract_id"],
            "diagnosis_request_binding": {
                "incident_id": profile["incident_id"],
                "source_snapshot_id": self.onboarding_incidents[
                    str(profile["incident_id"])
                ]["source"]["snapshot_id"],
                "contract_version": case.contract["contract_id"],
                "plan_version": self.onboarding_incidents[
                    str(profile["incident_id"])
                ]["registration"]["plan_id"],
            },
            "live_detection_and_candidate_local_diagnosis_ready": True,
            "arbitrary_sql_accepted": False,
            "credentials_accepted_or_exposed": False,
            "scope": "SERVER_REVIEWED_NEW_CONTRACT_OUTSIDE_FIXED_SCENARIO_REGISTRY",
            "new_benchmark_group": False,
        }

    def health(self) -> dict[str, Any]:
        decision_path = ROOT / "runs/20261206_structural_diversity_r3_recovery_01/FINAL_GATE_DECISION.json"
        evaluation_path = ROOT / "runs/20261206_structural_diversity_r3_recovery_01/model_evaluation.json"
        try:
            decision = require_model_authorization(
                decision_path, action="PRODUCT_RANKING_ACTIVATION",
            )
            evaluation = json.loads(evaluation_path.read_text(encoding="utf-8"))
            model_gate = str(evaluation.get("g_ml_model"))
            if (
                evaluation.get("g_ml_data") != "PASS_R3"
                or model_gate != "PASS_RANKING_ONLY"
                or evaluation.get("p0_and_broker_retain_verification_authority") is not True
                or evaluation.get("model_can_set_verdict") is not False
            ):
                raise RuntimeError("MODEL_EVALUATION_BINDING_INVALID")
            status = "LOCAL_R3_PASS_RANKING_ONLY"
            r3 = str(decision["decision"])
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            status = "LOCAL_GATE_EVIDENCE_INVALID"
            r3 = "FAIL_CLOSED:" + str(exc)
            model_gate = "BLOCKED_GATE_EVIDENCE_INVALID"
        return {
            "status": status,
            "backend": "POSTGRESQL",
            "gates": {
                "A": "PASS",
                "B-T": "PASS_ACTUAL_PIPELINE",
                "B-D": r3,
                "G-ML-MODEL": model_gate,
                "B-P": "CLOSED_NO_RETRY",
                "B-I": "BLOCKED_NO_INDEPENDENT_CUSTODIAN",
                "G3-H": "BLOCKED_NO_HUMAN_REVIEW",
            },
            "software_boundary": "PASS_SOFTWARE_BOUNDARY_REHEARSAL",
            "model_gate": model_gate,
            "current_r3_decision": r3,
            "product_ranking_activation": (
                "CONTROLLED_DEVELOPMENT_MODE"
                if self.enable_frozen_rankers else "DISABLED_BY_DEFAULT"
            ),
            "gsdr": "NOT_ESTABLISHED",
            "p0_decision_authority": True,
            "p1_p2_status": (
                self.ranking.status() if self.ranking is not None else {
                    "P1": {"available": False, "error": "DISABLED_BY_DEFAULT"},
                    "P2": {"available": False, "error": "DISABLED_BY_DEFAULT"},
                }
            ),
            "p2_enabled": bool(
                self.ranking is not None
                and self.ranking.status()["P2"]["available"]
            ),
            "n6_enabled": False,
            "human_reviewer_count": 0,
        }

    def cleanup(self) -> None:
        try:
            with connect(ROOT) as connection:
                with connection.cursor() as cursor:
                    cursor.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(SCHEMA)))
                connection.commit()
        except Exception:
            pass

    def diagnose(
        self, payload: Mapping[str, Any], *, authenticated_session_id: str,
    ) -> tuple[dict[str, Any], bool]:
        required = {
            "incident_id", "request_id", "source_snapshot_id",
            "contract_version", "plan_version", "method",
        }
        if set(payload) != required:
            raise ValueError("REQUEST_FIELDS_INVALID")
        forbidden = _forbidden_paths(payload)
        if forbidden:
            raise ValueError("FORBIDDEN_FIELD:" + ",".join(forbidden))
        incident_id = str(payload["incident_id"])
        request_id = str(payload["request_id"])
        session_id = authenticated_session_id
        snapshot_id = str(payload["source_snapshot_id"])
        contract_version = str(payload["contract_version"])
        plan_version = str(payload["plan_version"])
        method = str(payload["method"]).upper()
        if method not in {"P0", "P1", "P2"}:
            raise ValueError("RANKING_METHOD_UNSUPPORTED")
        if method in {"P1", "P2"} and self.ranking is None:
            raise ValueError("P2_AND_N6_DISABLED")
        all_incidents = {**self.incidents, **self.onboarding_incidents}
        if (
            incident_id not in all_incidents
            or any(not IDENTIFIER.fullmatch(value) for value in (
                request_id, session_id, snapshot_id, contract_version, plan_version
            ))
        ):
            raise ValueError("INCIDENT_OR_REQUEST_ID_INVALID")
        if (
            incident_id in self.onboarding_incidents
            and incident_id not in self._onboarded_incident_ids
        ):
            raise ValueError("ONBOARDING_PROFILE_NOT_VALIDATED")
        incident = all_incidents[incident_id]
        if snapshot_id != str(incident["source"]["snapshot_id"]):
            raise ValueError("STALE_SOURCE_SNAPSHOT")
        if contract_version != str(incident["contract"]["contract_id"]):
            raise ValueError("CONTRACT_VERSION_MISMATCH")
        if plan_version != str(incident["registration"]["plan_id"]):
            raise ValueError("PLAN_VERSION_MISMATCH")

        def execute() -> dict[str, Any]:
            candidates = derive_public_candidates(incident)
            if self.ranking is None:
                ranking = {
                    "requested_method": "P0", "effective_method": "P0",
                    "ordered_candidate_ids": tuple(
                        str(row["candidate_id"]) for row in candidates
                    ),
                    "scores": tuple(), "model_sha256": None,
                    "fallback_reason": None, "ranker_can_set_verdict": False,
                }
            else:
                ranking = self.ranking.rank(method, incident_id, candidates).__dict__
            outcome = self.broker.diagnose(
                incident,
                session_id="IE1-PRODUCT-" + sha256(
                    f"{session_id}:{incident_id}:{method}".encode("utf-8")
                ).hexdigest()[:24],
                candidate_order=ranking["ordered_candidate_ids"],
                ranking_metadata={
                    "requested_method": ranking["requested_method"],
                    "effective_method": ranking["effective_method"],
                    "model_sha256": ranking["model_sha256"],
                    "fallback_reason": ranking["fallback_reason"],
                    "ranker_can_set_verdict": False,
                },
            )
            case = (
                self.case_profiles.get(incident_id)
                or self.onboarding_case_profiles[incident_id]
            )
            baseline = next(
                (row for row in outcome.get("receipts", []) if row.get("role") == "OBSERVED_BASELINE"),
                None,
            )
            trace = [{
                "receipt_id": row.get("receipt_id"),
                "action_id": row.get("action_id"),
                "candidate_id": row.get("candidate_id"),
                "role": row.get("role"),
                "execution_status": row.get("execution_status"),
                "backend": row.get("execution_backend", row.get("backend", "POSTGRESQL")),
                "result_columns": row.get("result_columns", []),
                "result_rows": row.get("result_rows", []),
                "result_row_count": row.get("result_row_count", 0),
                "sql_executions": row.get("sql_executions", 0),
                "wall_ms": row.get("wall_ms", 0),
                "transaction_read_only": row.get("transaction_read_only"),
                "transaction_isolation": row.get("transaction_isolation"),
                "transaction_snapshot_id": row.get("transaction_snapshot_id"),
                "transaction_snapshot_digest": row.get("transaction_snapshot_digest"),
            } for row in outcome.get("receipts", [])]
            snapshot_ids = {
                str(row["transaction_snapshot_id"])
                for row in trace if row.get("transaction_snapshot_id")
            }
            response = {
                "incident_id": incident_id, "method": method,
                "effective_method": ranking["effective_method"],
                "model_sha256": ranking["model_sha256"],
                "ranking_fallback_reason": ranking["fallback_reason"],
                "ranking_scores": list(ranking["scores"]),
                "verdict": outcome.get("verdict"),
                "reasons": outcome.get("reasons", []), "scope": outcome.get("scope"),
                "backend": "POSTGRESQL",
                "target_metric": incident["symptom"].get("target_metric"),
                "observed_result": None if baseline is None else {
                    "columns": baseline.get("result_columns", []),
                    "rows": baseline.get("result_rows", []),
                },
                "expected_result": incident["symptom"].get("authorized_expected_result"),
                "candidate_count": outcome.get("candidate_count", 0),
                "candidates": [{
                    "candidate_id": row["candidate_id"], "family": row["family"],
                    "mechanism": row["mechanism"], "operator_path": row["operator_path"],
                } for row in outcome.get("candidates", [])],
                "assessments": [{
                    "candidate_id": row["candidate_id"], "assessment": row.get("assessment"),
                    "compile_reason": row.get("compile_reason"), "reason": row.get("reason"),
                    "target_was_discrepant": row.get("target_was_discrepant"),
                    "target_recovered": row.get("target_recovered"),
                    "intervention_changed": row.get("intervention_changed"),
                    "protected_controls_passed": row.get("protected_controls_passed"),
                    "all_alternatives_resolved": row.get("all_alternatives_resolved"),
                    "constraint_checks": row.get("constraint_checks", []),
                } for row in outcome.get("proofs", [])],
                "receipt_count": len(outcome.get("receipts", [])),
                "receipt_graph_valid": outcome.get("receipt_graph", {}).get("valid", False),
                "receipt_graph_summary": {
                    "valid": outcome.get("receipt_graph", {}).get("valid", False),
                    "verified_receipt_count": len(outcome.get("receipt_graph", {}).get("verified_receipt_ids", [])),
                    "error_count": len(outcome.get("receipt_graph", {}).get("errors", [])),
                },
                "trace": trace,
                "transaction_snapshot_id": next(iter(snapshot_ids)) if len(snapshot_ids) == 1 else None,
                "same_snapshot_verified": bool(trace) and len(snapshot_ids) == 1,
                "source_write_attempts": outcome.get("source_write_attempts", 0),
                "source_type": "SYNTHETIC_LOCAL",
                "p2_enabled": bool(
                    method == "P2" and ranking["effective_method"] == "P2"
                ),
                "n6_enabled": False,
                "ranker_can_set_verdict": False,
                "request_binding": {
                    "request_id": request_id, "session_id": session_id,
                    "source_snapshot_id": snapshot_id,
                    "contract_version": contract_version, "plan_version": plan_version,
                },
                "receipt_issuer_identity": "DATASENTINEL_REMEDIATION_V2_BROKER",
                "impact": {
                    "potential_reports": case.contract.get("report_mappings", []),
                    "observed_reports": [
                        {
                            "report_id": report_id,
                            "query_evidence": "BROKER_OBSERVED_BASELINE",
                            "registered_plan_id": plan_version,
                            "result_digest": (
                                None if baseline is None else baseline.get("result_digest")
                            ),
                            "target_state": incident["symptom"].get("state"),
                        }
                        for report_id in case.contract.get("report_mappings", [])
                    ] if baseline is not None else [],
                    "observed_state": (
                        "IMPACTED_REGISTERED_REPORT"
                        if incident["symptom"].get("state") == "TARGET_DISCREPANT"
                        else "NO_TARGET_IMPACT_IN_REGISTERED_REPORT"
                    ),
                    "measurement_complete": bool(
                        baseline is not None and case.contract.get("report_mappings", [])
                    ),
                    "measurement_scope": "ACTUAL_REGISTERED_REPORT_QUERY_FROM_BROKER_BASELINE",
                    "verdict_is_not_impact_evidence": True,
                },
            }
            return response

        stored_payload = {**dict(payload), "authenticated_session_id": session_id}
        return self.store.run_once(request_id, stored_payload, execute, binding={
            "request_id": request_id,
            "session_id": session_id,
            "incident_id": incident_id,
            "snapshot_id": snapshot_id,
            "contract_version": contract_version,
            "plan_version": plan_version,
        })


APP: ProductApp | None = None


class Handler(BaseHTTPRequestHandler):
    server_version = "DataSentinelIE1/1.1"

    def _security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'none'; connect-src 'self'; img-src 'self' data:; "
            "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'",
        )

    def _json(self, status: int, value: Mapping[str, Any]) -> None:
        body = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _authenticate_session(self) -> str:
        assert APP is not None
        session_id = self.headers.get("X-DataSentinel-Session", "")
        token = self.headers.get("X-DataSentinel-Token", "")
        APP.sessions.validate(session_id, token)
        return session_id

    def _origin_allowed(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        parsed = urlparse(origin)
        return parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}

    def do_GET(self) -> None:  # noqa: N802
        assert APP is not None
        path = urlparse(self.path).path
        if path == "/":
            body = HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._security_headers()
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/api/health":
            self._json(200, APP.health())
            return
        if path == "/api/capabilities":
            self._json(200, {
                "rankable_structures": ["DIRECT_TWO_CHILD", "DIRECT_THREE_CHILD", "COMPOSITE_KEY", "EVENT_MULTISET", "FILTER_BOOLEAN", "GRAIN_AGGREGATION"],
                "fail_closed_controls": ["CTE_DERIVED_UNSUPPORTED", "BRIDGE_AMBIGUOUS", "CHAIN_UNRESOLVED", "MISSING_EVIDENCE", "CONFLICT", "BUDGET"],
                "arbitrary_sql_api": False, "source_credentials_exposed": False,
            })
            return
        if path == "/api/connectors":
            self._json(200, {"connectors": APP.registry.public_profile()})
            return
        if path == "/api/onboarding/profiles":
            self._json(200, {"profiles": [
                {"profile_id": profile_id, **profile, "accepts_sql": False}
                for profile_id, profile in sorted(APP.onboarding_profiles.items())
            ]})
            return
        if path == "/api/incidents":
            self._json(200, {"incidents": [
                {"incident_id": case.case_id, "structure": case.structure, "source_type": "SYNTHETIC_LOCAL", "contract_id": case.contract["contract_id"]}
                for case in APP.case_profiles.values()
            ]})
            return
        if path.startswith("/api/incidents/"):
            incident_id = path.rsplit("/", 1)[-1]
            case = APP.case_profiles.get(incident_id)
            incident = APP.incidents.get(incident_id)
            if case is None or incident is None:
                self._json(404, {"error": "INCIDENT_NOT_FOUND"})
            else:
                self._json(200, {
                    "incident_id": incident_id,
                    "structure": case.structure,
                    "source": incident["source"],
                    "registered_sql": incident["observed_sql"],
                    "contract": incident["contract"],
                    "symptom": incident["symptom"],
                    "registration": incident["registration"],
                    "scope": "EXPOSED_SYNTHETIC_ENGINEERING_NOT_R3_NOT_PILOT",
                })
            return
        if path == "/api/experiments":
            gate = json.loads((ROOT / "runs/20261204_independent_engine_v1_01/gate_a_engineering.json").read_text(encoding="utf-8"))
            self._json(200, {key: gate[key] for key in ("claim_scope", "case_count", "actual_receipts", "source_write_attempts", "gate_a_status")})
            return
        if path == "/api/reviewer":
            self._json(200, {"stage": "STAGE_1_PREPARATION", "human_reviewer_count": 0, "response_recorded": False})
            return
        if path.startswith("/api/evidence/"):
            incident_id = path.rsplit("/", 1)[-1]
            try:
                session_id = self._authenticate_session()
                result = APP.store.get(incident_id, session_id=session_id)
            except ValueError as exc:
                self._json(401, {"error": str(exc)})
                return
            if result is None:
                self._json(404, {"error": "DIAGNOSIS_NOT_RUN"})
            else:
                self._json(200, result)
            return
        if path.startswith("/api/impact/"):
            incident_id = path.rsplit("/", 1)[-1]
            case = APP.case_profiles.get(incident_id)
            if case is None:
                self._json(404, {"error": "INCIDENT_NOT_FOUND"})
            else:
                self._json(200, {
                    "incident_id": incident_id,
                    "potential_reports": case.contract.get("report_mappings", []),
                    "observed_reports": [],
                    "observed_state": "NOT_MEASURED",
                    "measurement_complete": False,
                    "measurement_scope": "NOT_MEASURED_NO_DIRECT_REPORT_QUERY",
                    "verdict_is_not_impact_evidence": True,
                })
            return
        self._json(404, {"error": "NOT_FOUND"})

    def do_POST(self) -> None:  # noqa: N802
        assert APP is not None
        if not self._origin_allowed():
            self._json(403, {"error": "CROSS_ORIGIN_REQUEST_REJECTED"})
            return
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._json(415, {"error": "APPLICATION_JSON_REQUIRED"})
            return
        length = self.headers.get("Content-Length")
        if length is None or not length.isdigit():
            self._json(411, {"error": "CONTENT_LENGTH_REQUIRED"})
            return
        size = int(length)
        if size > MAX_BODY:
            self._json(413, {"error": "BODY_TOO_LARGE"})
            return
        try:
            payload = json.loads(self.rfile.read(size))
        except Exception:
            self._json(400, {"error": "INVALID_JSON"})
            return
        if not isinstance(payload, Mapping):
            self._json(400, {"error": "JSON_OBJECT_REQUIRED"})
            return
        forbidden = _forbidden_paths(payload)
        if forbidden:
            self._json(400, {"error": "FORBIDDEN_FIELD", "paths": forbidden})
            return
        path = urlparse(self.path).path
        if path == "/api/session":
            if payload != {}:
                self._json(400, {"error": "SESSION_REQUEST_FIELDS_INVALID"})
            else:
                self._json(201, APP.sessions.issue())
            return
        try:
            session_id = self._authenticate_session()
        except ValueError as exc:
            self._json(401, {"error": str(exc)})
            return
        if path == "/api/register":
            if payload != {"profile_id": "IE1-ENGINEERING"}:
                self._json(400, {"error": "ONLY_SERVER_REVIEWED_PROFILE_ALLOWED"})
            else:
                self._json(200, {"registered": True, "profile": APP.registry.public_profile()[0]})
            return
        if path == "/api/onboard":
            if set(payload) != {"profile_id"}:
                self._json(400, {"error": "ONBOARDING_FIELDS_INVALID"})
                return
            try:
                self._json(200, APP.onboard(str(payload["profile_id"])))
            except ValueError as exc:
                self._json(400, {"error": str(exc)})
            return
        if path != "/api/diagnose":
            self._json(404, {"error": "NOT_FOUND"})
            return
        try:
            response, idempotent = APP.diagnose(
                payload, authenticated_session_id=session_id,
            )
            self._json(200, {**response, "idempotent_replay": idempotent})
        except ValueError as exc:
            status = 409 if str(exc) in {
                "IDEMPOTENCY_CONFLICT", "INDETERMINATE_PREVIOUS_ATTEMPT_FAIL_CLOSED",
            } else 400
            self._json(status, {"error": str(exc)})

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> int:
    global APP
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18085)
    parser.add_argument(
        "--enable-frozen-rankers", action="store_true",
        help="Enable controlled P1/P2 ranking-only development mode.",
    )
    args = parser.parse_args()
    if args.host not in {"127.0.0.1", "localhost"}:
        raise SystemExit("LOOPBACK_ONLY")
    APP = ProductApp(enable_frozen_rankers=args.enable_frozen_rankers)
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(json.dumps({"status": "ready", "url": f"http://{args.host}:{args.port}"}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        APP.cleanup()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
