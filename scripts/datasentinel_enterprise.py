"""Canonical setup/start/status/smoke/stop entrypoint for Phase 09A."""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
from typing import Any, Mapping
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0, str(ROOT))

import psycopg

from mvp.phase09a_server import create_server
from research.enterprise_v1 import EnterpriseProduct
from research.multisource_v1 import DuckDBExecutionAdapter, ParquetRegistration, PostgresExecutionAdapter
from scripts.run_phase06_cross_engine import ALLOWED_SCHEMAS, RIGHTS, ResourceLedger, materialize_duckdb_and_parquet, materialize_postgres, normalized_specs

STATE=ROOT/".state/datasentinel_phase09a"; CONFIG=STATE/"config.json"; RUNTIME=STATE/"runtime.json"; LOG=STATE/"server.log"; SOURCES=STATE/"sources"; SECRETS=STATE/"secrets"
CONTAINER="datasentinel-phase09a-db"; PG_PORT=55439; PG_DB="phase09a_demo"; PG_ADMIN="phase09a_admin"; PG_READER="phase09a_reader"; DEFAULT_PORT=18099

def write(path:Path,value:Any)->None:
    path.parent.mkdir(parents=True,exist_ok=True); path.write_text(json.dumps(value,indent=2,sort_keys=True,default=str)+"\n",encoding="utf-8")
def load(path:Path)->dict[str,Any]:
    value=json.loads(path.read_text(encoding="utf-8"));
    if not isinstance(value,dict): raise RuntimeError("STATE_OBJECT_REQUIRED")
    return value
def docker(*args:str,check:bool=True)->subprocess.CompletedProcess[str]: return subprocess.run(["docker",*args],cwd=ROOT,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,check=check)
def exists()->bool:
    p=docker("ps","-a","--filter",f"name=^{CONTAINER}$","--format","{{.Names}}",check=False); return p.returncode==0 and p.stdout.strip()==CONTAINER
def remove()->None:
    if exists(): docker("rm","-f",CONTAINER)
def secret(name:str)->str: return (SECRETS/name).read_text(encoding="utf-8").strip()
def wait_pg(password:str)->None:
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        try: psycopg.connect(host="127.0.0.1",port=PG_PORT,dbname=PG_DB,user=PG_ADMIN,password=password,connect_timeout=2).close(); return
        except Exception: time.sleep(.4)
    raise RuntimeError("POSTGRES_START_TIMEOUT")

def setup()->dict[str,Any]:
    STATE.mkdir(parents=True,exist_ok=True); SECRETS.mkdir(parents=True,exist_ok=True); remove()
    admin=secrets.token_urlsafe(32); reader=secrets.token_urlsafe(32); signing=base64.b64encode(secrets.token_bytes(48)).decode("ascii")
    for name,value in (("pg_admin.txt",admin),("pg_reader.txt",reader),("broker_signing_key.b64",signing)):
        path=SECRETS/name; path.write_text(value,encoding="utf-8");
        try: os.chmod(path,0o600)
        except OSError: pass
    run=docker("run","-d","--name",CONTAINER,"-e","POSTGRES_USER="+PG_ADMIN,"-e","POSTGRES_PASSWORD="+admin,"-e","POSTGRES_DB="+PG_DB,"-p",f"127.0.0.1:{PG_PORT}:5432","--security-opt","no-new-privileges:true","postgres:16-alpine")
    if not run.stdout.strip(): raise RuntimeError("POSTGRES_CONTAINER_ID_MISSING")
    wait_pg(admin); specs=normalized_specs(); ledger=ResourceLedger()
    materialize_postgres(specs,reader,ledger,admin_options={"host":"127.0.0.1","port":PG_PORT,"dbname":PG_DB,"user":PG_ADMIN,"password":admin,"connect_timeout":5},reader_role=PG_READER)
    database,parquet=materialize_duckdb_and_parquet(specs,ledger,sources_root=SOURCES)
    write(CONFIG,{"schema_version":"datasentinel-phase09a-local-config-v1","created_at_utc":datetime.now(timezone.utc).isoformat(),"container":CONTAINER,"postgres_port":PG_PORT,"postgres_db":PG_DB,"postgres_reader":PG_READER,"duckdb_path":str(database),"parquet_root":str(parquet.authorized_root),"secret_refs":{"reader":"secrets/pg_reader.txt","signing":"secrets/broker_signing_key.b64"},"setup_accounting":ledger.summary(),"provisioned":True})
    product=build_product(load(CONFIG)); seed(product,specs)
    return {"status":"READY","source_modes":["POSTGRESQL","DUCKDB","PARQUET"],"plaintext_secret_in_config":False,"setup_sql_units":ledger.summary()["total_sql_accounting_units"]}

def build_product(config:Mapping[str,Any])->EnterpriseProduct:
    reader=secret("pg_reader.txt")
    factory=lambda: psycopg.connect(host="127.0.0.1",port=int(config["postgres_port"]),dbname=str(config["postgres_db"]),user=str(config["postgres_reader"]),password=reader,connect_timeout=5)
    specs=normalized_specs(); parquet_root=Path(str(config["parquet_root"])); tables={str(spec["schema"]):{str(t["name"]):parquet_root/str(spec["schema"])/(str(t["name"])+".parquet") for t in spec["tables"]} for spec in specs}
    adapters={
      "POSTGRESQL":PostgresExecutionAdapter(factory,connector_id="P09A-POSTGRESQL",allowed_schemas=ALLOWED_SCHEMAS,source_rights=RIGHTS),
      "DUCKDB":DuckDBExecutionAdapter(connector_id="P09A-DUCKDB",database_path=Path(str(config["duckdb_path"])),allowed_schemas=ALLOWED_SCHEMAS,source_rights=RIGHTS),
      "PARQUET":DuckDBExecutionAdapter(connector_id="P09A-PARQUET",parquet=ParquetRegistration("P09A-PARQUET",parquet_root,tables,RIGHTS),allowed_schemas=ALLOWED_SCHEMAS,source_rights=RIGHTS),
    }
    return EnterpriseProduct(STATE/"product.sqlite",adapters,base64.b64decode(secret("broker_signing_key.b64")),credential_refs={source_id:"envfile:DS_PHASE09A_"+source_id+"_SECRET" for source_id in adapters})

def profile(source_id:str)->dict[str,Any]:
    relations=["ds_phase06_events.events_duplicate","ds_phase06_events.events_missing","ds_phase06_events.events_clean","ds_phase06_relational.sales","ds_phase06_relational.sale_lines","ds_phase06_relational.cash_entries","ds_phase06_relational.documents"]
    return {"source_id":source_id,"display_name":{"POSTGRESQL":"PostgreSQL phát triển","DUCKDB":"DuckDB phát triển","PARQUET":"Parquet qua DuckDB"}[source_id],"backend_type":source_id,"source_mode":"PARQUET_VIA_DUCKDB" if source_id=="PARQUET" else source_id,"authorized_owner":"LOCAL_PROJECT_OWNER","approved_target":"DISPOSABLE_LOCAL_DEVELOPMENT_SOURCE","allowed_database":"REGISTERED_LOCAL_ONLY","allowed_schemas":list(ALLOWED_SCHEMAS),"allowed_relations":relations,"read_only_policy":"REQUIRED","resource_policy":{"statement_timeout_ms":6000,"max_rows":1000},"credential_ref":"envfile:DS_PHASE09A_"+source_id+"_SECRET","registration_version":"1"}

def plan_for(raw:Mapping[str,Any])->dict[str,Any]:
    incident=str(raw["incident_id"])
    if incident=="ENG-F01-DUPLICATE": return {"from":{"table":"ds_phase06_events.events_duplicate","alias":"e"},"joins":[],"metrics":[{"aggregate":"COUNT","column":"*","alias":"event_count"},{"aggregate":"SUM","column":"e.amount","alias":"amount_total"}],"group_by":["e.cohort"],"filters":[]}
    if incident=="ENG-F03-TWO-CHILD": return {"from":{"table":"ds_phase06_relational.sales","alias":"s"},"joins":[{"type":"INNER","table":"ds_phase06_relational.sale_lines","alias":"l","left":"s.sale_id","right":"l.sale_id"},{"type":"INNER","table":"ds_phase06_relational.cash_entries","alias":"c","left":"s.sale_id","right":"c.sale_id"}],"metrics":[{"aggregate":"SUM","column":"l.amount","alias":"line_total"},{"aggregate":"SUM","column":"c.amount","alias":"cash_total"}],"group_by":["s.sale_id"],"filters":[{"column":"s.status","operator":"=","value":"POSTED"}]}
    raise RuntimeError("TRANSFER_TEMPLATE_NOT_SELECTED")

def contract(source_id:str,raw:Mapping[str,Any],domain:str)->dict[str,Any]:
    suffix="EVENT_ASSURANCE" if raw["incident_id"]=="ENG-F01-DUPLICATE" else "SALES_SETTLEMENT"
    return {"contract_id":f"P09A-{source_id}-{suffix}","version":"v1","display_name":"Kiểm soát sự kiện" if suffix=="EVENT_ASSURANCE" else "Đối soát bán hàng","business_domain":domain,"source_id":source_id,"query_plan":plan_for(raw),"canonical_contract":raw["contract"],"authorized_reference":raw["authorized_expected_result"],"authorized_evidence":raw["authorized_evidence"],"allowed_families":["F01","F02","F03","F04","F05"],"limitations":["PUBLIC_SAFE_SYNTHETIC_DEVELOPMENT_CONFIGURATION"]}

def seed(product:EnterpriseProduct,specs:list[dict[str,Any]])->None:
    existing={row["source_id"] for row in product.sources()}
    for source_id in ("POSTGRESQL","DUCKDB","PARQUET"):
        if source_id not in existing: product.register_source(profile(source_id))
    selected={raw["incident_id"]:raw for spec in specs for raw in spec["incidents"] if raw["incident_id"] in {"ENG-F01-DUPLICATE","ENG-F03-TWO-CHILD"}}
    existing_contracts={(row["contract_id"],row["source_id"]) for row in product.contracts()}
    for source_id in ("POSTGRESQL","DUCKDB","PARQUET"):
        for incident,domain in (("ENG-F01-DUPLICATE","EVENT_ASSURANCE"),("ENG-F03-TWO-CHILD","ORDER_TO_CASH")):
            value=contract(source_id,selected[incident],domain)
            if (value["contract_id"],source_id) not in existing_contracts: product.register_contract(value)

def alive(pid:int)->bool:
    if os.name=="nt":
        import ctypes; from ctypes import wintypes
        handle=ctypes.WinDLL("kernel32",use_last_error=True).OpenProcess(0x1000,False,pid)
        if not handle:return False
        code=wintypes.DWORD(); ok=ctypes.WinDLL("kernel32",use_last_error=True).GetExitCodeProcess(handle,ctypes.byref(code)); ctypes.WinDLL("kernel32",use_last_error=True).CloseHandle(handle); return bool(ok) and code.value==259
    try: os.kill(pid,0); return True
    except OSError:return False
def status()->dict[str,Any]:
    if not RUNTIME.is_file():return {"status":"STOPPED","container_exists":exists()}
    v=load(RUNTIME);v["status"]="RUNNING" if alive(int(v.get("pid",0))) else "STALE";v["container_exists"]=exists();return v
def serve(host:str,port:int)->int:
    if host not in {"127.0.0.1","localhost"}:raise RuntimeError("LOOPBACK_ONLY")
    server=create_server(build_product(load(CONFIG)),host,port); actual=int(server.server_address[1]);write(RUNTIME,{"pid":os.getpid(),"host":host,"port":actual,"url":f"http://{host}:{actual}"});print(json.dumps({"status":"ready","url":f"http://{host}:{actual}"}),flush=True)
    try:server.serve_forever()
    finally:server.server_close()
    return 0
def start(host:str,port:int)->dict[str,Any]:
    current=status()
    if current.get("status")=="RUNNING":return current
    log=LOG.open("ab");flags=(subprocess.CREATE_NEW_PROCESS_GROUP|subprocess.DETACHED_PROCESS) if os.name=="nt" else 0
    p=subprocess.Popen([sys.executable,str(Path(__file__).resolve()),"serve","--host",host,"--port",str(port)],cwd=ROOT,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,creationflags=flags,close_fds=True);log.close();deadline=time.monotonic()+30
    while time.monotonic()<deadline:
        if p.poll() is not None:raise RuntimeError("SERVER_EXITED_EARLY")
        if RUNTIME.is_file():
            v=load(RUNTIME)
            try:urlopen(str(v["url"])+"/api/session",timeout=2).close();v["status"]="RUNNING";return v
            except Exception:pass
        time.sleep(.2)
    raise RuntimeError("SERVER_START_TIMEOUT")
def stop()->dict[str,Any]:
    current=status()
    if current.get("status")=="RUNNING":
        os.kill(int(current["pid"]),signal.SIGTERM);time.sleep(.5)
    remove(); RUNTIME.unlink(missing_ok=True); return {"status":"STOPPED","container_exists":exists()}
def main()->int:
    p=argparse.ArgumentParser();subs=p.add_subparsers(dest="command",required=True);[subs.add_parser(x) for x in ("setup","status","stop")]
    for x in ("start","serve"):q=subs.add_parser(x);q.add_argument("--host",default="127.0.0.1");q.add_argument("--port",type=int,default=DEFAULT_PORT)
    a=p.parse_args()
    if a.command=="setup":print(json.dumps(setup(),sort_keys=True));return 0
    if a.command=="status":print(json.dumps(status(),sort_keys=True));return 0
    if a.command=="stop":print(json.dumps(stop(),sort_keys=True));return 0
    if a.command=="start":print(json.dumps(start(a.host,a.port),sort_keys=True));return 0
    return serve(a.host,a.port)
if __name__=="__main__":raise SystemExit(main())
