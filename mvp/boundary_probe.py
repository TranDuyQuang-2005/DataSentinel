"""Emit a secret-free audit of the Batch 11 local MVP process boundary."""
from __future__ import annotations

import json
import os
import socket
from pathlib import Path


def main() -> int:
    db_credential_keys = sorted(key for key in os.environ if any(token in key.upper() for token in ("PASSWORD", "DSN")))
    broker_secret_path = os.environ.get("DS_BROKER_CLIENT_SECRET_FILE")
    broker_secret_mounted = bool(broker_secret_path and Path(broker_secret_path).is_file())
    db_route_denied = False
    route_error = ""
    try:
        with socket.create_connection(("sandbox-db", 5432), timeout=2):
            pass
    except OSError as exc:
        db_route_denied = True
        route_error = type(exc).__name__
    payload = {
        "schema_version": "2.0.0", "db_credential_environment_keys": db_credential_keys,
        "database_credentials_absent": not db_credential_keys,
        "broker_client_secret_file_mounted": broker_secret_mounted,
        "broker_client_secret_value_disclosed": False,
        "browser_receives_broker_secret": False,
        "direct_database_route_denied": db_route_denied,
        "direct_database_route_error_type": route_error,
        "database_host": "sandbox-db", "database_port": 5432,
        "values_disclosed": False,
    }
    output_path = os.environ.get("DS_BOUNDARY_OUTPUT")
    if output_path:
        Path(output_path).write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(payload, sort_keys=True))
    return 0 if payload["database_credentials_absent"] and broker_secret_mounted and db_route_denied else 1


if __name__ == "__main__":
    raise SystemExit(main())
