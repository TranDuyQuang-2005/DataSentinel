# Batch 09 MVP foundation

Trạng thái: `RUNNABLE_ENGINEERING_DEMO / G5_NOT_PASS / NO_DEPLOY`.

CLI `scripts/run_batch09_runtime.py` nhận public incident bundle và broker URL qua `DS_PUBLIC_BUNDLE`/`DS_BROKER_URL`, tự sinh/xếp hạng candidates, gửi registered plan tới broker và in JSON gồm vị trí operator, rationale, evidence receipts, before/after/control outcomes, cost và verdict. Không có expected verdict hoặc evaluator label trong CLI.

Supported hiện tại: O2C aggregate SQL dạng SELECT có parent và hai declared one-to-many children, filter/cohort contract chuẩn, composite fan-out repair bằng preaggregation, full-relational contract evidence và fail-closed ambiguity.

Unsupported: arbitrary SQL, CTE/HAVING/QUALIFY/LIMIT patch shapes, F01/F02/F04/F05 repairs, source writes, missing-row reconstruction, aggregates-only raw-data product mode, UI/deployment, production scale/concurrency, ML ranking và adaptive probes. CLI là demo kỹ thuật từ data thật trong fixture PostgreSQL; không phải performance claim hay G5 completion.
