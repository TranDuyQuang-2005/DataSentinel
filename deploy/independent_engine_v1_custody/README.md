# Gate B custody boundary

Trạng thái của cấu hình này là `PROJECT_DESIGN` cho bàn giao và
`MEASURED` chỉ đối với lần rehearsal do
`scripts/run_independent_engine_v1_gate_b.py` ghi lại.

Bốn role dùng filesystem, mount, secret và network riêng. Runtime chỉ nhận
public contract, runtime identity và ba module runtime công khai; không mount
vault/reference, private labels, evaluator credential, broker credential,
Docker socket hay database credential. Broker không mount private labels.
Evaluator không mount vault/reference. Custodian vault không chứa mã runtime.

Chạy rehearsal cục bộ (không pull image, không dùng cloud):

```powershell
python -B scripts/run_independent_engine_v1_gate_b.py
python -B -m pytest -p no:cacheprovider -q tests/test_independent_engine_gate_b.py
```

Script tạo canary ngẫu nhiên trong `.state/`, build từ Python image đã có cục
bộ, tạo ba Docker internal network, chạy bốn container non-root/read-only,
kiểm tra negative access và xóa container/network/canary trong `finally`.
Artefact chỉ giữ digest và access outcome, không giữ secret value hoặc private
content.

Điều kiện chủ dự án/custodian còn phải thực hiện trước khi Gate B có thể PASS:

1. Chỉ định custodian độc lập thật và ghi identity/authority ngoài runtime.
2. Custodian tự tạo credential/reference commitment, không chuyển raw gold cho
   runtime/broker.
3. Custodian xác nhận manifest/hashes và ký biên bản bàn giao ngoài tiến trình
   này; AI không được tự xác nhận.
4. Thực hiện lại rehearsal bằng workspace custody do custodian kiểm soát.
5. Human reviewer vẫn là quy trình riêng; rehearsal này không tạo reviewer.

Không đặt real secret, gold label, reference SQL hoặc private world trong thư
mục `deploy/` hay Git.
