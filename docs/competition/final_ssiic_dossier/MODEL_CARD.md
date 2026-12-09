# Model card - P1/P2 frozen ranking

Trạng thái: `PASS_RANKING_ONLY`

| Model | SHA-256 | Recall@1 | Recall@3 | Quyền hạn |
|---|---|---:|---:|---|
| P1 Logistic Regression | `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f` | 16/24 | 24/24 | Ranking only |
| P2 LightGBM Ranker | `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b` | 19/24 | 24/24 | Ranking only |

## Intended use

P1/P2 sắp thứ tự candidate trước investigation. P0/BCRV và broker mới được kiểm tra receipt graph, target recovery, protected constraints, alternatives và evidence validity.

## Inputs

`MEASURED` Model dùng feature public pre-replay đã khóa. Runtime model không đọc gold, post-replay feature, reference SQL, hidden labels hoặc private evaluator output.

## Kết quả và giới hạn

`MEASURED` P2 đạt Recall@1 19/24, cao hơn P0/P1 16/24 trên exposed development validation. Số lần fit/retrain/update trong chương trình freeze bằng 0.

`NOT_VERIFIED` Kết quả ranking không chứng minh final verification improvement, GSDR, statistical superiority, external generalization hoặc production benefit. Trong shared-receipt evaluation, ranking order không thay đổi receipt execution và B4/P0/P1/P2 đều dùng full shared evidence.

## Fallback và safety

P0 là mặc định. Lỗi model không được mở rộng verification authority. N6 tắt. Không model nào được đặt `VERIFIED_IN_SCOPE`.
