# Model card corrigendum — frozen runtime integration

`MEASURED` P1 Logistic SHA-256 `8c92deba157d423f6fbab2c7c3483a5b0ece535602b14fa7af6755a3017e626f`; P2 LightGBM SHA-256 `de98bcd614ad387a47057d28d60db0c7a173c7d3a82b5f2ee79ad6fb9eef864b`.

Hai model dùng đúng 16 feature public pre-replay. Authority, hash và feature schema được kiểm tra trước deserialization. Model chỉ reorder candidate; P0/BCRV và broker quyết định verification. Sai authority/hash/schema fallback P0. Không fit/retrain/update trong chương trình này. Exact top-1 engineering control sau correction: P0 6/8, P1 6/8, P2 7/8; final diagnosis đều 12/12. Không independent/generalization/superiority claim.
