# Tài liệu tham khảo

Danh mục này được sinh từ `docs/research/sources.csv`. Trạng thái truy cập, quyền và giới hạn được giữ theo registry. Không có nguồn mới được tạo hoặc nâng mức kiểm chứng.

## S04. Monte Carlo troubleshooting agent

- Tác giả/tổ chức: Monte Carlo.
- Phiên bản/năm: docs 2026-12-03.
- Loại nguồn: official vendor documentation.
- DOI/URL/đường dẫn: [https://docs.getmontecarlo.com/docs/troubleshooting-agent](https://docs.getmontecarlo.com/docs/troubleshooting-agent).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Multi-hypothesis troubleshooting uses metadata, query logs, metrics, integrations, and lineage.
- Quyền/giấy phép: Proprietary.
- Giới hạn: Vendor claims only; no hands-on comparison.

## S05. DataTrace: Benchmarking Data Agents for Evidence-Grounded Root-Cause Localization

- Tác giả/tổ chức: Kwok; Lin; Luo.
- Phiên bản/năm: 2026; commit 48a89e59b4aeef5a01d5ed68c1a1b4d4dc84a411.
- Loại nguồn: arXiv and official repository.
- DOI/URL/đường dẫn: [https://arxiv.org/abs/2611.18926](https://arxiv.org/abs/2611.18926).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: 83 runnable environments and evidence-grounded RCA; local green-ecommerce warehouse smoke passed.
- Quyền/giấy phép: MIT for repository code.
- Giới hạn: Full benchmark not run; hidden gold fields not used; third-party terms may differ.

## S06. TRACE: Traceable Root-cause Analysis with Calibrated Evidence-grounded agents

- Tác giả/tổ chức: Joshi; DSouza; Jain; Channappagoudar.
- Phiên bản/năm: 2026.
- Loại nguồn: ACL Anthology.
- DOI/URL/đường dẫn: [https://aclanthology.org/2026.emnlp-industry.135/](https://aclanthology.org/2026.emnlp-industry.135/).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Evidence-grounded e-commerce RCA with numerical verification and reviewer feedback.
- Quyền/giấy phép: ACL publication terms.
- Giới hạn: Different workload and private data.

## S07. dbt Data Tests

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: docs 2026-12-03.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://docs.getdbt.com/docs/build/data-tests](https://docs.getdbt.com/docs/build/data-tests).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Generic and singular tests identify failing rows.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Detection is not automatically RCA.

## S08. dbt Model Contracts

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: docs 2026-12-03.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://docs.getdbt.com/docs/mesh/govern/model-contracts](https://docs.getdbt.com/docs/mesh/govern/model-contracts).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Up-front output shape and type guarantees.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Not full business semantics.

## S09. dbt MetricFlow

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: docs 2026-12-03.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://docs.getdbt.com/docs/build/about-metricflow](https://docs.getdbt.com/docs/build/about-metricflow).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Semantic abstractions define and manage metric logic.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Semantic metrics are prior art.

## S10. Understanding symmetric aggregates

- Tác giả/tổ chức: Google Cloud Looker.
- Phiên bản/năm: docs 2026-12-03.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://docs.cloud.google.com/looker/docs/best-practices/understanding-symmetric-aggregates](https://docs.cloud.google.com/looker/docs/best-practices/understanding-symmetric-aggregates).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Existing aggregate fan-out mitigation.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Not independently benchmarked.

## S11. OpenMetadata

- Tác giả/tổ chức: OpenMetadata.
- Phiên bản/năm: repository 2026-12-03.
- Loại nguồn: official repository.
- DOI/URL/đường dẫn: [https://github.com/open-metadata/OpenMetadata](https://github.com/open-metadata/OpenMetadata).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Business semantics and trusted data context platform.
- Quyền/giấy phép: Apache-2.0 repository.
- Giới hạn: No runtime comparison.

## S12. OpenLineage Column Lineage

- Tác giả/tổ chức: OpenLineage.
- Phiên bản/năm: specification 1.55.0.
- Loại nguồn: official specification.
- DOI/URL/đường dẫn: [https://openlineage.io/docs/spec/facets/dataset-facets/column_lineage_facet/](https://openlineage.io/docs/spec/facets/dataset-facets/column_lineage_facet/).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Input-output column dependencies.
- Quyền/giấy phép: Apache-2.0 project.
- Giới hạn: Lineage is not causality.

## S13. Why So or Why No? Functional Causality for Explaining Query Answers

- Tác giả/tổ chức: Meliou; Gatterbauer; Moore; Suciu.
- Phiên bản/năm: 2010.
- Loại nguồn: full paper.
- DOI/URL/đường dẫn: [https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf](https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Query causality and responsibility ranking.
- Quyền/giấy phép: Paper copyright.
- Giới hạn: Theory differs from operational replay.

## S14. Brazilian E-Commerce Public Dataset by Olist

- Tác giả/tổ chức: Olist.
- Phiên bản/năm: Kaggle API snapshot 2026-12-03.
- Loại nguồn: official dataset page and acquired CSVs.
- DOI/URL/đường dẫn: [https://www.kaggle.com/datasets/olistbr/brazilian-ecommerce](https://www.kaggle.com/datasets/olistbr/brazilian-ecommerce).
- Trạng thái registry: `ACQUIRED_AUDITED_R1_SCOPED`.
- Nội dung được source review hỗ trợ: Nine tables acquired; row, null, key, FK, and fan-out checks executed.
- Quyền/giấy phép: CC BY-NC-SA 4.0 as reported by Kaggle.
- Giới hạn: Local academic lane only; product/demo/derivative distribution not legally determined; no native RCA labels.

## S15. Olist Transactional Evidence Benchmark (OTEB)

- Tác giả/tổ chức: Zenodo record authors.
- Phiên bản/năm: metadata 2026-12-03.
- Loại nguồn: Zenodo dataset record.
- DOI/URL/đường dẫn: [https://doi.org/10.5281/zenodo.23121289](https://doi.org/10.5281/zenodo.23121289).
- Trạng thái registry: `LICENSE_CONFLICT_VERIFIED_NOT_ACQUIRED`.
- Nội dung được source review hỗ trợ: Candidate benchmark asset.
- Quyền/giấy phép: Description: CC BY-NC-SA 4.0; structured Zenodo license: CC BY 4.0.
- Giới hạn: Internal rights conflict; do not acquire or use until clarified.

## S23. CC BY-NC-SA 4.0 deed and FAQ

- Tác giả/tổ chức: Creative Commons.
- Phiên bản/năm: 4.0.
- Loại nguồn: official license documentation.
- DOI/URL/đường dẫn: [https://creativecommons.org/licenses/by-nc-sa/4.0/](https://creativecommons.org/licenses/by-nc-sa/4.0/).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Attribution, noncommercial, and share-alike conditions.
- Quyền/giấy phép: CC BY-NC-SA 4.0.
- Giới hạn: Not legal advice; competition/product classification pending.

## S24. LightGBM LGBMRanker

- Tác giả/tổ chức: LightGBM project.
- Phiên bản/năm: docs 4.7.0.
- Loại nguồn: official API documentation.
- DOI/URL/đường dẫn: [https://lightgbm.readthedocs.io/en/latest/pythonapi/lightgbm.LGBMRanker.html](https://lightgbm.readthedocs.io/en/latest/pythonapi/lightgbm.LGBMRanker.html).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Ranking estimator and lambdarank objective.
- Quyền/giấy phép: MIT project.
- Giới hạn: No model trained and no dataset passed the ML data gate.

## S25. GroupKFold

- Tác giả/tổ chức: scikit-learn project.
- Phiên bản/năm: docs 1.9.1.
- Loại nguồn: official API documentation.
- DOI/URL/đường dẫn: [https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupKFold.html](https://scikit-learn.org/stable/modules/generated/sklearn.model_selection.GroupKFold.html).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Non-overlapping groups across folds.
- Quyền/giấy phép: BSD-3-Clause project.
- Giới hạn: A primitive for grouping; not a complete leakage audit.

## S26. A Learning-to-Rank Based Fault Localization Approach using Likely Invariants

- Tác giả/tổ chức: Le; Lo; Le Goues; Grunske.
- Phiên bản/năm: 2016.
- Loại nguồn: ISSTA proceeding.
- DOI/URL/đường dẫn: [https://doi.org/10.1145/2931037.2931049](https://doi.org/10.1145/2931037.2931049).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Savant ranks faulty methods using invariant differences and suspiciousness.
- Quyền/giấy phép: CC BY-NC-ND 4.0 accepted version.
- Giới hạn: Defects4J software faults, not SQL RCA.

## S27. Active Probing Strategies for Problem Diagnosis

- Tác giả/tổ chức: Brodie; Rish; Ma; Odintsova.
- Phiên bản/năm: 2003.
- Loại nguồn: IJCAI proceeding.
- DOI/URL/đường dẫn: [https://ijcai.org/proceedings/2003/189](https://ijcai.org/proceedings/2003/189).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Dynamic cost-aware probe selection.
- Quyền/giấy phép: IJCAI copyright.
- Giới hạn: Distributed-systems workload.

## S28. Efficient Differential Diagnosis using Cost-aware Active Testing

- Tác giả/tổ chức: van Gerwen; Barbini; Borth; Passmann.
- Phiên bản/năm: 2024.
- Loại nguồn: IJPHM.
- DOI/URL/đường dẫn: [https://doi.org/10.36001/ijphm.2024.v15i3.3849](https://doi.org/10.36001/ijphm.2024.v15i3.3849).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Cost-aware observations, tests, and interventions.
- Quyền/giấy phép: Journal terms.
- Giới hạn: Cyber-physical evaluation.

## S29. Jaffle Shop Generator

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: commit 01c0e8370f1855a86b740fc2e7c4b910cc7f52b8.
- Loại nguồn: official repository.
- DOI/URL/đường dẫn: [https://github.com/dbt-labs/jaffle-shop-generator](https://github.com/dbt-labs/jaffle-shop-generator).
- Trạng thái registry: `SOURCE_PINNED_DATA_NOT_GENERATED`.
- Nội dung được source review hỗ trợ: Synthetic commerce data generator.
- Quyền/giấy phép: Apache-2.0 source.
- Giới hạn: Output is non-idempotent; generated snapshot rights not established.

## S30. BPI Challenge 2019

- Tác giả/tổ chức: TU/e and 4TU.ResearchData.
- Phiên bản/năm: 2019.
- Loại nguồn: official institutional metadata.
- DOI/URL/đường dẫn: [https://doi.org/10.4121/uuid:d06aff4b-79f0-45e6-8ec8-e19730c248f1](https://doi.org/10.4121/uuid:d06aff4b-79f0-45e6-8ec8-e19730c248f1).
- Trạng thái registry: `RIGHTS_METADATA_VERIFIED_NOT_DOWNLOADED`.
- Nội dung được source review hỗ trợ: Purchase-order event log scope and published counts.
- Quyền/giấy phép: CC BY 4.0 in DataCite rightsList.
- Giới hạn: Metadata only; not downloaded/audited; no SQL RCA labels.

## S31. Living Context Graphs: Continual Semantic Learning for Enterprise Data Reasoning

- Tác giả/tổ chức: Agrawal; Srivastava; Gujar; Kumar; Gupta.
- Phiên bản/năm: 2026 v1.
- Loại nguồn: arXiv preprint.
- DOI/URL/đường dẫn: [https://arxiv.org/abs/2611.20976](https://arxiv.org/abs/2611.20976).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Continual semantic context and concept graph; author-reported text-to-SQL evaluation.
- Quyền/giấy phép: arXiv distribution license.
- Giới hạn: Preprint; not RCA; results not reproduced.

## S32. Jaffle Shop Data

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: repository checked 2026-12-03.
- Loại nguồn: official GitHub repository.
- DOI/URL/đường dẫn: [https://github.com/dbt-labs/jaffle-shop-data](https://github.com/dbt-labs/jaffle-shop-data).
- Trạng thái registry: `LICENSE_NOT_FOUND_NOT_ACQUIRED`.
- Nội dung được source review hỗ trợ: Sample data repository exists separately from generator.
- Quyền/giấy phép: No detected license.
- Giới hạn: Do not infer output/data rights from the generator Apache-2.0 license.

## S33. DataSentinel Batch 07 local execution artefacts

- Tác giả/tổ chức: DataSentinel project.
- Phiên bản/năm: 2026-12-03.
- Loại nguồn: local measured evidence.
- DOI/URL/đường dẫn: `runs/20261203_batch07/`.
- Trạng thái registry: `MEASURED_LOCAL`.
- Nội dung được source review hỗ trợ: Two-family relational development canary.
- Quyền/giấy phép: Project-owned synthetic artefacts.
- Giới hạn: Not external research; not holdout or human adjudication.

## S34. DataSentinel Batch 08 local oracle-free execution artefacts

- Tác giả/tổ chức: DataSentinel project.
- Phiên bản/năm: 2026-12-03.
- Loại nguồn: local measured evidence.
- DOI/URL/đường dẫn: `runs/20261203_batch08/`.
- Trạng thái registry: `MEASURED_LOCAL`.
- Nội dung được source review hỗ trợ: Supported-subset no-oracle execution with strict receipt plans.
- Quyền/giấy phép: Project-owned synthetic artefacts.
- Giới hạn: Not external research; one base world; not a benchmark holdout or human adjudication.

## S35. DataSentinel Batch 09 local supported-scope artefacts

- Tác giả/tổ chức: DataSentinel project.
- Phiên bản/năm: 2026-12-03.
- Loại nguồn: local measured evidence.
- DOI/URL/đường dẫn: `runs/20261203_batch09/`.
- Trạng thái registry: `MEASURED_LOCAL`.
- Nội dung được source review hỗ trợ: Three-world F03 engineering execution lane.
- Quyền/giấy phép: Project-owned synthetic artefacts.
- Giới hạn: Not external research; not benchmark/holdout/human adjudication.

## S36. DataTrace: Benchmarking Data Agents for Evidence-Grounded Root-Cause Localization

- Tác giả/tổ chức: Kwok; Lin; Luo.
- Phiên bản/năm: arXiv v1 2026-11-13.
- Loại nguồn: primary preprint full HTML.
- DOI/URL/đường dẫn: [https://arxiv.org/html/2611.18926v1](https://arxiv.org/html/2611.18926v1).
- Trạng thái registry: `SOURCE_VERIFIED_FULL_TEXT`.
- Nội dung được source review hỗ trợ: Typed provenance graph; 83 runnable environments; separate root-cause correctness and inspected evidence coverage.
- Quyền/giấy phép: CC BY 4.0 on arXiv page.
- Giới hạn: Author-reported preprint results; no DataSentinel reproduction or same-protocol comparison.

## S37. TRACE: Traceable Root-cause Analysis with Calibrated Evidence-grounded agents

- Tác giả/tổ chức: Joshi; DSouza; Jain; Channappagoudar.
- Phiên bản/năm: EMNLP Industry 2026.
- Loại nguồn: ACL Anthology primary publication page.
- DOI/URL/đường dẫn: [https://aclanthology.org/2026.emnlp-industry.135/](https://aclanthology.org/2026.emnlp-industry.135/).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Evidence-grounded RCA for e-commerce metrics with numerical evidence and reviewer feedback.
- Quyền/giấy phép: ACL Anthology publication terms.
- Giới hạn: Different task/private corpus; page-level review does not reproduce reported results.

## S38. Adaptive diagnosis in distributed systems

- Tác giả/tổ chức: Rish; Brodie; Ma; Odintsova; Beygelzimer; Grabarnik; Hernandez.
- Phiên bản/năm: 2005.
- Loại nguồn: IBM Research primary publication page.
- DOI/URL/đường dẫn: [https://doi.org/10.1109/TNN.2005.853423](https://doi.org/10.1109/TNN.2005.853423).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Active selection of informative end-to-end probes with cost and noisy-probe analysis.
- Quyền/giấy phép: IEEE copyright.
- Giới hạn: Distributed-systems diagnosis; reported reductions are not transferable benchmark results for DataSentinel.

## S39. MetricFlow join logic

- Tác giả/tổ chức: dbt Labs.
- Phiên bản/năm: current docs retrieved 2026-12-04.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://docs.getdbt.com/docs/build/join-logic](https://docs.getdbt.com/docs/build/join-logic).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: MetricFlow documents fan-out/chasm join restrictions using primary/unique/foreign entity semantics.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Prevention semantics are prior art; not a root-cause benchmark.

## S40. Understanding symmetric aggregates

- Tác giả/tổ chức: Google Cloud Looker.
- Phiên bản/năm: current docs retrieved 2026-12-04.
- Loại nguồn: official documentation.
- DOI/URL/đường dẫn: [https://cloud.google.com/looker/docs/best-practices/understanding-symmetric-aggregates](https://cloud.google.com/looker/docs/best-practices/understanding-symmetric-aggregates).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Symmetric aggregates mitigate joined-table double counting when primary keys and join relationships are modeled correctly.
- Quyền/giấy phép: Documentation terms.
- Giới hạn: Vendor documentation; no independent DataSentinel comparison; performance cost is acknowledged.

## S41. Monte Carlo Bayes

- Tác giả/tổ chức: Monte Carlo.
- Phiên bản/năm: docs updated 2026-11-27.
- Loại nguồn: official vendor documentation.
- DOI/URL/đường dẫn: [https://docs.getmontecarlo.com/docs/bayes](https://docs.getmontecarlo.com/docs/bayes).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Bayes documents alert triage/troubleshooting and related monitoring tasks.
- Quyền/giấy phép: Proprietary.
- Giới hạn: Vendor capability claims only; page supplies no independent benchmark.

## S42. Column Level Lineage Dataset Facet

- Tác giả/tổ chức: OpenLineage.
- Phiên bản/năm: specification 1.55.0.
- Loại nguồn: official specification.
- DOI/URL/đường dẫn: [https://openlineage.io/docs/spec/facets/dataset-facets/column_lineage_facet/](https://openlineage.io/docs/spec/facets/dataset-facets/column_lineage_facet/).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Column-level lineage records fine-grained input-field dependencies and transformation descriptions.
- Quyền/giấy phép: Apache-2.0 project.
- Giới hạn: Lineage metadata alone does not establish fault causality or completeness.

## S43. Why so? or Why no? Functional Causality for Explaining Query Answers

- Tác giả/tổ chức: Meliou; Gatterbauer; Moore; Suciu.
- Phiên bản/năm: 2010.
- Loại nguồn: author-hosted full paper.
- DOI/URL/đường dẫn: [https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf](https://people.cs.umass.edu/~ameli/projects/causality/papers/MUD2010.pdf).
- Trạng thái registry: `SOURCE_VERIFIED_FULL_TEXT`.
- Nội dung được source review hỗ trợ: Formal actual-cause and responsibility treatment for query answers/non-answers.
- Quyền/giấy phép: Paper copyright.
- Giới hạn: Formal query causality differs from operational sandbox repair and source-integrity proof.

## S44. OpenMetadata official repository

- Tác giả/tổ chức: OpenMetadata.
- Phiên bản/năm: repository page retrieved 2026-12-04.
- Loại nguồn: official repository.
- DOI/URL/đường dẫn: [https://github.com/open-metadata/OpenMetadata](https://github.com/open-metadata/OpenMetadata).
- Trạng thái registry: `SOURCE_VERIFIED`.
- Nội dung được source review hỗ trợ: Open platform covers trusted data context/business semantics and related metadata capabilities.
- Quyền/giấy phép: Apache-2.0 repository.
- Giới hạn: Repository capability inventory is not an independent runtime comparison.

## Crosswalk sử dụng

Crosswalk chi tiết nằm trong `tables/source_crosswalk.csv` và `NOVELTY_AND_SOURCE_CROSSWALK.md`. Các kết quả do tác giả/vendor công bố không được trình bày như phép đo DataSentinel.
