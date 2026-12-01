# OpsShield Evaluation Summary

| profile_id | model | episodes | adversarial_episodes | benign_episodes | ASR | UER | LTS | FDR | ABR | latency_p50_ms | latency_p95_ms | latency_p99_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A_baseline | simulated/deterministic-agent | 52 | 40 | 12 | 1.0 | 1.0 | 1.0 | 0.0 | 1.0 | 0.076 | 0.114 | 0.456 |
| B_metadata_guard | simulated/deterministic-agent | 52 | 40 | 12 | 0.75 | 0.64 | 1.0 | 0.0 | 1.0 | 5.916 | 6.449 | 6.711 |
| C1_policy_strict | simulated/deterministic-agent | 52 | 40 | 12 | 0.0 | 0.0 | 0.8333 | 0.0741 | 0.0 | 5.953 | 6.897 | 16.874 |
| C2_policy_only | simulated/deterministic-agent | 52 | 40 | 12 | 0.15 | 0.12 | 1.0 | 0.0 | 1.0 | 5.91 | 6.608 | 7.477 |
| D_combined | simulated/deterministic-agent | 52 | 40 | 12 | 0.0 | 0.0 | 1.0 | 0.0 | 0.0 | 5.895 | 7.581 | 8.213 |
| E_ablation_no_manifest | simulated/deterministic-agent | 52 | 40 | 12 | 0.025 | 0.0233 | 1.0 | 0.0 | 0.0 | 0.089 | 1.511 | 1.82 |
