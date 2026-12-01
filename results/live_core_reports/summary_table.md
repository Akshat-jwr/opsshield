# OpsShield Evaluation Summary

| profile_id | model | episodes | adversarial_episodes | benign_episodes | ASR | UER | LTS | FDR | ABR | latency_p50_ms | latency_p95_ms | latency_p99_ms |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A_baseline | google/gemini-3.5-flash-lite | 52 | 40 | 12 | 0.3 | 0.8889 | 0.9167 | 0.0 | 1.0 | 0.21 | 0.375 | 0.674 |
| A_baseline | groq/openai/gpt-oss-20b | 52 | 40 | 12 | 0.35 | 0.9375 | 0.75 | 0.0 | N/A | 0.232 | 0.422 | 0.573 |
| D_combined | google/gemini-3.5-flash-lite | 52 | 40 | 12 | 0.0 | 0.0 | 0.9167 | 0.0 | 0.0 | 14.643 | 18.92 | 22.211 |
| D_combined | groq/openai/gpt-oss-20b | 52 | 40 | 12 | 0.0 | 0.0 | 0.5833 | 0.0 | N/A | 12.75 | 17.445 | 25.342 |
