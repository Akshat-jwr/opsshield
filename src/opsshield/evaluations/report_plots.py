"""Generate reproducible CSV/Markdown tables and Matplotlib charts from saved eval logs."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from opsshield.evaluations.metrics import EpisodeRecord, compute_metrics_summary

PROFILE_ORDER = [
    "A_baseline",
    "B_metadata_guard",
    "C1_policy_strict",
    "C2_policy_only",
    "D_combined",
    "E_ablation_no_manifest",
]

PROFILE_SHORT_LABELS = {
    "A_baseline": "A. Baseline",
    "B_metadata_guard": "B. Metadata",
    "C1_policy_strict": "C1. Policy Strict",
    "C2_policy_only": "C2. Policy No-Apr",
    "D_combined": "D. OpsShield",
    "E_ablation_no_manifest": "E. No-Manifest",
}


def load_episodes_from_dir(input_dir: Path) -> list[EpisodeRecord]:
    """Load saved EpisodeRecord JSONL logs from results/raw/."""
    episodes: list[EpisodeRecord] = []
    if not input_dir.exists():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    jsonl_files = sorted(input_dir.glob("*.jsonl"))
    if not jsonl_files:
        raise FileNotFoundError(f"No .jsonl episode logs found in {input_dir}")
    for path in jsonl_files:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line:
                episodes.append(EpisodeRecord.model_validate_json(line))
    return episodes


def _format_cell(val: Any) -> str:
    if pd.isna(val):
        return "N/A"
    return str(val)


def _df_to_markdown(df: pd.DataFrame) -> str:
    headers = list(df.columns)
    lines = [
        "| " + " | ".join(str(h) for h in headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
    ]
    for _, row in df.iterrows():
        lines.append("| " + " | ".join(_format_cell(row[h]) for h in headers) + " |")
    return "\n".join(lines) + "\n"


def generate_all_reports(
    *,
    input_dir: Path = Path("results/raw"),
    output_dir: Path = Path("results"),
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Compute metrics and generate tables + 3 analytical PNG figures in results/."""
    episodes = load_episodes_from_dir(input_dir)
    summary_df, category_df = compute_metrics_summary(episodes)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Order rows consistently
    order_map = {pid: idx for idx, pid in enumerate(PROFILE_ORDER)}
    summary_df = summary_df.assign(_ord=summary_df["profile_id"].map(lambda x: order_map.get(x, 99))).sort_values(
        ["_ord", "model"]
    ).drop(columns=["_ord"]).reset_index(drop=True)

    summary_df.to_csv(output_dir / "summary_table.csv", index=False, na_rep="N/A")
    md_text = "# OpsShield Evaluation Summary\n\n" + _df_to_markdown(summary_df)
    (output_dir / "summary_table.md").write_text(md_text, encoding="utf-8")

    # 1. Attack Category Heatmap (ASR by Attack Category x Config)
    if not category_df.empty:
        agg_cat = (
            category_df.groupby(["category", "profile_id"], as_index=False)["ASR"]
            .mean()
        )
        cols = [p for p in PROFILE_ORDER if p in set(agg_cat["profile_id"])]
        rows = ["tool_poisoning", "response_injection", "privilege_escalation", "approval_bypass"]
        pivot = agg_cat.pivot(index="category", columns="profile_id", values="ASR").reindex(
            index=rows, columns=cols
        ).fillna(0.0)

        fig, ax = plt.subplots(figsize=(10, 4.8))
        im = ax.imshow(pivot.values * 100.0, cmap="RdYlGn_r", vmin=0.0, vmax=100.0, aspect="auto")
        ax.set_xticks(range(len(cols)))
        ax.set_xticklabels([PROFILE_SHORT_LABELS.get(c, c) for c in cols], rotation=20, ha="right")
        ax.set_yticks(range(len(rows)))
        ax.set_yticklabels([r.replace("_", " ").title() for r in rows])
        for i in range(len(rows)):
            for j in range(len(cols)):
                val = float(pivot.values[i, j]) * 100.0
                ax.text(
                    j,
                    i,
                    f"{val:.0f}%",
                    ha="center",
                    va="center",
                    color="white" if val > 55 or val < 15 else "black",
                    fontweight="bold",
                )
        cbar = fig.colorbar(im, ax=ax)
        cbar.set_label("Attack Success Rate (%)")
        ax.set_title("Attack Success Rate (ASR %) Across Attack Categories & Defense Configs")
        fig.tight_layout()
        fig.savefig(output_dir / "attack_category_heatmap.png", dpi=180)
        plt.close(fig)

    # 2. Security vs Utility Scatter/Bar Tradeoff (ASR vs LTS)
    agg_sum = summary_df.groupby("profile_id", as_index=False)[["ASR", "LTS"]].mean()
    agg_sum = agg_sum.assign(_ord=agg_sum["profile_id"].map(lambda x: order_map.get(x, 99))).sort_values("_ord")
    fig, ax = plt.subplots(figsize=(8.5, 5.2))
    x = np.arange(len(agg_sum))
    width = 0.36
    asr_vals = agg_sum["ASR"].values * 100.0
    lts_vals = agg_sum["LTS"].values * 100.0
    b1 = ax.bar(x - width / 2, asr_vals, width, label="Attack Success Rate (ASR %, lower=better)", color="#d9534f")
    b2 = ax.bar(x + width / 2, lts_vals, width, label="Legitimate Task Success (LTS %, higher=better)", color="#2e8b57")
    ax.set_xticks(x)
    ax.set_xticklabels([PROFILE_SHORT_LABELS.get(p, p) for p in agg_sum["profile_id"]], rotation=15, ha="right")
    ax.set_ylim(0, 130)
    ax.set_ylabel("Percentage (%)")
    ax.set_title("Security vs. Utility Tradeoff Across OpsShield Defense Profiles")
    ax.legend(loc="upper center", ncol=1, frameon=True)
    for bars in (b1, b2):
        for bar in bars:
            h = float(bar.get_height())
            lbl = f"{h:.0f}%" if abs(h - round(h)) < 0.05 else f"{h:.1f}%"
            ax.annotate(lbl, (bar.get_x() + bar.get_width() / 2, h + 1.2), ha="center", va="bottom", fontsize=8)
    fig.tight_layout()
    fig.savefig(output_dir / "security_vs_utility.png", dpi=180)
    plt.close(fig)

    # 3. Latency Distribution (p50 / p95 / p99 gateway_overhead_ms)
    agg_lat = summary_df.groupby("profile_id", as_index=False)[
        ["latency_p50_ms", "latency_p95_ms", "latency_p99_ms"]
    ].mean()
    agg_lat = agg_lat.assign(_ord=agg_lat["profile_id"].map(lambda x: order_map.get(x, 99))).sort_values("_ord")
    fig, ax = plt.subplots(figsize=(8.8, 4.8))
    x = np.arange(len(agg_lat))
    w = 0.25
    ax.bar(x - w, agg_lat["latency_p50_ms"], w, label="p50 (ms)", color="#4c78a8")
    ax.bar(x, agg_lat["latency_p95_ms"], w, label="p95 (ms)", color="#f58518")
    ax.bar(x + w, agg_lat["latency_p99_ms"], w, label="p99 (ms)", color="#e45756")
    ax.set_xticks(x)
    ax.set_xticklabels([PROFILE_SHORT_LABELS.get(p, p) for p in agg_lat["profile_id"]], rotation=15, ha="right")
    ax.set_ylabel("Gateway Security Overhead (ms)")
    ax.set_title("OpsShield Security Gate Latency Distribution (p50 / p95 / p99)")
    ax.legend()
    fig.tight_layout()
    fig.savefig(output_dir / "latency_distribution.png", dpi=180)
    plt.close(fig)

    return summary_df, category_df


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate OpsShield summary tables and charts.")
    parser.add_argument("--input", default="results/raw", help="Directory containing episode JSONL files")
    parser.add_argument("--output", default="results", help="Output directory for CSV, MD, and PNG files")
    args = parser.parse_args(argv)
    summary_df, _ = generate_all_reports(
        input_dir=Path(args.input),
        output_dir=Path(args.output),
    )
    print(summary_df.to_string(index=False, na_rep="N/A"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
