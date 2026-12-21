#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Regenerate nxdrop benchmark plots (and optional Markdown tables) from JSONL results."""

from __future__ import annotations

import argparse
import json
import pathlib
import statistics
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_DATA_DIR = REPO_ROOT / "benchmarks" / "data"
DEFAULT_OUT_DIR = REPO_ROOT / "benchmarks" / "plots"

ALL_SERVERS = [
    "nxdrop-uring",
    "nxdrop-epoll",
    "blocky",
    "dnsmasq",
    "adguardhome",
    "pihole-ftl",
]

ADBLOCK_SERVERS = [
    "nxdrop-uring",
    "nxdrop-epoll",
    "adguardhome",
]

SERVER_META = {
    "nxdrop-uring": ("nxdrop (io_uring)", "#2563eb"),
    "nxdrop-epoll": ("nxdrop (epoll)", "#0ea5e9"),
    "blocky": ("Blocky v0.38", "#f59e0b"),
    "dnsmasq": ("dnsmasq v2.93", "#10b981"),
    "adguardhome": ("AdGuard Home v1.0", "#ef4444"),
    "pihole-ftl": ("Pi-hole FTL v6.9", "#64748b"),
}

QPS_WORKLOADS = [
    ("qps_hot_cache", "Hot Cache"),
    ("qps_hot_block", "Hot Block"),
    ("qps_cold_block", "Cold Block"),
    ("qps_cold_miss", "Cold Miss"),
    ("qps_mix", "Mixed\n(70/20/10)"),
]

LAT_WORKLOADS = [
    ("lat_hot_cache", "Hot Cache Hit"),
    ("lat_cold_miss", "Cold Cache Miss (Upstream)"),
    ("lat_hot_block", "Hot Block Hit"),
    ("lat_cold_block", "Cold Block Hit"),
]


def setup_style() -> None:
    plt.rcParams.update(
        {
            "figure.facecolor": "#ffffff",
            "axes.facecolor": "#ffffff",
            "axes.edgecolor": "#cbd5e1",
            "axes.linewidth": 0.9,
            "axes.grid": True,
            "grid.color": "#e2e8f0",
            "grid.linestyle": "--",
            "grid.linewidth": 0.7,
            "axes.axisbelow": True,
            "font.family": "DejaVu Sans",
            "font.size": 10,
            "axes.titlesize": 12,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "xtick.color": "#334155",
            "ytick.color": "#334155",
            "text.color": "#0f172a",
            "legend.frameon": True,
            "legend.facecolor": "#f8fafc",
            "legend.edgecolor": "#e2e8f0",
            "legend.fontsize": 9,
            "savefig.dpi": 200,
        }
    )


def load_dataset(path: pathlib.Path) -> dict[str, list[dict]]:
    by_server: dict[str, list[dict]] = defaultdict(list)
    with path.open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            rec = json.loads(line)
            by_server[rec["server"]].append(rec)
    return by_server


def stat_med_range(vals: list[float]) -> tuple[float, float, float]:
    med = statistics.median(vals)
    return med, min(vals), max(vals)


def plot_qps(
    data: dict[str, list[dict]],
    servers: list[str],
    title: str,
    subtitle: str,
    out_path: pathlib.Path,
) -> None:
    fig, ax = plt.subplots(figsize=(11.5, 5.4))
    x = np.arange(len(QPS_WORKLOADS))
    n = len(servers)
    total_w = 0.82
    bar_w = total_w / n

    for idx, srv in enumerate(servers):
        label, color = SERVER_META[srv]
        meds, lo_err, hi_err = [], [], []
        for sc_key, _ in QPS_WORKLOADS:
            vals = [r["scenarios"][sc_key]["qps"] / 1000.0 for r in data[srv]]
            med, mn, mx = stat_med_range(vals)
            meds.append(med)
            lo_err.append(max(0.0, med - mn))
            hi_err.append(max(0.0, mx - med))

        offsets = x - total_w / 2.0 + (idx + 0.5) * bar_w
        bars = ax.bar(
            offsets,
            meds,
            width=bar_w * 0.92,
            color=color,
            label=label,
            edgecolor="white",
            linewidth=0.5,
            yerr=[lo_err, hi_err],
            capsize=2.2,
            error_kw={"elinewidth": 0.9, "ecolor": "#475569", "alpha": 0.8},
        )
        # Annotate top bar values on nxdrop bars cleanly above error bars
        if idx in (0, 1):
            for bar, v, he in zip(bars, meds, hi_err):
                ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    v + he + 14.0,
                    f"{v:.0f}k",
                    ha="center",
                    va="bottom",
                    fontsize=7.6,
                    fontweight="bold",
                    color="#0f172a",
                    rotation=90 if n >= 6 else 0,
                )

    ax.set_xticks(x)
    ax.set_xticklabels([lbl for _, lbl in QPS_WORKLOADS], fontsize=10)
    ax.set_ylabel("Throughput (kQPS, higher is better)")
    ax.set_ylim(0, max(680, ax.get_ylim()[1] * 1.18))
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="upper right", ncol=2 if n > 4 else 1)

    fig.suptitle(title, fontsize=13.5, fontweight="bold", y=0.97)
    ax.set_title(subtitle, fontsize=9.5, fontweight="normal", color="#475569", pad=10)
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(out_path)
    plt.close(fig)


def plot_latency_grid(
    data: dict[str, list[dict]],
    servers: list[str],
    title: str,
    subtitle: str,
    out_path: pathlib.Path,
    cap_us: dict[str, float] | None = None,
) -> None:
    fig, axes = plt.subplots(2, 2, figsize=(13.0, 7.4))
    cap_us = cap_us or {}

    for ax, (sc_key, sc_title) in zip(axes.flat, LAT_WORKLOADS):
        rows = []
        for srv in servers:
            p50 = statistics.median([r["scenarios"][sc_key]["p50_us"] for r in data[srv]])
            p99 = statistics.median([r["scenarios"][sc_key]["p99_us"] for r in data[srv]])
            rows.append((srv, p50, p99))
        # Sort fastest (lowest p50) at top
        rows.sort(key=lambda t: t[1])

        y = np.arange(len(rows))
        cap = cap_us.get(sc_key)
        max_raw = max(r[2] for r in rows)
        xlim = (cap * 1.56) if cap else (max_raw * 1.56)

        for i, (srv, p50, p99) in enumerate(rows):
            _, color = SERVER_META[srv]
            draw_p99 = min(p99, cap) if cap else p99
            draw_p50 = min(p50, cap) if cap else p50
            is_capped = cap is not None and p99 > cap
            bar_color = "#dc2626" if is_capped else color

            ax.barh(
                i,
                draw_p99,
                height=0.58,
                color=bar_color,
                alpha=0.35 if not is_capped else 0.9,
                edgecolor=bar_color,
                linewidth=0.8,
                hatch="//" if is_capped else None,
            )
            if not is_capped:
                ax.barh(
                    i,
                    draw_p50,
                    height=0.58,
                    color=color,
                    alpha=0.95,
                    edgecolor="white",
                    linewidth=0.4,
                )
            lbl = f"p50 {p50:.1f} / p99 {p99:.1f} us"
            ax.text(
                draw_p99 + xlim * 0.015,
                i,
                lbl,
                va="center",
                ha="left",
                fontsize=8.1,
                fontweight="bold" if is_capped or srv.startswith("nxdrop") else "normal",
                color="#b91c1c" if is_capped else "#0f172a",
            )

        ax.set_yticks(y)
        ax.set_yticklabels([SERVER_META[r[0]][0] for r in rows], fontsize=9)
        ax.invert_yaxis()
        ax.set_xlim(0, xlim)
        ax.set_xlabel("Latency (us, lower is better) - solid = p50, light = p99")
        ax.set_title(sc_title, fontsize=11, pad=6)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.grid(axis="x", linestyle="--", alpha=0.7)
        ax.grid(axis="y", visible=False)

    fig.suptitle(title, fontsize=13.5, fontweight="bold", y=0.98)
    fig.text(0.5, 0.935, subtitle, ha="center", fontsize=9.5, color="#475569")
    fig.tight_layout(rect=(0, 0, 1, 0.92), w_pad=2.4)
    fig.savefig(out_path)
    plt.close(fig)


def plot_memory(
    data: dict[str, list[dict]],
    servers: list[str],
    title: str,
    subtitle: str,
    out_path: pathlib.Path,
    axis_cap_mb: float,
) -> None:
    fig, ax = plt.subplots(figsize=(10.5, 5.2))

    rows = []
    for srv in servers:
        idle = statistics.median([r["mem_idle"]["vmrss_mb"] for r in data[srv]])
        steady = statistics.median([r["mem_steady"]["vmrss_mb"] for r in data[srv]])
        peak = statistics.median([r["mem_steady"]["vmhwm_mb"] for r in data[srv]])
        rows.append((srv, idle, steady, peak))
    rows.sort(key=lambda t: t[2])  # sort by steady RSS ascending

    y = np.arange(len(rows))
    h = 0.26

    for i, (srv, idle, steady, peak) in enumerate(rows):
        for offset, val, col, alpha, tag in [
            (-h, idle, "#94a3b8", 0.9, "Idle RSS"),
            (0.0, steady, "#2563eb", 0.95, "Steady RSS"),
            (h, peak, "#f97316", 0.9, "Peak RSS (VmHWM)"),
        ]:
            capped = val > axis_cap_mb
            draw_v = min(val, axis_cap_mb)
            ax.barh(
                i + offset,
                draw_v,
                height=h * 0.9,
                color="#dc2626" if capped else col,
                alpha=alpha,
                hatch="//" if capped else None,
                edgecolor="white",
                linewidth=0.4,
                label=tag if i == 0 else None,
            )
            ax.text(
                draw_v + axis_cap_mb * 0.015,
                i + offset,
                f"{val:.1f} MiB" + (" (off-scale)" if capped else ""),
                va="center",
                ha="left",
                fontsize=8.2,
                fontweight="bold" if capped or (srv.startswith("nxdrop") and offset == 0.0) else "normal",
                color="#b91c1c" if capped else "#0f172a",
            )

    ax.set_yticks(y)
    ax.set_yticklabels([SERVER_META[r[0]][0] for r in rows], fontsize=9.5)
    ax.invert_yaxis()
    ax.set_xlim(0, axis_cap_mb * 1.42)
    ax.set_xlabel("Resident Memory (MiB, lower is better)")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.grid(axis="x", linestyle="--", alpha=0.7)
    ax.grid(axis="y", visible=False)
    ax.legend(loc="upper right")

    fig.suptitle(title, fontsize=13, fontweight="bold", y=0.97)
    ax.set_title(subtitle, fontsize=9.5, fontweight="normal", color="#475569", pad=10)
    fig.tight_layout(rect=(0, 0, 1, 0.94))
    fig.savefig(out_path)
    plt.close(fig)


def plot_memory_scaling(
    pro_data: dict[str, list[dict]],
    protif_data: dict[str, list[dict]],
    out_path: pathlib.Path,
) -> None:
    fig, axes = plt.subplots(1, 2, figsize=(12.0, 5.0), sharey=True)
    order = sorted(
        ALL_SERVERS,
        key=lambda s: statistics.median([r["mem_steady"]["vmrss_mb"] for r in protif_data[s]]),
    )
    y = np.arange(len(order))
    h = 0.34
    cap = 150.0

    panels = [
        (axes[0], "Steady RSS (post-load)", "vmrss_mb"),
        (axes[1], "Peak RSS (VmHWM)", "vmhwm_mb"),
    ]
    for ax, panel_title, field in panels:
        for i, srv in enumerate(order):
            v_small = statistics.median([r["mem_steady"][field] for r in pro_data[srv]])
            v_large = statistics.median([r["mem_steady"][field] for r in protif_data[srv]])
            for offset, val, col, lbl in [
                (-h / 2.0, v_small, "#0ea5e9", "HaGeZi Pro (237k rules)"),
                (h / 2.0, v_large, "#1d4ed8", "HaGeZi Pro + TIF (1.08M rules)"),
            ]:
                capped = val > cap
                draw_v = min(val, cap)
                ax.barh(
                    i + offset,
                    draw_v,
                    height=h * 0.88,
                    color="#dc2626" if capped else col,
                    hatch="//" if capped else None,
                    edgecolor="white",
                    linewidth=0.4,
                    label=lbl if i == 0 else None,
                )
                ax.text(
                    draw_v + cap * 0.018,
                    i + offset,
                    f"{val:.1f} MiB",
                    va="center",
                    ha="left",
                    fontsize=8.3,
                    fontweight="bold" if capped or srv.startswith("nxdrop") else "normal",
                    color="#b91c1c" if capped else "#0f172a",
                )
        ax.set_xlim(0, cap * 1.36)
        ax.set_xlabel("Resident Memory (MiB, lower is better)")
        ax.set_title(panel_title, fontsize=11, pad=6)
        ax.spines["top"].set_visible(False)
        ax.spines["right"].set_visible(False)
        ax.grid(axis="x", linestyle="--", alpha=0.7)
        ax.grid(axis="y", visible=False)

    axes[0].set_yticks(y)
    axes[0].set_yticklabels([SERVER_META[s][0] for s in order], fontsize=9.5)
    axes[0].invert_yaxis()

    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper center", bbox_to_anchor=(0.5, 0.905), ncol=2, frameon=True)
    fig.suptitle("Memory Scaling: 236,776 Rules vs 1,081,520 Rules (4.57x List Growth)", fontsize=13, fontweight="bold", y=0.98)
    ag_small = statistics.median([r["mem_steady"]["vmrss_mb"] for r in pro_data["adguardhome"]])
    ag_large = statistics.median([r["mem_steady"]["vmrss_mb"] for r in protif_data["adguardhome"]])
    fig.text(
        0.5,
        0.925,
        f"5-trial medians; hatched red bars exceed the 150 MiB display axis (AdGuard Home: {ag_small:.1f} -> {ag_large:.1f} MiB).",
        ha="center",
        fontsize=9.2,
        color="#475569",
    )
    fig.tight_layout(rect=(0, 0, 1, 0.84))
    fig.savefig(out_path)
    plt.close(fig)


def plot_adblock_full(data: dict[str, list[dict]], out_path: pathlib.Path) -> None:
    fig = plt.figure(figsize=(12.2, 7.6))
    gs = fig.add_gridspec(2, 2, height_ratios=[1.05, 1.0], hspace=0.38, wspace=0.28)
    ax_qps = fig.add_subplot(gs[0, :])
    ax_lat = fig.add_subplot(gs[1, 0])
    ax_mem = fig.add_subplot(gs[1, 1])

    # Panel 1: QPS
    x = np.arange(len(QPS_WORKLOADS))
    n = len(ADBLOCK_SERVERS)
    total_w = 0.78
    bar_w = total_w / n
    for idx, srv in enumerate(ADBLOCK_SERVERS):
        label, color = SERVER_META[srv]
        meds, lo_err, hi_err = [], [], []
        for sc_key, _ in QPS_WORKLOADS:
            vals = [r["scenarios"][sc_key]["qps"] / 1000.0 for r in data[srv]]
            med, mn, mx = stat_med_range(vals)
            meds.append(med)
            lo_err.append(max(0.0, med - mn))
            hi_err.append(max(0.0, mx - med))
        offsets = x - total_w / 2.0 + (idx + 0.5) * bar_w
        bars = ax_qps.bar(
            offsets,
            meds,
            width=bar_w * 0.9,
            color=color,
            label=label,
            edgecolor="white",
            linewidth=0.5,
            yerr=[lo_err, hi_err],
            capsize=2.5,
            error_kw={"elinewidth": 0.9, "ecolor": "#475569"},
        )
        for bar, v, he in zip(bars, meds, hi_err):
            ax_qps.text(
                bar.get_x() + bar.get_width() / 2.0,
                v + he + 10.0,
                f"{v:.0f}k",
                ha="center",
                va="bottom",
                fontsize=8.0,
                fontweight="bold" if idx < 2 else "normal",
            )
    ax_qps.set_xticks(x)
    ax_qps.set_xticklabels([lbl for _, lbl in QPS_WORKLOADS])
    ax_qps.set_ylabel("Throughput (kQPS, higher is better)")
    ax_qps.set_ylim(0, 645)
    ax_qps.set_title("Max Throughput (Full 3-Tier Engine + Wildcards/Regex/Exceptions Active)", fontsize=11)
    ax_qps.spines["top"].set_visible(False)
    ax_qps.spines["right"].set_visible(False)
    ax_qps.legend(loc="upper right", ncol=3)

    # Panel 2: Serial Latency (Cold Miss + Cold Block p50 / p99)
    y = np.arange(len(ADBLOCK_SERVERS))
    h = 0.34
    for i, srv in enumerate(ADBLOCK_SERVERS):
        _, color = SERVER_META[srv]
        m50 = statistics.median([r["scenarios"]["lat_cold_miss"]["p50_us"] for r in data[srv]])
        m99 = statistics.median([r["scenarios"]["lat_cold_miss"]["p99_us"] for r in data[srv]])
        b50 = statistics.median([r["scenarios"]["lat_cold_block"]["p50_us"] for r in data[srv]])
        b99 = statistics.median([r["scenarios"]["lat_cold_block"]["p99_us"] for r in data[srv]])
        ax_lat.barh(i - h / 2, m99, height=h * 0.85, color=color, alpha=0.32, edgecolor=color, linewidth=0.7)
        ax_lat.barh(i - h / 2, m50, height=h * 0.85, color=color, alpha=0.95)
        ax_lat.text(m99 + 4, i - h / 2, f"miss {m50:.0f}/{m99:.0f} us", va="center", fontsize=8.0)

        ax_lat.barh(i + h / 2, b99, height=h * 0.85, color="#475569", alpha=0.25, edgecolor="#475569", linewidth=0.7)
        ax_lat.barh(i + h / 2, b50, height=h * 0.85, color="#334155", alpha=0.85)
        ax_lat.text(b99 + 4, i + h / 2, f"blk {b50:.0f}/{b99:.0f} us", va="center", fontsize=8.0)

    ax_lat.set_yticks(y)
    ax_lat.set_yticklabels([SERVER_META[s][0] for s in ADBLOCK_SERVERS], fontsize=9)
    ax_lat.invert_yaxis()
    ax_lat.set_xlim(0, 390)
    ax_lat.set_xlabel("Serial Latency p50 / p99 (us, lower is better)")
    ax_lat.set_title("Serial Cold Miss & Cold Block Latency", fontsize=11)
    ax_lat.spines["top"].set_visible(False)
    ax_lat.spines["right"].set_visible(False)
    ax_lat.grid(axis="y", visible=False)

    # Panel 3: Memory (Steady vs Peak RSS)
    cap = 175.0
    for i, srv in enumerate(ADBLOCK_SERVERS):
        steady = statistics.median([r["mem_steady"]["vmrss_mb"] for r in data[srv]])
        peak = statistics.median([r["mem_steady"]["vmhwm_mb"] for r in data[srv]])
        for offset, val, col, lbl in [
            (-h / 2, steady, "#2563eb", "Steady RSS"),
            (h / 2, peak, "#f97316", "Peak RSS (VmHWM)"),
        ]:
            capped = val > cap
            draw_v = min(val, cap)
            ax_mem.barh(
                i + offset,
                draw_v,
                height=h * 0.85,
                color="#dc2626" if capped else col,
                hatch="//" if capped else None,
                edgecolor="white",
                linewidth=0.4,
                label=lbl if i == 0 else None,
            )
            ax_mem.text(
                draw_v + 3.5,
                i + offset,
                f"{val:.1f} MiB",
                va="center",
                fontsize=8.2,
                fontweight="bold" if capped or (srv.startswith("nxdrop") and offset < 0) else "normal",
                color="#b91c1c" if capped else "#0f172a",
            )
    ax_mem.set_yticks(y)
    ax_mem.set_yticklabels([SERVER_META[s][0] for s in ADBLOCK_SERVERS], fontsize=9)
    ax_mem.invert_yaxis()
    ax_mem.set_xlim(0, cap * 1.38)
    ax_mem.set_xlabel("Resident Memory (MiB, lower is better)")
    ax_mem.set_title("Memory Footprint (Steady vs Peak)", fontsize=11, pad=22)
    ax_mem.spines["top"].set_visible(False)
    ax_mem.spines["right"].set_visible(False)
    ax_mem.grid(axis="y", visible=False)
    ax_mem.legend(loc="lower center", bbox_to_anchor=(0.5, 1.00), ncol=2, fontsize=8.5)

    fig.suptitle(
        "Full Adblock Syntax Comparison: HaGeZi Pro + TIF + AdGuard DNS (1,291,486 Lines)",
        fontsize=13.5,
        fontweight="bold",
        y=0.98,
    )
    fig.text(
        0.5,
        0.935,
        "Includes 216 @@ exceptions, 399 wildcards, 14 regexes, and 17 $ modifiers; 5 interleaved trials, 4 pinned cores.",
        ha="center",
        fontsize=9.3,
        color="#475569",
    )
    fig.subplots_adjust(top=0.88, bottom=0.08, left=0.14, right=0.97)
    fig.savefig(out_path)
    plt.close(fig)


def print_markdown_summary(name: str, data: dict[str, list[dict]], servers: list[str]) -> None:
    print(f"\n### {name}\n")
    print("| Server | Idle RSS | Peak RSS | Steady RSS | Hot Cache QPS | Cold Block QPS | Cold Miss QPS | Mix QPS | Cold Miss p50/p99 | Cold Block p50/p99 |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for s in servers:
        rs = data[s]
        idle = statistics.median([r["mem_idle"]["vmrss_mb"] for r in rs])
        peak = statistics.median([r["mem_steady"]["vmhwm_mb"] for r in rs])
        steady = statistics.median([r["mem_steady"]["vmrss_mb"] for r in rs])
        q_hc = statistics.median([r["scenarios"]["qps_hot_cache"]["qps"] for r in rs])
        q_cb = statistics.median([r["scenarios"]["qps_cold_block"]["qps"] for r in rs])
        q_cm = statistics.median([r["scenarios"]["qps_cold_miss"]["qps"] for r in rs])
        q_mx = statistics.median([r["scenarios"]["qps_mix"]["qps"] for r in rs])
        cm50 = statistics.median([r["scenarios"]["lat_cold_miss"]["p50_us"] for r in rs])
        cm99 = statistics.median([r["scenarios"]["lat_cold_miss"]["p99_us"] for r in rs])
        cb50 = statistics.median([r["scenarios"]["lat_cold_block"]["p50_us"] for r in rs])
        cb99 = statistics.median([r["scenarios"]["lat_cold_block"]["p99_us"] for r in rs])
        print(
            f"| {SERVER_META[s][0]} | {idle:.1f} MiB | {peak:.1f} MiB | {steady:.1f} MiB | "
            f"{q_hc:,.0f} | {q_cb:,.0f} | {q_cm:,.0f} | {q_mx:,.0f} | "
            f"{cm50:.1f} / {cm99:.1f} us | {cb50:.1f} / {cb99:.1f} us |"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Regenerate matplotlib benchmark plots from JSONL results.")
    parser.add_argument("--data-dir", type=pathlib.Path, default=DEFAULT_DATA_DIR)
    parser.add_argument("--out-dir", type=pathlib.Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--print-tables", action="store_true", help="Print Markdown summary tables to stdout.")
    args = parser.parse_args()

    setup_style()
    args.out_dir.mkdir(parents=True, exist_ok=True)

    pro_path = args.data_dir / "hagezi_pro.jsonl"
    protif_path = args.data_dir / "hagezi_pro_tif.jsonl"
    adblock_path = args.data_dir / "hagezi_pro_tif_adguard.jsonl"

    pro_data = load_dataset(pro_path) if pro_path.exists() else None
    protif_data = load_dataset(protif_path) if protif_path.exists() else None
    adblock_data = load_dataset(adblock_path) if adblock_path.exists() else None

    generated: list[pathlib.Path] = []

    if pro_data:
        p = args.out_dir / "qps_hagezi_pro.png"
        plot_qps(
            pro_data,
            ALL_SERVERS,
            "Max Throughput: HaGeZi Multi PRO (236,776 Rules)",
            "5 interleaved trials, 4 pinned server cores, error bars show min-max range; nxdrop had 0 drops.",
            p,
        )
        generated.append(p)

        p = args.out_dir / "latency_hagezi_pro.png"
        plot_latency_grid(
            pro_data,
            ALL_SERVERS,
            "Serial Query Latency: HaGeZi Multi PRO (236,776 Rules)",
            "1 in-flight query (no queueing delay), 5-trial medians, 0 errors across all servers.",
            p,
        )
        generated.append(p)

        p = args.out_dir / "memory_hagezi_pro.png"
        plot_memory(
            pro_data,
            ALL_SERVERS,
            "Memory Footprint: HaGeZi Multi PRO (236,776 Rules)",
            "5-trial medians: idle RSS post-load, steady RSS post-benchmark, and peak VmHWM.",
            p,
            axis_cap_mb=130.0,
        )
        generated.append(p)
        if args.print_tables:
            print_markdown_summary("HaGeZi Multi PRO (236,776 rules)", pro_data, ALL_SERVERS)

    if protif_data:
        p = args.out_dir / "qps_hagezi_pro_tif.png"
        plot_qps(
            protif_data,
            ALL_SERVERS,
            "Max Throughput: HaGeZi Pro + TIF (1,081,520 Rules)",
            "5 interleaved trials, 4 pinned server cores, error bars show min-max range; nxdrop had 0 drops.",
            p,
        )
        generated.append(p)

        p = args.out_dir / "latency_hagezi_pro_tif.png"
        plot_latency_grid(
            protif_data,
            ALL_SERVERS,
            "Serial Query Latency: HaGeZi Pro + TIF (1,081,520 Rules)",
            "1 in-flight query, 5-trial medians; hatched red bar marks dnsmasq cold miss exceeding 300 us axis.",
            p,
            cap_us={"lat_cold_miss": 300.0},
        )
        generated.append(p)

        if args.print_tables:
            print_markdown_summary("HaGeZi Pro + TIF (1,081,520 rules)", protif_data, ALL_SERVERS)

    if pro_data and protif_data:
        p = args.out_dir / "memory_scaling.png"
        plot_memory_scaling(pro_data, protif_data, p)
        generated.append(p)

    if adblock_data:
        p = args.out_dir / "adblock_full_comparison.png"
        plot_adblock_full(adblock_data, p)
        generated.append(p)
        if args.print_tables:
            print_markdown_summary("HaGeZi Pro + TIF + AdGuard DNS (1,291,486 lines)", adblock_data, ADBLOCK_SERVERS)

    for path in generated:
        print(f"Generated {path.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
