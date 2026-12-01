"""Draws the report/slide figures from results/results.json."""
import json
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = json.load(open("results/results.json"))
os.makedirs("results/fig", exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Serif", "font.size": 10.5,
    "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": "#dddddd", "grid.linewidth": 0.6,
    "axes.axisbelow": True, "savefig.dpi": 220, "savefig.bbox": "tight",
})
NAVY, GREY, RED = "#1f3a5f", "#8a8a8a", "#b23a3a"


def fig_guessing():
    d = R["rq1_rq2"]
    q = d["guesses"]
    s = d["success"]
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    styles = {"0": (NAVY, "-", "o", "no prefix seen (VOPRF transcript)"),
              "12": ("#c9a227", "--", "s", "12-bit prefix"),
              "16": ("#d9822b", "--", "^", "16-bit prefix"),
              "20": (RED, "-", "D", "20-bit prefix (HIBP)"),
              "24": ("#6b1f1f", ":", "v", "24-bit prefix")}
    for k in ["24", "20", "16", "12", "0"]:
        c, ls, m, lab = styles[k]
        ax.plot(q, [v * 100 for v in s[k]], color=c, ls=ls, marker=m, ms=4.5, lw=1.6, label=lab)
    ax.set_xscale("log")
    ax.set_xlabel("attacker guesses per account")
    ax.set_ylabel("accounts cracked (%)")
    ax.set_ylim(0, 65)
    ax.legend(frameon=False, fontsize=8.5, loc="upper center", bbox_to_anchor=(0.5, -0.2), ncol=3)
    fig.savefig("results/fig/guessing.png")
    plt.close(fig)


def fig_bytes():
    rows = R["rq3"]["rows"]
    labels = ["1M\n(demo)", "14.3M\n(RockYou)", "1B", "2B"]
    hp = [r["hp_response"] + r["hp_request"] for r in rows]
    vo = [r["voprf_request"] + r["voprf_response"] for r in rows]
    x = range(len(rows))
    fig, ax = plt.subplots(figsize=(6.0, 3.4))
    w = 0.36
    ax.bar([i - w / 2 for i in x], hp, w, color=GREY, label="hash-prefix (prefix + bucket)")
    ax.bar([i + w / 2 for i in x], vo, w, color=NAVY, label="VOPRF (blinded + element + proof)")
    for i, v in enumerate(hp):
        ax.text(i - w / 2, v * 1.15, f"{v:,.0f}", ha="center", fontsize=8)
    for i, v in enumerate(vo):
        ax.text(i + w / 2, v * 1.15, f"{v:,.0f}", ha="center", fontsize=8)
    ax.set_yscale("log")
    ax.set_ylim(10, 2e6)
    ax.set_xticks(list(x))
    ax.set_xticklabels(labels)
    ax.set_xlabel("breach corpus size")
    ax.set_ylabel("bytes per query (log)")
    ax.legend(frameon=False, fontsize=9, loc="upper left")
    fig.savefig("results/fig/bytes.png")
    plt.close(fig)


def fig_time():
    t = R["rq4"]
    items = [("client: blind", t["client_blind"]),
             ("server: evaluate + DLEQ proof", t["server_eval_and_proof"]),
             ("client: verify + unblind + hash", t["client_verify_unblind_finalize"]),
             ("client: filter lookup", t["client_filter_lookup"]),
             ("hash-prefix client: SHA-1 + scan bucket", t["hp_client_sha1"] + t["hp_client_parse_bucket_1600"])]
    fig, ax = plt.subplots(figsize=(6.4, 2.9))
    names = [a for a, _ in items][::-1]
    vals = [b for _, b in items][::-1]
    cols = [GREY] + [NAVY] * 4
    ax.barh(names, vals, color=cols, height=0.55)
    for i, v in enumerate(vals):
        ax.text(v + 0.01, i, f"{v:.3f} ms", va="center", fontsize=8.5)
    ax.set_xlabel("median time per query (ms, one core)")
    ax.set_xlim(0, max(vals) * 1.3)
    ax.grid(axis="y", visible=False)
    fig.savefig("results/fig/time.png")
    plt.close(fig)


def fig_shard():
    sh = R["rq3"]["shard_1e9"]
    hp_bucket = R["rq3"]["rows"][2]["hp_response"]
    fig, ax = plt.subplots(figsize=(6.0, 3.4))
    xs = [r["s"] for r in sh]
    ys = [r["download"] / 1e6 for r in sh]
    ax.plot(xs, ys, color=NAVY, marker="o", lw=1.6, label="VOPRF + filter shard")
    ax.scatter([20], [hp_bucket / 1e6], color=RED, zorder=5, label="hash-prefix (HIBP, 20 bits)")
    for x, y in zip(xs, ys):
        lab = f"{y * 1e3:,.0f} KB" if y < 1 else (f"{y:,.0f} MB" if y < 1000 else f"{y / 1e3:.1f} GB")
        ax.annotate(lab, (x, y), textcoords="offset points", xytext=(6, 4), fontsize=8)
    ax.set_yscale("log")
    ax.set_xlabel("shard bits s sent with the download request")
    ax.set_ylabel("download (MB, log)")
    ax.legend(frameon=False, fontsize=9)
    fig.savefig("results/fig/shard.png")
    plt.close(fig)


if __name__ == "__main__":
    fig_guessing()
    fig_bytes()
    fig_time()
    fig_shard()
    print("figures written to results/fig/")
