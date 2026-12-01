"""Protocol flow diagram and terminal screenshots for the report/slides."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch

plt.rcParams.update({"font.family": "DejaVu Serif", "savefig.dpi": 220, "savefig.bbox": "tight"})


def box(ax, x, y, w, h, text, fill="white", fs=9.5):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=fill, ec="black", lw=1))
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs)


def arrow(ax, x1, y1, x2, y2, text, dashed=False, above=True):
    ax.annotate("", xy=(x2, y2), xytext=(x1, y1),
                arrowprops=dict(arrowstyle="-|>", lw=1.1, color="black",
                                ls="--" if dashed else "-"))
    ax.text((x1 + x2) / 2, (y1 + y2) / 2 + (0.3 if above else -0.42), text,
            ha="center", fontsize=8.5, style="italic")


def flow():
    fig, ax = plt.subplots(figsize=(7.6, 5.0))
    ax.set_xlim(0, 10); ax.set_ylim(0, 7.2); ax.axis("off")
    ax.text(1.9, 6.95, "CLIENT", ha="center", weight="bold", fontsize=10.5)
    ax.text(8.1, 6.95, "CHECKING SERVER", ha="center", weight="bold", fontsize=10.5)
    ax.plot([5, 5], [0.1, 6.8], ls=":", color="grey", lw=0.8)
    grey = "#eeeeee"
    # one-time setup
    box(ax, 6.3, 5.95, 3.6, 0.7, "commit pk = k·G\nfilter = { fp(F(k, b)) : b ∈ B }", grey, 8.8)
    box(ax, 0.1, 5.95, 3.6, 0.7, "cached pk + filter\n(downloaded once)", grey, 8.8)
    arrow(ax, 6.3, 6.3, 3.7, 6.3, "one-time download", dashed=True)
    # per query
    box(ax, 0.1, 4.55, 3.6, 0.7, "1. blind\nM = r · H(x)")
    box(ax, 6.3, 3.55, 3.6, 0.7, "2. Z = k · M\nπ = DLEQ proof (G, pk, M, Z)")
    arrow(ax, 3.7, 4.9, 6.3, 4.05, "M  (32 bytes)")
    box(ax, 0.1, 2.35, 3.6, 0.85, "3. check π against pinned pk\nunblind  N = r⁻¹ · Z\ny = SHA-512(x, N)")
    arrow(ax, 6.3, 3.75, 3.7, 2.95, "Z + π  (96 bytes)", above=False)
    box(ax, 0.1, 0.9, 3.6, 0.75, "4. local lookup\nis fp(y) in the filter?")
    ax.annotate("", xy=(1.9, 1.65), xytext=(1.9, 2.35), arrowprops=dict(arrowstyle="-|>", lw=1))
    ax.annotate("", xy=(1.9, 3.2), xytext=(1.9, 4.55), arrowprops=dict(arrowstyle="-|>", lw=1))
    ax.text(5.6, 1.2, "nothing is sent at the lookup step;\nthe server only ever sees M, which is\nuniformly random whatever x is",
            fontsize=8.6, color="#333333")
    fig.savefig("results/fig/flow.png")
    plt.close(fig)


def terminal(src, out, title, width=7.6):
    lines = open(src).read().rstrip("\n").split("\n")
    h = 0.42 + 0.205 * len(lines)
    fig = plt.figure(figsize=(width, h), facecolor="#1e1e1e")
    ax = fig.add_axes([0, 0, 1, 1]); ax.axis("off")
    ax.add_patch(plt.Rectangle((0, 0), 1, 1, color="#1e1e1e", transform=ax.transAxes))
    ax.add_patch(plt.Rectangle((0, 1 - 0.3 / h), 1, 0.3 / h, color="#3a3a3a", transform=ax.transAxes))
    ax.text(0.015, 1 - 0.15 / h, title, color="#cccccc", fontsize=8, va="center",
            family="DejaVu Sans Mono", transform=ax.transAxes)
    for i, l in enumerate(lines):
        col = "#e6e6e6"
        if l.startswith("$"): col = "#9cdcfe"
        if "COMPROMISED" in l or "REJECTED" in l or "prefix" in l and "sending" in l: col = "#f48771"
        if "OK" in l: col = "#b5e48c"
        ax.text(0.015, 1 - (0.42 + 0.205 * i) / h, l, color=col, fontsize=8.2,
                family="DejaVu Sans Mono", va="center", transform=ax.transAxes)
    fig.savefig(out, dpi=220, facecolor="#1e1e1e", bbox_inches="tight", pad_inches=0)
    plt.close(fig)


if __name__ == "__main__":
    flow()
    terminal("/tmp/demo_client.txt", "results/fig/demo_client.png", "client")
    terminal("/tmp/demo_server.txt", "results/fig/demo_server.png", "server.py (what the server sees)")
    terminal("/tmp/demo_evil.txt", "results/fig/demo_evil.png", "client vs. server.py --evil 1.0")
    print("ok")
