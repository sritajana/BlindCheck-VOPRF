import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family": "DejaVu Serif", "savefig.dpi": 220, "savefig.bbox": "tight"})

fig, ax = plt.subplots(figsize=(7.6, 9.0))
ax.set_xlim(0, 10.1); ax.set_ylim(0, 17.2); ax.axis("off")
X = {"Client": 1.6, "Checking server": 5.6, "Public key log": 8.7}
for name, x in X.items():
    ax.add_patch(plt.Rectangle((x - 1.3, 16.3), 2.6, 0.75, fc="#eeeeee", ec="black", lw=1, zorder=3))
    ax.text(x, 16.67, name, ha="center", va="center", fontsize=9.5, weight="bold", zorder=4)
    ax.plot([x, x], [0.3, 16.3], color="grey", lw=0.8, ls=(0, (4, 3)))

def msg(a, b, y, text, dashed=False):
    ax.annotate("", xy=(X[b], y), xytext=(X[a], y),
                arrowprops=dict(arrowstyle="-|>", lw=1.1, ls="--" if dashed else "-"))
    ax.text((X[a] + X[b]) / 2, y + 0.15, text, ha="center", fontsize=8.6)

def note(who, y, text, w=2.6):
    x = X[who]
    ax.add_patch(plt.Rectangle((x - w / 2, y - 0.45), w, 0.9, fc="white", ec="black", lw=0.8, zorder=3))
    ax.text(x, y, text, ha="center", va="center", fontsize=8.2, zorder=4)

def band(y, label):
    ax.plot([0.2, 9.8], [y, y], color="black", lw=0.6)
    ax.text(0.25, y - 0.38, label, fontsize=8.8, style="italic", weight="bold")

band(15.75, "Setup (once per key)")
note("Checking server", 14.95, "k ← random scalar\npk = k·G")
msg("Checking server", "Public key log", 14.2, "publish pk")
note("Checking server", 13.35, "for b in B: fp(F(k, b))\nGolomb–Rice encode", 2.9)
msg("Public key log", "Client", 12.4, "pk (pinned in client)", dashed=True)
msg("Checking server", "Client", 11.6, "filter (one-time download)", dashed=True)

band(11.15, "Query (per password)")
note("Client", 10.2, "r ← random\nM = r·H(x)")
msg("Client", "Checking server", 9.3, "M  (32 B)")
note("Checking server", 8.45, "Z = k·M\nπ = DLEQ(G, pk, M, Z)", 2.8)
msg("Checking server", "Client", 7.5, "Z, π  (96 B)")
note("Client", 6.6, "verify π with pk\nabort if invalid")
note("Client", 5.45, "N = r⁻¹·Z\ny = SHA-512(x, N)")
note("Client", 4.3, "fp(y) in filter?\n→ breached / not")

band(3.5, "Audit (optional)")
msg("Client", "Public key log", 2.75, "compare pk with other clients")
msg("Client", "Public key log", 1.6, "report (pk, M, Z, π) if a proof was wrong")
ax.text(6.8, 0.75, "the DLEQ proof is publicly verifiable,\nso a bad answer can be shown to others",
        fontsize=8, color="#333333", ha="center")
fig.savefig("results/fig/sequence.png")
