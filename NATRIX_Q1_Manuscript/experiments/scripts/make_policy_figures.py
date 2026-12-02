"""Draw the NATRIX architecture and the CPPP state machine.

The architecture figure shows only components that exist in the shipped proxy:
an inline extraction/detector/verdict band, and an asynchronous band with the
advisory LLM, the learners, the policy authority, and the operator.  The LLM
has no edge into the policy authority; that absence is the claim.

The state figure is the CPPP lifecycle with its guards.  Both canvases are
4.9 in wide, the width at which they are included, so the type is not scaled.
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Circle, FancyArrowPatch, Rectangle

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C  # noqa: E402

FIG = C.FIGURES
FIG.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "sans-serif",
    "font.sans-serif": ["Arial", "DejaVu Sans"],
    "font.size": 6.4,
    "figure.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.02,
})

INLINE = "#DCE9F5"
ASYNC = "#F4E3D7"
EDGE = "#222222"
MUTED = "#555555"
RED = "#B22222"


def component_icon(ax, x, y):
    ax.add_patch(Rectangle((x, y), 0.075, 0.048, linewidth=0.6,
                           edgecolor=EDGE, facecolor="white", zorder=4))
    for dy in (0.010, 0.029):
        ax.add_patch(Rectangle((x - 0.018, y + dy), 0.018, 0.009, linewidth=0.6,
                               edgecolor=EDGE, facecolor="white", zorder=4))


def component(ax, cx, cy, w, h, name, sub=None, name_dy=0.10, sub_dy=-0.18,
              fontsize=5.7):
    ax.add_patch(Rectangle((cx - w / 2, cy - h / 2), w, h,
                           linewidth=0.8, edgecolor=EDGE, facecolor="white",
                           zorder=2))
    ax.text(cx, cy + name_dy, name, ha="center", va="center",
            fontsize=fontsize, fontweight="bold", linespacing=1.12, zorder=3)
    if sub:
        ax.text(cx, cy + sub_dy, sub, ha="center", va="center",
                fontsize=5.1, color="#333333", linespacing=1.05, zorder=3)
    component_icon(ax, cx + w / 2 - 0.10, cy + h / 2 - 0.075)


def arrow(ax, start, end, linestyle="-", color=EDGE, lw=0.8, rad=0.0):
    ax.add_patch(FancyArrowPatch(
        start, end, arrowstyle="-|>", mutation_scale=7,
        linewidth=lw, color=color, linestyle=linestyle,
        connectionstyle=f"arc3,rad={rad}",
        shrinkA=0, shrinkB=0, zorder=5,
    ))


def actor(ax, x, y):
    ax.add_patch(Circle((x, y + 0.18), 0.038, fill=False, linewidth=0.8,
                        edgecolor=EDGE, zorder=4))
    ax.plot([x, x], [y + 0.14, y - 0.06], color=EDGE, linewidth=0.8, zorder=4)
    ax.plot([x - 0.068, x + 0.068], [y + 0.09, y + 0.09],
            color=EDGE, linewidth=0.8, zorder=4)
    ax.plot([x - 0.058, x], [y - 0.18, y - 0.06], color=EDGE, linewidth=0.8,
            zorder=4)
    ax.plot([x + 0.058, x], [y - 0.18, y - 0.06], color=EDGE, linewidth=0.8,
            zorder=4)
    ax.text(x, y - 0.22, "Client", ha="center", va="top", fontsize=5.9,
            zorder=4)


def architecture():
    W, H = 4.9, 3.05
    fig, ax = plt.subplots(figsize=(W, H))
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")

    # Inline band
    ax.add_patch(Rectangle((0.60, 1.55), 4.28, 1.45,
                           linewidth=0.0, facecolor=INLINE, zorder=0))
    ax.text(0.68, 2.93, "Synchronous inline path  \u00ab timed end to end \u00bb",
            fontsize=7.0, fontweight="bold", va="top", color="#111111")
    ax.text(0.68, 1.60, "latency_bench.js times this band",
            fontsize=5.2, color="#0072B2", va="bottom")

    actor(ax, 0.20, 2.27)
    arrow(ax, (0.27, 2.27), (0.63, 2.27))
    ax.text(0.45, 2.44, "\u00abrequest\u00bb", ha="center", va="bottom",
            fontsize=5.2, style="italic", color=MUTED)

    y = 2.27
    bh = 0.82
    x1, x2, x3 = 1.10, 2.30, 3.62
    w1, w2, w3 = 0.84, 1.05, 0.86
    arrow(ax, (x1 + w1 / 2, y), (x2 - w2 / 2, y))
    arrow(ax, (x2 + w2 / 2, y), (x3 - w3 / 2, y))

    component(ax, x1, y, w1, bh, "Telemetry\n& extraction",
              "22-D\ncontract", name_dy=0.18, sub_dy=-0.16)
    component(ax, x2, y, w2, bh, "Detector stack",
              "signatures\ngate\nlearned rules", name_dy=0.27, sub_dy=-0.11)
    component(ax, x3, y, w3, bh, "Verdict",
              "allow\nblock", name_dy=0.20, sub_dy=-0.13)

    # Async band
    ax.add_patch(Rectangle((0.02, 0.02), 4.86, 1.20,
                           linewidth=0.0, facecolor=ASYNC, zorder=0))
    ax.text(2.45, 0.09, "Asynchronous / post-decision roles  \u00ab not timed \u00bb",
            fontsize=6.9, fontweight="bold", ha="center", va="bottom",
            color="#111111")

    yb = 0.76
    xa, xb, xc, xd = 0.72, 2.00, 3.28, 4.35
    component(ax, xa, yb, 0.86, 0.62, "Learners", "propose\nvalidate",
              name_dy=0.13, sub_dy=-0.12)
    component(ax, xb, yb, 0.88, 0.62, "CPPP", "policy\nauthority",
              name_dy=0.13, sub_dy=-0.12)
    component(ax, xc, yb, 0.86, 0.62, "Operator", "approve\nretire",
              name_dy=0.13, sub_dy=-0.12)
    component(ax, xd, yb, 0.86, 0.62, "LLM analyst", "explain\nMITRE",
              name_dy=0.13, sub_dy=-0.12)

    arrow(ax, (xa + 0.43, yb), (xb - 0.44, yb))
    ax.text((xa + xb) / 2, yb + 0.05, "propose", ha="center", va="bottom",
            fontsize=4.9, color=MUTED)
    arrow(ax, (xc - 0.43, yb), (xb + 0.44, yb))
    ax.text((xb + xc) / 2, yb + 0.05, "retire", ha="center", va="bottom",
            fontsize=4.9, color=MUTED)

    # The only write edge into the detector stack.
    arrow(ax, (xb, yb + 0.31), (x2, 1.86), color=EDGE, lw=0.9)
    ax.text(2.42, 1.44, "active set\n(policy.isActive)", ha="left",
            va="center", fontsize=5.0, color=MUTED, linespacing=1.1)

    # Advisory edge: dashed, blocked before it reaches the stack.
    ax.plot([xd - 0.26, 3.42], [yb + 0.31, 1.44], color=RED, linewidth=0.8,
            linestyle=(0, (3, 2)), zorder=5)
    ax.plot([3.36, 3.48], [1.39, 1.49], color=RED, linewidth=1.1, zorder=6)
    ax.plot([3.36, 3.48], [1.49, 1.39], color=RED, linewidth=1.1, zorder=6)
    ax.text(3.44, 1.52, "no write path", ha="left", va="bottom",
            fontsize=5.0, color=RED)

    # Alerts feed the advisory roles only.
    ax.plot([x3, x3, xd], [y - bh / 2, 1.66, 1.66], color=MUTED,
            linewidth=0.7, linestyle=(0, (3, 2)), zorder=1)
    arrow(ax, (xd, 1.66), (xd, yb + 0.31), linestyle=(0, (3, 2)),
          color=MUTED, lw=0.7)
    ax.text(x3 + 0.06, 1.70, "\u00abalerts\u00bb", ha="left", va="bottom",
            fontsize=5.0, style="italic", color=MUTED)

    fig.savefig(FIG / "architecture.pdf")
    fig.savefig(FIG / "architecture.png")
    plt.close(fig)
    print("wrote figures/architecture.pdf/.png")


def cppp_states():
    W, H = 4.9, 2.75
    fig, ax = plt.subplots(figsize=(W, H))
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.set_aspect("equal")
    ax.axis("off")

    obs = (0.92, 2.05)
    can = (2.45, 2.05)
    pro = (3.98, 2.05)
    ret = (3.98, 0.85)
    rej = (0.92, 0.85)
    bw, bh = 0.92, 0.42

    def state(cx, cy, label):
        ax.add_patch(Rectangle((cx - bw / 2, cy - bh / 2), bw, bh,
                               linewidth=0.9, edgecolor=EDGE,
                               facecolor="white", zorder=3,
                               joinstyle="round"))
        ax.text(cx, cy, label, ha="center", va="center", fontsize=6.4,
                fontweight="bold", zorder=4)

    state(*obs, "observed")
    state(*can, "canary")
    state(*pro, "promoted")
    state(*ret, "retired")
    state(*rej, "rejected")

    def label(x, y, text, ha="center", color=EDGE):
        ax.text(x, y, text, ha=ha, va="center", fontsize=4.9, color=color)

    # observed -> canary
    arrow(ax, (obs[0] + bw / 2, obs[1]), (can[0] - bw / 2, can[1]))
    label((obs[0] + can[0]) / 2, obs[1] + 0.30, "quorum, trust")
    # canary -> promoted
    arrow(ax, (can[0] + bw / 2, can[1]), (pro[0] - bw / 2, pro[1]))
    label((can[0] + pro[0]) / 2, can[1] + 0.30, "canary pass")
    # promoted -> retired
    arrow(ax, (pro[0], pro[1] - bh / 2), (ret[0], ret[1] + bh / 2))
    label(pro[0] + 0.08, (pro[1] + ret[1]) / 2,
          "tick $\\leq \\tau$, operator", ha="left")
    # observed -> rejected
    arrow(ax, (obs[0], obs[1] - bh / 2), (rej[0], rej[1] + bh / 2))
    label(obs[0] + 0.08, (obs[1] + rej[1]) / 2, "operator", ha="left")
    # canary -> retired
    arrow(ax, (can[0] + 0.22, can[1] - bh / 2), (ret[0] - 0.22, ret[1] + bh / 2))
    label(can[0] + 0.50, (can[1] + ret[1]) / 2 - 0.06, "hit, operator",
          ha="right")
    # self-loop: observe
    ax.add_patch(FancyArrowPatch(
        (can[0] - 0.14, can[1] + bh / 2), (can[0] + 0.14, can[1] + bh / 2),
        arrowstyle="-|>", mutation_scale=6, linewidth=0.8, color=EDGE,
        connectionstyle="arc3,rad=-1.1", zorder=5))
    ax.text(can[0], can[1] + 0.36, "observe", ha="center", va="bottom",
            fontsize=4.9, color=MUTED)

    # legacy import
    ax.annotate("", xy=(obs[0] - bw / 2, obs[1]), xytext=(0.06, obs[1]),
                arrowprops=dict(arrowstyle="-|>", color=RED, linewidth=0.8,
                                linestyle=(0, (3, 2)), mutation_scale=7))
    ax.text(0.06, obs[1] + 0.16, "legacy", ha="left", va="bottom",
            fontsize=4.9, color=RED)

    ax.text(W / 2, 0.10,
            "Only the policy module may promote.  A promoted rule is never "
            "observably below $\\tau$.",
            ha="center", va="bottom", fontsize=5.4, color=MUTED)

    fig.savefig(FIG / "cppp_states.pdf")
    fig.savefig(FIG / "cppp_states.png")
    plt.close(fig)
    print("wrote figures/cppp_states.pdf/.png")


if __name__ == "__main__":
    architecture()
    cppp_states()
