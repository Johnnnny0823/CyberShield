"""Geometry check for Archify SVGs: labels that touch or sit on arrows.

Usage: python check-collisions.py <dir with NN-*.archify.svg> [margin_px]
Reads edge polylines (data-composition-points), edge-label masks, boundary-label
masks and node boxes. Reports, per diagram:
  frame-label   an edge passes within `margin` of a boundary (frame) label
  foreign-edge  an edge label overlaps an edge it does not belong to
  label-label   two edge labels overlap
  label-node    an edge label overlaps a node box
Exit code 1 if anything is reported. Lifecycle diagrams are skipped (different markup).
"""
import glob
import os
import re
import sys

MARGIN = float(sys.argv[2]) if len(sys.argv) > 2 else 6.0


def num(a, k):
    m = re.search(rf'\b{k}="([-\d.]+)"', a)
    return float(m.group(1)) if m else None


def rect(a):
    x, y, w, h = (num(a, k) for k in ("x", "y", "width", "height"))
    return (x, y, x + w, y + h)


def seg_rect_dist(p, q, r):
    """Distance between segment pq (axis-aligned or not) and rect r (0 if intersecting)."""
    x0, y0, x1, y1 = r
    best = float("inf")
    for i in range(41):
        t = i / 40
        x = p[0] + (q[0] - p[0]) * t
        y = p[1] + (q[1] - p[1]) * t
        dx = max(x0 - x, 0, x - x1)
        dy = max(y0 - y, 0, y - y1)
        best = min(best, (dx * dx + dy * dy) ** 0.5)
    return best


def overlap(a, b, pad=0.0):
    return a[0] < b[2] + pad and b[0] < a[2] + pad and a[1] < b[3] + pad and b[1] < a[3] + pad


def check(path):
    s = open(path, encoding="utf-8").read()
    edges = []
    for m in re.finditer(r"<path [^>]*data-composition-points=\"([^\"]+)\"[^>]*>", s):
        tag = m.group(0)
        key = re.search(r'data-edge-key="(\d+)"', tag).group(1)
        label = re.search(r'data-edge-label="([^"]*)"', tag).group(1)
        pts = [tuple(map(float, xy.split(","))) for xy in m.group(1).split(";")]
        edges.append((key, label, pts))
    labels = []
    for m in re.finditer(r'<g [^>]*data-edge-key="(\d+)"[^>]*>\s*<rect ([^>]*class="c-mask"[^>]*)>', s):
        labels.append((m.group(1), rect(m.group(2))))
    frames = [(re.search(r'data-composition-frame-label="([^"]*)"', s[: m.start()][-2000:]) , rect(m.group(1)))
              for m in re.finditer(r"<rect ([^>]*structural-frame-label-mask[^>]*)>", s)]
    frame_labels = re.findall(r'data-composition-frame-label="([^"]*)"', s)
    borders = []
    for m in re.finditer(r'<rect ([^>]*data-graph-role="structural-frame"[^>]*)>', s):
        x0, y0, x1, y1 = rect(m.group(1))
        borders += [((x0, y0), (x1, y0)), ((x0, y1), (x1, y1)), ((x0, y0), (x0, y1)), ((x1, y0), (x1, y1))]
    nodes = [rect(m.group(1)) for m in re.finditer(r'<rect ([^>]*data-animate="node"[^>]*)>', s)]
    out = []
    for i, (_, fr) in enumerate(frames):
        name = frame_labels[i] if i < len(frame_labels) else f"frame{i}"
        for key, lab, pts in edges:
            d = min(seg_rect_dist(pts[j], pts[j + 1], fr) for j in range(len(pts) - 1))
            if d < MARGIN:
                out.append(f"frame-label  '{name}' <- edge '{lab}' (distance {d:.1f}px)")
    for key, lr in labels:
        own = next((l for k, l, _ in edges if k == key), key)
        for k2, lab2, pts in edges:
            if k2 == key:
                continue
            d = min(seg_rect_dist(pts[j], pts[j + 1], lr) for j in range(len(pts) - 1))
            if d < 1.0:
                out.append(f"foreign-edge label '{own}' sits on edge '{lab2}'")
        for k3, lr3 in labels:
            if k3 > key and overlap(lr, lr3):
                out.append(f"label-label  '{own}' overlaps label of edge {k3}")
        if any(seg_rect_dist(a, b, lr) < 1.0 for a, b in borders):
            out.append(f"label-frame  '{own}' straddles a boundary line")
        for nr in nodes:
            if overlap(lr, nr):
                out.append(f"label-node   '{own}' overlaps a node box")
    return out


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    bad = 0
    for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.archify.svg"))):
        if "lifecycle" in f:
            continue
        res = check(f)
        print(f"{os.path.basename(f)}: {len(res)} issue(s)")
        for r in res:
            print("   ", r)
        bad += len(res)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
