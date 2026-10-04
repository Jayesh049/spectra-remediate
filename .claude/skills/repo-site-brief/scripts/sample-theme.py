#!/usr/bin/env python3
"""Sample a design system out of extracted video frames.

Usage:
    python sample-theme.py <frames-dir>

Reads every image in <frames-dir> and reports:
  * the neutral surface ladder, by luminance percentile (the near-black steps
    a dark UI is actually built from)
  * the saturated-pixel share (under ~3% means the accent is rare by design,
    and the site must keep it rare)
  * each accent hue band, with mid / bright / peak values
  * candidate rare colours: hue bands holding well under 1% of saturated
    pixels, which in a designed UI usually carry exactly one reserved meaning

Requires pillow and numpy.
"""

import colorsys
import glob
import os
import sys

import numpy as np
from PIL import Image

SAMPLE_W, SAMPLE_H = 200, 150  # frames are downsampled before sampling; plenty for colour
STRIDE = 5                     # every Nth pixel, to keep the HSV conversion quick


def hexof(c):
    return "#%02X%02X%02X" % tuple(int(round(x)) for x in c)


def luminance(a):
    return 0.2126 * a[:, 0] + 0.7152 * a[:, 1] + 0.0722 * a[:, 2]


def contrast(fg, bg):
    """WCAG contrast ratio between two RGB triples."""
    def rel(c):
        ch = [v / 255 for v in c]
        ch = [v / 12.92 if v <= 0.03928 else ((v + 0.055) / 1.055) ** 2.4 for v in ch]
        return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]
    a, b = rel(fg), rel(bg)
    hi, lo = max(a, b), min(a, b)
    return (hi + 0.05) / (lo + 0.05)


def load(frames_dir):
    pats = ("*.jpg", "*.jpeg", "*.png", "*.webp")
    files = sorted(f for p in pats for f in glob.glob(os.path.join(frames_dir, p)))
    if not files:
        sys.exit(f"no frames found in {frames_dir}")
    print(f"{len(files)} frames from {frames_dir}\n")
    stack = [
        np.asarray(Image.open(f).convert("RGB").resize((SAMPLE_W, SAMPLE_H))).reshape(-1, 3)
        for f in files
    ]
    return np.concatenate(stack).astype(float)[::STRIDE]


def main():
    frames_dir = sys.argv[1] if len(sys.argv) > 1 else "frames"
    px = load(frames_dir)
    hsv = np.array([colorsys.rgb_to_hsv(*(p / 255)) for p in px])
    hue, sat, val = hsv[:, 0] * 360, hsv[:, 1], hsv[:, 2]

    # ---- the surface ladder -------------------------------------------------
    neutral = px[sat < 0.18]
    nl = luminance(neutral)
    print("NEUTRAL SURFACE LADDER  (saturation < 0.18)")
    print("  these are the steps to build the dark UI from, darkest first")
    for q, role in [
        (2, "void / deepest"), (10, "canvas"), (25, "canvas raised"),
        (50, "panel"), (75, "panel raised"), (90, "hairline border"),
        (97, "border strong"), (99.5, "muted text"),
    ]:
        v = np.percentile(nl, q)
        c = neutral[np.argmin(np.abs(nl - v))]
        print(f"    p{q:<5} {hexof(c)}   {role}")

    # ---- how rare is the accent --------------------------------------------
    satmask = (sat > 0.30) & (val > 0.25)
    share = 100 * satmask.sum() / len(px)
    print(f"\nSATURATED PIXEL SHARE: {share:.1f}%  ({satmask.sum()} of {len(px)})")
    if share < 3:
        print("  -> the accent is RARE by design. Keep it rare on the site:")
        print("     the call to action, focus states, one or two emphasis moments.")
    else:
        print("  -> the accent carries real area here; it can do more than emphasis.")

    # ---- the accent ramps ---------------------------------------------------
    acc, ah = px[satmask], hue[satmask]
    print("\nACCENT HUE BANDS")
    bands, n = [], len(acc)
    for lo in range(0, 360, 15):
        m = (ah >= lo) & (ah < lo + 15)
        if m.sum() < 12:
            continue
        b = bl = acc[m]
        order = np.argsort(luminance(bl))
        pct = 100 * m.sum() / n
        bands.append((pct, lo, b, order))
    for pct, lo, b, order in sorted(bands, reverse=True):
        mid = hexof(b[order[len(order) // 2]])
        bright = hexof(b[order[int(len(order) * 0.85)]])
        peak = hexof(b[order[-1]])
        tag = "  <- RARE, reserve for one meaning" if pct < 1.0 else ""
        print(f"  hue {lo:3}-{lo+15:3}deg  {pct:5.1f}%   mid {mid}  bright {bright}  peak {peak}{tag}")

    # ---- contrast sanity on the sampled canvas ------------------------------
    canvas = neutral[np.argmin(np.abs(nl - np.percentile(nl, 10)))]
    print(f"\nCONTRAST AGAINST SAMPLED CANVAS {hexof(canvas)}  (4.5 body, 3.0 large/border)")
    for pct, lo, b, order in sorted(bands, reverse=True)[:4]:
        peak = b[order[-1]]
        print(f"  hue {lo:3}-{lo+15:3} peak {hexof(peak)}  {contrast(peak, canvas):5.1f}:1")
    print("\nTokens that fail here need brightening before they ship. Compute, do not guess.")


if __name__ == "__main__":
    main()
