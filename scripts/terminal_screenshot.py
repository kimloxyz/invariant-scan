#!/usr/bin/env python3
"""Render a terminal screenshot from REAL command output.

Runs a command, captures its stdout/stderr exactly, and draws it in a dark
terminal window. No text is invented: long lines wrap, and if output is
truncated the image says how many lines were omitted.

Usage:
  python3 terminal_screenshot.py --out shot.png --title "invariant-scan" \
      -- python3 invariant_scan.py examples/Vulnerable.sol
  python3 terminal_screenshot.py --out shot.png --max-lines 34 --cwd .. -- <cmd...>
"""
import argparse, os, subprocess, sys, textwrap
from PIL import Image, ImageDraw, ImageFont

W, H = 1600, 900
BG, WIN, BAR = (5, 7, 12), (10, 14, 22), (16, 21, 33)
TEXT, MUTED, CYAN, GREEN = (220, 232, 245), (140, 160, 185), (0, 229, 255), (0, 234, 144)
RED, AMBER = (255, 90, 120), (255, 176, 32)

def font(size, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size)

def color_for(line):
    if "[CRITICAL]" in line: return RED
    if "[HIGH]" in line: return AMBER
    if line.startswith("$ "): return GREEN
    if line.strip().startswith(("invariant:", "foundry:")): return CYAN
    if line.strip().startswith("why:"): return MUTED
    return TEXT

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--title", default="terminal")
    ap.add_argument("--cwd", default=None)
    ap.add_argument("--max-lines", type=int, default=33)
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.cmd[1:] if a.cmd[:1] == ["--"] else a.cmd
    if not cmd:
        sys.exit("no command given after --")
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=a.cwd)
    output = (proc.stdout + proc.stderr).rstrip("\n")
    raw = [f"$ {' '.join(cmd)}"] + (output.split("\n") if output else [])
    raw.append(f"[exit {proc.returncode}]")
    lines = []
    for line in raw:
        lines.extend(textwrap.wrap(line, 118, subsequent_indent="    ") or [""])
    omitted = 0
    if len(lines) > a.max_lines:
        omitted = len(lines) - a.max_lines
        lines = lines[: a.max_lines - 1] + [f"... ({omitted} more lines, real output truncated for the screenshot)", lines[-1]]
    img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
    d.rounded_rectangle([40, 36, W - 40, H - 36], 18, fill=WIN, outline=(33, 45, 64), width=2)
    d.rounded_rectangle([40, 36, W - 40, 96], 18, fill=BAR)
    d.rectangle([40, 78, W - 40, 96], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([70 + i * 34, 56, 88 + i * 34, 74], fill=c)
    d.text((W // 2, 65), a.title, font=font(20, True), fill=MUTED, anchor="mm")
    y = 118
    for line in lines:
        d.text((72, y), line, font=font(19, line.startswith("$ ")), fill=color_for(line))
        y += 21
        if y > H - 60: break
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    img.save(a.out)
    print(f"wrote {a.out} exit={proc.returncode} lines={len(lines)} omitted={omitted}")

if __name__ == "__main__":
    main()
