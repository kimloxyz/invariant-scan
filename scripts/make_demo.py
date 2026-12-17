#!/usr/bin/env python3
"""Render assets/demo.gif (+ demo.mp4) from REAL command output.

Every command below is actually executed in the repo root and its exact
stdout is drawn. Filtering is done by head/grep inside the displayed
command itself, so nothing is silently truncated. The only styling is
severity/label colour matching the text's own semantics; the tool's
plain-text output is otherwise verbatim (long lines word-wrap, as a
terminal would wrap them).

Usage: python3 scripts/make_demo.py
"""
import os, re, shutil, subprocess, sys, textwrap
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = os.path.join(ROOT, "assets")
W, H = 1280, 720
BG, WIN, BAR = (5, 7, 12), (10, 14, 22), (16, 21, 33)
TEXT, MUTED, CYAN, GREEN = (220, 232, 245), (140, 160, 185), (0, 229, 255), (0, 234, 144)
RED, AMBER, YELLOW = (255, 90, 120), (255, 160, 64), (232, 205, 120)
X0, TOP, LINE_H, MAX_LINES, COLS = 52, 102, 26, 22, 97

def font(size, bold=False):
    name = "DejaVuSansMono-Bold.ttf" if bold else "DejaVuSansMono.ttf"
    return ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/{name}", size)

F, FB, FT = font(20), font(20, True), font(18, True)
CW = F.getlength("M" * 100) / 100

# (command, pause-after-output-ms, per-output-line-ms, run-delay-ms)
SCENES = [
    ("python3 invariant_scan.py examples/Vulnerable.sol | head -n 11", 3600, 90, 350),
    ("python3 invariant_scan.py examples/Vulnerable.sol | grep -E 'IS0|findings'", 3600, 80, 350),
    ("python3 invariant_scan.py examples/Safe.sol", 2000, 100, 350),
    ("python3 -m unittest discover -s tests 2>&1 | grep -E '^(Ran|OK)'", 3800, 120, 550),
]

def run(cmd):
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, cwd=ROOT)
    if p.stderr.strip():
        print(f"WARNING stderr for {cmd!r}:\n{p.stderr}", file=sys.stderr)
    print(f"$ {cmd}\n{p.stdout}", end="")
    return p.stdout.rstrip("\n").split("\n") if p.stdout.strip() else []

def wrap(line):
    if len(line) <= COLS:
        return [line]
    indent = re.match(r" *", line).group(0)
    return textwrap.wrap(line, COLS, subsequent_indent=indent + "  ",
                         break_long_words=False, break_on_hyphens=False) or [""]

HEADER = re.compile(r"^(\S+:\d+)(  )(\[(?:CRITICAL|HIGH|MEDIUM)\])( )(IS\d+)( .*)$")
SEV = {"[CRITICAL]": RED, "[HIGH]": AMBER, "[MEDIUM]": YELLOW}

def segments(text, kind):
    """(text, colour, bold) pieces. Colour only mirrors the text's meaning."""
    if kind == "cmd":
        return [("$ ", GREEN, True), (text, TEXT, True)]
    m = HEADER.match(text)
    if m:
        path, g1, sev, g2, rule, rest = m.groups()
        return [(path, MUTED, False), (g1, TEXT, False), (sev, SEV[sev], True),
                (g2, TEXT, False), (rule, CYAN, True), (rest, TEXT, False)]
    s = text.strip()
    for label, colour, body in (("why:", MUTED, MUTED), ("invariant:", CYAN, TEXT),
                                ("foundry:", GREEN, TEXT)):
        if s.startswith(label):
            i = text.index(label) + len(label)
            return [(text[:i], colour, True), (text[i:], body, False)]
    if kind in ("why:",):  # wrapped continuation of a why line
        return [(text, MUTED, False)]
    if re.match(r"^\d+ findings", text):
        return [(text, GREEN if text.startswith("0 ") else AMBER, True)]
    if text == "OK" or text.startswith("Ran "):
        return [(text, GREEN, True)]
    return [(text, TEXT, False)]

def kind_of(line):
    s = line.strip()
    return "why:" if s.startswith("why:") else "out"

def render(lines, cursor):
    img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
    d.rounded_rectangle([28, 24, W - 28, H - 24], 18, fill=WIN, outline=(33, 45, 64), width=2)
    d.rounded_rectangle([28, 24, W - 28, 80], 18, fill=BAR)
    d.rectangle([28, 62, W - 28, 80], fill=BAR)
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([54 + i * 32, 43, 72 + i * 32, 61], fill=c)
    d.text((W // 2, 52), "invariant-scan", font=FT, fill=MUTED, anchor="mm")
    view = lines[-MAX_LINES:]
    for i, (text, kind) in enumerate(view):
        y, x = TOP + i * LINE_H, X0
        for seg, colour, bold in segments(text, kind):
            d.text((x, y), seg, font=FB if bold else F, fill=colour)
            x += CW * len(seg)
        if cursor and i == len(view) - 1 and kind == "cmd":
            d.rectangle([x + 2, y + 2, x + 2 + CW - 2, y + 22], fill=GREEN)
    return img

def main():
    frames = []  # (image, duration_ms)
    lines = [("", "cmd")]

    def add(ms, cursor=True):
        frames.append((render(list(lines), cursor), ms))

    def pause(ms):
        left, on = ms, True
        while left > 0:
            step = min(500, left)
            add(step, cursor=on); left -= step; on = not on

    pause(700)
    for cmd, read_ms, line_ms, run_ms in SCENES:
        out = run(cmd)
        for n in range(2, len(cmd) + 2, 2):          # type ~27 chars/sec
            lines[-1] = (cmd[:n], "cmd"); add(75)
        lines[-1] = (cmd, "cmd"); add(run_ms, cursor=False)   # enter; it runs
        for line in out:
            for piece in wrap(line):
                lines.append((piece, kind_of(line)))
                add(line_ms, cursor=False)
        lines.append(("", "cmd"))                    # shell prompt returns
        pause(read_ms)

    total = sum(ms for _, ms in frames) / 1000
    print(f"frames={len(frames)} duration={total:.2f}s display_lines={len(lines)}")
    os.makedirs(ASSETS, exist_ok=True)

    # GIF: one shared palette (from frames holding every colour), no dither
    probe = Image.new("RGB", (W, H * 3))
    for i, idx in enumerate((len(frames) // 3, 2 * len(frames) // 3, len(frames) - 1)):
        probe.paste(frames[idx][0], (0, i * H))
    palette = probe.quantize(colors=128, method=Image.Quantize.MEDIANCUT)
    gif = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im, _ in frames]
    gif_path = os.path.join(ASSETS, "demo.gif")
    gif[0].save(gif_path, save_all=True, append_images=gif[1:], loop=0,
                duration=[ms for _, ms in frames], optimize=True)
    print(f"wrote {gif_path} {os.path.getsize(gif_path)/1e6:.2f} MB")

    # MP4 via ffmpeg concat demuxer (variable frame durations -> 30 fps CFR)
    if shutil.which("ffmpeg"):
        tmp = "/tmp/invariant-demo-frames"; shutil.rmtree(tmp, ignore_errors=True)
        os.makedirs(tmp)
        with open(f"{tmp}/list.txt", "w") as fh:
            for i, (im, ms) in enumerate(frames):
                im.save(f"{tmp}/f{i:04d}.png")
                fh.write(f"file 'f{i:04d}.png'\nduration {ms/1000:.3f}\n")
            fh.write(f"file 'f{len(frames)-1:04d}.png'\n")
        mp4 = os.path.join(ASSETS, "demo.mp4")
        subprocess.run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat",
                        "-safe", "0", "-i", f"{tmp}/list.txt", "-r", "30",
                        "-c:v", "libx264", "-preset", "slow", "-crf", "19",
                        "-pix_fmt", "yuv420p", "-movflags", "+faststart", mp4], check=True)
        print(f"wrote {mp4} {os.path.getsize(mp4)/1e6:.2f} MB")

if __name__ == "__main__":
    main()
