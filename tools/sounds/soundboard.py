#!/usr/bin/env python3
"""Render the Android soundboard's test sounds (sb_*.wav): synthesised here from oscillators and
noise, nothing sampled or taken from any other product. Standard library only.

    python3 tools/sounds/soundboard.py   ->   apps/android/app/src/main/res/raw/sb_<name>.wav
"""
import math, os, random, struct, wave

RATE = 22050
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "apps", "android", "app", "src", "main", "res", "raw")
random.seed(7)

def env(t, length, attack=0.005, release=0.05):
    if t < attack: return t / attack
    if t > length - release: return max(0.0, (length - t) / release)
    return 1.0

def render(name, length, fn, gain=0.8):
    n = int(RATE * length); out = []
    phase = [0.0]
    for i in range(n):
        t = i / RATE
        out.append(max(-1.0, min(1.0, fn(t, phase) * env(t, length) * gain)))
    path = os.path.normpath(os.path.join(OUT, f"sb_{name}.wav"))
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(RATE)
        w.writeframes(b"".join(struct.pack("<h", int(s * 32000)) for s in out))
    print(path)

def osc(phase, freq, shape="sine"):
    phase[0] += 2 * math.pi * freq / RATE
    p = phase[0]
    if shape == "saw": return ((p / (2 * math.pi)) % 1.0) * 2 - 1
    if shape == "square": return 1.0 if math.sin(p) >= 0 else -1.0
    return math.sin(p)

# Horn: three detuned saws, a blast.
def horn(t, ph):
    if len(ph) == 1: ph += [0.0, 0.0]
    f = 440 * (1 + 0.02 * math.sin(t * 30))
    a = [ph[0]]; b = [ph[1]]; c = [ph[2]]
    s = osc(a, f, "saw") + osc(b, f * 1.007, "saw") + osc(c, f * 1.5, "saw") * 0.6
    ph[0], ph[1], ph[2] = a[0], b[0], c[0]
    return s / 2.6
render("horn", 0.9, horn, 0.7)
# Boing: a sine whose pitch wobbles down.
render("boing", 0.7, lambda t, ph: osc(ph, 180 + 220 * math.exp(-t * 4) * (1 + 0.35 * math.sin(t * 55))) * math.exp(-t * 2.5))
# Laser: a fast downward sweep.
render("laser", 0.35, lambda t, ph: osc(ph, 2200 * math.exp(-t * 9) + 200, "square") * 0.5 * math.exp(-t * 3))
# Boom: low thump plus noise burst.
render("boom", 0.9, lambda t, ph: (osc(ph, 55 + 90 * math.exp(-t * 18)) * 1.0 + random.uniform(-1, 1) * 0.6 * math.exp(-t * 9)) * math.exp(-t * 3.5))
# Ding: a bright bell.
render("ding", 0.9, lambda t, ph: (math.sin(2 * math.pi * 1320 * t) + 0.4 * math.sin(2 * math.pi * 2640 * t) + 0.2 * math.sin(2 * math.pi * 3960 * t)) / 1.6 * math.exp(-t * 4))
# Quack: a nasal square burst, twice.
def quack(t, ph):
    on = (t % 0.22) < 0.16
    return osc(ph, 520 - 300 * ((t % 0.22) / 0.16), "square") * 0.45 * (1 if on else 0)
render("quack", 0.44, quack)
# Drum hit: snare-ish noise with a tone.
render("snare", 0.4, lambda t, ph: (random.uniform(-1, 1) * 0.8 + osc(ph, 190) * 0.5) * math.exp(-t * 14))
# Womp: a sad descending wah.
render("womp", 1.0, lambda t, ph: osc(ph, 300 * (0.5 ** (t * 1.2)), "saw") * (0.6 + 0.4 * math.sin(t * 14)) * 0.6)
