# Generates web/halftone.svg: a sparse dither of square dots, densest at the top right.
# Used as a CSS mask, so its colour comes from the theme. Run: python3 scripts/halftone.py
import math, random, os
random.seed(7)
W, H, G, D = 1200, 800, 12, 2
fx, fy, R = 1150, 120, 1000
d = []
for j in range(H // G):
    for i in range(W // G):
        x, y = i * G, j * G
        t = max(0.0, 1 - math.hypot((x - fx) * 0.8, (y - fy) * 1.2) / R)
        if random.random() < t ** 2.2 * 0.85:
            d.append(f'M{x} {y}h{D}v{D}h-{D}z')
out = os.path.join(os.path.dirname(__file__), '..', 'web', 'halftone.svg')
open(out, 'w').write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" shape-rendering="crispEdges"><path d="{"".join(d)}"/></svg>\n')
print(len(d), 'dots')
