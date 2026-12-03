# Generates assets/wordmark.svg (dark ink) and assets/wordmark-dark.svg (light ink) for the README:
# the pixel logo next to "mitmstick" in Alpha Lyrae, outlined so GitHub needs no font.
# The 4th and 8th letters use the font's pixel set, as the browser's contextual alternates do.
# Needs fonttools and brotli: python3 -m pip install fonttools brotli; python3 scripts/wordmark.py
import os, sys
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.ttLib import TTFont

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
font = TTFont(os.path.join(ROOT, 'web/fonts/AlphaLyrae-Medium.woff2'))
glyphs, hmtx, upm = font.getGlyphSet(), font['hmtx'], font['head'].unitsPerEm

WORD, PIXEL = 'mitmstick', {3, 7}
SIZE, BASE, X0, TRACK = 54, 47, 86, -0.02  # px font size, baseline y, text start x, tracking (em)
s = SIZE / upm
pen, x = SVGPathPen(glyphs), X0
for i, ch in enumerate(WORD):
    name = font.getBestCmap()[ord(ch)] + ('.ss01' if i in PIXEL else '')
    glyphs[name].draw(TransformPen(pen, (s, 0, 0, -s, x, BASE)))
    x += hmtx[name][0] * s + TRACK * SIZE
text = pen.getCommands()
width = round(x + 4)

# Logo: the same 9x9 grid as scripts/logo.py, 7 px per cell.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logo import GRID
cells = ''.join(f'M{c * 7} {r * 7}h7v7h-7z' for r, row in enumerate(GRID) for c, v in enumerate(row) if v == '#')
logo = f'<rect width="63" height="63" fill="#10f07f"/><path fill="#000" d="{cells}"/>'

for name, ink in (('wordmark.svg', '#000'), ('wordmark-dark.svg', '#fff')):
    open(os.path.join(ROOT, 'assets', name), 'w').write(
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} 63" width="{width * 2}" height="126" role="img" aria-label="mitmstick">'
        f'<g shape-rendering="crispEdges">{logo}</g><path fill="{ink}" d="{text}"/></svg>\n')
