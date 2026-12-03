# Generates the logo from the pixel grid below: "› · ‹", two sides closing in on the middle.
# Writes web/logo.svg, web/apple-touch-icon.png and assets/logo.svg.
# Run: python3 scripts/logo.py
import os, struct, zlib

GRID = """
.........
.........
.........
.#.....#.
..#.#.#..
.#.....#.
.........
.........
.........
""".split()
N = len(GRID)
TILE, INK = (0x10, 0xF0, 0x7F), (0, 0, 0)
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')


def svg():
    d = ''
    for y, row in enumerate(GRID):
        x = 0
        while x < N:
            if row[x] == '#':
                s = x
                while x < N and row[x] == '#':
                    x += 1
                d += f'M{s} {y}h{x - s}v1h-{x - s}z'
            else:
                x += 1
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {N} {N}" shape-rendering="crispEdges">'
            f'<rect width="{N}" height="{N}" fill="#10f07f"/><path fill="#000" d="{d}"/></svg>\n')


def png(scale):
    size = N * scale
    raw = b''.join(b'\0' + b''.join(bytes(INK if GRID[y // scale][x // scale] == '#' else TILE) for x in range(size))
                   for y in range(size))
    chunk = lambda t, d: struct.pack('>I', len(d)) + t + d + struct.pack('>I', zlib.crc32(t + d) & 0xffffffff)
    return (b'\x89PNG\r\n\x1a\n' + chunk(b'IHDR', struct.pack('>IIBBBBB', size, size, 8, 2, 0, 0, 0))
            + chunk(b'IDAT', zlib.compress(raw, 9)) + chunk(b'IEND', b''))


if __name__ == '__main__':
    for path in ('web/logo.svg', 'assets/logo.svg'):
        open(os.path.join(ROOT, path), 'w').write(svg())
    open(os.path.join(ROOT, 'web/apple-touch-icon.png'), 'wb').write(png(180 // N))  # 180 px, pixel-exact
