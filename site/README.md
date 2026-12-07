# mitmstick website

Astro static site: landing page with animated SVG diagrams of how mitmstick works.

```bash
pnpm install
pnpm dev        # http://localhost:4321
pnpm build      # static output in dist/
pnpm astro check
```

The looping diagrams are plain CSS keyframes generated at build time (`src/lib/anim.ts`). Every
element in a diagram shares one period and gets a negative `animation-delay`, so packets, flashes,
readout rows and captions stay on one clock. A diagram only animates while it is on screen (the
`.run` class set in `src/layouts/Layout.astro`); with reduced motion or no JS it shows its final frame.

Brand assets (`public/logo.svg`, `public/halftone.svg`, the Alpha Lyrae font) are copies of the ones
in `../web/`; regenerate those with `../scripts/logo.py` and `../scripts/halftone.py` and copy them over.
