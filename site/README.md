# SPECTRA marketing hero (`site/`)

This folder is the public home page. The hero is a **scroll + video** product loop, not a static banner.

## Files that make the hero work

| Path | Role |
| --- | --- |
| `index.html` | Markup, CSS, and the full JS engine (scrub, auto-run through stages, HUD, scrollbar) |
| `config.js` | Where **Open the console** goes (`SPECTRA_APP_ORIGIN`) |
| `content/flow.js` | Stage words for the optional card walkthrough section |
| `assets/hero-six-walkthrough.mp4` | **Required** — six stage cards advancing (Analyze → Fixed) |
| `assets/hero-six-walkthrough-poster.jpg` | Poster while the walkthrough loads |
| `assets/hero-six-walkthrough-ending.jpg` | Ending / static-gate still |
| `assets/hero-six-film.mp4` | Second scroll hero (auth.py film) further down the page |
| `assets/hero-six-film-poster.jpg` / `*-ending.jpg` | Film posters |
| `assets/hero-scrub.mp4` (+ posters) | Original parked hero footage (kept for restore) |

If only `index.html` is published, you see captions but **no card motion** — the engine fetches the `.mp4` files and auto-runs the scroll timeline once the video is ready.

## Local

```bash
npm run site          # http://localhost:8080
```

Use a real server (not `file://`) so the hero can stream the videos.

## Render

`scripts/render/build-site.mjs` verifies every file above exists, stamps `config.js`, then Render publishes `site/`.
