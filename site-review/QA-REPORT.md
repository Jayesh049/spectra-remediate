# Phase 9 self-test: SPECTRA Remediate site

Run against a real controllable browser (Playwright + Chromium), not approximated.

```
node site-review/serve.py 8100          # threaded static server for site/
node site-review/qa-site.mjs            # the checklist, 61 checks
node site-review/qa-flick.mjs           # the flick test, isolated, 400ms cadence
node site-review/qa-shots.mjs           # section screenshots for the fresh-eyes pass
```

**Result: 61 passed, 0 failed.** Plus the flick test passing standalone.

---

## The copy gate (mandatory, before anyone saw it)

| Search | Result |
|---|---|
| em dashes | **0** |
| leverage, seamless, empower, unlock, robust, actionable, data-driven, solutions | **0** |
| testament, landscape, delve, elevate | **0** in copy |
| "it's not just X, it's Y", false ranges, vague attributions, big-finish conclusions | none found |

Two hits were investigated and cleared. `landscape` appears twice, both times inside the
`(orientation: landscape)` media query and its matching JS gate string, which is a technical
token and not copy. The two declared brand devices stay by prior intent: the triplet
"Found fast. Fixed slowly. Forgotten quietly." and the quartet "Detect. Fix. Review. Verify.",
which is the repo's own phrase for its loop.

## The scrub

| Check | Result |
|---|---|
| Video loads and is seekable | 21.4s, readyState 4 |
| Scrub at top / middle / bottom | t=0.43s / 10.70s / 20.97s, all within 0.05s of target |
| Console upscale bound | **0.870x at 1440x900** (a downscale) |
| Every band reaches full opacity and full assembly | 6 of 6 |

## The flick test (isolated, 400ms between flicks, fresh load per step size)

| Step | Full-opacity samples per band | Verdict |
|---|---|---|
| 120px | 9, 9, 10, 8, 8, 9 | every beat readable for 8+ flicks, floor is 5 |
| 240px | 5, 5, 5, 3, 4, 5 | no beat skippable |
| 360px | 3, 3, 3, 3, 2, 4 | no beat skippable |

## Worst-pixel legibility (floor 3.5:1)

Measured the way `scrub-pipeline.md` prefers: the text spans are hidden, the real composited
page is screenshotted at that scroll position, and the lightest pixel inside the text's
bounding box is found. Every scrim layer is therefore measured exactly as a visitor sees it.

| Band | Worst pixel | |
|---|---|---|
| 1 | 15.82:1 | |
| 2 | 16.15:1 | |
| 3 | 16.45:1 | |
| 4 | 16.08:1 | |
| 5 | 16.02:1 | |
| 6 | 15.82:1 | |

All far clear of the floor, because the caption lane sits on the page canvas rather than over
live footage. That was a deliberate hero-treatment decision, recorded in the design package.

## The five static-hero gates

Tested with real touch emulation, so `(pointer: coarse)` genuinely matches.

| Gate | Hero served | Video downloaded | Sideways scroll | Console errors |
|---|---|---|---|---|
| phone 375x812 | static | no | none | 0 |
| phone 375x667 | static | no | none | 0 |
| portrait tablet 820x1180 | static | no | none | 0 |
| landscape phone 740x420 | static | no | none | 0 |
| reduced motion 1440x900 | static | no | none | 0 |
| desktop 1280x800 | **scrub** | yes | none | 0 |

## Reduced motion, flipped live, in both directions

- Flip **in** mid-session: every section pinned to its final state, the map drawn, counters at
  target, the hold interaction completed. Drives stopped.
- Flip **back out**: the scrub re-arms, caches reset, band 3 recomputes to full opacity.

## Complete without the video

The video URL was blocked at the network layer rather than renamed. The page falls back to the
poster, the loading ring is replaced by an honest scroll chevron, the captions still carry the
whole journey, and there are no page errors.

Also hardened for no JavaScript at all: a `<noscript>` block reveals every entrance final state,
since `.rv .part { opacity: 0 }` would otherwise hide the page.

## Everything else

- 10 of 10 section entrances played; stagger delays retired afterwards, so later hovers do not lag
- Counters reach 12, 13, 4, 0
- Topology: 5 edges draw themselves, 6 node cards, travelling light on the edges
- Press and hold: advances OPEN to PATCHED mid-hold, eases back on early release, reaches
  VERIFIED on completion and latches there
- Tabs switch, FAQ opens, form rejects an empty submit and shows its success state
- 13 of 13 anchor links resolve
- Zero console errors at every viewport tested

---

## Bugs this pass found and fixed

1. **All six topology node cards collapsed onto the origin.** A CSS `transform` on `.node-card`
   silently overrode the SVG `transform="translate(x,y)"` attribute on the same element, so every
   card stacked at (0,0). Fixed by nesting: an outer `<g>` carries the position, an inner `<g>`
   carries the entrance. This is exactly the hazard `scrub-pipeline.md` warns about, and it was
   invisible until the section was screenshotted.
2. **`#local` was a dead anchor.** The closing call to action linked to a section that had no id.
3. **The hero headline left "part." as a widow.** Fixed with `text-wrap: balance`.
4. **Anchor jumps landed under the fixed nav.** Fixed with `scroll-margin-top: 96px`.
5. **The nav call to action wrapped to two lines on a phone** and crowded the bar. Hidden below
   560px, where the page has calls to action throughout anyway.
6. **The topology's centre node was off screen on a phone** while the copy said "press and hold
   the centre node". The map container now parks its horizontal scroll on that node.
7. **The diff used cyan for added lines**, breaking the rule that cyan means only "verified".
   Added lines are now gold.
8. **JetBrains Mono ligatures rewrote `!==` as a single glyph** inside a security diff. Ligatures
   disabled in code blocks, so the literal characters show.
9. **The verified node's gauge stayed gold** after reaching VERIFIED. Now follows the state.

## Known limits, stated plainly

- **The form goes nowhere.** It is a JavaScript-only success state and the microcopy says so on
  the page. Switching it to a mailto address or a form service is a one-line change.
- **`og:url` and `og:image` are empty**, marked with a `<!-- DEPLOY STEP -->` comment. They need
  absolute URLs, which do not exist until the site is deployed.
- **Phase 10 has not run.** The site is not deployed anywhere; it has only been served locally.
- **The hero source is 800x600**, so the console is framed rather than full-bleed. The upscale
  never exceeds 1.375x on any screen and is a downscale on common ones.
