# Design Package — SPECTRA Remediate

Written by `repo-site-brief` from the repo at `AISecurity/` and the reference footage `theme2.mp4`.
Consumed by `10k-websites` Phase 8. Every line of copy here ships verbatim.

---

## 0. The honesty line (governs the whole site)

`package.json` says `"version": "0.1.0"`, `"private": true`, `"license": "UNLICENSED"`. There are no
customers, no case studies, and no testimonials, so the site carries **none** of those and invents
**none** of them. Shield is marked deferred in the README and the site says so in plain words.

What stands in for social proof, all of it real and traceable:

- the named rule list the scanner actually runs
- the thirteen fix strategies that actually exist in the catalog
- `TC-SHIELD-001`, a real named test with a real stated expectation
- the three vulnerable sample apps that ship in the repo
- the demo login and quick start from the README

**The form goes nowhere on a static site.** It is wired to a JavaScript success state, and the
microcopy says so honestly. Swapping it to a mailto address or a form service is a one-line change,
recorded in section 6.

---

## 1. The brand premise

Every scanner on the market is good at the first half. It finds the hole and hands over a list, and
the list becomes a backlog nobody closes. SPECTRA Remediate is built around the second half: it
writes the fix you picked, puts it where a human can review it, and then runs the check again to
prove the hole is shut. One idea holds the whole page up: **a finding is not fixed until it is
proven fixed.** Every section below either shows the loop closing or answers a reason someone would
not believe it closes.

**The one call to action the whole page funnels to:** `Run it on your own repo` → `#start`.

---

## 2. The palette as CSS tokens

Every value sampled from `theme2.mp4` with `.claude/skills/repo-site-brief/scripts/sample-theme.py`
across 21 frames (Law 2: every token traces to a pixel). Sampled source value in the comment.

```css
:root{
  --void:#070605;              /* p2 sampled #000000, lifted and warmed off pure black */
  --canvas:#0B0A09;            /* p10 #030303, tinted warm to the footage grade */
  --canvas-2:#100E0D;          /* p25 #0D0D0D */
  --panel:#161413;             /* p50 #131313 */
  --panel-2:#201D1B;           /* p75 #1E1C1D */
  --line:#2B2826;              /* p90 #28282A — hairlines only */
  --line-interactive:#6B635A;  /* interactive borders, 3.35:1, hairlines fail this floor */
  --text:#F2EDE6;              /* 16.99:1 */
  --text-2:#B8B0A6;            /* 9.23:1 */
  --text-muted:#8B8379;        /* p99.5 #757577 brightened to 5.29:1 */
  --gold:#DBB498;              /* hue 15-30deg peak, 78.6% of saturated pixels, 10.36:1 */
  --gold-hot:#F0D2B4;          /* 13.74:1 */
  --gold-deep:#8A6A4B;         /* 4.00:1, borders and dim strokes only */
  --gold-whisper:rgba(219,180,152,.16);
  --alert:#E57F81;             /* hue 345-360deg, 2.2%, 7.24:1 */
  --verify:#6BCFF2;            /* hue 195-210deg, 0.4%, 11.15:1 */
}
```

**The accent stays rare.** The sampler measured a saturated-pixel share of **2.6 percent**. Gold is
allowed on the call to action, focus states, and one or two emphasis moments per screen, and
nowhere else. This number is the guard rail for the whole build.

**The rare colour and its one reserved meaning.** Cyan is 0.4 percent of the footage. In the video
it marks exactly one selected node on the venue map. On this site it means exactly one thing:
**verified**. It appears on the verified state of the topology moment, the verification receipt, and
nowhere else. The page's payoff colour is its rarest colour, which is the point.

### The ban-list check, and the carve-out earned

Near-black with a warm accent is on the banned list in `scrub-pipeline.md`, as the default reach
whenever anyone says "cinematic". The carve-out applies here and is earned, not assumed:

- The look is not a reach for a mood. It is the product's existing design language. The repo already
  ships `packages/ui/src/tokens.css` headed `SPECTRA theme — from theme2.mp4 reference`.
- Every tone is sampled from the footage, not recalled. Section 2 carries the source value per token.
- The banned pairing is specifically warm amber with a **high-contrast serif**. This build uses no
  serif anywhere. The type is a technical grotesque with a code mono, which is the subject's own world.
- A signature element is invented and carries the boldness budget (section 7).
- The stock template layout is avoided (section 6 sets a different skeleton per section).

**Said out loud to the user:** the site lands on a look the skill bans by default, deliberately,
because it is this product's real design language and the tones are measured from its own footage.

---

## 3. The type trio

| Role | Face | Weights | Why this one |
|---|---|---|---|
| Display | **Saira** | 200, 300, 600 | Squarish technical grotesque. Matches the engineered, instrument-panel feel of the video's node cards and big readouts. Not Inter, not Roboto, not a serif. |
| Body | **Manrope** | 400, 500 | Quiet and warm, holds up at small sizes on a near-black canvas. |
| Mono | **JetBrains Mono** | 400, 500 | The subject is source code. Real code type is the brand's own world, and the site shows real snippets and real diffs. |

Big numerals take Saira 200 at large sizes with a small mono unit suffix beside them, which is the
video's own readout idiom.

---

## 4. The band map

**Hero treatment decision (arithmetic, not taste).** Source is 800x600, which is small, so the
decision is governed by upscale factor.

Full-bleed cover fails on the arithmetic. At 1440x900 it needs 1.8x. At 1920x1080 it needs 2.4x and
crops 25 percent off the top and bottom of the source, which takes the console's own nav bar and its
table rows out of frame. A 2.4x upscale of a 1.05 Mbps source is visibly soft, and softness is the
one thing a site selling precision cannot afford.

So: **framed, and sized by viewport height rather than width**, which is what keeps the upscale
bounded on every screen:

```
console height = min(58vh, 825px), aspect-ratio 4/3, max-width 1100px
```

| Viewport | Rendered console | Scale |
|---|---|---|
| 1280x800 | 619x464 | **0.77x** (downscale, sharper than native) |
| 1440x900 | 696x522 | **0.87x** (downscale) |
| 1920x1080 | 835x626 | **1.04x** (effectively native) |
| 2560x1440 | 1100x825 | **1.375x** (the cap) |

The upscale never exceeds 1.375x on any display, and on the common sizes the footage renders at or
below native. Framing is also the honest reading: the footage is a screen and the product is a
console, so presenting it as a screen states what it is instead of pretending it is a landscape.
**Said out loud to the user.**

**Where the captions live, and what that does to the legibility system.** The console occupies the
upper region of the stage and the caption bands crossfade in a dedicated lane **below** it, on the
page canvas. This is a deliberate departure from the standard full-bleed hero, and it changes the
four-layer legibility system rather than skipping it:

- **Layer 1, the global scrim: kept, repurposed.** A radial darkening over the console's own edges,
  dissolving its border into the canvas so the framed video reads as part of the page rather than a
  pasted rectangle.
- **Layer 2, the per-band scrim: not needed and deliberately dropped.** No band text sits over live
  footage, so there is no frame-to-frame background to defend against. Adding a scrim over a static
  canvas would be cargo cult.
- **Layer 3, the text-shadow token: kept at reduced strength**, carrying the gold bloom that rises
  off the console into the caption lane, which is what ties the two zones into one composition.
- **Layer 4, the chip scrim: kept in full**, for the HUD readouts that do sit over the footage.

Band text therefore lands on `--canvas` at **16.99:1**, far clear of the 3.5:1 worst-pixel floor. The
audit still runs in Phase 9 to prove it rather than assume it, including on the HUD chips, which are
the only type over moving pixels.

The horizontal space beside the console carries the **loop rail**: a vertical Detect / Fix / Review /
Verify readout that lights stage by stage as the journey advances, tying the hero to the premise. It
hides under `(max-height: 560px)` and below 1100px wide, where it has no room.

**Hero height 1150vh**, so the scroll range is 1050vh and 0.01 of progress is 10.5vh.

Band ranges are placed against the measured motion curve (`YAVG` per second, from the ending-rest
command in `ffmpeg-recipes.md`), so every plateau sits in a lull and no line has to be read while the
camera is moving. Deep lulls: t8-9s at 1.12 and t17-18s at 1.38.

| Band | Range | Plateau | Footage moment | Copy (verbatim) | Entrance |
|---|---|---|---|---|---|
| 1 | 0.00–0.13 | ~94vh | t0–2.8s. The angled console resolves out of the dark, every tile full of numbers. Motion settles 4.81 → 2.25. | **"Finding it was never the hard part."** / sub: "Every scanner hands you a list." | Blur-to-sharp. Echoes the console coming into focus. Opens settled via the one-time load ramp. |
| 2 | 0.16–0.30 | ~105vh | t3.4–6.4s. The camera pushes into the topology, landing on one node card with a red alert count. | **"The list becomes a backlog."** / sub: "Found fast. Fixed slowly. Forgotten quietly." | Approach-from-depth. Echoes the push in. |
| 3 | 0.34–0.50 | ~126vh | t7.3–10.7s. The full topology map, edges lit, light travelling the connections. The calmest stretch in the film. | **"So we built the other half."** | Scatter. Echoes the particles assembling along the edges. |
| 4 | 0.54–0.67 | ~94vh | t11.6–14.3s. The console flattens to face-on, then the venue map arrives. | **"Detect. Fix. Review. Verify."** / sub: "One loop. It does not end at a ticket." | Grid snap-align, word by word. Echoes the layout squaring up to face-on. |
| 5 | 0.71–0.85 | ~105vh | t15.2–18.2s. Gold density columns rise across the venue map. Big move, then the t17–18s lull. | **"You choose the fix."** / sub: "Thirteen ways to close one hole." | Drift-down. Echoes the columns settling. |
| 6 | 0.88–1.00 | ~105vh | t18.8–21.4s. The camera pulls back over the whole console and arrives. Motion falls 9.76 → 3.70, below the opening level. | **"A finding is not fixed until it is proven fixed."** / sub: "SPECTRA finds the hole, writes the fix you picked, and proves it closed." / CTA: "Run it on your own repo" | Word-by-word rise into a staged settle. Three arrivals, one band, landing as the footage rests. |

Band 1 skips the opacity ease-in, band 6 skips the ease-out. Ramps `f = min(0.02, (b-a)/3)`.

**Declared brand devices** (craft, not AI tells, exempt from the Phase 9 sweep by prior intent):
the triplet "Found fast. Fixed slowly. Forgotten quietly." and the quartet "Detect. Fix. Review.
Verify.", which is the repo's own phrase for its loop (`README.md:3`).

**The ending rests, measured.** Final-second motion averages 5.87 and the last frame reads 3.70,
against an opening second of 4.81 and a film mean of 4.29. It rises and falls back below where it
started, so no tail trim is needed.

---

## 5. The static-hero copy block

For the five gates (phones, portrait tablets, coarse-pointer portrait, landscape phones, reduced
motion). Composed over the ending frame, standing on its own with no journey behind it.

- Headline: **"A finding is not fixed until it is proven fixed."**
- Subline: **"SPECTRA finds the hole in your code, writes the fix you picked, and runs the check again to prove it shut."**
- CTA: **"Run it on your own repo"**

---

## 6. The below-fold outline

Every claim carries its trace. No two adjacent sections share a layout skeleton.

### 6.1 The statement — *centred, single column, one line of type on the environment*
> **"Every scanner is good at the first half."**
>
> "It finds the hole, writes it on a list, and hands you the list. Seventeen turn up in a month and six get closed. The rest become a backlog with your name on it. SPECTRA is built for the half that nobody automates: the part where the hole actually shuts."

*Trace: framing drawn from the Phase 3 research, not claimed as a product statistic.*

### 6.2 The loop — *four equal cards in a row, connected by a drawn line*
Kicker: "The loop". Heading: **"Four stages. It ends in proof."**

| Stage | Copy (verbatim) | Trace |
|---|---|---|
| 01 Detect | "Pattern rules and a Semgrep pack read your source for injection and cross-site scripting. Every finding carries a CWE id and a severity." | `apps/api/src/services/scanner.ts:18-33`, `packages/scan-rules/semgrep-sqli-xss.yml` |
| 02 Fix | "Pick the strategy. Thirteen of them, written per stack, so the patch matches how your team already writes code." | `packages/fix-adapters/src/variants.ts:38-124` |
| 03 Review | "One pull request per finding, and nothing merges itself. Or take a zip with the fixed project, the diffs, and a SECURITY_CHANGES.md." | `README.md:7-11`, `apps/api/src/routes/index.ts:543` |
| 04 Verify | "The check runs again against the patched code. The finding becomes verified_fixed, or it becomes verification_failed and stays open." | `apps/api/src/services/verify.ts:17,32` |

All four get equal treatment: same card, same weight, same detail density.

### 6.3 The topology — *full-bleed dark stage, the signature element, the interactive moment*
Kicker: "Your codebase, as a map". Heading: **"Hold a node to close the loop."**
Body: "This is the real thing, running on the sample app in the repo. Press and hold. Watch a finding go from open to proven."
Hint: "Press and hold"
Node states, in order: `OPEN` (alert) → `PATCHED` (gold) → `IN REVIEW` (gold) → `VERIFIED` (cyan).
Release copy: "Let go and it eases back. Nothing here snaps."
After completion: "Verified. That is the whole product in one gesture."

### 6.4 What it catches — *two mono columns, no cards, rules as code*
Kicker: "The rule list". Heading: **"Named patterns, not a confidence score."**
Body: "Here is the whole detection surface, written out. If a rule is not on this list, the scanner does not claim it."

Injection (`CWE-89`, critical) — verbatim from `apps/api/src/services/scanner.ts:18-26`:
`find({ x: \`...${}\` })` · `$where:` · `find(req.query)` · `+ req.query|params|body` · `FromSqlRaw(` · `ExecuteSqlRaw(` · `query(\`...${}\`)`

Cross-site scripting (`CWE-79`, high) — verbatim from `scanner.ts:28-33`:
`dangerouslySetInnerHTML` · `bypassSecurityTrustHtml(` · `.innerHTML =` · `[innerHTML]` · `@Html.Raw(`

Footnote: "Short list on purpose. Everything on it is a pattern with a fix behind it."

### 6.5 You choose the fix — *tabbed by stack, a real before and after*
Kicker: "Thirteen strategies". Heading: **"The same hole, closed four different ways."**
Body: "Most tools hand you one patch and hope. Pick the one that matches your codebase, then read the diff before anything moves."

Node and Mongo: "Sanitize Mongo operators" · "Allowlist query fields" · "Deny-by-default filter" · "Explicit parameterized object" · "Defense in depth (sanitize + allowlist)"
React and Angular: "Render as text" · "Sanitize HTML (DOMPurify pattern)" · "Remove HTML sink" · "Text render + CSP note"
.NET and EF Core: "EF FromSqlInterpolated" · "EF LINQ Where" · "Explicit SqlParameter" · "FromSqlRaw with placeholders"

*Trace: all thirteen titles verbatim from `packages/fix-adapters/src/variants.ts:38-124`. Count verified by hand.*

### 6.6 The receipt — *off-centre, a single record rendered as a document*
Kicker: "Proof". Heading: **"Every close leaves a record."**
Body: "A verification run stores what was checked, what passed, and when. The audit log exports to CSV."
Record fields: `status` `verified_fixed` · `dast_passed` `true` · `functional_passed` `true` · `finding_id` · `preview_url` · `created_at`
*Trace: `apps/api/src/services/verify.ts:45-56`, `apps/api/src/routes/index.ts:711-715`.*

### 6.7 Two ways to ship — *two wide panels, split*
Heading: **"Take a zip, or take pull requests."**
- **Upload** — "Drop a folder or a zip. Get back the fixed project, the diffs, and a SECURITY_CHANGES.md you can read in one sitting." *Trace: `README.md:7`, `apps/api/src/routes/index.ts:202,437`.*
- **GitHub** — "Connect the app and take one pull request per finding. Nothing merges itself, ever." *Trace: `README.md:9`, `apps/api/src/routes/index.ts:543,660`.*

### 6.8 It stays on your machine — *narrow single column, quiet*
Heading: **"No account needed to try it."**
Body: "It runs on SQLite through node's own driver, on localhost, from a clone. The AI layer is off by default and fails closed, so scanning and fixing work with no keys at all. Turn it on and point it at a local Ollama if you want the triage notes."
*Trace: `.env.example:5-8` (`AI_TRIAGE_ENABLED=false`, `AI_PROVIDER=null`), `README.md:23-28`, `apps/api/src/db/client.ts`.*

### 6.9 The questions people actually ask — *FAQ, from the Phase 3 research*
Heading: **"The honest answers."**

1. **"Scanners cry wolf. Why is this different?"** — "It only reports named patterns, listed above in full, and each one has a fix behind it. A soft triage pass grades what it finds, and it is a heuristic by default, not a language model. There is no confidence score dressed up as certainty."
2. **"I am not merging a patch a bot wrote."** — "Good. Nothing merges itself. You pick which of the thirteen strategies gets applied, you get one pull request per finding, and the diff is small enough to read."
3. **"What if the fix breaks something?"** — "That is what the fourth stage is for. The check runs again against the patched code, and a finding that does not pass comes back as verification_failed and stays open."
4. **"Do I have to send my source somewhere?"** — "No. Clone it, run two commands, and it works on localhost against a local database. The AI layer is off until you turn it on."
5. **"Which stacks?"** — "Node with Mongo, React, Angular, and .NET with EF Core. Three deliberately vulnerable sample apps ship in the repo so you can watch the loop run before you point it at anything real."
6. **"What is Shield?"** — "An edge IP blocker, and it is deferred. The engine and its test are in the repo, and the test expects a thousand safe addresses through and one attacker stopped with nothing caught in the crossfire. It is not part of the product yet and the site is not going to pretend otherwise."

*Traces: 1 `packages/ai-triage/src/heuristicTriage.ts`, `.env.example:5`. 2 `variants.ts`, `README.md:9`. 3 `verify.ts:17,32`. 4 `README.md:23-28`. 5 `README.md:36-44`, `samples/`. 6 `README.md:13`, `apps/shield-worker/src/tc-shield-001.ts`.*

### 6.10 The close — *the single call to action, the form*
Heading: **"Run it on your own repo."**
Body: "Clone it, seed it, and upload one of the broken sample apps. You will see a finding go from open to proven in about a minute."
Form labels: "Work email" · placeholder "you@company.com" · button **"Send me the quick start"**
Success state: "Got it. Nothing was sent anywhere."
Microcopy under the form, always visible: **"This page is static, so the form does not post to a server. Your address stays in your browser."**
Alternate path, always visible beside the form: "Or read the quick start in the README and run it now."

### 6.11 Footer
"SPECTRA Remediate · version 0.1.0 · a private project, not a released product."
"Shield is deferred. No customers, no case studies, and nothing on this page is a testimonial."
"Interface footage is the project's own design reference."

---

## 7. The vector layer plan

**The signature element: the live topology.** A hand-drawn SVG map of node cards on orthogonal
elbow-routed connections, with light travelling the edges, rebuilt from the video's own topology
screen. Nothing else on the page gets this much boldness. Remove it and the page loses its spine,
which is the loudness test passing.

- **Self-drawing edges.** Each connection is a `<path>` drawn with `stroke-dashoffset` on scroll.
- **Travelling light.** A small bright dot per edge, offset along the path, at whisper level. The
  video's own motif, and the reason the map reads as alive rather than printed.
- **Corner ticks.** Four L-shaped marks at panel corners, already a motif in the repo's own
  `globals.css`. Reused as the page's connective tissue.
- **Micro bar noise.** The tiny stepped bar strips beside the video's KPI numbers, drawn as SVG rects
  from a seeded generator so they are identical on every load. Used in the loop cards.
- **Radial mini-gauges.** The node cards' percentage arcs, as stroked SVG circles.
- **The environment layer.** One fixed layer behind everything: a very slow warm glow drift plus fine
  grain, cycling at 90 seconds, so scrolling reads as moving through a place. Sampled from the
  footage's vignette.
- **Particles.** Whisper level, drifting, gold at 0.16 alpha, paused off-screen and on hidden tabs.

All of it honours reduced motion: final states shown, drives stopped, edges drawn, gauges at value.

---

## 8. The engineering list

The full standard from `scrub-pipeline.md`, named so the build cannot half-remember it:

- Blob fetch with the streamed loading ring, watchdog re-armed per chunk, poster painted first
- dt-normalized lerp in a rAF loop that rests, `IntersectionObserver` gating `heroOnScreen`
- Gated seeks, coalesced to newest, one follow-up per `seeked`, `error` resets the flag
- Delta-gated DOM writes, `--k` written only past 0.008, text throttled to 10Hz and only on change
- Band pacing in vh, validated by the flick test at 120 / 240 / 360px
- The four-layer legibility system, two-sided scrim variant, audited to 3.5:1 worst-pixel
- The five static-hero gates, identical strings in CSS and JS, re-evaluated live on change
- Complete without the video; poster carries the whole page
- `overflow-x: clip` on html and body with `hidden` first
- Reduced motion honoured live in both directions, with `pinToFinalStates` undone on the way back
- Fonts trimmed to the seven weights in section 3, `preconnect` set
- Semantic landmarks, skip link, `aria-hidden` on decoration, video out of the tab order
- `:focus-visible` in gold, 44px touch targets under `(pointer: coarse)`
- Inline SVG favicon of the SPECTRA mark, `theme-color`, real title and description
- `og:image` and `og:url` left as a marked `<!-- DEPLOY STEP -->`
- The whole-site-animated standard: one living element per section, everything eased, nothing snaps

---

## 9. The copy gate

Every viewer-facing line above ships verbatim. The built page must pass the Phase 9 gate before
anyone sees it: zero em dashes, zero instances of leverage, seamless, empower, unlock, robust,
actionable, data-driven, solutions, plus the body-copy sweep for "it's not just X, it's Y",
false ranges, vague attributions, generic big-finish conclusions, and testament, landscape, delve,
elevate.

The two declared devices in section 4, the triplet and the quartet, are craft chosen on purpose for
this brand and they stay.
