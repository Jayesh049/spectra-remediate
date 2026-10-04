---
name: repo-site-brief
description: Scan an entire project folder and a reference theme video, then write the design package that the 10k-websites skill builds the site from. Use when the user wants a website, landing page, or marketing site built for a codebase that already exists, when they point at a repo and a theme or reference video and say "build the site for this", when they want a site's look taken from a video, screen recording, or UI demo, or when the copy for a site has to be true to what the code actually does.
---

# Repo Site Brief

Turn a real codebase plus a reference video into the design package that `10k-websites` consumes in its Phase 8.

This skill does not build the site. It produces the one document that makes the site truthful and on-theme, and then hands off. The division of labour is fixed: **this skill establishes what is true and what it looks like; `10k-websites` builds, tests, and deploys.**

**Why it exists.** A site built for an existing product fails in two specific ways, and both are avoidable. It invents features the code does not have, because nobody read the code. And it approximates the theme from memory of a video, because nobody sampled the video. Two passes fix both: read the repo until every claim has a file behind it, and sample the footage until every token has a pixel behind it.

## The two laws

**Law 1: every claim traces to a file.** Every viewer-facing sentence about what the product does must be traceable to a specific path and line you actually opened. Write the trace down next to the claim in the package. If a claim has no trace, it does not ship. Marketing language is allowed; invented capability is not.

**Law 2: every token traces to a pixel.** Every colour in the palette is sampled from the reference footage, not recalled or eyeballed. Theme approximation is the single most common way a "matches the video" site fails to match the video. Run the sampler, paste the numbers.

## Phase A: Scan the folder

Read the project before forming any opinion about it.

1. **Map the tree, minus the noise.** List every file, excluding `node_modules`, `.next`, `dist`, `build`, `__pycache__`, `.git`, `vendor`, `bin`, `obj`, and any lockfile. What remains is the actual project. On a monorepo, note every workspace and what each one is for.

2. **Read the front door first:** `README`, root `package.json` (or `pyproject.toml`, `.csproj`, `go.mod`, `Cargo.toml`), `.env.example`, and any `docs/`. These give the product's own words for itself. The `.env.example` is unusually honest: it shows exactly which integrations are optional, which are required, and what the safe defaults are.

3. **Then read for capability, not for structure.** Structure you can infer; capability you cannot. Open, at minimum:
   - The route or endpoint table (what the product can actually be asked to do).
   - The core domain service (what it does when asked).
   - Any rule pack, catalog, adapter list, or strategy table. **These are where the specific, checkable, sellable facts live** and they are almost always the strongest material on the finished site. A named list of thirteen strategies beats an adjective every time.
   - The data model or schema (what it remembers).
   - Tests and sample fixtures (what it promises, in executable form). A passing test with a name is real proof; it can be quoted on the site where a testimonial cannot.

4. **Write the fact sheet.** One list. Every entry is a concrete capability with its trace. Counts, names, and enumerations are gold: extract them exactly, and count them yourself rather than trusting a number in a README.

5. **Write the honesty line.** State plainly, for yourself and for the user, what stage this product is at: version, licence, whether it has real users, whether anything is deferred or unbuilt. This governs the whole site's register. A `0.1.0` private project may not claim customers, logos, or testimonials, and the package must say so in writing so the build cannot drift into inventing them. Real substitutes exist and are stronger: named passing tests, real sample fixtures, the actual rule list, an honest roadmap.

## Phase B: Read the theme from the video

Never theme from memory of the footage. Sample it.

1. **Probe it.** `ffprobe` for duration, dimensions, frame rate, and size. Dimensions decide the hero's treatment (see Phase C, step 3) and duration sets the hero's scroll height.

2. **Extract frames across the whole runtime,** roughly one per second, and **look at every one of them yourself.** This is the step that gets skipped and must not be. You are reading for the design system, not the subject matter: surface ladder, border weights, corner treatment, type roles, chart and data-display idioms, iconography, the states (normal, warning, alert, selected), spacing rhythm, and what the motion is doing.

3. **Sample the palette numerically.** Run the sampler in `scripts/sample-theme.py` (in this skill's folder) against the extracted frames. It reports the neutral surface ladder by luminance percentile, the saturated-pixel share, and each accent hue band with its mid, bright, and peak values. Read three things off it:
   - **The surface ladder.** Dark UIs are built from five or six near-black steps, and getting those steps right is most of the resemblance.
   - **The accent share.** If under about 3 percent of pixels are saturated, the accent is rare by design, and the site must keep it rare. This number is the single best guard against the common failure of drowning a restrained theme in its own accent colour.
   - **The rare colour.** Many designed UIs carry one colour that appears almost nowhere, reserved for a single meaning. Find it and reserve it for one meaning on the site too. It is usually the most valuable colour in the palette.

4. **Write the theme sheet:** the sampled ladder, the accent ramp, the rare colour and its reserved meaning, the borders, the corner treatment, the type roles, and the list of reusable UI idioms the site can borrow.

5. **Check the theme against the ban list** in the design-direction section of `10k-websites/references/scrub-pipeline.md`. Sampled themes land on a banned look surprisingly often, because banned looks are banned for being common. The carve-out applies when the look genuinely is the subject's own world, and it must be earned in writing: tones sampled from the footage, a signature element invented, the stock template layout avoided, and the deviation said out loud to the user. Put that paragraph in the package.

## Phase C: Write the package

Write `10k-websites/references/design-package.md`'s template in full. Every section of it. Three additions this skill requires on top:

1. **The trace column.** Every capability claim in the below-fold outline carries its `path:line` trace. The build can then wire copy in verbatim knowing each line is true.

2. **The honesty line, repeated at the top of the below-fold outline,** so it governs the sections it applies to.

3. **The hero-treatment decision, made explicitly.** A supplied video is rarely the shape a full-bleed hero wants, and the decision has to be conscious:
   - **Full-bleed cover** when the footage is at or above the hero's rendered size and its composition survives the crop.
   - **Framed** when upscaling past roughly 1.4x would show, or when the footage is a screen and framing it as a screen is more honest than pretending it is a landscape. Framing also opens clean negative space on both sides, which is where the caption bands then live. Say the deviation out loud.
   - Either way, record the source dimensions, the intended rendered size, and the resulting scale factor, so the choice is arithmetic rather than taste.

## Phase D: Hand off

Say what you found, in this order: the fact sheet's headline capabilities, the honesty line, the sampled palette, the hero-treatment decision, and the one idea the site will be built on. Then hand the package to `10k-websites` and build from it.

The handoff rule: **`10k-websites` governs the build.** Its phases, its laws, its gates, its quality floor, its self-test. This skill's output is an input to that skill, never a replacement for any part of it. In particular, the copy gate and the self-testing checklist in its Phase 9 still run in full.

## When the user already supplied the hero footage

Common with this skill, because a product that has a UI usually has a recording of it. The footage is then the product's true face, and `10k-websites` ships supplied assets of that kind directly. Three consequences:

- **No generation is needed,** so the Higgsfield steps of its Phase 1 and the generation gates of its Phase 6 have nothing to run on. Say so plainly rather than walking the user through a setup they do not need. Everything else in its Phase 1 still applies: `ffmpeg` and Node.js are still required, and still get scanned for and installed.
- **The video gate is already passed.** The user chose this footage. Do not stage an approval for a decision they have already made.
- **Phase 7 still runs in full.** Supplied footage is almost never encoded for scrubbing. It needs the short-keyframe re-encode, the poster, and the ending frame, exactly per `ffmpeg-recipes.md`. Skipping this is the single most likely cause of a hero that stutters.

## Checklist

```
- [ ] A1 Tree mapped, noise excluded
- [ ] A2 README, manifest, .env.example, docs read
- [ ] A3 Routes, core service, rule/catalog tables, schema, tests read
- [ ] A4 Fact sheet written, every claim traced to path:line
- [ ] A5 Honesty line written
- [ ] B1 Video probed
- [ ] B2 Frames extracted AND every one viewed
- [ ] B3 Palette sampled numerically; ladder, accent share, rare colour read off
- [ ] B4 Theme sheet written
- [ ] B5 Ban-list check done; carve-out earned in writing if it applies
- [ ] C  Design package written in full, with traces, honesty line, hero-treatment arithmetic
- [ ] D  Handed off to 10k-websites, which governs the build
```
