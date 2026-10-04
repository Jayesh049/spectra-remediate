# Design Package Addendum: the six-stage hero

Extends `DESIGN-PACKAGE.md` (brand, palette, type and below-fold are unchanged). Written before the
build, consumed by it. Every line of copy ships verbatim; the stage words come from
`site/content/flow.js` so the hero and the parked walkthrough say exactly the same thing.

## 1. Premise for the hero

The page opens on the product's own loop, told as one scroll: six stages from a flagged line to a
fix a person approved, closing on "Fixed." The walkthrough cards it replaces are parked in comments.

## 2. Two candidate videos (the user picks one in the browser)

| Variant | File | Length | Size | What it shows |
|---|---|---|---|---|
| `?hero=walkthrough` (default) | `assets/hero-six-walkthrough.mp4` | 14.7 s | 6.9 MB | The site's six stage cards, recorded at 1080p with a close camera: each active card fills the safe area with its neighbours at the edges, then one pull back to the whole chain for the settle |
| `?hero=film` | `assets/hero-six-film.mp4` | 33.0 s | 8.0 MB | The auth.py film at 1600 px: editor, scan, flagged line, CWE-89 badge, fix typed, pull back into space |

Both encoded with the scrub standard (`-g 8 -keyint_min 8`, `+faststart`, `-an`). Walkthrough at
crf 20 (crf 18 was visually identical at 8.3 MB); film at 1600 px crf 22 (crisper glyphs than
1280 px crf 20 at the same size). Last-second motion (YAVG): walkthrough 0.01, film 0.16.

## 3. The band map (shared by both variants)

Hero height 1100vh, scroll range 1000vh, so 0.01 of progress is 10vh. Ramps `f = min(0.02, (b-a)/3)`.
Band 1 skips the ease-in and opens settled; the settle band skips the ease-out.

| Band | Range | Plateau | Kicker | Headline (verbatim) | Sub (verbatim) | Entrance and echo |
|---|---|---|---|---|---|---|
| 1 | 0.000–0.110 | ~90vh | 01 · Analyze | Find every line that is open to attack | Connect or upload a codebase and scan it. | Blur-to-sharp: the code resolving as the scan starts |
| 2 | 0.130–0.262 | ~92vh | 02 · View | See exactly what was flagged, and why | Read each flagged line in context. | Approach-from-depth: the camera closing in on the flagged line |
| 3 | 0.282–0.414 | ~92vh | 03 · Generate | A fix per finding, once you say go | Write a minimal fix for each finding. | Scatter: characters assembling as the fix is written |
| 4 | 0.434–0.566 | ~92vh | 04 · Review changes | Every edit, and why it is safer | Check the before and after, then approve. | Grid snap-align: before and after squaring up |
| 5 | 0.586–0.718 | ~92vh | 05 · Deliver | Fixed files beside untouched originals | Take the fixed files as a separate set. | Drift-down: the fixed set landing |
| 6 | 0.738–0.870 | ~92vh | 06 · Regenerate | A fresh take on the one that did not fit | Redo one fix without redoing the rest. | Weave (new): characters arriving alternately from above and below, a line re-woven |
| 7 settle | 0.890–1.000 | ~90vh | none | Fixed. | One line closed. Every other line left exactly as it was. | Word rise into a staged settle, then the CTA row |

Settle CTA row: **Run it on your own repo** (`#start`) and **See the loop** (`#loop`). "Fixed." takes
the safe green with a soft glow, the closing beat the walkthrough had.

## 4. Time knots (scroll progress to video time)

Linear mapping would give stage moments unequal scroll. Each variant instead maps progress to video
time through knots, so every plateau sits on its moment and every camera move or cut happens inside
the ramps and gap between two captions.

- **Walkthrough:** `[0,0] [.09,.8] [.15,1.7] [.242,3.1] [.302,4.0] [.394,5.4] [.454,6.3] [.546,7.7] [.606,8.6] [.698,10.0] [.758,10.9] [.85,12.3] [.91,13.2] [1,14.7]`
  (stage holds from `walkthrough-timeline.json`: move 0.9 s, hold 1.4 s per stage, then the 0.9 s pull
  back to the chain in the gap before the settle).
- **Film:** `[0,0] [.09,6.0] [.15,9.5] [.242,15.2] [.302,16.4] [.394,20.6] [.454,21.3] [.546,23.0] [.606,23.6] [.698,27.0] [.758,27.8] [.85,31.0] [.91,31.8] [1,33.0]`.
  The three hard cuts (7.84, 15.48, 23.12 s) each fall inside a caption crossfade.

## 5. Rail and HUD

- Full screen (revised at the user's request, "just fit to the full screen"): the footage covers the
  viewport edge to edge with `object-fit: cover`. The nav floats over its top edge; the caption lane sits
  over its lower part, bottom-aligned, on a floor of shade (legibility layer 3) that fades out by 36% of
  the height. The walkthrough camera keeps every card inside the safe area between the two (top 8.5%,
  bottom 30%).
- The rail is dropped: the footage runs edge to edge, and the stage is already named twice, in the HUD
  chip and in each caption's kicker. The scroll cue moves to the bottom right corner.
- HUD chip over the video: `ANALYZE 01/06` through `REGENERATE 06/06`, then `FIXED 06/06` with the
  dot in the safe green.

## 6. Static hero (the five gates)

Standing on the variant's ending frame, with no journey behind it, so it carries its own context:

- Headline: **Six stages from a flagged line to a fix you approved.**
- Sub: **SPECTRA reads your codebase, marks the exact lines that are open to attack, and writes the smallest change that closes each one.**
- Stage row: 01 Analyze · 02 View · 03 Generate · 04 Review changes · 05 Deliver · 06 Regenerate
- CTA: **Run it on your own repo** and **See the loop**

Deviation from the approved plan, said out loud: the plan's static headline was "Fixed.", which reads
as a word with no context on a phone. The static hero uses the walkthrough's own heading instead.

## 7. Engineering

The parked hero engine is reused unchanged in substance: streamed Blob with loading ring and
watchdog, dt-normalized lerp that rests, gated seeks, delta-gated writes, seeded text splitting, five
live gates, reduced motion in both directions, complete without video. Additions: the variant
config and `?hero=` switch (removed at lock-in), time knots, band-derived rail and HUD index, the weave
entrance.

## 8. Copy gate

Zero em dashes, zero stock words (leverage, seamless, empower, unlock, robust, actionable,
data-driven, solutions), plus the AI-tell sweep, on the whole `index.html` before anyone sees it.

## 9. Showcase sections (both videos, autoplaying, with controls)

The user kept both videos: the walkthrough leads as the scroll hero, and each video also gets a full-screen
player section. Placement at the user's request: "just 6 stage planner to first and then after two, three
section then add the second hero of python sql code".

| Section | Where | Video | Kicker | Heading | Sub |
|---|---|---|---|---|---|
| `#watch` | right after the hero | walkthrough, 14.7 s | Watch · The walkthrough | All six stages, start to finish | It plays on its own. Pause it, drag the timeline, or jump to any stage. |
| `#watch-film` | after the statement, the loop and the map | film, 33 s | Watch · On real code | One flagged query, fixed on screen | auth.py from scan to fix: the joined string is flagged, then replaced with a placeholder. |

- **Stage buttons** (`data-t`; the markup is the single source): 01 Analyze · 02 View · 03 Generate ·
  04 Review changes · 05 Deliver · 06 Regenerate · Fixed.
  - Walkthrough: 0, 0.8, 3.1, 5.4, 7.7, 10, 12.3 (each camera move start, from `walkthrough-timeline.json`).
  - Film: 0, 7.84, 15.48, 20.6, 23.12, 27, 31 (the shot cuts plus the hero's band gaps; 04 to 06 are
    moments inside the fix and pull-back shots).
- **Autoplay:** muted and looping. It plays while at least half the section is on screen and the tab is
  visible, and never by itself under reduced motion or Save-Data, where a play button waits over the
  poster. A reader's pause is kept until they press play.
- **Loading:** the poster a screen and a half ahead; the video a screen ahead on desktops, and only once on
  screen where the hero stands still (phones, portrait tablets, reduced motion). The walkthrough blob is
  shared with the hero, so it downloads once; the film downloads only when the reader gets near it.
- **Controls:** play/pause; a timeline slider with chapter ticks (pointer drag, arrow keys 1 s, Page keys
  5 s, Home/End); the stage buttons; a stage chip over the footage in the hero HUD style.
- **Layout:** full screen on desktops, with the controls on a floor of shade in the bottom 46%. On phones
  and portrait tablets the video sits whole at 16:9 and the controls stack beneath it.
- **Phones:** the stage chip is hidden, since the small video needs its corner and the active stage button
  already names the stage; the stage row stays on one line and scrolls sideways. A section that only
  touches the fold does not count as on screen, so nothing downloads at the top of the page.

## 10. The merged hero player (supersedes the #watch section)

The user asked for the hero itself to play like a video while keeping the scroll feature: "it should be
playable like we can stop it and scroll it like from wherever we are starting", "make the big box", and
"the cards will automatically run and whenever I will scroll in between them then it will run for the
next". The walkthrough player that sat below the hero (`#watch`) is removed; the film section stays.

- **Layout:** a large framed console at a 2.2:1 ratio (the recording's empty bottom 30% is cropped away, so
  the cards grow), sized to fit one screen: `min(92vw, 1500px, what the height allows)`. Beneath it, the
  stage caption, then the controls: play/pause/replay, the timeline with stage ticks and the time readout,
  then the seven stage buttons. The rail and the scroll cue are gone.
- **Scroll is the timeline:** the page scroll inside the hero is still the only source of the video time.
  Playing moves the page along it: every caption plateau holds 3.2 s and every camera move runs at the
  video's own pace, so one run takes about 28 s. It stops on the settle beat and never scrolls past the hero;
  the button then reads Replay.
- **The reader takes over:** a wheel, touch, key or scrollbar scroll stops the run at once and scrubs from
  that point; 1.4 s after the reader stops, it runs on from where they left it, unless they pressed pause.
  Stage buttons and the timeline move along the same scroll, and playing continues from there. It only runs
  while the hero fills the screen and the tab is visible, so a reader further down is never pulled back.
- **The five gates:** the static hero's still image is now a tap-to-play player showing the ending frame;
  nothing downloads until it is tapped.

## 11. Two full-screen framed scroll heroes (supersedes section 10's box and player bar)

The user asked: "fix the size to the full screen and remove these section" (the play button, timeline and stage
buttons), "everything looks like natural hero section and add the scrollbar so that we can just go on next tab",
and for the film "add the borders and play this video in background same as hero section along with the
information". Decisions: keep auto-run; a side progress bar with a mark per stage; the film becomes a second
scroll hero; an inset frame on both.

- **One engine, two heroes:** `createScrollHero(root)` drives `#top` (walkthrough) and `#watch-film` (film) from
  their data attributes (`data-video`, `data-bytes`, `data-poster`, `data-knots`, `data-load`). The film loads only
  when the reader is within a screen of it.
- **Full screen and framed:** the footage covers the viewport; a 1px frame sits 24px inside the edges (76px at
  the top, clearing the nav) with gold corner ticks; the HUD sits inside its top-left corner; captions stand on
  the floor of shade.
- **Wide windows:** a window wider than 16:9 would have to crop height off the footage, and that crop lands on
  the clear margin the recording leaves around the cards (reported from a 1920x900 window: the card ran under
  the nav). So the footage fits the window height and centres itself once the window is wider than 16:9, and
  fills the width on every narrower window (1440x900, 1280x800 and the like). The hero ground is the same dark
  tone and the footage edges fade into it, so the side bands do not read as seams.
- **Stage scrollbar:** a thin line down the right side, filling as the hero moves, with marks 01 to 06 and a check
  for Fixed. A mark jumps to its stage; dragging the line or its keys scrubs; the run picks up from there.
- **Pacing:** a caption plateau holds `max(3.2 s, its own video time)`; camera moves and cuts run at video pace.
  Walkthrough about 28 s, film about 36 s.
- **Film captions (verbatim):**

| Band | Kicker | Headline | Sub |
|---|---|---|---|
| 1 | 01 · Analyze | One flagged query, fixed on screen | auth.py from scan to fix: the joined string is flagged, then replaced with a placeholder. |
| 2 | 02 · View | Line 2 is flagged as SQL injection | CWE-89. The name is joined straight into the query text. |
| 3 | 03 · Generate | A placeholder replaces the joined string | The fix is written into that one line and nowhere else. |
| 4 | 04 · Review changes | The name now travels as data, never as SQL | Check the before and after, then approve. |
| 5 | 05 · Deliver | One line changed, the rest left alone | Take the fixed files as a separate set. |
| 6 | 06 · Regenerate | Not the fix you wanted? Redo just this one | Redo one fix without redoing the rest. |
| 7 | none | Fixed. | One query closed, on real code. (CTA: Run it on your own repo) |

- **Film knots:** `[0,0] [.09,6] [.15,9.5] [.242,15.2] [.302,16.4] [.394,20.6] [.454,21.3] [.546,23] [.606,23.6] [.698,27] [.758,27.8] [.85,31] [.91,31.8] [1,33]`.
- **The five gates:** both heroes give way to static versions with a tap-to-play player; nothing downloads until
  tapped.
- **Trade-off, stated:** with the player bar gone there is no persistent pause. The reader stops a run by
  scrolling or with the scrollbar; a run ends by itself and never runs off screen or in a hidden tab.
