# The marketing site is a separate thing, on purpose

`site/` is the page that sells the product. It is not part of the product build, nothing in `apps/`
or `packages/` imports it, and no console release can change it.

That is a decision, not an accident, and there are two reasons for it.

**It is finished, and the product is not.** The page is a scroll-scrub hero: video time is mapped to
scroll position through a table of knots, the run advances on its own until a reader takes over, and
every caption has been measured against a legibility standard. It passes its own gates. The console
changes every week. Wiring the two together means a routine console change can break the page that
sells the thing.

**They want different treatment.** 20 MB of video wants long cache lifetimes and a content network.
An authenticated console wants no caching at all. One address can still front both, and the day that
matters it is a routing rule rather than a rebuild.

## What runs where

| Piece | Command | Address in development |
|---|---|---|
| Marketing site | `npm run site` | http://localhost:8080 (pass a port to change it) |
| Console | `npm run dev:web` | http://localhost:3000 |
| API | `npm run dev:api` | http://localhost:4000 |

The site server exists because the page cannot be opened as a file: the hero fetches its footage with
range requests, and a `file://` page cannot make them.

## The wall, and who checks it

```bash
npm run site:check          # every file in site/ is exactly as recorded
npm run site:check -- --update   # record today's files, after a deliberate change
```

The check does two things, and CI runs it on every change:

1. **Nothing has altered the page by accident.** Every file in `site/` is hashed, and the hashes live
   in `site-review/site-manifest.json`, outside the folder so the guard never changes what is served.
   A stray edit fails the build and names the file.
2. **The product has not started importing it.** Any `import` or `require` in `apps/` or `packages/`
   that reaches into `site/` fails the check, because that is the change that would make the two
   inseparable.

Changing the marketing page is meant to be easy and deliberate: edit it, run the site QA suite, then
`npm run site:check -- --update` to record the new truth in the same commit.

## Where the rest of it lives

| What | Where |
|---|---|
| The page | `site/index.html`, assets in `site/assets/` |
| Why it looks and behaves as it does | `site-review/DESIGN-PACKAGE-HERO-SIX.md` |
| The gates it has to pass | `site-review/qa-hero-six.mjs`, `qa-flick.mjs`, `qa-final.mjs` |
| Recorded hashes | `site-review/site-manifest.json` |

## The one link worth adding later

The page has no way into the console yet: every link on it is an internal anchor. When you want one,
it is a single anchor in the header pointing at the console address, and it belongs in the marketing
page's own release, not in a product one.
