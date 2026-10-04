# Uploads up to 10 GB

Added 28 Sep 2026, after a 497 MB project (`Unify 1.zip`) was refused on the Remediate page with
"Payload Too Large".

## What "Payload Too Large" meant

The API refused any file over 50 MB (the multipart plugin's `fileSize` limit), and read the whole upload into
memory before looking at it. The console then showed the HTTP status text, "Payload Too Large", instead of the
API's own words, so the page never said what the limit was or what to do.

That ZIP was 497 MB, 222,599 entries, and ZIP64. When unpacked it came to 1.68 GB, but 1.66 GB of that was
`node_modules` and build output. The project's own code was 3,474 files and 16 MB.

## How an upload travels now

```
browser ──XHR, with progress──▶ API ──stream──▶ staging/upload.zip ──rename──▶ <project>/original.zip
                                                                                      │
                                         hardened ZIP extractor (plan first, then write)
                                                                                      ▼
                                                   <project>/src/   (your code, no node_modules)
                                                   <project>/extraction.json   (what was left out)
```

1. **The console checks first** (`apps/web/src/lib/uploads.ts`). A ZIP or folder over 10 GB is refused
   before anything is sent. A folder upload does not send `node_modules`, `.git`, `dist`, `bin/Debug` and
   similar folders at all, and says how many files it left out. The upload shows a percentage and the bytes
   sent so far.
2. **The API streams to disk** (`apps/api/src/services/uploadIntake.ts`). Each part is written to a staging
   folder under the artifacts directory as it arrives, and counted against the limit. The upload is never held
   in memory. Two checks happen before any of it is read, using the request's declared size:
   - over the limit: 413;
   - not enough free disk to receive and unpack it: 507.

   The staging folder is removed whatever happens.
3. **The ZIP is read from disk** (`services/scan/zipReader.ts`). ZIP64 is supported. Stored and deflate
   members are read; anything else is skipped.
4. **The whole plan is made before anything is written** (`services/scan/safeExtractZip.ts`), with the same
   rules as the tarball extractor.

   These refuse the whole archive:
   - a path that climbs out or is absolute;
   - nesting that is too deep;
   - too many members;
   - more unpacked bytes than allowed;
   - too little disk space.

   These skip the member and let the rest continue:
   - links;
   - encrypted members;
   - unsupported compression;
   - a single file that is too large;
   - a duplicate name (the first one wins, including names that differ only in case);
   - a file and a folder with the same name.

   Vendored and build folders are skipped and recorded, so the coverage panel still lists them.
5. **Every member is checked as it inflates.** If a member grows past the size the ZIP declared for it, it is
   stopped mid-stream (a zip bomb). If it ends short or fails its checksum, the archive is refused as damaged.
6. **The upload is kept whole** as `original.zip`. A folder upload gets one when it is 512 MB or less; for a
   larger folder, `src/` is the original.

Both upload routes use this path: `POST /projects/upload` (Upload page) and `POST /remediation/sessions`
(Remediate page).

## Limits

| Setting | Default | What it limits |
|---|---|---|
| `AISE_MAX_UPLOAD_BYTES` | 10 GB | One upload: the ZIP, or all of a folder's files together |
| `AISE_MAX_UPLOAD_UNPACKED_BYTES` | twice the upload limit (20 GB) | What a ZIP may unpack to, vendored folders not counted |
| `AISE_MAX_UPLOAD_MEMBERS` | 3,000,000 | Entries in one ZIP |
| `AISE_UPLOAD_UNPACK_DEADLINE_MS` | 30 minutes | Time allowed to unpack |
| (fixed) | 100,000 | Files in one folder upload, vendored folders not counted; above that, upload a ZIP |

The per-file limit and the nesting limit are the same as for scanned repositories (`limits.ts`).

## Measured

- **`Unify 1.zip`** (497 MB, 222,599 entries), uploaded to the running API through the Remediate route:
  received, unpacked and analyzed in 34 seconds, with 8 findings. 3,474 files (16 MB) were written, and
  197,631 vendored entries were skipped without being written.
- **The extractor alone** took 13.6 seconds and used about 232 MB of memory.

## Tests

- `apps/api/test/uploads.test.ts` (21 tests): the 10 GB default; a library-made ZIP; ZIP64; not-a-ZIP;
  `..` and absolute paths; links, encrypted and unsupported members; vendored folders recorded; a zip bomb
  stopped at its declared size; short and bad-checksum members; per-file, total, size, member and depth
  limits; duplicate and clashing names.
- The same file tests the routes: a streamed ZIP upload kept whole without its `node_modules`; an over-limit
  upload refused in words ("uploads are limited to …") rather than "Payload Too Large"; a request refused from
  its declared size before it is read; a folder upload that leaves `node_modules` out.
- The Playwright run uploads through the Upload page with the new streamed path.

## Also fixed on the way

On a window shorter than the page list, the rail wrapped Audit and Shield into a second column beside
OVERVIEW. The rail now stays one column and scrolls. A Playwright test holds it at 1366 × 600.

## "The upload stopped: the connection to the API closed" (fixed 29 Sep 2026)

Two uploads failed in the console with only that message.

**A folder of 2,025 files: a real bug.** The multipart plugin allows 1,000 parts per request unless told
otherwise. A folder upload sends two parts per file, its path and then the file, so any folder of more than
about 500 files was refused with 413 "reach parts limit". The limit is now set for the largest folder we accept.
A test uploads 600 files.

**Why the page said "connection closed" instead of the reason.** The server answered while the browser was still
sending, and a browser that is mid-upload reports that as a closed connection. It never shows the answer. Now:
- **A refusal found part-way** (over the size limit, an unsafe path, too many files) is answered only after
  the rest of the request has been read and thrown away. The page then shows the reason.
- **Before sending anything,** the console asks `GET /uploads/capacity` how large an upload the server can take
  right now (the limit, and the free disk it needs). A full disk is reported in a second instead of after
  gigabytes.
- **A test proves this over a real socket.** A 600 KB upload is sent slowly against a 256 KB limit, and the
  client receives the 413 and its message.

**A 1.2 GB ZIP: the file was online-only in OneDrive.** The API logged the browser closing the connection at
60.3 seconds, twice. One copy of that ZIP, in `BuildFolderByJayesh`, is online-only: OneDrive marks it offline
and downloads it on first access. When the browser reads such a file, Windows gives OneDrive 60 seconds to
supply the data. If OneDrive is slower, the read fails and the browser drops the upload. A copy of the same ZIP
that is on disk uploads and is analyzed in 50 seconds. The page now says so: right-click the file or folder,
choose "Always keep on this device", then upload.

**Storage inside OneDrive slows large uploads.** `ARTIFACTS_DIR` defaults to `artifacts/` in the repository,
which here is inside OneDrive. Every upload writes its ZIP and the unpacked files there, and OneDrive then syncs
them, gigabytes each time. While it does, reads and writes to that folder slow down badly: one upload that took
50 seconds took over 90 minutes during heavy syncing. Keep `ARTIFACTS_DIR` on a local folder that is not synced.
