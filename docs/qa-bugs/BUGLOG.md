# QA Bug Log — SPECTRA Remediate

Run: 2026-12-06T00:29:52.679Z

## Screenshots
- ![01-login-before-copyright-check.png](./01-login-before-copyright-check.png)
- ![01-login-copyright-ok.png](./01-login-copyright-ok.png)
- ![02-empty-login-disabled.png](./02-empty-login-disabled.png)
- ![03-bad-credentials.png](./03-bad-credentials.png)
- ![04-footer-copyright-ok.png](./04-footer-copyright-ok.png)
- ![04-posture-after-login.png](./04-posture-after-login.png)
- ![05-surface-map.png](./05-surface-map.png)
- ![06-findings.png](./06-findings.png)
- ![07-finding-detail-graph-fixed.png](./07-finding-detail-graph-fixed.png)
- ![07-finding-detail-graph.png](./07-finding-detail-graph.png)
- ![07-missing-graph-bug.png](./07-missing-graph-bug.png)
- ![08-downloads.png](./08-downloads.png)
- ![09-github.png](./09-github.png)
- ![10-shield.png](./10-shield.png)
- ![11-audit.png](./11-audit.png)
- ![12-round2-start.png](./12-round2-start.png)
- ![13-upload-empty-after.png](./13-upload-empty-after.png)
- ![13-upload-empty-before.png](./13-upload-empty-before.png)
- ![14-bug010-fixed-disabled.png](./14-bug010-fixed-disabled.png)
- ![14-verify-empty-after.png](./14-verify-empty-after.png)
- ![14-verify-empty-before.png](./14-verify-empty-before.png)
- ![15-bug011-graphs-ok.png](./15-bug011-graphs-ok.png)
- ![15-surface-round2.png](./15-surface-round2.png)
- ![16-api-auth-check-context.png](./16-api-auth-check-context.png)

## Results
- SCREENSHOT 01-login-before-copyright-check.png
- BUG-001 PASS: login copyright present
- SCREENSHOT 01-login-copyright-ok.png
- SCREENSHOT 02-empty-login-disabled.png
- BUG-002 PASS: empty login button disabled (cannot submit)
- SCREENSHOT 03-bad-credentials.png
- BUG-003 PASS: bad login shows error
- SCREENSHOT 04-posture-after-login.png
- BUG-004 PASS: shell copyright present
- SCREENSHOT 04-footer-copyright-ok.png
- SCREENSHOT 05-surface-map.png
- BUG-005 PASS: tenant node shows: TENANT | Demo Corp | 30
- SCREENSHOT 06-findings.png
- SCREENSHOT 07-finding-detail-graph.png
- BUG-006 PASS: remediation graph present (fixed navigation to Diff Experience)
- SCREENSHOT 07-finding-detail-graph-fixed.png
- SCREENSHOT 08-downloads.png
- SCREENSHOT 09-github.png
- BUG-007 PASS: github fields not hardcoded
- SCREENSHOT 10-shield.png
- SCREENSHOT 11-audit.png
- API health: {"ok":true,"service":"aisecurity-api"}

## Open bugs
- None open in this pass

© 2026 AI Security / SPECTRA Remediate. All rights reserved.

## Round 2
Run: 2026-12-06T00:33:23.285Z
- SCREENSHOT 12-round2-start.png
- BUG-008 PASS: $where→find(q) and sanitizeMongoQuery applied
- SCREENSHOT 13-upload-empty-before.png
- SCREENSHOT 13-upload-empty-after.png
- BUG-009 PASS: upload empty shows error
- SCREENSHOT 14-verify-empty-before.png
- SCREENSHOT 14-verify-empty-after.png
- BUG-010 PASS: verify button disabled without URL
- SCREENSHOT 14-bug010-fixed-disabled.png
- SCREENSHOT 15-surface-round2.png
- BUG-011 PASS: surface shows 1 remediation graph(s)
- SCREENSHOT 15-bug011-graphs-ok.png
- BUG-012 PASS: copyright footer persists
- SCREENSHOT 16-api-auth-check-context.png
- BUG-013 PASS: invalid JWT returns 401

### Open after round 2
- None

### Fixes applied this round
- **BUG-006**: Finding row/title links + wait for Diff Experience navigation
- **BUG-008**: $where remediation now uses `find(q)` and always wraps `find(req.query)` with sanitizeMongoQuery
- Copyright footer + LICENSE configured
