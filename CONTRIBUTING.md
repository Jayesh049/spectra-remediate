# Maintaining SPECTRA Remediate

The [licence](LICENSE) reserves all rights. These instructions are for maintainers and authorised contributors. Public access does not grant permission to modify or distribute the project.

## Choose a review path

- **Documentation feedback.** Include the page, section, expected result and what you observed. Use synthetic examples and exclude customer material.
- **Sensitive concerns.** Follow [SECURITY.md](SECURITY.md) privately. Keep credentials, logs, private diffs and access details out of public issues.
- **Authorised changes.** Start a focused branch from the current default branch. Keep service, infrastructure and documentation changes separate when they have independent deployment effects.

## Updating evidence

1. Identify the exact run, date, sample and test environment. Keep the raw result and its human-readable report together.
2. Report detected, eligible, statically accepted and rejected controls separately. Include refusals and skipped runtime checks. Count a merge only when the repository records it.
3. Update the [README](README.md) and [evidence guide](docs/evidence.md) together. Mark synthetic workloads and simulated transports. Keep independent evaluations separate from project fixtures.
4. Run the offline documentation tests from the repository root.

```bash
node --test docs/check-evidence.test.mjs
```

These tests read committed reports and manifests. They never start an application, connect to a provider, run against a repository or refresh results. They supplement the existing [CI workflow](.github/workflows/ci.yml).

## Before review

- Describe the user-visible change, its limits, test evidence and rollback.
- Check setup commands against the correct npm workspace.
- Check local links, the rendered diagram and alternative text for screenshots.
- For code changes, run relevant CI checks with isolated test data. Identify anything skipped and why.
- For deployment changes, review the [blueprint](render.yaml) and confirm the services and branches affected before merging.
