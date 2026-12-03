---
description: "Use when preparing a pkinative-mcp release: release notes, changelog entries, the version bump, server.json and CITATION.cff metadata, the PR draft."
applyTo: "package.json,server.json,src/version.ts,CITATION.cff,CHANGELOG.md,release-notes/**,.github/drafts/**"
---
# Release

## Notes and versions

- `release-notes/vX.Y.Z.md` is mandatory and written before the bump; CHANGELOG.md mirrors its bullets (`feat(scope)`, `fix(scope)`, `docs(scope)`, `ci(scope)`, `chore(scope)`). No emojis. Shipped notes are never edited.
- Name the engine version shipped, the tool API version and the OpenSSL versions the corpus was validated with. The Upgrade section declares every change of an artefact's bytes, a default, a code, and every rebaseline with its reason.
- package.json, server.json (`version` twice), CITATION.cff and `src/version.ts` (`PKINATIVE_MCP_VERSION`) carry the same version (`tests/metadata.test.ts`, `verify:docs`).
- `TOOL_API_VERSION` is independent: it moves ONLY when a tool schema, a wrapper code or a `PKI_*` mapping changes so that a cached response would be unsafe to serve; say so in `docs/API_STABILITY.md`.
- Within a major: tool names and schemas are additive, default artefacts are byte-identical for the same pinned inputs (a change is semver-major, .github/AGENT_RULES.md rule 5), nothing refused by doctrine becomes accepted silently. Every `tests/_fixtures/tool-shape.v*.json` is frozen: the live catalogue stays a superset of each, and none is ever regenerated.
- An engine bump is a patch only when the corpus, the interop suite and the full suite stay green and no `PKI_*`, reason or diagnostic code was added; otherwise a minor, with the registries re-vendored (`src/data/pkinative/`, mirrored in `docs/data/`), `node scripts/build-code-tables.mjs` and a `TOOL_API_VERSION` review.

## Flow

1. Write the release note; mirror it into CHANGELOG.md; add the ROADMAP.md entry.
2. `npx tsx scripts/release-prepare.ts --version X.Y.Z` applies the mechanical bump (manifests, `src/version.ts`, `server.json`, `docs/assets/ecosystem.json`, CITATION.cff, SECURITY.md, the stamps of `llms.txt`) and scaffolds `.github/drafts/pr-vX.Y.Z.md`. It never commits, tags or publishes.
3. `npx tsx scripts/build-surface.ts --write`, then `npx tsx scripts/gate.ts --publish --require-all` with OpenSSL 3 on `PATH`; the release audit (`/release-audit`) ends on GO.
4. The maintainer pushes, opens the PR from the draft, merges, tags `vX.Y.Z` on the merge commit and publishes the GitHub Release (title `vX.Y.Z - short description`), which starts `publish.yml`. Never an agent: `.claude/hooks/guard.mjs` refuses those commands.

## After a bad release

- Never publish by hand and never unpublish: cut a superseding patch; the maintainer may `npm deprecate` the broken version.
- Tags are immutable (`.github/rulesets/tags.json`): a mistake is a new patch tag, never a moved one.
