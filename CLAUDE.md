@AGENTS.md

# Claude Code addendum

Everything in AGENTS.md applies; this file holds only what is specific to Claude Code sessions in this repository.

- Run tests through `npx tsx scripts/gate.ts --fast` or `npx vitest run <file>`; never paste a run into context. Open only the failing step's log
  (`test-output/.gate/<step>.log`), through the shell. When the gate exceeds the shell timeout, run it in the background and read the result with `--json`.
- Never Read `dist/`, `coverage/`, `test-output/`, `package-lock.json`, `node_modules/`, `tests/_fixtures/tool-shape*.json` or `tests/_fixtures/samples.sha256.json`
  (`permissions.deny`): ask the built server or query with `node -e`. A full catalogue listing is about 440 kB: project it, never print it.
- Read README.md, ROADMAP.md, docs/KNOWLEDGE_BASE.md and docs/AGENT_CONTRACT.md by section (`grep -n "^## "`, then a line range); CHANGELOG.md: only the top entry.
- Area rules `.claude/rules/*.md` load themselves when you read a file in their `paths`; do not open `.github/instructions/` (the same text), and never edit a rule:
  edit the instruction file, then `npm run agents:rules`.
- `.claude/hooks/guard.mjs` (PreToolUse on Bash and PowerShell) denies the usual spellings of the maintainer's acts — publishing, pushing, tagging,
  `gh` writes — in every shell segment and quoted payload. It is a backstop, not the rule: those acts are forbidden however they are spelt (`node -e`, a script,
  another binary name). Prepare, then stop. Write a string holding such a command, a key body or a password through Edit, never `echo` or a heredoc.
- Windows: multi-line `node -e` payloads and heredocs break on backticks, dollar signs and backslashes: write a script to the scratchpad and run it.
- Plans name the files, the commands and the expected gate outcome. `/code-review` the branch diff before drafting a PR body; `/release-audit` is the maintainer's pre-release audit.
