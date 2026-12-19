# AGENTS.md — Ground Rules for tiny-pki

This file defines the standards for all contributors (human or AI) working on this codebase. Every change must comply with these rules before it is considered complete.

---

## Project

Python library and CLI for **private CA** crypto: issue CA / server / client certificates, generate CRLs, export PKCS#12, and inspect PEMs. Built on `cryptography`. Persistence stays in the consumer (DB, files); the library core is bytes-in / bytes-out.

- Package import path: `tiny_pki` under `src/`
- Console command: `tiny-pki` (REPL + one-shot commands)
- Consumers: [my-tracks](https://github.com/the-hcma/my-tracks), [home-warden](https://github.com/the-hcma/home-warden) (#49)
- Do not commit private keys, live certs, or store directories with real CA material

---

## Session startup

At the **start of every agent session**, before acting from assumed conventions:

1. Read this `AGENTS.md` in full.
2. Read every rule under `.agents/rules/*.md` whose front matter has `alwaysApply: true`, plus any rule whose `globs` match files you will touch. `AGENTS.md` and the `.agents/rules/` files together are the contract — neither alone is complete. `.cursor/rules/*.mdc` files are Cursor injection shims only (frontmatter + pointer); do not treat the shim body as the rule.

`CLAUDE.md` (a `@AGENTS.md` import) and `.github/copilot-instructions.md` exist so Claude Code and Copilot reach this same guidance; do not put rules in them.

Markdown files you commit, this one included, use one physical line per paragraph, list item and blockquote, with no hard line breaks (see `.agents/rules/github-content-formatting.md`).

Before creating any branch or writing code, initialize the session from the repository root using [repository-helpers](https://github.com/the-hcma/repository-helpers):

```bash
~/work/ai/repository-helpers/scripts/dev/start-development --refresh
~/work/ai/repository-helpers/scripts/dev/start-development --worktree <stack-name> --no-interactive
```

- **`--refresh`** (first): syncs `main` (marker-aware; this repo is `gh-stack`), prunes merged worktrees and branches, pulls latest `main`, then exits.
- **plain / `--worktree`** (second): creates or resumes a worktree under `.worktrees/<stack-name>-wt`.
- AI agents must always pass **`--no-interactive`** and an explicit **`--worktree`** name.
- Do not manually create worktrees — `start-development` is the single entry point for new work.

---

## Language & Runtime

- **Python ≥ 3.12** (`.python-version`, `requires-python = ">=3.12"`).
- Use **modern typing**: `list[str]`, `str | None`, not `List[str]` / `Optional[str]`.
- Every public function and method has complete type annotations. **pyright** enforces this.
- **Only `uv`** for Python dependency management. Never `pip` directly.
- The lock file (`uv.lock`) must always be committed.
- Shell scripts: no `.sh` extension; `#!/usr/bin/env bash`; `set -euo pipefail`; lowercase locals; pass `shellcheck`.

---

## Development

```bash
uv sync --group dev
uv run ruff check src tests
uv run ruff format --check src tests
uv run pyright
uv run pytest
```

---

## Commits, Stacking & Pull Requests

> Stacking SSOT: [`.agents/rules/stacking-tool.md`](./.agents/rules/stacking-tool.md) (marker `.github/stacking-tool` = `gh-stack`). Skill: [repository-helpers gh-stack](https://github.com/the-hcma/repository-helpers/blob/main/.agents/skills/gh-stack/SKILL.md).

- This project uses **`gh stack`** (GitHub Stacked PRs) for branch stacking.
- **Worktree-per-stack.** Every new stack is created via `start-development --worktree <name> --no-interactive`.
- Never work directly on `main`. Create stacked branches with `gh stack init <stack>/<topic>` then commit; add layers with `gh stack add`.
- Keep each branch focused on one logical change; **one commit per PR layer**.
- Submit with `~/work/ai/repository-helpers/scripts/dev/submit-stack` (or `gh stack submit --auto --open --remote origin`).
- Merge only after the user explicitly confirms, and only with `${REPOSITORY_HELPERS_DIR:-$HOME/work/ai/repository-helpers}/scripts/dev/merge-stack --pr <n>` from the PR's worktree: it picks the right command for the repository's merge setup (`gh stack merge` for a stacked PR, the merge queue or auto-merge otherwise) and confirms the enqueue. For a PR in a gh stack, pass the top PR's number and run it from that stack's worktree: it refuses a lower layer, and it lands the top PR and every open PR below it, so name those PRs and get confirmation for the whole stack first. Do not call `gh pr merge` or `gh stack merge` by hand, do not add the `merge-it` label, and do not pipe the command through `tail` or `head`: read its exit status and output.
- Follow **Conventional Commits**: `feat:`, `fix:`, `chore:`, `docs:`, `test:`, `refactor:`.
- PR descriptions must include **Summary** and **Test plan** at minimum.
- Ship / agent-review flow: `.agents/rules/pr-ship-and-review.md` and the canonical [ship-and-review skill](https://github.com/the-hcma/repository-helpers/blob/main/.agents/skills/ship-and-review/SKILL.md).

---

## Repository Practices

Run from [repository-helpers](https://github.com/the-hcma/repository-helpers):

```bash
~/work/ai/repository-helpers/scripts/github-repo-lint --repo the-hcma/tiny-pki --suggest --strict-onboarding
```

After workflow or org-config edits, see `.agents/rules/repo-practices-after-config-change.md`.

---

## Security

- Never commit CA private keys, client keys, PKCS#12 passwords, or live store dirs.
- CLI store paths must be explicit (`--store` / `TINY_PKI_STORE`); do not invent a surprise default on shared hosts.
- See `.agents/rules/no-secret-exposure.md`.

## Review workflow

Ship a PR with the repository-helpers tools, never with hand-rolled `gh` calls (`rh="${REPOSITORY_HELPERS_DIR:-$HOME/work/ai/repository-helpers}"`):

1. Before each push batch run `"${rh}/scripts/dev/pre-pr-checks"` from your stack worktree and require exit 0. Submit with `"${rh}/scripts/dev/submit-stack"`.
2. After CI is green run `"${rh}/scripts/wait-for-agent-review" loop --pr <n>`. On exit 3 it prints the exact `reply-thread` / `reply-comment` and `resolve-thread` / `resolve-comment` command for each pending item: fix all of them, run `pre-pr-checks` and push once for the whole round (every push starts a CodeRabbit review and its hourly allowance is small), then reply to each item with that command and resolve it. Never resolve without replying, and reply with those commands, not `gh pr comment` or `gh api graphql`: a top-level PR comment is only linked to its feedback by the `(In reply to <url>)` text `reply-comment` writes, so a hand-rolled reply leaves the loop exiting 3 on the same item. Exit 3 ends the loop, and replying and resolving does not restart it: after you push the fixes, run `loop --pr <n>` again and repeat until it ends with exit 0 on the current head. A round-cap or silent-reviewer completion note only gives the reason it stopped waiting: it never replaces exit 0, so a non-zero exit with such a note is a failure to report, not a completion.
3. Once the loop has completed on the current head, merge only with `"${rh}/scripts/dev/merge-stack" --pr <n>`, and only after the user says to merge. Never run `gh pr merge` or `gh stack merge` by hand: `merge-stack` refuses a PR with any unresolved review thread, answered or not.
4. The canonical playbook is `${rh}/.agents/skills/ship-and-review/SKILL.md`; when this block and the playbook disagree, follow the playbook.

## Git commit identity

Follow `.agents/rules/git-commit-identity.md`. Do not add a `Co-authored-by:` trailer or other agent attribution. Before committing, verify commit signing (`commit.gpgsign` / `user.signingkey`) and that `~/.cursor/cli-config.json` has `attributeCommitsToAgent` and `attributePRsToAgent` set to false.
