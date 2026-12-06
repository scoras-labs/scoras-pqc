# Integrations

Ready-to-copy files that teach coding agents to run Scoras PQC and act on its
results safely. They are plain text; none of them installs or runs anything by
itself.

| Path | For | Install |
|---|---|---|
| [`claude-code/skills/scoras-pqc/SKILL.md`](claude-code/skills/scoras-pqc/SKILL.md) | Claude Code | Copy the `scoras-pqc` folder to `.claude/skills/` in a project, or to `~/.claude/skills/` for every project. |
| [`cursor/scoras-pqc.mdc`](cursor/scoras-pqc.mdc) | Cursor | Copy to `.cursor/rules/` in the project. |
| [`AGENTS-snippet.md`](AGENTS-snippet.md) | Codex CLI, Gemini CLI, Antigravity, Qwen Code, GitHub Copilot, Kimi Code, Devin, OpenCode, Windsurf, Aider and any harness that reads `AGENTS.md` | Paste the block into `AGENTS.md`, or into the harness's own file (`GEMINI.md`, `QWEN.md`, `CLAUDE.md`, `CONVENTIONS.md`). |

Full guide, including per-harness notes and suggested prompts:
[docs/AI-AGENTS.md](../docs/AI-AGENTS.md). CI recipes are in
[examples/ci/](../examples/ci/).
