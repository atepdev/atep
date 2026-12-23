# ATEP for AI assistants

Material for people who want an AI assistant to learn about ATEP and judge how it could apply to their own project.

| File | What it is | How to use it |
| --- | --- | --- |
| [`skills/atep/SKILL.md`](skills/atep/SKILL.md) | A Claude skill. | Copy the folder `skills/atep/` into your Claude Code skills folder (`~/.claude/skills/` for all projects, or `.claude/skills/` in one project). The assistant then assesses fit, suggests patterns, and prototypes in a sandbox only when you ask. |
| [`AGENTS.md`](AGENTS.md) | A template for other coding agents. | Copy it into the root of your project as `AGENTS.md`, or merge it into the one you have. |
| https://atep.dev/ai-brief.md | A one-page brief. | Paste the prompt from https://atep.dev/dev.html#ask-ai into any AI chat that can open web pages. |

Everything here is read-only by default: the assistant reads and suggests, and does not download, install, run or change anything unless you ask it to. ATEP is an experimental alpha with no independent security audit. Nothing here is a promise of security or compliance.

These files are guidance for assistants, not part of the protocol or the packages. The specification and the test vectors are authoritative.
