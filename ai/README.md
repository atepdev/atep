# ATEP for AI assistants

Material for people who want an AI assistant to learn about ATEP and judge how it could apply to their own project. Which piece you use depends on the tool.

| Your tool | Use | How |
| --- | --- | --- |
| Any AI chat that can open web pages | The prompt and the one-page brief | Paste the prompt from https://atep.dev/dev.html#ask-ai into the chat. It reads https://atep.dev/ai-brief.md. No install. |
| A coding agent that supports skills (Claude Code, OpenAI Codex, Cursor, GitHub Copilot and others) | [`skills/atep/SKILL.md`](skills/atep/SKILL.md) | The skill follows the open Agent Skills format: a folder holding a `SKILL.md` file. Copy the folder `skills/atep/` to the place your tool reads skills from. That place differs by tool, so check its documentation. For Claude Code it is `~/.claude/skills/` (all projects) or `.claude/skills/` (one project). |
| A coding agent that reads `AGENTS.md` (Codex, Cursor, the GitHub Copilot coding agent and others) | [`AGENTS.md`](AGENTS.md), a template | Copy it into the root of your project as `AGENTS.md`, or merge it into the one you have. Claude Code reads `CLAUDE.md`, so if you use it, add a line `@AGENTS.md` to your `CLAUDE.md` to import it. |

Everything here is read-only by default: the assistant reads and suggests, and does not download, install, run or change anything unless you ask it to. ATEP is an experimental alpha with no independent security audit. Nothing here is a promise of security or compliance.

The skill and the template have been checked for format and against the ATEP documentation. They have not been tested in every tool listed, and tools change where they look for these files.

These files are guidance for assistants, not part of the protocol or the packages. The specification and the test vectors are authoritative.
