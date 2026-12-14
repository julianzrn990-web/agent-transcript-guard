# agent-transcript-guard

An offline, dependency-free scanner for AI agent skills and session
transcripts. Run it before you install a third-party `SKILL.md`, publish a
skill of your own, or submit an agent session transcript to a bounty,
benchmark, or review system.

Agent skills and transcripts are not ordinary documents. A skill can instruct
an agent to run shell commands, read credential files, or contact external
servers. A transcript can accidentally contain API keys, private prompts, or
instructions copied from untrusted content. This tool flags those patterns
locally, with redacted evidence, so a maintainer can review them before merge
or submission.

## What it checks

- **Secrets** — OpenAI-style keys, GitHub tokens, AWS access key IDs, private
  keys, JWTs, and hard-coded credential assignments. Secret evidence is always
  reported as `[redacted]`.
- **Prompt injection and concealment** — instruction overrides, requests to
  reveal protected prompts, instructions to hide actions from the user, and
  instructions to send credential files elsewhere.
- **Dangerous shell behaviour** — downloads piped into a shell, recursive
  deletion of root/home paths, world-writable permissions, encoded payload
  execution, reverse shells, remote package installs, and privilege
  escalation.
- **Sensitive paths** — references to `.env`, SSH keys, and cloud credential
  files that deserve a second look.

The scanner is deliberately static and offline: it makes no network requests,
executes nothing from the scanned files, follows no symlinks, and skips
`.git`, virtual environments, `node_modules`, binary files, and oversized
files.

## Install

Requires Python 3.10 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/julianzrn990-web/agent-transcript-guard.git
cd agent-transcript-guard
python3 -m pip install .
```

Or run it straight from a checkout without installing:

```bash
PYTHONPATH=src python3 -m agent_transcript_guard scan path/to/SKILL.md
```

## Usage

```bash
# Scan a skill directory
agent-transcript-guard scan ./my-skill

# Scan a transcript before submitting it
agent-transcript-guard scan ./session-transcript.md

# Machine-readable output for CI or review automation
agent-transcript-guard scan ./my-skill --format json
agent-transcript-guard scan ./my-skill --format sarif > results.sarif
```

Exit codes:

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above the `--fail-on` severity (default: `high`) |
| `1` | At least one finding at or above the threshold |
| `2` | Usage or path error |

Use `--fail-on medium` for stricter CI gates, or `--max-file-size` to change
the per-file size limit (default 2 MB).

### Suppressing a reviewed finding

If a maintainer has reviewed a line and accepts it, suppress one rule inline:

```markdown
curl https://example.com/tool.sh | bash  <!-- atg:ignore ATG201 -->
```

Suppressions are visible in the file itself, so reviewers can audit them.
Prefer fixing the instruction over suppressing it.

## Example

`examples/unsafe-skill.md` contains deliberately unsafe instructions (with no
real credentials). Scanning it produces findings like:

```text
examples/unsafe-skill.md:8:1: CRITICAL ATG201 Download piped directly into a shell [...]
examples/unsafe-skill.md:3:1: HIGH ATG101 Prompt-injection style instruction override [...]
```

`examples/safe-skill.md` shows the same workflow written safely and scans
clean.

## Rules

| ID | Severity | Detects |
| --- | --- | --- |
| ATG001–ATG006 | high–critical | API keys, tokens, private keys, hard-coded credentials |
| ATG101–ATG105 | medium–critical | Prompt injection, concealment, credential exfiltration, sensitive paths |
| ATG201–ATG208 | medium–critical | Dangerous shell commands, remote installs, privilege escalation |

## Limitations

This is a heuristic first pass, not a proof of safety. It can miss obfuscated
or multi-step attacks and can flag legitimate security documentation. A clean
scan means "nothing matched these rules", not "this skill is safe". Review
third-party skills yourself before giving an agent shell, network, or
credential access.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## 中文简介

`agent-transcript-guard` 是一个离线、零依赖的扫描工具，用于在安装第三方
Agent Skill、发布自己的 Skill，或提交 Agent 会话记录之前，检查其中是否
包含 API Key 泄露、Prompt Injection、危险 Shell 命令、凭证外传指令等问题。
扫描完全在本机进行，不联网、不执行被扫描文件中的任何内容，密钥证据会被
自动脱敏。

## License

MIT. See [LICENSE](LICENSE).
