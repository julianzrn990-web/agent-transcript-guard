# Contributing

Thanks for helping make agent skills and transcripts safer to share.

## Ground rules

- Use only fake credentials in tests, examples, and issues. Never commit a
  real API key, token, private key, or private transcript.
- New rules need a test that triggers them and, where practical, a nearby
  safe example that must not trigger them.
- Keep the scanner offline and dependency-free. It must never execute scanned
  content or follow symlinks.
- Secret findings must stay redacted in every output format.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m agent_transcript_guard scan examples/safe-skill.md
PYTHONPATH=src python3 -m agent_transcript_guard scan examples/unsafe-skill.md
```

The unsafe example is expected to exit with status 1.
