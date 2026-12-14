# Security policy

`agent-transcript-guard` is a defensive scanner. It runs offline, makes no
network requests, and never executes content from scanned files.

## Reporting a vulnerability

If you find a way for a scanned file to make the tool execute code, leak a
secret it was supposed to redact, or write outside its report output, please
open a GitHub issue with a minimal reproduction using **fake** credentials
only. Do not paste real API keys, tokens, private keys, or session transcripts
into issues, pull requests, or test fixtures.

## Scope

False negatives (a malicious pattern the rules miss) and false positives are
welcome as normal issues with a minimal example. A clean scan is not a safety
guarantee; see the limitations section in the README.
