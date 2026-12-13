# ConfigVeritas — Free Edition

Static security audit for your MCP configuration, before an agent runs it.

MCP configs hand agents shell access, filesystem paths and API keys.
ConfigVeritas scans `mcpServers` / `servers` JSON for 9 core rule classes and
returns a scored report with a fix order.

**It never executes your servers. It makes no network calls.
Secret values are masked in reports. Your config never leaves your machine.**

## Quick start (Python 3.10+, standard library only)

```bash
python3 configveritas.py path/to/your-config.json
python3 configveritas.py examples/sample-safe.json    # scores 0/100
python3 configveritas.py examples/sample-risky.json   # scores 100/100
python3 configveritas.py config.json report.md --fail-on 25   # CI gate
```

No install step, no dependencies, no account.

## What it checks (AMA001–AMA020)

- Remote script piped to shell, destructive commands, `sudo`
- Docker `--privileged`, full-permission flags, `chmod 777`
- Auto-confirm package installs (`-y`) and unpinned versions (rug-pull risk)
- Over-broad filesystem paths; `.ssh` / `.aws` / `.gnupg` exposure
- Plaintext secrets in args, env and headers (masked in output)
- Plain-http endpoints, missing auth headers, credentials embedded in URLs
- Malformed entries that cannot be fully audited

## Upgrade

- **Audit — US$49**: 16 advanced rule classes (shell/decode execution,
  Docker socket & host namespaces, tool-poisoning text patterns, hidden
  unicode, auto-approve wildcards, TLS-verification off, duplicate keys…),
  detailed Markdown/JSON/HTML remediation reports, baseline re-scan diff.
- **Team — US$199**: everything in Audit, up to 5 configurations
  (multi-environment), policy gates (max score, allowlists, forbidden
  rules), SARIF export for code-scanning dashboards.

Contact: apexventures@muse.ai

## Limitations

Static pattern matching only. A clean score means no known risky patterns
were found — it is not a guarantee that a server is safe. Only audit
configurations you own or are authorized to assess.

## License

MIT — see [LICENSE](LICENSE).
