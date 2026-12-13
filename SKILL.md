---
name: configveritas
description: Audit MCP server configuration files for security risks (shell injection, plaintext secrets, over-broad file access, unpinned packages) locally, offline, before you connect an agent.
---

# ConfigVeritas

Run `python3 configveritas.py <config.json>` to scan an MCP configuration
(`mcpServers` / `servers` format). It never executes the servers and never
sends data anywhere. Output: risk score, findings, remediation order.

By Apex Ventures. Pro/Team audits and done-for-you reviews:
apexventures@muse.ai
