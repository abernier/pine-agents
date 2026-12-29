# pine-agents

Personal [Pine](https://github.com/pmndre/pine) agent catalog (decentralized Git tap) shipping portable, secret-free [Agent Plugins 1.1.0](https://agent-plugins.org/schemas/1.1.0/plugin.schema.json) bundles.

## Included agents

| Agent | Purpose | Setup required |
| --- | --- | --- |
| [`pass-rotator`](./agents/pass-rotator) | Autonomous, 100% local **secret-blind** password rotation agent with an embedded local MCP server (AES-256-GCM encrypted vault + fsync WAL + Playwright background pool + live dashboard), multi-password-manager CSV import/export (Chrome/Brave/Edge/Arc, 1Password, Bitwarden, Apple Passwords, Firefox, KeePassXC, Proton Pass, Dashlane, Generic), and Pine Board wave & OTP orchestration | Guided one-time local setup (`npm install`, Playwright/Chromium check, custom denylist, optional mock smoke test, encrypted CSV import) — zero API keys or cloud services required |

## Installing in Pine

Add this catalog from **Settings > Agents > Catalogs** or the Pine CLI:

```text
https://github.com/abernier/pine-agents
```

Then install **`pass-rotator`** and open a conversation with it — its built-in `pass-rotator-setup` skill walks you through every prerequisite before touching any real account.

## Validation

Requires Node.js >= 22 with zero external dependencies at the catalog root:

```bash
node scripts/validate.mjs
```

The validator checks `marketplace.json`, path and symlink confinement, Agent Plugins 1.0.0/1.1.0 manifests, `mcp.json`, `dev.pmndre.pine/agent-template.json`, skill frontmatter, forbidden private files, and secret patterns across all text files in the repository.

## License

MIT -- Copyright (c) 2026 Antoine Bernier. See [LICENSE](./LICENSE).
