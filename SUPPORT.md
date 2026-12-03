# Support

Need help with `pkinative-mcp`? Here's where to go:

- 🐛 **Bug?** [Open an issue](https://github.com/Nizoka/pkinative-mcp/issues/new?labels=bug) — include the `tools/call` payload (with TEST material only — never a real key, a real PKCS#12 or a password), the `_meta.error` block verbatim, and the `describe_engine` result.
- ✨ **Feature request?** [Open an issue](https://github.com/Nizoka/pkinative-mcp/issues/new?labels=enhancement) or a PR. The `draft_governance_issue` tool produces a compliant draft for a human to submit.
- ❓ **Question?** [Start a discussion](https://github.com/Nizoka/pkinative-mcp/discussions) or check existing threads first. The [AI agent guide](docs/AI_GUIDE.md), the [agent contract](docs/AGENT_CONTRACT.md) and the [knowledge base](docs/KNOWLEDGE_BASE.md) answer most "which tool / why was this refused" questions; `explain_code` explains any code the server emits.
- 🔐 **Security issue?** Please **do not** open a public issue: report it privately through [GitHub private vulnerability reporting](https://github.com/Nizoka/pkinative-mcp/security/advisories/new) or by e-mail to [security@pkinative.dev](mailto:security@pkinative.dev). The procedure and the handling timeline are in [SECURITY.md](SECURITY.md).
- ✉️ **Anything that cannot be a public issue**: [hello@pkinative.dev](mailto:hello@pkinative.dev). It is not a support channel: questions and bugs go to the issue tracker and the discussions above.
- 📦 **PKI engine bugs** (ASN.1 / X.509 / CMS / PKCS#12 parsing, path validation, signatures, revocation, the 22 limits, a `PKI_*` code raised on a valid object): file upstream at [Nizoka/pkinative](https://github.com/Nizoka/pkinative/issues). A refusal whose message names a doctrine line (SHA-1, a missing `rsaScheme`, a legacy PKCS#12, a ceiling) is the security posture working, not a bug.
- 🧪 **OpenSSL disagreement?** Use the [interoperability report](https://github.com/Nizoka/pkinative-mcp/issues/new?template=interop_report.md) template with the `openssl version` line and the command that disagrees.
- 🖥️ **CLI questions**: the companion [pkinative-cli](https://github.com/Nizoka/pkinative-cli) exposes the same engine on the command line.
- 🤖 **MCP protocol questions**: see [modelcontextprotocol.io](https://modelcontextprotocol.io) or the [TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk).

We aim to triage issues within 5 business days. This is an open-source project maintained by volunteers — please be patient and constructive.

## :sparkles: Sponsor

If pkinative-mcp saves you time or money, three things keep its development sustainable:

- **GitHub Sponsors** — [github.com/sponsors/Nizoka](https://github.com/sponsors/Nizoka), once or monthly.
- **A Plika licence** — [plika.app](https://plika.app) is the personal-finance application of pkinative's author; buying a licence is another way to
  fund the time spent on the *native* libraries. It is the purchase of that product, not a donation: it buys nothing in pkinative-mcp, neither support nor priority.
- **Bitcoin** — a donation to the address below.

Starring the repository helps too.

### Bitcoin

Native SegWit (bech32, P2WPKH) on the Bitcoin mainnet:

```text
bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk
```

BIP-21 URI, for a wallet that opens links: [`bitcoin:bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk`](bitcoin:bc1q2yja00rn7rc2t4un667qsn0hld32dsapfh87rk).
Copy the address from this file in the repository, and check its first and last characters in your wallet before you send: a donation is not refundable and buys nothing — neither support nor priority. The same address is in [`funding.json`](funding.json) and [README.md](README.md), and `package.json` (`npm fund`) and `.github/FUNDING.yml` link to this section; `npm run verify:docs` holds the three copies equal and checks the bech32 checksum.
