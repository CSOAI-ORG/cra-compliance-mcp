<!-- mcp-name: io.github.CSOAI-ORG/cra-compliance-mcp -->

> **Pro** turns every result into an **HMAC-signed attestation** with a **public verify URL**
> your auditor validates without an account — EU AI Act Art 11/12 ready.
> → Start: **https://proofof.ai**  ·  `pip install meok-attestation-verify` to verify any cert.

# Cra Compliance MCP

[![MEOK AI Labs](https://img.shields.io/badge/MEOK-AI%20Labs-667eea)](https://meok.ai)
[![GSPC](https://img.shields.io/badge/GSPC-UNMEASURED-9ca3af)](https://councilof.ai/api/gspc)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PyPI](https://img.shields.io/badge/PyPI-Install-3775a9)](https://pypi.org/project/cra_compliance_mcp/)

> EU Cyber Resilience Act (Reg 2024/2847) compliance MCP for products with digital elements

EU Cyber Resilience Act (Reg 2024/2847) compliance MCP for products with digital elements. CE marking, vulnerability disclosure, SBOM. MIT

---

## 🚀 Quick Start

```bash
# Install via pip
pip install cra_compliance_mcp

# Or install via Smithery
npx -y @smithery/cli@latest install cra-compliance-mcp --client claude
```

## ⚡ Pay-per-call (PAYG) — no subscription

This MCP supports universal pay-per-call billing across the MEOK compliance fleet:

```bash
# One-time setup
export MEOK_PAYG_KEY="your_topup_token"

# Every tool call now deducts £0.05 from your balance.
# When balance hits zero, the tool returns a top-up URL.
# Works across all 7 MEOK compliance MCPs with the same token.
```

- **No subscription** — top up once, deduct per call.
- **£0.05/call default** (configurable via `MEOK_PAYG_RATE_GBP`).
- **USDC on Base L2 accepted** — set `MEOK_X402_RECEIVER` and pay via stablecoin.
- **Backward-compatible** — when `MEOK_PAYG_KEY` is unset, behaviour is unchanged.

## ✨ Features

- MCP protocol compliant
- Easy installation
- Well-documented API
- Production-ready
- Active maintenance

## 📖 Documentation

- [Full Documentation](https://docs.meok.ai/cra-compliance-mcp)
- [API Reference](https://meok-attestation-api.vercel.app)
- [EU AI Act Compliance Guide](https://councilof.ai)

## 🛡️ Compliance

This MCP server is built with **EU AI Act compliance** built-in:

- ✅ Article 9 — Risk Management System
- ✅ Article 13 — Transparency & Instructions for Use
- ✅ Article 15 — Bias Detection & Testing
- ✅ Article 26 — FRIA Support (where applicable)
- ✅ Article 50 — AI Content Watermarking (where applicable)

Need help getting compliant? **[Book a free 15-min diagnostic →](mailto:nicholas@meok.ai?subject=Compliance%20diagnostic)**

## How MEOK charges

MEOK has no subscriptions and no tiers. You pay per job, and only when the agreed artifact has been delivered to you. There is no public price list. See <https://meok.ai/pricing>.

This repository's source is MIT-licensed and free to self-host.

## 🤝 Part of the MEOK Ecosystem

This server is part of the **[MEOK AI Labs](https://meok.ai)** ecosystem — 26 PyPI packages · ~16,300 monthly installs.

| Domain | Purpose |
|--------|---------|
| [councilof.ai](https://councilof.ai) | EU AI Act compliance marketplace |
| [safetyof.ai](https://safetyof.ai) | AI safety & monitoring |
| [meok.ai](https://meok.ai) | Sovereign AI platform |
| [cobolbridge.ai](https://cobolbridge.ai) | Legacy modernization |

## 📜 License

MIT © [CSOAI-ORG](https://github.com/CSOAI-ORG)

---

<p align="center">
  <sub>Built with 💜 by <a href="https://meok.ai">MEOK AI Labs</a> · UK Companies House 16939677</sub>
</p>

## Configuration

Add to your `claude_desktop_config.json` (Claude Desktop) or your MCP client config:

```json
{
  "mcpServers": {
    "cra-compliance-mcp": {
      "command": "uvx",
      "args": ["cra-compliance-mcp"]
    }
  }
}
```

Or: `pip install cra-compliance-mcp` then run the `cra-compliance-mcp` command (stdio transport).

## Examples

Once configured, ask your assistant, for example:
- "Use `classify_product` to …"
- "Use `audit_annex_i` to …"
- "Use `sbom_skeleton` to …"

## Optional evidence export

For a product review, inspect the available records and their dates before ordering a machine-readable evidence file.

1. [Preview the Council of AI records for free](https://councilof.ai/api/evidence-bundle?obligation=cra). Check the scope, card dates and gaps.
2. [Request a live x402 quote for the OSCAL bundle](https://councilof.ai/api/evidence-bundle?obligation=cra&bundle=1). An unpaid GET returns HTTP 402. Opening the link does not transfer funds.
3. If the records are useful, review the amount, recipient and network in the challenge. Only retry with an authorised x402 client after approving the payment. [Buyer guide](https://councilof.ai/x402-buyer-guide.html)

The export is a separate Council of AI service. It assembles existing evidence and does not certify compliance or validate credentials. No purchase is required to use this repository.
