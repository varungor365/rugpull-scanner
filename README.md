# RugPull-Scanner - Blockchain Security Tool

[![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat&logo=python)](https://www.python.org/)
[![Web3](https://img.shields.io/badge/Web3-Ethereum-purple?style=flat&logo=ethereum)](https://ethereum.org/)
[![License](https://img.shields.io/badge/License-GPL--3.0-green)](LICENSE)

Ethereum smart contract security analyzer detecting rug pulls, honeypots, and scam tokens in DeFi projects.

## 🎯 Features

- **Smart Contract Analysis** - Deep inspection of Ethereum contracts
- **Honeypot Detection** - Identifies contracts that prevent selling
- **Rug Pull Indicators** - Detects liquidity lock issues
- **Risk Scoring** - 0-10 risk assessment
- **Scam Token Detection** - Identifies malicious tokens
- **Liquidity Analysis** - Checks for locked/unlocked liquidity
- **Ownership Checks** - Verifies contract ownership status

---

## 🚀 Quick Start

### Installation

```bash
git clone https://github.com/varungor365/rugpull-scanner.git
cd rugpull-scanner
pip install -r requirements.txt
```

### Demo Mode

```bash
python rugpull_scanner.py --demo
```

### Scan Real Contract

```bash
python rugpull_scanner.py --contract 0x1234567890abcdef...
```

---

## 📊 Expected Output

```
[+] RugPull-Scanner v1.0
[+] Analyzing contract: 0x1234...5678
[+] Fetching contract data from Etherscan...

[!] CRITICAL: Rug pull detected!
    Contract: SafeMoonV2
    Risk Score: 9.2/10

    Red Flags:
    ✗ Unlocked liquidity (CRITICAL)
    ✗ Hidden mint function found
    ✗ Ownership not renounced
    ✗ 95% tokens held by creator wallet
    ✗ Suspicious transfer function
    ✗ High tax on sells (45%)

    Recommendation: DO NOT INVEST - High scam probability
```

---

## 🔬 Detection Techniques

### Analyzed Patterns:
1. **Liquidity Locks** - Checks if liquidity is locked
2. **Ownership** - Verifies contract ownership renounced
3. **Token Distribution** - Analyzes holder concentration
4. **Hidden Functions** - Detects backdoor mint/burn functions
5. **Trading Restrictions** - Identifies sell restrictions
6. **Tax Analysis** - Checks for excessive buy/sell taxes

---

## 🔧 Requirements

- Python 3.8+
- Web3.py
- Ethereum node access (Infura/Alchemy)
- Etherscan API key (optional)

### Setup

1. Get free Infura API key: https://infura.io
2. Set environment variable:
```bash
export WEB3_PROVIDER_URI="https://mainnet.infura.io/v3/YOUR_KEY"
```

---

## 💻 Usage Examples

### Basic Scan
```bash
python rugpull_scanner.py --contract 0xADDRESS
```

### Advanced Options
```bash
python rugpull_scanner.py \
    --contract 0xADDRESS \
    --detailed \
    --save-report \
    --output report.json
```

### Batch Scanning
```bash
python rugpull_scanner.py --batch contracts.txt
```

---

## 📚 Risk Score Breakdown

| Score | Risk Level | Recommendation |
|-------|-----------|----------------|
| 0-3 | Low | Relatively safe |
| 4-6 | Medium | Proceed with caution |
| 7-8 | High | High risk - avoid |
| 9-10 | Critical | SCAM - do not invest |

---

## 🛡️ Protected Against

- **Rug Pulls** - Developer dumps liquidity
- **Honeypots** - Can't sell after buying
- **Scam Tokens** - Malicious contract code
- **Exit Scams** - Unlocked liquidity theft
- **Pump & Dumps** - Coordinated price manipulation

---

## ⚠️ Disclaimer

This tool provides analysis only. Always do your own research (DYOR). Not financial advice.

---

## 🤝 Contributing

Contributions welcome! Submit new detection patterns.

---

## 📜 License

GPL-3.0 - See [LICENSE](LICENSE)

---

## 👨‍💻 Author

**Varun Goradhiya**
- GitHub: [@varungor365](https://github.com/varungor365)

---

**Related Projects:**
- [deepvoice-detector](https://github.com/varungor365/deepvoice-detector) - AI security
- [sqli-blocker-waf](https://github.com/varungor365/sqli-blocker-waf) - Web security

---

*Blockchain security tool for DeFi protection.* 🔐💎

## Who this is for

RugPull Scanner is a defensive smart-contract analysis project for triaging Ethereum and DeFi risk indicators such as honeypot behavior, suspicious permissions, and scam-token patterns. It does not replace a professional contract audit or investment research.

## Why star this repository

Star this project if Web3 security, smart-contract analysis, Ethereum tooling, or defensive DeFi research is relevant to your work.
