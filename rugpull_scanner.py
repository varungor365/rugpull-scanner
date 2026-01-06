#!/usr/bin/env python3
"""
RugPull-Scanner - Smart Contract Auditor for Crypto Scams
Detects honeypots, rug pulls, and malicious patterns in Ethereum/BSC tokens
Uses Web3.py and static analysis
"""

import re
import json
import sys
from web3 import Web3
from web3.middleware import geth_poa_middleware
import requests
from datetime import datetime
import argparse

class RugPullScanner:
    def __init__(self, rpc_url="https://bsc-dataseed.binance.org/", api_key=None):
        self.w3 = Web3(Web3.HTTPProvider(rpc_url))
        self.w3.middleware_onion.inject(geth_poa_middleware, layer=0)
        self.api_key = api_key
        self.risk_score = 0
        self.warnings = []
        
    def get_contract_source(self, address, chain="bsc"):
        """Fetch verified contract source code from BSCScan/Etherscan"""
        
        if chain == "bsc":
            api_url = "https://api.bscscan.com/api"
        elif chain == "eth":
            api_url = "https://api.etherscan.io/api"
        else:
            return None
        
        params = {
            'module': 'contract',
            'action': 'getsourcecode',
            'address': address,
            'apikey': self.api_key or "YourApiKeyToken"
        }
        
        try:
            response = requests.get(api_url, params=params)
            data = response.json()
            
            if data['status'] == '1' and len(data['result']) > 0:
                return data['result'][0]
            else:
                print(f"[!] Contract source not verified or not found")
                return None
        except Exception as e:
            print(f"[!] Error fetching source: {e}")
            return None
    
    def check_honeypot_patterns(self, source_code):
        """Detect honeypot patterns in source code"""
        
        honeypot_patterns = [
            {
                'pattern': r'function\s+transfer\s*\([^)]*\)\s+public\s+returns\s*\(\s*bool\s*\)\s*\{[^}]*if\s*\(',
                'risk': 30,
                'description': 'transfer() function has conditional logic - possible sell restriction'
            },
            {
                'pattern': r'balanceOf\[.*\]\s*=\s*0',
                'risk': 50,
                'description': 'Balance manipulation detected - possible fund drain'
            },
            {
                'pattern': r'onlyOwner|require\s*\(\s*msg\.sender\s*==\s*owner',
                'risk': 15,
                'description': 'Owner-only functions present - centralization risk'
            },
            {
                'pattern': r'selfdestruct|suicide',
                'risk': 80,
                'description': 'CRITICAL: Contract can self-destruct!'
            },
            {
                'pattern': r'function\s+approve\s*\([^)]*\)\s+public.*returns.*bool.*require\s*\(\s*false',
                'risk': 70,
                'description': 'approve() always fails - HONEYPOT!'
            },
            {
                'pattern': r'_transfer\s*\([^)]*\)\s+private.*require\s*\(\s*balances\[from\]\s*>\s*9999999',
                'risk': 90,
                'description': 'Impossible balance requirement - cannot sell!'
            },
            {
                'pattern': r'MaxWallet|maxWallet|_maxWalletAmount',
                'risk': 10,
                'description': 'Max wallet limit - common in meme coins'
            },
            {
                'pattern': r'blacklist|isBlackListed',
                'risk': 40,
                'description': 'Blacklist functionality - owner can block addresses'
            },
            {
                'pattern': r'pause|_pause|whenNotPaused',
                'risk': 25,
                'description': 'Pausable contract - trading can be halted'
            },
            {
                'pattern': r'function\s+setTax|function\s+setFee',
                'risk': 35,
                'description': 'Modifiable fees - owner can increase tax to 100%'
            },
        ]
        
        for check in honeypot_patterns:
            if re.search(check['pattern'], source_code, re.IGNORECASE):
                self.risk_score += check['risk']
                self.warnings.append(f"⚠️  {check['description']} [+{check['risk']} risk]")
    
    def check_ownership(self, address):
        """Check if contract has renounced ownership"""
        
        # Standard ownership slot (often at position 0)
        try:
            owner_slot = self.w3.eth.get_storage_at(address, 0)
            owner_address = '0x' + owner_slot.hex()[-40:]
            
            zero_address = '0x0000000000000000000000000000000000000000'
            
            if owner_address.lower() == zero_address:
                print("[+] Ownership renounced (owner = 0x0)")
                return True
            else:
                print(f"[!] Owner address: {owner_address}")
                self.risk_score += 20
                self.warnings.append(f"⚠️  Ownership not renounced [+20 risk]")
                return False
        except:
            return None
    
    def check_liquidity_lock(self, address, chain="bsc"):
        """Check if liquidity is locked"""
        
        # This is a simplified check - in reality, you'd query DEX contracts
        print("[*] Liquidity lock check requires DEX integration...")
        print("[*] Manual verification recommended: check Unicrypt, PinkSale, etc.")
        
        # Add risk if we can't verify
        self.risk_score += 15
        self.warnings.append("⚠️  Liquidity lock status unknown [+15 risk]")
    
    def check_token_metrics(self, address):
        """Analyze token holder distribution"""
        
        erc20_abi = json.loads('[{"constant":true,"inputs":[],"name":"totalSupply","outputs":[{"name":"","type":"uint256"}],"type":"function"},{"constant":true,"inputs":[{"name":"","type":"address"}],"name":"balanceOf","outputs":[{"name":"","type":"uint256"}],"type":"function"}]')
        
        try:
            contract = self.w3.eth.contract(address=Web3.to_checksum_address(address), abi=erc20_abi)
            
            total_supply = contract.functions.totalSupply().call()
            
            print(f"[*] Total Supply: {total_supply / 10**18:.2f} tokens")
            
            # Check creator balance (simplified - need to fetch holder addresses)
            # In production, you'd use BSCScan API to get top holders
            
        except Exception as e:
            print(f"[!] Error checking metrics: {e}")
    
    def check_transaction_tax(self, source_code):
        """Detect high transaction fees"""
        
        tax_patterns = [
            r'uint256\s+(?:public\s+)?(?:constant\s+)?(?:buyTax|sellTax|tax)\s*=\s*(\d+)',
            r'uint256\s+(?:public\s+)?_tax(?:Fee|Rate)\s*=\s*(\d+)',
        ]
        
        for pattern in tax_patterns:
            matches = re.findall(pattern, source_code)
            for match in matches:
                tax_rate = int(match)
                if tax_rate > 10:  # >10% tax
                    self.risk_score += 30
                    self.warnings.append(f"⚠️  High transaction tax detected: {tax_rate}% [+30 risk]")
    
    def scan_contract(self, address, chain="bsc"):
        """Comprehensive contract scan"""
        
        print("="*70)
        print("🔍 RugPull-Scanner - Smart Contract Auditor")
        print("="*70)
        print(f"Contract: {address}")
        print(f"Chain: {chain.upper()}")
        print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("="*70 + "\n")
        
        # Reset scores
        self.risk_score = 0
        self.warnings = []
        
        # 1. Fetch contract source
        print("[*] Fetching contract source code...")
        source_data = self.get_contract_source(address, chain)
        
        if source_data:
            source_code = source_data.get('SourceCode', '')
            contract_name = source_data.get('ContractName', 'Unknown')
            
            print(f"[+] Contract Name: {contract_name}")
            print(f"[+] Source code verified\n")
            
            # 2. Check for honeypot patterns
            print("[*] Analyzing source code for malicious patterns...")
            self.check_honeypot_patterns(source_code)
            self.check_transaction_tax(source_code)
        else:
            print("[!] WARNING: Contract source not verified!")
            self.risk_score += 50
            self.warnings.append("⚠️  Contract not verified - HIGH RISK! [+50 risk]")
        
        # 3. Check ownership
        print("\n[*] Checking contract ownership...")
        self.check_ownership(address)
        
        # 4. Check liquidity
        print("\n[*] Checking liquidity lock...")
        self.check_liquidity_lock(address, chain)
        
        # 5. Token metrics
        print("\n[*] Analyzing token metrics...")
        self.check_token_metrics(address)
        
        # 6. Generate report
        self.generate_report(address, chain)
    
    def generate_report(self, address, chain):
        """Generate final risk assessment report"""
        
        print("\n" + "="*70)
        print("📊 RISK ASSESSMENT REPORT")
        print("="*70)
        
        # Determine risk level
        if self.risk_score <= 20:
            risk_level = "🟢 LOW RISK"
            recommendation = "Appears relatively safe, but DYOR"
        elif self.risk_score <= 50:
            risk_level = "🟡 MEDIUM RISK"
            recommendation = "Proceed with caution, verify claims"
        elif self.risk_score <= 80:
            risk_level = "🟠 HIGH RISK"
            recommendation = "⚠️  HIGH RISK - Avoid unless experienced"
        else:
            risk_level = "🔴 CRITICAL RISK"
            recommendation = "🚨 LIKELY SCAM - DO NOT INVEST!"
        
        print(f"\nRisk Score: {self.risk_score}/100")
        print(f"Risk Level: {risk_level}")
        print(f"Recommendation: {recommendation}\n")
        
        if self.warnings:
            print("Warnings Found:")
            for warning in self.warnings:
                print(f"  {warning}")
        else:
            print("✅ No major warnings detected")
        
        print("\n" + "="*70)
        print("⚠️  DISCLAIMER: This is not financial advice!")
        print("Always do your own research (DYOR) before investing.")
        print("="*70 + "\n")
        
        # Save report
        report_filename = f"rugpull_report_{address[:10]}.txt"
        with open(report_filename, 'w') as f:
            f.write(f"RugPull Scanner Report\n")
            f.write(f"Contract: {address}\n")
            f.write(f"Chain: {chain}\n")
            f.write(f"Risk Score: {self.risk_score}/100\n")
            f.write(f"Risk Level: {risk_level}\n")
            f.write(f"\nWarnings:\n")
            for warning in self.warnings:
                f.write(f"  {warning}\n")
        
        print(f"[+] Report saved to {report_filename}")


def quick_check_examples():
    """Demonstrate with known scam patterns"""
    
    scam_contract = """
    pragma solidity ^0.8.0;
    
    contract ScamToken {
        address public owner;
        mapping(address => uint256) public balances;
        
        modifier onlyOwner() {
            require(msg.sender == owner);
            _;
        }
        
        function transfer(address to, uint256 amount) public returns (bool) {
            // Hidden honeypot: only owner can sell
            if (msg.sender != owner) {
                require(balances[msg.sender] > 999999999999, "Cannot sell");
            }
            balances[msg.sender] -= amount;
            balances[to] += amount;
            return true;
        }
        
        function rugPull() public onlyOwner {
            selfdestruct(payable(owner));  // RUG PULL!
        }
    }
    """
    
    print("[*] Demo: Analyzing malicious contract patterns...\n")
    
    scanner = RugPullScanner()
    scanner.check_honeypot_patterns(scam_contract)
    
    print("Detected Issues:")
    for warning in scanner.warnings:
        print(f"  {warning}")
    print(f"\nTotal Risk Score: {scanner.risk_score}/100")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RugPull-Scanner - Crypto Scam Detector")
    parser.add_argument("--address", help="Token contract address to scan")
    parser.add_argument("--chain", choices=['bsc', 'eth'], default='bsc',
                       help="Blockchain (bsc or eth)")
    parser.add_argument("--api-key", help="BSCScan/Etherscan API key")
    parser.add_argument("--demo", action="store_true",
                       help="Run demonstration with example scam patterns")
    
    args = parser.parse_args()
    
    if args.demo:
        quick_check_examples()
    elif args.address:
        scanner = RugPullScanner(api_key=args.api_key)
        scanner.scan_contract(args.address, args.chain)
    else:
        parser.print_help()
        print("\nExample usage:")
        print("  python rugpull_scanner.py --address 0x... --chain bsc")
        print("  python rugpull_scanner.py --demo")
