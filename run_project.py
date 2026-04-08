#!/usr/bin/env python3
"""
Project Runner - MTD Honeynet System
Handles environment setup and execution workarounds for Windows + Python 3.14
"""

import sys
import os
import subprocess
from pathlib import Path

PROJECT_DIR = Path(__file__).parent
PYTHON_EXE = sys.executable

def print_header(title):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}\n")

def check_dependencies():
    """Check if required packages are installed"""
    print_header("CHECKING DEPENDENCIES")
    
    required = {
        'scapy': 'Scapy',
        'google.generativeai': 'Gemini AI (optional)',
    }
    
    optional = {
        'ryu': 'Ryu OpenFlow',
        'mininet': 'Mininet',
    }
    
    missing_required = []
    missing_optional = []
    
    for module, name in required.items():
        try:
            __import__(module)
            print(f"[OK] {name}")
        except ImportError:
            print(f"[FAIL] {name} - MISSING")
            missing_required.append(module)
    
    for module, name in optional.items():
        try:
            __import__(module)
            print(f"[OK] {name}")
        except ImportError:
            print(f"[WARN] {name} - Not installed (optional)")
            missing_optional.append(module)
    
    return missing_required, missing_optional

def print_setup_instructions():
    """Print setup instructions for different platforms"""
    print_header("SETUP INSTRUCTIONS")
    
    print("[SETUP] WINDOWS SETUP STEPS:")
    print("\n1. For Ryu + Mininet, you need WSL2 Ubuntu:")
    print("   • Install WSL2: https://docs.microsoft.com/en-us/windows/wsl/install")
    print("   • sudo apt update && sudo apt install -y mininet openvswitch-switch")
    print("   • pip install ryu google-generativeai")
    print("\n2. Run Ryu controller in WSL2:")
    print("   • cd /path/to/project")
    print("   • ryu-manager ryu_controller.py")
    print("\n3. Run Mininet in another WSL2 terminal:")
    print("   • sudo python3 mininet_topo.py")
    print("\n" + "="*60)
    print("[NOTE] QUICK WINDOWS TESTING (without Mininet):")
    print("   • Run: python run_standalone_tests.py")
    print("="*60 + "\n")

def run_syntax_check():
    """Verify Python files have valid syntax"""
    print_header("SYNTAX CHECK")
    
    files_to_check = [
        'ryu_controller.py',
        'mininet_topo.py',
    ]
    
    for filename in files_to_check:
        filepath = PROJECT_DIR / filename
        if filepath.exists():
            try:
                compile(filepath.read_text(encoding='utf-8', errors='ignore'), filename, 'exec')
                print(f"[OK] {filename}")
            except SyntaxError as e:
                print(f"[FAIL] {filename}: {e}")
        else:
            print(f"[WARN] {filename} not found")

def print_environment_info():
    """Print environment information"""
    print_header("ENVIRONMENT INFO")
    
    print(f"Python Version: {sys.version}")
    print(f"Python Executable: {sys.executable}")
    print(f"Project Dir: {PROJECT_DIR}")
    print(f"Platform: {sys.platform}")
    print(f"Python Version Info: {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")

def main():
    print("\n" + "="*60)
    print("=  MTD HONEYNET SYSTEM - Project Runner")
    print("="*60)
    
    print_environment_info()
    
    missing_req, missing_opt = check_dependencies()
    
    run_syntax_check()
    
    print_setup_instructions()
    
    if missing_req:
        print(f"[WARN] Required packages missing: {', '.join(missing_req)}")
        print("   Run: pip install scapy google-generativeai")
    
    print("\n[INFO] NEXT STEPS:")
    print("   1. For full system: Set up WSL2 Ubuntu and follow instructions above")
    print("   2. For testing logic: Run 'python run_standalone_tests.py'")
    print("   3. For Mininet topology: Run on Linux/WSL2 with: sudo python3 mininet_topo.py")
    print("\n" + "="*60 + "\n")

if __name__ == '__main__':
    main()
