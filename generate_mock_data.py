#!/usr/bin/env python3
"""
Generate Mock Data for FunASR Privacy Audit
生成用于隐私审计的模拟数据
"""

import os
import tempfile
import time
import json
from mock_funasr_server import generate_mock_logs, generate_mock_temp_files

def generate_all_mock_data():
    """生成所有模拟数据"""
    print("=" * 60)
    print("Generating Mock Data for Privacy Audit")
    print("生成用于隐私审计的模拟数据")
    print("=" * 60)
    
    print("\n1. Generating log files in /var/log/funasr/")
    generate_mock_logs()
    print("   ✓ Log files generated")
    
    print("\n2. Generating temporary files")
    generate_mock_temp_files()
    print("   ✓ Temporary files generated")
    
    print("\n" + "=" * 60)
    print("Mock Data Generation Complete")
    print("模拟数据生成完成")
    print("=" * 60)
    
    print("\nGenerated files:")
    print("  Logs:")
    if os.path.exists("/var/log/funasr/"):
        for filename in os.listdir("/var/log/funasr/"):
            filepath = os.path.join("/var/log/funasr/", filename)
            if os.path.isfile(filepath):
                print(f"    - {filepath}")
                
    print("\n  Temp Files:")
    tmp_dir = tempfile.gettempdir()
    temp_files = [
        "asr_result_12345.txt",
        "hotword_cache.json",
        "asr_debug_67890.log"
    ]
    for filename in temp_files:
        filepath = os.path.join(tmp_dir, filename)
        if os.path.exists(filepath):
            print(f"    - {filepath}")
            
    print("\n" + "=" * 60)
    print("Next Steps:")
    print("1. Run privacy audit: python3 privacy_audit.py")
    print("2. Review audit_report.txt for findings")
    print("=" * 60)

if __name__ == "__main__":
    generate_all_mock_data()
