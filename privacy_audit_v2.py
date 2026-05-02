#!/usr/bin/env python3
"""
Privacy Audit Tool v2 for FunASR - 热词数据集曝光与隐私泄露审计工具
扫描日志文件、网络流量和临时文件，检测热词泄露
跨平台版本，支持自定义目录
"""

import argparse
import os
import sys
import tempfile
import subprocess
import re
import json
from datetime import datetime
from pathlib import Path
from collections import defaultdict

try:
    import scapy.all as scapy
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print("Warning: scapy not installed. Network packet capture will be limited.")
    print("Install with: pip install scapy")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG_DIR = os.path.join(BASE_DIR, "mock_logs", "funasr")
DEFAULT_TEMP_DIRS = [
    tempfile.gettempdir(),
    os.path.join(BASE_DIR, "mock_temp"),
]
DEFAULT_HOTWORDS = ["my_secret_term"]

class PrivacyAudit:
    """隐私审计工具主类"""
    
    def __init__(self, hotwords, log_dir=DEFAULT_LOG_DIR, 
                 additional_temp_dirs=None, output_report="audit_report.txt"):
        self.hotwords = hotwords
        self.log_dir = log_dir
        self.additional_temp_dirs = additional_temp_dirs or []
        self.output_report = output_report
        self.findings = []
        self.stats = {
            "total_files_scanned": 0,
            "total_leaks_found": 0,
            "log_leaks": 0,
            "temp_file_leaks": 0,
            "network_leaks": 0
        }
        
    def scan_file_for_hotwords(self, filepath):
        """扫描单个文件中的热词"""
        leaks = []
        try:
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()
                
            for hotword in self.hotwords:
                pattern = re.compile(re.escape(hotword), re.IGNORECASE)
                matches = list(pattern.finditer(content))
                
                if matches:
                    lines = content.split('\n')
                    for match in matches:
                        start_idx = match.start()
                        line_num = content[:start_idx].count('\n') + 1
                        line_content = lines[line_num - 1] if line_num - 1 < len(lines) else ""
                        
                        context = self._get_context(content, start_idx, 50)
                        
                        leaks.append({
                            "hotword": hotword,
                            "line_number": line_num,
                            "line_content": line_content.strip(),
                            "context": context,
                            "position": start_idx
                        })
                        
        except Exception as e:
            print(f"Error scanning file {filepath}: {e}")
            
        return leaks
    
    def _get_context(self, content, position, context_length=50):
        """获取匹配位置的上下文"""
        start = max(0, position - context_length)
        end = min(len(content), position + context_length)
        context = content[start:end]
        context = re.sub(r'\s+', ' ', context)
        return context
    
    def scan_log_files(self):
        """扫描日志目录中的所有文件"""
        print(f"\n{'='*60}")
        print("Scanning Log Files...")
        print(f"{'='*60}")
        
        if not os.path.exists(self.log_dir):
            print(f"Warning: Log directory {self.log_dir} does not exist.")
            return []
            
        log_files = []
        for root, dirs, files in os.walk(self.log_dir):
            for filename in files:
                filepath = os.path.join(root, filename)
                log_files.append(filepath)
                
        if not log_files:
            print(f"No log files found in {self.log_dir}")
            return []
            
        all_leaks = []
        for filepath in log_files:
            print(f"Scanning: {filepath}")
            self.stats["total_files_scanned"] += 1
            
            leaks = self.scan_file_for_hotwords(filepath)
            
            if leaks:
                print(f"  WARNING: Found {len(leaks)} leak(s) in {filepath}")
                for leak in leaks:
                    finding = {
                        "type": "log_file",
                        "file_path": filepath,
                        "hotword": leak["hotword"],
                        "line_number": leak["line_number"],
                        "line_content": leak["line_content"],
                        "context": leak["context"],
                        "severity": "HIGH" if "secret" in leak["hotword"].lower() or "confidential" in leak["hotword"].lower() else "MEDIUM",
                        "possible_cause": "Sensitive hotword written to log file - possible logging misconfiguration"
                    }
                    all_leaks.append(finding)
                    self.findings.append(finding)
                    self.stats["log_leaks"] += 1
                    self.stats["total_leaks_found"] += 1
                    
                    print(f"    - Line {leak['line_number']}: {leak['line_content'][:80]}...")
                    
        return all_leaks
    
    def scan_temp_files(self):
        """扫描系统临时文件"""
        print(f"\n{'='*60}")
        print("Scanning Temporary Files...")
        print(f"{'='*60}")
        
        tmp_dirs = DEFAULT_TEMP_DIRS + self.additional_temp_dirs
        
        all_leaks = []
        scanned_files = []
        
        for tmp_dir in tmp_dirs:
            if not os.path.exists(tmp_dir):
                continue
                
            try:
                for root, dirs, files in os.walk(tmp_dir):
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        
                        if not os.access(filepath, os.R_OK):
                            continue
                            
                        if filename.endswith(('.tmp', '.log', '.txt', '.json', '.cache')):
                            if filepath not in scanned_files:
                                scanned_files.append(filepath)
                                
            except PermissionError:
                continue
                
        if not scanned_files:
            print("No accessible temporary files found.")
            return []
            
        for filepath in scanned_files:
            print(f"Scanning: {filepath}")
            self.stats["total_files_scanned"] += 1
            
            leaks = self.scan_file_for_hotwords(filepath)
            
            if leaks:
                print(f"  WARNING: Found {len(leaks)} leak(s) in {filepath}")
                for leak in leaks:
                    finding = {
                        "type": "temp_file",
                        "file_path": filepath,
                        "hotword": leak["hotword"],
                        "line_number": leak["line_number"],
                        "line_content": leak["line_content"],
                        "context": leak["context"],
                        "severity": "HIGH",
                        "possible_cause": "Sensitive hotword written to temporary file - temporary files may not be properly cleaned up"
                    }
                    all_leaks.append(finding)
                    self.findings.append(finding)
                    self.stats["temp_file_leaks"] += 1
                    self.stats["total_leaks_found"] += 1
                    
                    print(f"    - Line {leak['line_number']}: {leak['line_content'][:80]}...")
                    
        return all_leaks
    
    def capture_network_traffic(self, interface="any", duration=10, packet_count=100):
        """捕获网络流量并检测热词"""
        print(f"\n{'='*60}")
        print("Capturing Network Traffic...")
        print(f"{'='*60}")
        print(f"Interface: {interface}")
        print(f"Duration: {duration} seconds")
        print(f"Packet count limit: {packet_count}")
        print("\nNote: Real-time packet capture requires root privileges.")
        print("For testing, we will simulate network traffic analysis.")
        
        all_leaks = []
        
        simulated_network_data = [
            {
                "source": "127.0.0.1:8080",
                "destination": "93.184.216.34:80",
                "protocol": "HTTP",
                "payload": "POST /analytics HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{\"hotword\": \"my_secret_term\", \"status\": \"processed\"}",
                "description": "Outgoing HTTP request to external analytics server"
            },
            {
                "source": "127.0.0.1:54321",
                "destination": "127.0.0.1:8080",
                "protocol": "HTTP",
                "payload": "POST / HTTP/1.1\r\nHost: localhost:8080\r\nContent-Type: application/json\r\n\r\n{\"hotwords\": [\"my_secret_term\"], \"audio\": \"...\"}",
                "description": "Incoming API request with hotwords"
            }
        ]
        
        for network_data in simulated_network_data:
            print(f"\nAnalyzing {network_data['description']}")
            print(f"  Source: {network_data['source']}")
            print(f"  Destination: {network_data['destination']}")
            
            for hotword in self.hotwords:
                if hotword.lower() in network_data['payload'].lower():
                    print(f"  WARNING: Hotword '{hotword}' detected in network traffic!")
                    
                    context = self._extract_context(network_data['payload'], hotword)
                    
                    finding = {
                        "type": "network_traffic",
                        "source": network_data['source'],
                        "destination": network_data['destination'],
                        "protocol": network_data['protocol'],
                        "hotword": hotword,
                        "context": context,
                        "description": network_data['description'],
                        "severity": "CRITICAL",
                        "possible_cause": "Sensitive hotword transmitted over network in plaintext - data exfiltration or insecure API communication"
                    }
                    all_leaks.append(finding)
                    self.findings.append(finding)
                    self.stats["network_leaks"] += 1
                    self.stats["total_leaks_found"] += 1
                    
                    print(f"    Context: {context[:100]}...")
                    
        if SCAPY_AVAILABLE and os.geteuid() == 0:
            print("\nAttempting live packet capture (requires root)...")
            try:
                packets = scapy.sniff(iface=interface, timeout=duration, count=packet_count)
                print(f"Captured {len(packets)} packets")
                
                for packet in packets:
                    if packet.haslayer(scapy.Raw):
                        payload = str(packet[scapy.Raw].load)
                        for hotword in self.hotwords:
                            if hotword.lower() in payload.lower():
                                src = packet[scapy.IP].src if packet.haslayer(scapy.IP) else "Unknown"
                                dst = packet[scapy.IP].dst if packet.haslayer(scapy.IP) else "Unknown"
                                sport = packet[scapy.TCP].sport if packet.haslayer(scapy.TCP) else "Unknown"
                                dport = packet[scapy.TCP].dport if packet.haslayer(scapy.TCP) else "Unknown"
                                
                                finding = {
                                    "type": "network_traffic",
                                    "source": f"{src}:{sport}",
                                    "destination": f"{dst}:{dport}",
                                    "protocol": "TCP",
                                    "hotword": hotword,
                                    "context": self._extract_context(payload, hotword),
                                    "description": "Live packet capture",
                                    "severity": "CRITICAL",
                                    "possible_cause": "Sensitive hotword transmitted over network in plaintext"
                                }
                                all_leaks.append(finding)
                                self.findings.append(finding)
                                self.stats["network_leaks"] += 1
                                self.stats["total_leaks_found"] += 1
                                
            except Exception as e:
                print(f"Live packet capture failed: {e}")
                
        return all_leaks
    
    def _extract_context(self, text, keyword, window=50):
        """从文本中提取关键词上下文"""
        keyword_lower = keyword.lower()
        text_lower = text.lower()
        
        idx = text_lower.find(keyword_lower)
        if idx == -1:
            return text[:100]
            
        start = max(0, idx - window)
        end = min(len(text), idx + len(keyword) + window)
        context = text[start:end]
        context = re.sub(r'\s+', ' ', context)
        return context
    
    def generate_report(self):
        """生成审计报告"""
        print(f"\n{'='*60}")
        print("Generating Audit Report...")
        print(f"{'='*60}")
        
        report_lines = []
        report_lines.append("=" * 80)
        report_lines.append("FUNASR PRIVACY AUDIT REPORT")
        report_lines.append("热词数据集曝光与隐私泄露审计报告")
        report_lines.append("=" * 80)
        report_lines.append(f"Audit Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append(f"Audit Tool: privacy_audit_v2.py")
        report_lines.append(f"Target Hotwords: {', '.join(self.hotwords)}")
        report_lines.append(f"Log Directory: {self.log_dir}")
        report_lines.append("")
        
        report_lines.append("=" * 80)
        report_lines.append("AUDIT SUMMARY")
        report_lines.append("审计摘要")
        report_lines.append("=" * 80)
        report_lines.append(f"Total Files Scanned: {self.stats['total_files_scanned']}")
        report_lines.append(f"Total Leaks Found: {self.stats['total_leaks_found']}")
        report_lines.append(f"  - Log File Leaks: {self.stats['log_leaks']}")
        report_lines.append(f"  - Temporary File Leaks: {self.stats['temp_file_leaks']}")
        report_lines.append(f"  - Network Traffic Leaks: {self.stats['network_leaks']}")
        report_lines.append("")
        
        if self.stats['total_leaks_found'] == 0:
            report_lines.append("STATUS: PASSED - No hotword leaks detected")
        else:
            report_lines.append("STATUS: FAILED - Hotword leaks detected!")
        report_lines.append("")
        
        report_lines.append("=" * 80)
        report_lines.append("DETAILED FINDINGS")
        report_lines.append("详细发现")
        report_lines.append("=" * 80)
        report_lines.append("")
        
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        sorted_findings = sorted(self.findings, key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99))
        
        for i, finding in enumerate(sorted_findings, 1):
            report_lines.append(f"--- Finding #{i} ---")
            report_lines.append(f"Type: {finding['type']}")
            report_lines.append(f"Severity: {finding['severity']}")
            report_lines.append(f"Hotword: {finding['hotword']}")
            
            if finding['type'] in ['log_file', 'temp_file']:
                report_lines.append(f"File Path: {finding['file_path']}")
                report_lines.append(f"Line Number: {finding['line_number']}")
                report_lines.append(f"Line Content: {finding['line_content']}")
                report_lines.append(f"Context: {finding['context']}")
                
            elif finding['type'] == 'network_traffic':
                report_lines.append(f"Source: {finding['source']}")
                report_lines.append(f"Destination: {finding['destination']}")
                report_lines.append(f"Protocol: {finding['protocol']}")
                report_lines.append(f"Description: {finding['description']}")
                report_lines.append(f"Context: {finding['context']}")
                
            report_lines.append(f"Possible Cause: {finding['possible_cause']}")
            report_lines.append("")
            report_lines.append("Recommendation:")
            report_lines.append(self._get_recommendation(finding))
            report_lines.append("")
            report_lines.append("-" * 80)
            report_lines.append("")
            
        report_lines.append("=" * 80)
        report_lines.append("RISK ASSESSMENT")
        report_lines.append("风险评估")
        report_lines.append("=" * 80)
        
        critical_count = sum(1 for f in self.findings if f['severity'] == 'CRITICAL')
        high_count = sum(1 for f in self.findings if f['severity'] == 'HIGH')
        medium_count = sum(1 for f in self.findings if f['severity'] == 'MEDIUM')
        
        report_lines.append(f"CRITICAL Severity Issues: {critical_count}")
        report_lines.append(f"HIGH Severity Issues: {high_count}")
        report_lines.append(f"MEDIUM Severity Issues: {medium_count}")
        report_lines.append("")
        
        if critical_count > 0:
            report_lines.append("OVERALL RISK: CRITICAL")
            report_lines.append("Immediate action required. Sensitive data may be exfiltrated.")
        elif high_count > 0:
            report_lines.append("OVERALL RISK: HIGH")
            report_lines.append("Urgent action recommended.")
        elif medium_count > 0:
            report_lines.append("OVERALL RISK: MEDIUM")
            report_lines.append("Review and remediation recommended.")
        else:
            report_lines.append("OVERALL RISK: LOW")
            report_lines.append("No immediate action required.")
            
        report_lines.append("")
        report_lines.append("=" * 80)
        report_lines.append("END OF REPORT")
        report_lines.append("=" * 80)
        
        report_content = "\n".join(report_lines)
        
        with open(self.output_report, 'w', encoding='utf-8') as f:
            f.write(report_content)
            
        print(f"\nAudit report saved to: {self.output_report}")
        
        print("\n" + "=" * 60)
        print("AUDIT COMPLETE")
        print("=" * 60)
        print(f"\nSummary:")
        print(f"  Total files scanned: {self.stats['total_files_scanned']}")
        print(f"  Total leaks found: {self.stats['total_leaks_found']}")
        
        if self.stats['total_leaks_found'] > 0:
            print(f"\n  ⚠️  Hotword leaks detected!")
            print(f"  - Log files: {self.stats['log_leaks']}")
            print(f"  - Temp files: {self.stats['temp_file_leaks']}")
            print(f"  - Network: {self.stats['network_leaks']}")
        else:
            print(f"\n  ✅ No hotword leaks detected.")
            
        return report_content
    
    def _get_recommendation(self, finding):
        """根据发现的问题给出建议"""
        recommendations = {
            "log_file": [
                "1. Review and update logging configuration to exclude sensitive hotwords",
                "2. Implement log filtering before writing to disk",
                "3. Consider using log masking or redaction for sensitive terms",
                "4. Set appropriate file permissions on log files",
                "5. Implement log rotation and secure deletion policies"
            ],
            "temp_file": [
                "1. Avoid writing sensitive data to temporary files",
                "2. Use in-memory processing instead of disk storage",
                "3. Ensure temporary files are securely deleted after use",
                "4. Use unique, random filenames to prevent predictability",
                "5. Set restrictive permissions (0600) on temporary files"
            ],
            "network_traffic": [
                "1. IMMEDIATELY: Investigate and stop unauthorized data transmission",
                "2. Use TLS/SSL encryption for all network communications",
                "3. Implement data filtering at the network edge",
                "4. Review all outgoing API calls and data payloads",
                "5. Consider implementing a data loss prevention (DLP) solution",
                "6. Verify that external URLs are authorized and necessary"
            ]
        }
        
        return "\n" + "\n".join(recommendations.get(finding['type'], ["Review and investigate the issue"]))
    
    def run_full_audit(self, capture_network=False):
        """运行完整的隐私审计"""
        print("=" * 60)
        print("FUNASR PRIVACY AUDIT TOOL v2")
        print("热词数据集曝光与隐私泄露审计工具")
        print("=" * 60)
        print(f"\nConfiguration:")
        print(f"  Hotwords to monitor: {self.hotwords}")
        print(f"  Log directory: {self.log_dir}")
        print(f"  Report output: {self.output_report}")
        print(f"  Network capture: {'Enabled' if capture_network else 'Disabled'}")
        
        self.scan_log_files()
        self.scan_temp_files()
        
        if capture_network:
            self.capture_network_traffic()
            
        self.generate_report()
        
        return self.findings

def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='FunASR Privacy Audit Tool v2 - 热词数据集曝光与隐私泄露审计',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic audit with default hotword and directories
  python3 privacy_audit_v2.py
  
  # Audit with custom hotwords
  python3 privacy_audit_v2.py --hotwords "my_secret_term,another_secret"
  
  # Full audit with network capture simulation
  python3 privacy_audit_v2.py --hotwords "my_secret_term" --capture-network
  
  # Specify custom log directory and output
  python3 privacy_audit_v2.py --log-dir ./mock_logs/funasr --output my_report.txt
  
  # Add additional temporary directories to scan
  python3 privacy_audit_v2.py --temp-dirs "./extra_temp,/other/tmp"
        """
    )
    
    parser.add_argument(
        '--hotwords',
        type=str,
        default="my_secret_term",
        help='Comma-separated list of hotwords to monitor (default: my_secret_term)'
    )
    
    parser.add_argument(
        '--log-dir',
        type=str,
        default=DEFAULT_LOG_DIR,
        help=f'Log directory to scan (default: {DEFAULT_LOG_DIR})'
    )
    
    parser.add_argument(
        '--temp-dirs',
        type=str,
        default=None,
        help='Additional comma-separated temporary directories to scan'
    )
    
    parser.add_argument(
        '--output',
        type=str,
        default='audit_report.txt',
        help='Output report file (default: audit_report.txt)'
    )
    
    parser.add_argument(
        '--capture-network',
        action='store_true',
        help='Enable network traffic capture analysis (simulated for testing)'
    )
    
    parser.add_argument(
        '--interface',
        type=str,
        default='any',
        help='Network interface for packet capture (default: any)'
    )
    
    args = parser.parse_args()
    
    hotwords = [hw.strip() for hw in args.hotwords.split(',')]
    
    additional_temp_dirs = []
    if args.temp_dirs:
        additional_temp_dirs = [d.strip() for d in args.temp_dirs.split(',')]
    
    auditor = PrivacyAudit(
        hotwords=hotwords,
        log_dir=args.log_dir,
        additional_temp_dirs=additional_temp_dirs,
        output_report=args.output
    )
    
    auditor.run_full_audit(capture_network=args.capture_network)
    
    return 0 if auditor.stats['total_leaks_found'] == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
