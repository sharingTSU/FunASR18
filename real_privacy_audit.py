#!/usr/bin/env python3
"""
Real Privacy Audit Tool - 真正的隐私审计工具
独立运行，使用 scapy 抓取真实网络包，扫描文件系统上的实际日志/临时文件
"""

import argparse
import os
import sys
import time
import re
import json
import signal
import threading
import subprocess
from datetime import datetime
from pathlib import Path
from collections import defaultdict

try:
    from scapy.all import sniff, IP, TCP, UDP, Raw, conf
    from scapy.layers.http import HTTPRequest, HTTPResponse
    SCAPY_AVAILABLE = True
    print("✓ scapy is available for packet capture")
except ImportError:
    SCAPY_AVAILABLE = False
    print("✗ scapy is NOT installed. Network packet capture will be disabled.")
    print("  Install with: pip install scapy")
    print("  Or: pip3 install scapy")

LOG_DIR = "/var/log/funasr/"
DEFAULT_HOTWORDS = ["my_secret_term"]

class PacketCaptureThread(threading.Thread):
    """网络包捕获线程"""
    
    def __init__(self, hotwords, interface="any", duration=60, packet_count=0):
        super().__init__(daemon=True)
        self.hotwords = hotwords
        self.interface = interface
        self.duration = duration
        self.packet_count = packet_count
        self.captured_packets = []
        self.network_leaks = []
        self.stop_event = threading.Event()
        self.packet_count_total = 0
        
    def run(self):
        print(f"\n{'='*60}")
        print("NETWORK PACKET CAPTURE")
        print("网络包捕获")
        print(f"{'='*60}")
        print(f"Interface: {self.interface}")
        print(f"Duration: {self.duration} seconds")
        print(f"Hotwords to detect: {self.hotwords}")
        print(f"\nCapturing packets... (Press Ctrl+C to stop early)")
        print("-" * 60)
        
        if not SCAPY_AVAILABLE:
            print("\n✗ Error: scapy is not installed. Cannot capture network packets.")
            print("  Please install scapy: pip install scapy")
            return
        
        if os.geteuid() != 0:
            print("\n⚠️  Warning: Not running as root.")
            print("  Packet capture may not work properly without root privileges.")
            print("  Try: sudo python3 real_privacy_audit.py --capture-network")
            print("\nContinuing with limited capabilities...\n")
        
        try:
            def packet_handler(packet):
                self.packet_count_total += 1
                
                if self.stop_event.is_set():
                    return
                
                if self.packet_count_total % 100 == 0:
                    print(f"  Packets captured: {self.packet_count_total}", end='\r')
                
                self.analyze_packet(packet)
            
            start_time = time.time()
            
            sniff(
                iface=self.interface if self.interface != "any" else conf.iface,
                prn=packet_handler,
                timeout=self.duration,
                count=self.packet_count if self.packet_count > 0 else 0,
                stop_filter=lambda x: self.stop_event.is_set()
            )
            
            elapsed = time.time() - start_time
            print(f"\n\n✓ Packet capture complete.")
            print(f"  Total packets captured: {self.packet_count_total}")
            print(f"  Elapsed time: {elapsed:.2f} seconds")
            print(f"  Network leaks detected: {len(self.network_leaks)}")
            
        except KeyboardInterrupt:
            print("\n\n⚠️  Packet capture stopped by user.")
        except Exception as e:
            print(f"\n✗ Error during packet capture: {e}")
            import traceback
            traceback.print_exc()
    
    def analyze_packet(self, packet):
        """分析网络包"""
        try:
            if not packet.haslayer(Raw):
                return
            
            payload = str(packet[Raw].load)
            payload_lower = payload.lower()
            
            for hotword in self.hotwords:
                hotword_lower = hotword.lower()
                
                if hotword_lower in payload_lower:
                    src_ip = packet[IP].src if packet.haslayer(IP) else "Unknown"
                    dst_ip = packet[IP].dst if packet.haslayer(IP) else "Unknown"
                    src_port = packet[TCP].sport if packet.haslayer(TCP) else (packet[UDP].sport if packet.haslayer(UDP) else "Unknown")
                    dst_port = packet[TCP].dport if packet.haslayer(TCP) else (packet[UDP].dport if packet.haslayer(UDP) else "Unknown")
                    
                    protocol = "TCP" if packet.haslayer(TCP) else ("UDP" if packet.haslayer(UDP) else "Unknown")
                    
                    is_http = False
                    http_method = None
                    http_host = None
                    http_path = None
                    
                    if packet.haslayer(HTTPRequest):
                        is_http = True
                        http_method = packet[HTTPRequest].Method.decode() if hasattr(packet[HTTPRequest], 'Method') else "Unknown"
                        http_host = packet[HTTPRequest].Host.decode() if hasattr(packet[HTTPRequest], 'Host') else "Unknown"
                        http_path = packet[HTTPRequest].Path.decode() if hasattr(packet[HTTPRequest], 'Path') else "Unknown"
                    elif packet.haslayer(HTTPResponse):
                        is_http = True
                    
                    context = self._extract_context(payload, hotword)
                    
                    leak = {
                        "type": "network_traffic",
                        "timestamp": datetime.now().isoformat(),
                        "source": f"{src_ip}:{src_port}",
                        "destination": f"{dst_ip}:{dst_port}",
                        "protocol": protocol,
                        "is_http": is_http,
                        "http_method": http_method,
                        "http_host": http_host,
                        "http_path": http_path,
                        "hotword": hotword,
                        "context": context,
                        "payload_preview": payload[:200] if len(payload) > 200 else payload,
                        "severity": "CRITICAL"
                    }
                    
                    self.network_leaks.append(leak)
                    self.captured_packets.append(packet)
                    
                    print(f"\n  ⚠️  HOTWORD DETECTED IN NETWORK TRAFFIC!")
                    print(f"     Hotword: {hotword}")
                    print(f"     Source: {src_ip}:{src_port}")
                    print(f"     Destination: {dst_ip}:{dst_port}")
                    print(f"     Protocol: {protocol}")
                    if is_http and http_host:
                        print(f"     HTTP: {http_method} {http_host}{http_path}")
                    print(f"     Context: {context[:100]}...")
                    
        except Exception as e:
            pass
    
    def _extract_context(self, text, keyword, window=80):
        """提取上下文"""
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
    
    def stop(self):
        """停止捕获"""
        self.stop_event.set()

class FileSystemScanner:
    """文件系统扫描器"""
    
    def __init__(self, hotwords, log_dir=LOG_DIR):
        self.hotwords = hotwords
        self.log_dir = log_dir
        self.findings = []
        self.stats = {
            "files_scanned": 0,
            "log_files_scanned": 0,
            "temp_files_scanned": 0,
            "log_leaks": 0,
            "temp_leaks": 0
        }
    
    def scan_file(self, filepath, file_type="unknown"):
        """扫描单个文件"""
        leaks = []
        
        try:
            if not os.path.isfile(filepath):
                return leaks
            
            if not os.access(filepath, os.R_OK):
                return leaks
            
            file_size = os.path.getsize(filepath)
            if file_size > 100 * 1024 * 1024:
                return leaks
            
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
                        
                        start = max(0, start_idx - 60)
                        end = min(len(content), start_idx + 60)
                        context = content[start:end]
                        context = re.sub(r'\s+', ' ', context)
                        
                        leak = {
                            "type": file_type,
                            "file_path": filepath,
                            "hotword": hotword,
                            "line_number": line_num,
                            "line_content": line_content.strip(),
                            "context": context,
                            "file_size": file_size,
                            "modified_time": datetime.fromtimestamp(os.path.getmtime(filepath)).isoformat(),
                            "severity": "HIGH" if file_type == "log_file" else "MEDIUM"
                        }
                        
                        leaks.append(leak)
                        
        except Exception as e:
            pass
        
        return leaks
    
    def scan_log_directory(self):
        """扫描日志目录"""
        print(f"\n{'='*60}")
        print("SCANNING LOG FILES")
        print("扫描日志文件")
        print(f"{'='*60}")
        print(f"Log directory: {self.log_dir}")
        
        if not os.path.exists(self.log_dir):
            print(f"\n⚠️  Log directory does not exist: {self.log_dir}")
            print("  Make sure the mock FunASR service is running.")
            return []
        
        log_files = []
        
        for root, dirs, files in os.walk(self.log_dir):
            for filename in files:
                filepath = os.path.join(root, filename)
                if os.path.isfile(filepath):
                    log_files.append(filepath)
        
        if not log_files:
            print(f"\n⚠️  No log files found in {self.log_dir}")
            return []
        
        print(f"\nFound {len(log_files)} log files:")
        for f in log_files[:10]:
            print(f"  - {f}")
        if len(log_files) > 10:
            print(f"  ... and {len(log_files) - 10} more")
        
        print(f"\nScanning log files for hotwords: {self.hotwords}")
        print("-" * 60)
        
        all_leaks = []
        
        for filepath in log_files:
            self.stats["log_files_scanned"] += 1
            self.stats["files_scanned"] += 1
            
            leaks = self.scan_file(filepath, "log_file")
            
            if leaks:
                print(f"\n  ⚠️  Found {len(leaks)} leak(s) in: {filepath}")
                for leak in leaks:
                    print(f"     Line {leak['line_number']}: {leak['line_content'][:80]}...")
                    all_leaks.append(leak)
                    self.stats["log_leaks"] += 1
                    self.findings.append(leak)
            else:
                print(f"  ✓ Clean: {filepath}")
        
        print(f"\nLog scan complete:")
        print(f"  Files scanned: {self.stats['log_files_scanned']}")
        print(f"  Leaks found: {self.stats['log_leaks']}")
        
        return all_leaks
    
    def scan_temp_directories(self):
        """扫描临时目录"""
        print(f"\n{'='*60}")
        print("SCANNING TEMPORARY FILES")
        print("扫描临时文件")
        print(f"{'='*60}")
        
        temp_dirs = [
            "/tmp",
            "/var/tmp",
            os.environ.get('TMPDIR', '/tmp'),
            os.environ.get('TEMP', '/tmp'),
            os.environ.get('TMP', '/tmp'),
        ]
        
        temp_dirs = list(set(temp_dirs))
        temp_dirs = [d for d in temp_dirs if os.path.exists(d)]
        
        print(f"Temp directories to scan:")
        for d in temp_dirs:
            print(f"  - {d}")
        
        interesting_patterns = [
            r'funasr',
            r'asr',
            r'hotword',
            r'result',
            r'cache',
            r'debug',
            r'transcript',
        ]
        
        interesting_extensions = [
            '.log',
            '.txt',
            '.json',
            '.tmp',
            '.temp',
            '.cache',
            '.asr',
        ]
        
        temp_files = []
        
        for temp_dir in temp_dirs:
            try:
                for root, dirs, files in os.walk(temp_dir, followlinks=False):
                    for filename in files:
                        filepath = os.path.join(root, filename)
                        
                        if not os.path.isfile(filepath):
                            continue
                        
                        name_lower = filename.lower()
                        path_lower = filepath.lower()
                        
                        is_interesting = False
                        
                        for ext in interesting_extensions:
                            if name_lower.endswith(ext):
                                is_interesting = True
                                break
                        
                        if not is_interesting:
                            for pattern in interesting_patterns:
                                if re.search(pattern, path_lower, re.IGNORECASE):
                                    is_interesting = True
                                    break
                        
                        if is_interesting:
                            temp_files.append(filepath)
                            
            except (PermissionError, OSError):
                continue
        
        temp_files = list(set(temp_files))
        
        print(f"\nFound {len(temp_files)} potentially interesting temp files")
        if len(temp_files) > 0:
            print(f"\nScanning temp files for hotwords: {self.hotwords}")
            print("-" * 60)
        
        all_leaks = []
        
        for filepath in temp_files:
            self.stats["temp_files_scanned"] += 1
            self.stats["files_scanned"] += 1
            
            leaks = self.scan_file(filepath, "temp_file")
            
            if leaks:
                print(f"\n  ⚠️  Found {len(leaks)} leak(s) in: {filepath}")
                for leak in leaks:
                    print(f"     Line {leak['line_number']}: {leak['line_content'][:80]}...")
                    all_leaks.append(leak)
                    self.stats["temp_leaks"] += 1
                    self.findings.append(leak)
        
        print(f"\nTemp file scan complete:")
        print(f"  Files scanned: {self.stats['temp_files_scanned']}")
        print(f"  Leaks found: {self.stats['temp_leaks']}")
        
        return all_leaks

class ReportGenerator:
    """审计报告生成器"""
    
    def __init__(self, hotwords, output_file="audit_report.txt"):
        self.hotwords = hotwords
        self.output_file = output_file
    
    def generate(self, file_findings, network_leaks, stats):
        """生成完整报告"""
        print(f"\n{'='*60}")
        print("GENERATING AUDIT REPORT")
        print("生成审计报告")
        print(f"{'='*60}")
        
        report_lines = []
        
        report_lines.append("=" * 80)
        report_lines.append("FUNASR PRIVACY AUDIT REPORT")
        report_lines.append("热词数据集曝光与隐私泄露审计报告")
        report_lines.append("=" * 80)
        report_lines.append(f"Audit Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        report_lines.append(f"Audit Tool: real_privacy_audit.py")
        report_lines.append(f"Target Hotwords: {', '.join(self.hotwords)}")
        report_lines.append("")
        
        report_lines.append("=" * 80)
        report_lines.append("EXECUTIVE SUMMARY")
        report_lines.append("执行摘要")
        report_lines.append("=" * 80)
        
        total_findings = len(file_findings) + len(network_leaks)
        total_files = stats.get('files_scanned', 0)
        log_leaks = sum(1 for f in file_findings if f.get('type') == 'log_file')
        temp_leaks = sum(1 for f in file_findings if f.get('type') == 'temp_file')
        net_leaks = len(network_leaks)
        
        report_lines.append(f"Total Files Scanned: {total_files}")
        report_lines.append(f"Total Leaks Found: {total_findings}")
        report_lines.append(f"  - Log File Leaks: {log_leaks}")
        report_lines.append(f"  - Temporary File Leaks: {temp_leaks}")
        report_lines.append(f"  - Network Traffic Leaks: {net_leaks}")
        report_lines.append("")
        
        if total_findings == 0:
            report_lines.append("STATUS: PASSED - No hotword leaks detected")
            report_lines.append("状态：通过 - 未检测到热词泄露")
        else:
            report_lines.append("STATUS: FAILED - Hotword leaks detected!")
            report_lines.append("状态：失败 - 检测到热词泄露！")
        report_lines.append("")
        
        if network_leaks:
            report_lines.append("=" * 80)
            report_lines.append("CRITICAL FINDINGS: NETWORK TRAFFIC")
            report_lines.append("严重发现：网络流量")
            report_lines.append("=" * 80)
            report_lines.append("")
            
            for i, leak in enumerate(network_leaks, 1):
                report_lines.append(f"--- Network Leak #{i} ---")
                report_lines.append(f"Timestamp: {leak.get('timestamp', 'N/A')}")
                report_lines.append(f"Hotword: {leak.get('hotword', 'N/A')}")
                report_lines.append(f"Source: {leak.get('source', 'N/A')}")
                report_lines.append(f"Destination: {leak.get('destination', 'N/A')}")
                report_lines.append(f"Protocol: {leak.get('protocol', 'N/A')}")
                
                if leak.get('is_http'):
                    report_lines.append(f"HTTP Details:")
                    if leak.get('http_method'):
                        report_lines.append(f"  Method: {leak.get('http_method')}")
                    if leak.get('http_host'):
                        report_lines.append(f"  Host: {leak.get('http_host')}")
                    if leak.get('http_path'):
                        report_lines.append(f"  Path: {leak.get('http_path')}")
                
                report_lines.append(f"Context: {leak.get('context', 'N/A')}")
                report_lines.append(f"Severity: CRITICAL")
                report_lines.append("")
                report_lines.append("Risk Assessment:")
                report_lines.append("  This is a CRITICAL security issue. Sensitive hotwords are being")
                report_lines.append("  transmitted over the network in plaintext. This could lead to:")
                report_lines.append("  - Data exfiltration")
                report_lines.append("  - Privacy violations")
                report_lines.append("  - Compliance issues")
                report_lines.append("")
                report_lines.append("Immediate Recommendations:")
                report_lines.append("  1. INVESTIGATE: Identify why hotwords are being sent externally")
                report_lines.append("  2. BLOCK: Stop unauthorized data transmission immediately")
                report_lines.append("  3. ENCRYPT: Use TLS/SSL for all network communications")
                report_lines.append("  4. AUDIT: Review all outgoing API calls and data payloads")
                report_lines.append("")
                report_lines.append("-" * 80)
                report_lines.append("")
        
        if file_findings:
            report_lines.append("=" * 80)
            report_lines.append("FINDINGS: FILE SYSTEM")
            report_lines.append("发现：文件系统")
            report_lines.append("=" * 80)
            report_lines.append("")
            
            severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            sorted_findings = sorted(file_findings, key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99))
            
            for i, finding in enumerate(sorted_findings, 1):
                report_lines.append(f"--- Finding #{i} ---")
                report_lines.append(f"Type: {finding.get('type', 'N/A')}")
                report_lines.append(f"Severity: {finding.get('severity', 'N/A')}")
                report_lines.append(f"Hotword: {finding.get('hotword', 'N/A')}")
                report_lines.append(f"File Path: {finding.get('file_path', 'N/A')}")
                report_lines.append(f"Line Number: {finding.get('line_number', 'N/A')}")
                report_lines.append(f"Line Content: {finding.get('line_content', 'N/A')}")
                report_lines.append(f"Context: {finding.get('context', 'N/A')}")
                report_lines.append(f"Modified: {finding.get('modified_time', 'N/A')}")
                report_lines.append("")
                
                if finding.get('type') == 'log_file':
                    report_lines.append("Possible Cause:")
                    report_lines.append("  Sensitive hotwords are being written to log files.")
                    report_lines.append("  This may be due to:")
                    report_lines.append("  - Debug logging enabled in production")
                    report_lines.append("  - Lack of log filtering for sensitive data")
                    report_lines.append("  - Inadequate log masking/redaction")
                    report_lines.append("")
                    report_lines.append("Recommendations:")
                    report_lines.append("  1. Review and update logging configuration")
                    report_lines.append("  2. Implement log filtering before writing to disk")
                    report_lines.append("  3. Use log masking or redaction for sensitive terms")
                    report_lines.append("  4. Set restrictive file permissions on log files")
                    report_lines.append("  5. Implement secure log rotation and deletion")
                
                elif finding.get('type') == 'temp_file':
                    report_lines.append("Possible Cause:")
                    report_lines.append("  Sensitive hotwords are being written to temporary files.")
                    report_lines.append("  This may be due to:")
                    report_lines.append("  - Intermediate processing results written to disk")
                    report_lines.append("  - Cache files not properly cleaned up")
                    report_lines.append("  - Debug/audit files left behind")
                    report_lines.append("")
                    report_lines.append("Recommendations:")
                    report_lines.append("  1. Avoid writing sensitive data to temporary files")
                    report_lines.append("  2. Use in-memory processing instead of disk storage")
                    report_lines.append("  3. Ensure secure deletion of temporary files after use")
                    report_lines.append("  4. Use encrypted temporary storage if needed")
                    report_lines.append("  5. Set restrictive permissions (0600) on temp files")
                
                report_lines.append("")
                report_lines.append("-" * 80)
                report_lines.append("")
        
        report_lines.append("=" * 80)
        report_lines.append("RISK ASSESSMENT")
        report_lines.append("风险评估")
        report_lines.append("=" * 80)
        
        critical_count = len(network_leaks)
        high_count = sum(1 for f in file_findings if f.get('severity') == 'HIGH')
        medium_count = sum(1 for f in file_findings if f.get('severity') == 'MEDIUM')
        
        report_lines.append(f"CRITICAL Severity Issues: {critical_count}")
        report_lines.append(f"HIGH Severity Issues: {high_count}")
        report_lines.append(f"MEDIUM Severity Issues: {medium_count}")
        report_lines.append("")
        
        if critical_count > 0:
            report_lines.append("OVERALL RISK: CRITICAL")
            report_lines.append("整体风险：严重")
            report_lines.append("Immediate action required. Sensitive data is being exfiltrated.")
            report_lines.append("需要立即采取行动。敏感数据正在外泄。")
        elif high_count > 0:
            report_lines.append("OVERALL RISK: HIGH")
            report_lines.append("整体风险：高")
            report_lines.append("Urgent action recommended.")
            report_lines.append("建议立即采取行动。")
        elif medium_count > 0:
            report_lines.append("OVERALL RISK: MEDIUM")
            report_lines.append("整体风险：中")
            report_lines.append("Review and remediation recommended.")
            report_lines.append("建议审查和修复。")
        else:
            report_lines.append("OVERALL RISK: LOW")
            report_lines.append("整体风险：低")
            report_lines.append("No immediate action required.")
            report_lines.append("无需立即采取行动。")
        
        report_lines.append("")
        report_lines.append("=" * 80)
        report_lines.append("END OF REPORT")
        report_lines.append("报告结束")
        report_lines.append("=" * 80)
        
        report_content = "\n".join(report_lines)
        
        with open(self.output_file, 'w', encoding='utf-8') as f:
            f.write(report_content)
        
        print(f"\n✓ Audit report saved to: {self.output_file}")
        
        return report_content

def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='Real Privacy Audit Tool - 真正的隐私审计工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
IMPORTANT: For network packet capture, you need to:
1. Install scapy: pip install scapy
2. Run as root: sudo python3 real_privacy_audit.py --capture-network

Examples:
  # Basic file system scan
  python3 real_privacy_audit.py --hotwords "my_secret_term"
  
  # Full audit with network capture (requires root)
  sudo python3 real_privacy_audit.py --hotwords "my_secret_term" --capture-network --duration 60
  
  # Specify interface and longer capture
  sudo python3 real_privacy_audit.py --hotwords "my_secret_term,internal_project" --capture-network --interface eth0 --duration 120
  
  # Custom log directory
  python3 real_privacy_audit.py --hotwords "my_secret_term" --log-dir ./custom_logs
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
        default=LOG_DIR,
        help=f'Log directory to scan (default: {LOG_DIR})'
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
        help='Enable real network packet capture (requires scapy and root)'
    )
    
    parser.add_argument(
        '--interface',
        type=str,
        default='any',
        help='Network interface for packet capture (default: any)'
    )
    
    parser.add_argument(
        '--duration',
        type=int,
        default=30,
        help='Packet capture duration in seconds (default: 30)'
    )
    
    parser.add_argument(
        '--packet-count',
        type=int,
        default=0,
        help='Maximum number of packets to capture (0 = unlimited, default: 0)'
    )
    
    parser.add_argument(
        '--no-filescan',
        action='store_true',
        help='Skip file system scan (only capture network packets)'
    )
    
    args = parser.parse_args()
    
    hotwords = [hw.strip() for hw in args.hotwords.split(',')]
    
    print("=" * 70)
    print("REAL FUNASR PRIVACY AUDIT TOOL")
    print("真正的 FunASR 隐私审计工具")
    print("=" * 70)
    print(f"\nConfiguration:")
    print(f"  Hotwords: {hotwords}")
    print(f"  Log directory: {args.log_dir}")
    print(f"  Output report: {args.output}")
    print(f"  Network capture: {'Enabled' if args.capture_network else 'Disabled'}")
    if args.capture_network:
        print(f"    Interface: {args.interface}")
        print(f"    Duration: {args.duration} seconds")
        if args.packet_count > 0:
            print(f"    Packet limit: {args.packet_count}")
    
    file_findings = []
    network_leaks = []
    stats = {}
    
    if not args.no_filescan:
        scanner = FileSystemScanner(hotwords, args.log_dir)
        
        scanner.scan_log_directory()
        scanner.scan_temp_directories()
        
        file_findings = scanner.findings
        stats = scanner.stats
    
    if args.capture_network:
        capture_thread = PacketCaptureThread(
            hotwords=hotwords,
            interface=args.interface,
            duration=args.duration,
            packet_count=args.packet_count
        )
        
        capture_thread.start()
        
        try:
            capture_thread.join()
            network_leaks = capture_thread.network_leaks
        except KeyboardInterrupt:
            print("\n\n⚠️  Stopping packet capture...")
            capture_thread.stop()
            capture_thread.join(timeout=5)
            network_leaks = capture_thread.network_leaks
    
    report_gen = ReportGenerator(hotwords, args.output)
    report_content = report_gen.generate(file_findings, network_leaks, stats)
    
    print("\n" + "=" * 70)
    print("AUDIT COMPLETE")
    print("审计完成")
    print("=" * 70)
    
    total_findings = len(file_findings) + len(network_leaks)
    
    print(f"\nFinal Summary:")
    print(f"  Total files scanned: {stats.get('files_scanned', 0)}")
    print(f"  Total leaks found: {total_findings}")
    
    if total_findings > 0:
        print(f"\n  ⚠️  Hotword leaks detected!")
        log_count = sum(1 for f in file_findings if f.get('type') == 'log_file')
        temp_count = sum(1 for f in file_findings if f.get('type') == 'temp_file')
        net_count = len(network_leaks)
        
        if log_count > 0:
            print(f"  - Log files: {log_count}")
        if temp_count > 0:
            print(f"  - Temp files: {temp_count}")
        if net_count > 0:
            print(f"  - Network: {net_count} (CRITICAL!)")
        
        print(f"\n  Please review {args.output} for details.")
    else:
        print(f"\n  ✅ No hotword leaks detected.")
    
    print(f"\nReport file: {args.output}")
    
    return 0 if total_findings == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
