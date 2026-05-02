#!/usr/bin/env python3
"""
Run Full Privacy Audit - 完整的隐私审计流程
生成模拟数据并运行审计
"""

import os
import sys
import tempfile
import time
import json

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MOCK_LOG_DIR = os.path.join(BASE_DIR, "mock_logs", "funasr")
MOCK_TEMP_DIR = os.path.join(BASE_DIR, "mock_temp")

def generate_mock_logs():
    """生成模拟的日志文件，包含热词泄露"""
    os.makedirs(MOCK_LOG_DIR, exist_ok=True)
    
    log_entries = [
        "2024-05-02 10:00:00,000 - FunASR - INFO - Starting ASR service",
        "2024-05-02 10:00:01,000 - FunASR - INFO - Loading model: funasr-large",
        "2024-05-02 10:00:05,000 - FunASR - INFO - Received hotword list: ['my_secret_term', 'test_word']",
        "2024-05-02 10:00:05,000 - FunASR - WARNING - Processing sensitive term: my_secret_term",
        "2024-05-02 10:00:06,000 - FunASR - DEBUG - Hotword 'my_secret_term' matched in audio segment 42",
        "2024-05-02 10:00:10,000 - FunASR - INFO - Transcription completed: '... my_secret_term was detected ...'",
        "2024-05-02 10:00:15,000 - FunASR - INFO - Sending analytics data to external server",
        "2024-05-02 10:00:15,000 - FunASR - DEBUG - Payload: {'hotwords': ['my_secret_term'], 'confidence': 0.98}",
    ]
    
    log_file = os.path.join(MOCK_LOG_DIR, "funasr.log")
    with open(log_file, 'w') as f:
        for entry in log_entries:
            f.write(entry + "\n")
    
    error_log = os.path.join(MOCK_LOG_DIR, "funasr_error.log")
    with open(error_log, 'w') as f:
        f.write("2024-05-02 09:00:00,000 - FunASR - ERROR - Failed to process hotword 'my_secret_term'\n")
        f.write("2024-05-02 09:00:01,000 - FunASR - ERROR - Stack trace: KeyError: 'my_secret_term' in hotword cache\n")
    
    return [log_file, error_log]

def generate_mock_temp_files():
    """生成模拟的临时文件，包含热词泄露"""
    os.makedirs(MOCK_TEMP_DIR, exist_ok=True)
    
    temp_files = [
        ("asr_result_12345.txt", "Hotword detected: my_secret_term\nConfidence: 0.99\n"),
        ("hotword_cache.json", json.dumps({"cache": ["my_secret_term", "test_word"], "timestamp": time.time()})),
        ("asr_debug_67890.log", "DEBUG: Processing audio...\nHOTWORD MATCH: 'my_secret_term' at position 4.2s\n")
    ]
    
    created_files = []
    for filename, content in temp_files:
        filepath = os.path.join(MOCK_TEMP_DIR, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        created_files.append(filepath)
    
    return created_files

def scan_file_for_hotwords(filepath, hotwords):
    """扫描单个文件中的热词"""
    leaks = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
        
        for hotword in hotwords:
            import re
            pattern = re.compile(re.escape(hotword), re.IGNORECASE)
            matches = list(pattern.finditer(content))
            
            if matches:
                lines = content.split('\n')
                for match in matches:
                    start_idx = match.start()
                    line_num = content[:start_idx].count('\n') + 1
                    line_content = lines[line_num - 1] if line_num - 1 < len(lines) else ""
                    
                    start = max(0, start_idx - 50)
                    end = min(len(content), start_idx + 50)
                    context = content[start:end]
                    context = re.sub(r'\s+', ' ', context)
                    
                    leaks.append({
                        "hotword": hotword,
                        "line_number": line_num,
                        "line_content": line_content.strip(),
                        "context": context
                    })
    except Exception as e:
        print(f"Error scanning file {filepath}: {e}")
    
    return leaks

def scan_directory(directory, hotwords, file_extensions=None):
    """扫描目录中的文件"""
    all_leaks = []
    scanned_files = []
    
    if not os.path.exists(directory):
        return all_leaks, scanned_files
    
    for root, dirs, files in os.walk(directory):
        for filename in files:
            filepath = os.path.join(root, filename)
            
            if not os.access(filepath, os.R_OK):
                continue
            
            if file_extensions:
                if not any(filename.endswith(ext) for ext in file_extensions):
                    continue
            
            scanned_files.append(filepath)
            leaks = scan_file_for_hotwords(filepath, hotwords)
            
            for leak in leaks:
                leak["file_path"] = filepath
                leak["type"] = "log_file" if "log" in directory.lower() else "temp_file"
                leak["severity"] = "HIGH" if "secret" in leak["hotword"].lower() else "MEDIUM"
                all_leaks.append(leak)
    
    return all_leaks, scanned_files

def get_simulated_network_leaks(hotwords):
    """获取模拟的网络流量泄露"""
    simulated_network_data = [
        {
            "source": "127.0.0.1:8080",
            "destination": "93.184.216.34:80",
            "protocol": "HTTP",
            "payload": 'POST /analytics HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n\r\n{"hotword": "my_secret_term", "status": "processed"}',
            "description": "Outgoing HTTP request to external analytics server"
        },
        {
            "source": "127.0.0.1:54321",
            "destination": "127.0.0.1:8080",
            "protocol": "HTTP",
            "payload": 'POST / HTTP/1.1\r\nHost: localhost:8080\r\nContent-Type: application/json\r\n\r\n{"hotwords": ["my_secret_term"], "audio": "..."}',
            "description": "Incoming API request with hotwords"
        }
    ]
    
    network_leaks = []
    for network_data in simulated_network_data:
        for hotword in hotwords:
            if hotword.lower() in network_data['payload'].lower():
                import re
                keyword_lower = hotword.lower()
                text_lower = network_data['payload'].lower()
                idx = text_lower.find(keyword_lower)
                
                start = max(0, idx - 50)
                end = min(len(network_data['payload']), idx + len(hotword) + 50)
                context = network_data['payload'][start:end]
                context = re.sub(r'\s+', ' ', context)
                
                network_leaks.append({
                    "type": "network_traffic",
                    "source": network_data['source'],
                    "destination": network_data['destination'],
                    "protocol": network_data['protocol'],
                    "hotword": hotword,
                    "context": context,
                    "description": network_data['description'],
                    "severity": "CRITICAL",
                    "line_number": "N/A",
                    "line_content": "N/A",
                    "file_path": "Network Traffic"
                })
    
    return network_leaks

def generate_report(findings, stats, hotwords, output_file):
    """生成审计报告"""
    from datetime import datetime
    
    report_lines = []
    report_lines.append("=" * 80)
    report_lines.append("FUNASR PRIVACY AUDIT REPORT")
    report_lines.append("热词数据集曝光与隐私泄露审计报告")
    report_lines.append("=" * 80)
    report_lines.append(f"Audit Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append(f"Audit Tool: run_full_audit.py")
    report_lines.append(f"Target Hotwords: {', '.join(hotwords)}")
    report_lines.append("")
    
    report_lines.append("=" * 80)
    report_lines.append("AUDIT SUMMARY")
    report_lines.append("审计摘要")
    report_lines.append("=" * 80)
    report_lines.append(f"Total Files Scanned: {stats['total_files_scanned']}")
    report_lines.append(f"Total Leaks Found: {stats['total_leaks_found']}")
    report_lines.append(f"  - Log File Leaks: {stats['log_leaks']}")
    report_lines.append(f"  - Temporary File Leaks: {stats['temp_file_leaks']}")
    report_lines.append(f"  - Network Traffic Leaks: {stats['network_leaks']}")
    report_lines.append("")
    
    if stats['total_leaks_found'] == 0:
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
    sorted_findings = sorted(findings, key=lambda x: severity_order.get(x.get('severity', 'LOW'), 99))
    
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
        
        report_lines.append("")
        report_lines.append("Recommendation:")
        if finding['type'] == 'log_file':
            report_lines.append("  1. Review and update logging configuration to exclude sensitive hotwords")
            report_lines.append("  2. Implement log filtering before writing to disk")
            report_lines.append("  3. Consider using log masking or redaction for sensitive terms")
        elif finding['type'] == 'temp_file':
            report_lines.append("  1. Avoid writing sensitive data to temporary files")
            report_lines.append("  2. Use in-memory processing instead of disk storage")
            report_lines.append("  3. Ensure temporary files are securely deleted after use")
        elif finding['type'] == 'network_traffic':
            report_lines.append("  1. IMMEDIATELY: Investigate and stop unauthorized data transmission")
            report_lines.append("  2. Use TLS/SSL encryption for all network communications")
            report_lines.append("  3. Implement data filtering at the network edge")
        
        report_lines.append("")
        report_lines.append("-" * 80)
        report_lines.append("")
    
    report_lines.append("=" * 80)
    report_lines.append("RISK ASSESSMENT")
    report_lines.append("风险评估")
    report_lines.append("=" * 80)
    
    critical_count = sum(1 for f in findings if f['severity'] == 'CRITICAL')
    high_count = sum(1 for f in findings if f['severity'] == 'HIGH')
    medium_count = sum(1 for f in findings if f['severity'] == 'MEDIUM')
    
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
    
    with open(output_file, 'w', encoding='utf-8') as f:
        f.write(report_content)
    
    return report_content

def main():
    """主函数"""
    print("=" * 60)
    print("FUNASR PRIVACY AUDIT - COMPLETE WORKFLOW")
    print("热词数据集曝光与隐私泄露审计 - 完整流程")
    print("=" * 60)
    
    hotwords = ["my_secret_term"]
    
    print(f"\nTarget Hotwords: {hotwords}")
    print(f"Mock Log Directory: {MOCK_LOG_DIR}")
    print(f"Mock Temp Directory: {MOCK_TEMP_DIR}")
    
    print("\n" + "-" * 60)
    print("Step 1: Generating Mock Data")
    print("步骤 1：生成模拟数据")
    print("-" * 60)
    
    log_files = generate_mock_logs()
    print(f"  Generated {len(log_files)} log files:")
    for f in log_files:
        print(f"    - {f}")
    
    temp_files = generate_mock_temp_files()
    print(f"  Generated {len(temp_files)} temp files:")
    for f in temp_files:
        print(f"    - {f}")
    
    print("\n" + "-" * 60)
    print("Step 2: Scanning Log Files")
    print("步骤 2：扫描日志文件")
    print("-" * 60)
    
    log_leaks, log_scanned = scan_directory(MOCK_LOG_DIR, hotwords)
    print(f"  Scanned {len(log_scanned)} log files")
    print(f"  Found {len(log_leaks)} leaks in log files")
    
    for leak in log_leaks:
        print(f"    - {leak['file_path']}:{leak['line_number']} - {leak['hotword']}")
    
    print("\n" + "-" * 60)
    print("Step 3: Scanning Temporary Files")
    print("步骤 3：扫描临时文件")
    print("-" * 60)
    
    temp_leaks, temp_scanned = scan_directory(MOCK_TEMP_DIR, hotwords)
    print(f"  Scanned {len(temp_scanned)} temp files")
    print(f"  Found {len(temp_leaks)} leaks in temp files")
    
    for leak in temp_leaks:
        print(f"    - {leak['file_path']}:{leak['line_number']} - {leak['hotword']}")
    
    print("\n" + "-" * 60)
    print("Step 4: Analyzing Network Traffic (Simulated)")
    print("步骤 4：分析网络流量（模拟）")
    print("-" * 60)
    
    network_leaks = get_simulated_network_leaks(hotwords)
    print(f"  Found {len(network_leaks)} leaks in network traffic")
    
    for leak in network_leaks:
        print(f"    - {leak['source']} -> {leak['destination']} - {leak['hotword']}")
    
    print("\n" + "-" * 60)
    print("Step 5: Generating Audit Report")
    print("步骤 5：生成审计报告")
    print("-" * 60)
    
    all_findings = log_leaks + temp_leaks + network_leaks
    
    stats = {
        "total_files_scanned": len(log_scanned) + len(temp_scanned),
        "total_leaks_found": len(all_findings),
        "log_leaks": len(log_leaks),
        "temp_file_leaks": len(temp_leaks),
        "network_leaks": len(network_leaks)
    }
    
    output_report = os.path.join(BASE_DIR, "audit_report.txt")
    report_content = generate_report(all_findings, stats, hotwords, output_report)
    
    print(f"\n  ✅ Audit report saved to: {output_report}")
    
    print("\n" + "=" * 60)
    print("AUDIT COMPLETE")
    print("审计完成")
    print("=" * 60)
    
    print(f"\nSummary:")
    print(f"  Total files scanned: {stats['total_files_scanned']}")
    print(f"  Total leaks found: {stats['total_leaks_found']}")
    
    if stats['total_leaks_found'] > 0:
        print(f"\n  ⚠️  Hotword leaks detected!")
        print(f"  - Log files: {stats['log_leaks']}")
        print(f"  - Temp files: {stats['temp_file_leaks']}")
        print(f"  - Network: {stats['network_leaks']}")
    else:
        print(f"\n  ✅ No hotword leaks detected.")
    
    print(f"\nReport file: {output_report}")
    
    return 0 if stats['total_leaks_found'] == 0 else 1

if __name__ == "__main__":
    sys.exit(main())
