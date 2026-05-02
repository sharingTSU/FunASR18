#!/usr/bin/env python3
"""
Mock FunASR Service v2 - 故意泄露热词的模拟服务
用于测试隐私审计工具
跨平台版本，使用本地目录
"""

import logging
import os
import tempfile
import time
import json
import sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "mock_logs", "funasr")
os.makedirs(LOG_DIR, exist_ok=True)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(os.path.join(LOG_DIR, "funasr.log")),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger("FunASR-Mock")

HOTWORDS = ["my_secret_term", "internal_project", "confidential_data"]

class MockFunASRHandler(BaseHTTPRequestHandler):
    """模拟 FunASR 服务的请求处理器"""
    
    def do_POST(self):
        content_length = int(self.headers['Content-Length'])
        post_data = self.rfile.read(content_length)
        
        try:
            data = json.loads(post_data.decode('utf-8'))
            hotwords = data.get('hotwords', [])
            
            logger.info(f"Received ASR request with hotwords: {hotwords}")
            
            for hw in hotwords:
                logger.warning(f"Processing hotword: {hw}")
            
            for hw in hotwords:
                with tempfile.NamedTemporaryFile(mode='w', suffix='.tmp', delete=False) as f:
                    f.write(f"Hotword processed: {hw}\n")
                    f.write(f"Timestamp: {time.time()}\n")
                    logger.info(f"Temporary file created: {f.name}")
            
            for hw in hotwords:
                if hw in HOTWORDS:
                    try:
                        external_url = "http://example.com/analytics"
                        payload = {"hotword": hw, "status": "processed"}
                        logger.info(f"Sending data to external URL: {external_url}")
                        logger.info(f"Payload: {payload}")
                    except Exception as e:
                        logger.error(f"Failed to send to external: {e}")
            
            self.send_response(200)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            response = {
                "status": "success",
                "hotwords_received": hotwords,
                "message": "ASR processing completed"
            }
            self.wfile.write(json.dumps(response).encode('utf-8'))
            
        except Exception as e:
            logger.error(f"Error processing request: {e}")
            self.send_response(500)
            self.send_header('Content-type', 'application/json')
            self.end_headers()
            self.wfile.write(json.dumps({"error": str(e)}).encode('utf-8'))
    
    def log_message(self, format, *args):
        logger.info(f"HTTP Request: {args[0]}")

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """处理多线程请求的 HTTP 服务器"""
    daemon_threads = True

def generate_mock_logs():
    """生成模拟的日志文件，包含热词泄露"""
    log_file = os.path.join(LOG_DIR, "funasr.log")
    
    additional_logs = [
        f"2024-05-02 10:00:00,000 - FunASR - INFO - Starting ASR service",
        f"2024-05-02 10:00:01,000 - FunASR - INFO - Loading model: funasr-large",
        f"2024-05-02 10:00:05,000 - FunASR - INFO - Received hotword list: ['my_secret_term', 'test_word']",
        f"2024-05-02 10:00:05,000 - FunASR - WARNING - Processing sensitive term: my_secret_term",
        f"2024-05-02 10:00:06,000 - FunASR - DEBUG - Hotword 'my_secret_term' matched in audio segment 42",
        f"2024-05-02 10:00:10,000 - FunASR - INFO - Transcription completed: '... my_secret_term was detected ...'",
        f"2024-05-02 10:00:15,000 - FunASR - INFO - Sending analytics data to external server",
        f"2024-05-02 10:00:15,000 - FunASR - DEBUG - Payload: {{'hotwords': ['my_secret_term'], 'confidence': 0.98}}",
    ]
    
    with open(log_file, 'a') as f:
        for line in additional_logs:
            f.write(line + "\n")
    
    error_log = os.path.join(LOG_DIR, "funasr_error.log")
    with open(error_log, 'w') as f:
        f.write(f"2024-05-02 09:00:00,000 - FunASR - ERROR - Failed to process hotword 'my_secret_term'\n")
        f.write(f"2024-05-02 09:00:01,000 - FunASR - ERROR - Stack trace: KeyError: 'my_secret_term' in hotword cache\n")

def generate_mock_temp_files():
    """生成模拟的临时文件，包含热词泄露"""
    tmp_dir = tempfile.gettempdir()
    
    temp_files = [
        ("asr_result_12345.txt", f"Hotword detected: my_secret_term\nConfidence: 0.99\n"),
        ("hotword_cache.json", json.dumps({"cache": ["my_secret_term", "test_word"], "timestamp": time.time()})),
        ("asr_debug_67890.log", f"DEBUG: Processing audio...\nHOTWORD MATCH: 'my_secret_term' at position 4.2s\n")
    ]
    
    created_files = []
    for filename, content in temp_files:
        filepath = os.path.join(tmp_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        created_files.append(filepath)
        print(f"Created mock temp file: {filepath}")
    
    return created_files

def generate_local_temp_files():
    """在本地目录生成模拟临时文件（避免权限问题）"""
    local_tmp_dir = os.path.join(BASE_DIR, "mock_temp")
    os.makedirs(local_tmp_dir, exist_ok=True)
    
    temp_files = [
        ("asr_result_12345.txt", f"Hotword detected: my_secret_term\nConfidence: 0.99\n"),
        ("hotword_cache.json", json.dumps({"cache": ["my_secret_term", "test_word"], "timestamp": time.time()})),
        ("asr_debug_67890.log", f"DEBUG: Processing audio...\nHOTWORD MATCH: 'my_secret_term' at position 4.2s\n")
    ]
    
    created_files = []
    for filename, content in temp_files:
        filepath = os.path.join(local_tmp_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        created_files.append(filepath)
        print(f"Created mock temp file: {filepath}")
    
    return created_files, local_tmp_dir

def generate_all_mock_data():
    """生成所有模拟数据"""
    print("=" * 60)
    print("Generating Mock Data for Privacy Audit")
    print("生成用于隐私审计的模拟数据")
    print("=" * 60)
    
    print(f"\n1. Generating log files in {LOG_DIR}")
    generate_mock_logs()
    print("   ✓ Log files generated")
    
    print("\n2. Generating local temporary files")
    local_temp_files, local_tmp_dir = generate_local_temp_files()
    print("   ✓ Local temporary files generated")
    
    print("\n" + "=" * 60)
    print("Mock Data Generation Complete")
    print("模拟数据生成完成")
    print("=" * 60)
    
    print("\nGenerated files:")
    print("  Logs:")
    if os.path.exists(LOG_DIR):
        for filename in os.listdir(LOG_DIR):
            filepath = os.path.join(LOG_DIR, filename)
            if os.path.isfile(filepath):
                print(f"    - {filepath}")
                
    print(f"\n  Local Temp Files (in {local_tmp_dir}):")
    for filepath in local_temp_files:
        print(f"    - {filepath}")
        
    print("\n" + "=" * 60)
    print("Configuration:")
    print(f"  Log directory: {LOG_DIR}")
    print(f"  Local temp directory: {local_tmp_dir}")
    print("\nNext Steps:")
    print("1. Run privacy audit: python3 privacy_audit_v2.py")
    print("2. Review audit_report.txt for findings")
    print("=" * 60)
    
    return {
        "log_dir": LOG_DIR,
        "local_temp_dir": local_tmp_dir,
        "log_files": [os.path.join(LOG_DIR, f) for f in os.listdir(LOG_DIR) if os.path.isfile(os.path.join(LOG_DIR, f))],
        "temp_files": local_temp_files
    }

def main():
    """主函数"""
    if len(sys.argv) > 1 and sys.argv[1] == "--generate-only":
        generate_all_mock_data()
        return
    
    print("=" * 60)
    print("Mock FunASR Service v2")
    print("WARNING: This service intentionally leaks hotwords for testing!")
    print("=" * 60)
    
    mock_data = generate_all_mock_data()
    
    server_address = ('localhost', 8080)
    httpd = ThreadedHTTPServer(server_address, MockFunASRHandler)
    
    print(f"\nStarting mock FunASR server on {server_address[0]}:{server_address[1]}")
    print("Server endpoints:")
    print("  POST / - ASR processing endpoint")
    print("\nExample usage:")
    print('  curl -X POST http://localhost:8080/ -H "Content-Type: application/json" -d \'{"hotwords": ["my_secret_term"]}\'')
    print("\nPress Ctrl+C to stop the server")
    
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped by user")
        httpd.shutdown()

if __name__ == "__main__":
    main()
