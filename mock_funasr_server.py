#!/usr/bin/env python3
"""
Mock FunASR Service - 故意泄露热词的模拟服务
用于测试隐私审计工具
"""

import logging
import os
import tempfile
import time
import json
import requests
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
import threading

LOG_DIR = "/var/log/funasr/"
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
    
    with open(log_file, 'a') as f:
        f.write(f"2024-05-02 10:00:00,000 - FunASR - INFO - Starting ASR service\n")
        f.write(f"2024-05-02 10:00:01,000 - FunASR - INFO - Loading model: funasr-large\n")
        f.write(f"2024-05-02 10:00:05,000 - FunASR - INFO - Received hotword list: ['my_secret_term', 'test_word']\n")
        f.write(f"2024-05-02 10:00:05,000 - FunASR - WARNING - Processing sensitive term: my_secret_term\n")
        f.write(f"2024-05-02 10:00:06,000 - FunASR - DEBUG - Hotword 'my_secret_term' matched in audio segment 42\n")
        f.write(f"2024-05-02 10:00:10,000 - FunASR - INFO - Transcription completed: '... my_secret_term was detected ...'\n")
        f.write(f"2024-05-02 10:00:15,000 - FunASR - INFO - Sending analytics data to external server\n")
        f.write(f"2024-05-02 10:00:15,000 - FunASR - DEBUG - Payload: {{'hotwords': ['my_secret_term'], 'confidence': 0.98}}\n")
    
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
    
    for filename, content in temp_files:
        filepath = os.path.join(tmp_dir, filename)
        with open(filepath, 'w') as f:
            f.write(content)
        print(f"Created mock temp file: {filepath}")

def main():
    """主函数"""
    print("=" * 60)
    print("Mock FunASR Service")
    print("WARNING: This service intentionally leaks hotwords for testing!")
    print("=" * 60)
    
    generate_mock_logs()
    print("\nGenerated mock logs in /var/log/funasr/")
    
    generate_mock_temp_files()
    print("\nGenerated mock temp files")
    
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
