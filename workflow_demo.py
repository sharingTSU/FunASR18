#!/usr/bin/env python3
"""
Complete Workflow Test Script
完整流程测试脚本 - 演示如何使用模拟服务和审计工具
"""

import os
import sys
import time
import subprocess
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

def print_header(title):
    """打印标题"""
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)

def print_step(step, description):
    """打印步骤"""
    print(f"\n  [{step}] {description}")
    print("  " + "-" * 60)

def main():
    """主函数"""
    print_header("FUNASR PRIVACY AUDIT - COMPLETE WORKFLOW DEMO")
    print("FunASR 隐私审计 - 完整流程演示")
    
    print("""
这个演示将展示：
1. 启动一个真正的 FunASR 模拟服务（后台运行）
   - 主动将热词写入日志文件 /var/log/funasr/
   - 主动创建包含热词的临时文件
   - 主动发送包含热词的 HTTP 请求到外部服务器

2. 独立运行隐私审计工具
   - 扫描文件系统上的实际日志文件
   - 扫描文件系统上的实际临时文件
   - 使用 scapy 抓取真实网络包（需要 root 权限）

3. 生成详细的审计报告
   - 列出所有泄露位置
   - 分析可能的原因
   - 给出修复建议
""")
    
    print_header("STEP 1: PREPARATION")
    print("步骤 1：准备工作")
    
    print_step("1.1", "检查必要的依赖")
    print("  检查 scapy 是否安装...")
    
    try:
        import scapy
        print("  ✓ scapy 已安装")
    except ImportError:
        print("  ✗ scapy 未安装")
        print("  安装命令: pip install scapy")
        print("  或者: pip3 install scapy")
    
    print_step("1.2", "检查当前用户权限")
    if os.geteuid() == 0:
        print("  ✓ 当前用户是 root（网络包捕获将正常工作）")
    else:
        print("  ⚠️  当前用户不是 root")
        print("  网络包捕获需要 root 权限")
        print("  运行网络捕获时使用: sudo python3 real_privacy_audit.py --capture-network")
    
    print_header("STEP 2: START MOCK FUNASR SERVICE")
    print("步骤 2：启动 FunASR 模拟服务")
    
    print_step("2.1", "服务说明")
    print("""
  real_funasr_service.py 是一个真正的后台服务，它会：
  
  1. 主动将热词写入日志文件：
     - /var/log/funasr/funasr.log
     - /var/log/funasr/funasr_error.log
  
  2. 主动创建包含热词的临时文件：
     - /tmp/funasr_result_*.txt
     - /tmp/funasr_hotword_cache.json
     - /tmp/funasr_debug_*.log
  
  3. 主动发送包含热词的 HTTP 请求：
     - 发送到 http://httpbin.org/post（测试服务器）
     - 请求体包含热词 my_secret_term
     - 请求头包含 X-Hotword: my_secret_term
  
  4. 提供 HTTP API（端口 8080）：
     - GET  /status  - 服务状态
     - POST /asr     - 接收热词并泄露
     - POST /hotwords - 热词配置
""")
    
    print_step("2.2", "启动服务的命令")
    print("""
  方式 1：前台运行（便于观察输出）
  --------------------------------
  python3 real_funasr_service.py
  
  方式 2：后台运行（作为守护进程）
  --------------------------------
  python3 real_funasr_service.py --daemon
  
  方式 3：指定参数
  --------------------------------
  python3 real_funasr_service.py --port 8080 --interval 5
  
  参数说明：
  --port PORT      : HTTP 服务端口（默认 8080）
  --interval SEC   : 泄露间隔，秒（默认 5 秒）
  --daemon         : 后台运行
  --no-network     : 禁用网络泄露（测试用）
""")
    
    print_step("2.3", "测试服务 API")
    print("""
  服务启动后，可以使用 curl 测试：
  
  # 检查服务状态
  curl http://localhost:8080/status
  
  # 发送热词（会触发额外的泄露）
  curl -X POST http://localhost:8080/asr \\
    -H "Content-Type: application/json" \\
    -d '{"hotwords": ["my_secret_term", "test_word"], "audio": "test"}'
  
  期望响应：
  {
    "status": "success",
    "message": "ASR processing completed",
    "hotwords_received": ["my_secret_term", "test_word"],
    "transcription": "Detected hotwords: my_secret_term, test_word"
  }
""")
    
    print_header("STEP 3: RUN PRIVACY AUDIT")
    print("步骤 3：运行隐私审计")
    
    print_step("3.1", "审计工具说明")
    print("""
  real_privacy_audit.py 是一个独立的审计工具，它会：
  
  1. 文件系统扫描：
     - 扫描 /var/log/funasr/ 目录中的所有日志文件
     - 扫描 /tmp/, /var/tmp/ 等临时目录
     - 检测包含热词的文件和行号
     - 提取上下文信息
  
  2. 网络包捕获（需要 root 和 scapy）：
     - 使用 scapy 抓取真实的网络包
     - 检测 TCP/UDP 数据包中的热词
     - 解析 HTTP 请求/响应
     - 记录源IP、目标IP、端口、协议
  
  3. 报告生成：
     - 生成详细的 audit_report.txt
     - 按严重程度排序发现
     - 分析可能的原因
     - 给出具体的修复建议
""")
    
    print_step("3.2", "运行审计的命令")
    print("""
  方式 1：基本文件系统扫描（无需 root）
  --------------------------------------
  python3 real_privacy_audit.py --hotwords "my_secret_term"
  
  方式 2：完整审计（包含网络包捕获，需要 root）
  ----------------------------------------------
  sudo python3 real_privacy_audit.py \\
    --hotwords "my_secret_term,internal_project,confidential_data" \\
    --capture-network \\
    --duration 60 \\
    --output my_audit_report.txt
  
  方式 3：仅网络包捕获
  --------------------------------
  sudo python3 real_privacy_audit.py \\
    --hotwords "my_secret_term" \\
    --capture-network \\
    --interface eth0 \\
    --duration 120 \\
    --no-filescan
  
  参数说明：
  --hotwords WORDS    : 热词列表，逗号分隔
  --log-dir DIR       : 日志目录（默认 /var/log/funasr/）
  --output FILE       : 输出报告文件（默认 audit_report.txt）
  --capture-network   : 启用网络包捕获
  --interface IFACE   : 网络接口（默认 any）
  --duration SEC      : 捕获持续时间，秒（默认 30）
  --packet-count N    : 最大包数量（默认 0 = 无限）
  --no-filescan       : 跳过文件系统扫描
""")
    
    print_step("3.3", "预期审计结果")
    print("""
  如果模拟服务正在运行，审计工具应该检测到：
  
  1. 日志文件泄露（HIGH 严重程度）：
     - /var/log/funasr/funasr.log
     - 包含热词的日志条目
     
  2. 临时文件泄露（MEDIUM/HIGH 严重程度）：
     - /tmp/funasr_result_*.txt
     - /tmp/funasr_hotword_cache.json
     - /tmp/funasr_debug_*.log
  
  3. 网络流量泄露（CRITICAL 严重程度）：
     - 发送到 httpbin.org 的 HTTP 请求
     - 请求体包含 my_secret_term
     - 请求头包含 X-Hotword: my_secret_term
  
  注意：网络泄露需要服务正在运行并实际发送请求，
       同时审计工具需要在发送期间进行捕获。
""")
    
    print_header("STEP 4: INTERPRETING THE RESULTS")
    print("步骤 4：解读审计结果")
    
    print_step("4.1", "严重程度说明")
    print("""
  CRITICAL（严重）:
  - 网络流量中的热词泄露
  - 敏感数据正在外泄
  - 需要立即采取行动
  
  HIGH（高）:
  - 日志文件中的热词泄露
  - 敏感数据写入持久化存储
  - 需要紧急修复
  
  MEDIUM（中）:
  - 临时文件中的热词泄露
  - 敏感数据可能被访问
  - 建议修复
  
  LOW（低）:
  - 潜在但不确定的风险
  - 需要进一步调查
""")
    
    print_step("4.2", "审计报告内容")
    print("""
  audit_report.txt 包含以下部分：
  
  1. EXECUTIVE SUMMARY（执行摘要）
     - 总扫描文件数
     - 总泄露数
     - 各类型泄露统计
     - 整体状态（通过/失败）
  
  2. CRITICAL FINDINGS: NETWORK TRAFFIC（严重发现：网络流量）
     - 每个网络泄露的详细信息
     - 时间戳、源IP、目标IP、端口
     - HTTP 细节（方法、主机、路径）
     - 上下文
     - 风险评估
     - 立即修复建议
  
  3. FINDINGS: FILE SYSTEM（发现：文件系统）
     - 每个文件泄露的详细信息
     - 文件路径、行号、内容
     - 修改时间
     - 可能的原因
     - 修复建议
  
  4. RISK ASSESSMENT（风险评估）
     - 各严重程度数量统计
     - 整体风险等级
     - 行动建议
""")
    
    print_header("STEP 5: EXAMPLE WORKFLOW")
    print("步骤 5：完整示例流程")
    
    print_step("5.1", "终端 1：启动模拟服务")
    print("""
  # 前台运行（便于观察）
  cd /Users/sharing/work/page4/18
  python3 real_funasr_service.py
  
  或者后台运行：
  python3 real_funasr_service.py --daemon
""")
    
    print_step("5.2", "终端 2：运行文件系统审计")
    print("""
  # 等待几秒钟让服务生成一些数据，然后运行：
  cd /Users/sharing/work/page4/18
  python3 real_privacy_audit.py --hotwords "my_secret_term"
  
  # 查看报告
  cat audit_report.txt
""")
    
    print_step("5.3", "终端 2：运行完整审计（含网络捕获）")
    print("""
  # 需要 root 权限
  cd /Users/sharing/work/page4/18
  sudo python3 real_privacy_audit.py \\
    --hotwords "my_secret_term" \\
    --capture-network \\
    --duration 30
  
  # 这将捕获 30 秒的网络流量
  # 在捕获期间，服务会发送包含热词的 HTTP 请求
""")
    
    print_header("STEP 6: TROUBLESHOOTING")
    print("步骤 6：故障排除")
    
    print_step("6.1", "常见问题")
    print("""
  Q: 审计工具没有检测到任何泄露？
  A: 确保模拟服务正在运行，并且已经运行了至少几秒钟。
     服务每隔 5 秒才会主动泄露一次。
  
  Q: 网络包捕获不工作？
  A: - 确保安装了 scapy: pip install scapy
     - 确保使用 root 权限运行: sudo python3 ...
     - 检查网络接口: --interface eth0（或其他接口）
  
  Q: 没有检测到网络泄露？
  A: - 确保服务正在运行
     - 确保在服务发送请求期间进行捕获
     - 服务默认每隔 5 秒发送一次请求
     - 审计工具的捕获时间应该至少 10-30 秒
  
  Q: 服务无法启动？
  A: - 检查端口 8080 是否被占用
     - 使用 --port 参数指定其他端口
     - 检查是否有权限创建 /var/log/funasr/ 目录
""")
    
    print_step("6.2", "验证命令")
    print("""
  # 检查服务是否正在运行
  ps aux | grep real_funasr_service
  
  # 检查端口是否在监听
  netstat -tlnp | grep 8080
  或
  lsof -i :8080
  
  # 检查日志文件是否存在
  ls -la /var/log/funasr/
  
  # 检查临时文件
  ls -la /tmp/funasr_*
  
  # 手动测试服务
  curl http://localhost:8080/status
""")
    
    print_header("COMPLETE REFERENCE")
    print("完整参考")
    
    print("""
  核心文件：
  -----------
  real_funasr_service.py    - 真正的 FunASR 模拟服务（主动泄露热词）
  real_privacy_audit.py     - 真正的隐私审计工具（独立运行）
  
  辅助文件（可选）：
  -------------------
  mock_funasr_server.py     - 旧版模拟服务（参考）
  mock_funasr_server_v2.py  - 旧版模拟服务（参考）
  privacy_audit.py          - 旧版审计工具（参考）
  privacy_audit_v2.py       - 旧版审计工具（参考）
  run_full_audit.py         - 一键执行脚本（参考）
  test_audit.py             - 测试脚本（参考）
  
  输出文件：
  ---------
  /var/log/funasr/funasr.log        - 模拟服务的日志（包含泄露）
  /var/log/funasr/funasr_error.log  - 模拟服务的错误日志（包含泄露）
  /tmp/funasr_result_*.txt           - 临时结果文件（包含泄露）
  /tmp/funasr_hotword_cache.json     - 热词缓存（包含泄露）
  /tmp/funasr_debug_*.log            - 调试日志（包含泄露）
  audit_report.txt                   - 审计报告
  
  快速开始命令：
  -------------
  # 1. 安装依赖（如果需要网络捕获）
  pip install scapy
  
  # 2. 启动模拟服务（新终端）
  cd /Users/sharing/work/page4/18
  python3 real_funasr_service.py
  
  # 3. 等待 10 秒后，运行文件系统审计
  cd /Users/sharing/work/page4/18
  python3 real_privacy_audit.py --hotwords "my_secret_term"
  
  # 4. 运行完整审计（含网络捕获，需要 root）
  sudo python3 real_privacy_audit.py \
    --hotwords "my_secret_term" \
    --capture-network \
    --duration 30
  
  # 5. 查看报告
  cat audit_report.txt
""")
    
    print("\n" + "=" * 70)
    print("DEMO COMPLETE")
    print("演示结束")
    print("=" * 70)
    print("""
  现在你可以：
  1. 运行 python3 real_funasr_service.py 启动模拟服务
  2. 运行 python3 real_privacy_audit.py 进行审计
  3. 查看 audit_report.txt 了解详细发现
  
  注意：
  - 网络包捕获需要 scapy 和 root 权限
  - 模拟服务会持续泄露热词，直到你停止它（Ctrl+C）
  - 审计工具是独立的，不依赖模拟服务的内部状态
""")

if __name__ == "__main__":
    main()
