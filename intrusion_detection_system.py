#!/usr/bin/env python3
"""
Intrusion Detection System (IDS)
入侵检测系统 - 文件完整性监控 + 进程异常检测
"""

import os
import sys
import time
import hashlib
import logging
import logging.config
import yaml
import re
import sqlite3
import smtplib
import psutil
import threading
from email.mime.text import MIMEText
from email.utils import formatdate
from pathlib import Path
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Set
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Error: Required module 'watchdog' not installed.")
    print("Please install it with: pip3 install watchdog")
    sys.exit(1)

class ProcessMonitor:
    """进程监控类 - 检测异常进程"""
    
    def __init__(self, config, db_manager, notifier):
        self.config = config.get('process_monitor', {})
        self.enabled = self.config.get('enabled', False)
        self.db_manager = db_manager
        self.notifier = notifier
        self.logger = logging.getLogger('ids.process_monitor')
        
        # 进程监控配置
        self.check_interval = self.config.get('check_interval', 30)  # 检查间隔(秒)
        self.suspicious_processes = set()  # 可疑进程集合
        self.whitelist_processes = set(self.config.get('whitelist', []))  # 白名单进程
        self.blacklist_processes = set(self.config.get('blacklist', []))  # 黑名单进程
        
        # 异常检测阈值
        self.cpu_threshold = self.config.get('cpu_threshold', 80.0)  # CPU使用率阈值
        self.memory_threshold = self.config.get('memory_threshold', 80.0)  # 内存使用率阈值
        self.network_threshold = self.config.get('network_threshold', 1000000)  # 网络IO阈值(bytes/s)
        
        # 进程基线
        self.process_baseline = {}  # 进程基线数据
        self.baseline_established = False
        
    def start_monitoring(self):
        """启动进程监控"""
        if not self.enabled:
            self.logger.info("Process monitoring is disabled")
            return
            
        self.logger.info("Starting process monitoring...")
        
        # 建立进程基线
        self._establish_baseline()
        
        # 启动监控线程
        monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
        monitor_thread.start()
        
    def _establish_baseline(self):
        """建立进程基线"""
        self.logger.info("Establishing process baseline...")
        
        try:
            for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent', 'memory_percent']):
                try:
                    proc_info = proc.info
                    if proc_info['name']:
                        self.process_baseline[proc_info['pid']] = {
                            'name': proc_info['name'],
                            'cmdline': ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else '',
                            'cpu_percent': proc_info['cpu_percent'],
                            'memory_percent': proc_info['memory_percent'],
                            'first_seen': time.time()
                        }
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
            self.baseline_established = True
            self.logger.info(f"Process baseline established with {len(self.process_baseline)} processes")
            
        except Exception as e:
            self.logger.error(f"Failed to establish process baseline: {str(e)}")
    
    def _monitor_loop(self):
        """进程监控主循环"""
        while True:
            try:
                self._check_processes()
                time.sleep(self.check_interval)
            except Exception as e:
                self.logger.error(f"Error in process monitoring loop: {str(e)}")
                time.sleep(self.check_interval)
    
    def _check_processes(self):
        """检查进程异常"""
        current_processes = {}
        
        # 获取当前进程信息
        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent', 'memory_percent', 'create_time']):
            try:
                proc_info = proc.info
                if proc_info['name']:
                    current_processes[proc_info['pid']] = {
                        'name': proc_info['name'],
                        'cmdline': ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else '',
                        'cpu_percent': proc_info['cpu_percent'],
                        'memory_percent': proc_info['memory_percent'],
                        'create_time': proc_info['create_time']
                    }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # 检测新进程
        self._detect_new_processes(current_processes)
        
        # 检测异常进程
        self._detect_anomalous_processes(current_processes)
        
        # 检测黑名单进程
        self._detect_blacklist_processes(current_processes)
        
        # 更新基线
        self.process_baseline = current_processes
    
    def _detect_new_processes(self, current_processes):
        """检测新启动的进程"""
        baseline_pids = set(self.process_baseline.keys())
        current_pids = set(current_processes.keys())
        new_pids = current_pids - baseline_pids
        
        for pid in new_pids:
            proc_info = current_processes[pid]
            
            # 跳过白名单进程
            if proc_info['name'] in self.whitelist_processes:
                continue
                
            # 记录新进程
            self._log_process_event('new_process', pid, proc_info)
            
            # 检查是否可疑
            if self._is_suspicious_process(proc_info):
                self._send_process_alert('new_suspicious_process', pid, proc_info)
    
    def _detect_anomalous_processes(self, current_processes):
        """检测异常进程（高CPU/内存使用）"""
        for pid, proc_info in current_processes.items():
            # 检查CPU使用率
            if proc_info['cpu_percent'] > self.cpu_threshold:
                self._send_process_alert('high_cpu_usage', pid, proc_info)
            
            # 检查内存使用率
            if proc_info['memory_percent'] > self.memory_threshold:
                self._send_process_alert('high_memory_usage', pid, proc_info)
    
    def _detect_blacklist_processes(self, current_processes):
        """检测黑名单进程"""
        for pid, proc_info in current_processes.items():
            if proc_info['name'] in self.blacklist_processes:
                self._send_process_alert('blacklist_process', pid, proc_info)
    
    def _is_suspicious_process(self, proc_info):
        """判断进程是否可疑"""
        name = proc_info['name'].lower()
        cmdline = proc_info['cmdline'].lower()
        
        # 可疑进程名称模式
        suspicious_patterns = [
            r'nc\.exe', r'netcat', r'ncat',  # 网络工具
            r'wget', r'curl', r'powershell',  # 下载工具
            r'cmd\.exe', r'bash', r'sh',  # 命令行工具
            r'python', r'perl', r'ruby',  # 脚本解释器
            r'miner', r'bitcoin', r'crypto',  # 挖矿程序
            r'backdoor', r'trojan', r'virus',  # 恶意软件
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, name) or re.search(pattern, cmdline):
                return True
                
        return False
    
    def _log_process_event(self, event_type, pid, proc_info):
        """记录进程事件到数据库"""
        try:
            self.db_manager.log_process_event({
                'pid': pid,
                'process_name': proc_info['name'],
                'cmdline': proc_info['cmdline'],
                'event_type': event_type,
                'cpu_percent': proc_info.get('cpu_percent', 0),
                'memory_percent': proc_info.get('memory_percent', 0),
                'detected_at': time.time()
            })
        except Exception as e:
            self.logger.error(f"Failed to log process event: {str(e)}")
    
    def _send_process_alert(self, alert_type, pid, proc_info):
        """发送进程告警"""
        try:
            # 创建告警消息
            subject = f"🚨 进程异常告警: {proc_info['name']} (PID: {pid})"
            
            message = f"""
🚨 入侵检测系统 - 进程异常告警 🚨

告警类型: {self._get_alert_description(alert_type)}
检测时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
进程ID: {pid}
进程名称: {proc_info['name']}
命令行: {proc_info['cmdline']}

系统资源使用:
• CPU使用率: {proc_info.get('cpu_percent', 0):.1f}%
• 内存使用率: {proc_info.get('memory_percent', 0):.1f}%

⚠️ 安全建议:
• 立即检查该进程是否合法
• 如为恶意进程，请立即终止
• 检查系统是否有入侵迹象
• 考虑隔离受影响的系统

---
此告警由入侵检测系统自动发送
系统时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
            
            # 发送邮件告警
            if self.notifier.send_alert(subject, message):
                self.logger.warning(f"Process alert sent: {alert_type} - PID {pid} - {proc_info['name']}")
            else:
                self.logger.error(f"Failed to send process alert: {alert_type} - PID {pid}")
                
        except Exception as e:
            self.logger.error(f"Error sending process alert: {str(e)}")
    
    def _get_alert_description(self, alert_type):
        """获取告警类型描述"""
        descriptions = {
            'new_suspicious_process': '新可疑进程',
            'high_cpu_usage': '高CPU使用率',
            'high_memory_usage': '高内存使用率',
            'blacklist_process': '黑名单进程'
        }
        return descriptions.get(alert_type, alert_type)

class EmailNotifier:
    def __init__(self, config):
        self.config = config.get('email', {})
        self.enabled = self.config.get('enabled', False)
        
    def _get_security_level(self, event_type, file_path=None):
        """Determine security level based on event type and file path"""
        critical_paths = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/hosts']
        system_paths = ['/etc/', '/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/']
        
        # 进程相关事件
        if 'process' in event_type.lower():
            return "🔴 CRITICAL"
        
        if file_path and any(critical in file_path for critical in critical_paths):
            return "🔴 CRITICAL"
        elif file_path and any(system in file_path for system in system_paths):
            return "🟡 HIGH"
        elif 'deleted' in event_type.lower():
            return "🟠 MEDIUM"
        else:
            return "🟢 LOW"
    
    def _get_event_description(self, event_type):
        """Get human-readable event description"""
        descriptions = {
            'created': '文件创建',
            'modified': '文件修改',
            'deleted': '文件删除',
            'new_process': '新进程启动',
            'suspicious_process': '可疑进程',
            'high_cpu_usage': '高CPU使用率',
            'high_memory_usage': '高内存使用率',
            'blacklist_process': '黑名单进程'
        }
        return descriptions.get(event_type, event_type)
    
    def send_alert(self, subject, message):
        """Send alert email"""
        if not self.enabled:
            return False
            
        try:
            msg = MIMEText(message, 'plain', 'utf-8')
            msg['Subject'] = subject
            msg['From'] = self.config['user']
            msg['To'] = ', '.join(self.config['receivers'])
            msg['Date'] = formatdate(localtime=True)
            
            with smtplib.SMTP_SSL(self.config['smtp_server'], self.config['port']) as server:
                server.login(self.config['user'], self.config['password'])
                server.send_message(msg)
            return True
        except Exception as e:
            logging.error(f"Failed to send email: {str(e)}")
            return False

class DatabaseManager:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()
    
    def _init_db(self):
        """Initialize database tables"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            
            # Create baseline files table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS baseline_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL UNIQUE,
                file_hash TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                last_modified REAL NOT NULL,
                created_at REAL NOT NULL,
                permissions TEXT NOT NULL
            )
            """)
            
            # Create change logs table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS change_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                file_path TEXT NOT NULL,
                event_type TEXT NOT NULL,
                old_hash TEXT,
                new_hash TEXT,
                old_size INTEGER,
                new_size INTEGER,
                old_permissions TEXT,
                new_permissions TEXT,
                detected_at REAL NOT NULL,
                alert_sent INTEGER DEFAULT 0
            )
            """)
            
            # Create process events table
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS process_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER NOT NULL,
                process_name TEXT NOT NULL,
                cmdline TEXT,
                event_type TEXT NOT NULL,
                cpu_percent REAL,
                memory_percent REAL,
                detected_at REAL NOT NULL,
                alert_sent INTEGER DEFAULT 0
            )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_baseline_path ON baseline_files(file_path)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_path ON change_logs(file_path)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_time ON change_logs(detected_at)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_process_pid ON process_events(pid)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_process_time ON process_events(detected_at)")
            
            conn.commit()

    def get_file_baseline(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Get baseline record for a file"""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("""
            SELECT * FROM baseline_files 
            WHERE file_path = ?
            """, (file_path,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def update_baseline(self, file_info: Dict[str, Any]):
        """Update or insert baseline record"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT OR REPLACE INTO baseline_files (
                file_path, file_hash, file_size, last_modified, created_at, permissions
            ) VALUES (?, ?, ?, ?, ?, ?)
            """, (
                file_info['path'],
                file_info['hash'],
                file_info['size'],
                file_info['last_modified'],
                file_info['created_at'],
                file_info['permissions']
            ))
            conn.commit()

    def log_change(self, change_info: Dict[str, Any]):
        """Log file change event"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO change_logs (
                file_path, event_type, 
                old_hash, new_hash,
                old_size, new_size,
                old_permissions, new_permissions,
                detected_at, alert_sent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                change_info['path'],
                change_info['event_type'],
                change_info.get('old_hash'),
                change_info.get('new_hash'),
                change_info.get('old_size'),
                change_info.get('new_size'),
                change_info.get('old_permissions'),
                change_info.get('new_permissions'),
                change_info['detected_at'],
                change_info.get('alert_sent', 0)
            ))
            conn.commit()
            return cursor.lastrowid

    def log_process_event(self, process_info: Dict[str, Any]):
        """Log process event"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            INSERT INTO process_events (
                pid, process_name, cmdline, event_type,
                cpu_percent, memory_percent, detected_at, alert_sent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                process_info['pid'],
                process_info['process_name'],
                process_info.get('cmdline', ''),
                process_info['event_type'],
                process_info.get('cpu_percent', 0),
                process_info.get('memory_percent', 0),
                process_info['detected_at'],
                process_info.get('alert_sent', 0)
            ))
            conn.commit()
            return cursor.lastrowid

    def mark_alert_sent(self, log_id: int, table: str = 'change_logs'):
        """Mark alert as sent"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute(f"""
            UPDATE {table} SET alert_sent = 1 WHERE id = ?
            """, (log_id,))
            conn.commit()

    def get_unsent_alerts(self, table: str = 'change_logs'):
        """Get all unsent alerts"""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(f"""
            SELECT * FROM {table} WHERE alert_sent = 0 ORDER BY detected_at DESC
            """)
            return [dict(row) for row in cursor.fetchall()]

class AutoDeploy:
    def __init__(self):
        self.base_dir = Path(__file__).parent.absolute()
        self.required_dirs = ["logs", "config"]
        self.log_file = self.base_dir / "logs" / "ids.log"
        self.required_files = {
            "config/ids_config.yaml": self._gen_config_template(),
            "config/ids_logging.yaml": self._gen_logging_template(),
            "ids.db": ""  # Empty file, will be initialized by DatabaseManager
        }
        self.permissions = {
            "config/": 0o750,
            "config/ids_config.yaml": 0o640,
            "config/ids_logging.yaml": 0o640,
            "logs/": 0o750,
            "logs/ids.log": 0o644,
            "ids.db": 0o660
        }

    def _gen_config_template(self):
        return f"""# Intrusion Detection System Configuration (Auto-generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})
# 入侵检测系统配置 - 请根据实际需求修改配置

# 文件监控配置
file_monitor:
  enabled: true
  
# 进程监控配置
process_monitor:
  enabled: true
  check_interval: 30  # 检查间隔(秒)
  cpu_threshold: 80.0  # CPU使用率阈值(%)
  memory_threshold: 80.0  # 内存使用率阈值(%)
  network_threshold: 1000000  # 网络IO阈值(bytes/s)
  
  # 进程白名单 (不会告警的进程)
  whitelist:
    - systemd
    - kernel
    - init
    - sshd
    - cron
    
  # 进程黑名单 (立即告警的进程)
  blacklist:
    - nc.exe
    - netcat
    - ncat
    - backdoor
    - trojan

# 监控目录和文件
watch_dirs:
  - /etc/  # 系统配置文件目录
  - /usr/bin/  # 系统二进制文件目录
  - /home/  # 用户目录

watch_files:
  - /etc/passwd
  - /etc/shadow
  - /etc/sudoers
  - /etc/hosts

# 排除模式 (正则表达式)
exclude_patterns:
  - \\.log$
  - \\.tmp$
  - \\.cache$

# 邮件告警配置
email:
  enabled: false  # 设置为true启用邮件告警
  smtp_server: smtp.qq.com
  port: 465
  user: your_email@qq.com
  password: "获取应用密码"  # 不是邮箱密码！
  receivers:
    - alert@yourdomain.com

# 数据库配置
database:
  path: {self.base_dir}/ids.db
"""

    def _gen_logging_template(self):
        return f"""# Intrusion Detection System Logging Configuration (Auto-generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})
# 入侵检测系统日志配置

version: 1

formatters:
  detailed:
    format: "%(asctime)s [%(levelname)-8s] %(name)s:%(lineno)d - %(message)s"
    datefmt: "%Y-%m-%d %H:%M:%S"

handlers:
  file:
    class: logging.handlers.RotatingFileHandler
    level: INFO
    filename: {str(self.log_file)}
    maxBytes: 10485760  # 10MB
    backupCount: 5
    formatter: detailed
    encoding: utf8

  console:
    class: logging.StreamHandler
    level: DEBUG
    formatter: detailed

loggers:
  ids:
    level: INFO
    handlers: [file, console]
    propagate: no
"""

    def _set_permissions(self):
        """Set permissions for all files and directories"""
        for path, mode in self.permissions.items():
            target = self.base_dir / path
            if target.exists():
                try:
                    os.chmod(target, mode)
                    print(f"✓ Set permissions {oct(mode)} for {target}")
                except Exception as e:
                    print(f"⚠ Failed to set permissions {oct(mode)} for {target}: {str(e)}")

    def setup_environment(self):
        """Create environment and set permissions"""
        try:
            # Create directories
            for dir_name in self.required_dirs:
                dir_path = self.base_dir / dir_name
                dir_path.mkdir(exist_ok=True)
            
            # Create files
            for rel_path, content in self.required_files.items():
                abs_path = self.base_dir / rel_path
                if not abs_path.exists():
                    with open(abs_path, 'w') as f:
                        f.write(content.strip())
            
            # Initialize database
            db_path = self.base_dir / "ids.db"
            if db_path.exists() and os.path.getsize(db_path) == 0:
                DatabaseManager(str(db_path))
            
            # Set permissions
            self._set_permissions()
            return True
        except Exception as e:
            logging.error(f"Initialization failed: {str(e)}")
            return False

    def show_config_guide(self):
        """Interactive configuration guide"""
        from textwrap import dedent
        
        print("\n\033[1;36m" + "="*70)
        print("🛡️ INTRUSION DETECTION SYSTEM Setup Wizard".center(70))
        print("="*70 + "\033[0m")
        
        print(dedent(f"""
        \033[1;32m✅ 入侵检测系统环境准备完成！请按以下步骤配置:\033[0m

        \033[1;34m1. 必须修改监控配置\033[0m
        \033[33mvim {self.base_dir}/config/ids_config.yaml\033[0m
        • 配置 \033[1;33mwatch_dirs\033[0m 和 \033[1;33mwatch_files\033[0m
        • 配置 \033[1;33mprocess_monitor\033[0m 进程监控参数
        • 配置 \033[1;33memail\033[0m 邮件告警

        \033[1;34m2. 可选日志调整\033[0m
        \033[33mvim {self.base_dir}/config/ids_logging.yaml\033[0m
        • 修改日志级别 (DEBUG/INFO/WARNING)

        \033[1;34m3. 启动入侵检测服务\033[0m
        \033[1;33mpython3 {self.base_dir}/intrusion_detection_system.py\033[0m
        \033[2m(系统目录监控需要sudo权限)\033[0m

        \033[1;31m⚠️ 重要提示:\033[0m
        • QQ邮箱需要使用 \033[1;31m应用密码\033[0m (不是邮箱密码！)
          获取地址: https://service.mail.qq.com/cgi-bin/help?subtype=1&&id=28&&no=1001256
        • 系统文件监控需要root权限
        • 进程监控会自动检测异常进程和资源使用
        """))
        
        print("\033[1;36m" + "="*70)
        print("配置完成后，重启程序开始入侵检测".center(70))
        print("="*70 + "\033[0m\n")

class FileMonitor(FileSystemEventHandler):
    def __init__(self, config_path):
        self.config = self._load_config(config_path)
        self.logger = logging.getLogger('ids.file_monitor')
        self.db = DatabaseManager(str(Path(config_path).parent.parent / "ids.db"))
        self.notifier = EmailNotifier(self.config)
        self.sent_alerts = set()

    def _load_config(self, config_path):
        """Load configuration file"""
        with open(config_path) as f:
            return yaml.safe_load(f)
    
    def _should_monitor(self, path):
        """Check if path should be monitored"""
        path = str(path)
        # Check exclusion patterns
        for pattern in self.config.get('exclude_patterns', []):
            if re.search(pattern, path):
                return False
        return True
    
    def _get_file_metadata(self, filepath):
        """Get file metadata"""
        stat = os.stat(filepath)
        return {
            'path': str(filepath),
            'size': stat.st_size,
            'last_modified': stat.st_mtime,
            'created_at': stat.st_ctime,
            'permissions': oct(stat.st_mode)[-4:]
        }
    
    def _calculate_hash(self, filepath):
        """Calculate file SHA256 hash"""
        hasher = hashlib.sha256()
        with open(filepath, 'rb') as f:
            while chunk := f.read(8192):
                hasher.update(chunk)
        return hasher.hexdigest()
    
    def _check_integrity(self, filepath):
        """Check file integrity against baseline"""
        try:
            current_meta = self._get_file_metadata(filepath)
            current_meta['hash'] = self._calculate_hash(filepath)
            
            # Get baseline record
            baseline = self.db.get_file_baseline(str(filepath))
            
            if baseline:
                # Compare changes
                changes = {}
                if baseline['file_hash'] != current_meta['hash']:
                    changes['hash_changed'] = True
                if baseline['file_size'] != current_meta['size']:
                    changes['size_changed'] = True
                if baseline['permissions'] != current_meta['permissions']:
                    changes['permissions_changed'] = True
                
                if changes:
                    # Log the change and get the log ID
                    log_id = self.db.log_change({
                        'path': str(filepath),
                        'event_type': 'modified',
                        'old_hash': baseline['file_hash'],
                        'new_hash': current_meta['hash'],
                        'old_size': baseline['file_size'],
                        'new_size': current_meta['size'],
                        'old_permissions': baseline['permissions'],
                        'new_permissions': current_meta['permissions'],
                        'detected_at': time.time(),
                        'alert_sent': 0
                    })
                    
                    self.logger.warning(
                        f"File modified: {filepath} - Changes: {', '.join(changes.keys())}"
                    )
                    
                    # Send email alert
                    self._send_file_alert('modified', filepath, changes, baseline, current_meta)
            else:
                # New file, add to baseline
                self.db.update_baseline(current_meta)
                log_id = self.db.log_change({
                    'path': str(filepath),
                    'event_type': 'created',
                    'new_hash': current_meta['hash'],
                    'new_size': current_meta['size'],
                    'new_permissions': current_meta['permissions'],
                    'detected_at': time.time(),
                    'alert_sent': 0
                })
                
                self.logger.info(f"New file added to baseline: {filepath}")
                
                # Send email alert
                self._send_file_alert('created', filepath, {}, None, current_meta)
                
        except Exception as e:
            self.logger.error(f"Integrity check failed: {filepath} - {str(e)}")
    
    def _send_file_alert(self, event_type, filepath, changes, baseline, current_meta):
        """Send file alert"""
        try:
            security_level = self.notifier._get_security_level(event_type, filepath)
            event_desc = self.notifier._get_event_description(event_type)
            
            subject = f"[{security_level}] 文件完整性告警 - {event_desc}"
            
            message = f"""
🚨 入侵检测系统 - 文件完整性告警 🚨

安全等级: {security_level}
事件类型: {event_desc}
检测时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
文件路径: {filepath}

"""
            
            if event_type == 'created':
                message += f"""
📁 新文件信息:
• 文件哈希: {current_meta['hash']}
• 文件大小: {current_meta['size']} bytes
• 文件权限: {current_meta['permissions']}
• 最后修改: {datetime.fromtimestamp(current_meta['last_modified'])}
"""
            elif event_type == 'modified':
                message += f"""
📝 文件变更详情:
• 变更类型: {', '.join(changes.keys())}
• 旧哈希: {baseline['file_hash']}
• 新哈希: {current_meta['hash']}
• 大小变化: {baseline['file_size']} -> {current_meta['size']} bytes
• 权限变化: {baseline['permissions']} -> {current_meta['permissions']}
"""
            
            message += f"""

⚠️ 安全建议:
• 立即检查文件变更是否合法
• 如为非法变更，请立即采取安全措施
• 检查系统是否有入侵迹象
• 考虑恢复文件到安全状态

---
此告警由入侵检测系统自动发送
系统时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
"""
            
            if self.notifier.send_alert(subject, message):
                self.logger.info(f"File alert sent: {event_type} - {filepath}")
            else:
                self.logger.error(f"Failed to send file alert: {event_type} - {filepath}")
                
        except Exception as e:
            self.logger.error(f"Error sending file alert: {str(e)}")
    
    def on_modified(self, event):
        if not event.is_directory and self._should_monitor(event.src_path):
            self.logger.info(f"File modified: {event.src_path}")
            self._check_integrity(event.src_path)
    
    def on_created(self, event):
        if not event.is_directory and self._should_monitor(event.src_path):
            self.logger.info(f"File created: {event.src_path}")
            self._check_integrity(event.src_path)
    
    def on_deleted(self, event):
        if not event.is_directory and self._should_monitor(event.src_path):
            baseline = self.db.get_file_baseline(event.src_path)
            if baseline:
                self.db.log_change({
                    'path': event.src_path,
                    'event_type': 'deleted',
                    'old_hash': baseline['file_hash'],
                    'old_size': baseline['file_size'],
                    'old_permissions': baseline['permissions'],
                    'detected_at': time.time(),
                    'alert_sent': 0
                })
                
                self.logger.warning(f"File deleted: {event.src_path}")
                
                # Send email alert
                self._send_file_alert('deleted', event.src_path, {}, baseline, None)

def main():
    deployer = AutoDeploy()
    
    # First run detection
    db_file = deployer.base_dir / "ids.db"
    is_first_run = not db_file.exists() or os.path.getsize(db_file) == 0
    
    if is_first_run:
        if deployer.setup_environment():
            deployer.show_config_guide()
            sys.exit(0)
        else:
            print("\033[1;31m❌ 初始化失败！请检查错误或手动运行:\033[0m")
            print("\033[33msudo chown -R $USER:$USER {}\033[0m".format(deployer.base_dir))
            sys.exit(1)
    
    # Load logging config
    try:
        with open(deployer.base_dir / "config/ids_logging.yaml") as f:
            logging.config.dictConfig(yaml.safe_load(f))
    except Exception as e:
        print("\n\033[1;31m⚠️ 错误: 无法加载日志配置!\033[0m")
        print(f"\033[33m检查 {deployer.base_dir}/config/ids_logging.yaml 是否存在且有效\033[0m")
        print(f"错误详情: {str(e)}")
        sys.exit(1)
    
    # Startup message
    print("\n\033[1;36m" + "="*70)
    print("🛡️ 入侵检测系统 (Intrusion Detection System)".center(70))
    print("="*70 + "\033[0m")
    
    try:
        config_path = deployer.base_dir / "config/ids_config.yaml"
        if not config_path.exists():
            print("\033[1;31m❌ 错误: 配置文件缺失!\033[0m")
            print(f"\033[33m创建并配置 {config_path}\033[0m")
            print("或删除 ids.db 重新运行设置向导")
            sys.exit(1)
            
        with open(config_path) as f:
            config = yaml.safe_load(f)
            
        print("\033[1;32m✓ 当前监控配置:\033[0m")
        print(f"• 文件监控: {'启用' if config.get('file_monitor', {}).get('enabled', True) else '禁用'}")
        print(f"• 进程监控: {'启用' if config.get('process_monitor', {}).get('enabled', False) else '禁用'}")
        print(f"• 监控目录: {len(config.get('watch_dirs', []))}")
        print(f"• 监控文件: {len(config.get('watch_files', []))}")
        print(f"• 排除模式: {len(config.get('exclude_patterns', []))}")
        print(f"• 邮件告警: {'启用' if config.get('email', {}).get('enabled', False) else '禁用'}")
        
        print("\n\033[1;34m🔄 启动入侵检测服务...\033[0m")
        print("\033[2m(按 Ctrl+C 停止)\033[0m")
        print("\033[1;36m" + "="*70 + "\033[0m\n")
        
        # Initialize database and notifier
        db_manager = DatabaseManager(str(deployer.base_dir / "ids.db"))
        notifier = EmailNotifier(config)
        
        # Start file monitoring
        file_monitor_enabled = config.get('file_monitor', {}).get('enabled', True)
        if file_monitor_enabled:
            event_handler = FileMonitor(config_path)
            observer = Observer()
            
            # Monitor directories
            monitored_paths = 0
            for path in config.get('watch_dirs', []):
                if Path(path).exists():
                    observer.schedule(event_handler, path, recursive=True)
                    monitored_paths += 1
                    logging.info(f"Monitoring directory: {path}")
                else:
                    logging.warning(f"Directory not found: {path}")
                    print(f"\033[33m⚠ 警告: 目录未找到 - {path}\033[0m")
            
            # Monitor individual files
            for path in config.get('watch_files', []):
                if Path(path).exists():
                    observer.schedule(event_handler, os.path.dirname(path), recursive=False)
                    monitored_paths += 1
                    logging.info(f"Monitoring file: {path}")
                else:
                    logging.warning(f"File not found: {path}")
                    print(f"\033[33m⚠ 警告: 文件未找到 - {path}\033[0m")
            
            if monitored_paths > 0:
                observer.start()
                logging.info(f"File monitoring started (watching {monitored_paths} paths)")
            else:
                print("\033[1;31m❌ 错误: 没有有效的监控路径!\033[0m")
                print("\033[33m检查配置文件中的 watch_dirs 和 watch_files\033[0m")
        
        # Start process monitoring
        process_monitor_enabled = config.get('process_monitor', {}).get('enabled', False)
        if process_monitor_enabled:
            process_monitor = ProcessMonitor(config, db_manager, notifier)
            process_monitor.start_monitoring()
            logging.info("Process monitoring started")
        else:
            print("\033[33m⚠ 进程监控已禁用\033[0m")
        
        # Main loop
        while True:
            time.sleep(1)
            
    except yaml.YAMLError as e:
        print("\n\033[1;31m❌ 配置文件语法错误!\033[0m")
        print(f"\033[33m检查 {config_path} 中的YAML语法\033[0m")
        print(f"错误详情: {str(e)}")
        sys.exit(1)
    except KeyboardInterrupt:
        if 'observer' in locals():
            observer.stop()
            observer.join()
        print("\n\033[1;36m" + "="*70)
        print("🛑 入侵检测服务已停止".center(70))
        print("="*70 + "\033[0m")
        logging.info("Intrusion detection service stopped")
    except Exception as e:
        logging.critical(f"Monitoring error: {str(e)}")
        print("\n\033[1;31m❌ 入侵检测服务错误!\033[0m")
        print(f"\033[33m查看日志详情: {deployer.log_file}\033[0m")
        sys.exit(1)

if __name__ == "__main__":
    main()
