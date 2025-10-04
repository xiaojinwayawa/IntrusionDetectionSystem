#!/usr/bin/env python3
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
from email.mime.text import MIMEText
from email.utils import formatdate
from pathlib import Path
from datetime import datetime
from typing import Optional, Dict, Any
try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
except ImportError:
    print("Error: Required module 'watchdog' not installed.")
    print("Please install it with: pip3 install watchdog")
    sys.exit(1)
class EmailNotifier:
    def __init__(self, config):
        self.config = config.get('email', {})
        self.enabled = self.config.get('enabled', False)
        
    def send_alert(self, subject, message):
        if not self.enabled:
            return False
            
        try:
            msg = MIMEText(message)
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
                event_type TEXT NOT NULL,  -- 'created', 'modified', 'deleted'
                old_hash TEXT,
                new_hash TEXT,
                old_size INTEGER,
                new_size INTEGER,
                old_permissions TEXT,
                new_permissions TEXT,
                detected_at REAL NOT NULL,
                alert_sent INTEGER DEFAULT 0  -- 0:not sent, 1:sent
            )
            """)
            
            # Create indexes for better performance
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_baseline_path ON baseline_files(file_path)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_path ON change_logs(file_path)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_logs_time ON change_logs(detected_at)")
            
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
                detected_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                change_info['path'],
                change_info['event_type'],
                change_info.get('old_hash'),
                change_info.get('new_hash'),
                change_info.get('old_size'),
                change_info.get('new_size'),
                change_info.get('old_permissions'),
                change_info.get('new_permissions'),
                change_info['detected_at']
            ))
            conn.commit()

class AutoDeploy:
    def __init__(self):
        self.base_dir = Path(__file__).parent.absolute()
        self.required_dirs = ["logs", "config"]
        self.log_file = self.base_dir / "logs" / "fim.log"
        self.required_files = {
            "config/fim_config.yaml": self._gen_config_template(),
            "config/fim_logging.yaml": self._gen_logging_template(),
            "fim.db": ""  # Empty file, will be initialized by DatabaseManager
        }
        self.permissions = {
            "config/": 0o750,
            "config/fim_config.yaml": 0o640,
            "config/fim_logging.yaml": 0o640,
            "logs/": 0o750,
            "logs/fim.log": 0o644,
            "fim.db": 0o660
        }

    def _gen_config_template(self):
        return f"""# File Integrity Monitoring Configuration (Auto-generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})
# Modify these settings before running the monitor!

# Directories to monitor (recursive)
watch_dirs:
  - /path/to/your/dir  # ← Replace with real directory
  - /another/dir       # ← Add more as needed

# Individual files to monitor
watch_files:
  - /etc/passwd        # ← Example system critical file
  - /your/important/file

# Exclusion patterns (regex)
exclude_patterns:
  - \\.log$
  - \\.tmp$

# Email alert configuration (requires app password)
email:
  enabled: false       # ← Set to true to enable
  smtp_server: smtp.qq.com
  port: 465
  user: your_email@qq.com
  password: "Get app password from email provider"  # ← Not your email password!
  receivers:
    - alert@yourdomain.com

# Database configuration
database:
  path: {self.base_dir}/fim.db
"""

    def _gen_logging_template(self):
        return f"""# Logging configuration (Auto-generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')})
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
  fim:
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
            db_path = self.base_dir / "fim.db"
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
        print("🔥 FILE INTEGRITY MONITOR Setup Wizard".center(70))
        print("="*70 + "\033[0m")
        
        print(dedent(f"""
        \033[1;32m✅ Environment ready! Follow these steps:\033[0m

        \033[1;34m1. Must modify monitoring configuration\033[0m
        \033[33mvim {self.base_dir}/config/fim_config.yaml\033[0m
        • Find \033[1;33mwatch_dirs\033[0m and replace with your real directories
        • For email alerts, modify the \033[1;33memail\033[0m section

        \033[1;34m2. Optional logging adjustments\033[0m
        \033[33mvim {self.base_dir}/config/fim_logging.yaml\033[0m
        • Change log level (DEBUG/INFO/WARNING)

        \033[1;34m3. Start monitoring service\033[0m
        \033[1;33mpython3 {self.base_dir}/enhanced_file_monitor.py\033[0m
        \033[2m(Add sudo for system directories)\033[0m

        \033[1;31m⚠️ Important Notes:\033[0m
        • For QQ email, use \033[1;31mapp password\033[0m (not your email password!)
          Get it from: https://service.mail.qq.com/cgi-bin/help?subtype=1&&id=28&&no=1001256
        • Root privileges needed for system file monitoring
        """))
        
        print("\033[1;36m" + "="*70)
        print("After configuration, restart the program to begin monitoring".center(70))
        print("="*70 + "\033[0m\n")

class FileMonitor(FileSystemEventHandler):
    def __init__(self, config_path):
        self.config = self._load_config(config_path)
        self.logger = logging.getLogger('fim.monitor')
        self.db = DatabaseManager(str(Path(config_path).parent.parent / "fim.db"))
        self.notifier = EmailNotifier(self.config)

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
                    self.db.log_change({
                        'path': str(filepath),
                        'event_type': 'modified',
                        'old_hash': baseline['file_hash'],
                        'new_hash': current_meta['hash'],
                        'old_size': baseline['file_size'],
                        'new_size': current_meta['size'],
                        'old_permissions': baseline['permissions'],
                        'new_permissions': current_meta['permissions'],
                        'detected_at': time.time()
                    })
                    self.logger.warning(
                        f"File modified: {filepath} - Changes: {', '.join(changes.keys())}"
                    )
                    # 添加邮件通知
                subject = f"文件修改告警: {filepath}"
                message = f"""
                检测到文件被修改:
                文件路径: {filepath}
                修改时间: {datetime.now()}
                变更类型: {', '.join(changes.keys())}
                
                详细信息:
                - 旧哈希: {baseline['file_hash']}
                - 新哈希: {current_meta['hash']}
                - 大小变化: {baseline['file_size']} -> {current_meta['size']} bytes
                - 权限变化: {baseline['permissions']} -> {current_meta['permissions']}
                """
                self.notifier.send_alert(subject, message)
            else:
                # New file, add to baseline
                self.db.update_baseline(current_meta)
                self.db.log_change({
                    'path': str(filepath),
                    'event_type': 'created',
                    'new_hash': current_meta['hash'],
                    'new_size': current_meta['size'],
                    'new_permissions': current_meta['permissions'],
                    'detected_at': time.time()
                })
                # 添加新文件创建邮件通知
                subject = f"文件创建告警: {filepath}"
                message = f"""
                检测到新文件创建:
                文件路径: {filepath}
                创建时间: {datetime.now()}
                
                文件信息:
                - 文件哈希: {current_meta['hash']}
                - 文件大小: {current_meta['size']} bytes
                - 文件权限: {current_meta['permissions']}
                - 最后修改: {datetime.fromtimestamp(current_meta['last_modified'])}
                """
                self.notifier.send_alert(subject, message)
                self.logger.info(f"New file added to baseline: {filepath}")
                
        except Exception as e:
            self.logger.error(f"Integrity check failed: {filepath} - {str(e)}")
    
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
                    'detected_at': time.time()
                })
                # 添加邮件通知
                subject = f"文件删除告警: {event.src_path}"
                message = f"""
                检测到文件被删除:
                文件路径: {event.src_path}
                删除时间: {datetime.now()}
                
                文件信息:
                - 文件哈希: {baseline['file_hash']}
                - 文件大小: {baseline['file_size']} bytes
                - 文件权限: {baseline['permissions']}
                - 最后修改: {datetime.fromtimestamp(baseline['last_modified'])}
                """
                self.notifier.send_alert(subject, message)
            self.logger.warning(f"File deleted: {event.src_path}")

def main():
    deployer = AutoDeploy()
    
    # First run detection
    db_file = deployer.base_dir / "fim.db"
    is_first_run = not db_file.exists() or os.path.getsize(db_file) == 0
    
    if is_first_run:
        if deployer.setup_environment():
            deployer.show_config_guide()
            sys.exit(0)
        else:
            print("\033[1;31m❌ Initialization failed! Check errors or run manually:\033[0m")
            print("\033[33msudo chown -R $USER:$USER {}\033[0m".format(deployer.base_dir))
            sys.exit(1)
    
    # Load logging config
    try:
        with open(deployer.base_dir / "config/fim_logging.yaml") as f:
            logging.config.dictConfig(yaml.safe_load(f))
    except Exception as e:
        print("\n\033[1;31m⚠️ Error: Failed to load logging config!\033[0m")
        print(f"\033[33mCheck {deployer.base_dir}/config/fim_logging.yaml exists and is valid\033[0m")
        print(f"Error details: {str(e)}")
        sys.exit(1)
    
    # Startup message
    print("\n\033[1;36m" + "="*70)
    print("🔒 File Integrity Monitoring Service".center(70))
    print("="*70 + "\033[0m")
    
    try:
        config_path = deployer.base_dir / "config/fim_config.yaml"
        if not config_path.exists():
            print("\033[1;31m❌ Error: Config file missing!\033[0m")
            print(f"\033[33mCreate and configure {config_path}\033[0m")
            print("Or delete fim.db to restart setup wizard")
            sys.exit(1)
            
        with open(config_path) as f:
            config = yaml.safe_load(f)
            
        print("\033[1;32m✓ Current monitoring configuration:\033[0m")
        print(f"• Monitored directories: {len(config.get('watch_dirs', []))}")
        print(f"• Monitored files: {len(config.get('watch_files', []))}")
        print(f"• Exclusion patterns: {len(config.get('exclude_patterns', []))}")
        print(f"• Email alerts: {'Enabled' if config.get('email', {}).get('enabled', False) else 'Disabled'}")
        
        print("\n\033[1;34m🔄 Starting monitoring service...\033[0m")
        print("\033[2m(Press Ctrl+C to stop)\033[0m")
        print("\033[1;36m" + "="*70 + "\033[0m\n")
        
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
                print(f"\033[33m⚠ Warning: Directory not found - {path}\033[0m")
        
        # Monitor individual files
        for path in config.get('watch_files', []):
            if Path(path).exists():
                observer.schedule(event_handler, os.path.dirname(path), recursive=False)
                monitored_paths += 1
                logging.info(f"Monitoring file: {path}")
            else:
                logging.warning(f"File not found: {path}")
                print(f"\033[33m⚠ Warning: File not found - {path}\033[0m")
        
        if monitored_paths == 0:
            print("\033[1;31m❌ Error: No valid paths to monitor!\033[0m")
            print("\033[33mCheck watch_dirs and watch_files in config\033[0m")
            sys.exit(1)
            
        observer.start()
        logging.info(f"Monitoring service started (watching {monitored_paths} paths)")
        
        while True:
            time.sleep(1)
            
    except yaml.YAMLError as e:
        print("\n\033[1;31m❌ Config file syntax error!\033[0m")
        print(f"\033[33mCheck YAML syntax in {config_path}\033[0m")
        print(f"Error details: {str(e)}")
        sys.exit(1)
    except KeyboardInterrupt:
        observer.stop()
        observer.join()
        print("\n\033[1;36m" + "="*70)
        print("🛑 Monitoring service stopped".center(70))
        print("="*70 + "\033[0m")
        logging.info("Monitoring service stopped")
    except Exception as e:
        logging.critical(f"Monitoring error: {str(e)}")
        print("\n\033[1;31m❌ Monitoring service error!\033[0m")
        print(f"\033[33mSee details in log: {deployer.log_file}\033[0m")
        sys.exit(1)

if __name__ == "__main__":
    main()