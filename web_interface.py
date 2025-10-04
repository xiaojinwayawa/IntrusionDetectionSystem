#!/usr/bin/env python3
"""
Intrusion Detection System Web Interface
入侵检测系统Web界面 - 文件完整性监控 + 进程异常检测
"""

import os
import sys
import json
import time
import threading
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, flash
from werkzeug.security import generate_password_hash, check_password_hash
import yaml

# 导入入侵检测系统模块
from intrusion_detection_system import FileMonitor, DatabaseManager, EmailNotifier, AutoDeploy, ProcessMonitor

app = Flask(__name__)
app.secret_key = 'intrusion_detection_system_2024_secret_key'

# 全局变量
monitor_thread = None
monitor_active = False
monitor_config = None
db_manager = None

class WebAuth:
    def __init__(self, db_path):
        self.db_path = db_path
        self._init_auth_db()
    
    def _init_auth_db(self):
        """初始化认证数据库"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'admin',
                created_at REAL NOT NULL,
                last_login REAL
            )
            """)
            
            # 创建默认管理员账户
            cursor.execute("SELECT COUNT(*) FROM users")
            if cursor.fetchone()[0] == 0:
                default_password = generate_password_hash('admin123')
                cursor.execute("""
                INSERT INTO users (username, password_hash, role, created_at)
                VALUES (?, ?, ?, ?)
                """, ('admin', default_password, 'admin', time.time()))
            
            conn.commit()
    
    def authenticate(self, username, password):
        """用户认证"""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            
            if user and check_password_hash(user['password_hash'], password):
                # 更新最后登录时间
                cursor.execute("UPDATE users SET last_login = ? WHERE id = ?", 
                             (time.time(), user['id']))
                conn.commit()
                return dict(user)
            return None
    
    def create_user(self, username, password, role='admin'):
        """创建新用户"""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            password_hash = generate_password_hash(password)
            cursor.execute("""
            INSERT INTO users (username, password_hash, role, created_at)
            VALUES (?, ?, ?, ?)
            """, (username, password_hash, role, time.time()))
            conn.commit()
            return cursor.lastrowid

class MonitorController:
    def __init__(self):
        self.monitor = None
        self.observer = None
        self.is_running = False
    
    def start_monitoring(self, config_path):
        """启动监控服务"""
        global monitor_active
        try:
            from watchdog.observers import Observer
            
            self.monitor = FileMonitor(config_path)
            self.observer = Observer()
            
            # 监控目录
            for path in self.monitor.config.get('watch_dirs', []):
                if Path(path).exists():
                    self.observer.schedule(self.monitor, path, recursive=True)
            
            # 监控文件
            for path in self.monitor.config.get('watch_files', []):
                if Path(path).exists():
                    self.observer.schedule(self.monitor, os.path.dirname(path), recursive=False)
            
            self.observer.start()
            self.is_running = True
            monitor_active = True
            return True
        except Exception as e:
            print(f"启动监控失败: {str(e)}")
            return False
    
    def stop_monitoring(self):
        """停止监控服务"""
        global monitor_active
        try:
            if self.observer:
                self.observer.stop()
                self.observer.join()
            self.is_running = False
            monitor_active = False
            return True
        except Exception as e:
            print(f"停止监控失败: {str(e)}")
            return False

# 初始化认证系统
auth_db_path = Path(__file__).parent / "auth.db"
web_auth = WebAuth(str(auth_db_path))
monitor_controller = MonitorController()

@app.route('/')
def index():
    """主页 - 登录页面"""
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('login.html')

@app.route('/login', methods=['POST'])
def login():
    """用户登录"""
    username = request.form.get('username')
    password = request.form.get('password')
    
    user = web_auth.authenticate(username, password)
    if user:
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        flash('登录成功！欢迎进入赛博监控系统', 'success')
        return redirect(url_for('dashboard'))
    else:
        flash('用户名或密码错误', 'error')
        return redirect(url_for('index'))

@app.route('/logout')
def logout():
    """用户登出"""
    session.clear()
    flash('已安全退出系统', 'info')
    return redirect(url_for('index'))

@app.route('/dashboard')
def dashboard():
    """主控制面板"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    # 获取系统状态
    system_status = {
        'monitor_active': monitor_active,
        'config_loaded': monitor_config is not None,
        'db_connected': db_manager is not None
    }
    
    return render_template('dashboard.html', 
                         username=session['username'],
                         system_status=system_status)

@app.route('/api/system/status')
def api_system_status():
    """获取系统状态API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    # 获取监控统计
    stats = get_monitoring_stats()
    
    return jsonify({
        'monitor_active': monitor_active,
        'stats': stats,
        'timestamp': time.time()
    })

@app.route('/api/events/recent')
def api_recent_events():
    """获取最近事件API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    limit = request.args.get('limit', 50, type=int)
    events = get_recent_events(limit)
    
    return jsonify({
        'events': events,
        'count': len(events)
    })

@app.route('/api/monitor/start', methods=['POST'])
def api_start_monitor():
    """启动监控API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    global monitor_config, db_manager
    
    try:
        # 加载配置
        config_path = Path(__file__).parent / "config" / "fim_config.yaml"
        if not config_path.exists():
            return jsonify({'error': '配置文件不存在'}), 400
        
        with open(config_path) as f:
            monitor_config = yaml.safe_load(f)
        
        # 初始化数据库
        db_path = Path(__file__).parent / "fim.db"
        db_manager = DatabaseManager(str(db_path))
        
        # 启动监控
        success = monitor_controller.start_monitoring(config_path)
        
        if success:
            return jsonify({'message': '监控服务启动成功', 'status': 'success'})
        else:
            return jsonify({'error': '监控服务启动失败', 'status': 'error'})
    
    except Exception as e:
        return jsonify({'error': f'启动失败: {str(e)}', 'status': 'error'})

@app.route('/api/monitor/stop', methods=['POST'])
def api_stop_monitor():
    """停止监控API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        success = monitor_controller.stop_monitoring()
        
        if success:
            return jsonify({'message': '监控服务已停止', 'status': 'success'})
        else:
            return jsonify({'error': '停止监控服务失败', 'status': 'error'})
    
    except Exception as e:
        return jsonify({'error': f'停止失败: {str(e)}', 'status': 'error'})

@app.route('/settings')
def settings():
    """设置页面"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    # 加载当前配置
    config_path = Path(__file__).parent / "config" / "fim_config.yaml"
    current_config = {}
    if config_path.exists():
        with open(config_path) as f:
            current_config = yaml.safe_load(f)
    
    return render_template('settings.html', 
                         username=session['username'],
                         config=current_config)

@app.route('/events')
def events():
    """事件日志页面"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    return render_template('events.html', username=session['username'])

@app.route('/processes')
def processes():
    """进程监控页面"""
    if 'user_id' not in session:
        return redirect(url_for('index'))
    
    return render_template('processes.html', username=session['username'])

@app.route('/api/processes/current')
def api_current_processes():
    """获取当前进程列表API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        import psutil
        processes = []
        
        for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'cpu_percent', 'memory_percent', 'create_time']):
            try:
                proc_info = proc.info
                if proc_info['name']:
                    processes.append({
                        'pid': proc_info['pid'],
                        'name': proc_info['name'],
                        'cmdline': ' '.join(proc_info['cmdline']) if proc_info['cmdline'] else '',
                        'cpu_percent': round(proc_info['cpu_percent'], 1),
                        'memory_percent': round(proc_info['memory_percent'], 1),
                        'create_time': datetime.fromtimestamp(proc_info['create_time']).strftime('%Y-%m-%d %H:%M:%S')
                    })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # 按CPU使用率排序
        processes.sort(key=lambda x: x['cpu_percent'], reverse=True)
        
        return jsonify({
            'success': True,
            'processes': processes[:50]  # 只返回前50个进程
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/processes/events')
def api_process_events():
    """获取进程事件API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        if not db_manager:
            return jsonify({'error': 'Database not initialized'}), 500
        
        # 获取最近24小时的进程事件
        with sqlite3.connect(db_manager.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("""
            SELECT * FROM process_events 
            WHERE detected_at > ? 
            ORDER BY detected_at DESC 
            LIMIT 100
            """, (time.time() - 86400,))  # 24小时前
            
            events = []
            for row in cursor.fetchall():
                events.append({
                    'id': row['id'],
                    'pid': row['pid'],
                    'process_name': row['process_name'],
                    'cmdline': row['cmdline'],
                    'event_type': row['event_type'],
                    'cpu_percent': row['cpu_percent'],
                    'memory_percent': row['memory_percent'],
                    'detected_at': datetime.fromtimestamp(row['detected_at']).strftime('%Y-%m-%d %H:%M:%S'),
                    'alert_sent': bool(row['alert_sent'])
                })
        
        return jsonify({
            'success': True,
            'events': events
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/processes/kill', methods=['POST'])
def api_kill_process():
    """终止进程API"""
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    
    try:
        data = request.get_json()
        pid = data.get('pid')
        
        if not pid:
            return jsonify({'error': 'PID is required'}), 400
        
        import psutil
        proc = psutil.Process(pid)
        proc.terminate()
        
        return jsonify({
            'success': True,
            'message': f'Process {pid} terminated successfully'
        })
    except psutil.NoSuchProcess:
        return jsonify({'error': 'Process not found'}), 404
    except psutil.AccessDenied:
        return jsonify({'error': 'Access denied'}), 403
    except Exception as e:
        return jsonify({'error': str(e)}), 500

def get_monitoring_stats():
    """获取监控统计信息"""
    if not db_manager:
        return {}
    
    try:
        with sqlite3.connect(db_manager.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            
            # 总事件数
            cursor.execute("SELECT COUNT(*) FROM change_logs")
            total_events = cursor.fetchone()[0]
            
            # 今日事件数
            today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
            cursor.execute("SELECT COUNT(*) FROM change_logs WHERE detected_at >= ?", 
                         (today.timestamp(),))
            today_events = cursor.fetchone()[0]
            
            # 按类型统计
            cursor.execute("""
            SELECT event_type, COUNT(*) as count 
            FROM change_logs 
            GROUP BY event_type
            """)
            event_types = {row['event_type']: row['count'] for row in cursor.fetchall()}
            
            # 监控文件数
            cursor.execute("SELECT COUNT(*) FROM baseline_files")
            monitored_files = cursor.fetchone()[0]
            
            return {
                'total_events': total_events,
                'today_events': today_events,
                'event_types': event_types,
                'monitored_files': monitored_files
            }
    except Exception as e:
        print(f"获取统计信息失败: {str(e)}")
        return {}

def get_recent_events(limit=50):
    """获取最近事件"""
    if not db_manager:
        return []
    
    try:
        with sqlite3.connect(db_manager.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("""
            SELECT * FROM change_logs 
            ORDER BY detected_at DESC 
            LIMIT ?
            """, (limit,))
            
            events = []
            for row in cursor.fetchall():
                event = dict(row)
                event['detected_at'] = datetime.fromtimestamp(event['detected_at']).strftime('%Y-%m-%d %H:%M:%S')
                events.append(event)
            
            return events
    except Exception as e:
        print(f"获取事件失败: {str(e)}")
        return []

if __name__ == '__main__':
    # 创建必要的目录
    Path(__file__).parent.mkdir(exist_ok=True)
    (Path(__file__).parent / "templates").mkdir(exist_ok=True)
    (Path(__file__).parent / "static").mkdir(exist_ok=True)
    (Path(__file__).parent / "static" / "css").mkdir(exist_ok=True)
    (Path(__file__).parent / "static" / "js").mkdir(exist_ok=True)
    
    print("\n🚀 启动入侵检测系统Web界面...")
    print("🌐 访问地址: http://localhost:5000")
    print("👤 默认账户: admin / admin123")
    print("🛡️ 功能: 文件完整性监控 + 进程异常检测")
    print("=" * 50)
    
    app.run(host='0.0.0.0', port=5000, debug=True)
