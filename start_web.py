#!/usr/bin/env python3
"""
Cyber File Monitor Web Interface Launcher
赛博文件监控系统Web界面启动器
"""

import os
import sys
import subprocess
from pathlib import Path

def check_dependencies():
    """检查依赖项"""
    # 包名和导入名的映射
    package_mapping = {
        'flask': 'flask',
        'pyyaml': 'yaml',  # PyYAML包导入时使用yaml
        'watchdog': 'watchdog'
    }
    missing_packages = []
    
    for package_name, import_name in package_mapping.items():
        try:
            __import__(import_name)
        except ImportError:
            missing_packages.append(package_name)
    
    if missing_packages:
        print("❌ 缺少以下依赖包:")
        for package in missing_packages:
            print(f"   - {package}")
        print("\n请运行以下命令安装:")
        print(f"pip install {' '.join(missing_packages)}")
        return False
    
    return True

def create_directories():
    """创建必要的目录"""
    directories = ['templates', 'static/css', 'static/js', 'config', 'logs']
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f"✅ 创建目录: {directory}")

def main():
    """主函数"""
    print("\n" + "="*60)
    print("🚀 赛博文件监控系统 Web界面启动器")
    print("="*60)
    
    # 检查依赖项
    print("\n📦 检查依赖项...")
    if not check_dependencies():
        sys.exit(1)
    print("✅ 所有依赖项已安装")
    
    # 创建目录
    print("\n📁 创建目录结构...")
    create_directories()
    
    # 检查配置文件
    config_file = Path("config/fim_config.yaml")
    if not config_file.exists():
        print(f"\n⚠️  配置文件不存在: {config_file}")
        print("请先运行 file_monitor.py 生成配置文件，或手动创建配置文件")
        print("示例配置:")
        print("""
watch_dirs:
  - /path/to/your/directory

watch_files:
  - /etc/passwd

exclude_patterns:
  - \\.log$
  - \\.tmp$

email:
  enabled: false
  smtp_server: smtp.qq.com
  port: 465
  user: your_email@qq.com
  password: "your_app_password"
  receivers:
    - alert@yourdomain.com
""")
        sys.exit(1)
    
    print("✅ 配置文件存在")
    
    # 启动Web服务
    print("\n🌐 启动Web服务...")
    print("访问地址: http://localhost:5000")
    print("默认账户: admin / admin123")
    print("按 Ctrl+C 停止服务")
    print("\n" + "="*60)
    
    try:
        # 导入并启动Web应用
        from web_interface import app
        app.run(host='0.0.0.0', port=5000, debug=True)
    except KeyboardInterrupt:
        print("\n\n🛑 Web服务已停止")
    except Exception as e:
        print(f"\n❌ 启动失败: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()
