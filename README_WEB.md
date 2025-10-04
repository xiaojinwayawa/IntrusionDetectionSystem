# 🔒 Cyber File Monitor Web Interface

## 赛博风格文件监控系统Web界面

一个现代化的、赛博朋克风格的文件完整性监控系统Web控制台，提供直观的用户界面来管理和监控文件系统安全。

## ✨ 特性

### 🎨 赛博风格界面
- **霓虹色彩方案**: 绿色、蓝色、粉色的赛博朋克配色
- **动态背景**: 网格动画和浮动粒子效果
- **发光效果**: 按钮、输入框和卡片的发光动画
- **响应式设计**: 支持桌面和移动设备

### 🔐 安全认证
- **用户登录系统**: 基于会话的认证机制
- **默认账户**: admin / admin123
- **角色管理**: 支持管理员和普通用户角色
- **安全会话**: 自动过期和登出功能

### 📊 实时监控面板
- **系统状态**: 实时显示监控服务状态
- **统计信息**: 总事件数、今日事件、监控文件数
- **事件类型分布**: 创建、修改、删除事件统计
- **最近事件**: 实时显示最新文件变更

### 🎛️ 系统控制
- **一键启停**: 通过Web界面启动/停止监控服务
- **配置管理**: 在线编辑监控配置
- **邮件设置**: 配置SMTP邮件告警
- **系统信息**: 显示系统版本、运行时间等

### 📋 事件管理
- **事件日志**: 完整的文件变更历史记录
- **事件详情**: 点击查看详细的事件信息
- **过滤功能**: 按事件类型过滤显示
- **分页浏览**: 支持大量事件数据的分页显示

## 🚀 快速开始

### 1. 安装依赖

```bash
# 安装Python依赖
pip install flask pyyaml watchdog

# 或使用国内镜像源
pip install flask pyyaml watchdog -i https://pypi.tuna.tsinghua.edu.cn/simple/
```

### 2. 准备配置文件

首先运行 `file_monitor.py` 生成配置文件：

```bash
python3 file_monitor.py
```

然后编辑 `config/fim_config.yaml` 配置监控路径和邮件设置。

### 3. 启动Web服务

```bash
# 使用启动器（推荐）
python3 start_web.py

# 或直接启动
python3 web_interface.py
```

### 4. 访问Web界面

打开浏览器访问: http://localhost:5000

- **用户名**: admin
- **密码**: admin123

## 📁 文件结构

```
├── web_interface.py          # Flask Web应用主文件
├── start_web.py             # Web服务启动器
├── file_monitor.py          # 文件监控核心模块
├── templates/               # HTML模板
│   ├── login.html          # 登录页面
│   ├── dashboard.html      # 控制面板
│   ├── events.html         # 事件日志
│   └── settings.html       # 系统设置
├── static/                 # 静态资源
│   ├── css/
│   │   └── cyber-style.css # 赛博风格样式
│   └── js/
│       ├── cyber-effects.js # 特效脚本
│       ├── dashboard.js    # 控制面板脚本
│       ├── events.js       # 事件页面脚本
│       └── settings.js     # 设置页面脚本
├── config/                 # 配置文件
│   ├── fim_config.yaml    # 监控配置
│   └── fim_logging.yaml   # 日志配置
└── logs/                  # 日志文件
    └── fim.log           # 系统日志
```

## 🎨 界面预览

### 登录页面
- 赛博朋克风格的登录界面
- 动态背景和粒子效果
- 发光输入框和按钮

### 控制面板
- 实时系统状态显示
- 统计信息卡片
- 一键启停监控服务
- 最近事件列表

### 事件日志
- 完整的事件历史记录
- 事件类型过滤
- 详细的事件信息模态框
- 分页浏览支持

### 系统设置
- 监控配置管理
- 邮件告警设置
- 系统信息显示
- 危险操作确认

## 🔧 配置说明

### 监控配置
```yaml
watch_dirs:
  - /path/to/your/directory    # 监控目录
  - /another/directory

watch_files:
  - /etc/passwd               # 监控文件
  - /etc/shadow

exclude_patterns:
  - \\.log$                   # 排除模式
  - \\.tmp$
```

### 邮件配置
```yaml
email:
  enabled: true               # 启用邮件告警
  smtp_server: smtp.qq.com   # SMTP服务器
  port: 465                  # 端口
  user: your_email@qq.com    # 发送邮箱
  password: "app_password"   # 应用密码
  receivers:                 # 接收邮箱
    - alert@yourdomain.com
```

## 🛡️ 安全特性

### 文件监控
- **实时监控**: 使用inotify/watchdog实时监控文件变化
- **完整性验证**: SHA256哈希验证文件完整性
- **权限检测**: 监控文件权限变化
- **自动备份**: 重要文件的自动备份机制

### 告警系统
- **分级告警**: CRITICAL、HIGH、MEDIUM、LOW四个安全等级
- **邮件通知**: 详细的邮件告警信息
- **防重复**: 每个事件只发送一次告警
- **安全建议**: 包含安全操作建议

### 系统安全
- **用户认证**: 基于会话的用户认证
- **权限控制**: 不同角色的权限管理
- **安全日志**: 完整的操作日志记录
- **配置保护**: 敏感配置信息保护

## 🎯 使用场景

### 系统管理员
- 监控系统关键文件（/etc/passwd, /etc/shadow等）
- 检测恶意文件修改
- 实时安全告警

### 开发团队
- 监控项目文件变更
- 代码完整性验证
- 部署文件监控

### 安全团队
- 入侵检测
- 文件完整性审计
- 合规性检查

## 🔄 API接口

### 系统状态
- `GET /api/system/status` - 获取系统状态
- `POST /api/monitor/start` - 启动监控
- `POST /api/monitor/stop` - 停止监控

### 事件管理
- `GET /api/events/recent` - 获取最近事件
- `GET /api/events/recent?limit=50&page=1&filter=all` - 分页获取事件

## 🐛 故障排除

### 常见问题

1. **无法启动Web服务**
   - 检查端口5000是否被占用
   - 确认Flask已正确安装

2. **登录失败**
   - 确认用户名密码正确（默认：admin/admin123）
   - 检查数据库文件权限

3. **监控服务无法启动**
   - 检查配置文件是否存在
   - 确认监控路径存在且有权限

4. **邮件发送失败**
   - 检查SMTP配置
   - 确认应用密码正确

### 日志查看
```bash
# 查看系统日志
tail -f logs/fim.log

# 查看Web服务日志
# 在浏览器开发者工具中查看控制台输出
```

## 📝 更新日志

### v2.0.1 (2024-01-XX)
- ✨ 新增赛博风格Web界面
- 🔐 添加用户认证系统
- 📊 实现实时监控面板
- 🎛️ 添加系统控制功能
- 📋 完善事件管理功能
- ⚙️ 添加配置管理界面

## 🤝 贡献

欢迎提交Issue和Pull Request来改进这个项目！

## 📄 许可证

本项目采用MIT许可证，详见LICENSE文件。

---

**🔒 Cyber File Monitor - 守护您的文件安全**
