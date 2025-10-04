// Dashboard JavaScript - 控制面板功能

let systemStatus = {
    monitor_active: false,
    stats: {},
    lastUpdate: null
};

// 页面加载完成后初始化
document.addEventListener('DOMContentLoaded', function() {
    initDashboard();
    startStatusUpdates();
    bindEventListeners();
});

// 初始化仪表板
function initDashboard() {
    console.log('🚀 初始化赛博监控仪表板...');
    
    // 加载初始数据
    loadSystemStatus();
    loadRecentEvents();
    
    // 设置自动刷新
    setInterval(loadSystemStatus, 5000); // 每5秒更新状态
    setInterval(loadRecentEvents, 10000); // 每10秒更新事件
}

// 绑定事件监听器
function bindEventListeners() {
    // 启动监控按钮
    document.getElementById('start-monitor').addEventListener('click', startMonitoring);
    
    // 停止监控按钮
    document.getElementById('stop-monitor').addEventListener('click', stopMonitoring);
    
    // 刷新按钮
    document.querySelectorAll('[id*="refresh"]').forEach(btn => {
        btn.addEventListener('click', function() {
            loadSystemStatus();
            loadRecentEvents();
        });
    });
}

// 启动监控
async function startMonitoring() {
    const button = document.getElementById('start-monitor');
    const originalText = button.innerHTML;
    
    // 显示加载状态
    button.innerHTML = '<i class="fas fa-spinner fa-spin"></i><span>启动中...</span>';
    button.disabled = true;
    
    try {
        const response = await fetch('/api/monitor/start', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            }
        });
        
        const result = await response.json();
        
        if (result.status === 'success') {
            showMessage(result.message, 'success');
            updateMonitorStatus(true);
        } else {
            showMessage(result.error, 'error');
        }
    } catch (error) {
        console.error('启动监控失败:', error);
        showMessage('启动监控失败: ' + error.message, 'error');
    } finally {
        // 恢复按钮状态
        button.innerHTML = originalText;
        button.disabled = false;
    }
}

// 停止监控
async function stopMonitoring() {
    const button = document.getElementById('stop-monitor');
    const originalText = button.innerHTML;
    
    // 显示加载状态
    button.innerHTML = '<i class="fas fa-spinner fa-spin"></i><span>停止中...</span>';
    button.disabled = true;
    
    try {
        const response = await fetch('/api/monitor/stop', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            }
        });
        
        const result = await response.json();
        
        if (result.status === 'success') {
            showMessage(result.message, 'success');
            updateMonitorStatus(false);
        } else {
            showMessage(result.error, 'error');
        }
    } catch (error) {
        console.error('停止监控失败:', error);
        showMessage('停止监控失败: ' + error.message, 'error');
    } finally {
        // 恢复按钮状态
        button.innerHTML = originalText;
        button.disabled = false;
    }
}

// 加载系统状态
async function loadSystemStatus() {
    try {
        const response = await fetch('/api/system/status');
        const data = await response.json();
        
        if (data.error) {
            console.error('获取系统状态失败:', data.error);
            return;
        }
        
        systemStatus = data;
        updateDashboard(data);
        
    } catch (error) {
        console.error('加载系统状态失败:', error);
    }
}

// 加载最近事件
async function loadRecentEvents() {
    try {
        const response = await fetch('/api/events/recent?limit=10');
        const data = await response.json();
        
        if (data.error) {
            console.error('获取事件失败:', data.error);
            return;
        }
        
        updateRecentEvents(data.events);
        
    } catch (error) {
        console.error('加载事件失败:', error);
    }
}

// 更新仪表板
function updateDashboard(data) {
    // 更新监控状态
    updateMonitorStatus(data.monitor_active);
    
    // 更新统计信息
    if (data.stats) {
        updateStats(data.stats);
    }
    
    // 更新最后更新时间
    document.getElementById('last-update').textContent = new Date().toLocaleTimeString();
}

// 更新监控状态
function updateMonitorStatus(isActive) {
    const statusElement = document.getElementById('monitor-status');
    const startButton = document.getElementById('start-monitor');
    const stopButton = document.getElementById('stop-monitor');
    
    if (isActive) {
        statusElement.textContent = '运行中';
        statusElement.className = 'status-active';
        startButton.disabled = true;
        stopButton.disabled = false;
    } else {
        statusElement.textContent = '已停止';
        statusElement.className = 'status-inactive';
        startButton.disabled = false;
        stopButton.disabled = true;
    }
}

// 更新统计信息
function updateStats(stats) {
    // 总事件数
    document.getElementById('total-events').textContent = stats.total_events || 0;
    
    // 今日事件数
    document.getElementById('today-events').textContent = stats.today_events || 0;
    
    // 监控文件数
    document.getElementById('monitored-files').textContent = stats.monitored_files || 0;
    
    // 发送告警数（计算已发送的告警）
    const alertsSent = (stats.event_types?.created || 0) + 
                      (stats.event_types?.modified || 0) + 
                      (stats.event_types?.deleted || 0);
    document.getElementById('alerts-sent').textContent = alertsSent;
    
    // 更新事件类型统计
    updateEventTypes(stats.event_types || {});
}

// 更新事件类型统计
function updateEventTypes(eventTypes) {
    document.getElementById('created-count').textContent = eventTypes.created || 0;
    document.getElementById('modified-count').textContent = eventTypes.modified || 0;
    document.getElementById('deleted-count').textContent = eventTypes.deleted || 0;
}

// 更新最近事件列表
function updateRecentEvents(events) {
    const eventsList = document.getElementById('recent-events-list');
    
    if (!events || events.length === 0) {
        eventsList.innerHTML = '<div class="no-events">暂无事件</div>';
        return;
    }
    
    eventsList.innerHTML = events.map(event => createEventItem(event)).join('');
}

// 创建事件项
function createEventItem(event) {
    const eventTypeClass = event.event_type;
    const eventIcon = getEventIcon(event.event_type);
    const securityLevel = getSecurityLevel(event.event_type, event.file_path);
    
    return `
        <div class="event-item" onclick="showEventDetails(${event.id})">
            <div class="event-time">${event.detected_at}</div>
            <div class="event-type-badge ${eventTypeClass}">
                ${eventIcon} ${getEventTypeName(event.event_type)}
            </div>
            <div class="event-path" title="${event.file_path}">
                ${truncatePath(event.file_path, 50)}
            </div>
            <div class="security-level ${securityLevel.toLowerCase()}">
                ${securityLevel}
            </div>
        </div>
    `;
}

// 获取事件图标
function getEventIcon(eventType) {
    const icons = {
        'created': '📁',
        'modified': '📝',
        'deleted': '🗑️'
    };
    return icons[eventType] || '❓';
}

// 获取事件类型名称
function getEventTypeName(eventType) {
    const names = {
        'created': '创建',
        'modified': '修改',
        'deleted': '删除'
    };
    return names[eventType] || eventType;
}

// 获取安全等级
function getSecurityLevel(eventType, filePath) {
    const criticalPaths = ['/etc/passwd', '/etc/shadow', '/etc/sudoers', '/etc/hosts'];
    const systemPaths = ['/etc/', '/usr/bin/', '/usr/sbin/', '/bin/', '/sbin/'];
    
    if (criticalPaths.some(path => filePath.includes(path))) {
        return 'CRITICAL';
    } else if (systemPaths.some(path => filePath.includes(path))) {
        return 'HIGH';
    } else if (eventType === 'deleted') {
        return 'MEDIUM';
    } else {
        return 'LOW';
    }
}

// 截断路径显示
function truncatePath(path, maxLength) {
    if (path.length <= maxLength) {
        return path;
    }
    return '...' + path.slice(-maxLength + 3);
}

// 显示事件详情
function showEventDetails(eventId) {
    // 这里可以打开模态框显示详细信息
    console.log('显示事件详情:', eventId);
    showMessage('事件详情功能开发中...', 'info');
}

// 开始状态更新
function startStatusUpdates() {
    // 每5秒更新一次状态
    setInterval(() => {
        loadSystemStatus();
    }, 5000);
    
    // 每10秒更新一次事件
    setInterval(() => {
        loadRecentEvents();
    }, 10000);
}

// 显示消息（使用cyber-effects.js中的函数）
function showMessage(message, type = 'info') {
    if (window.cyberEffects && window.cyberEffects.showMessage) {
        window.cyberEffects.showMessage(message, type);
    } else {
        console.log(`[${type.toUpperCase()}] ${message}`);
    }
}

// 添加CSS样式
const dashboardStyle = document.createElement('style');
dashboardStyle.textContent = `
    .status-active {
        color: #00ff88;
        font-weight: bold;
    }
    
    .status-inactive {
        color: #ff4444;
        font-weight: bold;
    }
    
    .no-events {
        text-align: center;
        color: #888;
        padding: 2rem;
        font-style: italic;
    }
    
    .security-level {
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    
    .security-level.critical {
        background: rgba(255, 68, 68, 0.2);
        color: #ff4444;
    }
    
    .security-level.high {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
    }
    
    .security-level.medium {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
    }
    
    .security-level.low {
        background: rgba(0, 255, 136, 0.2);
        color: #00ff88;
    }
    
    .event-item {
        cursor: pointer;
        transition: all 0.3s ease;
    }
    
    .event-item:hover {
        background: rgba(0, 255, 136, 0.1);
        transform: translateX(5px);
    }
    
    .cyber-button:disabled {
        opacity: 0.6;
        cursor: not-allowed;
        transform: none !important;
    }
    
    .cyber-button:disabled:hover {
        transform: none !important;
        box-shadow: none;
    }
`;
document.head.appendChild(dashboardStyle);

console.log('✅ 仪表板JavaScript加载完成');
