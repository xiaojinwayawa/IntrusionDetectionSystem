// Settings JavaScript - 系统设置功能

// 页面加载完成后初始化
document.addEventListener('DOMContentLoaded', function() {
    initSettingsPage();
    bindEventListeners();
    startUptimeCounter();
});

// 初始化设置页面
function initSettingsPage() {
    console.log('⚙️ 初始化系统设置页面...');
    
    // 加载当前配置
    loadCurrentConfig();
}

// 绑定事件监听器
function bindEventListeners() {
    // 监控配置表单
    document.getElementById('monitor-config-form').addEventListener('submit', saveMonitorConfig);
    
    // 邮件配置表单
    document.getElementById('email-config-form').addEventListener('submit', saveEmailConfig);
    
    // 危险操作按钮
    document.getElementById('clear-events').addEventListener('click', clearEvents);
    document.getElementById('reset-config').addEventListener('click', resetConfig);
    document.getElementById('export-logs').addEventListener('click', exportLogs);
    
    // 邮件启用开关
    document.getElementById('email-enabled').addEventListener('change', toggleEmailFields);
}

// 加载当前配置
function loadCurrentConfig() {
    // 这里可以从服务器加载当前配置
    console.log('加载当前配置...');
}

// 保存监控配置
async function saveMonitorConfig(e) {
    e.preventDefault();
    
    const formData = {
        watch_dirs: document.getElementById('watch-dirs').value.split('\n').filter(line => line.trim()),
        watch_files: document.getElementById('watch-files').value.split('\n').filter(line => line.trim()),
        exclude_patterns: document.getElementById('exclude-patterns').value.split('\n').filter(line => line.trim())
    };
    
    try {
        showMessage('保存监控配置中...', 'info');
        
        // 这里应该发送到服务器保存
        await new Promise(resolve => setTimeout(resolve, 1000)); // 模拟保存
        
        showMessage('监控配置保存成功！', 'success');
        
    } catch (error) {
        console.error('保存监控配置失败:', error);
        showMessage('保存监控配置失败: ' + error.message, 'error');
    }
}

// 保存邮件配置
async function saveEmailConfig(e) {
    e.preventDefault();
    
    const formData = {
        enabled: document.getElementById('email-enabled').checked,
        smtp_server: document.getElementById('smtp-server').value,
        port: parseInt(document.getElementById('smtp-port').value),
        user: document.getElementById('email-user').value,
        password: document.getElementById('email-password').value,
        receivers: document.getElementById('email-receivers').value.split('\n').filter(line => line.trim())
    };
    
    // 验证配置
    if (formData.enabled) {
        if (!formData.smtp_server || !formData.user || !formData.password || formData.receivers.length === 0) {
            showMessage('请填写完整的邮件配置信息', 'error');
            return;
        }
    }
    
    try {
        showMessage('保存邮件配置中...', 'info');
        
        // 这里应该发送到服务器保存
        await new Promise(resolve => setTimeout(resolve, 1000)); // 模拟保存
        
        showMessage('邮件配置保存成功！', 'success');
        
    } catch (error) {
        console.error('保存邮件配置失败:', error);
        showMessage('保存邮件配置失败: ' + error.message, 'error');
    }
}

// 切换邮件字段显示
function toggleEmailFields() {
    const enabled = document.getElementById('email-enabled').checked;
    const emailFields = document.querySelectorAll('#email-config-form .form-group:not(:first-child)');
    
    emailFields.forEach(field => {
        field.style.opacity = enabled ? '1' : '0.5';
        field.style.pointerEvents = enabled ? 'auto' : 'none';
    });
}

// 清空事件日志
async function clearEvents() {
    if (!confirm('确定要清空所有事件日志吗？此操作不可恢复！')) {
        return;
    }
    
    try {
        showMessage('清空事件日志中...', 'info');
        
        // 这里应该发送到服务器执行
        await new Promise(resolve => setTimeout(resolve, 1000)); // 模拟操作
        
        showMessage('事件日志已清空！', 'success');
        
    } catch (error) {
        console.error('清空事件日志失败:', error);
        showMessage('清空事件日志失败: ' + error.message, 'error');
    }
}

// 重置配置
async function resetConfig() {
    if (!confirm('确定要重置所有配置到默认值吗？此操作不可恢复！')) {
        return;
    }
    
    try {
        showMessage('重置配置中...', 'info');
        
        // 这里应该发送到服务器执行
        await new Promise(resolve => setTimeout(resolve, 1000)); // 模拟操作
        
        showMessage('配置已重置！', 'success');
        
        // 重新加载页面
        setTimeout(() => {
            window.location.reload();
        }, 2000);
        
    } catch (error) {
        console.error('重置配置失败:', error);
        showMessage('重置配置失败: ' + error.message, 'error');
    }
}

// 导出日志
async function exportLogs() {
    try {
        showMessage('准备导出日志...', 'info');
        
        // 这里应该从服务器获取日志数据
        const logData = generateSampleLogData();
        
        // 创建下载链接
        const blob = new Blob([logData], { type: 'text/plain' });
        const url = window.URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cyber-monitor-logs-${new Date().toISOString().split('T')[0]}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        window.URL.revokeObjectURL(url);
        
        showMessage('日志导出成功！', 'success');
        
    } catch (error) {
        console.error('导出日志失败:', error);
        showMessage('导出日志失败: ' + error.message, 'error');
    }
}

// 生成示例日志数据
function generateSampleLogData() {
    const timestamp = new Date().toISOString();
    return `# Cyber File Monitor Log Export
# Generated: ${timestamp}
# System: Linux
# Version: v2.0.1

[${timestamp}] INFO: System started
[${timestamp}] INFO: Monitoring 5 directories, 3 files
[${timestamp}] WARNING: File modified: /etc/passwd
[${timestamp}] INFO: Alert sent for file modification
[${timestamp}] INFO: New file detected: /tmp/test.txt
[${timestamp}] WARNING: File deleted: /tmp/old_file.txt
[${timestamp}] INFO: Monitoring service running normally
`;
}

// 开始运行时间计数器
function startUptimeCounter() {
    const uptimeElement = document.getElementById('uptime');
    if (!uptimeElement) return;
    
    let startTime = Date.now();
    
    setInterval(() => {
        const elapsed = Date.now() - startTime;
        const seconds = Math.floor(elapsed / 1000);
        const minutes = Math.floor(seconds / 60);
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);
        
        let uptimeString = '';
        if (days > 0) uptimeString += `${days}天 `;
        if (hours % 24 > 0) uptimeString += `${hours % 24}小时 `;
        if (minutes % 60 > 0) uptimeString += `${minutes % 60}分钟 `;
        uptimeString += `${seconds % 60}秒`;
        
        uptimeElement.textContent = uptimeString;
    }, 1000);
}

// 显示消息
function showMessage(message, type = 'info') {
    if (window.cyberEffects && window.cyberEffects.showMessage) {
        window.cyberEffects.showMessage(message, type);
    } else {
        console.log(`[${type.toUpperCase()}] ${message}`);
    }
}

// 添加CSS样式
const settingsStyle = document.createElement('style');
settingsStyle.textContent = `
    .form-group {
        transition: all 0.3s ease;
    }
    
    .form-group.disabled {
        opacity: 0.5;
        pointer-events: none;
    }
    
    .cyber-textarea {
        font-family: monospace;
        font-size: 0.9rem;
    }
    
    .cyber-input:focus,
    .cyber-textarea:focus,
    .cyber-select:focus {
        border-color: #00ff88;
        box-shadow: 0 0 20px rgba(0, 255, 136, 0.3);
    }
    
    .danger-card {
        border-color: #ff4444;
    }
    
    .danger-card .card-header h2 {
        color: #ff4444;
    }
    
    .danger-actions {
        display: flex;
        gap: 1rem;
        flex-wrap: wrap;
    }
    
    .cyber-button.danger {
        background: linear-gradient(45deg, #ff4444, #cc3333);
    }
    
    .cyber-button.danger:hover {
        box-shadow: 0 0 20px rgba(255, 68, 68, 0.3);
    }
    
    .info-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 1.5rem;
    }
    
    .info-item {
        padding: 1rem;
        background: rgba(26, 26, 26, 0.5);
        border-radius: 8px;
        border: 1px solid #333;
        transition: all 0.3s ease;
    }
    
    .info-item:hover {
        transform: translateY(-2px);
        box-shadow: 0 0 20px rgba(0, 255, 136, 0.2);
    }
    
    .info-label {
        color: #ccc;
        font-size: 0.9rem;
        margin-bottom: 0.5rem;
    }
    
    .info-value {
        color: #fff;
        font-weight: 600;
    }
    
    .info-value.status-ok {
        color: #00ff88;
    }
    
    .form-row {
        display: grid;
        grid-template-columns: 1fr 1fr;
        gap: 1rem;
    }
    
    @media (max-width: 768px) {
        .form-row {
            grid-template-columns: 1fr;
        }
        
        .danger-actions {
            flex-direction: column;
        }
        
        .info-grid {
            grid-template-columns: 1fr;
        }
    }
`;
document.head.appendChild(settingsStyle);

console.log('✅ 设置页面JavaScript加载完成');
