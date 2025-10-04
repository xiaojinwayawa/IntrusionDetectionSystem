// Events JavaScript - 事件日志功能

let currentPage = 1;
let totalPages = 1;
let currentFilter = 'all';
let eventsData = [];

// 页面加载完成后初始化
document.addEventListener('DOMContentLoaded', function() {
    initEventsPage();
    bindEventListeners();
    loadEvents();
});

// 初始化事件页面
function initEventsPage() {
    console.log('📋 初始化事件日志页面...');
    
    // 设置初始状态
    updatePagination();
}

// 绑定事件监听器
function bindEventListeners() {
    // 事件过滤器
    document.getElementById('event-filter').addEventListener('change', function() {
        currentFilter = this.value;
        currentPage = 1;
        loadEvents();
    });
    
    // 刷新按钮
    document.getElementById('refresh-events').addEventListener('click', function() {
        loadEvents();
    });
    
    // 分页按钮
    document.getElementById('prev-page').addEventListener('click', function() {
        if (currentPage > 1) {
            currentPage--;
            loadEvents();
        }
    });
    
    document.getElementById('next-page').addEventListener('click', function() {
        if (currentPage < totalPages) {
            currentPage++;
            loadEvents();
        }
    });
    
    // 模态框关闭
    document.querySelector('.modal-close').addEventListener('click', function() {
        closeModal();
    });
    
    // 点击模态框背景关闭
    document.getElementById('event-modal').addEventListener('click', function(e) {
        if (e.target === this) {
            closeModal();
        }
    });
}

// 加载事件数据
async function loadEvents() {
    try {
        showLoading();
        
        const response = await fetch(`/api/events/recent?limit=50&page=${currentPage}&filter=${currentFilter}`);
        const data = await response.json();
        
        if (data.error) {
            console.error('获取事件失败:', data.error);
            showError('获取事件失败: ' + data.error);
            return;
        }
        
        eventsData = data.events || [];
        updateEventsTable(eventsData);
        updateEventCount(data.count || 0);
        
    } catch (error) {
        console.error('加载事件失败:', error);
        showError('加载事件失败: ' + error.message);
    }
}

// 更新事件表格
function updateEventsTable(events) {
    const tbody = document.getElementById('events-table-body');
    
    if (!events || events.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" class="no-events">暂无事件数据</td></tr>';
        return;
    }
    
    tbody.innerHTML = events.map(event => createEventRow(event)).join('');
}

// 创建事件行
function createEventRow(event) {
    const eventTypeClass = event.event_type;
    const eventIcon = getEventIcon(event.event_type);
    const securityLevel = getSecurityLevel(event.event_type, event.file_path);
    const securityClass = securityLevel.toLowerCase();
    
    return `
        <tr class="event-row" onclick="showEventDetails(${event.id})">
            <td class="event-time">${event.detected_at}</td>
            <td class="event-type">
                <span class="event-type-badge ${eventTypeClass}">
                    ${eventIcon} ${getEventTypeName(event.event_type)}
                </span>
            </td>
            <td class="event-path" title="${event.file_path}">
                <code>${truncatePath(event.file_path, 60)}</code>
            </td>
            <td class="security-level">
                <span class="security-badge ${securityClass}">${securityLevel}</span>
            </td>
            <td class="event-actions">
                <button class="action-btn" onclick="event.stopPropagation(); showEventDetails(${event.id})">
                    <i class="fas fa-eye"></i>
                </button>
            </td>
        </tr>
    `;
}

// 显示事件详情
async function showEventDetails(eventId) {
    try {
        const event = eventsData.find(e => e.id === eventId);
        if (!event) {
            showError('事件不存在');
            return;
        }
        
        const modal = document.getElementById('event-modal');
        const detailsContainer = document.getElementById('event-details');
        
        // 创建详情内容
        const details = createEventDetails(event);
        detailsContainer.innerHTML = details;
        
        // 显示模态框
        modal.style.display = 'block';
        
    } catch (error) {
        console.error('显示事件详情失败:', error);
        showError('显示事件详情失败: ' + error.message);
    }
}

// 创建事件详情内容
function createEventDetails(event) {
    const securityLevel = getSecurityLevel(event.event_type, event.file_path);
    const securityClass = securityLevel.toLowerCase();
    
    return `
        <div class="event-detail-header">
            <div class="event-type-large ${event.event_type}">
                <div class="type-icon">${getEventIcon(event.event_type)}</div>
                <div class="type-info">
                    <h3>${getEventTypeName(event.event_type)}</h3>
                    <div class="security-level ${securityClass}">${securityLevel}</div>
                </div>
            </div>
            <div class="event-time-large">${event.detected_at}</div>
        </div>
        
        <div class="event-detail-content">
            <div class="detail-section">
                <h4>文件信息</h4>
                <div class="detail-item">
                    <label>文件路径:</label>
                    <code>${event.file_path}</code>
                </div>
                ${event.new_size ? `
                <div class="detail-item">
                    <label>文件大小:</label>
                    <span>${formatFileSize(event.new_size)}</span>
                </div>
                ` : ''}
                ${event.new_permissions ? `
                <div class="detail-item">
                    <label>文件权限:</label>
                    <code>${event.new_permissions}</code>
                </div>
                ` : ''}
            </div>
            
            ${event.old_hash || event.new_hash ? `
            <div class="detail-section">
                <h4>哈希信息</h4>
                ${event.old_hash ? `
                <div class="detail-item">
                    <label>原始哈希:</label>
                    <code class="hash-value">${event.old_hash}</code>
                </div>
                ` : ''}
                ${event.new_hash ? `
                <div class="detail-item">
                    <label>当前哈希:</label>
                    <code class="hash-value">${event.new_hash}</code>
                </div>
                ` : ''}
            </div>
            ` : ''}
            
            ${event.old_size || event.new_size ? `
            <div class="detail-section">
                <h4>大小变化</h4>
                ${event.old_size ? `
                <div class="detail-item">
                    <label>原始大小:</label>
                    <span>${formatFileSize(event.old_size)}</span>
                </div>
                ` : ''}
                ${event.new_size ? `
                <div class="detail-item">
                    <label>当前大小:</label>
                    <span>${formatFileSize(event.new_size)}</span>
                </div>
                ` : ''}
            </div>
            ` : ''}
            
            ${event.old_permissions || event.new_permissions ? `
            <div class="detail-section">
                <h4>权限变化</h4>
                ${event.old_permissions ? `
                <div class="detail-item">
                    <label>原始权限:</label>
                    <code>${event.old_permissions}</code>
                </div>
                ` : ''}
                ${event.new_permissions ? `
                <div class="detail-item">
                    <label>当前权限:</label>
                    <code>${event.new_permissions}</code>
                </div>
                ` : ''}
            </div>
            ` : ''}
            
            <div class="detail-section">
                <h4>系统信息</h4>
                <div class="detail-item">
                    <label>事件ID:</label>
                    <span>${event.id}</span>
                </div>
                <div class="detail-item">
                    <label>告警状态:</label>
                    <span class="alert-status ${event.alert_sent ? 'sent' : 'pending'}">
                        ${event.alert_sent ? '已发送' : '待发送'}
                    </span>
                </div>
            </div>
        </div>
        
        <div class="event-detail-actions">
            <button class="cyber-button" onclick="closeModal()">
                <i class="fas fa-times"></i>
                <span>关闭</span>
            </button>
        </div>
    `;
}

// 关闭模态框
function closeModal() {
    const modal = document.getElementById('event-modal');
    modal.style.display = 'none';
}

// 更新事件计数
function updateEventCount(count) {
    document.getElementById('total-count').textContent = count;
}

// 更新分页
function updatePagination() {
    const prevBtn = document.getElementById('prev-page');
    const nextBtn = document.getElementById('next-page');
    const currentPageSpan = document.getElementById('current-page');
    const totalPagesSpan = document.getElementById('total-pages');
    
    // 更新按钮状态
    prevBtn.disabled = currentPage <= 1;
    nextBtn.disabled = currentPage >= totalPages;
    
    // 更新页码显示
    currentPageSpan.textContent = currentPage;
    totalPagesSpan.textContent = totalPages;
}

// 显示加载状态
function showLoading() {
    const tbody = document.getElementById('events-table-body');
    tbody.innerHTML = '<tr><td colspan="5" class="loading">加载中...</td></tr>';
}

// 显示错误信息
function showError(message) {
    const tbody = document.getElementById('events-table-body');
    tbody.innerHTML = `<tr><td colspan="5" class="error">${message}</td></tr>`;
}

// 工具函数
function getEventIcon(eventType) {
    const icons = {
        'created': '📁',
        'modified': '📝',
        'deleted': '🗑️'
    };
    return icons[eventType] || '❓';
}

function getEventTypeName(eventType) {
    const names = {
        'created': '文件创建',
        'modified': '文件修改',
        'deleted': '文件删除'
    };
    return names[eventType] || eventType;
}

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

function truncatePath(path, maxLength) {
    if (path.length <= maxLength) {
        return path;
    }
    return '...' + path.slice(-maxLength + 3);
}

function formatFileSize(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// 添加CSS样式
const eventsStyle = document.createElement('style');
eventsStyle.textContent = `
    .event-row {
        cursor: pointer;
        transition: all 0.3s ease;
    }
    
    .event-row:hover {
        background: rgba(0, 255, 136, 0.1);
    }
    
    .event-type-badge {
        padding: 0.25rem 0.75rem;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: 600;
        text-transform: uppercase;
        display: inline-flex;
        align-items: center;
        gap: 0.25rem;
    }
    
    .event-type-badge.created {
        background: rgba(0, 255, 136, 0.2);
        color: #00ff88;
    }
    
    .event-type-badge.modified {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
    }
    
    .event-type-badge.deleted {
        background: rgba(255, 68, 68, 0.2);
        color: #ff4444;
    }
    
    .security-badge {
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-size: 0.8rem;
        font-weight: 600;
        text-transform: uppercase;
    }
    
    .security-badge.critical {
        background: rgba(255, 68, 68, 0.2);
        color: #ff4444;
    }
    
    .security-badge.high {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
    }
    
    .security-badge.medium {
        background: rgba(255, 170, 0, 0.2);
        color: #ffaa00;
    }
    
    .security-badge.low {
        background: rgba(0, 255, 136, 0.2);
        color: #00ff88;
    }
    
    .action-btn {
        background: transparent;
        border: 1px solid #333;
        border-radius: 4px;
        color: #ccc;
        padding: 0.5rem;
        cursor: pointer;
        transition: all 0.3s ease;
    }
    
    .action-btn:hover {
        border-color: #00ff88;
        color: #00ff88;
    }
    
    .event-detail-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        margin-bottom: 2rem;
        padding-bottom: 1rem;
        border-bottom: 1px solid #333;
    }
    
    .event-type-large {
        display: flex;
        align-items: center;
        gap: 1rem;
    }
    
    .type-icon {
        font-size: 2rem;
    }
    
    .event-time-large {
        color: #888;
        font-size: 0.9rem;
    }
    
    .event-detail-content {
        margin-bottom: 2rem;
    }
    
    .detail-section {
        margin-bottom: 1.5rem;
    }
    
    .detail-section h4 {
        color: #00ff88;
        margin-bottom: 1rem;
        font-size: 1.1rem;
    }
    
    .detail-item {
        display: flex;
        margin-bottom: 0.5rem;
    }
    
    .detail-item label {
        min-width: 120px;
        color: #ccc;
        font-weight: 600;
    }
    
    .detail-item code {
        background: rgba(26, 26, 26, 0.8);
        padding: 0.25rem 0.5rem;
        border-radius: 4px;
        font-family: monospace;
    }
    
    .hash-value {
        word-break: break-all;
        font-size: 0.8rem;
    }
    
    .alert-status.sent {
        color: #00ff88;
    }
    
    .alert-status.pending {
        color: #ffaa00;
    }
    
    .event-detail-actions {
        display: flex;
        justify-content: flex-end;
        gap: 1rem;
    }
    
    .no-events, .error {
        text-align: center;
        color: #888;
        padding: 2rem;
        font-style: italic;
    }
    
    .error {
        color: #ff4444;
    }
    
    .loading {
        text-align: center;
        color: #888;
        padding: 2rem;
        font-style: italic;
    }
`;
document.head.appendChild(eventsStyle);

console.log('✅ 事件页面JavaScript加载完成');
