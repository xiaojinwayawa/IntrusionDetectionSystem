// Cyber File Monitor - 赛博风格特效

document.addEventListener('DOMContentLoaded', function() {
    // 初始化所有特效
    initCyberEffects();
    initParticleAnimation();
    initInputEffects();
    initButtonEffects();
});

// 初始化赛博特效
function initCyberEffects() {
    // 添加全局鼠标跟随效果
    document.addEventListener('mousemove', function(e) {
        createMouseTrail(e.clientX, e.clientY);
    });
    
    // 添加键盘音效（可选）
    document.addEventListener('keydown', function(e) {
        if (e.key === 'Enter' || e.key === ' ') {
            createRippleEffect(e.target);
        }
    });
}

// 鼠标轨迹效果
function createMouseTrail(x, y) {
    const trail = document.createElement('div');
    trail.className = 'mouse-trail';
    trail.style.cssText = `
        position: fixed;
        left: ${x}px;
        top: ${y}px;
        width: 4px;
        height: 4px;
        background: #00ff88;
        border-radius: 50%;
        pointer-events: none;
        z-index: 9999;
        animation: trailFade 0.5s ease-out forwards;
    `;
    
    document.body.appendChild(trail);
    
    setTimeout(() => {
        trail.remove();
    }, 500);
}

// 粒子动画
function initParticleAnimation() {
    const particles = document.querySelectorAll('.particle');
    
    particles.forEach((particle, index) => {
        // 随机化粒子位置和动画延迟
        const randomX = Math.random() * 100;
        const randomY = Math.random() * 100;
        const randomDelay = Math.random() * 6;
        
        particle.style.left = randomX + '%';
        particle.style.top = randomY + '%';
        particle.style.animationDelay = randomDelay + 's';
        
        // 添加鼠标悬停效果
        particle.addEventListener('mouseenter', function() {
            this.style.transform = 'scale(2)';
            this.style.background = '#ff0088';
        });
        
        particle.addEventListener('mouseleave', function() {
            this.style.transform = 'scale(1)';
            this.style.background = '#00ff88';
        });
    });
}

// 输入框特效
function initInputEffects() {
    const inputs = document.querySelectorAll('.cyber-input');
    
    inputs.forEach(input => {
        // 聚焦效果
        input.addEventListener('focus', function() {
            this.parentElement.classList.add('focused');
            createInputGlow(this);
        });
        
        // 失焦效果
        input.addEventListener('blur', function() {
            this.parentElement.classList.remove('focused');
        });
        
        // 输入效果
        input.addEventListener('input', function() {
            if (this.value.length > 0) {
                this.classList.add('has-value');
            } else {
                this.classList.remove('has-value');
            }
        });
    });
}

// 按钮特效
function initButtonEffects() {
    const buttons = document.querySelectorAll('.cyber-button');
    
    buttons.forEach(button => {
        // 点击波纹效果
        button.addEventListener('click', function(e) {
            createRippleEffect(this, e);
        });
        
        // 悬停效果
        button.addEventListener('mouseenter', function() {
            this.style.transform = 'translateY(-2px) scale(1.05)';
        });
        
        button.addEventListener('mouseleave', function() {
            this.style.transform = 'translateY(0) scale(1)';
        });
    });
}

// 创建输入框发光效果
function createInputGlow(input) {
    const glow = document.createElement('div');
    glow.className = 'input-glow';
    glow.style.cssText = `
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        bottom: 0;
        border-radius: 8px;
        background: linear-gradient(45deg, transparent, rgba(0, 255, 136, 0.1), transparent);
        pointer-events: none;
        animation: inputGlow 2s ease-in-out infinite;
    `;
    
    input.parentElement.style.position = 'relative';
    input.parentElement.appendChild(glow);
    
    setTimeout(() => {
        glow.remove();
    }, 2000);
}

// 创建波纹效果
function createRippleEffect(element, event) {
    const ripple = document.createElement('div');
    const rect = element.getBoundingClientRect();
    const size = Math.max(rect.width, rect.height);
    const x = event ? event.clientX - rect.left - size / 2 : rect.width / 2 - size / 2;
    const y = event ? event.clientY - rect.top - size / 2 : rect.height / 2 - size / 2;
    
    ripple.style.cssText = `
        position: absolute;
        left: ${x}px;
        top: ${y}px;
        width: ${size}px;
        height: ${size}px;
        background: rgba(255, 255, 255, 0.3);
        border-radius: 50%;
        transform: scale(0);
        animation: ripple 0.6s ease-out;
        pointer-events: none;
    `;
    
    element.style.position = 'relative';
    element.style.overflow = 'hidden';
    element.appendChild(ripple);
    
    setTimeout(() => {
        ripple.remove();
    }, 600);
}

// 创建消息提示
function showMessage(message, type = 'info', duration = 3000) {
    const messageContainer = document.querySelector('.message-container') || createMessageContainer();
    
    const messageEl = document.createElement('div');
    messageEl.className = `cyber-message ${type}`;
    
    const icon = type === 'success' ? '✅' : type === 'error' ? '❌' : 'ℹ️';
    
    messageEl.innerHTML = `
        <div class="message-icon">${icon}</div>
        <span>${message}</span>
    `;
    
    messageContainer.appendChild(messageEl);
    
    // 自动移除
    setTimeout(() => {
        messageEl.style.animation = 'slideOut 0.3s ease forwards';
        setTimeout(() => {
            messageEl.remove();
        }, 300);
    }, duration);
}

// 创建消息容器
function createMessageContainer() {
    const container = document.createElement('div');
    container.className = 'message-container';
    document.body.appendChild(container);
    return container;
}

// 添加CSS动画
const style = document.createElement('style');
style.textContent = `
    @keyframes trailFade {
        0% {
            opacity: 1;
            transform: scale(1);
        }
        100% {
            opacity: 0;
            transform: scale(0);
        }
    }
    
    @keyframes inputGlow {
        0%, 100% {
            opacity: 0;
        }
        50% {
            opacity: 1;
        }
    }
    
    @keyframes ripple {
        0% {
            transform: scale(0);
            opacity: 1;
        }
        100% {
            transform: scale(1);
            opacity: 0;
        }
    }
    
    @keyframes slideOut {
        from {
            transform: translateX(0);
            opacity: 1;
        }
        to {
            transform: translateX(100%);
            opacity: 0;
        }
    }
    
    .input-group.focused .cyber-input {
        border-color: #00ff88;
        box-shadow: 0 0 20px rgba(0, 255, 136, 0.3);
    }
    
    .cyber-input.has-value {
        border-color: #00ff88;
    }
    
    .mouse-trail {
        position: fixed;
        pointer-events: none;
        z-index: 9999;
    }
`;
document.head.appendChild(style);

// 导出函数供其他脚本使用
window.cyberEffects = {
    showMessage,
    createRippleEffect,
    createInputGlow
};
