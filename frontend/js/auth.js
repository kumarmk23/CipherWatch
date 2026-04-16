document.addEventListener('DOMContentLoaded', () => {
    const loginForm = document.getElementById('loginForm');
    if (loginForm) {
        initMatrixEffect();
        loginForm.addEventListener('submit', handleLogin);
    }
});

async function handleLogin(e) {
    e.preventDefault();
    const btn = e.target.querySelector('button');
    const originalText = btn.textContent;
    btn.textContent = 'AUTHENTICATING...';
    btn.disabled = true;
    
    try {
        const username = document.getElementById('username').value;
        const password = document.getElementById('password').value;
        
        const res = await fetchAPI('/auth/login', {
            method: 'POST',
            body: JSON.stringify({ username, password })
        });
        
        // Success
        showToast('Access Granted. Initiating secure session...', 'success');
        
        // Setup local storage or minimal session client side info
        localStorage.setItem('cw_user', JSON.stringify(res.data));
        
        setTimeout(() => {
            window.location.href = 'dashboard.html';
        }, 1000);
        
    } catch (err) {
        btn.textContent = originalText;
        btn.disabled = false;
        const card = document.getElementById('loginCard');
        card.style.animation = 'shake 0.4s';
        setTimeout(() => card.style.animation = '', 400);
    }
}

// Simple matrix rain effect
function initMatrixEffect() {
    const canvas = document.getElementById('matrix-canvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    
    function resizeCanvas() {
        canvas.width = window.innerWidth;
        canvas.height = window.innerHeight;
    }
    
    window.addEventListener('resize', resizeCanvas);
    resizeCanvas();
    
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*'.split('');
    const fontSize = 14;
    let columns = canvas.width / fontSize;
    const drops = [];
    
    for(let x = 0; x < columns; x++) drops[x] = 1;
    
    function draw() {
        ctx.fillStyle = 'rgba(10, 14, 26, 0.05)';
        ctx.fillRect(0, 0, canvas.width, canvas.height);
        
        ctx.fillStyle = '#00d4ff'; // Cyan
        ctx.font = fontSize + 'px "JetBrains Mono"';
        
        for(let i = 0; i < drops.length; i++) {
            // Random character string
            const text = chars[Math.floor(Math.random() * chars.length)];
            
            // x = i*fontSize, y = value of drops[i]*fontSize
            ctx.fillText(text, i * fontSize, drops[i] * fontSize);
            
            // Sending the drop back to the top randomly after it has crossed the screen
            if(drops[i] * fontSize > canvas.height && Math.random() > 0.975) {
                drops[i] = 0;
            }
            // Incrementing Y coordinate
            drops[i]++;
        }
    }
    setInterval(draw, 33);
}

// Global logout function
async function logout() {
    try {
        await fetchAPI('/auth/logout', { method: 'POST' });
        localStorage.removeItem('cw_user');
        window.location.href = 'index.html';
    } catch(e) {
        localStorage.removeItem('cw_user');
        window.location.href = 'index.html';
    }
}
