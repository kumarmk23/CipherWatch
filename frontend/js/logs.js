document.addEventListener('DOMContentLoaded', () => {
    const user = JSON.parse(localStorage.getItem('cw_user'));
    if(!user) { window.location.href = 'index.html'; return; }
    
    initDragAndDrop();
    loadLogsTable();
    
    // Auto refresh logs table every 10s if we assume long processing
    setInterval(loadLogsTable, 10000);
});

function initDragAndDrop() {
    const dropZone = document.getElementById('uploadZone');
    const fileInput = document.getElementById('fileInput');
    
    if(!dropZone || !fileInput) return;
    
    ['dragenter', 'dragover', 'dragleave', 'drop'].forEach(eventName => {
        dropZone.addEventListener(eventName, preventDefaults, false);
    });
    
    function preventDefaults(e) { e.preventDefault(); e.stopPropagation(); }
    
    ['dragenter', 'dragover'].forEach(eventName => {
        dropZone.addEventListener(eventName, () => dropZone.classList.add('dragover'), false);
    });
    
    ['dragleave', 'drop'].forEach(eventName => {
        dropZone.addEventListener(eventName, () => dropZone.classList.remove('dragover'), false);
    });
    
    dropZone.addEventListener('drop', (e) => {
        const dt = e.dataTransfer;
        if(dt.files.length > 0) handleFileUpload(dt.files[0]);
    });
    
    fileInput.addEventListener('change', function() {
        if(this.files.length > 0) handleFileUpload(this.files[0]);
    });
}

function handleFileUpload(file) {
    const validExts = ['.log', '.txt', '.gz', '.zip'];
    const filename = file.name.toLowerCase();
    const ext = filename.substring(filename.lastIndexOf('.'));
    
    if(!validExts.includes(ext)) {
        showToast('Invalid file extension. Allowed: .log, .txt, .gz, .zip', 'error');
        return;
    }
    
    // No file size limit — parser reads files in chunks, so large files are handled safely.
    
    const formData = new FormData();
    formData.append('file', file);
    formData.append('log_type', document.getElementById('logTypeSelect').value || 'apache');
    
    const xhr = new XMLHttpRequest();
    xhr.open('POST', 'http://localhost:5000/api/logs/upload', true);
    xhr.withCredentials = true;
    
    document.getElementById('uploadProgress').style.display = 'block';
    const pb = document.getElementById('progressBar');
    const pbt = document.getElementById('progressText');
    
    xhr.upload.onprogress = function(e) {
        if(e.lengthComputable) {
            const percent = Math.round((e.loaded / e.total) * 100);
            pb.style.width = percent + '%';
            pbt.textContent = `Uploading... ${percent}%`;
        }
    };
    
    xhr.onload = function() {
        document.getElementById('uploadProgress').style.display = 'none';
        pb.style.width = '0%';
        if(xhr.status === 200) {
            showToast('File uploaded successfully. Processing started.', 'success');
            loadLogsTable();
        } else {
            showToast('Upload failed', 'error');
        }
    };
    
    xhr.onerror = function() {
        document.getElementById('uploadProgress').style.display = 'none';
        showToast('Network error during upload', 'error');
    };
    
    xhr.send(formData);
}

async function loadLogsTable() {
    try {
        const res = await fetchAPI('/logs');
        const tbody = document.getElementById('logsTable');
        if(!tbody) return;
        
        if(!res.data || res.data.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding:2rem; color:var(--text-secondary)">No logs uploaded yet.</td></tr>';
            return;
        }
        
        tbody.innerHTML = res.data.map(l => {
            const sizeMB = (l.file_size / (1024*1024)).toFixed(2);
            const date = new Date(l.uploaded_at).toLocaleString();
            let statusBadge = '';
            
            if(l.status === 'processing') {
                const percent = l.total_lines > 0 ? Math.round((l.parsed_lines / l.total_lines) * 100) : 0;
                statusBadge = `
                    <div style="min-width:140px">
                        <span class="badge medium">Processing</span>
                        <div class="progress-container">
                            <div class="progress-bar-fill" style="width: ${percent}%"></div>
                        </div>
                        <span class="progress-text">${percent}% (${l.parsed_lines.toLocaleString()} lines)</span>
                    </div>
                `;
            }
            else if(l.status === 'done') {
                statusBadge = '<span class="badge success" style="background:rgba(0,230,118,0.2); color:var(--accent-success); border:1px solid var(--accent-success);">Done</span>';
            }
            else {
                statusBadge = `<span class="badge critical">${l.status}</span>`;
            }
            
            return `
                <tr>
                    <td><a href="#" onclick="viewRawLog(${l.id})" style="color:var(--text-primary); text-decoration:underline;">${l.original_name}</a></td>
                    <td><span class="badge low">${l.log_type}</span></td>
                    <td class="mono">${sizeMB} MB</td>
                    <td>${statusBadge}</td>
                    <td class="mono" style="font-size:0.85rem;">${date}</td>
                    <td>
                        <button class="btn" style="padding:0.25rem 0.5rem;" onclick="deleteLog(${l.id})"><i data-lucide="trash-2" style="width:16px;height:16px;" color="var(--accent-danger)"></i></button>
                    </td>
                </tr>
            `;
        }).join('');
        
        if (window.lucide) {
            lucide.createIcons();
        }
    } catch(e) {
        console.error(e);
    }
}

async function viewRawLog(id) {
    try {
        const res = await fetchAPI(`/logs/${id}/raw?page=1`);
        const modal = document.getElementById('logModal');
        const container = document.getElementById('rawLogContainer');
        
        if(modal && container) {
            container.innerHTML = res.data.lines.map(line => {
                let clz = 'raw-log-line';
                if(line.includes('404 ') || line.includes('403 ')) clz += ' warning';
                if(line.includes('500 ') || line.includes('FAILED')) clz += ' error';
                return `<div class="${clz}">${escapeHtml(line)}</div>`;
            }).join('');
            modal.classList.add('active');
        }
    } catch(e) {
        console.error(e);
    }
}

async function deleteLog(id) {
    if(!confirm("Are you sure you want to delete this log file and its detected threats?")) return;
    try {
        await fetchAPI(`/logs/${id}`, { method: 'DELETE' });
        showToast('Log deleted', 'success');
        loadLogsTable();
    } catch(e) {
        console.error(e);
    }
}

function escapeHtml(unsafe) {
    return unsafe
         .replace(/&/g, "&amp;")
         .replace(/</g, "&lt;")
         .replace(/>/g, "&gt;")
         .replace(/"/g, "&quot;")
         .replace(/'/g, "&#039;");
}
