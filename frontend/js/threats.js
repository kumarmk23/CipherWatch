let currentPage = 1;
let totalPages = 1;
let currentThreatId = null;

document.addEventListener('DOMContentLoaded', () => {
    const user = JSON.parse(localStorage.getItem('cw_user'));
    if(!user) { window.location.href = 'index.html'; return; }

    document.getElementById('filterIP').addEventListener('keypress', function (e) {
        if (e.key === 'Enter') { currentPage = 1; loadThreatsTable(); }
    });
    document.getElementById('filterSeverity').addEventListener('change', function () {
        currentPage = 1; loadThreatsTable();
    });
    document.getElementById('filterLogFile').addEventListener('change', function () {
        currentPage = 1; loadThreatsTable();
    });

    populateLogFileFilter();
    loadThreatsTable();
});

async function populateLogFileFilter() {
    try {
        const res = await fetchAPI('/logs');
        const select = document.getElementById('filterLogFile');
        // /api/logs returns data as a plain array, not data.logs
        const logs = Array.isArray(res.data) ? res.data : (res.data.logs || []);
        if (!logs.length) return;
        logs.forEach(log => {
            const opt = document.createElement('option');
            opt.value = log.id;
            opt.textContent = log.original_name;
            select.appendChild(opt);
        });
    } catch(e) {
        console.error('Could not load log file list:', e);
    }
}

async function loadThreatsTable() {
    try {
        const sev = document.getElementById('filterSeverity').value;
        const ip = document.getElementById('filterIP').value;
        const logFileId = document.getElementById('filterLogFile').value;

        let url = `/threats?page=${currentPage}`;
        if(sev) url += `&severity=${sev}`;
        if(ip) url += `&ip=${encodeURIComponent(ip)}`;
        if(logFileId) url += `&log_file_id=${logFileId}`;
        
        const res = await fetchAPI(url);
        
        const tbody = document.getElementById('threatsTable');
        if(!tbody) return;
        
        if(!res.data.threats || res.data.threats.length === 0) {
            tbody.innerHTML = '<tr><td colspan="7" style="text-align:center; padding:2rem; color:var(--text-secondary)">No threats found matching criteria.</td></tr>';
            return;
        }
        
        totalPages = res.data.pages;
        document.getElementById('pageInfo').textContent = `Showing page ${res.data.current_page} of ${totalPages} (Total: ${res.data.total})`;
        document.getElementById('btnPrev').disabled = currentPage <= 1;
        document.getElementById('btnNext').disabled = currentPage >= totalPages;
        
        tbody.innerHTML = res.data.threats.map(t => {
            const date = new Date(t.timestamp).toLocaleString();
            let status = '';
            if(t.is_false_positive) status = '<span class="badge low" style="color:var(--text-primary); border-color:var(--text-secondary)">FP</span>';
            else if(t.reviewed) status = '<span class="badge success" style="background:rgba(0,230,118,0.2); color:var(--accent-success); border:1px solid var(--accent-success);">Reviewed</span>';
            else status = '<span class="badge medium">New</span>';
            
            return `
                <tr>
                    <td><span class="badge ${t.severity.toLowerCase()}">${t.severity}</span></td>
                    <td>${t.threat_type}</td>
                    <td class="mono">${t.source_ip || 'N/A'}</td>
                    <td class="mono" style="max-width:200px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${t.target_endpoint}</td>
                    <td class="mono" style="font-size:0.85rem">${date}</td>
                    <td>${status}</td>
                    <td>
                        <button class="btn" style="padding:0.25rem 0.5rem;" onclick="viewThreat(${t.id})"><i data-lucide="eye" style="width:16px;height:16px;"></i></button>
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

function changePage(delta) {
    const newPage = currentPage + delta;
    if(newPage >= 1 && newPage <= totalPages) {
        currentPage = newPage;
        loadThreatsTable();
    }
}

async function viewThreat(id) {
    try {
        const res = await fetchAPI(`/threats/${id}`);
        const t = res.data;
        currentThreatId = t.id;
        
        document.getElementById('mdlIP').textContent = t.source_ip || 'N/A';
        document.getElementById('mdlEndpoint').textContent = t.target_endpoint || 'N/A';
        document.getElementById('mdlDesc').textContent = t.description;
        document.getElementById('mdlRaw').textContent = t.raw_log_line || 'No raw line available';
        
        document.getElementById('threatModal').classList.add('active');
        
        const reviewedBtn = document.getElementById('btnMarkReviewed');
        const fpBtn = document.getElementById('btnMarkFP');
        
        if(t.reviewed) { reviewedBtn.style.opacity = '0.5'; reviewedBtn.disabled = true; }
        else { reviewedBtn.style.opacity = '1'; reviewedBtn.disabled = false; }
        
        if(t.is_false_positive) { fpBtn.style.opacity = '0.5'; fpBtn.disabled = true; }
        else { fpBtn.style.opacity = '1'; fpBtn.disabled = false; }
        
    } catch(e) {
        console.error(e);
    }
}

async function markReviewed() {
    if(!currentThreatId) return;
    try {
        await fetchAPI(`/threats/${currentThreatId}/review`, { method: 'PATCH' });
        showToast('Marked as reviewed', 'success');
        document.getElementById('threatModal').classList.remove('active');
        loadThreatsTable();
    } catch(e) {}
}

async function markFalsePositive() {
    if(!currentThreatId) return;
    try {
        await fetchAPI(`/threats/${currentThreatId}/false-positive`, { method: 'PATCH' });
        showToast('Marked as false positive', 'success');
        document.getElementById('threatModal').classList.remove('active');
        loadThreatsTable();
    } catch(e) {}
}
