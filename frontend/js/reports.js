let allThreats = [];

document.addEventListener('DOMContentLoaded', () => {
    const user = JSON.parse(localStorage.getItem('cw_user'));
    if(!user) { window.location.href = 'index.html'; return; }
    loadPreview();
});

async function loadPreview() {
    try {
        const res = await fetchAPI('/threats?page=1');
        allThreats = res.data.threats || [];
        
        const container = document.getElementById('previewContainer');
        if(!allThreats.length) {
            container.textContent = 'No threats to export.';
            return;
        }
        
        const total = res.data.total || allThreats.length;
        const header = `ID,Severity,Type,Source_IP,Target,Time\n`;
        const rows = allThreats.map(t =>
            `${t.id},${t.severity},"${t.threat_type}",${t.source_ip},"${t.target_endpoint}","${t.timestamp}"`
        ).join('\n');
        
        container.textContent = `# Preview (first 20 of ${total} total records — click Export to download all)\n\n` + header + rows;
    } catch(e) {
        console.error(e);
    }
}

function exportCSV() {
    // Call the real backend export endpoint — downloads ALL records, not just page 1
    const token = localStorage.getItem('cw_token');
    const link = document.createElement('a');
    link.href = 'http://localhost:5000/api/threats/export';
    link.setAttribute('download', `cipherwatch_threats_${Date.now()}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    showToast('Full export download started', 'success');
}

