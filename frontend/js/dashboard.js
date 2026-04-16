document.addEventListener('DOMContentLoaded', () => {
    // Check auth
    const user = JSON.parse(localStorage.getItem('cw_user'));
    if (!user) {
        window.location.href = 'index.html';
        return;
    }

    const nameDisplay = document.getElementById('userNameDisplay');
    if (nameDisplay) nameDisplay.textContent = user.username;

    loadDashboardData();

    // Set Chart.js defaults
    if (window.Chart) {
        Chart.defaults.color = '#7a8ba8';
        Chart.defaults.borderColor = '#1e2d45';
        Chart.defaults.font.family = '"JetBrains Mono", monospace';
    }
});

async function loadDashboardData() {
    try {
        const [statsRes, timelineRes, severityRes, threatsRes] = await Promise.all([
            fetchAPI('/dashboard/stats'),
            fetchAPI('/dashboard/timeline'),
            fetchAPI('/dashboard/severity-dist'),
            fetchAPI('/threats?page=1') // Get recent
        ]);

        // Populate stats
        animateValue(document.getElementById('stat-logs'), 0, statsRes.data.total_logs_analyzed, 1000);
        animateValue(document.getElementById('stat-threats'), 0, statsRes.data.total_threats, 1000);
        animateValue(document.getElementById('stat-critical'), 0, statsRes.data.critical_threats, 1000);
        animateValue(document.getElementById('stat-ips'), 0, statsRes.data.flagged_ips, 1000);

        if (statsRes.data.total_threats > 0) {
            const tc = document.getElementById('threatCard');
            if (tc) {
                tc.style.boxShadow = 'var(--glow-red)';
                tc.style.borderColor = 'rgba(255, 59, 92, 0.5)';
            }
        }

        // Populate Charts
        renderTimelineChart(timelineRes.data);
        renderSeverityChart(severityRes.data);

        // Populate recent threats
        renderRecentThreats(threatsRes.data.threats.slice(0, 10));

    } catch (e) {
        console.error("Dashboard load err:", e);
    }
}

function renderTimelineChart(data) {
    const ctx = document.getElementById('timelineChart');
    if (!ctx || !window.Chart) return;

    const labels = data.map(d => d.date);
    const counts = data.map(d => d.count);
    const maxVal = counts.length > 0 ? Math.max(...counts) : 0;

    new Chart(ctx, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Threats',
                data: counts,
                borderColor: '#00d4ff',
                backgroundColor: 'rgba(0, 212, 255, 0.1)',
                fill: true,
                tension: 0.4,
                pointRadius: 4,
                pointHoverRadius: 6
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                y: {
                    beginAtZero: true,
                    // Ensure the chart never collapses to 0-1 float range
                    suggestedMax: Math.max(maxVal + 1, 5),
                    ticks: {
                        // Nuclear option: rebuild tick list to integers only
                        stepSize: 1,
                        precision: 0,
                        callback: function(value) {
                            if (Number.isInteger(value) && value >= 0) return value;
                        }
                    },
                    afterBuildTicks: function(axis) {
                        // Strip any float ticks Chart.js may have sneaked in
                        axis.ticks = axis.ticks.filter(t => Number.isInteger(t.value));
                    }
                },
                x: {
                    ticks: {
                        maxTicksLimit: 10,
                        maxRotation: 45
                    }
                }
            }
        }
    });
}


function renderSeverityChart(data) {
    const ctx = document.getElementById('severityChart');
    if (!ctx || !window.Chart) return;

    new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Critical', 'High', 'Medium', 'Low'],
            datasets: [{
                data: [data.critical || 0, data.high || 0, data.medium || 0, data.low || 0],
                backgroundColor: ['#ff3b5c', '#ffb020', '#ffd54f', '#7c4dff'],
                borderWidth: 0
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '75%',
            plugins: { legend: { position: 'right' } }
        }
    });
}

function renderRecentThreats(threats) {
    const tbody = document.getElementById('recentThreatsTable');
    if (!tbody) return;

    if (!threats || threats.length === 0) {
        tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding:2rem; color:var(--text-secondary)">No threats detected recently.</td></tr>';
        return;
    }

    tbody.innerHTML = threats.map(t => {
        const date = new Date(t.timestamp).toLocaleString();
        return `
            <tr>
                <td><span class="badge ${t.severity.toLowerCase()}">${t.severity}</span></td>
                <td>${t.threat_type}</td>
                <td class="mono">${t.source_ip || 'N/A'}</td>
                <td class="mono" style="max-width:200px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">${t.target_endpoint}</td>
                <td class="mono" style="font-size:0.8rem">${date}</td>
            </tr>
        `;
    }).join('');
}
