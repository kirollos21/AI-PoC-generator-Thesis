const API_BASE = 'http://localhost:8000/api/v1';

// Tab management
function showTab(tabName) {
    document.querySelectorAll('.tab').forEach(tab => tab.classList.remove('active'));
    document.querySelectorAll('.tab-content').forEach(content => content.classList.remove('active'));
    
    event.target.classList.add('active');
    document.getElementById(tabName + 'Tab').classList.add('active');
    
    // Load tab data
    if (tabName === 'workflows') loadWorkflows();
    if (tabName === 'metrics') loadMetrics();
    if (tabName === 'patterns') loadPatterns();
    if (tabName === 'cache') loadCache();
}

// Modal management
function showSubmitModal() {
    document.getElementById('submitModal').style.display = 'block';
}

function closeSubmitModal() {
    document.getElementById('submitModal').style.display = 'none';
}

// Load dashboard stats
async function loadDashboard() {
    try {
        const [currentMetrics, daily, cache] = await Promise.all([
            fetch(API_BASE + '/metrics/current').then(r => r.json()),
            fetch(API_BASE + '/metrics/daily').then(r => r.json()),
            fetch(API_BASE + '/cache/stats').then(r => r.json())
        ]);
        
        document.getElementById('activeWorkflows').textContent = currentMetrics.active_workflows;
        document.getElementById('successRate').textContent = (currentMetrics.success_rate * 100).toFixed(1) + '%';
        document.getElementById('totalCost').textContent = '$' + daily.total_cost.toFixed(2);
        document.getElementById('cacheHitRate').textContent = (cache.cache_hit_rate * 100).toFixed(1) + '%';
        
        document.getElementById('apiStatus').style.color = '#27ae60';
    } catch (error) {
        console.error('Error loading dashboard:', error);
        document.getElementById('apiStatus').style.color = '#e74c3c';
    }
}

// Load workflows
async function loadWorkflows() {
    try {
        const response = await fetch(API_BASE + '/workflows?page=1&page_size=20');
        const data = await response.json();
        
        const tbody = document.getElementById('workflowsList');
        tbody.innerHTML = '';
        
        if (data.workflows.length === 0) {
            tbody.innerHTML = '<tr><td colspan="6" class="loading">No workflows found</td></tr>';
            return;
        }
        
        data.workflows.forEach(workflow => {
            const row = document.createElement('tr');
            row.innerHTML = '<td>' + workflow.workflow_id + '</td>' +
                '<td>' + workflow.cve_id + '</td>' +
                '<td><span class="status-badge status-' + workflow.status + '">' + workflow.status + '</span></td>' +
                '<td>' + workflow.priority + '</td>' +
                '<td>' + new Date(workflow.submitted_at).toLocaleString() + '</td>' +
                '<td>' + (workflow.execution_time ? workflow.execution_time.toFixed(2) + 's' : '-') + '</td>';
            tbody.appendChild(row);
        });
    } catch (error) {
        console.error('Error loading workflows:', error);
    }
}

// Submit workflow
async function submitWorkflow(event) {
    event.preventDefault();
    
    const cveId = document.getElementById('cveId').value;
    const priority = document.getElementById('priority').value;
    
    try {
        const response = await fetch(API_BASE + '/workflows', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({ cve_id: cveId, priority: priority })
        });
        
        if (response.ok) {
            alert('Workflow submitted successfully!');
            closeSubmitModal();
            loadWorkflows();
            loadDashboard();
        } else {
            alert('Failed to submit workflow');
        }
    } catch (error) {
        console.error('Error submitting workflow:', error);
        alert('Error submitting workflow');
    }
}

// Auto-refresh
setInterval(() => {
    loadDashboard();
    const activeTab = document.querySelector('.tab.active');
    if (activeTab && activeTab.textContent.toLowerCase() === 'workflows') loadWorkflows();
}, 5000);

// Initial load
window.onload = () => {
    loadDashboard();
    loadWorkflows();
};

function loadMetrics() { console.log('Metrics tab'); }
function loadPatterns() { console.log('Patterns tab'); }
function loadCache() { console.log('Cache tab'); }
function clearCache() { console.log('Clear cache'); }
