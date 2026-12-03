// =========================================
// CLOUD SECURITY PLATFORM - APP.JS
// Production-Ready Application Logic
// =========================================

// Global State
let events = [];
let incidents = [];
let rules = [];
let currentView = 'overview';
let selectedIncident = null;
let analyticsEnabled = true;

// Initialize ML Engines
const anomalyDetector = new window.AnomalyDetector();
const ruleEngine = new window.RuleEngine();
const alertSystem = new window.AlertSystem();
const remediationEngine = new window.RemediationEngine();

// DOM Elements
const viewSections = document.querySelectorAll('.view-section');
const navItems = document.querySelectorAll('.nav-item');
const fileInput = document.getElementById('file-input');
const importLogsBtn = document.getElementById('import-logs-btn');
const pageTitle = document.getElementById('page-title');

// =========================================
// INITIALIZATION
// =========================================

document.addEventListener('DOMContentLoaded', () => {
  setupEventListeners();
  initializeRules();
  renderMetrics();
});

function setupEventListeners() {
  // Navigation
  navItems.forEach(item => {
    item.addEventListener('click', () => switchView(item.dataset.view));
  });

  // File import
  importLogsBtn.addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', handleFileImport);

  // Search
  document.getElementById('search-input').addEventListener('input', (e) => {
    filterAndRender(e.target.value);
  });

  // Filters
  document.getElementById('severity-filter').addEventListener('change', renderIncidents);
  document.getElementById('incident-severity-filter').addEventListener('change', renderIncidents);
  document.getElementById('incident-status-filter').addEventListener('change', renderIncidents);
  document.getElementById('event-type-filter').addEventListener('change', renderAuditLog);
  document.getElementById('event-search').addEventListener('input', renderAuditLog);

  // Settings
  document.getElementById('critical-threshold').addEventListener('input', (e) => {
    document.getElementById('critical-value').textContent = e.target.value;
  });

  // Export buttons
  document.getElementById('export-incidents').addEventListener('click', () => exportData('incidents'));
  document.getElementById('export-events').addEventListener('click', () => exportData('events'));
  document.getElementById('export-report').addEventListener('click', generateReport);
  document.getElementById('add-rule-btn').addEventListener('click', showAddRuleModal);
}

// =========================================
// VIEW MANAGEMENT
// =========================================

function switchView(view) {
  currentView = view;
  
  // Update active nav item
  navItems.forEach(item => item.classList.remove('active'));
  document.querySelector(`[data-view="${view}"]`).classList.add('active');
  
  // Update page title
  const titles = {
    'overview': 'Overview',
    'incidents': 'Security Incidents',
    'audit': 'Audit Log',
    'rules': 'Detection Rules',
    'export': 'Export & Reports',
    'settings': 'Settings'
  };
  pageTitle.textContent = titles[view] || 'Overview';
  
  // Show/hide sections
  viewSections.forEach(section => section.classList.remove('active'));
  document.getElementById(`${view}-view`).classList.add('active');
  
  // Render view content
  switch(view) {
    case 'overview':
      renderOverview();
      break;
    case 'incidents':
      renderIncidents();
      break;
    case 'audit':
      renderAuditLog();
      break;
    case 'rules':
      renderRules();
      break;
    case 'export':
      renderExport();
      break;
    case 'settings':
      renderSettings();
      break;
  }
}

// =========================================
// FILE IMPORT
// =========================================

function handleFileImport(e) {
  const file = e.target.files?.[0];
  if (!file) return;

  const reader = new FileReader();
  reader.onload = (event) => {
    try {
      const content = event.target?.result;
      let newEvents = [];

      if (file.name.endsWith('.json')) {
        const data = JSON.parse(content);
        newEvents = Array.isArray(data) ? data : data.Records || [data];
      } else if (file.name.endsWith('.csv')) {
        newEvents = parseCSV(content);
      }

      // Process events with ML
      newEvents.forEach((evt, idx) => {
        evt.id = `evt-${Date.now()}-${idx}`;
        evt.riskScore = anomalyDetector.calculateRiskScore(evt, events);
      });

      events.push(...newEvents);
      anomalyDetector.establishBaseline(events);
      
      // Generate incidents from anomalies
      generateIncidents();
      
      showToast(`✓ Imported ${newEvents.length} events`, 'success');
      renderMetrics();
      renderOverview();
    } catch (error) {
      showToast(`✗ Error: ${error.message}`, 'error');
    }
  };
  reader.readAsText(file);
  e.target.value = '';
}

function parseCSV(content) {
  const lines = content.trim().split('\n');
  if (lines.length < 2) return [];

  const headers = lines[0].split(',').map(h => h.trim().toLowerCase());
  const events = [];

  for (let i = 1; i < lines.length; i++) {
    const values = lines[i].split(',').map(v => v.trim());
    const event = {};

    headers.forEach((header, idx) => {
      event[header] = values[idx] || '';
    });

    // Normalize field names - map CSV columns to expected properties
    event.eventName = event.eventname || event.event || event.eventtype || '';
    event.identity = event.principalid || event.identity || event.principal || event.userid || '';
    event.sourceIp = event.sourceipaddress || event.sourceip || event.ip || '';
    event.time = event.timestamp || event.time || new Date().toISOString();
    event.location = event.awsregion || event.region || event.location || '';
    event.outcome = event.eventresult || event.outcome || event.result || event.status || '';
    event.resource = event.resourcename || event.resource || '';
    event.provider = event.eventsource || event.provider || 'AWS';

    events.push(event);
  }

  return events;
}

// =========================================
// INCIDENT GENERATION
// =========================================

function generateIncidents() {
  incidents = [];
  const processed = new Set();

  events.forEach(event => {
    if (processed.has(event.id)) return;

    const riskScore = event.riskScore || 0;
    if (riskScore < 40) return; // Skip low-risk events

    // Check detection rules
    ruleEngine.getRules().forEach(rule => {
      if (ruleEngine.evaluateRule(rule, event, events) && riskScore >= 60) {
        const relatedEvents = events.filter(e => 
          (e.identity === event.identity || e.sourceIp === event.sourceIp) && 
          e !== event
        ).slice(0, 10);

        const incident = {
          id: `incident-${incidents.length}`,
          title: rule.name,
          description: rule.description,
          severity: riskScore >= 80 ? 'Critical' : riskScore >= 60 ? 'High' : riskScore >= 40 ? 'Medium' : 'Low',
          riskScore: riskScore,
          eventType: rule.id,
          primaryEvent: event,
          relatedEvents: relatedEvents,
          timestamp: event.time,
          identity: event.identity,
          sourceIp: event.sourceIp,
          status: 'open',
          remediation: remediationEngine.getRemediation(rule.id.replace('rule-', '').toUpperCase())
        };

        if (!incidents.find(i => i.primaryEvent.id === event.id)) {
          incidents.push(incident);
          processed.add(event.id);
        }
      }
    });
  });

  // Update incident count badge
  const critical = incidents.filter(i => i.severity === 'Critical').length;
  document.getElementById('incident-badge').textContent = critical || '';
}

// =========================================
// RENDERING FUNCTIONS
// =========================================

function renderMetrics() {
  const critical = incidents.filter(i => i.severity === 'Critical').length;
  const high = incidents.filter(i => i.severity === 'High').length;
  const medium = incidents.filter(i => i.severity === 'Medium').length;

  document.getElementById('metric-critical').textContent = critical;
  document.getElementById('metric-high').textContent = high;
  document.getElementById('metric-medium').textContent = medium;
  document.getElementById('metric-total').textContent = events.length;
}

function renderOverview() {
  renderIncidents();
  renderActivityTimeline();
}

function renderIncidents() {
  const severityFilter = currentView === 'incidents' 
    ? document.getElementById('incident-severity-filter').value 
    : document.getElementById('severity-filter').value;

  let filtered = incidents;
  
  if (severityFilter) {
    if (severityFilter === 'Critical') {
      filtered = incidents.filter(i => i.severity === 'Critical');
    } else if (severityFilter === 'High') {
      filtered = incidents.filter(i => ['Critical', 'High'].includes(i.severity));
    } else if (severityFilter === 'Medium') {
      filtered = incidents.filter(i => ['Critical', 'High', 'Medium'].includes(i.severity));
    }
  }

  const container = currentView === 'incidents' 
    ? document.getElementById('incidents-list')
    : document.getElementById('overview-incidents');

  if (filtered.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <div class="empty-icon">🔍</div>
        <p>No incidents found</p>
      </div>
    `;
    return;
  }

  container.innerHTML = filtered.map(incident => `
    <div class="incident-item" onclick="selectIncident('${incident.id}')">
      <div class="incident-icon">${getSeverityIcon(incident.severity)}</div>
      <div class="incident-content">
        <div class="incident-title">${escapeHtml(incident.title)}</div>
        <div class="incident-meta">
          <span>🏷️ ${escapeHtml(incident.eventType)}</span>
          <span>📧 ${escapeHtml(incident.identity)}</span>
          <span>⏰ ${formatTime(incident.timestamp)}</span>
        </div>
      </div>
      <div class="incident-badge">
        <div class="severity-badge ${incident.severity.toLowerCase()}">
          ${incident.severity}
        </div>
        <div class="risk-score ${getSeverityClass(incident.riskScore)}">
          ${incident.riskScore}
        </div>
      </div>
    </div>
  `).join('');
}

function renderActivityTimeline() {
  const recentEvents = events
    .sort((a, b) => new Date(b.time) - new Date(a.time))
    .slice(0, 10);

  const container = document.getElementById('activity-timeline');

  if (recentEvents.length === 0) {
    container.innerHTML = `
      <div class="empty-state">
        <p>Import audit logs to see activity</p>
      </div>
    `;
    return;
  }

  container.innerHTML = recentEvents.map(evt => {
    const severity = evt.riskScore >= 80 ? 'Critical' : evt.riskScore >= 60 ? 'High' : evt.riskScore >= 40 ? 'Medium' : 'Low';
    return `
      <div class="timeline-item">
        <div class="timeline-dot"></div>
        <div class="timeline-content">
          <div class="timeline-time">${formatTime(evt.time)}</div>
          <div class="timeline-event">${escapeHtml(evt.eventname || evt.event || 'Unknown')}</div>
          <div class="timeline-detail">
            ${escapeHtml(evt.identity)} from ${escapeHtml(evt.sourceIp)} 
            <span style="color: var(--color-primary);">• Risk: ${evt.riskScore}/100</span>
          </div>
        </div>
      </div>
    `;
  }).join('');
}

function renderAuditLog() {
  const eventTypeFilter = document.getElementById('event-type-filter').value;
  const searchTerm = document.getElementById('event-search').value.toLowerCase();

  let filtered = events;

  if (eventTypeFilter) {
    filtered = filtered.filter(e => {
      const name = (e.eventname || e.event || '').toLowerCase();
      if (eventTypeFilter === 'login') return name.includes('login') || name.includes('signin');
      if (eventTypeFilter === 'iam') return name.includes('attach') || name.includes('policy') || name.includes('role');
      if (eventTypeFilter === 'resource') return name.includes('create') || name.includes('run') || name.includes('launch');
      if (eventTypeFilter === 'api') return !name.includes('login') && !name.includes('policy');
      return true;
    });
  }

  if (searchTerm) {
    filtered = filtered.filter(e => 
      (e.eventname || e.event || '').toLowerCase().includes(searchTerm) ||
      (e.identity || '').toLowerCase().includes(searchTerm) ||
      (e.sourceIp || '').includes(searchTerm)
    );
  }

  const tbody = document.getElementById('events-tbody');

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-cell">No events found</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.slice(0, 100).map(evt => `
    <tr onclick="showEventDetails('${evt.id}')">
      <td>${formatTime(evt.time)}</td>
      <td><strong>${escapeHtml(evt.eventname || evt.event || 'Unknown')}</strong></td>
      <td>${escapeHtml(evt.identity || 'Unknown')}</td>
      <td>${escapeHtml(evt.sourceIp || 'Unknown')}</td>
      <td>${escapeHtml(evt.outcome || 'Success')}</td>
      <td>
        <span style="color: ${getRiskColor(evt.riskScore)}; font-weight: 600;">
          ${evt.riskScore || 0}
        </span>
      </td>
      <td>
        <button class="btn-secondary" style="font-size: 11px; padding: 4px 8px;">View</button>
      </td>
    </tr>
  `).join('');
}

function renderRules() {
  const container = document.getElementById('rules-list');

  if (rules.length === 0) {
    rules = ruleEngine.getRules().map(rule => ({
      ...rule,
      enabled: true,
      triggers: 0
    }));
  }

  const ruleCounts = {};
  incidents.forEach(inc => {
    ruleCounts[inc.eventType] = (ruleCounts[inc.eventType] || 0) + 1;
  });

  container.innerHTML = rules.map(rule => `
    <div class="rules-card">
      <h3>${escapeHtml(rule.name)}</h3>
      <p>${escapeHtml(rule.description)}</p>
      <div style="display: flex; justify-content: space-between; align-items: center;">
        <div>
          <span class="rule-status">✓ Active</span>
          <div style="font-size: 11px; color: var(--text-muted); margin-top: 8px;">
            Triggered ${ruleCounts[rule.id] || 0} times
          </div>
        </div>
        <button class="btn-secondary" style="font-size: 11px;">Edit</button>
      </div>
    </div>
  `).join('');
}

function renderExport() {
  // Export options are static in HTML
}

function renderSettings() {
  // Settings are interactive in HTML
}

// =========================================
// INCIDENT SELECTION & DETAILS
// =========================================

function selectIncident(incidentId) {
  selectedIncident = incidents.find(i => i.id === incidentId);
  if (!selectedIncident) return;

  if (currentView === 'incidents') {
    showIncidentModal(selectedIncident);
  }
}

function showIncidentModal(incident) {
  const modal = document.getElementById('incident-modal');
  const modalTitle = document.getElementById('modal-title');
  const modalBody = document.getElementById('modal-body');

  modalTitle.textContent = incident.title;

  modalBody.innerHTML = `
    <div class="detail-section">
      <h3>Incident Summary</h3>
      <div class="detail-grid">
        <div class="detail-item">
          <small>Severity</small>
          <span class="severity-badge ${incident.severity.toLowerCase()}" style="display: inline-block; margin-top: 4px;">
            ${incident.severity}
          </span>
        </div>
        <div class="detail-item">
          <small>Risk Score</small>
          <strong style="color: ${getRiskColor(incident.riskScore)};">${incident.riskScore}/100</strong>
        </div>
        <div class="detail-item">
          <small>Primary Identity</small>
          <strong>${escapeHtml(incident.identity)}</strong>
        </div>
        <div class="detail-item">
          <small>Source IP</small>
          <strong>${escapeHtml(incident.sourceIp)}</strong>
        </div>
        <div class="detail-item">
          <small>Detection Time</small>
          <strong>${new Date(incident.timestamp).toLocaleString()}</strong>
        </div>
        <div class="detail-item">
          <small>Status</small>
          <strong>${incident.status}</strong>
        </div>
      </div>
    </div>

    <div class="detail-section">
      <h3>Detected Anomalies</h3>
      <p style="font-size: 12px; color: var(--text-secondary); margin-bottom: 12px;">
        ${escapeHtml(incident.description)}
      </p>
    </div>

    <div class="detail-section">
      <h3>🛠️ Remediation Steps</h3>
      <div class="remediation-steps">
        <h4>${incident.remediation.title}</h4>
        <ol>
          ${incident.remediation.steps.map(step => `<li>${escapeHtml(step)}</li>`).join('')}
        </ol>
      </div>
    </div>

    <div class="detail-section">
      <h3>Related Events (${incident.relatedEvents.length})</h3>
      <div style="font-size: 12px;">
        ${incident.relatedEvents.map(evt => `
          <div style="padding: 8px; background: var(--bg-tertiary); border-radius: 4px; margin-bottom: 8px;">
            <strong>${escapeHtml(evt.eventname || evt.event)}</strong>
            <div style="font-size: 11px; color: var(--text-secondary); margin-top: 4px;">
              ${formatTime(evt.time)} • ${escapeHtml(evt.identity)} • ${escapeHtml(evt.outcome || 'Success')}
            </div>
          </div>
        `).join('')}
      </div>
    </div>
  `;

  document.getElementById('modal-overlay').style.display = 'block';
  modal.style.display = 'block';
  modal.classList.add('show');
}

function closeIncidentModal() {
  document.getElementById('incident-modal').style.display = 'none';
  document.getElementById('incident-modal').classList.remove('show');
  document.getElementById('modal-overlay').style.display = 'none';
}

function showEventDetails(eventId) {
  const event = events.find(e => e.id === eventId);
  if (!event) return;

  const incident = incidents.find(i => i.primaryEvent.id === eventId);
  if (incident) {
    showIncidentModal(incident);
  } else {
    showEventModal(event);
  }
}

function showEventModal(event) {
  const modal = document.getElementById('incident-modal');
  modal.style.display = 'block';
  modal.classList.add('show');
  document.getElementById('modal-overlay').style.display = 'block';

  const severity = event.riskScore >= 80 ? 'Critical' : event.riskScore >= 60 ? 'High' : event.riskScore >= 40 ? 'Medium' : 'Low';

  document.getElementById('modal-title').textContent = event.eventname || event.event || 'Event Details';
  document.getElementById('modal-body').innerHTML = `
    <div class="detail-section">
      <h3>Event Information</h3>
      <div class="detail-grid">
        <div class="detail-item">
          <small>Event Name</small>
          <strong>${escapeHtml(event.eventname || event.event)}</strong>
        </div>
        <div class="detail-item">
          <small>Time</small>
          <strong>${new Date(event.time).toLocaleString()}</strong>
        </div>
        <div class="detail-item">
          <small>Identity</small>
          <strong>${escapeHtml(event.identity || 'Unknown')}</strong>
        </div>
        <div class="detail-item">
          <small>Source IP</small>
          <strong>${escapeHtml(event.sourceIp || 'Unknown')}</strong>
        </div>
        <div class="detail-item">
          <small>Outcome</small>
          <strong>${escapeHtml(event.outcome || 'Success')}</strong>
        </div>
        <div class="detail-item">
          <small>Risk Score</small>
          <strong style="color: ${getRiskColor(event.riskScore)};">${event.riskScore}/100</strong>
        </div>
      </div>
    </div>
  `;
}

// =========================================
// UTILITY FUNCTIONS
// =========================================

function escapeHtml(text) {
  if (!text) return '';
  const map = {
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
  };
  return String(text).replace(/[&<>"']/g, m => map[m]);
}

function formatTime(time) {
  if (!time) return 'Unknown';
  const date = new Date(time);
  if (isNaN(date.getTime())) return 'Unknown';
  
  const diff = Math.max(0, Math.floor((Date.now() - date.getTime()) / 60000));
  if (diff < 1) return 'Just now';
  if (diff < 60) return `${diff}m ago`;
  if (diff < 1440) return `${Math.floor(diff / 60)}h ago`;
  return date.toLocaleDateString();
}

function getSeverityIcon(severity) {
  const icons = {
    'Critical': '🔴',
    'High': '🟠',
    'Medium': '🟡',
    'Low': '🟢'
  };
  return icons[severity] || '⚪';
}

function getSeverityClass(riskScore) {
  if (riskScore >= 80) return 'critical';
  if (riskScore >= 60) return 'high';
  if (riskScore >= 40) return 'medium';
  return 'low';
}

function getRiskColor(score) {
  if (score >= 80) return 'var(--color-critical)';
  if (score >= 60) return 'var(--color-high)';
  if (score >= 40) return 'var(--color-medium)';
  return 'var(--color-low)';
}

function filterAndRender(term) {
  if (!term) {
    renderOverview();
    return;
  }

  const lowerTerm = term.toLowerCase();
  const filtered = incidents.filter(i =>
    (i.title && i.title.toLowerCase().includes(lowerTerm)) ||
    (i.identity && i.identity.toLowerCase().includes(lowerTerm)) ||
    (i.sourceIp && i.sourceIp.includes(lowerTerm))
  );

  const container = document.getElementById('overview-incidents');
  container.innerHTML = filtered.map(incident => `
    <div class="incident-item" onclick="selectIncident('${incident.id}')">
      <div class="incident-icon">${getSeverityIcon(incident.severity)}</div>
      <div class="incident-content">
        <div class="incident-title">${escapeHtml(incident.title)}</div>
        <div class="incident-meta">
          <span>📧 ${escapeHtml(incident.identity)}</span>
          <span>⏰ ${formatTime(incident.timestamp)}</span>
        </div>
      </div>
      <div class="risk-score ${getSeverityClass(incident.riskScore)}">${incident.riskScore}</div>
    </div>
  `).join('');
}

// =========================================
// EXPORT & REPORTING
// =========================================

function exportData(type) {
  let data, filename;

  if (type === 'incidents') {
    data = JSON.stringify(incidents, null, 2);
    filename = `incidents-${new Date().toISOString().slice(0, 10)}.json`;
  } else if (type === 'events') {
    data = JSON.stringify(events, null, 2);
    filename = `events-${new Date().toISOString().slice(0, 10)}.json`;
  }

  if (data) {
    const blob = new Blob([data], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
    showToast(`✓ Exported ${filename}`, 'success');
  }
}

function generateReport() {
  const critical = incidents.filter(i => i.severity === 'Critical').length;
  const high = incidents.filter(i => i.severity === 'High').length;
  const medium = incidents.filter(i => i.severity === 'Medium').length;

  const report = `
Cloud Security Monitoring Report
Generated: ${new Date().toLocaleString()}

SUMMARY
-------
Total Events: ${events.length}
Total Incidents: ${incidents.length}
Critical: ${critical}
High: ${high}
Medium: ${medium}

TOP THREATS
-----------
${incidents
  .sort((a, b) => b.riskScore - a.riskScore)
  .slice(0, 10)
  .map((i, idx) => `${idx + 1}. ${i.title} (Risk: ${i.riskScore}/100, Status: ${i.severity})`)
  .join('\n')}

This report was generated by the Cloud Security Monitoring Platform.
  `;

  const blob = new Blob([report], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `security-report-${new Date().toISOString().slice(0, 10)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
  showToast('✓ Report generated', 'success');
}

function showAddRuleModal() {
  showToast('Custom rule creation coming soon', 'warning');
}

function initializeRules() {
  rules = ruleEngine.getRules().map(rule => ({
    ...rule,
    enabled: true,
    triggers: 0
  }));
}

// =========================================
// NOTIFICATIONS
// =========================================

function showToast(message, type = 'info') {
  const container = document.getElementById('toast-container');
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.animation = 'slideOut 0.3s ease';
    setTimeout(() => toast.remove(), 300);
  }, 3000);
}

// Close modal on overlay click
document.getElementById('modal-overlay').addEventListener('click', closeIncidentModal);

// Close incident details panel
document.getElementById('close-incident-panel').addEventListener('click', () => {
  document.getElementById('incident-panel').style.display = 'none';
});
