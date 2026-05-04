/* =====================================================================
   CVE Pipeline GUI — Alpine.js application
   ===================================================================== */

/* ── Router ─────────────────────────────────────────────────────────── */
const Router = {
  current: null,
  params: {},

  parse() {
    const hash = window.location.hash.slice(1) || '/';
    const [path] = hash.split('?');
    const segments = path.split('/').filter(Boolean);
    if (!segments.length) return { view: 'history', params: {} };
    if (segments[0] === 'new') return { view: 'config', params: {} };
    if (segments[0] === 'settings') return { view: 'settings', params: {} };
    if (segments[0] === 'run' && segments[1]) return { view: 'run', params: { run_id: segments[1] } };
    if (segments[0] === 'report' && segments[1]) return { view: 'report', params: { run_id: segments[1] } };
    return { view: 'history', params: {} };
  },

  go(path) { window.location.hash = path; },

  listen(cb) {
    window.addEventListener('hashchange', () => {
      const route = this.parse();
      cb(route);
    });
  }
};

/* ── Utilities ──────────────────────────────────────────────────────── */
function fmtTime(isoStr) {
  if (!isoStr) return '—';
  const d = new Date(isoStr);
  const now = new Date();
  const diff = Math.floor((now - d) / 1000);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff/3600)}h ago`;
  return d.toLocaleDateString();
}

function fmtDuration(seconds) {
  if (!seconds && seconds !== 0) return '—';
  if (seconds < 60) return `${Math.round(seconds)}s`;
  const m = Math.floor(seconds / 60), s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
}

function copyText(text) {
  navigator.clipboard.writeText(text).catch(() => {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand('copy');
    document.body.removeChild(ta);
  });
}

function cvssColor(score) {
  const n = parseFloat(score);
  if (isNaN(n)) return '#6c7398';
  if (n >= 9) return '#f87171';
  if (n >= 7) return '#fb923c';
  if (n >= 4) return '#fbbf24';
  return '#4ade80';
}

/* ── Message humanizer ──────────────────────────────────────────
 * Translates terse internal pipeline messages into plain-English
 * descriptions a non-developer can read and understand.
 * ───────────────────────────────────────────────────────────── */
function humanizeMsg(msg) {
  if (!msg) return msg;

  const exact = {
    'Connecting to Redis & database…': 'Connecting to Redis, PostgreSQL, and Docker infrastructure...',
    'Starting scraper agent…': 'Starting CVE data collector (NVD, GitHub advisories, patch diffs)...',
    'Starting analyzer agent…': 'Starting vulnerability analyzer...',
    'Starting generator agent…': 'Starting agentic exploit engine...',
    'Starting orchestrator…': 'Starting pipeline coordinator...',
    'Starting validator & reporter…': 'Starting exploit validator and report writer...',
    'All agents ready — starting workflow…': 'All pipeline agents online — beginning exploitation assessment',
    'Pipeline starting…': 'Initializing pipeline...',
    'Gathering CVE intelligence': 'Searching NVD, GitHub advisory databases, and public patch records for this CVE',
    'CVE intelligence collected': 'CVE data collected — CVSS score, affected versions, and patch diffs retrieved',
    'Analyzing attack surface': 'Analyzing source code patches, CWE data, and vulnerability description to map exploitable paths',
    'Provisioning target environment': 'Deploying a Docker container running the vulnerable version of the affected software',
    'Environment provisioning failed — see diagnostics': 'Could not deploy a vulnerable Docker target — check the diagnostics panel for details',
    'Building exploit': 'Starting agentic exploit construction — Claude will iteratively probe the target and build a working PoC',
    'Mapping attack surface…': 'Pre-scanning live HTTP endpoints on the target to seed the exploit agent',
    'Attack surface scan complete — no live routes yet (target may still be starting)':
      'Initial endpoint scan found nothing yet — target container may still be starting up',
    'Attack surface scan failed — agent will enumerate manually':
      'Pre-scan failed — the exploit agent will discover endpoints autonomously',
    'Exploit built — running in isolation':
      'Exploit script written — launching it in a Docker sandbox to test against the vulnerable target',
    'Exploit confirmed working': 'Exploitation confirmed — the vulnerability was successfully triggered',
    'Exploit did not succeed — analysing failure':
      'Exploit did not trigger the vulnerability — analyzing the failure to improve the next attempt',
    'Assessment complete': 'Assessment complete — generating final report',
  };
  if (exact[msg]) return exact[msg];

  // Prefix rewrites
  if (msg.startsWith('Fetching vulnerability context from NVD for '))
    return msg.replace('Fetching vulnerability context from NVD for ', 'Fetching NVD advisory data for ');
  if (msg.startsWith('NVD context ready'))
    return msg.replace('NVD context ready', 'CVE advisory data loaded');
  if (msg.startsWith('NVD context unavailable'))
    return 'NVD advisory data unavailable — continuing with existing CVE description';
  if (msg.startsWith('NVD fetch failed'))
    return 'Could not reach NVD API — continuing without advisory text';
  if (msg.startsWith('Attack surface mapped — '))
    return 'Attack surface scan complete: ' + msg.replace('Attack surface mapped — ', '');
  if (msg.startsWith('Attack surface mapped'))
    return 'Attack surface analysis complete' + msg.slice('Attack surface mapped'.length);
  if (msg.startsWith('Target environment ready'))
    return msg.replace('Target environment ready', 'Vulnerable Docker target deployed and ready');
  if (msg.startsWith('Still working on '))
    return 'Heartbeat: ' + msg.replace('Still working on ', '') + ' still running';
  if (msg.startsWith('Phase ') && msg.includes('timed out'))
    return 'Timeout: ' + msg + ' — moving to report phase';
  if (msg.startsWith('Pipeline failed:'))
    return msg;
  if (msg.startsWith('Step '))
    return msg; // agent activity steps are already descriptive

  return msg;
}

/* ── Milestone icon by level + content ─────────────────────────
 * Returns a short 1–2 char symbol used as a visual anchor in the
 * milestone feed to help users scan for important events quickly.
 * ───────────────────────────────────────────────────────────── */
function milestoneIcon(ev) {
  if (!ev) return '·';
  const msg = (ev.message || '').toLowerCase();
  if (ev.level === 'success') return '✓';
  if (ev.level === 'error')   return '✗';
  if (ev.level === 'warning') return '!';
  // Info-level: pick icon by content category
  if (msg.includes('step ') || msg.includes('iteration') || msg.includes('payload') || msg.includes('probing'))
    return '⚡';
  if (msg.includes('nvd') || msg.includes('advisory') || msg.includes('cve data'))
    return '◎';
  if (msg.includes('endpoint') || msg.includes('route') || msg.includes('attack surface'))
    return '⊡';
  if (msg.includes('docker') || msg.includes('container') || msg.includes('environment') || msg.includes('target'))
    return '⊞';
  if (msg.includes('exploit') || msg.includes('payload') || msg.includes('agent'))
    return '⚡';
  if (msg.includes('connecting') || msg.includes('starting') || msg.includes('initializing') || msg.includes('online'))
    return '◌';
  if (msg.includes('heartbeat') || msg.includes('still'))
    return '·';
  return '→';
}

function cvssClass(score) {
  const n = parseFloat(score);
  if (isNaN(n)) return 'cvss-unknown';
  if (n >= 9) return 'cvss-critical';
  if (n >= 7) return 'cvss-high';
  if (n >= 4) return 'cvss-medium';
  return 'cvss-low';
}

function statusBadge(status) {
  const map = {
    completed: { cls: 'badge-green', dot: 'dot-green', label: 'Done' },
    running:   { cls: 'badge-blue',  dot: 'dot-blue',  label: 'Running' },
    initializing: { cls: 'badge-blue', dot: 'dot-blue', label: 'Starting' },
    failed:    { cls: 'badge-red',   dot: 'dot-red',   label: 'Failed' },
    cancelled: { cls: 'badge-muted', dot: 'dot-muted', label: 'Cancelled' },
    queued:    { cls: 'badge-muted', dot: 'dot-muted', label: 'Queued' },
  };
  return map[status] || { cls: 'badge-muted', dot: 'dot-muted', label: status };
}

function milestoneLevel(event) {
  if (event.type === 'run_completed') return 'success';
  if (event.type === 'run_failed')    return 'error';
  if (event.level) return event.level;
  if (event.type === 'phase_started') return 'info';
  return 'info';
}

function phaseForState(state) {
  const map = {
    idle: null, initializing: null,
    scraping: 'scraping', scraping_failed: 'scraping',
    analyzing: 'analyzing', analyzing_failed: 'analyzing',
    provisioning_env: 'provisioning_env', provisioning_env_failed: 'provisioning_env',
    generating: 'generating', generating_failed: 'generating',
    validating: 'validating', validating_failed: 'validating',
    reporting: 'reporting', reporting_failed: 'reporting',
    completed: 'completed', failed: null, cancelled: null,
  };
  return map[state] || null;
}

const STAGES = [
  { id: 'scraping',        label: 'Recon',       desc: 'NVD · patches · refs', icon: '◎' },
  { id: 'analyzing',       label: 'Analysis',    desc: 'Attack surface map',    icon: '⊡' },
  { id: 'provisioning_env',label: 'Environment', desc: 'Docker target',         icon: '⊞' },
  { id: 'generating',      label: 'Exploit',     desc: 'Agentic loop',          icon: '⚡' },
  { id: 'validating',      label: 'Validate',    desc: 'Run & verify',          icon: '✓' },
  { id: 'reporting',       label: 'Report',      desc: 'Final assessment',      icon: '◈' },
];

const STAGE_ORDER = STAGES.map(s => s.id);

function stageStatus(stageId, currentPhase, workflowState) {
  const stageIdx = STAGE_ORDER.indexOf(stageId);
  if (workflowState === 'completed') return 'done';

  // Use workflowState (server-authoritative) as ground truth for actual progress.
  // currentPhase can be prematurely advanced by phase_started events on failure
  // paths (e.g. watchdog fires and emits phase_started="reporting" while workflow
  // is still in provisioning_env_failed).
  const truePhase = phaseForState(workflowState) || currentPhase;
  const trueIdx   = STAGE_ORDER.indexOf(truePhase);

  if (stageIdx < trueIdx) return 'done';
  if (stageIdx === trueIdx) {
    const failedStates = ['scraping_failed','analyzing_failed','provisioning_env_failed',
                          'generating_failed','validating_failed','reporting_failed','failed'];
    if (failedStates.includes(workflowState)) return 'failed';
    return 'active';
  }
  return 'pending';
}

/* ── API helpers ────────────────────────────────────────────────────── */
const API = {
  base: '',

  async get(path) {
    const r = await fetch(this.base + path);
    if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
    return r.json();
  },

  async post(path, body) {
    const r = await fetch(this.base + path, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
    return r.json();
  },

  async delete(path) {
    const r = await fetch(this.base + path, { method: 'DELETE' });
    if (!r.ok) throw new Error(`${r.status}: ${await r.text()}`);
    return r.json();
  },
};

/* ── WebSocket helper ───────────────────────────────────────────────── */
function createWS(run_id, onEvent, onClose, onOpen, afterSeq = -1) {
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  const suffix = afterSeq >= 0 ? `?after=${afterSeq}` : '';
  const ws = new WebSocket(`${proto}://${location.host}/ws/runs/${run_id}${suffix}`);
  ws.onopen = () => onOpen && onOpen();
  ws.onmessage = e => { try { onEvent(JSON.parse(e.data)); } catch {} };
  ws.onclose = () => onClose && onClose();
  ws.onerror = () => ws.close();
  return ws;
}

/* ── Main Alpine store ──────────────────────────────────────────────── */
document.addEventListener('alpine:init', () => {
  Alpine.store('app', {
    view: 'history',
    params: {},

    init() {
      const route = Router.parse();
      this.view = route.view;
      this.params = route.params;
      Router.listen(route => {
        this.view = route.view;
        this.params = route.params;
      });
    },

    go(path) { Router.go(path); },
  });
});

/* ── History view ───────────────────────────────────────────────────── */
function historyView() {
  return {
    runs: [],
    loading: true,
    error: null,
    health: null,
    healthLoading: true,
    filter: '',

    _pollTimer: null,

    get filteredRuns() {
      const q = (this.filter || '').trim().toLowerCase();
      if (!q) return this.runs;
      return this.runs.filter(r => {
        const hay = [
          r.cve_id, r.status,
          r.config?.llm_provider, r.config?.anthropic_model, r.config?.openai_model,
        ].filter(Boolean).join(' ').toLowerCase();
        return hay.includes(q);
      });
    },

    get stats() {
      const runs = this.runs;
      const total = runs.length;
      const completed = runs.filter(r => r.status === 'completed').length;
      const failed = runs.filter(r => r.status === 'failed' || r.status === 'cancelled').length;
      const running = runs.filter(r => r.status === 'running' || r.status === 'initializing').length;
      const completedRuns = runs.filter(r => r.status === 'completed' && r.elapsed_seconds);
      const avgSec = completedRuns.length
        ? completedRuns.reduce((a, r) => a + (r.elapsed_seconds || 0), 0) / completedRuns.length
        : 0;
      const successRate = total - running > 0
        ? Math.round((completed / Math.max(1, total - running)) * 100)
        : 0;
      const last = runs[0]?.started_at;
      return {
        total,
        completed,
        failed,
        running,
        successRate,
        avgDuration: avgSec ? fmtDuration(avgSec) : '—',
        lastSeen: last ? `last ${fmtTime(last)}` : 'no runs yet',
      };
    },

    async init() {
      await Promise.all([this.load(), this.loadHealth()]);
      // Re-load whenever the user navigates back to this view
      this.$watch('$store.app.view', (view) => {
        if (view === 'history') {
          this.load();
          this.loadHealth();
        }
      });
      this._pollTimer = setInterval(() => {
        if (Alpine.store('app').view !== 'history') return;
        if (this.runs.some(r => r.status === 'initializing' || r.status === 'running')) {
          this.load();
        }
        // Keep refreshing health while DB setup is in progress
        if (this.health?.database?.setup?.state === 'running') {
          this.loadHealth();
        }
      }, 4000);
    },

    destroy() {
      if (this._pollTimer) { clearInterval(this._pollTimer); this._pollTimer = null; }
    },

    async load() {
      this.loading = true;
      this.error = null;
      try {
        this.runs = await API.get('/api/gui/runs');
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },

    async loadHealth() {
      this.healthLoading = true;
      try {
        this.health = await API.get('/api/gui/health');
      } catch (e) {
        this.health = null;
      } finally {
        this.healthLoading = false;
      }
    },

    get healthChecks() {
      if (!this.health) return [];
      const dbSetup = this.health.database?.setup || {};
      const dbOk    = this.health.database?.ok;
      let dbDetail  = this.health.database?.detail || '';
      if (!dbOk && dbSetup.state === 'running') dbDetail = dbSetup.step || 'Setting up…';
      if (!dbOk && dbSetup.state === 'error')   dbDetail = `Setup failed: ${dbSetup.error}`;

      return [
        {
          id: 'docker',
          label: 'Docker',
          ok: this.health.docker?.ok,
          detail: this.health.docker?.detail,
          fix: this.health.docker?.ok ? null :
            'sudo systemctl start docker\n# or: open Docker Desktop',
        },
        {
          id: 'database',
          label: 'PostgreSQL',
          ok: dbOk,
          detail: dbDetail,
          fix: dbOk ? null : 'db_setup',
          dbSetupState: dbSetup.state,
        },
        {
          id: 'redis',
          label: 'Redis',
          ok: this.health.redis?.ok,
          detail: this.health.redis?.detail,
          fix: this.health.redis?.ok ? null :
            'docker run -d --name redis-pipeline -p 6379:6379 --restart unless-stopped redis:alpine',
        },
        {
          id: 'anthropic_key',
          label: 'Anthropic API key',
          ok: this.health.anthropic_key?.ok,
          detail: this.health.anthropic_key?.ok ? 'Configured' : 'Not set',
          fix: this.health.anthropic_key?.ok ? null : 'settings',
        },
        {
          id: 'openai_key',
          label: 'OpenAI API key',
          ok: this.health.openai_key?.ok,
          detail: this.health.openai_key?.ok ? 'Configured' : 'Not set (optional if Anthropic is set)',
          fix: null,
          optional: true,
        },
      ];
    },

    async startDbSetup() {
      try {
        await API.post('/api/gui/db-setup', {});
        // Immediately refresh health so the UI shows "running"
        await this.loadHealth();
      } catch (e) {
        // Swallow — the health panel will show the error on next poll
      }
    },

    badge(run) { return statusBadge(run.status); },
    fmtTime, fmtDuration,

    openRun(run) {
      const hasReport = !!(run.report_data_path);
      const target = hasReport && (run.status === 'completed' || run.status === 'failed')
        ? `/report/${run.run_id}` : `/run/${run.run_id}`;
      Router.go(target);
    },
  };
}

/* ── Settings view ──────────────────────────────────────────────────── */
function settingsView() {
  return {
    current: {},
    form: { anthropic_key: '', openai_key: '' },
    loading: true,
    saving: false,
    saved: false,
    error: null,

    async init() {
      await this.load();
    },

    async load() {
      this.loading = true;
      try {
        this.current = await API.get('/api/gui/settings');
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
    },

    async save() {
      this.saving = true;
      this.saved = false;
      this.error = null;
      try {
        const payload = {};
        if (this.form.anthropic_key.trim()) payload.anthropic_key = this.form.anthropic_key.trim();
        if (this.form.openai_key.trim())   payload.openai_key   = this.form.openai_key.trim();
        if (!Object.keys(payload).length) {
          this.error = 'Enter at least one API key to save.';
          return;
        }
        await API.post('/api/gui/settings', payload);
        this.form = { anthropic_key: '', openai_key: '' };
        this.saved = true;
        this.current = await API.get('/api/gui/settings');
        setTimeout(() => { this.saved = false; }, 3000);
      } catch (e) {
        this.error = e.message;
      } finally {
        this.saving = false;
      }
    },
  };
}

/* ── Config panel ───────────────────────────────────────────────────── */
function configView() {
  return {
    form: {
      cve_id: '',
      target_url: 'http://localhost:8080',
      llm_provider: 'anthropic',
      anthropic_model: 'claude-sonnet-4-6',
      openai_model: 'gpt-4-turbo-preview',
      timeout: 1800,
      enable_feedback_loop: true,
      skip_validation: false,
      max_refinement_iterations: 3,
      feedback_max_iterations: 5,
    },
    showAdvanced: false,
    submitting: false,
    error: null,

    cvePattern: /^CVE-\d{4}-\d{4,}$/i,

    get cveValid() {
      return this.cvePattern.test(this.form.cve_id.trim());
    },

    async submit() {
      if (!this.cveValid) { this.error = 'Invalid CVE ID format (e.g. CVE-2023-22527)'; return; }
      this.submitting = true;
      this.error = null;
      try {
        const payload = { ...this.form, cve_id: this.form.cve_id.trim().toUpperCase() };
        const { run_id } = await API.post('/api/gui/runs', payload);
        Router.go(`/run/${run_id}`);
      } catch (e) {
        this.error = e.message;
        this.submitting = false;
      }
    },
  };
}

/* ── Run view ───────────────────────────────────────────────────────── */
function runView() {
  return {
    run_id: null,
    run: null,
    ws: null,
    events: [],       // user-facing milestones
    _seenMilestones: new Set(),  // dedup key: "message|timestamp"
    rawLogs: [],      // all events
    showRaw: false,
    wsStatus: 'connecting',  // connecting | live | reconnecting | closed
    workflowState: 'initializing',
    currentPhase: null,
    loading: true,
    completed: false,
    lastSeq: -1,
    // Live insights captured from data-bearing events
    liveData: {
      vulnerability: null,
      analysis: null,
      environment: null,
      exploit: null,
      validation: null,
      generation_progress: null,
    },
    previewExploit: false,
    elapsedDisplay: '',
    _elapsedTimer: null,

    get stages() { return STAGES; },

    get hasArtifacts() {
      return !!(
        this.liveData.exploit?.code ||
        this.liveData.environment?.target_url_internal ||
        this.liveData.validation?.logs_preview
      );
    },

    cvssClass(score) { return cvssClass(score); },
    copyText(s) { copyText(s || ''); },

    stageStatus(stageId) {
      return stageStatus(stageId, this.currentPhase, this.workflowState);
    },

    async init() {
      this.run_id = this.$store.app.params.run_id;
      if (!this.run_id) return;

      try {
        this.run = await API.get(`/api/gui/runs/${this.run_id}`);
        this.workflowState = this._statusToState(this.run.status);
        this.currentPhase = phaseForState(this.workflowState);
      } catch (e) {
        this.loading = false;
        return;
      }

      // Hydrate from server snapshot (covers reconnect / late navigation)
      try {
        const snap = await API.get(`/api/gui/runs/${this.run_id}/live`);
        if (snap?.slices) {
          for (const [k, v] of Object.entries(snap.slices)) {
            if (k in this.liveData) this.liveData[k] = v.data || null;
          }
        }
      } catch {}

      this.loading = false;
      this._startElapsedTicker();
      this._connect();
    },

    _startElapsedTicker() {
      const tick = () => {
        if (!this.run?.started_at) { this.elapsedDisplay = ''; return; }
        const start = new Date(this.run.started_at).getTime();
        const end = this.completed && this.run.completed_at
          ? new Date(this.run.completed_at).getTime() : Date.now();
        this.elapsedDisplay = fmtDuration((end - start) / 1000);
      };
      tick();
      this._elapsedTimer = setInterval(tick, 1000);
    },

    _statusToState(status) {
      if (status === 'completed') return 'completed';
      if (status === 'failed') return 'failed';
      if (status === 'cancelled') return 'cancelled';
      return 'initializing';
    },

    _connect() {
      if (['completed', 'failed', 'cancelled'].includes(this.run?.status)) {
        this.completed = true;
        this.wsStatus = 'closed';
        return;
      }
      this.wsStatus = 'connecting';
      this.ws = createWS(
        this.run_id,
        e => this._onEvent(e),
        () => {
          if (!this.completed) {
            this.wsStatus = 'reconnecting';
            setTimeout(() => this._connect(), 3000);
          } else {
            this.wsStatus = 'closed';
          }
        },
        () => { this.wsStatus = 'live'; },
        this.lastSeq,
      );
    },

    _onEvent(ev) {
      if (ev.seq !== undefined && ev.seq > this.lastSeq) this.lastSeq = ev.seq;
      this.rawLogs.push({ ...ev, _ts: new Date().toLocaleTimeString() });
      if (this.rawLogs.length > 500) this.rawLogs.shift();

      if (ev.type === 'run_status') {
        this.run = { ...this.run, ...ev };
        const st = this._statusToState(ev.status);
        this.workflowState = st;
        this.currentPhase = phaseForState(st);
        // Guard: only add terminal milestones once — run_status is replayed on every reconnect.
        // Also mark completed for 'completed' status so the reconnect loop stops if the client
        // missed the run_completed event (e.g. disconnected while the run was finishing).
        if (!this.completed) {
          if (st === 'completed') {
            this.completed = true;
          } else if (st === 'failed') {
            const msg = ev.error ? `Pipeline failed: ${ev.error}` : 'Pipeline failed — check logs for details.';
            this._addMilestone(msg, 'error', ev.timestamp);
            this.completed = true;
          } else if (st === 'cancelled') {
            this._addMilestone('Run was cancelled.', 'warning', ev.timestamp);
            this.completed = true;
          }
        }
        // Navigate to report as soon as the run record confirms report_data_path exists.
        // This fires on the final WebSocket run_status (sent after pipeline.run() returns
        // and sets record.report_data_path), avoiding the race that caused 404s when
        // redirecting immediately on run_completed.
        if (ev.report_data_path && (st === 'completed' || st === 'failed') && this._pendingReportRedirect) {
          this._pendingReportRedirect = false;
          setTimeout(() => Router.go(`/report/${this.run_id}`), 500);
        }
        return;
      }

      if (ev.workflow_state) {
        this.workflowState = ev.workflow_state;
        this.currentPhase = phaseForState(ev.workflow_state);
      }

      if (ev.type === 'phase_started') {
        this.currentPhase = ev.phase;
        // Use richer phase descriptions instead of bare phase names
        const phaseDescriptions = {
          'scraping':         'Reconnaissance — fetching CVE data from NVD, GitHub advisories, and patch databases',
          'analyzing':        'Analysis — mapping the attack surface using patch diffs, source code, and CVE description',
          'provisioning_env': 'Environment setup — deploying a Docker container with the vulnerable software version',
          'generating':       'Exploit construction — Claude is now autonomously probing the target and building a PoC',
          'validating':       'Validation — running the exploit in an isolated Docker sandbox against the live target',
          'reporting':        'Report generation — compiling findings, evidence, and remediation guidance',
          'initializing':     'Initializing all pipeline agents and infrastructure...',
        };
        const msg = phaseDescriptions[ev.phase] || ev.message || ev.phase;
        this._addMilestone(msg, 'info', ev.timestamp);
        return;
      }

      if (ev.type === 'milestone') {
        this._addMilestone(ev.message, ev.level || 'info', ev.timestamp);
        return;
      }

      if (ev.type === 'state_data') {
        if (ev.slice && ev.slice in this.liveData) {
          this.liveData[ev.slice] = ev.data || null;
          // re-highlight any newly visible exploit code
          if (ev.slice === 'exploit' && window.hljs) {
            this.$nextTick(() => {
              document.querySelectorAll('.insight-panel pre code').forEach(el => {
                el.dataset.highlighted = '';
                hljs.highlightElement(el);
              });
            });
          }
        }
        return;
      }

      if (ev.type === 'run_completed') {
        this._addMilestone('Assessment complete', 'success', ev.timestamp);
        this.workflowState = 'completed';
        this.currentPhase = null;
        this.completed = true;
        // Don't redirect immediately — report_data_path may not be indexed by the
        // run manager yet (pipeline.run() polls every 5 s before it detects completion
        // and sets record.report_data_path).  The final run_status sent over the
        // WebSocket EOF path always carries the up-to-date record, so we redirect there.
        this._pendingReportRedirect = !!ev.report_data_path;
        return;
      }

      if (ev.type === 'run_failed') {
        this._addMilestone(ev.message || 'Pipeline failed', 'error', ev.timestamp);
        this.workflowState = 'failed';
        this.completed = true;
        return;
      }

      if (ev.type === 'run_queued' || ev.type === 'run_cancelled') {
        if (ev.message) this._addMilestone(ev.message, 'info', ev.timestamp);
        return;
      }
    },

    _addMilestone(message, level, timestamp) {
      const ts = timestamp || new Date().toISOString();
      const key = `${message}|${ts}`;
      if (this._seenMilestones.has(key)) return;
      this._seenMilestones.add(key);
      const displayMessage = humanizeMsg(message);
      const icon = milestoneIcon({ message: displayMessage, level });
      this.events.push({ message, displayMessage, icon, level, timestamp: ts });
      if (this.events.length > 200) this.events.shift();
      this.$nextTick(() => {
        const feed = document.querySelector('.milestone-feed');
        if (feed) feed.scrollTop = feed.scrollHeight;
      });
    },

    fmtTimestamp(iso) {
      if (!iso) return '';
      try { return new Date(iso).toLocaleTimeString(); } catch { return ''; }
    },

    async cancelRun() {
      if (!confirm('Cancel this run?')) return;
      await API.delete(`/api/gui/runs/${this.run_id}`);
    },

    destroy() {
      if (this.ws) { try { this.ws.close(); } catch {} }
      if (this._elapsedTimer) { clearInterval(this._elapsedTimer); this._elapsedTimer = null; }
    },
  };
}

/* ── Report viewer ──────────────────────────────────────────────────── */
function reportView() {
  return {
    run_id: null,
    run: null,
    data: null,
    loading: true,
    error: null,
    activeTab: 'overview',
    tabs: ['overview', 'attack', 'exploit', 'session', 'validation', 'environment', 'remediation'],
    tabLabels: {
      overview: 'Overview',
      attack: 'Attack Surface',
      exploit: 'Exploit',
      session: 'Session Log',
      validation: 'Validation',
      environment: 'Environment',
      remediation: 'Remediation',
    },
    tabIcons: {
      overview: '◉',
      attack: '⊡',
      exploit: '⚡',
      session: '◈',
      validation: '✓',
      environment: '⊞',
      remediation: '⚐',
    },
    openToolCalls: {},

    async init() {
      this.run_id = this.$store.app.params.run_id;
      try {
        [this.run, this.data] = await Promise.all([
          API.get(`/api/gui/runs/${this.run_id}`),
          API.get(`/api/gui/runs/${this.run_id}/report`),
        ]);
      } catch (e) {
        this.error = e.message;
      } finally {
        this.loading = false;
      }
      this.$nextTick(() => this._highlightCode());
    },

    _highlightCode() {
      if (window.hljs) {
        document.querySelectorAll('pre code').forEach(el => {
          if (!el.dataset.highlighted) hljs.highlightElement(el);
        });
      }
    },

    // ── Computed helpers ───────────────────────────────────────
    get vuln() { return this.data?.vulnerability_data || {}; },
    get analysis() { return this.data?.analysis || {}; },
    get exploit() { return this.data?.exploit || {}; },
    get validation() { return this.data?.validation_result || {}; },
    get session() { return this.data?.session_summary || this.data?.generation_result?.session_summary || {}; },
    get envHandle() { return this.data?.environment_handle || {}; },
    get dimensionalScores() { return this.data?.dimensional_scores || []; },
    get lastDimScore() {
      const ds = this.dimensionalScores;
      return ds.length ? ds[ds.length - 1] : null;
    },

    get outcomeLabel() {
      const v = this.validation;
      const env = this.envHandle;
      if (env.status && env.status !== 'ready' && !this.exploit.code) return 'ENV_FAILED';
      if (v.success) return 'EXPLOIT_CONFIRMED';
      if (this.exploit.code) return 'EXPLOIT_FAILED';
      return 'INCOMPLETE';
    },

    get outcomeBadge() {
      const o = this.outcomeLabel;
      if (o === 'EXPLOIT_CONFIRMED') return 'badge-green';
      if (o === 'EXPLOIT_FAILED')    return 'badge-amber';
      if (o === 'ENV_FAILED')        return 'badge-red';
      return 'badge-muted';
    },

    get hasAttackData() {
      return !!(this.entryPoints.length || this.analysis.vulnerable_parameter ||
                this.attackVectors.length || this.exploitPrimitives.length ||
                this.analysis.taint_flow_summary);
    },

    get hasSessionData() {
      return !!(this.toolCalls.length || (this.session.approaches_tried || []).length ||
                (this.session.hypotheses_tested || []).length);
    },

    cvssColor(score) { return cvssColor(score); },

    cvssArc(score) {
      const n = parseFloat(score) || 0;
      const pct = Math.min(n / 10, 1);
      const circ = 2 * Math.PI * 34;
      return `stroke-dasharray: ${pct * circ} ${circ}`;
    },

    get toolCalls() {
      return this.session?.tool_call_history || [];
    },

    toggleToolCall(i) {
      this.openToolCalls[i] = !this.openToolCalls[i];
    },

    httpStatusClass(status) {
      if (!status) return '';
      if (status >= 200 && status < 300) return 'http-2xx';
      if (status >= 400 && status < 500) return 'http-4xx';
      if (status >= 500) return 'http-5xx';
      return '';
    },

    scoreLabel(key) {
      const map = {
        correct_attack_surface: 'Correct attack surface',
        correct_mechanism: 'Correct mechanism',
        correct_payload_format: 'Correct payload format',
        server_response_quality: 'Server response quality',
        evidence_quality: 'Evidence quality',
      };
      return map[key] || key.replace(/_/g, ' ');
    },

    scorePct(val) { return `${Math.round((val || 0) * 100)}%`; },

    get attackVectors() { return this.analysis?.attack_vectors || []; },
    get exploitPrimitives() { return this.analysis?.exploit_primitives || []; },
    get entryPoints() { return this.analysis?.entry_points || []; },

    get envAttemptHistory() {
      return this.envHandle?.attempt_history || this.envHandle?.attempts || [];
    },

    /* ── Executive summary: use the report's actual summary when
     *    present; otherwise fall back to a one-line description
     *    derived from the outcome rather than the raw LLM
     *    `exploit_strategy` scratch text, which is paragraphs of
     *    intermediate reasoning unsuited for a stakeholder view. */
    get execSummary() {
      const explicit = this.data?.executive_summary;
      if (explicit && typeof explicit === 'string' && explicit.trim().length > 0) {
        return explicit.trim();
      }
      const env = this.envHandle;
      const outcome = this.outcomeLabel;
      const cve = this.vuln.cve_id || this.data?.cve_id || 'this CVE';
      const product = [this.vuln.affected_vendor, this.vuln.affected_product]
        .filter(Boolean).join(' ') || 'the affected component';

      if (outcome === 'EXPLOIT_CONFIRMED') {
        return `${cve}: a working PoC was generated and confirmed against a live ${product} target. Validation captured ${(this.validation.success_indicators?.keywords_found || []).length || 'several'} success indicators.`;
      }
      if (outcome === 'EXPLOIT_FAILED') {
        return `${cve}: a PoC was generated for ${product} but did not produce confirmed exploitation under validation. See the Exploit and Validation tabs for the captured evidence.`;
      }
      if (outcome === 'ENV_FAILED') {
        return `${cve}: provisioning of a ${product} target environment did not complete (status: ${env.status || 'unknown'}). Generation and validation were not attempted.`;
      }
      return `${cve}: this run did not complete end-to-end. See the run timeline above for details.`;
    },

    /* ── Run timeline & summary panels ──────────────────────────
     * The report is content-rich but spread across 7 tabs. These
     * computed properties drive the top-of-report timeline strip
     * so a reviewer sees the high-level story (env → exploit →
     * validation) without pivoting between tabs. */
    get timelineStages() {
      const env = this.envHandle;
      const exp = this.exploit;
      const val = this.validation;
      const out = [];

      // Stage 1: Environment
      const envReady = env.status === 'ready';
      const envRan = !!env.status;
      out.push({
        key: 'env',
        label: 'Environment',
        icon: '⊞',
        status: envReady ? 'ok' : envRan ? 'fail' : 'skip',
        detail: envReady
          ? `${env.strategy_used || env.strategy || 'ready'} · ${this.fmtDuration(env.wallclock_seconds)}`
          : envRan
            ? `${env.status} · ${env.attempts_made || 0} attempts`
            : 'no data',
        tab: 'environment',
      });

      // Stage 2: Generation
      const hasCode = !!exp.code;
      const calls = this.session.tool_call_count || this.toolCalls.length || 0;
      out.push({
        key: 'gen',
        label: 'Generation',
        icon: '⚡',
        status: hasCode ? 'ok' : envReady ? 'fail' : 'skip',
        detail: hasCode
          ? `${calls} tool calls · ${(exp.code || '').split('\n').length} lines`
          : envReady ? 'no PoC produced' : 'skipped',
        tab: 'exploit',
      });

      // Stage 3: Validation
      const valRan = val.success !== undefined || !!val.logs || !!val.evidence;
      out.push({
        key: 'val',
        label: 'Validation',
        icon: '✓',
        status: val.success ? 'ok' : valRan ? 'fail' : 'skip',
        detail: val.success
          ? `confirmed · ${this.fmtDuration(val.execution_time)}`
          : valRan ? 'did not succeed' : 'skipped',
        tab: 'validation',
      });

      return out;
    },

    timelineStatusIcon(s) {
      return s === 'ok' ? '✓' : s === 'fail' ? '✗' : '○';
    },
    timelineStatusColor(s) {
      return s === 'ok' ? 'var(--green)' : s === 'fail' ? 'var(--red)' : 'var(--text-muted)';
    },

    /* ── Diagnostics: replaces the JSON.stringify dump with a
     *    structured panel keyed off the well-known diagnostics
     *    fields produced by the provisioner. */
    get diagSkipped() {
      return this.envHandle?.diagnostics?.strategies_skipped || [];
    },
    get diagTried() {
      return this.envHandle?.diagnostics?.strategies_tried || [];
    },
    get diagSuggestions() {
      return this.envHandle?.diagnostics?.final_suggested_refinements || [];
    },
    diagText(key) {
      return this.envHandle?.diagnostics?.[key] || '';
    },

    /* ── Attempt summary helpers ─────────────────────────────── */
    attemptStatusIcon(a) {
      if (a.probe_success) return { icon: '✓', color: 'var(--green)', label: 'probe ok' };
      if (a.hard_success) return { icon: '~', color: 'var(--amber)', label: 'started, probe failed' };
      return { icon: '✗', color: 'var(--red)', label: 'failed to start' };
    },
    attemptSetupFlowLabel(a) {
      if (!a.setup_flow_ran && a.setup_flow_skip_reason) {
        return `skipped (${a.setup_flow_skip_reason})`;
      }
      if (a.setup_flow_completed) {
        return `completed (${(a.setup_flow_steps || []).length} steps)`;
      }
      if (a.setup_flow_ran) {
        const fails = (a.setup_flow_steps || []).filter(s => s.status !== 'success').length;
        return `ran, ${fails} failed step(s) — ${a.setup_flow_refinements || 0} refinements`;
      }
      return '—';
    },
    attemptProbeLabel(a) {
      if (!a.probe_attempted) return '—';
      if (a.probe_success) return 'passed';
      const code = a.probe_status_code ? ` (HTTP ${a.probe_status_code})` : '';
      const err = a.probe_error ? `: ${(a.probe_error || '').slice(0, 80)}` : '';
      return `failed${code}${err}`;
    },

    /* ── Enhanced monitoring: distill the dict into headline
     *    facts (rows), and keep the raw JSON behind a toggle. */
    get monitoringRows() {
      const m = this.validation.enhanced_evidence || this.validation.monitoring_data || {};
      if (!m || typeof m !== 'object') return [];
      const rows = [];
      // Common dict shapes — each block is best-effort and gracefully
      // skips fields that don't exist on this run's monitoring payload.
      if (Array.isArray(m.network_connections)) {
        rows.push({ label: 'Network connections', value: `${m.network_connections.length} captured` });
      }
      if (Array.isArray(m.dns_queries)) {
        rows.push({ label: 'DNS queries', value: `${m.dns_queries.length} captured` });
      }
      if (Array.isArray(m.file_changes)) {
        rows.push({ label: 'File changes', value: `${m.file_changes.length} captured` });
      }
      if (Array.isArray(m.processes_spawned)) {
        rows.push({ label: 'Processes spawned', value: `${m.processes_spawned.length}` });
      }
      if (Array.isArray(m.syscalls)) {
        rows.push({ label: 'Syscalls', value: `${m.syscalls.length}` });
      }
      if (m.exit_code !== undefined && m.exit_code !== null) {
        rows.push({ label: 'Exit code', value: String(m.exit_code) });
      }
      if (typeof m.stdout_lines === 'number') {
        rows.push({ label: 'stdout lines', value: m.stdout_lines });
      }
      if (typeof m.stderr_lines === 'number') {
        rows.push({ label: 'stderr lines', value: m.stderr_lines });
      }
      if (typeof m.duration_seconds === 'number') {
        rows.push({ label: 'Duration', value: this.fmtDuration(m.duration_seconds) });
      }
      // Catch-all: top-level scalar keys we didn't pre-name.
      for (const [k, v] of Object.entries(m)) {
        if (rows.find(r => r.label.toLowerCase().includes(k.replace(/_/g, ' ')))) continue;
        if (v === null || v === undefined) continue;
        if (typeof v === 'string' && v.length < 120) {
          rows.push({ label: k.replace(/_/g, ' '), value: v });
        } else if (typeof v === 'number' || typeof v === 'boolean') {
          rows.push({ label: k.replace(/_/g, ' '), value: String(v) });
        }
      }
      return rows;
    },
    showMonitoringRaw: false,

    get remediation() {
      return this.data?.remediation_guidance || this.data?.analysis?.recommendations || [];
    },

    get references() { return this.vuln?.references || []; },

    async copyPoC() {
      const code = this.exploit?.code || '';
      if (code) { copyText(code); }
    },

    downloadPoC() {
      window.location.href = `/api/gui/runs/${this.run_id}/artifacts/poc`;
    },

    downloadReport() {
      window.location.href = `/api/gui/runs/${this.run_id}/artifacts/report`;
    },

    setTab(tab) {
      this.activeTab = tab;
      this.$nextTick(() => this._highlightCode());
    },

    fmtTime,
    fmtDuration,
  };
}
