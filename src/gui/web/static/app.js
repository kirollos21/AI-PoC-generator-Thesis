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

/* ── Strategy name lookup ───────────────────────────────────── */
const STRATEGY_NAMES = {
  vulhub:         'Vulhub (curated vulnerable Docker images)',
  poc_import:     'known public PoC image',
  registry_image: 'Docker Hub registry pull',
  source_build:   'building from source',
  llm_synth:      'AI-generated Docker config',
};
const STRATEGY_SHORT = {
  vulhub:         'Vulhub',
  poc_import:     'PoC image',
  registry_image: 'registry pull',
  source_build:   'source build',
  llm_synth:      'AI config',
};

/* ── Message humanizer ──────────────────────────────────────────
 * Translates internal pipeline messages into concise, actionable
 * descriptions for a pentester running the assessment.
 * ───────────────────────────────────────────────────────────── */
function humanizeMsg(msg) {
  if (!msg) return msg;

  /* Exact matches — highest priority */
  const exact = {
    // Boot-up
    'Pipeline starting…':                'Launching exploit pipeline...',
    'Starting pipeline…':                'Bringing up agents and infrastructure...',
    'Connecting to Redis & database…':   'Connecting to Redis, PostgreSQL, and Docker daemon...',
    'Starting scraper agent…':           'Initializing CVE intelligence scraper...',
    'Starting analyzer agent…':          'Initializing vulnerability surface analyzer...',
    'Starting generator agent…':         'Initializing autonomous exploit agent (Claude)...',
    'Starting orchestrator…':            'Initializing pipeline orchestrator...',
    'Starting validator & reporter…':    'Initializing exploit sandbox validator...',
    'All agents ready — starting workflow…':
      'All agents online — beginning exploitation assessment',

    // Recon
    'Gathering CVE intelligence':
      'Fetching CVE data: NVD advisory, CVSS score, patch diffs, public references...',
    'CVE intelligence collected':
      'CVE data retrieved — CVSS score, CWE, affected versions, and patch diffs in hand',

    // Analysis
    'Analyzing attack surface':
      'Studying patch diffs and vulnerability description to map exploitable code paths...',

    // Environment provisioning
    'Gathering CVE environment intel...':
      'Determining the best Docker deployment strategy for this CVE...',
    'Starting containers (docker compose up)...':
      'Spinning up Docker containers for the vulnerable environment...',
    'Running application setup flow...':
      'Configuring the vulnerable application (auth, settings, seed data)...',
    'Setup flow initial running...':
      'Running initial application configuration steps...',
    'Probing target surface...':
      'Verifying the target is live and correctly exposes the vulnerability...',
    'Probe passed — target surface confirmed vulnerable':
      'Target verified — vulnerable endpoint is live and accepting requests',
    'Provisioning target environment':
      'Setting up a Docker container with the vulnerable software version...',
    'Environment provisioning failed — see diagnostics':
      'Could not deploy a vulnerable target — see the diagnostics panel for details',

    // Exploit construction
    'Building exploit':
      'Starting autonomous exploit construction — Claude will iteratively probe the target',
    'Mapping attack surface…':
      'Pre-scanning live HTTP endpoints on the target to seed the exploit agent...',
    'Attack surface scan complete — no live routes yet (target may still be starting)':
      'No live endpoints found yet — target container may still be initializing',
    'Attack surface scan failed — agent will enumerate manually':
      'Pre-scan unavailable — exploit agent will discover endpoints through probing',
    'Exploit built — running in isolation':
      'Exploit script written — running it in a Docker sandbox against the live target',
    'Exploit complete — handing off to validator':
      'Exploit submitted — handing off to the sandbox validator',

    // Validation
    'Exploit confirmed working':
      'Exploitation confirmed — vulnerability was successfully triggered!',
    'Exploit did not succeed — analysing failure':
      'Exploit did not fire — analyzing the response to improve the next attempt...',

    // Done
    'Assessment complete': 'Assessment complete — compiling final report',
  };
  if (exact[msg]) return exact[msg];

  /* ── Variable-content prefix / pattern rewrites ── */

  // "Strategy order: vulhub → poc_import → registry_image → source_build → llm_synth"
  if (msg.startsWith('Strategy order:')) {
    const raw = msg.replace('Strategy order:', '').trim();
    const parts = raw.split('→').map(s => STRATEGY_SHORT[s.trim()] || s.trim());
    return `Deployment plan: will try ${parts.join(' → ')}`;
  }

  // "[Attempt N] Trying strategy: <name>"
  const attemptM = msg.match(/^\[Attempt (\d+)\] Trying strategy: (\w+)/);
  if (attemptM) {
    const stratName = STRATEGY_NAMES[attemptM[2]] || attemptM[2];
    return `Attempt ${attemptM[1]}: Deploying via ${stratName}`;
  }

  // "Container started (N service, Xs)"
  const containerM = msg.match(/^Container started \((.+)\)/);
  if (containerM) return `Container running — ${containerM[1]}`;

  // "Setup flow completed (N steps)"
  const setupM = msg.match(/^Setup flow completed \((\d+) steps?\)/);
  if (setupM) return `Application configured — ${setupM[1]} setup step${setupM[1] === '1' ? '' : 's'} completed`;

  // "Environment ready via <strategy> (took Xs)"
  const envReadyM = msg.match(/^Environment ready via (\w+) \(took (.+)\)/);
  if (envReadyM) {
    const sn = STRATEGY_SHORT[envReadyM[1]] || envReadyM[1];
    return `Vulnerable environment ready in ${envReadyM[2]} (deployed via ${sn})`;
  }

  // "Target environment ready at http://..."
  if (msg.startsWith('Target environment ready'))
    return msg.replace('Target environment ready', 'Vulnerable target deployed and ready');

  // "NVD context ready[, N advisory references fetched]"
  if (msg.startsWith('NVD context ready'))
    return msg.replace('NVD context ready', 'NVD advisory data loaded');
  if (msg.startsWith('NVD context unavailable'))
    return 'NVD advisory unavailable — proceeding with existing CVE description';
  if (msg.startsWith('NVD fetch failed'))
    return 'NVD unreachable — proceeding without advisory text';

  // "Fetching vulnerability context from NVD for CVE-..."
  if (msg.startsWith('Fetching vulnerability context from NVD for '))
    return msg.replace('Fetching vulnerability context from NVD for ', 'Fetching NVD advisory data for ');

  // "Attack surface mapped — Remote Code Execution ..."
  if (msg.startsWith('Attack surface mapped — ')) {
    const detail = msg.slice('Attack surface mapped — '.length);
    if (detail.includes('live endpoint'))
      return `Endpoint scan complete: ${detail}`;
    return `Attack surface mapped — identified: ${detail}`;
  }

  // "Still working on <phase>…"  (heartbeat from watchdog)
  if (msg.startsWith('Still working on '))
    return `Still running: ${msg.replace('Still working on ', '').replace(/…$/, '')} phase`;

  // "Phase '...' timed out after Ns"
  if (msg.startsWith('Phase ') && msg.includes('timed out'))
    return `Phase timeout — ${msg}`;

  // "Step N: Probing GET http://host/path"  → strip the internal hostname
  const probeM = msg.match(/^(Step \d+: Probing (?:GET|POST|PUT|DELETE|PATCH)) https?:\/\/[^/]+(\/\S*)$/);
  if (probeM) return `${probeM[1]} ${probeM[2]}`;

  // "Step N: Running exploit payload inside Docker container"
  // "Step N: Scanning live HTTP endpoints..."  → already human-readable
  if (msg.match(/^Step \d+:/)) return msg;

  // "Exploit agent active — iteration N of M"
  if (msg.startsWith('Exploit agent active')) return msg;

  return msg;
}

/* ── Milestone icon by level + message content ──────────────────
 * One-char visual anchor that lets a pentester scan the feed fast.
 * ───────────────────────────────────────────────────────────── */
function milestoneIcon(ev) {
  if (!ev) return '·';
  const msg = (ev.message || '').toLowerCase();
  if (ev.level === 'success') return '✓';
  if (ev.level === 'error')   return '✗';
  if (ev.level === 'warning') return '!';
  // Startup / connectivity
  if (msg.includes('launching') || msg.includes('bringing up') || msg.includes('connecting'))
    return '◌';
  if (msg.includes('initializing') || msg.includes('agents online') || msg.includes('all agents'))
    return '◌';
  // CVE intelligence
  if (msg.includes('nvd') || msg.includes('advisory') || msg.includes('cve data') || msg.includes('fetching cve'))
    return '◎';
  // Static analysis
  if (msg.includes('patch diff') || msg.includes('attack surface map') || msg.includes('code path') || msg.includes('studying'))
    return '⊡';
  if (msg.includes('attack surface mapped') || msg.includes('surface mapped') || msg.includes('endpoint scan'))
    return '⊡';
  // Environment / Docker
  if (msg.includes('deployment plan') || msg.includes('attempt') && msg.includes('deploying'))
    return '⊞';
  if (msg.includes('container') || msg.includes('spinning up') || msg.includes('docker'))
    return '⊞';
  if (msg.includes('configuring') || msg.includes('setup step') || msg.includes('configured'))
    return '⊞';
  if (msg.includes('vulnerable environment') || msg.includes('vulnerable target') || msg.includes('target deployed'))
    return '⊞';
  if (msg.includes('determining') || msg.includes('deployment strategy') || msg.includes('docker deployment'))
    return '⊞';
  if (msg.includes('target verified') || msg.includes('endpoint is live'))
    return '⊞';
  // Exploit construction
  if (msg.includes('autonomous exploit') || msg.includes('exploit construction'))
    return '⚡';
  if (msg.includes('step ') || msg.includes('probing') || msg.includes('payload') || msg.includes('sandbox'))
    return '⚡';
  if (msg.includes('pre-scan') || msg.includes('live http'))
    return '⊡';
  if (msg.includes('iteration') || msg.includes('exploit agent active'))
    return '⚡';
  // Heartbeat
  if (msg.includes('still running'))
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
      const confirmed = runs.filter(r => r.validation_success === true).length;
      const failed = runs.filter(r => r.status === 'failed' || r.status === 'cancelled').length;
      const running = runs.filter(r => r.status === 'running' || r.status === 'initializing').length;
      const finishedRuns = runs.filter(r => r.status === 'completed' && r.elapsed_seconds);
      const avgSec = finishedRuns.length
        ? finishedRuns.reduce((a, r) => a + (r.elapsed_seconds || 0), 0) / finishedRuns.length
        : 0;
      const successRate = total - running > 0
        ? Math.round((confirmed / Math.max(1, total - running)) * 100)
        : 0;
      const last = runs[0]?.started_at;
      return {
        total,
        confirmed,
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
    _stepCounter: 0,  // renumbers backend step messages sequentially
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
      await this._connect();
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

    async _connect() {
      if (['completed', 'failed', 'cancelled'].includes(this.run?.status)) {
        this.completed = true;
        this.wsStatus = 'closed';
        // Replay persisted events so the activity feed is populated for historical runs
        try {
          const events = await API.get(`/api/gui/runs/${this.run_id}/events`);
          for (const ev of events) {
            this._onEvent(ev);
          }
        } catch (_e) {
          // No persisted log — run was started before event persistence was added
        }
        // Synthesise a final run_status from the loaded record so workflowState is correct
        if (this.run) {
          this._onEvent({ type: 'run_status', ...this.run });
        }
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
      // Dedup on original message + timestamp before any renumbering so that
      // reconnect replays (same message, same ts) are correctly suppressed.
      const key = `${message}|${ts}`;
      if (this._seenMilestones.has(key)) return;
      this._seenMilestones.add(key);

      // Renumber "Step N: …" messages to be strictly sequential.
      // The backend's internal counter can repeat or skip numbers.
      let normalizedMessage = message;
      if (/^Step \d+:/.test(message)) {
        this._stepCounter++;
        normalizedMessage = message.replace(/^Step \d+:/, `Step ${this._stepCounter}:`);
      }

      const displayMessage = humanizeMsg(normalizedMessage);
      const icon = milestoneIcon({ message: displayMessage, level });
      this.events.push({ message: normalizedMessage, displayMessage, icon, level, timestamp: ts });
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

    get remediationData() {
      return this.data?.remediation_data || null;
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
