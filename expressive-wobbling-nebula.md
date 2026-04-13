# Enhanced Patch Diff Analysis Pipeline

## Context

The analyzer agent's patch diff methodology is the highest-signal data source for exploit generation — it shows exactly what code was vulnerable and what was fixed. Currently, it's a single LLM prompt (`vffinder_analyzer.py:589-620`) that receives raw unified diff text and extracts 8 flat fields. This misses what professional security researchers do when analyzing patches for 1-day exploit development: structural parsing, security-delta classification, code reconstruction, control/data flow analysis, exploit primitive derivation, and patch completeness assessment.

The goal is to automate established patch-diffing practices into a multi-stage pipeline that produces richer, more actionable outputs for the downstream exploit generator and feedback loop — directly increasing exploit accuracy and reducing wasted agentic turns.

## Architecture: Three-Stage Pipeline

New module **`src/agents/specialized_exploits/patch_diff_analyzer.py`** replaces the body of `VFFinderAnalyzer._analyze_patch_diffs()`.

```
Raw Diffs + Source Files
        │
        ▼
┌─────────────────────────┐
│  STAGE 1: Structural    │  (deterministic — no LLM)
│  - Parse unified diffs  │
│  - Reconstruct pre/post │
│  - Classify sec-relevant│
│  - Match CWE patterns   │
└───────────┬─────────────┘
            │
            ▼
┌─────────────────────────┐
│  STAGE 2: Semantic      │  (2 focused LLM calls)
│  Call 1: Mechanism      │  "what is the bug, what triggers it"
│  Call 2: Exploit Prims  │  "how to exploit it, payload shape"
└───────────┬─────────────┘
            │
            ▼
┌─────────────────────────┐
│  STAGE 3: Synthesis     │  (deterministic post-processing)
│  - Cross-file correlate │
│  - Patch completeness   │
│  - Taint integration    │
│  - Assemble result      │
└───────────┬─────────────┘
            │
            ▼
    PatchAnalysisResult
    (superset of current output)
```

---

## Stage 1: Structural Pre-processing (Deterministic)

No LLM calls. Fast, reliable parsing and pattern matching.

### 1a. `_parse_unified_diffs(patch_diffs) -> List[FileChange]`
- Parse `@@` hunk headers (old/new line ranges, function context)
- Group hunks by file path
- Classify removed/added/context lines with line numbers
- Detect language from file extension (reuse `_LANG_MAP` from scraper)

### 1b. `_reconstruct_code_blocks(file_changes, source_files)`
- If scraper fetched pre-fix source files: extract vulnerable function bodies using hunk line numbers
- Otherwise: reconstruct from diff (removed + context = pre-fix; added + context = post-fix)
- Produces per-function `vulnerable_code_blocks` and `fixed_code_blocks` — much higher quality than current raw `-` line extraction

### 1c. `_classify_security_relevance(file_changes) -> List[DiffHunk]`
Filter hunks to security-relevant ones by detecting:
- Added sanitization/validation calls (`escape()`, `sanitize()`, `htmlspecialchars()`, `parameterize()`, `shlex.quote()`, `realpath()`, `basename()`, etc.)
- Added bounds/range checks
- Added auth/authz checks
- Removed dangerous calls (`eval`, `exec`, `shell=True`, raw SQL concat)
- Added encoding/type coercion
- Changed error handling with security implications

### 1d. `_match_cwe_patterns(security_hunks) -> List[SecurityChangePattern]`
Match against a comprehensive built-in catalog (~25 patterns) covering OWASP Top 10 + CWE Top 25:

**Tier 1 — Injection & Input Handling (directly map to specialized generators)**

| Pattern | CWE | Vuln Type | Detection Signal |
|---------|-----|-----------|-----------------|
| Added HTML escaping/encoding | CWE-79 | xss | `escape()`, `htmlspecialchars()`, `sanitize()`, `DOMPurify`, template auto-escape toggles, `markupsafe.escape` |
| Added parameterized queries | CWE-89 | sql_injection | String concat/f-string → `?`/`%s`/`:param` placeholders, `parameterize()`, ORM migration from raw SQL |
| Added path normalization | CWE-22 | path_traversal | `realpath()`, `os.path.normpath()`, `basename()`, `..` rejection, chroot/jail checks, `Path.resolve()` |
| Added command escaping | CWE-78 | command_injection | `shlex.quote()`, removed `shell=True`, `subprocess.call(str)` → `subprocess.call(list)`, removed `os.system()` |
| Added URL/host validation | CWE-918 | ssrf | URL scheme allowlist, private IP blocking (`127.`, `10.`, `192.168.`), `urlparse()` validation, DNS rebinding protections |
| Added deserialization guards | CWE-502 | deserialization | Class allowlists, `yaml.safe_load()` replacing `yaml.load()`, `pickle` → `json`, `SafeLoader`, `ObjectInputStream` filtering |
| Removed eval/exec/Function | CWE-94 | code_injection | Removed `eval()`, `exec()`, `new Function()`, `setTimeout(string)`, `vm.runInContext()`, template injection sinks |
| Added XML entity protections | CWE-611 | xxe | `FEATURE_EXTERNAL_ENTITIES = false`, `XMLConstants.FEATURE_SECURE_PROCESSING`, `defusedxml`, `libxml_disable_entity_loader()` |
| Added LDAP/header injection prevention | CWE-113/CWE-90 | injection | CRLF stripping (`\r\n` rejection), LDAP special char escaping, header value sanitization |

**Tier 2 — Authentication, Authorization & Session (auth bypass family)**

| Pattern | CWE | Vuln Type | Detection Signal |
|---------|-----|-----------|-----------------|
| Added auth checks | CWE-287 | auth_bypass | `is_authenticated`, `@login_required`, `has_permission`, token validation, middleware guard additions |
| Added access control on resources | CWE-284 | auth_bypass | Permission checks before file/API/DB operations, ownership validation (`if obj.owner != user`), role checks |
| Added CSRF tokens | CWE-352 | csrf | Token generation/validation, `csrf_token`, `@csrf_protect`, `SameSite` cookie attribute |
| Added session fixation protections | CWE-384 | session_hijack | Session regeneration after login (`session.regenerate_id()`), session invalidation on privilege change |
| Removed hardcoded credentials | CWE-798 | credential_exposure | Removed literal passwords/keys/tokens, moved to env vars/secrets manager, added `.gitignore` entries |
| Added redirect URL validation | CWE-601 | open_redirect | Redirect target allowlist, relative-URL enforcement, `url_has_allowed_host_and_scheme()`, removed user-controlled redirect |

**Tier 3 — Memory, Concurrency & Crypto (lower-level vulns)**

| Pattern | CWE | Vuln Type | Detection Signal |
|---------|-----|-----------|-----------------|
| Added bounds/size checking | CWE-120/CWE-787 | buffer_overflow | Length checks before `memcpy`/`strcpy`, array bounds validation, `sizeof` guards, `strncpy` replacing `strcpy` |
| Added integer overflow checks | CWE-190 | integer_overflow | Range validation before arithmetic, `checked_add`/`checked_mul`, cast narrowing guards, `SafeInt` usage |
| Added null/undefined checks | CWE-476 | null_deref | Null guards before dereference, `Optional` checks, `?.` optional chaining additions, `Objects.requireNonNull()` |
| Added race condition protections | CWE-362 | race_condition | Mutex/lock additions, `synchronized` blocks, atomic operations, file locking (`flock`), transaction isolation |
| Added cryptographic improvements | CWE-327/CWE-328 | weak_crypto | Weak → strong algo (`MD5`/`SHA1` → `SHA256`/`bcrypt`), added salting, proper key derivation (`PBKDF2`/`scrypt`), removed `ECB` mode |

**Tier 4 — Configuration & DoS**

| Pattern | CWE | Vuln Type | Detection Signal |
|---------|-----|-----------|-----------------|
| Added CORS/origin validation | CWE-346 | cors_misconfiguration | Origin allowlist, removed `Access-Control-Allow-Origin: *`, added credential scoping |
| Added rate limiting | CWE-307 | brute_force | Rate limiter middleware, attempt counting, account lockout, CAPTCHA addition |
| Added regex DoS protection | CWE-1333 | redos | Replaced catastrophic backtracking patterns, added timeout on regex, switched to RE2/non-backtracking engine |
| Added resource limits | CWE-400 | dos | Upload size limits, request body limits, recursion depth limits, timeout additions, pagination enforcement |

Each pattern entry in the code catalog includes:
- **`added_signatures`**: List of function/method names and code patterns to match in added lines
- **`removed_signatures`**: Patterns in removed lines that indicate the vulnerable version
- **`structural_rule`**: Optional higher-level pattern (e.g., "added `if` guard around existing call")
- **`confidence_weight`**: Base confidence (0.5-0.95) — higher for very specific matches like `yaml.safe_load`
- **`multi_signal_bonus`**: Confidence boost when multiple signals co-occur in the same hunk

Each match produces a `SecurityChangePattern` with CWE, confidence, and evidence lines.

---

## Stage 2: Semantic Analysis (2 LLM Calls)

Two focused prompts instead of one monolithic prompt. Each has a clear bounded task with pre-structured input from Stage 1.

### 2a. LLM Call 1: Vulnerability Mechanism Analysis
**Input**: Reconstructed pre-fix code, post-fix code, detected CWE patterns, CVE ID
**Asks for**:
- `vulnerability_mechanism`: precise description of the exploitable flaw
- `triggering_input`: exact input shape/value that triggers it
- `vulnerable_parameter`: `{name, type, method}` dict
- `data_flow_description`: how attacker input reaches the vulnerable operation
- `fix_description`: what the fix blocks
- `affected_functions`: function names modified

**Key improvement**: LLM receives **reconstructed code** (not raw diff text) plus **CWE pattern hints**, grounding it in structured information.

### 2b. LLM Call 2: Exploit Primitive Derivation
**Input**: Mechanism from Call 1, pre-fix code, triggering input
**Asks for**:
- `exploit_primitives[]`: each with `attacker_control`, `attacker_effect`, `bypass_hypothesis`, `payload_template`
- `pre_fix_constraints`: conditions that must hold to trigger the vulnerability
- `post_fix_constraints`: conditions the fix enforces
- `patch_completeness`: "complete" / "partial" / "uncertain"
- `residual_attack_surface`: paths still potentially exploitable

**Why split**: Call 1 extracts facts (what is the bug). Call 2 reasons offensively about those facts (how to exploit it). Separating factual extraction from offensive reasoning improves quality of both — chain-of-thought decomposition.

**Token budget**: ~3000 + ~2500 input tokens (vs. current ~8000 chars of raw diff). More efficient because reconstructed code is compact and relevant.

---

## Stage 3: Exploit Primitive Synthesis (Deterministic)

### 3a. `_correlate_cross_file_changes(file_changes) -> List[str]`
- Group changes by commit
- Detect patterns: "file A adds validation function, file B calls it"
- Identify MVC/layer-spanning fixes

### 3b. `_assess_patch_completeness(patterns, mechanism, file_changes) -> (str, List[str])`
- Check if fix covers all callers of the vulnerable function
- Check if fix handles all HTTP methods / code paths
- Flag partial fixes with residual attack surface notes

### 3c. `_integrate_taint_analysis(file_changes, taint_analyzer) -> Optional[str]`
- Run existing `TaintAnalyzer.analyze()` on reconstructed **pre-fix** code
- Produces confirmed source-to-sink paths in the vulnerable version
- Reuses existing infrastructure (`src/agents/specialized_exploits/taint_analyzer.py`)

### 3d. `_assemble_result() -> PatchAnalysisResult`
- Merge all stage outputs
- `to_legacy_dict()` method ensures backward-compatible 8-field dict (superset)

---

## Data Structures

```python
@dataclass
class DiffHunk:
    file_path: str
    old_start: int; old_count: int
    new_start: int; new_count: int
    function_context: str           # from @@ header
    removed_lines: List[Tuple[int, str]]
    added_lines: List[Tuple[int, str]]
    context_lines: List[Tuple[int, str]]

@dataclass
class FileChange:
    file_path: str
    language: str
    hunks: List[DiffHunk]
    pre_patch_code: Optional[str]   # reconstructed vulnerable code
    post_patch_code: Optional[str]  # reconstructed fixed code
    change_type: str                # modified/added/deleted

@dataclass
class SecurityChangePattern:
    pattern_id: str                 # e.g. "added_input_sanitization"
    cwe_id: str                     # e.g. "CWE-79"
    vuln_type: str                  # maps to internal types
    confidence: float
    evidence: str                   # matched code lines
    file_path: str

@dataclass
class ExploitPrimitive:
    attacker_control: str           # what input attacker controls
    attacker_effect: str            # security impact of that control
    bypass_hypothesis: str          # how to exploit pre-fix path
    payload_template: str           # skeleton payload
    pre_fix_constraint: str         # trigger condition
    post_fix_constraint: str        # what the fix blocks

@dataclass
class PatchAnalysisResult:
    # Backward-compatible fields
    vulnerable_code: str
    fix_code: str
    vulnerable_functions: List[str]
    vulnerability_mechanism: str
    triggering_input: str
    vulnerable_parameter: Dict[str, str]
    missing_validation: str
    affected_files: List[str]
    # Enhanced fields
    file_changes: List[FileChange]
    detected_patterns: List[SecurityChangePattern]
    primary_cwe: str
    vulnerable_code_blocks: Dict[str, str]  # func -> pre-fix code
    fixed_code_blocks: Dict[str, str]       # func -> post-fix code
    data_flow_description: str
    exploit_primitives: List[ExploitPrimitive]
    pre_fix_constraints: List[str]
    post_fix_constraints: List[str]
    cross_file_interactions: List[str]
    patch_completeness: str                 # complete/partial/uncertain
    residual_attack_surface: List[str]
    taint_flow_summary: Optional[str]

    def to_legacy_dict(self) -> Dict[str, Any]:
        """Backward-compatible dict with all 8 original fields + new fields."""
```

---

## Integration Points

### File: `src/agents/specialized_exploits/patch_diff_analyzer.py` (NEW)
- `PatchDiffAnalyzer` class with `analyze()` entry point
- All Stage 1, 2, 3 methods
- Data structures above
- CWE pattern catalog as module-level constant

### File: `src/agents/specialized_exploits/vffinder_analyzer.py` (MODIFY)
- **`_analyze_patch_diffs()` (line 568)**: Replace body — instantiate `PatchDiffAnalyzer`, delegate, return `result.to_legacy_dict()`. Add `source_files` and `vulnerability_type` params.
- **`analyze()` (line 251)**: Pass `source_files` and `vulnerability_type` to `_analyze_patch_diffs()`
- **`analyze_multi_file()` (line 429)**: Same passthrough
- **`_merge_patch_analysis()` (line 638)**: Consume new fields — add exploit primitives to `key_indicators`, add detected CWE to entity matching context
- **`_match_entities()` (line 855)**: Add scoring bonus for functions appearing in `exploit_primitives` or `detected_patterns`

### File: `src/agents/analyzer_agent.py` (MODIFY)
- **`AnalysisResult` (line 37)**: Add 3 new optional fields:
  - `exploit_primitives: Optional[List[Dict[str, str]]]`
  - `patch_completeness: Optional[str]`
  - `detected_cwe: Optional[str]`
- **`_convert_vffinder_to_analysis_result()` (line 658)**: Propagate new fields:
  - Exploit primitives → enrich `exploit_strategy` with concrete attacker_control/effect/payload
  - Detected CWE → inform `vulnerability_type` disambiguation
  - Residual attack surface → append to `recommendations`
  - Reconstructed code blocks → higher-quality `source_code_snippet`
  - Pre-fix constraints → `input_validation_gaps`
  - Data flow description → append to `code_analysis`

### Files NOT modified:
- `scraper_agent.py` — already fetches diffs + source files correctly
- `agentic_generator.py` — consumes `analysis` dict dynamically, new fields flow through
- `taint_analyzer.py` — consumed by Stage 3, no modification needed
- Feedback loop — benefits indirectly from better initial analysis

---

## How This Improves Exploit Generation

| Current | Enhanced | Impact |
|---------|----------|--------|
| Raw diff text → single LLM | Reconstructed code → 2 focused LLMs | Higher precision mechanism + parameter extraction |
| No CWE pattern detection | Deterministic CWE catalog | Correct vuln type even when description is vague |
| `triggering_input` from raw diff | `exploit_primitives[].payload_template` | Generator starts with skeleton payload, not blank slate |
| No bypass guidance | `bypass_hypothesis` per primitive | Agentic generator has concrete first-turn strategy |
| No patch completeness | `residual_attack_surface` | Generator can target incomplete fixes |
| Flat vulnerable_code lines | Per-function `vulnerable_code_blocks` | Generator sees full function context, not fragments |
| No data flow tracking | `data_flow_description` + taint integration | Generator knows exact input→sink path |
| No pre-fix constraints | `pre_fix_constraints` | Generator knows what conditions to satisfy |

**Estimated turn reduction for agentic generator**: From ~5-8 discovery turns to ~1-2, because exploit primitives provide the attack surface, payload shape, and target parameter upfront.

---

## Error Handling & Fallback

Each stage fails independently:
- Stage 1 parse failure → fall back to current raw diff approach
- LLM Call 1 failure → use only deterministic Stage 1 results (CWE patterns + reconstructed code)
- LLM Call 2 failure → return Call 1 results without exploit primitives
- Entire pipeline failure → return `{}` (same as current behavior)

`to_legacy_dict()` always populates the original 8 fields even if new fields are empty.

---

## Implementation Order

1. Create `patch_diff_analyzer.py` — data structures + Stage 1 (parsing, reconstruction, CWE catalog)
2. Add Stage 3 methods (cross-file, completeness, taint integration, assembly)
3. Add Stage 2 (2 LLM prompts for mechanism + exploit primitives)
4. Wire into `vffinder_analyzer.py._analyze_patch_diffs()` — replace body, add params
5. Update `analyze()` and `analyze_multi_file()` call sites to pass `source_files` + `vulnerability_type`
6. Enhance `_merge_patch_analysis()` for new fields
7. Add new optional fields to `AnalysisResult` Pydantic model
8. Update `_convert_vffinder_to_analysis_result()` to propagate enhanced fields
9. Test end-to-end with existing CVE pipeline

## Verification

- Run `poetry run python autonomous_pipeline.py` against a known CVE with an available patch commit
- Verify structured logs show: `patch_diff_analysis_complete` with `detected_patterns`, `exploit_primitives`, `patch_completeness`
- Check that `AnalysisResult` contains new fields and `exploit_strategy` is enriched
- Confirm agentic generator receives exploit primitives in its system prompt
- Confirm backward compatibility: pipeline still works for CVEs without patch diffs (all new fields `None`/empty)
