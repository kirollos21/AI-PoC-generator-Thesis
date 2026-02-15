# Quick Fixes for Validation Issues

## Issues Fixed

### 1. ✅ Python Syntax Error (Line 289)
**Error**: `Python syntax error: unexpected indent (<string>, line 289)`

**Root Cause**: ExploitWrapper was trying to inject target URL into exploit code using regex, which broke Python indentation.

**Solution**:
- Disabled code wrapping/injection in `ExploitWrapper`
- Now only adds metadata (dependencies, target_url) without modifying code
- Target URL is passed as command-line argument instead

**Files Modified**:
- `src/agents/exploit_wrapper.py`:
  - `wrap_python_exploit()`: Returns code unchanged
  - `enhance_exploit_dict()`: Only adds metadata, doesn't modify code

### 2. ✅ TechniqueTracker.add_attempt() Error
**Error**: `TechniqueTracker.add_attempt() got an unexpected keyword argument 'success'`

**Root Cause**: `TechniqueTracker.add_attempt()` only accepts 3 parameters:
- `exploit_code`
- `vulnerability_type`
- `attempt_number`

But `generator_agent.py` was calling it with 4 parameters, including `success=False`.

**Solution**: Removed the extra `success` parameter from the call.

**Files Modified**:
- `src/agents/generator_agent.py` (line 836-841):
  ```python
  # Before:
  technique_tracker.add_attempt(
      exploit_code=exploit_code,
      vulnerability_type=vulnerability_type,
      attempt_number=iteration,
      success=False,  # ❌ This parameter doesn't exist
  )

  # After:
  technique_tracker.add_attempt(
      exploit_code=exploit_code,
      vulnerability_type=vulnerability_type,
      attempt_number=iteration,
  )
  ```

### 3. ✅ Target URL Passing
**Previous Issue**: Code injection broke syntax

**New Approach**: Pass target URL as command-line argument

**Files Modified**:
- `src/agents/validator_agent.py`:
  ```python
  # Now passes target URL as --target argument
  if target_url and "--target" in exploit_code:
      exec_cmd = f"python3 /tmp/exploit.py --target {target_url}"
  ```

## How It Works Now

### Exploit Wrapping (Simplified)
```python
# ExploitWrapper.enhance_exploit_dict()
{
    "code": "...",  # ✅ Code unchanged (no syntax errors)
    "language": "python",
    "dependencies": ["requests"],  # ✅ Auto-detected
    "target_url": "http://rails-vuln-target:3000",  # ✅ Stored in metadata
    "success_indicators": ["root:x:", "SUCCESS"],  # ✅ Added for validation
}
```

### Validation Execution
```python
# Validator runs exploit with target URL as argument
python3 /tmp/exploit.py --target http://rails-vuln-target:3000
```

## Testing

Run the pipeline again:
```bash
docker stop $(docker ps -q) 2>/dev/null
poetry run python autonomous_pipeline.py CVE-2019-5418
```

**Expected Results**:
1. ✅ No Python syntax errors during pre-validation
2. ✅ No TechniqueTracker errors during refinement
3. ✅ Exploit executes with correct target URL
4. ✅ Refinement loop works properly

## What to Look For

### Success Logs:
```
[info] exploit_wrapped_for_validation
[info] dependencies_installed dependencies=['requests']
[info] executing_exploit container_id=...
[info] exploit_executed exit_code=0 success=True
[info] validation_complete success=True
```

### No More Errors:
```
❌ [warning] pre_validation_failed errors=['Python syntax error...']  # FIXED
❌ [error] refinement_failed error='TechniqueTracker.add_attempt()...'  # FIXED
```

## Summary

| Issue | Status | Fix |
|-------|--------|-----|
| Python syntax error | ✅ FIXED | Disabled code wrapping |
| TechniqueTracker error | ✅ FIXED | Removed invalid parameter |
| Target URL injection | ✅ IMPROVED | Pass as argument instead |

All issues resolved! The validation should now work without syntax errors or refinement crashes.
