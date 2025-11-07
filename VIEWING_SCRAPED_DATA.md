# Viewing Scraped Vulnerability Data

## Quick Reference

### 1. View the Most Recent Scrape
```bash
python3 view_scraped_data.py
```
This automatically finds and displays the most recent `scraper_results_*.json` file.

### 2. View a Specific File
```bash
python3 view_scraped_data.py scraper_results_CVE-2021-44228_20251107_043449.json
```

### 3. View Raw JSON
```bash
cat scraper_results_CVE-2021-44228_20251107_043449.json | jq '.'
```

### 4. View Just the Summary
```bash
cat scraper_results_CVE-2021-44228_20251107_043449.json | jq '{
  cve_id: .nvd.cve_id,
  severity: .nvd.severity,
  cvss_score: .nvd.cvss_score,
  description: .nvd.description[:100]
}'
```

### 5. Extract Specific Information

**Get all exploit references:**
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.nvd.references.exploits[]'
```

**Get affected packages from GitHub:**
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.github.affected_packages[]'
```

**Get CVSS score:**
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.nvd.cvss_score'
```

**Get patch references:**
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.nvd.references.patches[]'
```

## Data Structure

The saved JSON files contain two main sections:

```json
{
  "nvd": {
    "cve_id": "CVE-2021-44228",
    "description": "...",
    "cvss_score": 10.0,
    "severity": "CRITICAL",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "cwe_id": "CWE-20",
    "affected_product": "...",
    "affected_vendor": "...",
    "references": {
      "patches": [...],
      "exploits": [...],
      "advisories": [...],
      "other": [...]
    },
    "published_date": "2021-12-10T10:15:09.143000",
    "last_modified_date": "2025-10-27T17:40:33.680000"
  },
  "github": {
    "cve_id": "CVE-2021-44228",
    "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
    "summary": "Remote code injection in Log4j",
    "description": "...",
    "severity": "CRITICAL",
    "affected_packages": [
      {
        "name": "org.apache.logging.log4j:log4j-core",
        "ecosystem": "MAVEN",
        "vulnerable_range": ">= 2.13.0, < 2.15.0",
        "patched_version": "2.15.0"
      }
    ],
    "references": [...],
    "published_at": "2021-12-10T00:40:56Z",
    "updated_at": "2025-10-22T19:13:26Z"
  }
}
```

## Useful Commands

### List all scraped CVEs
```bash
ls -lh scraper_results_*.json | awk '{print $9}' | sed 's/scraper_results_//g' | sed 's/_[0-9]*\.json//g'
```

### Count references by category
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.nvd.references | to_entries | map({category: .key, count: (.value | length)})'
```

### Compare NVD and GitHub severity
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '{
  nvd_severity: .nvd.severity,
  nvd_score: .nvd.cvss_score,
  github_severity: .github.severity
}'
```

### Export to CSV format (for Excel)
```bash
echo "CVE,CVSS,Severity,Product,Vendor" > cve_summary.csv
cat scraper_results_*.json | jq -r '
  [.nvd.cve_id, .nvd.cvss_score, .nvd.severity, .nvd.affected_product, .nvd.affected_vendor] |
  @csv
' >> cve_summary.csv
```

## Advanced Queries

### Find all CVEs with exploits available
```bash
for file in scraper_results_*.json; do
  exploits=$(cat "$file" | jq '.nvd.references.exploits | length')
  if [ "$exploits" -gt 0 ]; then
    cve=$(cat "$file" | jq -r '.nvd.cve_id')
    echo "$cve has $exploits exploit references"
  fi
done
```

### Get vulnerable version ranges
```bash
cat scraper_results_CVE-2021-44228_*.json | jq '.github.affected_packages[] |
  "Package: \(.name) (\(.ecosystem)) - Vulnerable: \(.vulnerable_range) - Patched: \(.patched_version)"' -r
```

### Search for specific keywords in descriptions
```bash
cat scraper_results_*.json | jq 'select(.nvd.description | contains("remote code execution")) |
  {cve: .nvd.cve_id, severity: .nvd.severity}'
```

## Tips

1. **Install jq** for better JSON parsing:
   ```bash
   sudo apt-get install jq
   ```

2. **Use grep for quick searches**:
   ```bash
   grep -i "exploit" scraper_results_CVE-2021-44228_*.json
   ```

3. **Pretty print with Python**:
   ```bash
   python3 -m json.tool scraper_results_CVE-2021-44228_*.json
   ```

4. **Save output to file**:
   ```bash
   python3 view_scraped_data.py scraper_results_CVE-2021-44228_*.json > cve_report.txt
   ```

5. **View in less with colors**:
   ```bash
   python3 view_scraped_data.py scraper_results_CVE-2021-44228_*.json | less -R
   ```
