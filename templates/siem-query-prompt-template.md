---
type: reference
tags:
  - siem-pipeline
  - splunk
  - elasticsearch
  - obsidian-template-spec
related:
  - "[[investigation-template]]"
---

# SIEM Query Prompt Template — `/query` command spec

Reference copy of the `/query` slash-command definition that generates investigation notes for the `siem-queries` repo. Source of truth lives at `.claude/commands/query.md` (and connection details in `CLAUDE.md`) in that repo — treat any edits there as authoritative and update this note to match, not the other way around.

## Purpose

Create a `.claude/commands/query.md` command that:

1. Accepts a path to a text file containing the SIEM query
2. Accepts an optional timerange argument (default: `-24h`, Splunk-mode only — see Backend detection below)
3. Reads the query from the file
4. Detects which SIEM backend is configured and runs the query against it — or hands it off for manual execution
5. Analyzes results for suspicious patterns
6. Maps findings to MITRE ATT&CK techniques
7. Generates Obsidian-compatible markdown with:
   - YAML frontmatter (`date`, `tags`, `techniques`)
   - `[[backlinks]]` to ATT&CK techniques, e.g. `[[T1003.001]]`
   - Summary of findings
   - Raw query, backend used, and result count
   - Analyst notes section
8. Saves the output to an `investigations/` directory

## Backend detection

Add logic to the query command to detect which SIEM is configured, so the command is portable across environments rather than hardcoded to one backend. Checked in this order:

1. **`SIEM_TYPE=browser`** — manual mode, takes priority over everything else. Provide the query for manual execution: print the resolved query and ask the analyst to run it by hand in their SIEM's web UI, then paste results back. No API call, no credentials read.
2. **`SPLUNK_HOST` is set** — use the Splunk REST API.
3. **`ELASTIC_HOST` is set** — use the Elasticsearch API.
4. **None of the above set** — stop and report that no backend is configured; never guess or silently default to one.

If `SIEM_TYPE` is explicitly `splunk` or `elastic` but the matching `*_HOST` var is missing, stop and report the missing var rather than falling back to a different backend.

## Splunk API access

Connection details come from the environment — never hardcoded or printed:

- `SPLUNK_HOST` — host[:management-port], no scheme prefix; management port defaults to `8089`
- `SPLUNK_TOKEN` — bearer token for the Splunk REST API

Query execution uses the `search/jobs/export` endpoint (streams NDJSON without needing to poll a job ID):

```bash
curl -sk -H "Authorization: Bearer $SPLUNK_TOKEN" \
  "https://${SPLUNK_HOST}/services/search/jobs/export" \
  --data-urlencode "search=<query>" \
  --data-urlencode "earliest_time=<timerange>" \
  --data-urlencode "latest_time=now" \
  --data-urlencode "output_mode=json"
```

Queries are SPL; if the query file doesn't already start with a generating command (`search`, `|tstats`, `|metadata`, `|inputlookup`, etc.), the command prepends `search `.

## Elasticsearch API access

Connection details come from the environment — never hardcoded or printed:

- `ELASTIC_HOST` — host[:port], no scheme prefix; port defaults to `9200`
- `ELASTIC_API_KEY` — API key credential, sent as `Authorization: ApiKey $ELASTIC_API_KEY`

Query execution uses the ES|QL `_query` endpoint:

```bash
curl -sk -H "Authorization: ApiKey $ELASTIC_API_KEY" \
  -H "Content-Type: application/json" \
  "https://${ELASTIC_HOST}/_query" \
  -d "{\"query\": \"<query, JSON-escaped>\"}"
```

Queries must be written in ES|QL and must embed their own time-bounding (e.g. `| WHERE @timestamp > NOW() - 1 DAY`) — ES|QL has no equivalent to Splunk's separate `earliest_time`/`latest_time` job parameters, so the timerange argument is ignored in this mode.

## Browser / manual execution

Set `SIEM_TYPE=browser`. No credentials are read and no API call is made. The command prints the resolved query text (with a reminder that any timerange must be added manually inside the query itself) and waits for the analyst to paste back results from their SIEM's UI before continuing to analysis.

In Splunk or Elasticsearch mode: if the required host/credential env var is unset, or the API call returns an HTTP error or an error payload, the command stops and reports the failure clearly — it never fabricates results.

## Suspicious-pattern checklist (step 5)

- Encoded/obfuscated command lines (`-enc`, base64 blobs, string concatenation tricks)
- Known LOLBins used abnormally (rundll32, regsvr32, mshta, certutil, wmic, powershell with unusual flags)
- Credential access artifacts (lsass access, SAM/SECURITY hive reads, DPAPI, mimikatz-style strings)
- Unusual parent/child process relationships
- Auth anomalies (impossible travel, brute-force patterns, failure spikes, first-time-seen accounts/hosts)
- Persistence indicators (new scheduled tasks, run keys, services, startup items)
- Network beaconing / rare destinations / unusual ports or user agents
- Anything rare relative to the rest of the result set

Note what's suspicious **and** what's benign — don't force a finding on clean data.

## ATT&CK mapping (step 6)

Prefer the most specific sub-technique the evidence supports (e.g. `T1003.001` over `T1003`). Only cite techniques with actual evidence in the results.

## Generated note structure (step 7)

See [[investigation-template]] for the exact markdown skeleton this command produces — the two are meant to stay in sync. The Query section of a generated note now also records which **backend** (`splunk` | `elasticsearch` | `browser (manual)`) produced the results.

## Output location (step 8)

`investigations/<YYYY-MM-DD>-<query-file-basename-without-extension>.md`, with `-2`, `-3`, ... suffixes appended rather than overwriting a prior run on the same day/query.

## Reference

- `.claude/commands/query.md` (siem-queries repo — authoritative source)
- `CLAUDE.md` (siem-queries repo — directory conventions, per-backend env-var handling rules)
