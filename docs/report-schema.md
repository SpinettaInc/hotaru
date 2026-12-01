# The report object

`Hotaru.scan()` resolves with this object, and "JSON" in the interface downloads it. [example-report.json](example-report.json) is a real one.

## Top level

| Field | Type | Meaning |
|---|---|---|
| `tool`, `version` | string | `"Hotaru"` and the scanner version |
| `target` | `{ url, host, origin }` | What was scanned. `url` has no query string |
| `mode` | `"page"` or `"remote"` | Inside view (run on the site) or outside view |
| `profile` | `"quick"`, `"standard"` or `"deep"` | |
| `authorized` | boolean | The person scanning said they may test the site |
| `capabilities` | string[] | What this scan could do: `dns`, `page`, `active`, `external`, `crawl`, `runtime` |
| `cancelled` | boolean | The scan was stopped early |
| `startedAt`, `finishedAt` | ISO 8601 string | |
| `durationMs`, `requests` | number | |
| `results` | object[] | One per check, see below |
| `score` | object | See below |
| `priorities` | string[] | Ids of warnings and failures, the one to fix first at the front |
| `shared` | `true`, optional | The report was rebuilt from a share link, so its text is not trusted |

## `results[]`

| Field | Type | Meaning |
|---|---|---|
| `id` | string | For example `headers.csp`. Stable across versions |
| `category` | string | Area id, for example `headers` |
| `title` | string | |
| `long` | boolean | The check can run for minutes (a crawl, the runtime watch) |
| `weight` | number | Share of the area score. 0 means the check only informs |
| `status` | `pass`, `warn`, `fail`, `info`, `skip` or `error` | |
| `severity` | `critical`, `high`, `medium`, `low` or `info` | Meaningful for `warn` and `fail` |
| `summary` | string | One sentence |
| `evidence` | string[] | What was seen. May quote the scanned site |
| `actions` | string[] | Steps to fix, most useful first |
| `refs` | string[] | Links |
| `score` | number 0 to 1, optional | Partial credit. Without it: pass 1, warn 0.5, fail 0 |
| `data` | object, optional | Extra detail, different for each check |
| `skippedFor` | string, optional | The capability that was missing |
| `durationMs` | number | |

## `score`

| Field | Type | Meaning |
|---|---|---|
| `score` | number 0 to 100, or `null` | `null` when no check could be counted |
| `grade` | string | `A+`, `A`, `B`, `C`, `D`, `F`, or `-` |
| `rawScore` | number | Before the caps |
| `capped`, `capReason` | boolean, string | A critical or high failure limited the score |
| `total` | number | Results in the report, whatever their status |
| `counted`, `coverage`, `partial` | number, number, boolean | Checks counted, their share of the full list in percent, and whether that is under half |
| `counts` | `{ critical, high, medium, low, info }` | Warnings and failures by severity |
| `categories` | object[] | One per area: `id`, `title`, `weight`, `score`, `counted`, `skipped`, `total`, `failed`, `warned`, `passed` |

## What can change

Top-level fields, `score`, and the fields of a result listed here keep their meaning within a major version. `data` belongs to each check and can change in any release. New checks and new fields can appear at any time, so ignore what you do not know.
