// What a check returns. One check gives one result.
//
//   status    pass | warn | fail | info | skip | error
//   severity  critical | high | medium | low | info   (how bad a warn or fail is)
//   summary   one sentence
//   evidence  short strings: what was seen
//   actions   what to do about it, most useful first
//   refs      links for further reading
//   score     0..1, optional. Defaults to 1 for pass, 0.5 for warn and 0 for fail.
//   data      anything the report can use (inventories, tables)

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
export const STATUSES = ['fail', 'warn', 'pass', 'info', 'skip', 'error'];

function make(status, severity, summary, extra = {}) {
    return {
        status,
        severity,
        summary,
        evidence: extra.evidence || [],
        actions: extra.actions || [],
        refs: extra.refs || [],
        ...(extra.score === undefined ? {} : { score: extra.score }),
        ...(extra.data === undefined ? {} : { data: extra.data })
    };
}

export const pass = (summary, extra) => make('pass', 'info', summary, extra);
export const info = (summary, extra) => make('info', 'info', summary, extra);
export const warn = (severity, summary, extra) => make('warn', severity, summary, extra);
export const fail = (severity, summary, extra) => make('fail', severity, summary, extra);
export const skip = (summary, extra) => make('skip', 'info', summary, extra);

/*
 * Builds a result from a list of problems, each { severity, text, action }.
 * No problems means a pass. The worst problem sets the severity. Problems of
 * high or critical severity make it a fail, anything lower a warning.
 */
export function fromIssues(issues, okSummary, { max = Infinity, ...extra } = {}) {
    if (!issues.length) { return pass(okSummary, extra); }
    // Sorted before the list is cut to `max`, so the worst findings are the ones kept.
    const sorted = issues.slice().sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity)).slice(0, max);
    const worst = sorted[0].severity;
    const actions = [];
    for (const issue of sorted) {
        if (issue.action && !actions.includes(issue.action)) { actions.push(issue.action); }
    }
    const status = extra.status || (worst === 'critical' || worst === 'high' ? 'fail' : 'warn');
    return make(status, worst, extra.summary || sorted[0].text, {
        ...extra,
        evidence: (extra.evidence || []).concat(sorted.map((i) => i.text)),
        actions: actions.concat(extra.actions || [])
    });
}
