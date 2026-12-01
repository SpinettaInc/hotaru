// Turns check results into a score out of 100 and a letter grade.
//
// 1. Each check that passed, warned or failed counts with its weight.
//    pass = 1, warn = 0.5, fail = 0, unless the check sets its own score.
//    info, skipped and failed-to-run checks do not count.
// 2. A category score is the weighted average of its checks.
// 3. The overall score is the weighted average of the categories that have
//    at least one counted check.
// 4. Caps keep one serious problem from being averaged away:
//    a critical failure caps the score at 39 (grade F), a high failure at 69 (grade C).
// 5. Coverage says how much of the full check list was actually counted.
//    Below 50% the grade is marked partial.

import { SEVERITIES } from './result.js';

export const CATEGORIES = [
    { id: 'transport', title: 'HTTPS and certificates', weight: 15 },
    { id: 'headers', title: 'Security headers', weight: 20 },
    { id: 'scripts', title: 'Scripts and supply chain', weight: 20 },
    { id: 'content', title: 'Page content, cookies and storage', weight: 10 },
    { id: 'exposure', title: 'Exposed files and disclosure', weight: 15 },
    { id: 'email', title: 'Email authentication', weight: 10 },
    { id: 'dns', title: 'DNS', weight: 5 },
    { id: 'runtime', title: 'Runtime behaviour', weight: 5 }
];

export const GRADES = [
    { grade: 'A+', min: 95 },
    { grade: 'A', min: 85 },
    { grade: 'B', min: 70 },
    { grade: 'C', min: 55 },
    { grade: 'D', min: 40 },
    { grade: 'F', min: 0 }
];

const COUNTED = new Set(['pass', 'warn', 'fail']);
const DEFAULT_SCORE = { pass: 1, warn: 0.5, fail: 0 };

export function gradeFor(score) {
    return GRADES.find((g) => score >= g.min).grade;
}

export function resultScore(result) {
    if (!COUNTED.has(result.status)) { return null; }
    return typeof result.score === 'number' ? Math.max(0, Math.min(1, result.score)) : DEFAULT_SCORE[result.status];
}

export function scoreResults(results) {
    const categories = CATEGORIES.map((category) => {
        const mine = results.filter((r) => r.category === category.id);
        let weight = 0;
        let earned = 0;
        for (const r of mine) {
            const s = resultScore(r);
            if (s === null) { continue; }
            weight += r.weight;
            earned += r.weight * s;
        }
        const counted = mine.filter((r) => COUNTED.has(r.status) && r.weight > 0).length;
        return {
            id: category.id,
            title: category.title,
            weight: category.weight,
            score: weight ? Math.round((earned / weight) * 100) : null,
            counted,
            // Weighted checks in this area that did not run. Shown next to the score so a high number is not over-read.
            skipped: mine.filter((r) => (r.status === 'skip' || r.status === 'error') && r.weight > 0).length,
            total: mine.length,
            failed: mine.filter((r) => r.status === 'fail').length,
            warned: mine.filter((r) => r.status === 'warn').length,
            passed: mine.filter((r) => r.status === 'pass').length
        };
    });

    const scored = categories.filter((c) => c.score !== null);
    const totalWeight = scored.reduce((sum, c) => sum + c.weight, 0);
    const raw = totalWeight ? scored.reduce((sum, c) => sum + c.score * c.weight, 0) / totalWeight : 0;

    const fails = results.filter((r) => r.status === 'fail');
    let cap = 100;
    let capReason = '';
    if (fails.some((r) => r.severity === 'critical')) {
        cap = 39;
        capReason = 'Capped at 39 because of a critical finding.';
    } else if (fails.some((r) => r.severity === 'high')) {
        cap = 69;
        capReason = 'Capped at 69 because of a high-severity finding.';
    }
    const score = scored.length ? Math.round(Math.min(raw, cap)) : null;

    const scoreable = results.filter((r) => r.status !== 'info' && r.weight > 0);
    const counted = results.filter((r) => COUNTED.has(r.status) && r.weight > 0).length;
    const counts = {};
    for (const severity of SEVERITIES) {
        counts[severity] = results.filter((r) => (r.status === 'fail' || r.status === 'warn') && r.severity === severity).length;
    }

    return {
        score,
        grade: score === null ? '-' : gradeFor(score),
        rawScore: Math.round(raw),
        capped: score !== null && raw > cap,
        capReason: score !== null && raw > cap ? capReason : '',
        coverage: scoreable.length ? Math.round((counted / scoreable.length) * 100) : 0,
        // Under half the checks ran: the grade describes only part of the site.
        partial: scoreable.length > 0 && counted / scoreable.length < 0.5,
        counted,
        total: results.length,
        counts,
        categories
    };
}

/* Findings to act on, worst first. Used for the "what to fix first" list. */
export function prioritize(results) {
    const rank = (r) => SEVERITIES.indexOf(r.severity) * 2 + (r.status === 'fail' ? 0 : 1);
    return results
        .filter((r) => r.status === 'fail' || r.status === 'warn')
        .sort((a, b) => rank(a) - rank(b) || b.weight - a.weight);
}
