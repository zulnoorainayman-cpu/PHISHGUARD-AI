
const $ = id => document.getElementById(id);

const VIEWS = {
    dashboard: ['Overview', '▦'],
    website: ['Website investigation', '◎'],
    history: ['Scan history', '◷'],
    reports: ['Reports & evidence', '▤'],
    ml: ['ML status', '⌘'],
    about: ['About PHISHGUARD AI', 'ⓘ'],
    settings: ['Settings', '⚙']
};

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;'
}[c]));

const api = async (u, o) => {
    const r = await fetch(u, o);
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw Error(j.error || `Request failed (${r.status})`);
    return j;
};

/* Display-friendly classification labels */

const displayClassification = c =>
    c === 'Suspected Brand Misuse'
        ? 'Suspicious Website Detected'
        : c;

const displaySummary = s =>
    String(s ?? '').replace(
        /Suspected Brand Misuse/g,
        'Suspicious Website Detected'
    );

const tag = c => {
    const label = displayClassification(c);
    const badgeClass = c === 'Suspected Brand Misuse'
        ? 'b-suspicious'
        : 'b-' + String(c).toLowerCase().replace(/ /g, '-');

    return `<span class="badge ${esc(badgeClass)}">${esc(label)}</span>`;
};

const when = s => String(s || '').replace('T', ' ');

$('nav').innerHTML = Object.entries(VIEWS)
    .map(([k, v]) =>
        `<button data-go="${k}">
            <span class="navicon">${v[1]}</span>${v[0]}
        </button>`
    ).join('');

$('s_url').textContent = location.origin;

/* Navigation */

function go(v) {
    document.querySelectorAll('.view').forEach(x =>
        x.classList.toggle('active', x.id === v)
    );

    document.querySelectorAll('#nav button').forEach(x =>
        x.classList.toggle('on', x.dataset.go === v)
    );

    $('page-title').textContent = VIEWS[v]?.[0] || 'Overview';

    ({
        dashboard: loadDash,
        history: loadHistory,
        reports: loadReports,
        ml: loadML
    })[v]?.();
}

document.addEventListener('click', e => {
    const b = e.target.closest('[data-go]');
    if (b) go(b.dataset.go);
});

/* Dashboard */

function stat(label, n, foot, icon) {
    return `<div class="stat">
        <span class="statmark">${icon}</span>
        <span class="statlabel">${label}</span>
        <strong>${n}</strong>
        <span class="statfoot">${foot}</span>
    </div>`;
}

async function loadDash() {
    try {
        await api('/api/health');
        $('status-text').textContent = 'Service online';
        $('status-text').parentElement.classList.add('online');
    } catch {
        $('status-text').textContent = 'Service offline';
        $('status-text').parentElement.classList.remove('online');
        return;
    }

    try {
        const s = await api('/api/stats');

        $('cards').innerHTML =
            stat('Total investigations', s.total, 'All saved website scans', '⌕') +
            stat('Website assessments', s.website, 'Website analysis records', '◎') +
            stat('Suspicious website detections', s.brand_misuse || 0, 'Known-brand signals require review', '!') +
            stat('Suspicious', s.suspicious, 'Signals need review', '◇');

        const max = Math.max(1, ...Object.values(s.by_class || {}));

        $('bars').innerHTML = s.total
            ? Object.entries(s.by_class || {}).map(([k, n]) =>
                `<div class="bar">
                    <span>${esc(displayClassification(k))}</span>
                    <div class="bartrack"><i style="width:${n / max * 100}%"></i></div>
                    <b>${n}</b>
                </div>`
            ).join('')
            : '<div class="empty">No investigations yet. Start by analysing a website.</div>';

        const rec = (await api('/api/scans'))
            .filter(x => x.scan_type === 'website')
            .slice(0, 5);

        $('recent').innerHTML = rec.length
            ? `<table class="tbl"><tbody>
                ${rec.map(r => `<tr>
                    <td>${esc(r.target)}</td>
                    <td>${tag(r.classification)}</td>
                    <td>${esc(when(r.created_at))}</td>
                </tr>`).join('')}
               </tbody></table>`
            : '<div class="empty">Your latest investigations will appear here.</div>';

        const m = await api('/api/model');

        $('modelbox').textContent = m.trained
            ? `Trained model available · Accuracy ${(Number(m.accuracy) * 100).toFixed(1)}% · F1 ${(Number(m.f1 ?? m.precision_phishing) * 100).toFixed(1)}% (${m.dataset || 'PhiUSIIL'})`
            : (m.message || 'Training pending. Current website classification uses rule-based analysis.');

    } catch (e) {
        $('recent').innerHTML =
            `<div class="error">${esc(e.message)}</div>`;
    }
}

/* Redirect-chain analysis display */

function redirectSection(a, heading = 'Smart redirect-chain analysis') {
    if (!a || typeof a !== 'object') {
        return `
            <h3>${esc(heading)}</h3>
            <p class="subtle">Redirect-chain information is not available for this investigation.</p>
        `;
    }

    const chain = Array.isArray(a.redirect_chain) ? a.redirect_chain : [];
    const indicators = Array.isArray(a.indicators) ? a.indicators : [];

    const redirectCount = Number(a.redirect_count ?? chain.length);
    const crossDomainCount = Number(a.cross_domain_redirect_count ?? 0);
    const downgradeCount = Number(a.https_downgrade_count ?? 0);

    const warningItems = [];

    if (crossDomainCount > 0) {
        warningItems.push(
            `<li>Cross-domain redirects detected: ${crossDomainCount}.</li>`
        );
    }

    if (downgradeCount > 0) {
        warningItems.push(
            `<li>HTTPS-to-HTTP downgrade detected: ${downgradeCount}.</li>`
        );
    }

    indicators.forEach(item => {
        warningItems.push(`<li>${esc(item)}</li>`);
    });

    const chainHtml = chain.length
        ? `<div class="kv">
            ${chain.map((item, index) => `
                <div>Redirect ${index + 1}</div>
                <div>
                    <strong>HTTP ${esc(item.status_code ?? 'Unknown')}</strong>
                    <p>${esc(item.from_url || 'Unknown source')}</p>
                    <p>↓</p>
                    <p>${esc(item.to_url || 'Unknown destination')}</p>
                    ${item.cross_domain
                        ? '<span class="badge b-suspicious">Cross-domain change</span>'
                        : ''}
                    ${item.https_downgrade
                        ? '<span class="badge b-suspicious">HTTPS downgrade</span>'
                        : ''}
                </div>
            `).join('')}
        </div>`
        : '<p class="subtle">No HTTP redirects were recorded.</p>';

    return `
        <h3>${esc(heading)}</h3>

        <div class="kv">
            <div>Redirect count</div>
            <div>${esc(redirectCount)}</div>
            <div>Original URL</div>
            <div>${esc(a.original_url || 'Not available')}</div>
            <div>Final destination</div>
            <div>${esc(a.final_url || 'Not available')}</div>
            <div>Original hostname</div>
            <div>${esc(a.original_host || 'Not available')}</div>
            <div>Final hostname</div>
            <div>${esc(a.final_host || 'Not available')}</div>
            <div>Cross-domain redirects</div>
            <div>${esc(crossDomainCount)}</div>
            <div>HTTPS downgrades</div>
            <div>${esc(downgradeCount)}</div>
            <div>Registered domain changed</div>
            <div>${a.registered_domain_changed ? 'Yes' : 'No'}</div>
        </div>

        <h3>Redirect path</h3>
        ${chainHtml}

        <h3>Redirect security indicators</h3>
        <ul class="ev">
            ${warningItems.length
                ? warningItems.join('')
                : '<li>No cross-domain or HTTPS downgrade indicators were reported.</li>'}
        </ul>

        <p class="subtle">
            Redirect behavior is an investigation signal, not proof that a website is malicious.
            Domain comparison may be approximate.
        </p>
    `;
}

/* Similar Website Finder */

async function loadSimilarWebsites(output, scanId) {
    const resultCard = output.querySelector('.resultbox');

    if (!resultCard) return;

    const section = document.createElement('section');
    section.className = 'similar-section';
    section.innerHTML = `
        <h3>Similar Website Finder</h3>
        <p class="subtle">Checking previously saved website investigations...</p>
    `;

    resultCard.appendChild(section);

    try {
        const data = await api(
            `/api/scans/${encodeURIComponent(scanId)}/similar`
        );

        if (!resultCard.isConnected) return;

        const matches = Array.isArray(data.matches)
            ? data.matches
            : [];

        section.innerHTML = `
            <h3>Similar Website Finder</h3>

            <div class="similar-summary">
                <div>
                    <span>Previous scans compared</span>
                    <strong>${Number(data.total_previous_scans) || 0}</strong>
                </div>
                <div>
                    <span>Potential matches</span>
                    <strong>${Number(data.match_count) || 0}</strong>
                </div>
            </div>

            ${matches.length
                ? `
                    <h3>Potential lookalike websites</h3>
                    <div class="history-table-wrap">
                        <table class="tbl">
                            <thead>
                                <tr>
                                    <th>WEBSITE</th>
                                    <th>SIMILARITY</th>
                                    <th>CLASSIFICATION</th>
                                    <th>SCAN DATE</th>
                                    <th>MATCH TYPE</th>
                                </tr>
                            </thead>
                            <tbody>
                                ${matches.map(item => `
                                    <tr>
                                        <td>${esc(item.url || item.hostname)}</td>
                                        <td>
                                            <strong>${Number(item.similarity_percent) || 0}%</strong>
                                        </td>
                                        <td>${tag(item.classification || 'Inconclusive')}</td>
                                        <td>${esc(when(item.created_at))}</td>
                                        <td>${esc(item.match_label || 'Potential lookalike domain')}</td>
                                    </tr>
                                `).join('')}
                            </tbody>
                        </table>
                    </div>
                `
                : `
                    <div class="empty">
                        No similar websites were found in the saved scan history.
                    </div>
                `
            }

            <p class="subtle similar-notice">
                ${esc(data.notice || 'Domain similarity is an investigation signal, not proof of cloning or malicious activity.')}
            </p>
        `;

    } catch (e) {
        if (!resultCard.isConnected) return;

        section.innerHTML = `
            <h3>Similar Website Finder</h3>
            <p class="subtle">
                Similarity results could not be loaded: ${esc(e.message)}
            </p>
        `;
    }
}

/* Display complete scan result */

function showResult(box, s) {
    const d = s.details || {};
    const c = d.comparison;
    const brand = d.brand_identification;

    const kv = [
        ['URL', d.url],
        ['Hostname', d.hostname],
        ['HTTP status', d.http_status],
        ['HTTPS', d.https ? 'Yes' : 'No'],
        ['Page title', d.title || 'Not available'],
        ['SSL issuer', d.ssl?.issuer || d.ssl?.error || 'Not available'],
        ['External link hosts', (d.external_link_hosts || []).join(', ') || 'None detected']
    ].filter(x => x[1] !== undefined);

    const meter = (l, v) =>
        `<div class="bar">
            <span>${l}</span>
            <div class="bartrack">
                <i style="width:${Math.max(0, Math.min(1, Number(v) || 0)) * 100}%"></i>
            </div>
            <b>${((Number(v) || 0) * 100).toFixed(0)}%</b>
        </div>`;

    const output = $(box);

    if (!output) return;

    output.innerHTML = `
        <article class="card resultbox">
            <div class="result-head">
                ${tag(s.classification)}
                <span class="meta">Scan ${esc(s.id)} · ${esc(when(s.created_at))}</span>
            </div>

            <h3>Detection result</h3>
            <p>${esc(displaySummary(s.summary))}</p>

            <h3>Collected website details</h3>
            <div class="kv">
                ${kv.map(([k, v]) =>
                    `<div>${k}</div><div>${esc(v)}</div>`
                ).join('')}
            </div>

            ${redirectSection(d.redirect_analysis)}

            ${d.reference_redirect_analysis
                ? redirectSection(d.reference_redirect_analysis, 'Trusted reference redirect analysis')
                : ''}

            <h3>Evidence and reasons</h3>
            <ul class="ev">
                ${(s.evidence || []).map(e =>
                    `<li>${esc(displaySummary(e))}</li>`
                ).join('') ||
                    '<li>No evidence items returned.</li>'}
            </ul>

            ${d.ml_assessment ? `
                <h3>Machine-learning phishing URL assessment</h3>
                <div class="kv">
                    <div>Model</div>
                    <div>${esc(d.ml_assessment.model_type)}</div>
                    <div>Prediction</div>
                    <div>${esc(d.ml_assessment.prediction)}</div>
                    <div>Phishing-like risk estimate</div>
                    <div>${Number(d.ml_assessment.phishing_risk_percent).toFixed(1)}%</div>
                    <div>Features used</div>
                    <div>${esc(d.ml_assessment.features_used)}</div>
                </div>
                <p class="subtle">This is a supplementary URL-pattern signal, not proof of cloning or fraud.</p>
            ` : ''}

            ${brand ? `
                <h3>Automatic brand identification</h3>
                <div class="kv">
                    <div>Candidate brand</div>
                    <div>${esc(brand.name)}</div>
                    <div>Official reference</div>
                    <div>${esc(brand.official_url)}</div>
                    <div>Catalogue match score</div>
                    <div>${(Number(brand.catalogue_match_score || 0) * 100).toFixed(0)}%</div>
                </div>
            ` : ''}

            ${c ? `
                <h3>Similarity to trusted reference</h3>
                ${meter('Overall', c.score)}
                ${meter('Title', c.parts.title)}
                ${meter('HTML structure', c.parts.structure)}
                ${meter('Description', c.parts.description)}
                ${meter('Domain similarity', c.domain_similarity)}
                <p class="subtle">Scores measure similarity only. They do not prove cloning.</p>
            ` : ''}

            <h3>Limitations</h3>
            <ul class="ev">
                ${(d.limitations || []).map(x => `<li>${esc(x)}</li>`).join('')}
            </ul>

            <div class="actions">
                <a href="/api/scans/${encodeURIComponent(s.id)}/report.pdf">
                    <button>Download PDF</button>
                </a>
                <a href="/api/scans/${encodeURIComponent(s.id)}/report.csv">
                    <button>Download CSV</button>
                </a>
            </div>

            <details>
                <summary>View raw analysis data</summary>
                <pre>${esc(JSON.stringify(d, null, 2))}</pre>
            </details>
        </article>`;

    // Load saved-history similarity results below the scan report.
    loadSimilarWebsites(output, s.id);
}

/* Scan function */

async function run(btn, out, fn) {
    const old = btn.innerHTML;

    btn.disabled = true;
    btn.textContent = 'Analysing…';

    $(out).innerHTML = `
        <article class="card resultbox">
            <h3>PHISHGUARD AI is analysing your website</h3>
            <p>Your URL has been submitted successfully.</p>
            <p class="subtle">Checking website information, brand indicators, page similarity, redirect paths and phishing URL patterns. Please wait…</p>
            <div class="bartrack">
                <i style="width:100%; animation: pulse 1.5s infinite;"></i>
            </div>
        </article>`;

    try {
        const result = await fn();
        showResult(out, result);

        await loadHistory();
        await loadDash();
    } catch (e) {
        $(out).innerHTML = `
            <div class="error">
                <strong>Website analysis could not be completed.</strong>
                <p>${esc(e.message)}</p>
                <p>Please check the URL and try again.</p>
            </div>`;
    } finally {
        btn.disabled = false;
        btn.innerHTML = old;
    }
}

/* Place results immediately after the Scan button */

if ($('w_go') && $('w_out')) {
    $('w_go').insertAdjacentElement('afterend', $('w_out'));
}

/* Detection mode selection */

$('w_mode').onchange = () => {
    const automatic = $('w_mode').value === 'automatic';
    $('reference_wrap').hidden = automatic;
    $('automatic_note').hidden = !automatic;
};

/* Start a website scan */

async function startWebsiteScan() {
    if ($('w_go').disabled) return;

    const u = $('w_url').value.trim();
    const r = $('w_ref').value.trim();
    const mode = $('w_mode').value;

    if (!u) {
        $('w_out').innerHTML =
            '<div class="error">Enter the website URL first.</div>';
        $('w_url').focus();
        return;
    }

    if (mode === 'reference' && !r) {
        $('w_out').innerHTML =
            '<div class="error">Enter the genuine website for the same brand, or choose automatic brand detection.</div>';
        $('w_ref').focus();
        return;
    }

    $('w_url').value = '';
    $('w_ref').value = '';

    run($('w_go'), 'w_out', () =>
        api('/api/website/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                url: u,
                reference_url: r,
                mode
            })
        })
    );
}

$('w_go').onclick = startWebsiteScan;

['w_url', 'w_ref'].forEach(id => {
    $(id).addEventListener('keydown', event => {
        if (event.key === 'Enter') {
            event.preventDefault();
            startWebsiteScan();
        }
    });
});

/* Scan history */

let historyRequestNumber = 0;

async function loadHistory() {
    const requestNumber = ++historyRequestNumber;

    const q = $('h_q').value.trim();
    const c = $('h_c').value;

    const refreshButton = $('h_refresh');
    const previousText = refreshButton.textContent;

    refreshButton.disabled = true;
    refreshButton.textContent = 'Refreshing…';

    $('h_list').innerHTML =
        '<div class="empty">Loading scan history…</div>';

    try {
        const rows = await api(
            `/api/scans?q=${encodeURIComponent(q)}&type=website&classification=${encodeURIComponent(c)}`
        );

        if (requestNumber !== historyRequestNumber) return;

        $('h_list').innerHTML = rows.length
            ? `<div class="history-table-wrap">
                <table class="tbl">
                    <thead>
                        <tr>
                            <th>WEBSITE</th>
                            <th>CLASSIFICATION</th>
                            <th>DATE</th>
                            <th>SCAN ID</th>
                            <th>ACTIONS</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${rows.map(r => `<tr>
                            <td>${esc(r.target)}</td>
                            <td>${tag(r.classification)}</td>
                            <td>${esc(when(r.created_at))}</td>
                            <td>${esc(r.id)}</td>
                            <td class="history-actions">
                                <button type="button"
                                    class="history-view"
                                    data-open="${esc(r.id)}">
                                    View
                                </button>

                                <button type="button"
                                    class="history-delete"
                                    data-delete="${esc(r.id)}"
                                    aria-label="Delete scan ${esc(r.id)}"
                                    title="Delete scan">
                                    <svg viewBox="0 0 24 24"
                                        width="17" height="17"
                                        fill="none"
                                        stroke="currentColor"
                                        stroke-width="1.8"
                                        stroke-linecap="round"
                                        stroke-linejoin="round"
                                        aria-hidden="true">
                                        <path d="M3 6h18"/>
                                        <path d="M8 6V4h8v2"/>
                                        <path d="m19 6-1 14H6L5 6"/>
                                        <path d="M10 11v5M14 11v5"/>
                                    </svg>
                                </button>
                            </td>
                        </tr>`).join('')}
                    </tbody>
                </table>
               </div>`
            : '<div class="empty">No website investigations found.</div>';

    } catch (e) {
        if (requestNumber === historyRequestNumber) {
            $('h_list').innerHTML = `
                <div class="error">
                    <strong>Could not load scan history.</strong>
                    <p>${esc(e.message)}</p>
                    <p>Check that PHISHGUARD AI is running, then press Refresh.</p>
                </div>`;
        }
    } finally {
        if (requestNumber === historyRequestNumber) {
            refreshButton.disabled = false;
            refreshButton.textContent = previousText;
        }
    }
}

/* History search and filter */

$('h_q').oninput = loadHistory;
$('h_c').onchange = loadHistory;
$('h_refresh').onclick = loadHistory;

/* View and delete history actions */

document.addEventListener('click', async e => {
    const v = e.target.closest('[data-open]');
    const d = e.target.closest('[data-delete]');

    if (v) {
        e.preventDefault();

        if (v.disabled) return;

        const scanId = v.dataset.open;
        const originalText = v.textContent;

        v.disabled = true;
        v.textContent = 'Loading…';

        $('h_out').innerHTML =
            '<div class="empty">Loading saved investigation…</div>';

        try {
            const s = await api(
                '/api/scans/' + encodeURIComponent(scanId)
            );

            if (!s || !s.id) {
                throw Error('The requested scan record was not found.');
            }

            showResult('h_out', s);

            $('h_out').scrollIntoView({
                behavior: 'smooth',
                block: 'start'
            });

        } catch (x) {
            $('h_out').innerHTML = `
                <div class="error">
                    <strong>Could not open this investigation.</strong>
                    <p>${esc(x.message)}</p>
                </div>`;
        } finally {
            v.disabled = false;
            v.textContent = originalText;
        }

        return;
    }

    if (d) {
        e.preventDefault();

        if (d.disabled) return;

        const scanId = d.dataset.delete;

        const confirmed = confirm(
            `Are you sure you want to permanently delete scan ${scanId}?\n\nThis action cannot be undone.`
        );

        if (!confirmed) return;

        d.disabled = true;

        try {
            await api(
                '/api/scans/' + encodeURIComponent(scanId),
                { method: 'DELETE' }
            );

            $('h_out').innerHTML = `
                <div class="success-message">
                    <strong>Scan deleted successfully.</strong>
                    <p>Investigation ${esc(scanId)} has been removed from history.</p>
                </div>`;

            await loadHistory();
            await loadDash();

        } catch (x) {
            $('h_out').innerHTML = `
                <div class="error">
                    <strong>Could not delete this investigation.</strong>
                    <p>${esc(x.message)}</p>
                </div>`;

            d.disabled = false;
        }
    }
});

/* Reports */

async function loadReports() {
    try {
        const rows = await api('/api/scans?type=website');

        $('r_list').innerHTML = rows.length
            ? `<article class="card">
                <table class="tbl">
                    <thead>
                        <tr>
                            <th>WEBSITE</th>
                            <th>RESULT</th>
                            <th>DATE</th>
                            <th>EXPORT</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${rows.map(r => `<tr>
                            <td>${esc(r.target)}</td>
                            <td>${tag(r.classification)}</td>
                            <td>${esc(when(r.created_at))}</td>
                            <td>
                                <a href="/api/scans/${encodeURIComponent(r.id)}/report.pdf">PDF</a> ·
                                <a href="/api/scans/${encodeURIComponent(r.id)}/report.csv">CSV</a>
                            </td>
                        </tr>`).join('')}
                    </tbody>
                </table>
            </article>`
            : '<article class="card empty">Reports will appear after your first website investigation.</article>';

    } catch (e) {
        $('r_list').innerHTML =
            `<div class="error">${esc(e.message)}</div>`;
    }
}

/* Machine-learning status */

async function loadML() {
    try {
        const m = await api('/api/model');

        const percent = value => {
            if (value === null || value === undefined || value === '') {
                return 'Not available';
            }

            const number = Number(value);

            return Number.isFinite(number)
                ? (number * 100).toFixed(2) + '%'
                : 'Not available';
        };

        const rowsValue = Number(m.rows ?? m.dataset_rows_used);
        const featureCount = Number(
            m.feature_count ?? (Array.isArray(m.features) ? m.features.length : NaN)
        );

        const rowsText = Number.isFinite(rowsValue)
            ? rowsValue.toLocaleString()
            : 'Not available';

        const featuresText = Number.isFinite(featureCount)
            ? featureCount
            : 'Not available';

        $('ml_box').innerHTML = m.trained
            ? `<h3>Trained model available</h3>

                <p class="subtle">
                    Dataset: ${esc(m.dataset || 'PhiUSIIL_Phishing_URL_Dataset')}
                    · ${esc(rowsText)} rows
                </p>

                <p>
                    Phishing-class precision: ${percent(m.precision ?? m.precision_phishing)} ·
                    Recall: ${percent(m.recall ?? m.recall_phishing)} ·
                    F1: ${percent(m.f1 ?? m.f1_phishing)} ·
                    Overall accuracy: ${percent(m.accuracy)}
                </p>

                <p>
                    ROC-AUC: ${percent(m.roc_auc_phishing ?? m.roc_auc)}
                </p>

                <p class="subtle">
                    ${esc(m.split_method || 'Stratified train-test evaluation')}.
                    ${esc(featuresText)} URL-derived features.
                    Model estimates phishing URL patterns and does not independently prove website cloning.
                </p>

                <p class="subtle">
                    ${esc(m.warning || 'Evaluation results are based on the reported dataset split and do not guarantee real-world performance.')}
                </p>`

            : `<h3>Training pending</h3>
                <p class="subtle">
                    ${esc(m.message || 'No verified model metrics are available yet.')}
                </p>
                <p class="subtle">
                    No model performance is claimed until documented training and evaluation results are available.
                </p>`;

    } catch (e) {
        $('ml_box').innerHTML =
            `<div class="error">${esc(e.message)}</div>`;
    }
}

/* Open dashboard on startup */

go('dashboard');

/* =========================================================
   GLOBAL WEBSITE DISCOVERY AND CANDIDATE VERIFICATION
   Uses the existing backend discovery APIs.
   ========================================================= */

function addGlobalDiscovery(output, scan) {
    const resultCard = output.querySelector('.resultbox');
    if (!resultCard) return;

    const details = scan.details || {};
    const brand = details.brand_identification;

    if (!brand || !brand.name || !brand.official_url) {
        return;
    }

    const section = document.createElement('section');
    section.className = 'discovery-section';

    section.innerHTML = `
        <h3>Global Similar Website Discovery</h3>

        <p class="subtle">
            Search indexed web results for websites related to
            <strong>${esc(brand.name)}</strong>, then compare selected
            candidates with the official reference.
        </p>

        <div class="discovery-controls">
            <button type="button" class="discovery-search">
                Discover similar websites
            </button>
        </div>

        <div class="discovery-output">
            <p class="subtle">
                Search results are candidates only. They are not confirmed
                phishing websites.
            </p>
        </div>
    `;

    resultCard.appendChild(section);

    const searchButton = section.querySelector('.discovery-search');
    const discoveryOutput = section.querySelector('.discovery-output');

    searchButton.addEventListener('click', async () => {
        searchButton.disabled = true;
        searchButton.textContent = 'Searching the web…';

        discoveryOutput.innerHTML = `
            <div class="empty">
                Searching indexed websites for ${esc(brand.name)}…
            </div>
        `;

        try {
            const data = await api('/api/website/discover', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    brand: brand.name
                })
            });

            const candidates = Array.isArray(data.results)
                ? data.results
                : [];

            if (!section.isConnected) return;

            if (!candidates.length) {
                discoveryOutput.innerHTML = `
                    <div class="empty">
                        No search candidates were returned.
                    </div>
                `;
                return;
            }

            const candidateRows = candidates.map((item, index) => {
                const url = String(item.url || '');
                const title = String(item.title || item.domain || url);
                const snippet = String(item.snippet || '');
                const domain = String(item.domain || '');

                return `
                    <article class="discovery-candidate">
                        <div class="discovery-candidate-head">
                            <input
                                type="checkbox"
                                class="discovery-select"
                                value="${esc(url)}"
                                aria-label="Select candidate ${index + 1}"
                            >

                            <div class="discovery-candidate-content">
                                <a
                                    href="${esc(url)}"
                                    target="_blank"
                                    rel="noopener noreferrer"
                                >${esc(title)}</a>

                                <p>${esc(url)}</p>

                                ${snippet
                                    ? `<p>${esc(snippet)}</p>`
                                    : ''}

                                <div class="discovery-meta">
                                    <span>${esc(domain)}</span>
                                    <span>Search candidate ${index + 1}</span>
                                </div>
                            </div>
                        </div>
                    </article>
                `;
            }).join('');

            discoveryOutput.innerHTML = `
                <div class="discovery-summary">
                    <p>
                        <strong>${candidates.length}</strong>
                        search candidates returned.
                    </p>

                    <p class="discovery-count">
                        Select up to five candidates for page verification.
                    </p>
                </div>

                <div class="discovery-candidates">
                    ${candidateRows}
                </div>

                <div class="discovery-controls">
                    <button type="button" class="verify-button">
                        Verify selected websites
                    </button>
                </div>

                <div class="discovery-results"></div>

                <div class="discovery-notice">
                    Search engine results may include legitimate websites,
                    articles, unrelated pages and hosted content.
                    A search result is not proof of phishing or cloning.
                </div>
            `;

            const checkboxes = [
                ...discoveryOutput.querySelectorAll('.discovery-select')
            ];

            checkboxes.forEach(checkbox => {
                checkbox.addEventListener('change', () => {
                    const selected = checkboxes.filter(x => x.checked);

                    if (selected.length > 5) {
                        checkbox.checked = false;
                        alert('You can verify a maximum of five websites at a time.');
                    }
                });
            });

            const verifyButton =
                discoveryOutput.querySelector('.verify-button');

            verifyButton.addEventListener('click', async () => {
                const selected = checkboxes
                    .filter(x => x.checked)
                    .map(x => x.value)
                    .filter(Boolean)
                    .slice(0, 5);

                const resultsBox =
                    discoveryOutput.querySelector('.discovery-results');

                if (!selected.length) {
                    alert('Select at least one candidate website first.');
                    return;
                }

                verifyButton.disabled = true;
                verifyButton.textContent = 'Verifying websites…';

                resultsBox.innerHTML = `
                    <div class="empty">
                        Comparing selected websites with the official
                        ${esc(brand.name)} reference…
                    </div>
                `;

                try {
                    const verification = await api(
                        '/api/website/verify-candidates',
                        {
                            method: 'POST',
                            headers: {
                                'Content-Type': 'application/json'
                            },
                            body: JSON.stringify({
                                brand: brand.name,
                                official_url: brand.official_url,
                                candidates: selected
                            })
                        }
                    );

                    const results = Array.isArray(verification.results)
                        ? verification.results
                        : [];

                    resultsBox.innerHTML = `
                        <h3>Website verification results</h3>

                        <p class="subtle">
                            ${results.length} candidate websites processed.
                        </p>

                        ${results.length
                            ? `
                                <div class="history-table-wrap">
                                    <table class="tbl discovery-results-table">
                                        <thead>
                                            <tr>
                                                <th>WEBSITE</th>
                                                <th>SIMILARITY</th>
                                                <th>CLASSIFICATION</th>
                                                <th>VERIFICATION</th>
                                            </tr>
                                        </thead>

                                        <tbody>
                                            ${results.map(item => {
                                                const classification =
                                                    item.classification || 'Unverified';

                                                const status =
                                                    item.verification_status || 'Not available';

                                                const similarity =
                                                    Number(item.similarity_percent);

                                                const similarityText =
                                                    Number.isFinite(similarity)
                                                        ? `${similarity}%`
                                                        : 'Not available';

                                                const statusClass =
                                                    classification === 'Potential Clone'
                                                        ? 'warning'
                                                        : classification === 'Unverified'
                                                            ? ''
                                                            : 'verified';

                                                return `
                                                    <tr>
                                                        <td>
                                                            <a
                                                                href="${esc(item.final_url || item.url || '#')}"
                                                                target="_blank"
                                                                rel="noopener noreferrer"
                                                            >
                                                                ${esc(item.hostname || item.url || 'Unknown')}
                                                            </a>
                                                            <p class="subtle">
                                                                ${esc(item.reason || '')}
                                                            </p>
                                                        </td>

                                                        <td>
                                                            <strong>${esc(similarityText)}</strong>
                                                        </td>

                                                        <td>
                                                            ${tag(classification)}
                                                        </td>

                                                        <td>
                                                            <span class="discovery-status ${statusClass}">
                                                                ${esc(status)}
                                                            </span>
                                                        </td>
                                                    </tr>
                                                `;
                                            }).join('')}
                                        </tbody>
                                    </table>
                                </div>
                            `
                            : `
                                <div class="empty">
                                    No verification results were returned.
                                </div>
                            `
                        }

                        <div class="discovery-notice">
                            ${esc(
                                verification.notice ||
                                'Page similarity is an investigation signal, not proof of website ownership, cloning or malicious activity.'
                            )}
                        </div>
                    `;

                } catch (error) {
                    resultsBox.innerHTML = `
                        <div class="error">
                            <strong>Candidate verification failed.</strong>
                            <p>${esc(error.message)}</p>
                        </div>
                    `;
                } finally {
                    verifyButton.disabled = false;
                    verifyButton.textContent = 'Verify selected websites';
                }
            });

        } catch (error) {
            discoveryOutput.innerHTML = `
                <div class="error">
                    <strong>Website discovery failed.</strong>
                    <p>${esc(error.message)}</p>
                </div>
            `;
        } finally {
            searchButton.disabled = false;
            searchButton.textContent = 'Discover similar websites';
        }
    });
}

/* Attach global discovery to newly displayed scan results. */

const originalShowResult = showResult;

showResult = function(box, scan) {
    originalShowResult(box, scan);

    const output = $(box);

    if (output) {
        addGlobalDiscovery(output, scan);
    }
};
