/**
 * Dashboard.js — AI-Augmented Spear Phishing Generator
 * Interactive web dashboard controller
 */

const API = {
    profiles: '/api/profiles',
    scenarios: '/api/scenarios',
    generate: '/api/generate',
    analyze: '/api/analyze',
    mitre: '/api/mitre',
    status: '/api/status',
};

// ── State ─────────────────────────────────────────────
const state = {
    profiles: [],
    scenarios: [],
    selectedProfile: null,
    selectedScenario: null,
    lastResult: null,
    mitre: null,
    status: null,
};

// ── Init ──────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
    await Promise.all([
        loadStatus(),
        loadProfiles(),
        loadScenarios(),
        loadMitre(),
    ]);
    renderAll();
});

// ── Data Fetchers ─────────────────────────────────────
async function fetchJSON(url, options = {}) {
    try {
        const resp = await fetch(url, options);
        if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
        return await resp.json();
    } catch (err) {
        console.error(`Fetch ${url} failed:`, err);
        return null;
    }
}

async function loadStatus() {
    state.status = await fetchJSON(API.status);
    renderStatus();
}

async function loadProfiles() {
    const data = await fetchJSON(API.profiles);
    if (data) state.profiles = data.profiles;
}

async function loadScenarios() {
    const data = await fetchJSON(API.scenarios);
    if (data) state.scenarios = data.scenarios;
}

async function loadMitre() {
    state.mitre = await fetchJSON(API.mitre);
}

// ── Renderers ─────────────────────────────────────────
function renderAll() {
    renderStatus();
    renderProfiles();
    renderScenarios();
    renderMitre();
}

function renderStatus() {
    const el = document.getElementById('status-bar');
    if (!el || !state.status) return;

    const s = state.status;
    const llmDot = s.llm_available ? 'status-dot--green' : 'status-dot--red';
    const llmText = s.llm_available
        ? `LLM: ${s.llm_model}`
        : 'LLM: Offline (Template Mode)';

    el.innerHTML = `
        <div class="status-chip">
            <span class="status-dot ${llmDot}"></span>
            <span>${llmText}</span>
        </div>
        <div class="status-chip">
            <span class="status-dot status-dot--green"></span>
            <span>Profiles: ${s.profiles_loaded}</span>
        </div>
        <div class="status-chip">
            <span class="status-dot status-dot--amber"></span>
            <span>Mode: ${s.mode}</span>
        </div>
    `;
}

function renderProfiles() {
    const el = document.getElementById('profile-list');
    if (!el) return;

    el.innerHTML = state.profiles.map(p => {
        const initials = p.name.split(' ').map(n => n[0]).join('');
        const active = state.selectedProfile?.profile_id === p.profile_id
            ? 'profile-item--active' : '';
        return `
            <div class="profile-item ${active}" onclick="selectProfile('${p.profile_id}')">
                <div class="profile-avatar">${initials}</div>
                <div class="profile-info">
                    <div class="profile-name">${p.name}</div>
                    <div class="profile-role">${p.role} at ${p.company}</div>
                </div>
                <div class="profile-score">${p.information_richness.toFixed(0)}%</div>
            </div>
        `;
    }).join('');
}

function renderScenarios() {
    const el = document.getElementById('scenario-grid');
    if (!el) return;

    el.innerHTML = state.scenarios.map(s => {
        const active = state.selectedScenario === s.key
            ? 'scenario-btn--active' : '';
        return `
            <button class="scenario-btn ${active}" onclick="selectScenario('${s.key}')">
                <span class="scenario-btn__name">${s.name}</span>
                <span class="scenario-btn__mitre">${s.mitre_technique}</span>
            </button>
        `;
    }).join('');
}

function renderMitre() {
    if (!state.mitre) return;

    // Attack chain
    const chainEl = document.getElementById('mitre-chain');
    if (chainEl) {
        chainEl.innerHTML = state.mitre.attack_chain.map(step => `
            <div class="mitre-step">
                <div class="mitre-step__num">Step ${step.step}</div>
                <div class="mitre-step__phase">${step.phase}</div>
                <div class="mitre-step__tech">${step.technique_id}</div>
                <div class="mitre-step__desc">${step.description}</div>
            </div>
        `).join('');
    }

    // Technique cards
    const techEl = document.getElementById('technique-grid');
    if (techEl) {
        techEl.innerHTML = state.mitre.techniques.map(t => `
            <div class="technique-card">
                <div class="technique-card__id">${t.id}</div>
                <div class="technique-card__name">${t.name}</div>
                <div class="technique-card__desc">${t.description}</div>
                ${t.sub_techniques.length ? `
                    <div class="technique-card__subs">
                        ${t.sub_techniques.map(s => `
                            <div class="technique-card__sub">
                                <span>${s.id}</span> — ${s.name}
                            </div>
                        `).join('')}
                    </div>
                ` : ''}
            </div>
        `).join('');
    }
}

function renderDetection(detection) {
    // Gauge
    const gaugeEl = document.getElementById('detection-gauge');
    if (gaugeEl) {
        const score = detection.score;
        const circumference = 2 * Math.PI * 70; // r=70
        const offset = circumference - (score / 100) * circumference;

        let strokeColor = 'var(--accent-green)';
        if (score >= 80) strokeColor = 'var(--accent-red)';
        else if (score >= 60) strokeColor = 'var(--accent-amber)';
        else if (score >= 35) strokeColor = 'var(--accent-purple)';

        gaugeEl.innerHTML = `
            <div class="gauge-circle">
                <svg viewBox="0 0 160 160">
                    <circle class="gauge-bg" cx="80" cy="80" r="70"/>
                    <circle class="gauge-fill" cx="80" cy="80" r="70"
                        style="stroke-dasharray:${circumference};stroke-dashoffset:${offset};stroke:${strokeColor}"/>
                </svg>
                <div class="gauge-value">
                    <div class="gauge-number">${score.toFixed(0)}</div>
                    <div class="gauge-label">Score</div>
                </div>
            </div>
            <div class="risk-badge risk-badge--${detection.risk_level}">
                ${detection.risk_level.toUpperCase()}
            </div>
        `;
    }

    // Indicators
    const indEl = document.getElementById('indicator-list');
    if (indEl) {
        indEl.innerHTML = detection.indicators.map(i => `
            <div class="indicator-item indicator-item--${i.severity}">
                <div>
                    <div class="indicator-cat">${i.category}</div>
                    <div class="indicator-detail">${i.detail}</div>
                </div>
            </div>
        `).join('') || '<div class="text-dim text-center">No indicators found</div>';
    }

    // Recommendations
    const recEl = document.getElementById('rec-list');
    if (recEl) {
        recEl.innerHTML = detection.recommendations.map(r => `
            <div class="rec-item">${r}</div>
        `).join('');
    }
}

// ── Actions ───────────────────────────────────────────
function selectProfile(profileId) {
    state.selectedProfile = state.profiles.find(p => p.profile_id === profileId);
    renderProfiles();
    updateProfileDetails();
}

function selectScenario(key) {
    state.selectedScenario = key;
    renderScenarios();
}

function updateProfileDetails() {
    const el = document.getElementById('profile-details');
    if (!el || !state.selectedProfile) return;

    const p = state.selectedProfile;
    el.innerHTML = `
        <div class="fade-in">
            <p><strong>Name:</strong> ${p.name}</p>
            <p><strong>Role:</strong> ${p.role}</p>
            <p><strong>Company:</strong> ${p.company} (${p.company_industry})</p>
            <p><strong>Seniority:</strong> ${p.seniority}</p>
            <p><strong>Skills:</strong> ${p.skills.slice(0, 6).join(', ')}</p>
            <p><strong>Richness:</strong> <span class="text-cyan text-mono">${p.information_richness.toFixed(0)}%</span></p>
            ${p.exploitability_notes.length ? `
                <div class="mt-16">
                    <strong>Exploitability:</strong>
                    ${p.exploitability_notes.map(n => `<div class="text-sm text-dim" style="margin-top:4px">• ${n}</div>`).join('')}
                </div>
            ` : ''}
        </div>
    `;
    el.classList.remove('hidden');
}

async function generateEmail() {
    if (!state.selectedProfile) {
        alert('Please select a target profile first.');
        return;
    }

    const btn = document.getElementById('btn-generate');
    const outputEl = document.getElementById('email-output');

    // Show loading
    btn.classList.add('btn-generate--loading');
    btn.disabled = true;
    outputEl.textContent = 'Generating...';
    outputEl.classList.remove('email-output--empty');

    try {
        const result = await fetchJSON(API.generate, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                profile_id: state.selectedProfile.profile_id,
                scenario: state.selectedScenario,
            }),
        });

        if (!result || result.error) {
            outputEl.textContent = `Error: ${result?.error || 'Generation failed'}`;
            return;
        }

        state.lastResult = result;

        // Typewriter effect for email
        const emailText = result.watermarked_email;
        outputEl.textContent = '';
        await typeWriter(outputEl, emailText, 5);

        // Show generation info
        const infoEl = document.getElementById('generation-info');
        if (infoEl) {
            infoEl.innerHTML = `
                <div class="fade-in" style="display:flex;gap:16px;flex-wrap:wrap;margin-top:12px">
                    <div class="status-chip"><strong>Method:</strong>&nbsp;${result.generation_method.toUpperCase()}</div>
                    <div class="status-chip"><strong>Scenario:</strong>&nbsp;${result.scenario.name}</div>
                    <div class="status-chip"><strong>MITRE:</strong>&nbsp;${result.mitre_technique.id}</div>
                </div>
            `;
        }

        // Render detection
        if (result.detection) {
            renderDetection(result.detection);
            document.getElementById('detection-section')?.classList.remove('hidden');
        }

        // Update pipeline animation
        animatePipeline();

    } catch (err) {
        outputEl.textContent = `Error: ${err.message}`;
    } finally {
        btn.classList.remove('btn-generate--loading');
        btn.disabled = false;
    }
}

// ── Helpers ───────────────────────────────────────────
async function typeWriter(element, text, speed = 10) {
    element.textContent = '';
    for (let i = 0; i < text.length; i++) {
        element.textContent += text[i];
        if (i % 3 === 0) {
            await new Promise(r => setTimeout(r, speed));
        }
    }
}

function animatePipeline() {
    const nodes = document.querySelectorAll('.pipeline-node');
    nodes.forEach(n => n.classList.remove('pipeline-node--active'));

    nodes.forEach((node, idx) => {
        setTimeout(() => {
            node.classList.add('pipeline-node--active');
        }, idx * 600);
    });
}
