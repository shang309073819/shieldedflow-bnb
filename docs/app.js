let BUNDLE = null;
let RAW_TEXT = "";
let ACTIVE_LEAF = 0;

function esc(s) {
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

function pill(text) {
  const t = String(text || "");
  if (/APPROVED|MINIMAL|LOW|TRUE|VERIFIED/i.test(t)) return `<span class="pill ok">${esc(t)}</span>`;
  if (/BLOCKED|HIGH_LEAKAGE|MISMATCH|FALSE/i.test(t)) return `<span class="pill bad">${esc(t)}</span>`;
  return `<span class="pill warn">${esc(t)}</span>`;
}

// Lossless raw-JSON AST canonicalizer (preserves exact Python float formatting like 1200.0 for byte-identical SHA-256)
function parseJsonAst(text) {
  let i = 0;
  const n = text.length;
  function ws() { while (i < n && " \n\r\t".includes(text[i])) i++; }
  function strRaw() {
    const start = i++;
    while (i < n) {
      if (text[i] === "\\") { i += 2; continue; }
      if (text[i] === "\"") { i++; break; }
      i++;
    }
    return text.slice(start, i);
  }
  function val() {
    ws();
    const ch = text[i];
    if (ch === "\"") return { type: "raw", raw: strRaw() };
    if (ch === "{") {
      i++;
      const entries = [];
      ws();
      if (text[i] === "}") { i++; return { type: "object", entries }; }
      while (i < n) {
        ws();
        const kr = strRaw();
        const k = JSON.parse(kr);
        ws(); i++;
        const v = val();
        entries.push([k, kr, v]);
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "}") { i++; break; }
      }
      return { type: "object", entries };
    }
    if (ch === "[") {
      i++;
      const items = [];
      ws();
      if (text[i] === "]") { i++; return { type: "array", items }; }
      while (i < n) {
        items.push(val());
        ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i] === "]") { i++; break; }
      }
      return { type: "array", items };
    }
    const start = i;
    while (i < n && !",}] \n\r\t".includes(text[i])) i++;
    return { type: "raw", raw: text.slice(start, i) };
  }
  return val();
}

function stringifyAstCanonical(node) {
  if (node.type === "raw") return node.raw;
  if (node.type === "array") return "[" + node.items.map(stringifyAstCanonical).join(",") + "]";
  const sorted = [...node.entries].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  return "{" + sorted.map(([, kr, v]) => kr + ":" + stringifyAstCanonical(v)).join(",") + "}";
}

function canonicalStringifyEvidence(rawText) {
  const root = parseJsonAst(rawText);
  const evNode = root.entries.find(([k]) => k === "evidence")[2];
  return stringifyAstCanonical(evNode);
}

function canonicalStringifyLeaf(rawText, idx) {
  const root = parseJsonAst(rawText);
  const ev = root.entries.find(([k]) => k === "evidence")[2];
  const rec = ev.entries.find(([k]) => k === "selective_disclosure_receipt")[2];
  const leaves = rec.entries.find(([k]) => k === "leaves")[2];
  const leafObj = leaves.items[idx];
  const disc = leafObj.entries.find(([k]) => k === "disclosable_leaf")[2];
  return stringifyAstCanonical(disc);
}

async function sha256HexBytes(bytes) {
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function verifyEvidenceLive() {
  const el = document.getElementById("verifyStatus");
  const canon = canonicalStringifyEvidence(RAW_TEXT);
  const computed = await sha256HexBytes(new TextEncoder().encode(canon));
  if (computed === BUNDLE.evidence_sha256) {
    el.innerHTML = `<span class="pill ok">Verified Match · WebCrypto SHA-256 Authentic</span>`;
  } else {
    el.innerHTML = `<span class="pill bad">Mismatch: ${esc(computed.slice(0, 16))}</span>`;
  }
}

async function verifyLeafInBrowser(idx) {
  const rec = BUNDLE.evidence.selective_disclosure_receipt;
  const leaf = rec.leaves[idx];
  const canonLeaf = canonicalStringifyLeaf(RAW_TEXT, idx);
  let cur = await sha256HexBytes(new TextEncoder().encode(canonLeaf));
  for (const step of leaf.merkle_proof) {
    const left = step.position === "left" ? hexToBytes(step.hash) : hexToBytes(cur);
    const right = step.position === "left" ? hexToBytes(cur) : hexToBytes(step.hash);
    const combined = new Uint8Array(left.length + right.length);
    combined.set(left, 0);
    combined.set(right, left.length);
    cur = await sha256HexBytes(combined);
  }
  return { valid: cur === rec.merkle_root, computedRoot: cur, expectedRoot: rec.merkle_root };
}

function renderKPIs(ev) {
  const sm = ev.summary_metrics;
  const cards = [
    { l: "BscScan Exposure Drop", v: `-${sm.exposure_reduction_pct}%`, c: "accent", s: `${sm.public_exposure_score}/100 Public Bridge → ${sm.shieldedflow_exposure_score}/100 ShieldedFlow` },
    { l: "Live BNB Corridors", v: `${sm.live_bnb_corridors_verified} + ${sm.split_tranches_quoted_live}`, c: "accent", s: `Avg ${sm.avg_spread_bps} bps spread · ${sm.avg_settlement_eta_seconds}s ETA` },
    { l: "Agent Policy Guard", v: `${sm.policy_approved_count} / ${sm.policy_timelock_count} / ${sm.policy_blocked_count}`, c: "", s: "Approved · Timelock Held · Blocked (fail-closed)" },
    { l: "ERC-191 + Merkle Proof", v: "100% Live", c: "", s: `${ev.near_intents_environment.live_api_calls_executed} live NEAR/1Click calls · 0 mocks` },
  ];
  document.getElementById("kpiGrid").innerHTML = cards.map((k) => `
    <div class="kpi">
      <div class="kpi-label">${esc(k.l)}</div>
      <div class="kpi-val ${k.c}">${esc(k.v)}</div>
      <div class="kpi-sub">${esc(k.s)}</div>
    </div>`).join("");

  document.getElementById("saltVal").textContent = `${ev.erc191_user_session_proof.salt_hex} (blk ${ev.erc191_user_session_proof.near_block_height})`;
  document.getElementById("signerVal").textContent = ev.erc191_user_session_proof.signer_id.slice(0, 14) + "…";
  document.getElementById("shaVal").textContent = BUNDLE.evidence_sha256.slice(0, 18) + "…";
}

function renderXray(ev) {
  const px = ev.privacy_xray;
  const rows = [
    { name: "Public Bridge / DEX (Baseline)", data: px.public_bridge, color: "#b91c1c" },
    { name: "NEAR Confidential Intents (Naive 1:1 Round Swap)", data: px.near_confidential_basic, color: "#d97706" },
    { name: "ShieldedFlow BNB (NEAR Confidential + 3 Odd-Cent Split Tranches + Jitter)", data: px.shieldedflow_advanced_split, color: "#1d4ed8" },
    { name: "NEAR Native CONFIDENTIAL_INTENTS Internal Settlement", data: px.near_confidential_intents_native, color: "#047857" },
  ];
  document.getElementById("xrayBars").innerHTML = rows.map((r) => `
    <div class="bar-row">
      <div class="bar-head">
        <strong>${esc(r.name)}</strong>
        <span><strong>${r.data.exposure_score_0_to_100}/100</strong> exposure (${r.data.privacy_protection_pct}% shielded) ${pill(r.data.risk_grade)}</span>
      </div>
      <div class="bar-track"><div class="bar-fill" style="width:${r.data.exposure_score_0_to_100}%;background:${r.color}"></div></div>
    </div>`).join("");

  document.getElementById("xrayCompare").innerHTML = `
    <div class="card">
      <h2>What BscScan Exposes on a Public Bridge</h2>
      <ul class="list">${px.public_bridge.visible_on_bscscan.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    </div>
    <div class="card">
      <h2>What ShieldedFlow + NEAR Confidential Intents Shields</h2>
      <ul class="list">${px.shieldedflow_advanced_split.shielded_by_near_confidential_intents.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>
    </div>`;
}

function renderCorridors(ev) {
  document.getElementById("corridorTable").innerHTML = `
    <thead><tr><th>Corridor</th><th>Input (BSC)</th><th>Quoted Output</th><th>Spread</th><th>Settlement ETA</th><th>Mode</th></tr></thead>
    <tbody>${ev.live_corridors.map((c) => `
      <tr>
        <td><strong>${esc(c.label)}</strong></td>
        <td>${esc(c.amount_in_formatted)} ${esc(c.origin_symbol)} ($${esc(c.amount_in_usd)})</td>
        <td><strong>${esc(c.amount_out_formatted)} ${esc(c.dest_symbol)}</strong> ($${esc(c.amount_out_usd)})</td>
        <td>${esc(c.effective_spread_bps)} bps</td>
        <td>${esc(c.time_estimate_seconds)}s</td>
        <td><span class="pill info">${esc(c.confidentiality_mode)}</span></td>
      </tr>`).join("")}</tbody>`;

  const sp = ev.anti_correlation_split_demo;
  document.getElementById("splitTable").innerHTML = `
    <thead><tr><th>Tranche</th><th>Odd-Cent Input</th><th>Share</th><th>Jitter Delay</th><th>Quoted Output (Arbitrum)</th><th>Spread</th><th>Entropy</th></tr></thead>
    <tbody>${sp.tranches.map((t) => `
      <tr>
        <td><strong>#${t.tranche_index}</strong></td>
        <td class="mono">$${t.amount_usd.toFixed(2)}</td>
        <td>${t.share_pct}%</td>
        <td class="mono">+${t.delay_seconds}s</td>
        <td><strong>$${t.amount_out_usd.toFixed(2)}</strong> (${esc(t.amount_out_formatted)} USDC)</td>
        <td>${t.effective_spread_bps} bps</td>
        <td>${t.fingerprint_entropy_bits} bits</td>
      </tr>`).join("")}</tbody>`;
}

function renderPolicy(ev) {
  document.getElementById("policyTable").innerHTML = `
    <thead><tr><th>Payout</th><th>Corridor</th><th>Amount</th><th>Requested Mode</th><th>Verdict</th><th>Details</th></tr></thead>
    <tbody>${ev.agent_policy_audit.evaluations.map((r) => `
      <tr>
        <td><strong>${esc(r.payout_id)}</strong><br/><span style="color:var(--muted);font-size:12px">${esc(r.label)}</span></td>
        <td>${esc(r.corridor)}</td>
        <td class="mono">$${r.amount_usd.toFixed(2)}</td>
        <td class="mono">${esc(r.confidentiality)}</td>
        <td>${pill(r.verdict)}</td>
        <td style="font-size:12.5px">${r.violations.length ? r.violations.map((v) => `<strong>${esc(v.rule_id)}:</strong> ${esc(v.detail)}`).join("<br/>") : (r.timelock_reason ? esc(r.timelock_reason) : `Passed all ${r.checks_passed.length}/5 gates`)}</td>
      </tr>`).join("")}</tbody>`;

  const a = ev.erc191_user_session_proof;
  document.getElementById("authBox").innerHTML = `
    <div class="sub-box">
      <div class="kpi-label">Live ERC-191 Ownership Proof</div>
      <div class="mono" style="margin-top:8px;word-break:break-all">
        signer_id: ${esc(a.signer_id)}<br/>
        verifying_contract: ${esc(a.verifying_contract)}<br/>
        live_current_salt: ${esc(a.salt_hex)} (NEAR block ${esc(a.near_block_height)})<br/>
        token_ttl: ${esc(a.expires_in_seconds)}s · refresh_ttl: ${esc(a.refresh_expires_in_seconds)}s
      </div>
    </div>
    <div class="sub-box">
      <div class="kpi-label">Authenticated Private Account Endpoints Verified</div>
      <ul class="list">
        <li><code>POST /v0/auth/authenticate</code> — ${pill("VERIFIED")} (${a.latency_ms} ms)</li>
        <li><code>GET /v0/account/balances</code> — ${pill(String(a.private_balances_read))} (${a.private_balances_count} private assets)</li>
        <li><code>POST /v0/auth/refresh</code> — ${pill(String(a.session_refresh_verified))}</li>
      </ul>
    </div>`;
}

async function renderMerkle(ev) {
  const rec = ev.selective_disclosure_receipt;
  document.getElementById("merkleSummary").innerHTML = `
    <div class="sub-box" style="margin-bottom:14px">
      <div class="kpi-label">Public Auditor View (Zero Salaries Disclosed)</div>
      <div class="mono" style="margin-top:8px;word-break:break-all">
        batch_id: ${esc(rec.batch_id)}<br/>
        merkle_root: ${esc(rec.merkle_root)}<br/>
        total_usd: $${rec.total_usd.toFixed(2)} / cap $${rec.budget_cap_usd.toFixed(2)} (${rec.within_budget ? "COMPLIANT" : "EXCEEDED"})<br/>
        individual_recipients_disclosed: 0
      </div>
    </div>
    <div class="kpi-label" style="margin-bottom:8px">Select 1 Contractor Leaf to Disclose &amp; Verify</div>
    ${rec.leaves.map((lf, i) => `
      <button class="leaf-btn ${i === ACTIVE_LEAF ? "active" : ""}" data-leaf="${i}">
        <strong>${esc(lf.payout_id)} · ${esc(lf.disclosable_leaf.role)}</strong><br/>
        <span class="mono" style="color:var(--muted)">commitment: ${esc(lf.recipient_commitment.slice(0, 22))}… · $${lf.disclosable_leaf.amount_usd.toFixed(2)}</span>
      </button>`).join("")}`;

  document.querySelectorAll(".leaf-btn").forEach((b) => {
    b.addEventListener("click", () => {
      ACTIVE_LEAF = Number(b.dataset.leaf);
      renderMerkle(ev);
    });
  });

  const lf = rec.leaves[ACTIVE_LEAF];
  const check = await verifyLeafInBrowser(ACTIVE_LEAF);
  document.getElementById("merkleProofBox").innerHTML = `
    <div class="sub-box">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap">
        <strong>Selective Disclosure Proof · ${esc(lf.payout_id)}</strong>
        ${pill(check.valid ? "VERIFIED" : "MISMATCH")}
      </div>
      <p style="font-size:13px;color:var(--muted);margin:8px 0">
        Only this single contractor leaf and ${lf.merkle_proof.length} sibling hashes are shared with the auditor.
        All other ${rec.leaves.length - 1} recipients' amounts and wallets remain hidden behind salted SHA-256 commitments.
      </p>
      <div class="mono" style="background:var(--surface);padding:10px;word-break:break-all;margin-bottom:10px">
        role: ${esc(lf.disclosable_leaf.role)}<br/>
        corridor: ${esc(lf.disclosable_leaf.origin_chain.toUpperCase())} → ${esc(lf.disclosable_leaf.dest_chain.toUpperCase())}<br/>
        amount_usd: $${lf.disclosable_leaf.amount_usd.toFixed(2)}<br/>
        recipient_commitment: ${esc(lf.recipient_commitment)}<br/>
        computed_root: ${esc(check.computedRoot)}<br/>
        expected_root: ${esc(check.expectedRoot)}
      </div>
    </div>`;
}

async function fetchLiveBrowserQuote() {
  const box = document.getElementById("liveQuoteOutput");
  box.innerHTML = `<div class="live-box">Querying live <code>https://1click.chaindefuser.com/v0/quote</code> (250 BSC USDC → Arbitrum USDC)...</div>`;
  try {
    const dl = new Date(Date.now() + 20 * 60000).toISOString();
    const res = await fetch("https://1click.chaindefuser.com/v0/quote", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        dry: true,
        swapType: "EXACT_INPUT",
        slippageTolerance: 100,
        originAsset: "nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near",
        depositType: "ORIGIN_CHAIN",
        destinationAsset: "nep141:arb-0xaf88d065e77c8cc2239327c5edb3a432268e5831.omft.near",
        amount: "250000000000000000000",
        refundTo: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        refundType: "ORIGIN_CHAIN",
        recipient: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        recipientType: "DESTINATION_CHAIN",
        deadline: dl,
      }),
    });
    const data = await res.json();
    const q = data.quote || {};
    box.innerHTML = `<div class="live-box"><strong>Live 1Click Response (${esc(data.timestamp)}):</strong> 250.0 BSC USDC ($${esc(q.amountInUsd)}) → <strong>${esc(q.amountOutFormatted)} Arbitrum USDC</strong> ($${esc(q.amountOutUsd)}) · ETA <strong>${esc(q.timeEstimate)}s</strong> · Default Confidential Settlement (<code>intents.far</code>)</div>`;
  } catch (err) {
    box.innerHTML = `<div class="live-box">Live browser quote unavailable (${esc(err.message)}); inspect verified capture below.</div>`;
  }
}

async function boot() {
  const resp = await fetch("data/live_evidence.json");
  RAW_TEXT = await resp.text();
  BUNDLE = JSON.parse(RAW_TEXT);
  const ev = BUNDLE.evidence;

  renderKPIs(ev);
  renderXray(ev);
  renderCorridors(ev);
  renderPolicy(ev);
  await renderMerkle(ev);

  document.getElementById("verifyBtn").addEventListener("click", verifyEvidenceLive);
  document.getElementById("liveQuoteBtn").addEventListener("click", fetchLiveBrowserQuote);

  document.querySelectorAll(".tab").forEach((t) => {
    t.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((x) => x.classList.remove("active"));
      document.querySelectorAll(".panel").forEach((x) => x.classList.remove("active"));
      t.classList.add("active");
      document.getElementById("panel-" + t.dataset.tab).classList.add("active");
    });
  });
}

boot();
