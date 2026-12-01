/* BlindCheck website. The VOPRF client (blind, verify, unblind, finalize, lookup) runs here, in the
   browser, via assets/blindcheck.js (built from web/src). The password is never sent to the server,
   never stored, and only lives in local variables while a check runs. */
(() => {
  "use strict";
  const $ = (s, el = document) => el.querySelector(s);
  const $$ = (s, el = document) => [...el.querySelectorAll(s)];
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const enc = new TextEncoder();
  const SID = Array.from(crypto.getRandomValues(new Uint8Array(12)), (b) => b.toString(16).padStart(2, "0")).join("");
  const S = { cfg: null, pk: null, pin: null, filter: null, filterMs: 0, charts: {} };

  async function api(path, opts = {}) {
    const ctl = new AbortController(); const t = setTimeout(() => ctl.abort(), 15000);
    try {
      const r = await fetch(path, { ...opts, signal: ctl.signal, headers: { "X-Demo-Session": SID, ...(opts.headers || {}) } });
      if (!r.ok) { let m = r.status + ""; try { m = (await r.json()).error || m; } catch {} throw new Error(m); }
      return r;
    } finally { clearTimeout(t); }
  }

  /* ------------------------------------------------------------ router */
  const pages = ["home", "demo", "results", "how", "architecture", "docs"];
  function route() {
    const name = (location.hash.replace(/^#\/?/, "") || "home").split("?")[0];
    const page = pages.includes(name) ? name : "home";
    $$("[data-page]").forEach((s) => (s.hidden = s.dataset.page !== page));
    $$("nav a").forEach((a) => (a.dataset.route === page ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
    $("#nav").classList.remove("open"); $("#menuBtn").setAttribute("aria-expanded", "false");
    document.title = `BlindCheck — ${({ home: "private compromised-password checking", demo: "try it", results: "research results", how: "how it works", architecture: "architecture", docs: "documentation" })[page]}`;
    if (page === "results") drawCharts();
    if (page === "demo") ensureFilter().catch(() => {});
    window.scrollTo(0, 0);
    $("#main").focus({ preventScroll: true });
  }
  $("#menuBtn").addEventListener("click", () => { const n = $("#nav"); n.classList.toggle("open"); $("#menuBtn").setAttribute("aria-expanded", n.classList.contains("open")); });
  window.addEventListener("hashchange", route);

  /* ------------------------------------------------------------ status + key pinning */
  async function loadStatus() {
    const pill = $("#statusPill");
    try {
      const [health, cfg, pk] = await Promise.all([api("/health").then((r) => r.json()), api("/api/config").then((r) => r.json()), api("/pk").then((r) => r.json())]);
      S.cfg = cfg; S.pk = pk.pk;
      S.pin = await checkPin(pk.pk, cfg.pinned_pk_url);
      pill.className = "pill " + (health.status === "ok" && S.pin.state !== "mismatch" ? "ok" : "down");
      $("span", pill).textContent = health.status === "ok" ? "Server online" : "Server self-test failed";
      $("#homeStatus").innerHTML = `
        <dt>Checking server</dt><dd class="${health.status === "ok" ? "ok" : "bad"}">${health.status === "ok" ? "online · self-test passed" : esc(health.selftest)}</dd>
        <dt>Protocol</dt><dd>RFC 9497 VOPRF · ${esc(cfg.suite)}</dd>
        <dt>Public key</dt><dd>${esc(pk.pk.slice(0, 24))}…</dd>
        <dt>Key pinning</dt><dd class="${S.pin.cls}">${esc(S.pin.text)}</dd>
        <dt>Breach list</dt><dd>${(cfg.filter_entries || 0).toLocaleString()} passwords · ${(cfg.filter_bytes / 1e6).toFixed(2)} MB filter</dd>
        <dt>Abuse limit</dt><dd>${cfg.rate_per_min} requests / minute per IP</dd>`;
    } catch (e) {
      pill.className = "pill down"; $("span", pill).textContent = "Server offline";
      $("#homeStatus").innerHTML = `<dt>Checking server</dt><dd class="bad">not reachable (${esc(e.message)})</dd>`;
    }
  }

  // Compare the server's key with an independently published copy (GitHub). Falls back to trust-on-first-use.
  async function checkPin(pk, url) {
    let pinned = "";
    try {
      const ctl = new AbortController(); setTimeout(() => ctl.abort(), 5000);
      const r = await fetch(url, { signal: ctl.signal, cache: "no-store" });
      if (r.ok) pinned = (await r.text()).trim().toLowerCase();
    } catch {}
    if (/^[0-9a-f]{64}$/.test(pinned)) {
      const where = url.startsWith("/") ? "this local server’s own key (local run)" : "the key published on GitHub";
      return pinned === pk ? { state: "pinned", cls: "ok", text: "matches " + where, pinned }
        : { state: "mismatch", cls: "bad", text: "DOES NOT match " + where, pinned };
    }
    let seen = null; try { seen = localStorage.getItem("blindcheck_pk_first_seen"); } catch {}
    if (!seen) { try { localStorage.setItem("blindcheck_pk_first_seen", pk); } catch {} return { state: "tofu", cls: "warnc", text: "no published pin — trusting on first use", pinned: pk }; }
    return seen === pk ? { state: "tofu", cls: "warnc", text: "same key as your first visit (trust on first use)", pinned: seen }
      : { state: "mismatch", cls: "bad", text: "key changed since your first visit", pinned: seen };
  }

  async function ensureFilter() {
    if (S.filter) return S.filter;
    const t0 = performance.now();
    const buf = await (await api("/filter")).arrayBuffer();
    S.filter = new BC.Filter(buf); S.filterMs = performance.now() - t0;
    return S.filter;
  }

  /* ------------------------------------------------------------ demo */
  const MODE_INFO = {
    honest: "The server follows the protocol with its committed key.",
    wrongkey: "Attack: the server answers with a different secret key k′ and a valid proof for k′. Tests G2 (key consistency).",
    replay: "Attack: the server uses a different key and re-sends an old, genuine proof. Tests whether proofs are bound to this query.",
    random: "Attack: the server returns a random curve point instead of k·M (a tampered response).",
    splitview: "Attack: the server gives this browser a fake public key from the start and answers consistently with it. The DLEQ proof alone cannot catch this — only comparing the key with an independently published copy can.",
  };
  const pw = $("#pw");
  $("#toggleBtn").addEventListener("click", (e) => { const show = pw.type === "password"; pw.type = show ? "text" : "password"; e.target.textContent = show ? "Hide" : "Show"; e.target.setAttribute("aria-pressed", show); });
  $$(".chip[data-ex]").forEach((b) => b.addEventListener("click", () => { pw.value = b.dataset.ex; pw.focus(); }));
  $("#randomEx").addEventListener("click", () => { const a = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%*"; pw.value = Array.from(crypto.getRandomValues(new Uint8Array(14)), (b) => a[b % a.length]).join(""); pw.type = "text"; $("#toggleBtn").textContent = "Hide"; });
  const modeNow = () => $("input[name=mode]:checked").value;
  $$("input[name=mode]").forEach((r) => r.addEventListener("change", () => ($("#modeInfo").textContent = MODE_INFO[modeNow()])));
  $("#modeInfo").textContent = MODE_INFO.honest;

  $$(".tabs button").forEach((t) => t.addEventListener("click", () => selectTab(t.id)));
  $(".tabs").addEventListener("keydown", (e) => {
    const tabs = $$(".tabs button"); const i = tabs.findIndex((t) => t.getAttribute("aria-selected") === "true");
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") { const n = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length]; selectTab(n.id); n.focus(); }
  });
  function selectTab(id) {
    $$(".tabs button").forEach((t) => { const on = t.id === id; t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1; $("#" + t.getAttribute("aria-controls")).hidden = !on; });
  }

  $("#checkForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const err = $("#formErr"); err.textContent = "";
    const value = pw.value;
    if (!value) { err.textContent = "Type a test password first."; pw.focus(); return; }
    if (value.length > 256) { err.textContent = "Keep it under 256 characters."; return; }
    const btn = $("#checkBtn"); btn.disabled = true; btn.textContent = "Checking…";
    try {
      await ensureFilter();
      const mode = modeNow();
      const v = await runVoprf(value, mode);
      const h = await runBaseline(value);
      render(v, h, mode);
    } catch (ex) {
      err.textContent = /429/.test(ex.message) || /rate limit/.test(ex.message) ? "Too many checks — please wait a minute." : "Could not complete the check: " + ex.message;
    } finally { btn.disabled = false; btn.textContent = "Check password"; }
  });

  async function runVoprf(value, mode) {
    const input = enc.encode(value);
    const steps = []; const step = (who, name, val, why, fail) => steps.push({ who, name, val, why, fail });
    const t0 = performance.now();
    // the client normally uses the pinned key; in the split-view simulation the server hands it a fake one
    const pkHex = mode === "splitview" ? (await (await api("/pk?mode=splitview")).json()).pk : S.pk;
    const pk = BC.unhex(pkHex);
    const { r, Hx, blinded } = BC.blind(input);
    const tBlind = performance.now() - t0;
    step("BROWSER", "Password stays here", `${input.length} bytes of input — never sent, never stored`, "Everything below happens in this tab until the blinded value is sent.");
    step("BROWSER", "HashToGroup", `H(x) = ${BC.hex(Hx)}`, "RFC 9380 hash-to-curve with SHA-512 maps the password to a ristretto255 point. Same password, same point — so H(x) itself must never leave the browser.");
    step("BROWSER", "Random blinding factor", `r = ${BC.hex(BC.scalarToBytes(r)).slice(0, 16)}… (secret, fresh for this check)`, "A uniformly random scalar from crypto.getRandomValues.");
    step("BROWSER", "Blinded element", `M = r·H(x) = ${BC.hex(blinded)}`, "Because r is random, M is a uniformly random point: every password is equally likely to produce it.");
    const tNet = performance.now();
    const res = await (await api("/evaluate", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ blinded: BC.hex(blinded), mode }) })).json();
    const rtt = performance.now() - tNet;
    step("NETWORK", "Sent to the server", `POST /evaluate  {"blinded": "${BC.hex(blinded).slice(0, 20)}…"}  — 32 bytes`, "This is the only thing about the password that ever leaves the browser.");
    step("SERVER", "BlindEvaluate", `Z = k·M = ${res.evaluated}`, "The server multiplies by its secret key k. It never sees x, H(x) or r.", false, true);
    step("SERVER", "DLEQ proof generated", `π = ${res.proof.slice(0, 32)}…  (64 bytes)`, "Chaum–Pedersen proof that log_G(pk) = log_M(Z), made non-interactive with Fiat–Shamir.", false, true);
    step("NETWORK", "Returned", `Z (32 B) + π (64 B), server time ${res.server_ms} ms`, "");
    const t1 = performance.now();
    const Z = BC.unhex(res.evaluated), proof = BC.unhex(res.proof);
    const verified = BC.verifyProof(pk, blinded, Z, proof);
    let out = null, found = null;
    if (verified) {
      out = BC.finalize(input, r, blinded, Z, proof, pk);
      found = S.filter.contains(out);
    }
    const tClient = tBlind + (performance.now() - t1);
    step("BROWSER", "Verify DLEQ proof", verified ? `valid for pk ${pkHex.slice(0, 16)}…` : "INVALID — answer rejected and discarded",
      verified ? "The answer was computed with the key behind this public key." : "The server did not use the key it committed to. The browser refuses to use the answer.", !verified);
    if (verified) {
      step("BROWSER", "Unblind + Finalize", `F(k, x) = ${BC.hex(out).slice(0, 32)}…`, "r⁻¹·Z = k·H(x); hashing with the password gives the stamped password. Only this browser can compute it.");
      step("BROWSER", "Local filter lookup", `fingerprint (first ${S.filter.f} bits) in ${S.filter.n.toLocaleString()} stamped passwords?  ${found ? "YES" : "NO"}`, "Checked against the filter downloaded once. Nothing is sent at this step.");
    }
    for (const s of steps) s.srv = s.who === "SERVER";
    return { steps, verified, found, mode, pkHex, sent: BC.hex(blinded), ms: { client: tClient, server: res.server_ms, rtt } };
  }

  async function runBaseline(value) {
    const t0 = performance.now();
    const digest = BC.hex(BC.sha1(enc.encode(value))).toUpperCase();
    const prefix = digest.slice(0, 5), suffix = digest.slice(5);
    const tNet = performance.now();
    const text = await (await api("/range/" + prefix)).text();
    const rtt = performance.now() - tNet;
    const t1 = performance.now();
    const lines = text ? text.split(/\r?\n/) : [];
    const hit = lines.find((l) => l.split(":")[0] === suffix);
    const tClient = (tNet - t0) + (performance.now() - t1);
    const steps = [
      { who: "BROWSER", name: "SHA-1 of the password", val: `SHA-1(x) = ${digest}`, why: "Unsalted, fast hash — the same for everyone." },
      { who: "BROWSER", name: "Split off the first 5 hex characters", val: `prefix = ${prefix}  (20 bits)   suffix = ${suffix.slice(0, 12)}…`, why: "The prefix is sent, the suffix stays local." },
      { who: "NETWORK", name: "Sent to the server", val: `GET /range/${prefix}`, why: "The server now holds a 20-bit fingerprint of the password." },
      { who: "SERVER", name: "Server returns matching suffixes", val: `${lines.length} suffix${lines.length === 1 ? "" : "es"} in this bucket`, why: "Every leaked hash that starts with the same 5 characters.", srv: true },
      { who: "BROWSER", name: "Local comparison", val: hit ? `match: ${suffix.slice(0, 12)}… seen ${(+hit.split(":")[1]).toLocaleString()} times` : "no matching suffix", why: "" },
    ];
    return { steps, prefix, found: !!hit, count: hit ? +hit.split(":")[1] : 0, bucket: lines.length, ms: { client: tClient, rtt } };
  }

  function stat(v, l) { return `<div class="stat"><b>${esc(v)}</b><span>${esc(l)}</span></div>`; }
  function traceHTML(steps) {
    return steps.map((s) => `<li class="${s.srv ? "srv" : ""} ${s.fail ? "fail" : ""}"><span class="who">${esc(s.who)}</span><span class="nm">${esc(s.name)}</span>${s.val ? `<span class="val">${esc(s.val)}</span>` : ""}${s.why ? `<span class="why">${esc(s.why)}</span>` : ""}</li>`).join("");
  }

  async function render(v, h, mode) {
    $("#resultArea").hidden = false;
    const vd = $("#verdict");
    let pinNote = "";
    if (mode === "splitview") {
      const pinned = S.pin && S.pin.pinned;
      pinNote = pinned && pinned !== v.pkHex
        ? ` The key it was given (${v.pkHex.slice(0, 12)}…) does not match the pinned key (${pinned.slice(0, 12)}…), so the key check — not the proof — exposes the attack.`
        : " No independent pin was available, so this attack would go unnoticed.";
    }
    if (!v.verified) {
      vd.className = "verdict rej";
      vd.innerHTML = `<h2>Server answer rejected</h2><p>The DLEQ proof did not verify, so the browser discarded the answer and reports nothing. Attack detected: ${esc(MODE_INFO[mode].replace(/^Attack: /, ""))}</p>`;
    } else if (mode === "splitview") {
      vd.className = "verdict rej";
      vd.innerHTML = `<h2>Proof verified — but against a fake key</h2><p>The answer looked valid (${v.found ? "found" : "not found"}), because the server used a key that matches the fake public key it handed out. This is the split-view limitation.${esc(pinNote)}</p>`;
    } else if (v.found) {
      vd.className = "verdict leak";
      vd.innerHTML = `<h2>Found in the breach list</h2><p>This password’s fingerprint is in the demo breach list${h.found ? ` (the baseline list shows it ${h.count.toLocaleString()} times)` : ""}. A filter match has about a 1-in-a-million chance of being false. Don’t use this password.</p>`;
    } else {
      vd.className = "verdict safe";
      vd.innerHTML = `<h2>Not found in the configured breach list</h2><p>Not in the ${S.filter.n.toLocaleString()}-password demo list. That doesn’t prove it is safe — only that it isn’t in this list.</p>`;
    }
    $("#voprfStats").innerHTML = stat("32 B", "blinded element sent") + stat("32 B", "evaluated element") + stat("64 B", "DLEQ proof") +
      stat(v.ms.server != null ? v.ms.server + " ms" : "—", "server evaluation") + stat(v.ms.client.toFixed(1) + " ms", "browser crypto") +
      stat(`${(S.filter.bytes / 1e6).toFixed(2)} MB`, `filter, loaded once (${S.filterMs.toFixed(0)} ms)`) +
      stat(v.verified ? "valid" : "INVALID", "DLEQ verification") + stat(v.verified ? (v.found ? "member" : "not member") : "—", "lookup result");
    $("#voprfTrace").innerHTML = traceHTML(v.steps);
    $("#hpStats").innerHTML = stat(h.prefix, "prefix sent (20 bits)") + stat(h.bucket.toLocaleString(), "suffixes returned") + stat(h.ms.client.toFixed(2) + " ms", "browser work") + stat(h.found ? "member" : "not member", "lookup result");
    $("#hpTrace").innerHTML = traceHTML(h.steps);
    $("#consoleLink").href = "/console?sid=" + SID;
    $("#serverView").innerHTML = `<div class="card srvbox"><p class="fine">Loading the server’s log…</p></div>`;
    selectTab("tab-voprf");
    $("#resultArea").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
    try {
      const log = await (await api("/log?sid=" + SID)).json();
      const lv = [...log].reverse().find((e) => e.kind === "voprf"), lh = [...log].reverse().find((e) => e.kind === "hibp");
      const att = lh && lh.attack;
      $("#serverView").innerHTML = `
        <div class="card srvbox side good"><h3>VOPRF request</h3><p class="fine">The server received:</p><div class="val">${esc(lv ? lv.received : "—")}</div>
          <p>A uniformly random curve point. Every password in the attacker’s ${(S.cfg.attacker_dictionary || 0).toLocaleString()}-word dictionary is equally consistent with it, so the server can’t narrow anything down. Check the same password again: this value changes.</p></div>
        <div class="card srvbox side bad"><h3>Hash-prefix request</h3><p class="fine">The server received:</p><div class="val">${esc(lh ? lh.received : "—")}</div>
          <p>${att ? `Hashing its ${att.dict.toLocaleString()}-word dictionary, only <b>${att.left}</b> password${att.left === 1 ? " starts" : "s start"} with this prefix. Its best guesses, most popular first:` : ""}</p>
          <ul class="cands">${att ? att.top.map((c) => `<li><span>${esc(c.w)}</span><span>${c.c.toLocaleString()}</span></li>`).join("") : ""}</ul></div>`;
    } catch { $("#serverView").innerHTML = `<div class="card">Server log not available.</div>`; }
  }

  /* ------------------------------------------------------------ results dashboard */
  let resultsData = null;
  async function drawCharts() {
    if (!window.Chart) return setTimeout(drawCharts, 150);
    if (!resultsData) { try { resultsData = await (await api("/api/results")).json(); } catch { return; } }
    if (S.charts.done) return; S.charts.done = true;
    const R = resultsData, c = getComputedStyle(document.documentElement);
    Chart.defaults.color = "#9DB0CB"; Chart.defaults.borderColor = "#1F3557"; Chart.defaults.font.family = c.getPropertyValue("--sans");
    const g = R.rq1_rq2, pct = (x) => +(x * 100).toFixed(1);
    const colors = { 0: "#3DDC97", 12: "#8AA9D6", 16: "#F5B841", 20: "#FF6B6B", 24: "#C084FC" };
    const label = { 0: "no hint — VOPRF transcript", 12: "12-bit prefix", 16: "16-bit prefix", 20: "20-bit prefix (HIBP)", 24: "24-bit prefix" };
    new Chart($("#chGuess"), {
      type: "line",
      data: { labels: g.guesses.map((n) => n.toLocaleString()), datasets: Object.entries(g.success).map(([k, v]) => ({ label: label[k], data: v.map(pct), borderColor: colors[k], backgroundColor: colors[k], borderWidth: k === "0" || k === "20" ? 3 : 1.5, pointRadius: 3, tension: .2 })) },
      options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false }, scales: { y: { min: 0, max: 65, title: { display: true, text: "% of accounts cracked" } }, x: { title: { display: true, text: "guesses per account" } } },
        plugins: { tooltip: { callbacks: { label: (i) => `${i.dataset.label}: ${i.formattedValue}%` } } } },
    });
    $("#tblGuess").innerHTML = `<tr><th>Attacker sees</th>${g.guesses.map((n) => `<th class="num">${n.toLocaleString()}</th>`).join("")}</tr>` +
      Object.entries(g.success).map(([k, v]) => `<tr><td>${label[k]}</td>${v.map((x) => `<td class="num">${(x * 100).toFixed(1)}%</td>`).join("")}</tr>`).join("");
    const rows = R.rq3.rows, nm = (n) => n >= 1e9 ? n / 1e9 + " B" : n >= 1e6 ? (n / 1e6).toFixed(n % 1e6 ? 1 : 0) + " M" : n.toLocaleString();
    new Chart($("#chBytes"), {
      type: "bar",
      data: { labels: rows.map((r) => nm(r.n) + " passwords"), datasets: [
        { label: "Hash-prefix (5 B + reply)", data: rows.map((r) => Math.round(r.hp_request + r.hp_response)), backgroundColor: "#FF6B6B" },
        { label: "VOPRF (32 B + 96 B)", data: rows.map((r) => r.voprf_request + r.voprf_response), backgroundColor: "#3CCFF0" }] },
      options: { maintainAspectRatio: false, scales: { y: { type: "logarithmic", title: { display: true, text: "bytes per check (log scale)" } } } },
    });
    $("#tblFilter").innerHTML = `<tr><th>Breach list</th><th class="num">Fingerprint bits</th><th class="num">Filter size</th><th>Label</th></tr>` +
      rows.map((r) => `<tr><td>${nm(r.n)} passwords</td><td class="num">${r.f}</td><td class="num">${r.filter_bytes_est >= 1e9 ? (r.filter_bytes_est / 1e9).toFixed(1) + " GB" : (r.filter_bytes_est / 1e6).toFixed(1) + " MB"}</td><td>${r.n <= 14344390 ? '<span class="lab meas">measured</span>' : '<span class="lab est">estimated</span>'}</td></tr>`).join("");
    const t = R.rq4;
    new Chart($("#chTime"), {
      type: "bar",
      data: { labels: ["Client: VOPRF total", "Client: verify proof", "Client: hash-prefix total", "Server: evaluate + proof", "Server: evaluate only"],
        datasets: [{ data: [t.client_total_voprf, t.client_verify_only, t.client_total_hp, t.server_eval_and_proof, t.server_eval_only].map((x) => +x.toFixed(3)), backgroundColor: ["#3CCFF0", "#3CCFF0", "#FF6B6B", "#F5B841", "#F5B841"] }] },
      options: { indexAxis: "y", maintainAspectRatio: false, plugins: { legend: { display: false }, tooltip: { callbacks: { label: (i) => i.formattedValue + " ms" } } }, scales: { x: { title: { display: true, text: `milliseconds · server ≈ ${Math.round(t.server_throughput_per_core).toLocaleString()} checks/s per core` } } } },
    });
    $("#tblRq5").innerHTML = `<tr><th>Server behaviour</th><th class="num">Rejected by client</th></tr>` + Object.entries(R.rq5).map(([k, v]) =>
      `<tr class="${k.startsWith("split") ? "warnrow" : ""}"><td>${esc(k)}</td><td class="num">${k.startsWith("cheat") ? `${v.rejected} of ${v.cheated} cheats (in ${v.trials.toLocaleString()} queries)` : `${v.rejected.toLocaleString()} / ${v.trials.toLocaleString()}`}${k.startsWith("split") ? " — not detected" : ""}</td></tr>`).join("");
    const cr = R.correctness;
    $("#tblCorrect").innerHTML = `<tr><th>Test</th><th class="num">Result</th></tr>
      <tr><td>Breached passwords found (no false negatives)</td><td class="num">${cr.members_found.toLocaleString()} / ${cr.members_tested.toLocaleString()}</td></tr>
      <tr><td>Non-members wrongly flagged</td><td class="num">${cr.nonmembers_flagged} / ${cr.nonmembers_tested.toLocaleString()}</td></tr>
      <tr><td>Random inputs wrongly flagged</td><td class="num">${cr.random_flagged} / ${cr.random_tested.toLocaleString()} (expected ≈ ${(cr.expected_fp * cr.random_tested).toFixed(2)})</td></tr>`;
  }

  /* ------------------------------------------------------------ how it works stepper */
  const STEPS = [
    ["Setup (once)", "The server picks a secret key k and publishes pk = k·G. It stamps every leaked password b as F(k, b) and publishes a compressed filter of the stamps. Your browser downloads the filter once and pins pk.", 0],
    ["1 · Lock the box", "Your browser maps the password to a curve point H(x) and multiplies it by a fresh random r: M = r·H(x). M looks completely random.", 1],
    ["2 · Send only the box", "Only the 32-byte M is sent. The server can’t open it — it has no r — and every password could have produced it.", 2],
    ["3 · Server stamps it", "The server computes Z = k·M and a 64-byte DLEQ proof that it used the same k as in pk.", 3],
    ["4 · Check the receipt", "Your browser verifies the proof with pk. If the server used any other key, the answer is rejected.", 4],
    ["5 · Unlock at home", "Multiply by r⁻¹ to get k·H(x), hash it to F(k, x), and look the fingerprint up in the downloaded filter. Nothing more is sent.", 5],
  ];
  let cur = 0;
  function stepFig(i) {
    const on = (k) => (i === k ? "#3CCFF0" : "#2A4670"), txt = "#EAF1FB";
    return `<svg viewBox="0 0 520 220" role="img" aria-label="${esc(STEPS[i][0])}">
      <rect x="10" y="40" width="160" height="140" rx="14" fill="#0C182C" stroke="${on(1) === "#3CCFF0" || on(4) === "#3CCFF0" || on(5) === "#3CCFF0" ? "#3CCFF0" : "#2A4670"}" stroke-width="2"/>
      <text x="90" y="30" fill="${txt}" font-size="14" text-anchor="middle" font-weight="700">Your browser</text>
      <text x="90" y="80" fill="${txt}" font-size="13" text-anchor="middle">password x</text>
      <text x="90" y="110" fill="${i >= 1 ? "#3CCFF0" : "#6F86A6"}" font-size="13" text-anchor="middle">M = r·H(x)</text>
      <text x="90" y="140" fill="${i >= 4 ? (i >= 5 ? "#3DDC97" : "#3CCFF0") : "#6F86A6"}" font-size="13" text-anchor="middle">${i >= 5 ? "F(k,x) in filter?" : "verify π with pk"}</text>
      <rect x="350" y="40" width="160" height="140" rx="14" fill="#0C182C" stroke="${on(3) === "#3CCFF0" || i === 0 ? "#F5B841" : "#2A4670"}" stroke-width="2"/>
      <text x="430" y="30" fill="${txt}" font-size="14" text-anchor="middle" font-weight="700">Checking server</text>
      <text x="430" y="80" fill="${txt}" font-size="13" text-anchor="middle">secret key k</text>
      <text x="430" y="110" fill="${i >= 3 ? "#F5B841" : "#6F86A6"}" font-size="13" text-anchor="middle">Z = k·M, proof π</text>
      <text x="430" y="140" fill="${i === 0 ? "#F5B841" : "#6F86A6"}" font-size="13" text-anchor="middle">filter of F(k, b)</text>
      <line x1="180" y1="95" x2="340" y2="95" stroke="${on(2)}" stroke-width="2.5" marker-end="url(#a)"/>
      <text x="260" y="85" fill="${i === 2 ? "#3CCFF0" : "#6F86A6"}" font-size="12" text-anchor="middle">M (32 bytes)</text>
      <line x1="340" y1="135" x2="180" y2="135" stroke="${i === 3 || i === 4 ? "#F5B841" : "#2A4670"}" stroke-width="2.5" marker-end="url(#a)"/>
      <text x="260" y="155" fill="${i === 3 || i === 4 ? "#F5B841" : "#6F86A6"}" font-size="12" text-anchor="middle">Z + π (96 bytes)</text>
      <path d="M430 182 C 430 210, 90 210, 90 182" fill="none" stroke="${i === 0 ? "#F5B841" : "#2A4670"}" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#a)"/>
      <text x="260" y="214" fill="${i === 0 ? "#F5B841" : "#6F86A6"}" font-size="12" text-anchor="middle">pk + filter (downloaded once)</text>
      <defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#9DB0CB"/></marker></defs></svg>`;
  }
  function showStep(i) {
    cur = Math.max(0, Math.min(STEPS.length - 1, i));
    $$("#stepNav button").forEach((b, k) => { b.setAttribute("aria-selected", k === cur); b.tabIndex = k === cur ? 0 : -1; });
    $("#stepFig").innerHTML = stepFig(cur);
    $("#stepText").innerHTML = `<h3>${esc(STEPS[cur][0])}</h3><p>${esc(STEPS[cur][1])}</p>`;
    $("#prevStep").disabled = cur === 0; $("#nextStep").textContent = cur === STEPS.length - 1 ? "Start again" : "Next step";
  }
  $("#stepNav").innerHTML = STEPS.map((s, i) => `<button role="tab" type="button">${esc(s[0])}</button>`).join("");
  $$("#stepNav button").forEach((b, i) => b.addEventListener("click", () => showStep(i)));
  $("#prevStep").addEventListener("click", () => showStep(cur - 1));
  $("#nextStep").addEventListener("click", () => showStep(cur === STEPS.length - 1 ? 0 : cur + 1));

  /* ------------------------------------------------------------ architecture diagrams */
  function arch(full) {
    const box = (x, y, w, h, title, lines, col) => `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="14" fill="#0C182C" stroke="${col}" stroke-width="2"/>
      <text x="${x + 16}" y="${y + 28}" fill="${col}" font-size="15" font-weight="700">${title}</text>` +
      lines.map((l, i) => `<text x="${x + 16}" y="${y + 54 + i * 22}" fill="#CFDBEC" font-size="13">${l}</text>`).join("");
    const b = full ? ["password input (stays here)", "HashToGroup · blind with r", "verify DLEQ proof (pinned pk)", "unblind · Finalize → F(k,x)", "local GCS lookup"] : ["blind · verify · unblind", "local lookup"];
    const s = full ? ["secret key k", "BlindEvaluate: Z = k·M", "DLEQ proof π", "pk commitment · GCS filter", "baseline /range API"] : ["secret key k", "evaluate + proof"];
    const h = full ? 170 : 110, H = full ? 330 : 200;
    return `<svg viewBox="0 0 900 ${H}" role="img" aria-label="Browser and checking server with the messages between them">
      ${box(20, 20, 300, h, "Browser (client)", b, "#3CCFF0")}${box(580, 20, 300, h, "Checking server", s, "#F5B841")}
      <defs><marker id="m${full}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#9DB0CB"/></marker></defs>
      <line x1="330" y1="${full ? 60 : 50}" x2="570" y2="${full ? 60 : 50}" stroke="#3CCFF0" stroke-width="2" marker-end="url(#m${full})"/><text x="450" y="${full ? 52 : 42}" fill="#3CCFF0" font-size="12.5" text-anchor="middle">POST /evaluate · blinded M (32 B)</text>
      <line x1="570" y1="${full ? 100 : 85}" x2="330" y2="${full ? 100 : 85}" stroke="#F5B841" stroke-width="2" marker-end="url(#m${full})"/><text x="450" y="${full ? 92 : 77}" fill="#F5B841" font-size="12.5" text-anchor="middle">Z + DLEQ proof (96 B)</text>
      ${full ? `<line x1="570" y1="140" x2="330" y2="140" stroke="#9DB0CB" stroke-width="1.5" stroke-dasharray="5 4" marker-end="url(#m${full})"/><text x="450" y="132" fill="#9DB0CB" font-size="12.5" text-anchor="middle">GET /pk, GET /filter (once)</text>
      <line x1="330" y1="175" x2="570" y2="175" stroke="#FF6B6B" stroke-width="1.5" stroke-dasharray="3 4" marker-end="url(#m${full})"/><text x="450" y="167" fill="#FF6B6B" font-size="12.5" text-anchor="middle">baseline only: GET /range/EE8D8 (20-bit prefix)</text>` : ""}
      <rect x="20" y="${H - (full ? 110 : 60)}" width="860" height="${full ? 90 : 46}" rx="12" fill="#0A1528" stroke="#2A4670"/>
      <text x="40" y="${H - (full ? 78 : 31)}" fill="#EAF1FB" font-size="14" font-weight="700">Shared cryptography</text>
      <text x="${full ? 40 : 200}" y="${H - (full ? 54 : 31)}" fill="#9DB0CB" font-size="13">core/voprf.py + core/gcs.py (Python, libsodium) · web/src/voprf.js + gcs.js (browser, @noble/curves)</text>
      ${full ? `<text x="40" y="${H - 32}" fill="#9DB0CB" font-size="13">The browser code is tested against the RFC 9497 vectors and against the Python implementation.</text>` : ""}
    </svg>`;
  }
  $("#archMini").innerHTML = arch(false);
  $("#archFull").innerHTML = arch(true);
  $("#footConsole").href = "/console?sid=" + SID;

  showStep(0);
  route();
  loadStatus();
})();
