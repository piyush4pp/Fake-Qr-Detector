const appShell = document.getElementById("appShell");
const toastEl = document.getElementById("toast");

// 1. Smooth Mouse Parallax & 3D Card Tilt
let targetX = 0, targetY = 0, curX = 0, curY = 0;

appShell.addEventListener("mousemove", (e) => {
  const rect = appShell.getBoundingClientRect();
  targetX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
  targetY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
});

function animateParallax() {
  curX += (targetX - curX) * 0.08;
  curY += (targetY - curY) * 0.08;
  appShell.style.setProperty("--px", curX.toFixed(3));
  appShell.style.setProperty("--py", curY.toFixed(3));
  requestAnimationFrame(animateParallax);
}
animateParallax();

document.querySelectorAll(".tilt-card").forEach((card) => {
  card.addEventListener("mousemove", (e) => {
    const r = card.getBoundingClientRect();
    const x = e.clientX - r.left;
    const y = e.clientY - r.top;
    const rx = ((y / r.height) - 0.5) * -7;
    const ry = ((x / r.width) - 0.5) * 7;
    card.style.setProperty("--mx", `${x}px`);
    card.style.setProperty("--my", `${y}px`);
    card.style.transform = `rotateX(${rx}deg) rotateY(${ry}deg) translateY(-4px)`;
  });
  card.addEventListener("mouseleave", () => {
    card.style.transform = "rotateX(0deg) rotateY(0deg) translateY(0px)";
  });
});

// 2. Navigation & View Switching
const VIEW_TITLES = {
  dashboard: "Fake QR Detector",
  scanner: "QR Scanner",
  "link-check": "URL & UPI Check",
  database: "Threat Database",
  history: "Scan History",
  analytics: "Analytics",
  settings: "Settings",
};

function switchView(viewId) {
  document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
  document.querySelectorAll(".nav-item[data-view]").forEach((n) => n.classList.remove("active"));

  const target = document.getElementById(`view-${viewId}`);
  if (target) target.classList.add("active");

  const navBtn = document.querySelector(`.nav-item[data-view="${viewId}"]`);
  if (navBtn) navBtn.classList.add("active");

  document.getElementById("breadcrumbTitle").textContent = VIEW_TITLES[viewId] || "Fake QR Detector";

  if (viewId !== "scanner") stopCamera();
  if (viewId === "history") loadHistory();
  if (viewId === "database") loadBlacklist();
  if (viewId === "analytics") loadAnalytics();
}

document.querySelectorAll("[data-view]").forEach((el) => {
  el.addEventListener("click", () => switchView(el.dataset.view));
});

function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add("show");
  setTimeout(() => toastEl.classList.remove("show"), 2800);
}

// 3. Dashboard Stats & Topbar Sync
async function refreshDashboardStats() {
  try {
    const res = await fetch("/api/dashboard-stats");
    const data = await res.json();
    const threats = data.threats_detected || 0;
    const safeRate = data.safe_rate ?? 100;

    document.getElementById("cardThreatsPill").textContent = `⚠ ${threats} Threats Detected`;
    document.getElementById("cardSafeRatePill").textContent = `↗ ${safeRate}% safe`;

    const statusPill = document.getElementById("systemStatusPill");
    const statusText = document.getElementById("systemStatusText");
    if (threats > 0) {
      statusText.textContent = `${threats} ALERTS`;
      statusPill.classList.add("danger-state");
    } else {
      statusText.textContent = "SECURE";
      statusPill.classList.remove("danger-state");
    }
  } catch (err) {
    console.error("Failed to fetch stats:", err);
  }
}

// 4. Shared Security Report Renderer + Loading Helper
function getVtKey() {
  return localStorage.getItem("qr_shield_vt_key") || "";
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function showLoading(containerId, message = "Running Heuristics, SSL, WHOIS & ML Engine...") {
  document.getElementById(containerId).innerHTML = `
    <div class="loader-wrap">
      <div class="loader-spinner"></div>
      <h4>Analyzing...</h4>
      <p class="muted">${escapeHtml(message)}</p>
    </div>
  `;
}

function renderReport(containerId, res) {
  const box = document.getElementById(containerId);
  if (!res || !res.success) {
    box.innerHTML = `
      <div class="verdict-banner v-DECODE_FAILED">
        <strong>Could Not Analyze QR / Payload</strong>
        <span>ERROR</span>
      </div>
      <p class="muted">${escapeHtml(res?.error || "No QR code detected. Hold the QR steady or try a clearer image.")}</p>
    `;
    return;
  }

  const score = res.risk_score;
  const verdict = res.verdict;
  const barColor = verdict === "SAFE" ? "#22c55e" : verdict === "SUSPICIOUS" ? "#f59e0b" : "#f87171";

  let upiHtml = "";
  if (res.payload_type === "UPI" && res.details?.upi) {
    const u = res.details.upi;
    const amt = u.amount !== null && u.amount !== undefined ? `₹${Number(u.amount).toLocaleString("en-IN")}` : "User Enters";
    upiHtml = `
      <div class="upi-grid">
        <div class="mini-stat"><span>Payee Name</span><strong>${escapeHtml(u.payee_name || "Hidden")}</strong></div>
        <div class="mini-stat"><span>UPI ID (VPA)</span><strong>${escapeHtml(u.payee_vpa || "Missing")}</strong></div>
        <div class="mini-stat"><span>Amount</span><strong>${amt}</strong></div>
      </div>
    `;
  }

  const warningsHtml = res.warnings?.length
    ? res.warnings.map((w) => `<li>⚠️ ${escapeHtml(w)}</li>`).join("")
    : `<li>✅ No malicious patterns or phishing indicators detected.</li>`;

  const infoHtml = res.info?.length
    ? `<div class="muted mt-12"><strong>Verification Details:</strong> ${res.info.map(escapeHtml).join(" &bull; ")}</div>`
    : "";

  box.innerHTML = `
    <div class="verdict-banner v-${verdict}">
      <strong>VERDICT: ${verdict}</strong>
      <strong>Risk Score: ${score} / 100</strong>
    </div>
    <div class="risk-bar-bg">
      <div class="risk-bar-fill" style="width:${score}%; background:${barColor};"></div>
    </div>
    <div class="muted">Payload Type: <strong>${escapeHtml(res.payload_type)}</strong></div>
    <div class="code-box">${escapeHtml(res.payload)}</div>
    ${upiHtml}
    <h4>Risk Findings</h4>
    <ul class="finding-list">${warningsHtml}</ul>
    ${infoHtml}
    <div class="mt-16">
      <button class="cta-btn cta-coral" id="${containerId}-reportBtn">🚨 Report as Fake &amp; Blacklist</button>
    </div>
  `;

  const reportBtn = document.getElementById(`${containerId}-reportBtn`);
  reportBtn.addEventListener("click", async () => {
    let indicator = res.payload;
    let indicatorType = res.payload_type;
    if (res.payload_type === "URL" && res.details?.heuristics) {
      indicator = res.details.heuristics.registered_domain || res.details.heuristics.hostname || res.payload;
      indicatorType = "DOMAIN";
    } else if (res.payload_type === "UPI" && res.details?.upi?.payee_vpa) {
      indicator = res.details.upi.payee_vpa;
      indicatorType = "UPI";
    }

    const r = await fetch("/api/blacklist", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ indicator, indicator_type: indicatorType, reason: "Flagged by user in QR-SHIELD" }),
    });
    const out = await r.json();
    reportBtn.textContent = "✅ Added to Blacklist";
    reportBtn.disabled = true;
    showToast(out.added ? `Blacklisted: ${indicator}` : `${indicator} is already blacklisted.`);
    refreshDashboardStats();
  });
}

// 5. QR Scanner (Upload + Live Camera with Freeze Frame)
const modeUploadBtn = document.getElementById("modeUploadBtn");
const modeCameraBtn = document.getElementById("modeCameraBtn");
const uploadPane = document.getElementById("uploadPane");
const cameraPane = document.getElementById("cameraPane");
const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("qrFileInput");
const previewStage = document.getElementById("previewStage");
const previewImg = document.getElementById("qrPreviewImg");
const scanBeam = document.getElementById("scanBeam");

const cameraVideo = document.getElementById("cameraVideo");
const cameraCanvas = document.getElementById("cameraCanvas");
const camScanBeam = document.getElementById("camScanBeam");
const captureScanBtn = document.getElementById("captureScanBtn");
const resumeCameraBtn = document.getElementById("resumeCameraBtn");

let cameraStream = null;

modeUploadBtn.addEventListener("click", () => {
  modeUploadBtn.classList.add("active");
  modeCameraBtn.classList.remove("active");
  uploadPane.classList.remove("hidden");
  cameraPane.classList.add("hidden");
  stopCamera();
});

modeCameraBtn.addEventListener("click", async () => {
  modeCameraBtn.classList.add("active");
  modeUploadBtn.classList.remove("active");
  uploadPane.classList.add("hidden");
  cameraPane.classList.remove("hidden");
  await startCamera();
});

async function startCamera() {
  try {
    stopCamera();
    cameraStream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment", width: { ideal: 1280 }, height: { ideal: 720 } },
    });
    cameraVideo.srcObject = cameraStream;
    await cameraVideo.play();
    unfreezeCameraUI();
  } catch (err) {
    showToast("Camera permission denied or no webcam found.");
  }
}

function unfreezeCameraUI() {
  cameraVideo.classList.remove("hidden");
  cameraCanvas.classList.add("hidden");
  camScanBeam.classList.add("active-cam-beam");
  captureScanBtn.classList.remove("hidden");
  resumeCameraBtn.classList.add("hidden");
}

function stopCamera() {
  if (cameraStream) {
    cameraStream.getTracks().forEach((t) => t.stop());
    cameraStream = null;
  }
  cameraVideo.srcObject = null;
}

document.getElementById("stopCameraBtn").addEventListener("click", () => {
  stopCamera();
  unfreezeCameraUI();
  showToast("Camera stopped.");
});

resumeCameraBtn.addEventListener("click", async () => {
  if (!cameraStream) {
    await startCamera();
  } else {
    cameraVideo.play();
    unfreezeCameraUI();
  }
});

captureScanBtn.addEventListener("click", () => {
  if (!cameraStream || cameraVideo.readyState < 2 || !cameraVideo.videoWidth) {
    return showToast("Camera is not ready yet. Wait a second and try again.");
  }

  // Draw current frame onto canvas and freeze the display
  cameraCanvas.width = cameraVideo.videoWidth;
  cameraCanvas.height = cameraVideo.videoHeight;
  const ctx = cameraCanvas.getContext("2d");
  ctx.drawImage(cameraVideo, 0, 0, cameraCanvas.width, cameraCanvas.height);

  cameraVideo.pause();
  cameraVideo.classList.add("hidden");
  cameraCanvas.classList.remove("hidden");
  camScanBeam.classList.remove("active-cam-beam");
  captureScanBtn.classList.add("hidden");
  resumeCameraBtn.classList.remove("hidden");

  cameraCanvas.toBlob(
    (blob) => {
      if (!blob) {
        return showToast("Failed to capture image frame.");
      }
      scanImageBlob(blob, "camera_frame.png");
    },
    "image/png"
  );
});

dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", (e) => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  if (e.dataTransfer.files[0]) handleQrFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener("change", () => {
  if (fileInput.files[0]) handleQrFile(fileInput.files[0]);
});

function handleQrFile(file) {
  previewImg.src = URL.createObjectURL(file);
  previewStage.classList.remove("hidden");
  scanImageBlob(file, file.name);
}

async function scanImageBlob(blob, filename) {
  scanBeam.classList.add("scanning");
  showLoading("scannerResultBox", "Decoding QR code & scanning destination...");

  const form = new FormData();
  form.append("file", blob, filename);
  if (getVtKey()) form.append("vt_api_key", getVtKey());

  try {
    const res = await fetch("/api/scan-image", { method: "POST", body: form });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    renderReport("scannerResultBox", data);
    refreshDashboardStats();
  } catch (err) {
    renderReport("scannerResultBox", { success: false, error: `Backend request failed: ${err.message}` });
  } finally {
    scanBeam.classList.remove("scanning");
  }
}

// 6. Direct Link / UPI Check & Topbar Search Shortcut
const directPayloadInput = document.getElementById("directPayloadInput");

async function runDirectCheck(payload) {
  if (!payload) return showToast("Enter a URL or UPI string.");
  showLoading("directResultBox", `Inspecting: ${payload}`);

  try {
    const res = await fetch("/api/check-payload", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload, vt_api_key: getVtKey() || null }),
    });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    renderReport("directResultBox", data);
    refreshDashboardStats();
  } catch (err) {
    renderReport("directResultBox", { success: false, error: `Analysis failed: ${err.message}` });
  }
}

document.getElementById("analyzeDirectBtn").addEventListener("click", () => {
  runDirectCheck(directPayloadInput.value.trim());
});

directPayloadInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") {
    e.preventDefault();
    runDirectCheck(directPayloadInput.value.trim());
  }
});

document.querySelectorAll(".chip-btn[data-sample]").forEach((btn) => {
  btn.addEventListener("click", () => {
    directPayloadInput.value = btn.dataset.sample;
    runDirectCheck(btn.dataset.sample);
  });
});

document.getElementById("globalSearch").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.value.trim()) {
    switchView("link-check");
    directPayloadInput.value = e.target.value.trim();
    runDirectCheck(e.target.value.trim());
  }
});

// 7. History, Blacklist, Analytics & Settings
async function loadHistory() {
  const res = await fetch("/api/history?limit=100");
  const data = await res.json();
  const tbody = document.getElementById("historyBody");
  tbody.innerHTML = data.items.length
    ? data.items.map((r) => `
        <tr>
          <td>#${r.id}</td>
          <td style="max-width:340px; word-break:break-all;">${escapeHtml(r.payload)}</td>
          <td>${escapeHtml(r.payload_type)}</td>
          <td><strong>${r.risk_score}/100</strong></td>
          <td><span class="mini-pill ${r.verdict === "SAFE" ? "pill-safe" : "pill-danger"}">${r.verdict}</span></td>
          <td class="muted">${escapeHtml(r.scanned_at)}</td>
        </tr>`).join("")
    : `<tr><td colspan="6" class="muted">No scans logged yet.</td></tr>`;
}

document.getElementById("refreshHistoryBtn").addEventListener("click", loadHistory);

async function loadBlacklist() {
  const res = await fetch("/api/blacklist?limit=100");
  const data = await res.json();
  const tbody = document.getElementById("blacklistBody");
  tbody.innerHTML = data.items.length
    ? data.items.map((r) => `
        <tr>
          <td><strong>${escapeHtml(r.indicator)}</strong></td>
          <td>${escapeHtml(r.indicator_type)}</td>
          <td>${escapeHtml(r.reason)}</td>
          <td class="muted">${escapeHtml(r.reported_at)}</td>
        </tr>`).join("")
    : `<tr><td colspan="4" class="muted">Blacklist is empty.</td></tr>`;
}

document.getElementById("blacklistForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const indicator = document.getElementById("blIndicator").value.trim();
  const indicator_type = document.getElementById("blType").value;
  const reason = document.getElementById("blReason").value.trim();

  const res = await fetch("/api/blacklist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ indicator, indicator_type, reason }),
  });
  const out = await res.json();
  showToast(out.added ? `Added ${indicator} to blacklist.` : "Already in blacklist.");
  document.getElementById("blIndicator").value = "";
  loadBlacklist();
});

async function loadAnalytics() {
  const res = await fetch("/api/dashboard-stats");
  const data = await res.json();
  const s = data.stats;
  const total = Math.max(s.TOTAL, 1);

  document.getElementById("analyticsCards").innerHTML = `
    <div class="panel-box"><span class="muted">Total Scans</span><h2>${s.TOTAL}</h2></div>
    <div class="panel-box"><span class="muted">Safe QRs</span><h2 style="color:#4ade80">${s.SAFE}</h2></div>
    <div class="panel-box"><span class="muted">Suspicious</span><h2 style="color:#fbbf24">${s.SUSPICIOUS}</h2></div>
    <div class="panel-box"><span class="muted">Dangerous / Fake</span><h2 style="color:#f87171">${s.DANGEROUS}</h2></div>
  `;

  const rows = [
    { label: "Safe", count: s.SAFE, color: "#22c55e" },
    { label: "Suspicious", count: s.SUSPICIOUS, color: "#f59e0b" },
    { label: "Dangerous / Fake", count: s.DANGEROUS, color: "#f87171" },
  ];

  document.getElementById("analyticsBars").innerHTML = rows.map((row) => {
    const pct = s.TOTAL ? Math.round((row.count / total) * 100) : 0;
    return `
      <div>
        <div class="bar-row-label"><span>${row.label}</span><span>${row.count} (${pct}%)</span></div>
        <div class="risk-bar-bg"><div class="risk-bar-fill" style="width:${pct}%; background:${row.color};"></div></div>
      </div>
    `;
  }).join("");
}

document.getElementById("vtApiKeyInput").value = getVtKey();
document.getElementById("saveSettingsBtn").addEventListener("click", () => {
  localStorage.setItem("qr_shield_vt_key", document.getElementById("vtApiKeyInput").value.trim());
  showToast("Settings saved locally.");
});

document.getElementById("logoutBtn").addEventListener("click", () => {
  switchView("dashboard");
  showToast("Workspace session reset.");
});

refreshDashboardStats();