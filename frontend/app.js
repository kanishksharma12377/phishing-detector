// app.js

const API_BASE = "http://localhost:5000/api";

let currentMode = "url";  // "url" or "email"


// ── TAB SWITCHING ──────────────────────────────────────────────────────────

function switchTab(mode) {
  currentMode = mode;

  document.getElementById("tab-url").classList.toggle("active", mode === "url");
  document.getElementById("tab-email").classList.toggle("active", mode === "email");
  
  document.getElementById("mode-url").style.display = mode === "url" ? "block" : "none";
  document.getElementById("mode-email").style.display = mode === "email" ? "block" : "none";

  document.getElementById("results").style.display = "none";
}


// ── MAIN ANALYSIS ──────────────────────────────────────────────────────────

async function runAnalysis() {
  if (currentMode === "email") {
    await analyzeEmail();
  } else {
    await analyzeUrl();
  }
}

async function analyzeUrl() {
  const input = document.getElementById("url-input").value.trim();
  if (!input) {
    alert("Please enter a URL to analyze.");
    return;
  }
  setLoading(true);

  try {
    const response = await fetch(`${API_BASE}/analyze-url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: input })
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Request failed");
    }

    const data = await response.json();
    renderResults(data);

  } catch (error) {
    alert(`Error: ${error.message}\n\nMake sure backend is running on port 5000.`);
  } finally {
    setLoading(false);
  }
}

async function analyzeEmail() {
  const sender = document.getElementById("email-sender").value.trim();
  const subject = document.getElementById("email-subject").value.trim();
  const body = document.getElementById("email-body").value.trim();
  
  if (!body && !subject) {
    alert("Please enter email content (subject and/or body).");
    return;
  }
  setLoading(true);

  try {
    const response = await fetch(`${API_BASE}/analyze-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ 
        sender: sender,
        subject: subject,
        body: body
      })
    });

    if (!response.ok) {
      const err = await response.json();
      throw new Error(err.error || "Request failed");
    }

    const data = await response.json();
    renderResults(data);

  } catch (error) {
    alert(`Error: ${error.message}`);
  } finally {
    setLoading(false);
  }
}



// ── RENDER RESULTS ─────────────────────────────────────────────────────────

function renderResults(data) {
  const { score, risk, flags = [], urls_found = [], antivirus = null, phishtank = null } = data;
  const resultsEl = document.getElementById("results");

  // Risk badge
  const badge = document.getElementById("risk-badge");
  badge.textContent = risk.toUpperCase();
  badge.className = `risk-badge ${risk.toLowerCase()}`;

  // Score number + bar
  document.getElementById("score-number").textContent = score;
  document.getElementById("score-bar-fill").style.width = `${score}%`;

  // Flags
  const flagsList = document.getElementById("flags-list");
  const flagsSection = document.getElementById("flags-section");
  const noFlags = document.getElementById("no-flags");

  flagsList.innerHTML = "";
  if (flags.length > 0) {
    flags.forEach(flag => {
      const li = document.createElement("li");
      li.textContent = flag;
      flagsList.appendChild(li);
    });
    flagsSection.style.display = "block";
    noFlags.style.display = "none";
  } else {
    flagsSection.style.display = "none";
    noFlags.style.display = "block";
  }

  // Antivirus Results
  const avSection = document.getElementById("antivirus-section");
  if (antivirus && antivirus.results) {
    const avList = document.getElementById("antivirus-results");
    avList.innerHTML = "";
    
    let detected = 0;
    for (const [engine, result] of Object.entries(antivirus.results)) {
      if (result.detected) detected++;
      const item = document.createElement("div");
      item.className = "av-result";
      item.innerHTML = `
        <span class="av-engine">${engine}</span>
        <span class="${result.detected ? 'av-detected' : 'av-clean'}">
          ${result.detected ? 'DETECTED: ' + result.category : 'Clean'}
        </span>
      `;
      avList.appendChild(item);
    }
    
    if (detected > 0) {
      const summary = document.createElement("div");
      summary.style.fontWeight = "bold";
      summary.style.color = "#f44336";
      summary.textContent = `${detected} engine(s) detected threats`;
      avList.insertBefore(summary, avList.firstChild);
    }
    
    avSection.style.display = "block";
  } else {
    avSection.style.display = "none";
  }

  // PhishTank Results
  const ptSection = document.getElementById("phishtank-section");
  if (phishtank) {
    const ptResult = document.getElementById("phishtank-result");
    if (phishtank.in_database) {
      ptResult.innerHTML = `<strong style="color: #f44336;">FOUND in PhishTank database</strong><br>Submit ID: ${phishtank.phish_id}`;
    } else {
      ptResult.innerHTML = `<strong style="color: #4caf50;">Not found in PhishTank database</strong>`;
    }
    ptSection.style.display = "block";
  } else {
    ptSection.style.display = "none";
  }

  // Embedded URL results (for email analysis)
  const urlResultsSection = document.getElementById("url-results");
  const urlResultsList = document.getElementById("url-results-list");
  urlResultsList.innerHTML = "";

  if (urls_found && urls_found.length > 0) {
    urls_found.forEach(urlData => {
      const card = document.createElement("div");
      card.className = "url-card";
      const flagSummary = urlData.flags.slice(0, 2).join("; ");
      card.innerHTML = `
        <div class="url-text">${escapeHtml(urlData.url)}</div>
        <div class="url-risk" style="color:${riskColor(urlData.risk)}">
          ${urlData.risk.toUpperCase()} Risk - Score: ${urlData.score}/100
        </div>
        ${flagSummary ? `<div class="url-flags">${escapeHtml(flagSummary)}</div>` : ""}
      `;
      urlResultsList.appendChild(card);
    });
    urlResultsSection.style.display = "block";
  } else {
    urlResultsSection.style.display = "none";
  }

  resultsEl.style.display = "block";
  resultsEl.scrollIntoView({ behavior: "smooth", block: "start" });
}


// ── HELPERS ────────────────────────────────────────────────────────────────

function setLoading(isLoading) {
  const btn = document.getElementById("analyze-btn");
  document.getElementById("btn-text").style.display = isLoading ? "none" : "inline";
  document.getElementById("btn-loader").style.display = isLoading ? "inline" : "none";
  btn.disabled = isLoading;
}

function riskColor(risk) {
  const colors = {
    "high": "#f44336",
    "medium": "#ff9800",
    "low": "#4caf50"
  };
  return colors[risk.toLowerCase()] || "#999999";
}

function escapeHtml(str) {
  return str.replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

// Allow Enter key to trigger analysis in URL mode
document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("url-input").addEventListener("keydown", e => {
    if (e.key === "Enter") runAnalysis();
  });
});
