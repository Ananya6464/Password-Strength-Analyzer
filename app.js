/* ============================================================
   PassGuard — Password Strength Analyzer
   All analysis runs client-side. No data leaves the browser.
   ============================================================ */

// ─── Common Passwords Database ──────────────────────────────
const COMMON_PASSWORDS = new Set([
  "password","123456","12345678","qwerty","abc123","monkey","1234567",
  "letmein","trustno1","dragon","baseball","iloveyou","master","sunshine",
  "ashley","bailey","passw0rd","shadow","123123","654321","superman",
  "qazwsx","michael","football","password1","password123","welcome",
  "jesus","ninja","mustang","password1!","admin","login","hello",
  "charlie","donald","loveme","starwars","access","flower","hottie",
  "solo","qwerty123","1q2w3e4r","123456789","1234567890","000000",
  "111111","121212","666666","696969","7777777","888888","999999",
  "aa123456","abcdef","abcd1234","pass1234","changeme","princess",
  "azerty","internet","killer","soccer","hockey","batman","test",
  "nothing","pussy","maggie","biteme","amanda","pepper","summer",
  "buster","joshua","harley","ginger","cheese","matrix","freedom",
  "whatever","thunder","computer","thomas","jordan","jennifer",
  "zaq1zaq1","P@ssw0rd","Passw0rd!","Qwerty123","Admin123"
]);

// ─── Sequential Patterns ────────────────────────────────────
const SEQUENCES = [
  "abcdefghijklmnopqrstuvwxyz",
  "zyxwvutsrqponmlkjihgfedcba",
  "01234567890",
  "09876543210",
  "qwertyuiop",
  "asdfghjkl",
  "zxcvbnm",
  "1qaz2wsx",
  "qazwsx",
];

// ─── DOM References ─────────────────────────────────────────
const $ = (s) => document.querySelector(s);
const $$ = (s) => document.querySelectorAll(s);

const passwordInput = $("#password-input");
const toggleBtn = $("#toggle-visibility-btn");
const clearBtn = $("#clear-btn");
const meterFill = $("#meter-fill");
const meterLabel = $("#meter-label");
const scoreRingFill = $("#score-ring-fill");
const scoreValue = $("#score-value");
const scoreLabel = $("#score-label");
const crackTimeEl = $("#crack-time");
const analysisContent = $("#analysis-content");
const generatedList = $("#generated-list");
const genLengthSlider = $("#gen-length");
const genLengthValue = $("#gen-length-value");
const generateBtn = $("#generate-btn");
const historyList = $("#history-list");
const historyCount = $("#history-count");
const historyEmpty = $("#history-empty");
const clearHistoryBtn = $("#clear-history-btn");
const canvas = $("#particle-canvas");

// ─── State ──────────────────────────────────────────────────
let passwordVisible = false;
let passwordHistory = JSON.parse(localStorage.getItem("passguard_history") || "[]");

// ─── Utility: SHA-256 Hash ──────────────────────────────────
async function sha256(text) {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ─── Particle Background ───────────────────────────────────
function initParticles() {
  const ctx = canvas.getContext("2d");
  let particles = [];
  let w, h;

  function resize() {
    w = canvas.width = window.innerWidth;
    h = canvas.height = window.innerHeight;
  }
  resize();
  window.addEventListener("resize", resize);

  class Particle {
    constructor() { this.reset(); }
    reset() {
      this.x = Math.random() * w;
      this.y = Math.random() * h;
      this.r = Math.random() * 1.5 + 0.3;
      this.vx = (Math.random() - 0.5) * 0.3;
      this.vy = (Math.random() - 0.5) * 0.3;
      this.alpha = Math.random() * 0.4 + 0.1;
    }
    update() {
      this.x += this.vx;
      this.y += this.vy;
      if (this.x < 0 || this.x > w) this.vx *= -1;
      if (this.y < 0 || this.y > h) this.vy *= -1;
    }
    draw() {
      ctx.beginPath();
      ctx.arc(this.x, this.y, this.r, 0, Math.PI * 2);
      ctx.fillStyle = `rgba(6, 182, 212, ${this.alpha})`;
      ctx.fill();
    }
  }

  const count = Math.min(80, Math.floor((w * h) / 15000));
  for (let i = 0; i < count; i++) particles.push(new Particle());

  function animate() {
    ctx.clearRect(0, 0, w, h);
    for (const p of particles) { p.update(); p.draw(); }
    // Draw connecting lines for nearby particles
    for (let i = 0; i < particles.length; i++) {
      for (let j = i + 1; j < particles.length; j++) {
        const dx = particles[i].x - particles[j].x;
        const dy = particles[i].y - particles[j].y;
        const dist = Math.sqrt(dx * dx + dy * dy);
        if (dist < 120) {
          ctx.beginPath();
          ctx.moveTo(particles[i].x, particles[i].y);
          ctx.lineTo(particles[j].x, particles[j].y);
          ctx.strokeStyle = `rgba(6, 182, 212, ${0.06 * (1 - dist / 120)})`;
          ctx.lineWidth = 0.5;
          ctx.stroke();
        }
      }
    }
    requestAnimationFrame(animate);
  }
  animate();
}

// ─── Navigation ─────────────────────────────────────────────
$$(".nav-link").forEach((link) => {
  link.addEventListener("click", (e) => {
    e.preventDefault();
    const target = link.dataset.section;
    $$(".nav-link").forEach((l) => l.classList.remove("active"));
    link.classList.add("active");
    $$(".section").forEach((s) => s.classList.remove("active"));
    $(`#${target}`).classList.add("active");
  });
});

// ─── Toggle Password Visibility ─────────────────────────────
toggleBtn.addEventListener("click", () => {
  passwordVisible = !passwordVisible;
  passwordInput.type = passwordVisible ? "text" : "password";
  $("#eye-icon").classList.toggle("hidden", passwordVisible);
  $("#eye-off-icon").classList.toggle("hidden", !passwordVisible);
});

// ─── Clear Input ────────────────────────────────────────────
clearBtn.addEventListener("click", () => {
  passwordInput.value = "";
  passwordInput.dispatchEvent(new Event("input"));
  passwordInput.focus();
});

// ─── Entropy Calculation ────────────────────────────────────
function calcEntropy(password) {
  let poolSize = 0;
  if (/[a-z]/.test(password)) poolSize += 26;
  if (/[A-Z]/.test(password)) poolSize += 26;
  if (/[0-9]/.test(password)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(password)) poolSize += 33;
  if (poolSize === 0) return 0;
  return Math.floor(password.length * Math.log2(poolSize));
}

// ─── Crack Time Estimation ──────────────────────────────────
function estimateCrackTime(entropy) {
  // Assume 100 billion guesses per second (modern GPU cluster)
  const guessesPerSecond = 1e11;
  const totalCombinations = Math.pow(2, entropy);
  const seconds = totalCombinations / guessesPerSecond / 2; // average

  if (seconds < 1) return "Instantly";
  if (seconds < 60) return `~${Math.ceil(seconds)} second${Math.ceil(seconds) > 1 ? "s" : ""}`;
  const minutes = seconds / 60;
  if (minutes < 60) return `~${Math.ceil(minutes)} minute${Math.ceil(minutes) > 1 ? "s" : ""}`;
  const hours = minutes / 60;
  if (hours < 24) return `~${Math.ceil(hours)} hour${Math.ceil(hours) > 1 ? "s" : ""}`;
  const days = hours / 24;
  if (days < 365) return `~${Math.ceil(days)} day${Math.ceil(days) > 1 ? "s" : ""}`;
  const years = days / 365;
  if (years < 1000) return `~${Math.ceil(years)} year${Math.ceil(years) > 1 ? "s" : ""}`;
  if (years < 1e6) return `~${(years / 1000).toFixed(1)} thousand years`;
  if (years < 1e9) return `~${(years / 1e6).toFixed(1)} million years`;
  if (years < 1e12) return `~${(years / 1e9).toFixed(1)} billion years`;
  return "Virtually uncrackable";
}

// ─── Check for Sequential Patterns ─────────────────────────
function hasSequentialPattern(pw) {
  const lower = pw.toLowerCase();
  for (const seq of SEQUENCES) {
    for (let len = 3; len <= lower.length; len++) {
      for (let i = 0; i <= seq.length - len; i++) {
        if (lower.includes(seq.substring(i, i + len))) return true;
      }
    }
  }
  return false;
}

// ─── Check for Repeated Characters ─────────────────────────
function hasRepeatedChars(pw) {
  return /(.)\1{2,}/.test(pw);
}

// ─── Check History (async for SHA-256) ──────────────────────
async function isInHistory(pw) {
  const hash = await sha256(pw);
  return passwordHistory.some((entry) => entry.hash === hash);
}

// ─── Main Analysis Engine ───────────────────────────────────
async function analyzePassword(pw) {
  if (!pw) return resetUI();

  const criteria = {
    length: pw.length >= 12,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    digit: /[0-9]/.test(pw),
    special: /[^a-zA-Z0-9]/.test(pw),
    noCommon: !COMMON_PASSWORDS.has(pw.toLowerCase()) && !COMMON_PASSWORDS.has(pw),
    noSequence: !hasSequentialPattern(pw),
    noRepeat: !hasRepeatedChars(pw),
    entropy: calcEntropy(pw) >= 60,
    unique: !(await isInHistory(pw)),
  };

  const entropy = calcEntropy(pw);
  const crackTime = estimateCrackTime(entropy);

  // Score (0–100)
  let score = 0;
  const weights = {
    length: 15, upper: 10, lower: 10, digit: 10, special: 10,
    noCommon: 15, noSequence: 10, noRepeat: 5, entropy: 10, unique: 5,
  };
  for (const [key, passes] of Object.entries(criteria)) {
    if (passes) score += weights[key];
  }
  // Bonus for extra length
  if (pw.length >= 16) score = Math.min(100, score + 5);
  if (pw.length >= 20) score = Math.min(100, score + 5);

  // Determine strength label
  let strength, label;
  if (score < 20) { strength = "very-weak"; label = "Very Weak"; }
  else if (score < 40) { strength = "weak"; label = "Weak"; }
  else if (score < 65) { strength = "fair"; label = "Fair"; }
  else if (score < 85) { strength = "strong"; label = "Strong"; }
  else { strength = "very-strong"; label = "Very Strong"; }

  // Update meter
  meterFill.setAttribute("data-strength", strength);
  meterLabel.setAttribute("data-strength", strength);
  meterLabel.textContent = label;

  // Update score ring
  const circumference = 2 * Math.PI * 52; // ~326.73
  const offset = circumference - (score / 100) * circumference;
  scoreRingFill.style.strokeDashoffset = offset;
  const ringColors = {
    "very-weak": "var(--accent-red)",
    "weak": "var(--accent-red)",
    "fair": "var(--accent-amber)",
    "strong": "var(--accent-green)",
    "very-strong": "var(--accent-cyan)",
  };
  scoreRingFill.style.stroke = ringColors[strength];
  animateNumber(scoreValue, score);
  scoreLabel.textContent = label;
  scoreLabel.style.color = ringColors[strength];
  crackTimeEl.textContent = `Estimated crack time: ${crackTime}`;

  // Update criteria checklist
  const criteriaMap = {
    length: "crit-length",
    upper: "crit-upper",
    lower: "crit-lower",
    digit: "crit-digit",
    special: "crit-special",
    noCommon: "crit-no-common",
    noSequence: "crit-no-sequence",
    noRepeat: "crit-no-repeat",
    entropy: "crit-entropy",
    unique: "crit-unique",
  };
  for (const [key, id] of Object.entries(criteriaMap)) {
    const el = $(`#${id}`);
    const icon = el.querySelector(".crit-icon");
    if (criteria[key]) {
      el.className = "criterion pass";
      icon.textContent = "✓";
    } else {
      el.className = "criterion fail";
      icon.textContent = "✗";
    }
  }

  // Build suggestions
  buildSuggestions(pw, criteria, entropy);

  // Save to history
  const hash = await sha256(pw);
  if (!passwordHistory.some((e) => e.hash === hash)) {
    passwordHistory.unshift({
      hash,
      score,
      strength: label,
      date: new Date().toISOString(),
      length: pw.length,
    });
    if (passwordHistory.length > 50) passwordHistory.pop();
    localStorage.setItem("passguard_history", JSON.stringify(passwordHistory));
    renderHistory();
  }
}

// ─── Animate number ─────────────────────────────────────────
function animateNumber(el, target) {
  const start = parseInt(el.textContent) || 0;
  const diff = target - start;
  const duration = 600;
  const startTime = performance.now();
  function tick(now) {
    const elapsed = now - startTime;
    const progress = Math.min(elapsed / duration, 1);
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(start + diff * eased);
    if (progress < 1) requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
}

// ─── Build Suggestions ─────────────────────────────────────
function buildSuggestions(pw, criteria, entropy) {
  let html = "";

  if (!criteria.noCommon) {
    html += `<div class="suggestion danger">⚠️ <strong>This is a commonly used password.</strong> It appears in well-known breach databases and can be cracked instantly. Choose something unique.</div>`;
  }

  if (!criteria.length) {
    html += `<div class="suggestion warning">📏 Your password is only <strong>${pw.length}</strong> characters. Use at least <strong>12 characters</strong> for adequate security.</div>`;
  }

  if (!criteria.upper) {
    html += `<div class="suggestion">🔠 Add <strong>uppercase letters</strong> (A-Z) to expand the character pool.</div>`;
  }

  if (!criteria.lower) {
    html += `<div class="suggestion">🔡 Add <strong>lowercase letters</strong> (a-z) to increase complexity.</div>`;
  }

  if (!criteria.digit) {
    html += `<div class="suggestion">🔢 Include <strong>numbers</strong> (0-9) for better entropy.</div>`;
  }

  if (!criteria.special) {
    html += `<div class="suggestion">✨ Add <strong>special characters</strong> (!@#$%^&*) to significantly increase strength.</div>`;
  }

  if (!criteria.noSequence) {
    html += `<div class="suggestion warning">🔗 Your password contains <strong>sequential patterns</strong> (abc, 123, qwerty). These are easily guessed by attackers.</div>`;
  }

  if (!criteria.noRepeat) {
    html += `<div class="suggestion warning">🔁 Avoid <strong>repeated characters</strong> (e.g., aaa, 111). They lower effective entropy.</div>`;
  }

  if (!criteria.unique) {
    html += `<div class="suggestion warning">♻️ This password was <strong>previously used</strong>. Reusing passwords increases your risk if any account is breached.</div>`;
  }

  if (Object.values(criteria).every(Boolean)) {
    html += `<div class="suggestion success">🎉 <strong>Excellent!</strong> This password meets all criteria and is highly secure.</div>`;
  }

  html += `<div class="entropy-info">
    <strong>Entropy:</strong> ${entropy} bits &nbsp;|&nbsp;
    <strong>Pool size:</strong> ${getPoolSize(pw)} chars &nbsp;|&nbsp;
    <strong>Length:</strong> ${pw.length} chars
  </div>`;

  analysisContent.innerHTML = html;
}

function getPoolSize(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  return pool;
}

// ─── Reset UI ───────────────────────────────────────────────
function resetUI() {
  meterFill.removeAttribute("data-strength");
  meterFill.style.width = "0%";
  meterLabel.removeAttribute("data-strength");
  meterLabel.textContent = "Enter a password";
  scoreRingFill.style.strokeDashoffset = 326.73;
  scoreValue.textContent = "0";
  scoreLabel.textContent = "—";
  scoreLabel.style.color = "";
  crackTimeEl.textContent = "—";
  analysisContent.innerHTML = `<p class="placeholder-text">Suggestions will appear once you type a password.</p>`;
  $$(".criterion").forEach((el) => {
    el.className = "criterion";
    el.querySelector(".crit-icon").textContent = "○";
  });
}

// ─── Password Input Listener ────────────────────────────────
let debounceTimer;
passwordInput.addEventListener("input", () => {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    analyzePassword(passwordInput.value);
  }, 150);
});

// ─── Password Generator ────────────────────────────────────
genLengthSlider.addEventListener("input", () => {
  genLengthValue.textContent = genLengthSlider.value;
});

generateBtn.addEventListener("click", () => {
  const length = parseInt(genLengthSlider.value);
  let charset = "";
  if ($("#gen-upper").checked) charset += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  if ($("#gen-lower").checked) charset += "abcdefghijklmnopqrstuvwxyz";
  if ($("#gen-digits").checked) charset += "0123456789";
  if ($("#gen-symbols").checked) charset += "!@#$%^&*()_+-=[]{}|;:',.<>?/`~";

  if (!charset) {
    generatedList.innerHTML = `<li class="placeholder-text" style="padding: var(--space-md);">Select at least one character set.</li>`;
    return;
  }

  generatedList.innerHTML = "";
  for (let i = 0; i < 5; i++) {
    const pw = generateSecurePassword(charset, length);
    const ent = calcEntropy(pw);
    const li = document.createElement("li");
    li.className = "generated-item";
    li.style.animationDelay = `${i * 80}ms`;
    li.innerHTML = `
      <span class="generated-pw">${escapeHtml(pw)}</span>
      <span class="generated-entropy">${ent} bits</span>
      <button class="copy-btn" type="button" data-pw="${escapeAttr(pw)}">Copy</button>
    `;
    generatedList.appendChild(li);
  }

  // Copy handlers
  generatedList.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.pw);
      btn.textContent = "Copied!";
      btn.classList.add("copied");
      setTimeout(() => {
        btn.textContent = "Copy";
        btn.classList.remove("copied");
      }, 2000);
    });
  });
});

function generateSecurePassword(charset, length) {
  const values = new Uint32Array(length);
  crypto.getRandomValues(values);
  let result = "";
  for (let i = 0; i < length; i++) {
    result += charset[values[i] % charset.length];
  }
  return result;
}

// ─── History ────────────────────────────────────────────────
function renderHistory() {
  if (passwordHistory.length === 0) {
    historyList.innerHTML = `<p class="placeholder-text" id="history-empty">No passwords checked yet.</p>`;
    historyCount.textContent = "0 entries";
    return;
  }

  historyCount.textContent = `${passwordHistory.length} entr${passwordHistory.length === 1 ? "y" : "ies"}`;

  historyList.innerHTML = passwordHistory
    .map((entry, i) => {
      const strengthColor = {
        "Very Weak": "var(--accent-red)",
        "Weak": "var(--accent-red)",
        "Fair": "var(--accent-amber)",
        "Strong": "var(--accent-green)",
        "Very Strong": "var(--accent-cyan)",
      }[entry.strength] || "var(--text-muted)";

      const date = new Date(entry.date).toLocaleDateString("en-US", {
        month: "short", day: "numeric", year: "numeric",
        hour: "2-digit", minute: "2-digit",
      });

      return `
        <div class="history-entry" style="animation-delay: ${i * 40}ms">
          <div>
            <div class="history-hash" title="${entry.hash}">SHA-256: ${entry.hash.substring(0, 24)}…</div>
            <div class="history-date">${date} · ${entry.length} chars</div>
          </div>
          <div class="history-meta">
            <span class="history-score" style="color: ${strengthColor}">
              ${entry.score}/100 — ${entry.strength}
            </span>
          </div>
        </div>
      `;
    })
    .join("");
}

clearHistoryBtn.addEventListener("click", () => {
  if (confirm("Clear all password history? This cannot be undone.")) {
    passwordHistory = [];
    localStorage.removeItem("passguard_history");
    renderHistory();
  }
});

// ─── HTML Escape Helpers ────────────────────────────────────
function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function escapeAttr(str) {
  return str.replace(/&/g, "&amp;").replace(/"/g, "&quot;").replace(/'/g, "&#39;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ─── Init ───────────────────────────────────────────────────
initParticles();
renderHistory();
