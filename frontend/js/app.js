/*
 * Password Security Analyzer - frontend logic.
 *
 * Security notes:
 * - The password lives only in this page's memory and is sent to the local
 *   backend over same-origin HTTP POST. It is never written to
 *   localStorage, sessionStorage, cookies, or IndexedDB.
 * - Session history stores only non-sensitive metadata (time, strength,
 *   length, entropy) - never the password itself.
 * - No external network requests are made; no third-party scripts/fonts.
 */
"use strict";

(function () {
  var $ = function (id) {
    return document.getElementById(id);
  };

  var STRENGTH_META = {
    very_weak: { label: "Very Weak", color: "#ef4444", width: "20%" },
    weak: { label: "Weak", color: "#f97316", width: "40%" },
    moderate: { label: "Moderate", color: "#eab308", width: "60%" },
    strong: { label: "Strong", color: "#84cc16", width: "80%" },
    very_strong: { label: "Very Strong", color: "#22c55e", width: "100%" }
  };

  var MAX_HISTORY_ENTRIES = 25;

  var elements = {
    passwordInput: $("password-input"),
    toggleVisibility: $("toggle-visibility"),
    eyeOpen: $("eye-open"),
    eyeClosed: $("eye-closed"),
    strengthFill: $("strength-fill"),
    strengthLabel: $("strength-label"),
    entropyLabel: $("entropy-label"),
    statusLine: $("status-line"),
    stats: {
      length: $("stat-length"),
      uppercase: $("stat-uppercase"),
      lowercase: $("stat-lowercase"),
      digits: $("stat-digits"),
      specials: $("stat-specials"),
      entropy: $("stat-entropy")
    },
    issuesList: $("issues-list"),
    issuesEmpty: $("issues-empty"),
    clearBtn: $("clear-btn"),
    genLength: $("gen-length"),
    genLengthOut: $("gen-length-out"),
    genLowercase: $("gen-lowercase"),
    genUppercase: $("gen-uppercase"),
    genNumbers: $("gen-numbers"),
    genSpecials: $("gen-specials"),
    generateBtn: $("generate-btn"),
    genResultBox: $("gen-result-box"),
    generatedPassword: $("generated-password"),
    copyBtn: $("copy-btn"),
    genError: $("gen-error"),
    historyList: $("history-list"),
    historyEmpty: $("history-empty"),
    clearHistoryBtn: $("clear-history-btn")
  };

  // In-memory only. Deliberately never synchronized to any storage API.
  var sessionHistory = [];

  /* ---------- helpers ---------- */

  function debounce(fn, waitMs) {
    var timer = null;
    return function () {
      var args = arguments;
      var self = this;
      if (timer !== null) {
        clearTimeout(timer);
      }
      timer = setTimeout(function () {
        timer = null;
        fn.apply(self, args);
      }, waitMs);
    };
  }

  function postJson(url, payload) {
    return fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (response) {
      return response.json().then(function (body) {
        return { ok: response.ok, status: response.status, body: body };
      });
    });
  }

  /* ---------- analysis panel ---------- */

  function resetAnalysisPanel() {
    elements.strengthFill.style.width = "0%";
    elements.strengthFill.style.background = "var(--muted)";
    elements.strengthLabel.textContent = "Strength appears as you type";
    elements.strengthLabel.style.color = "";
    elements.entropyLabel.textContent = "";
    Object.keys(elements.stats).forEach(function (key) {
      elements.stats[key].textContent = "-";
    });
    setIssues([], false);
    hideStatus();
  }

  function setIssues(issues, hasInput) {
    elements.issuesList.innerHTML = "";
    if (!hasInput || issues.length === 0) {
      var li = document.createElement("li");
      li.className = "issues-empty";
      li.id = "issues-empty";
      li.textContent =
        !hasInput
          ? "No issues yet - type a password."
          : "No problems detected. Good password.";
      if (hasInput && issues.length === 0) {
        li.classList.add("issue-ok");
      }
      elements.issuesList.appendChild(li);
      return;
    }
    issues.forEach(function (issue) {
      var li = document.createElement("li");
      li.textContent = issue.message;
      elements.issuesList.appendChild(li);
    });
  }

  function showStatus(message) {
    elements.statusLine.textContent = message;
    elements.statusLine.hidden = false;
  }

  function hideStatus() {
    elements.statusLine.hidden = true;
    elements.statusLine.textContent = "";
  }

  function renderAnalysis(data, passwordLength) {
    var meta = STRENGTH_META[data.strength] || STRENGTH_META.very_weak;
    elements.strengthFill.style.width = meta.width;
    elements.strengthFill.style.background = meta.color;
    elements.strengthLabel.textContent = meta.label;
    elements.strengthLabel.style.color = meta.color;
    elements.entropyLabel.textContent = data.entropy_bits + " bits";

    elements.stats.length.textContent = String(data.length);
    elements.stats.uppercase.textContent = String(data.uppercase_count);
    elements.stats.lowercase.textContent = String(data.lowercase_count);
    elements.stats.digits.textContent = String(data.digit_count);
    elements.stats.specials.textContent = String(data.special_count);
    elements.stats.entropy.textContent = String(Math.round(data.entropy_bits));

    setIssues(data.issues, true);
    addHistoryEntry(data, passwordLength);
  }

  function analyzePassword() {
    var value = elements.passwordInput.value;
    if (value.length === 0) {
      resetAnalysisPanel();
      return;
    }
    postJson("/api/analyze", { password: value })
      .then(function (result) {
        if (!result.ok) {
          showStatus("Analysis failed. Please check the input length and try again.");
          return;
        }
        hideStatus();
        renderAnalysis(result.body, value.length);
      })
      .catch(function () {
        showStatus("Backend unreachable. Is the server running?");
      });
  }

  var debouncedAnalyze = debounce(analyzePassword, 150);

  /* ---------- history (memory only) ---------- */

  function addHistoryEntry(data, passwordLength) {
    // Store only non-sensitive metadata. Never store the password itself.
    sessionHistory.unshift({
      time: new Date(),
      strength: data.strength,
      length: data.length,
      entropy: Math.round(data.entropy_bits),
      inputLength: passwordLength
    });
    if (sessionHistory.length > MAX_HISTORY_ENTRIES) {
      sessionHistory.pop();
    }
    renderHistory();
  }

  function renderHistory() {
    elements.historyList.innerHTML = "";
    if (sessionHistory.length === 0) {
      var empty = document.createElement("li");
      empty.className = "history-empty";
      empty.id = "history-empty";
      empty.textContent = "No analyses yet.";
      elements.historyList.appendChild(empty);
      return;
    }
    sessionHistory.forEach(function (entry) {
      var meta = STRENGTH_META[entry.strength] || STRENGTH_META.very_weak;
      var li = document.createElement("li");

      var chip = document.createElement("span");
      chip.className = "strength-chip";
      chip.textContent = meta.label;
      chip.style.background = meta.color;

      var details = document.createElement("span");
      details.textContent = entry.length + " chars / " + entry.entropy + " bits";

      var time = document.createElement("span");
      time.className = "history-time";
      time.textContent = entry.time.toLocaleTimeString();

      li.appendChild(chip);
      li.appendChild(details);
      li.appendChild(time);
      elements.historyList.appendChild(li);
    });
  }

  /* ---------- generator ---------- */

  function readGeneratorOptions() {
    return {
      length: parseInt(elements.genLength.value, 10),
      use_lowercase: elements.genLowercase.checked,
      use_uppercase: elements.genUppercase.checked,
      use_numbers: elements.genNumbers.checked,
      use_specials: elements.genSpecials.checked
    };
  }

  function generatePassword() {
    elements.genError.hidden = true;
    elements.genError.textContent = "";
    var options = readGeneratorOptions();

    var enabled = ["use_lowercase", "use_uppercase", "use_numbers", "use_specials"]
      .some(function (key) { return options[key]; });

    if (!enabled) {
      elements.genResultBox.hidden = true;
      elements.genError.hidden = false;
      elements.genError.textContent = "Select at least one character set.";
      return;
    }

    postJson("/api/generate", options)
      .then(function (result) {
        if (!result.ok) {
          elements.genResultBox.hidden = true;
          elements.genError.hidden = false;
          elements.genError.textContent =
            (result.body && result.body.detail &&
              typeof result.body.detail === "string")
              ? result.body.detail
              : "Could not generate a password with these options.";
          return;
        }
        elements.generatedPassword.textContent = result.body.password;
        elements.genResultBox.hidden = false;
      })
      .catch(function () {
        elements.genResultBox.hidden = true;
        elements.genError.hidden = false;
        elements.genError.textContent = "Backend unreachable. Is the server running?";
      });
  }

  function copyGenerated() {
    var text = elements.generatedPassword.textContent;
    if (!text) {
      return;
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).catch(function () {
        fallbackCopy(text);
      });
    } else {
      fallbackCopy(text);
    }
  }

  function fallbackCopy(text) {
    var temp = document.createElement("textarea");
    temp.value = text;
    temp.setAttribute("readonly", "");
    temp.style.position = "fixed";
    temp.style.opacity = "0";
    document.body.appendChild(temp);
    temp.select();
    try {
      document.execCommand("copy");
    } catch (err) {
      /* clipboard unavailable - user can select the text manually */
    }
    document.body.removeChild(temp);
  }

  /* ---------- wiring ---------- */

  elements.passwordInput.addEventListener("input", debouncedAnalyze);

  elements.toggleVisibility.addEventListener("click", function () {
    var isHidden = elements.passwordInput.type === "password";
    elements.passwordInput.type = isHidden ? "text" : "password";
    elements.eyeOpen.hidden = isHidden;
    elements.eyeClosed.hidden = !isHidden;
    elements.toggleVisibility.setAttribute(
      "aria-label",
      isHidden ? "Hide password" : "Show password"
    );
    elements.passwordInput.focus();
  });

  elements.clearBtn.addEventListener("click", function () {
    elements.passwordInput.value = "";
    elements.passwordInput.type = "password";
    elements.eyeOpen.hidden = false;
    elements.eyeClosed.hidden = true;
    resetAnalysisPanel();
    elements.passwordInput.focus();
  });

  elements.clearHistoryBtn.addEventListener("click", function () {
    sessionHistory = [];
    renderHistory();
  });

  elements.genLength.addEventListener("input", function () {
    elements.genLengthOut.textContent = elements.genLength.value;
  });

  elements.generateBtn.addEventListener("click", generatePassword);
  elements.copyBtn.addEventListener("click", copyGenerated);

  renderHistory();
})();
