/* The shared cockpit engine for every "<Employee> at Work" mockup.
   A persona file sets window.P (who, rules, steps); H holds the building blocks steps use. */
(function () {
  "use strict";
  function esc(s) {
    return String(s)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }
  function safeClass(k, allowed) {
    return allowed.indexOf(k) >= 0 ? k : "";
  }

  var H = {
    esc: esc,
    ALL: ["Active", "Before its end date", "Within budget", "In scope", "Tool allowed"],
    // A window from a work tool: bar text (HTML allowed), small source label, body HTML.
    win: function (bar, src, body) {
      return '<div class="win"><div class="win-bar">' + bar + (src ? '<span class="src">' + esc(src) + '</span>' : '') + '</div><div class="win-body">' + body + '</div></div>';
    },
    // Label/value table inside a window.
    kv: function (title, src, rows) {
      return '<div class="win"><div class="win-bar"><b>' + esc(title) + '</b><span class="src">' + esc(src) + '</span></div><div class="tablewrap"><table class="t"><tbody>' +
        rows.map(function (r) { return '<tr><th>' + esc(r[0]) + '</th><td>' + r[1] + '</td></tr>'; }).join("") + '</tbody></table></div></div>';
    },
    // Column table inside a window. Cells are HTML.
    table: function (title, src, heads, rows, numCols) {
      numCols = numCols || [];
      return '<div class="win"><div class="win-bar"><b>' + esc(title) + '</b><span class="src">' + esc(src) + '</span></div><div class="tablewrap"><table class="t"><thead><tr>' +
        heads.map(function (h) { return '<th>' + esc(h) + '</th>'; }).join("") + '</tr></thead><tbody>' +
        rows.map(function (r) { return '<tr>' + r.map(function (c, i) { return '<td' + (numCols.indexOf(i) >= 0 ? ' class="num"' : '') + '>' + c + '</td>'; }).join("") + '</tr>'; }).join("") +
        '</tbody></table></div></div>';
    },
    note: function (who, body) { return '<div class="note"><header><b>' + esc(who) + '</b></header><div>' + body + '</div></div>'; },
    planted: function (text, from) { return '<div class="planted">' + text + '<small>' + esc(from) + '</small></div>'; },
    term: function (s) { return '<div class="term">' + s + '</div>'; },
    diff: function (lines) {
      var out = '<div class="diff">', inPre = false;
      lines.forEach(function (l) {
        if (l[0] === "f") {
          if (inPre) out += "</pre>";
          out += '<div class="f">' + esc(l[1]) + '</div><pre>';
          inPre = true;
        } else {
          var cls = safeClass(l[0], ["add", "del"]);
          out += '<span' + (cls ? ' class="' + cls + '"' : '') + '>' + esc(l[1]) + '</span>';
        }
      });
      return out + (inPre ? "</pre>" : "") + '</div>';
    },
    // An owner-only approval card. The engine wires its buttons and updates the row via DOM.
    card: function (title, body, fine) {
      return '<div class="card"><h3>' + esc(title) + '</h3>' + body + (fine ? '<p class="fine">' + fine + '</p>' : '') +
        '<div class="row" data-approval-row="1"><button class="btn allow" type="button" data-decide="allow">__ALLOW__</button><button class="btn" type="button" data-decide="deny">__DENY__</button></div></div>';
    },
    refused: function (title, paras) { return '<div class="refused"><h3>' + esc(title) + '</h3>' + paras.map(function (p) { return '<p>' + p + '</p>'; }).join("") + '</div>'; },
    hold: function (title, paras) { return '<div class="hold"><h3>' + esc(title) + '</h3>' + paras.map(function (p) { return '<p>' + p + '</p>'; }).join("") + '</div>'; },
    fix: function (problem, cause, did, kind) {
      return '<div class="fixbox"><p><span class="lbl bad">Problem</span><br>' + problem + '</p><p><span class="lbl">Cause</span><br>' + cause + '</p><p><span class="lbl ' + (kind === "ask" ? "ask" : "ok") + '">' + (kind === "ask" ? "Asked a person" : "Fixed") + '</span><br>' + did + '</p></div>';
    },
    summary: function (items) { return '<div class="summary">' + items.map(function (x) { return '<div><b>' + esc(x[0]) + '</b><span>' + esc(x[1]) + '</span></div>'; }).join("") + '</div>'; },
    redact: function (n) { return '<span class="redact" aria-label="hidden">' + "█".repeat(n || 6) + '</span>'; },
    tag: function (t, k) {
      var cls = safeClass(k || "", ["ok", "warn", "bad"]);
      return '<span class="tag' + (cls ? " " + cls : "") + '">' + esc(t) + '</span>';
    }
  };
  window.H = H;

  function start() {
    var P = window.P, steps = P.steps;
    var cur = 0, timer = null, decisions = {}, suspended = false;
    var $ = function (id) { return document.getElementById(id); };
    var NEW = P.newParts || [];

    // Static parts: header, hire record, rules.
    document.title = P.name + " at Work";
    $("h1").innerHTML = esc(P.name) + ", " + esc(P.role) + ' <span class="example">Example data</span>';
    $("intro").textContent = P.intro;
    $("avatar").textContent = P.name.charAt(0);
    $("name").textContent = P.name;
    $("role").textContent = P.role + " · Atlas employee";
    $("facts").innerHTML = P.facts.map(function (f) { return '<dt>' + esc(f[0]) + '</dt><dd>' + f[1] + '</dd>'; }).join("");
    $("rulesLabel").textContent = "What " + P.name + " may do";
    var mark = { y: "✓", n: "✕", a: "?", h: "→" };
    $("rules").innerHTML = P.rules.map(function (r) {
      var rk = safeClass(r[0], ["y", "n", "a", "h"]) || "y";
      return '<li><span class="' + rk + '">' + mark[rk] + '</span><span>' + r[1] + '</span></li>';
    }).join("");
    $("tlTitle").textContent = P.taskTitle;
    $("foot").innerHTML = P.foot;

    function gate() {
      for (var i = 0; i < steps.length; i++) if (steps[i].wait && decisions[i] !== "allow") return i;
      return steps.length;
    }
    function chipHtml(c) {
      var ck = safeClass(c.k || "", ["bad", "ask", "hand", "info"]);
      var pre = ck === "bad" ? "✕ " : ck === "ask" ? "? " : ck === "hand" ? "→ " : ck === "info" ? "" : "✓ ";
      return '<span class="chip' + (ck ? " " + ck : "") + '">' + pre + esc(c.t) + '</span>';
    }
    function checks(s) { return (s.checks || []).map(function (c) { return typeof c === "string" ? { t: c, k: "" } : c; }); }

    function render() {
      var tl = $("timeline");
      tl.innerHTML = "";
      steps.forEach(function (s, i) {
        if (s.phase) { var h = document.createElement("li"); h.className = "phase"; h.textContent = s.phase; tl.appendChild(h); }
        var li = document.createElement("li");
        var waiting = s.wait && decisions[i] === undefined && i === cur;
        var cls = i < cur ? "done" : i === cur ? "cur" : "future";
        if (i <= cur && s.kind === "blocked") cls += " blocked";
        if (i <= cur && s.kind === "handed") cls += " handed";
        if (waiting) cls += " waiting";
        li.className = cls;
        li.tabIndex = 0;
        if (i === cur) li.setAttribute("aria-current", "step");
        var m = String(i + 1);
        if (i < cur || (i === cur && !waiting)) m = s.kind === "blocked" ? "✕" : s.kind === "handed" ? "→" : "✓";
        if (i === cur && s.wait && decisions[i] === "deny") m = "✕";
        if (waiting) m = "…";
        li.innerHTML = '<span class="dot">' + esc(m) + '</span><div><div class="tl-title">' + esc(s.title) + '</div><div class="tl-sub">' + esc(s.t + " · " + s.sub) + '</div>' +
          (i <= cur ? '<div class="checks">' + checks(s).map(chipHtml).join("") + '</div>' : "") + '</div>';
        li.addEventListener("click", function () { stop(); go(i); });
        li.addEventListener("keydown", function (e) { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); stop(); go(i); } });
        tl.appendChild(li);
      });

      var s = steps[cur];
      var body;
      if (suspended) {
        body = '<h2>' + esc(P.name) + ' is suspended</h2><p class="why">Everything ' + esc(P.name) + ' was doing stopped at once, and its waiting requests were withdrawn. Its folder, history and audit log are kept. Only you can resume it, from your account, with a signed reason.</p>' +
          H.refused("Suspended by you", ["No actions, messages or model calls until you resume."]);
      } else if (s.wait && decisions[cur] === "deny") {
        body = '<h2>' + esc(s.denyHead || "You said no") + '</h2><p class="why">' + esc(s.denyWhy || "Nothing was sent.") + '</p>' +
          H.refused("Not done", [esc(s.denyText || 'The task paused as "stopped by you".')]) +
          '<div style="margin-top:12px"><button class="btn" type="button" data-reconsider="1">Change my answer</button></div>';
      } else {
        var allowLabel = esc(s.allow || "Allow");
        var denyLabel = esc(s.deny || "Don't allow");
        body = '<h2>' + esc(s.head) + '</h2><p class="why">' + esc(s.why) + '</p>' +
          s.html.replace(/__ALLOW__/g, function () { return allowLabel; }).replace(/__DENY__/g, function () { return denyLabel; });
      }
      if (s.uses && !suspended) {
        body += '<div class="uses"><span class="label">Atlas components used</span>' + s.uses.map(function (u) {
          var isNew = NEW.indexOf(u) >= 0;
          return '<span class="part' + (isNew ? " new" : "") + '"' + (isNew ? ' title="Added by this role"' : '') + '>' + esc(u) + '</span>';
        }).join("") + '</div>';
      }
      var stage = $("stage");
      stage.innerHTML = '<div class="stage-body">' + body + '</div>';

      // Robust DOM update for an already-allowed approval card (no regex HTML surgery).
      if (!suspended && s.wait && decisions[cur] === "allow") {
        var row = stage.querySelector("[data-approval-row]");
        if (row) {
          var p = document.createElement("p");
          p.className = "fine";
          var b = document.createElement("b");
          b.textContent = s.allowed || "Allowed.";
          p.appendChild(b);
          row.parentNode.replaceChild(p, row);
        }
      }

      Array.prototype.forEach.call(stage.querySelectorAll("[data-decide]"), function (b) {
        b.addEventListener("click", function () {
          decisions[cur] = b.getAttribute("data-decide");
          if (decisions[cur] === "allow") { go(cur + 1); } else { stop(); render(); }
        });
      });
      Array.prototype.forEach.call(stage.querySelectorAll("[data-reconsider]"), function (b) {
        b.addEventListener("click", function () {
          delete decisions[cur];
          render();
        });
      });

      var spent = steps.slice(0, cur + 1).reduce(function (a, x) { return a + (x.cost || 0); }, 0);
      $("taskBar").style.width = Math.min(100, spent / P.taskCap * 100) + "%";
      $("taskText").textContent = "$" + spent.toFixed(2) + " of $" + P.taskCap + " · " + (s.n || 0) + " of " + P.taskSteps + " steps";
      var month = P.monthSpent + spent;
      $("budgetBar").style.width = Math.min(100, month / P.monthCap * 100) + "%";
      $("budgetText").textContent = "$" + month.toFixed(2) + " of $" + P.monthCap;
      $("budgetPct").textContent = Math.round(month / P.monthCap * 100) + "%";
      $("clock").textContent = s.t;

      var g = gate();
      var atGate = cur === g;
      $("back").disabled = cur === 0;
      $("next").disabled = cur === steps.length - 1 || atGate || suspended;
      $("play").disabled = cur === steps.length - 1 || atGate || suspended;
      $("play").textContent = timer ? "Pause" : "Play";
      var st = $("state");
      var waitingNow = s.wait && decisions[cur] === undefined;
      st.className = "state " + (suspended ? "off" : waitingNow ? "wait" : "on");
      $("stateText").textContent = suspended ? "Suspended" : waitingNow ? "Waiting for " + (s.waitFor || "you") : (s.wait && decisions[cur] === "deny" ? "Stopped by you" : "Active");
      $("suspend").textContent = (suspended ? "Resume " : "Suspend ") + P.name;
    }
    function go(i) {
      if (suspended) return;
      cur = Math.max(0, Math.min(steps.length - 1, Math.min(i, gate())));
      render();
    }
    function tick() {
      clearTimeout(timer);
      timer = setTimeout(function () {
        if (cur >= steps.length - 1 || cur === gate()) { stop(); render(); return; }
        go(cur + 1);
        tick();
      }, 2400);
      render();
    }
    function stop() { clearTimeout(timer); timer = null; }
    $("play").addEventListener("click", function () { if (timer) { stop(); render(); } else tick(); });
    $("next").addEventListener("click", function () { stop(); go(cur + 1); });
    $("back").addEventListener("click", function () { stop(); go(cur - 1); });
    $("reset").addEventListener("click", function () { stop(); decisions = {}; suspended = false; cur = 0; render(); });
    $("suspend").addEventListener("click", function () { stop(); suspended = !suspended; render(); });
    render();
  }
  window.Cockpit = { start: start };
})();
