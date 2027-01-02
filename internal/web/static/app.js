// What a tab remembers (popups, selections) is for the user it was signed in
// as: it goes when somebody else signs in there.
(function () {
  "use strict";
  var dlg = document.getElementById("session"), KEY = "openkca.user";
  if (!dlg) { return; }
  try {
    var user = dlg.getAttribute("data-user"), last = sessionStorage.getItem(KEY);
    if (last !== null && last !== user) { sessionStorage.clear(); }
    sessionStorage.setItem(KEY, user);
  } catch (e) { /* storage unavailable */ }
})();

// The session (dialog#session). The page knows how long it lasts and warns
// before it ends; a user who is typing keeps it going. Once it ended, or was
// locked, the page is covered and the user signs in again over it: a form
// waits for that and is then sent. Forms ask first whether the session is
// still there. The tabs of a browser tell each other what happened. This
// comes first in this file, so that it sees a submit before the others do.
(function () {
  "use strict";
  var channel = typeof BroadcastChannel === "function" ? new BroadcastChannel("okca-session") : null;
  function tell(what) { if (channel) { channel.postMessage(what); } }
  var dlg = document.getElementById("session");
  if (!dlg || typeof dlg.showModal !== "function" || !window.fetch) {
    // The sign-in page: other tabs find out that they are signed out.
    if (document.querySelector("section.login")) { tell("changed"); }
    return;
  }
  var db = dlg.getAttribute("data-db") || "", query = db ? "?db=" + encodeURIComponent(db) : "";
  var csrf = dlg.getAttribute("data-csrf");
  var warn = Number(dlg.getAttribute("data-warn")) * 1000;
  var end = 0, limit = "", timer = 0, tick = 0;
  var contact = 0;     // when the server last said that the session is there
  var typed = 0;       // when the user last did something on this page
  var state = "live";  // live, warned, ended
  var dismissed = false; // the warning before the maximum duration was closed
  var pending = null;  // the form to send after signing in again
  var asking = null;

  function part(name) { return dlg.querySelector("[data-session-step=" + name + "]"); }
  function text(name) { return dlg.getAttribute("data-" + name) || ""; }
  function error(msg) {
    var box = dlg.querySelector("[data-session-error]");
    box.textContent = msg || "";
    box.hidden = !msg;
  }
  function show(step, title, words) {
    ["warn", "login", "db"].forEach(function (s) { if (part(s)) { part(s).hidden = s !== step; } });
    dlg.querySelector("[data-session-leave]").hidden = step === "warn";
    document.getElementById("session-h").textContent = title;
    document.getElementById("session-text").textContent = words;
    dlg.classList.toggle("ended", step !== "warn");
    if (!dlg.open) { dlg.showModal(); }
  }
  function hide() {
    error("");
    if (dlg.open) { dlg.close(); }
    dlg.classList.remove("ended");
  }

  // A new login has a new token: every form and script of this page gets it.
  function setCSRF(token) {
    if (!token || token === csrf) { return; }
    csrf = token;
    document.querySelectorAll("input[name=csrf]").forEach(function (i) { i.value = token; });
    document.querySelectorAll("[data-csrf]").forEach(function (e) { e.setAttribute("data-csrf", token); });
    document.body.setAttribute("hx-headers", JSON.stringify({ "X-CSRF-Token": token }));
  }

  function plan(left) {
    end = Date.now() + left * 1000;
    clearTimeout(timer);
    timer = setTimeout(due, Math.min(Math.max(end - warn - Date.now(), 0), 0x7fffffff));
  }

  // apply takes the server's answer; it returns whether the session is there.
  function apply(st, why) {
    if (!st.signed_in) { ended("login", why); return false; }
    // Somebody else signed in, here or in another tab: this page is not
    // theirs to see.
    if (st.user !== text("user")) { window.location.replace("/"); return false; }
    setCSRF(st.csrf);
    if (db && !st.db_open) { ended("db"); return false; }
    contact = Date.now();
    limit = st.limit;
    warn = st.warn * 1000;
    if (st.left * 1000 > warn + 1000) { dismissed = false; }
    if (state === "ended") { resume(st); return true; }
    if (state === "warned" && st.left * 1000 > warn + 1000) { stopWarning(); }
    if (state === "live") { plan(st.left); } else { end = Date.now() + st.left * 1000; }
    return true;
  }
  function call(url, options) {
    options = options || {};
    options.credentials = "same-origin";
    options.cache = "no-store";
    options.headers = Object.assign({ "Accept": "application/json" }, options.headers);
    return fetch(url, options).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (res.ok) { return data; }
        var err = new Error(data.error || "");
        err.status = res.status;
        throw err;
      });
    });
  }
  // ask learns how the session is doing, without making it last longer.
  function ask(why) {
    if (!asking) {
      asking = call("/session" + query).then(function (st) { asking = null; return apply(st, why); },
        function (err) { asking = null; throw err; });
    }
    return asking;
  }
  function extend() {
    return call("/session/extend" + query, { method: "POST", headers: { "X-CSRF-Token": csrf } })
      .then(function (st) {
        tell("extended");
        apply(st);
        if (state === "warned") { startWarning(); } // the maximum duration is near
      });
  }

  // due: the time to warn has come, unless another tab used the session.
  function due() {
    ask().then(function (there) {
      if (!there || state !== "live" || end - Date.now() > warn + 1000) { return; }
      clearTimeout(timer);
      if (limit !== "max" && Date.now() - typed < Math.min(5 * 60000, warn * 2)) {
        extend().catch(startWarning);
        return;
      }
      if (!(limit === "max" && dismissed)) { startWarning(); return; }
      timer = setTimeout(finished, Math.max(end - Date.now(), 0) + 1000);
    }, function () { timer = setTimeout(due, 15000); }); // no connection
  }
  function startWarning() {
    state = "warned";
    var stay = dlg.querySelector("[data-session-stay]"), close = dlg.querySelector("[data-session-dismiss]");
    stay.hidden = limit === "max";
    close.hidden = limit !== "max";
    function count() {
      var s = Math.max(Math.round((end - Date.now()) / 1000), 0);
      document.getElementById("session-text").textContent =
        text("t-" + limit).replace("{time}", Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0"));
      if (s === 0) { clearInterval(tick); finished(); }
    }
    show("warn", text("h-warn"), "");
    (stay.hidden ? close : stay).focus();
    clearInterval(tick);
    tick = setInterval(count, 1000);
    count();
  }
  function stopWarning() {
    clearInterval(tick);
    state = "live";
    hide();
  }
  function finished() {
    // A second later than the server, whose clock decides.
    setTimeout(function () {
      ask().then(function (there) { if (there && state === "live") { plan((end - Date.now()) / 1000); } },
        function () { ended("login"); });
    }, 1000);
  }

  // ended covers the page and asks for what is missing: the login, then the
  // page's database.
  function ended(step, why) {
    clearTimeout(timer);
    clearInterval(tick);
    if (state === "ended" && part(step) && !part(step).hidden) { return; }
    state = "ended";
    error("");
    if (step === "db") {
      show("db", text("h-open"), text("t-open"));
    } else if (why === "locked") {
      show("login", text("h-locked"), text("t-locked"));
    } else {
      show("login", text("h-login"), text("t-login"));
    }
    var field = part(step).querySelector("input[type=password]");
    if (!field) { return; } // a database without a password
    field.value = "";
    field.focus();
  }
  function resume(st) {
    state = "live";
    dismissed = false;
    hide();
    plan(st.left);
    tell("changed");
    var p = pending;
    pending = null;
    if (p && p.form.isConnected) { send(p); }
  }

  function busy(step, on) { part(step).querySelectorAll("button").forEach(function (b) { b.disabled = on; }); }
  // attempt runs a sign-in or an unlocking and then looks what is still
  // missing.
  function attempt(step, run) {
    error("");
    busy(step, true);
    run().then(function () { return ask(); }).then(function () { busy(step, false); }, function (err) {
      busy(step, false);
      if (step === "db" && err && err.status === 401) { ask().catch(function () {}); return; }
      if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) { error(text("t-cancelled")); return; }
      error(err && err.name === "Error" && err.message ? err.message : text("t-failed"));
      var field = part(step).querySelector("input[type=password]");
      if (field) { field.select(); }
    });
  }
  function form(step, url) {
    var f = part(step);
    if (!f) { return; }
    f.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (!f.elements.password) { return; }
      var body = new URLSearchParams({ password: f.elements.password.value });
      if (f.elements.username) { body.set("username", f.elements.username.value); }
      attempt(step, function () { return call(url, { method: "POST", headers: { "X-CSRF-Token": csrf }, body: body }); });
    });
  }
  form("login", "/login");
  form("db", "/db/" + encodeURIComponent(db) + "/login");
  document.addEventListener("DOMContentLoaded", function () {
    if (!window.okcaWebAuthn) { return; }
    var key = dlg.querySelector("[data-session-passkey]"), dbkey = dlg.querySelector("[data-session-dbkey]");
    if (key) {
      key.hidden = false;
      key.addEventListener("click", function () { attempt("login", window.okcaWebAuthn.signIn); });
    }
    var seckey = dlg.querySelector("[data-session-key]");
    if (seckey) {
      seckey.hidden = false;
      seckey.addEventListener("click", function () {
        var name = document.getElementById("session-user");
        if (name.reportValidity()) { attempt("login", function () { return window.okcaWebAuthn.signInWithKey(name.value); }); }
      });
    }
    if (dbkey) {
      dbkey.hidden = false;
      dbkey.addEventListener("click", function () { attempt("db", function () { return window.okcaWebAuthn.openDB(db, csrf); }); });
    }
  });
  dlg.querySelector("[data-session-stay]").addEventListener("click", function () {
    extend().catch(function () { error(text("t-failed")); });
  });
  dlg.querySelector("[data-session-dismiss]").addEventListener("click", function () { dlg.close(); });
  // Escape closes the warning (and counts as staying), never the sign-in.
  dlg.addEventListener("cancel", function (ev) {
    ev.preventDefault();
    if (state === "warned") { if (limit === "max") { dlg.close(); } else { extend().catch(function () {}); } }
  });
  dlg.addEventListener("close", function () {
    if (state === "ended") { dlg.showModal(); return; }
    if (state === "warned") { // the maximum duration: it was read
      clearInterval(tick);
      state = "live";
      dismissed = true;
      timer = setTimeout(finished, Math.max(end - Date.now(), 0));
    }
  });

  // Lock now.
  document.addEventListener("submit", function (ev) {
    var f = ev.target;
    if (!f.matches || !f.matches("form[data-session-lock]")) { return; }
    ev.preventDefault();
    ev.stopImmediatePropagation();
    var menu = f.closest("details");
    if (menu) { menu.removeAttribute("open"); }
    call("/session/lock", { method: "POST", headers: { "X-CSRF-Token": csrf } })
      .catch(function () {}) // ended already, or no connection: ask says
      .then(function () { tell("locked"); return ask("locked"); })
      .catch(function () { window.location.assign("/login"); });
  }, true);

  // A form that changes something: is the session still there? If not, it
  // waits until the user signed in again.
  function send(p) {
    p.form.setAttribute("data-session-ok", "");
    if (p.form.requestSubmit) {
      p.form.requestSubmit(p.submitter && p.submitter.form === p.form ? p.submitter : undefined);
    } else {
      p.form.submit();
    }
    p.form.removeAttribute("data-session-ok"); // when the browser's checks stopped it
  }
  document.addEventListener("submit", function (ev) {
    var f = ev.target, btn = ev.submitter;
    if (!f.matches || dlg.contains(f)) { return; }
    if (f.hasAttribute("data-session-ok")) { f.removeAttribute("data-session-ok"); return; }
    var method = (btn && btn.getAttribute("formmethod")) || f.getAttribute("method") || "get";
    var script = f.matches("[data-webauthn]"); // sent by a script
    if (method.toLowerCase() !== "post" && !script) { return; }
    if (state !== "ended" && Date.now() - contact < 20000) { return; }
    ev.preventDefault();
    ev.stopImmediatePropagation();
    var p = { form: f, submitter: btn };
    pending = p;
    ask().then(function (there) {
      if (there && pending === p) { pending = null; send(p); }
    }, function () { pending = null; send(p); }); // the browser shows what is wrong
  }, true);
  // The same for a part of the page that htmx loads: it says so with 401.
  document.addEventListener("htmx:beforeOnLoad", function (ev) {
    if (ev.detail.xhr && ev.detail.xhr.status === 401) {
      ev.preventDefault();
      ask().catch(function () {});
    }
  });

  ["keydown", "pointerdown", "input"].forEach(function (type) {
    document.addEventListener(type, function () { typed = Date.now(); }, { capture: true, passive: true });
  });
  // Timers stand still while a laptop sleeps, and a page may come back from
  // the browser's memory.
  function look() {
    if (document.visibilityState === "visible" && state !== "ended" && Date.now() > end - warn) { due(); }
  }
  document.addEventListener("visibilitychange", look);
  window.addEventListener("focus", look);
  window.addEventListener("pageshow", function (ev) { if (ev.persisted) { ask().catch(function () {}); } });
  if (channel) {
    channel.addEventListener("message", function (ev) {
      ask(ev.data === "locked" ? "locked" : "").catch(function () {});
    });
  }

  contact = Date.now();
  limit = dlg.getAttribute("data-limit");
  plan(Number(dlg.getAttribute("data-left")));
  tell("changed");
})();

// Column chooser: remembers hidden columns per list in this browser only.
(function () {
  "use strict";
  function storeKey(table) { return "openkca.hidden." + table; }
  function load(table) {
    try { return JSON.parse(localStorage.getItem(storeKey(table)) || "[]"); } catch (e) { return []; }
  }
  function save(table, cols) {
    try { localStorage.setItem(storeKey(table), JSON.stringify(cols)); } catch (e) { /* storage unavailable */ }
  }
  function apply(menu) {
    var tableId = menu.getAttribute("data-table");
    var table = document.getElementById(tableId);
    if (!table) { return; }
    var hidden = load(tableId);
    menu.querySelectorAll("input[data-col]").forEach(function (box) {
      var col = box.getAttribute("data-col");
      var isHidden = hidden.indexOf(col) >= 0;
      box.checked = !isHidden;
      table.classList.toggle("hide-" + col, isHidden);
      box.addEventListener("change", function () {
        var now = load(tableId).filter(function (c) { return c !== col; });
        if (!box.checked) { now.push(col); }
        save(tableId, now);
        table.classList.toggle("hide-" + col, !box.checked);
      });
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll(".colmenu[data-table]").forEach(apply);
  });
})();

// Certificate tree and long lists. Issued certificates stay folded under
// their issuer until its arrow is clicked. One path of issuers is open at a
// time, from the top level down: opening one closes the one beside it. The
// path is remembered per list for this browser session only.
//
// A row with data-more stands for rows not sent yet, and there is at most
// one per level. Only the one of the innermost open issuer that has any is
// shown; the rows come in its place when it scrolls near, or its link is
// clicked. So an open issuer goes on with what it issued, and once that is
// complete or closed, the level above it does.
(function () {
  "use strict";
  var NEAR = 600; // pixels below the window at which rows are fetched
  var active = null; // the row with data-more that is shown

  function storeKey() { return "openkca.expanded." + location.pathname; }
  function load() {
    try { return JSON.parse(sessionStorage.getItem(storeKey()) || "[]"); } catch (e) { return []; }
  }
  function save(path) {
    try { sessionStorage.setItem(storeKey(), JSON.stringify(path)); } catch (e) { /* storage unavailable */ }
  }
  function rowOf(id) { return document.querySelector('#rows tr[data-id="' + id + '"]'); }

  // What is remembered may be out of date: an issuer counts as open only
  // below the one before it. Rows come parents first, so one pass settles
  // every level.
  function sync() {
    var path = load();
    var present = {}, open = {}, more = {};
    var depth = 0; // how much of the path is open
    document.querySelectorAll("#rows tr[data-id], #rows tr[data-more]").forEach(function (row) {
      var id = row.getAttribute("data-id");
      var parent = row.getAttribute("data-parent");
      if (!parent || !present[parent]) { parent = ""; }
      var visible = !parent || open[parent] === true;
      if (!id) {
        if (visible) { more[parent] = row; }
        row.hidden = true;
        return;
      }
      present[id] = true;
      if (visible && path[depth] === id && (path[depth - 1] || "") === parent && row.querySelector("button[data-toggle-children]")) {
        open[id] = true;
        depth++;
      }
      if (row.hidden === visible) { row.hidden = !visible; }
    });
    document.querySelectorAll("#rows button[data-toggle-children]").forEach(function (btn) {
      var is = open[btn.closest("tr").getAttribute("data-id")] ? "true" : "false";
      if (btn.getAttribute("aria-expanded") !== is) { btn.setAttribute("aria-expanded", is); }
    });
    document.querySelectorAll("#rows tr[hidden] input[name=id]:checked").forEach(function (box) { box.checked = false; });

    var last = path[depth - 1] || "";
    var row = null;
    for (var i = depth - 1; i >= -1 && !row; i--) { row = more[i < 0 ? "" : path[i]] || null; }
    var fresh = !!row && row.getAttribute("data-more") === "first";
    // The rest of the path is not in the list, unless it is still to come.
    // The plain view and a search have no path.
    if (depth < path.length && !fresh && document.querySelector("#rows .twisty")) { save(path.slice(0, depth)); }
    if (!document.getElementById("rows")) { row = document.querySelector("tr[data-more]"); }
    if (row) { row.hidden = false; }
    watch(row);
    if (fresh) { loadMore(row, false); }
    bar(last, more[last]);
  }

  var near = "IntersectionObserver" in window ? new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (e.isIntersecting && e.target === active && !e.target.hasAttribute("data-failed")) { loadMore(e.target, false); }
    });
  }, { rootMargin: "0px 0px " + NEAR + "px 0px" }) : null;
  function watch(row) {
    if (row === active) { return; }
    if (near && active) { near.unobserve(active); }
    active = row;
    if (near && row) { near.observe(row); }
  }

  // clicked: by its link. Otherwise a failure only leaves the link.
  function loadMore(row, clicked) {
    var link = row.querySelector("a[data-load-more]");
    if (!link || row.hasAttribute("aria-busy")) { return; }
    row.setAttribute("aria-busy", "true");
    row.setAttribute("data-more", "next"); // not again on its own if this fails
    fetch(link.href, { credentials: "same-origin", headers: { "HX-Request": "true" } })
      .then(function (res) {
        // Not rows: the session ended, and the link leads to the login.
        if (!res.ok || res.redirected) {
          if (clicked) { window.location.assign(link.href); }
          throw new Error("no rows");
        }
        return res.text();
      })
      .then(function (html) {
        var body = row.parentNode;
        if (!body) { return; } // the list was replaced meanwhile
        var t = document.createElement("template");
        t.innerHTML = html;
        var first = t.content.querySelector("tr a[href]");
        var focus = clicked || row.contains(document.activeElement);
        row.replaceWith(t.content);
        body.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true, detail: { target: body, elt: body } }));
        if (focus && first) { first.focus({ preventScroll: true }); }
      })
      .catch(function () { // the link can be tried again
        row.setAttribute("data-failed", "");
        row.removeAttribute("aria-busy");
      });
  }
  document.addEventListener("click", function (ev) {
    var link = ev.target.closest ? ev.target.closest("a[data-load-more]") : null;
    if (!link || ev.button !== 0 || ev.ctrlKey || ev.metaKey || ev.shiftKey || ev.altKey) { return; }
    ev.preventDefault();
    loadMore(link.closest("tr"), true);
  });

  // toggle opens or closes an issuer. Its row keeps its place in the
  // window, also when rows above it are folded.
  function toggle(row) {
    var btn = row.querySelector("button[data-toggle-children]");
    var path = [], up = row;
    while (up) {
      path.unshift(up.getAttribute("data-id"));
      up = up.hasAttribute("data-parent") ? rowOf(up.getAttribute("data-parent")) : null;
    }
    if (btn.getAttribute("aria-expanded") === "true") { path.pop(); }
    var top = row.getBoundingClientRect().top;
    save(path);
    sync();
    window.scrollBy({ top: row.getBoundingClientRect().top - top, behavior: "instant" });
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest("button[data-toggle-children]") : null;
    var row = btn ? btn.closest("tr[data-id]") : null;
    if (row) { toggle(row); }
  });

  // The bar below the list names the innermost open issuer while its row,
  // and with it the arrow that closes it, is out of sight above.
  var barFor = null; // that row
  var sight = "IntersectionObserver" in window ? new IntersectionObserver(function (entries) {
    var el = document.querySelector("[data-open-issuer]");
    entries.forEach(function (e) {
      if (el && e.target === barFor) { el.hidden = e.isIntersecting || e.boundingClientRect.top > 200; }
    });
  }, { rootMargin: "-60px 0px 0px 0px" }) : null; // under .appbar
  function bar(id, more) {
    var el = document.querySelector("[data-open-issuer]");
    if (!el || !sight) { return; }
    var row = id ? rowOf(id) : null;
    if (row) {
      el.querySelector("[data-open-issuer-show]").textContent = row.querySelector(".tree a").textContent;
      var n = more ? more.querySelector("[data-more-count]") : null;
      el.querySelector("[data-open-issuer-count]").textContent = n ? n.textContent : "";
    } else {
      el.hidden = true;
    }
    if (row === barFor) { return; }
    if (barFor) { sight.unobserve(barFor); }
    barFor = row;
    if (row) { sight.observe(row); }
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest("[data-open-issuer] button") : null;
    var row = barFor;
    if (!btn || !row) { return; }
    if (btn.hasAttribute("data-open-issuer-close")) { toggle(row); }
    row.scrollIntoView({ block: "center" });
    row.querySelector("button[data-toggle-children]").focus({ preventScroll: true });
  });

  document.addEventListener("DOMContentLoaded", sync);
  document.addEventListener("htmx:afterSwap", sync);
})();

// Export selected: a button with data-needs-selection stays disabled until
// a row of its form is checked. Without JavaScript it is always enabled.
// A header checkbox with data-select-all="<form>" checks every shown row of
// that form; data-selection-count="<form>" shows how many are checked.
(function () {
  "use strict";
  function rowBoxes(form) {
    return Array.prototype.filter.call(
      document.querySelectorAll('input[type=checkbox][name=id][form="' + form + '"]'),
      function (box) { return !box.closest("tr[hidden]"); });
  }
  function sync() {
    document.querySelectorAll("input[data-select-all]").forEach(function (all) {
      var boxes = rowBoxes(all.getAttribute("data-select-all"));
      var n = boxes.filter(function (b) { return b.checked; }).length;
      all.checked = boxes.length > 0 && n === boxes.length;
      all.indeterminate = n > 0 && n < boxes.length;
      all.disabled = boxes.length === 0;
    });
    document.querySelectorAll("[data-selection-count]").forEach(function (el) {
      var form = el.getAttribute("data-selection-count");
      el.textContent = String(document.querySelectorAll('input[type=checkbox][form="' + form + '"]:checked').length);
    });
    document.querySelectorAll("button[data-needs-selection]").forEach(function (btn) {
      var form = btn.getAttribute("form");
      var any = form && document.querySelector('input[type=checkbox][form="' + form + '"]:checked');
      btn.disabled = !any;
      if (any) { btn.removeAttribute("title"); } else if (btn.dataset.titleNone) { btn.title = btn.dataset.titleNone; }
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("button[data-needs-selection]").forEach(function (btn) {
      btn.dataset.titleNone = btn.title;
    });
    sync();
  });
  document.addEventListener("change", function (ev) {
    var all = ev.target;
    if (all.matches && all.matches("input[data-select-all]")) {
      rowBoxes(all.getAttribute("data-select-all")).forEach(function (b) { b.checked = all.checked; });
    }
    sync();
  });
  // After the tree folds rows, which unchecks them. A select-all box is
  // left to its change event: syncing first would undo the click.
  document.addEventListener("click", function (ev) {
    if (ev.target.matches && ev.target.matches("input[data-select-all]")) { return; }
    sync();
  });
  document.addEventListener("htmx:afterSwap", sync);
})();

// A one-time link: its token is in the address's fragment, which the browser
// does not send. It is posted, and taken out of the address and the history.
(function () {
  "use strict";
  function take() {
    var form = document.querySelector("form[data-welcome]"), token = window.location.hash.slice(1);
    if (window.location.pathname !== "/welcome" || !token) { return; }
    window.history.replaceState(null, "", "/welcome");
    if (!form) { return; }
    form.elements.token.value = token;
    form.submit();
  }
  document.addEventListener("DOMContentLoaded", take);
  window.addEventListener("hashchange", take);
})();

// Copy buttons: data-copy names the element whose text is copied.
(function () {
  "use strict";
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest("button[data-copy]") : null;
    if (!btn) { return; }
    var src = document.getElementById(btn.getAttribute("data-copy"));
    if (!src) { return; }
    var text = src.value !== undefined ? src.value : src.textContent;
    var done = function () {
      var label = btn.textContent;
      btn.textContent = btn.getAttribute("data-copied") || label;
      setTimeout(function () { btn.textContent = label; }, 1500);
    };
    // Plain HTTP has no clipboard API: copy the selection instead.
    var fallback = function () {
      if (src.select) {
        src.focus();
        src.select();
      } else {
        window.getSelection().selectAllChildren(src);
      }
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      if (ok) { btn.focus(); done(); }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fallback);
    } else {
      fallback();
    }
  });
})();

// Key picker filter: shows the key types whose label contains the text.
(function () {
  "use strict";
  function setup(picker) {
    var input = picker.querySelector("input[data-keyfilter]");
    if (!input) { return; }
    input.closest("label").hidden = false;
    var fams = picker.querySelectorAll("details.keyfam");
    var wasOpen = [];
    fams.forEach(function (d, i) { wasOpen[i] = d.open; });
    input.addEventListener("input", function () {
      var q = input.value.trim().toLowerCase();
      fams.forEach(function (d, i) {
        var any = false;
        d.querySelectorAll(".keychip").forEach(function (chip) {
          var hit = q === "" || chip.textContent.toLowerCase().indexOf(q) >= 0;
          chip.hidden = !hit;
          any = any || hit;
        });
        d.hidden = !any;
        d.open = q === "" ? wasOpen[i] : any;
      });
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("[data-keypick]").forEach(setup);
  });
  document.addEventListener("htmx:afterSwap", function (ev) {
    ev.target.querySelectorAll("[data-keypick]").forEach(setup);
  });
})();

// Security keys and passkeys (WebAuthn): logging in, re-confirming and
// adding one. Buttons and forms carry data-webauthn="login|confirm|register|server"
// with data-csrf and data-db, the database, or data-base, the address of what
// they are for: a database's or the profile's. The server answers with JSON.
(function () {
  "use strict";
  if (!window.PublicKeyCredential || !navigator.credentials) { return; }

  function toBuf(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) { s += "="; }
    var bin = atob(s), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { out[i] = bin.charCodeAt(i); }
    return out.buffer;
  }
  function toB64(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function prfIn(prf) {
    if (!prf) { return prf; }
    var out = {};
    if (prf.eval) { out.eval = { first: toBuf(prf.eval.first) }; }
    if (prf.evalByCredential) {
      out.evalByCredential = {};
      Object.keys(prf.evalByCredential).forEach(function (k) {
        out.evalByCredential[k] = { first: toBuf(prf.evalByCredential[k].first) };
      });
    }
    return out;
  }
  // fromJSON decodes options with the browser's own WebAuthn Level 3
  // helper (parseCreationOptionsFromJSON, parseRequestOptionsFromJSON),
  // null if it has none or it fails; the code below then does it by hand.
  function fromJSON(name, pk) {
    var PKC = window.PublicKeyCredential;
    if (typeof PKC[name] !== "function") { return null; }
    try { return PKC[name](pk); } catch (e) { return null; }
  }
  // options adds the mediation and the PRF inputs: the PRF salts are always
  // decoded here, so that they reach the authenticator alike in every
  // browser.
  function options(o, pk, prf) {
    if (prf) {
      pk.extensions = pk.extensions || {};
      pk.extensions.prf = prfIn(prf);
    }
    var out = { publicKey: pk };
    if (o.mediation) { out.mediation = o.mediation; }
    return out;
  }
  function creationOptions(o) {
    var pk = o.publicKey, prf = pk.extensions && pk.extensions.prf;
    var parsed = fromJSON("parseCreationOptionsFromJSON", pk);
    if (!parsed) {
      parsed = pk;
      pk.challenge = toBuf(pk.challenge);
      pk.user.id = toBuf(pk.user.id);
      (pk.excludeCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
    }
    return options(o, parsed, prf);
  }
  function requestOptions(o) {
    var pk = o.publicKey, prf = pk.extensions && pk.extensions.prf;
    var parsed = fromJSON("parseRequestOptionsFromJSON", pk);
    if (!parsed) {
      parsed = pk;
      pk.challenge = toBuf(pk.challenge);
      (pk.allowCredentials || []).forEach(function (c) { c.id = toBuf(c.id); });
    }
    return options(o, parsed, prf);
  }
  function extOut(cred) {
    var ext = cred.getClientExtensionResults ? cred.getClientExtensionResults() : {};
    var out = {};
    if (ext.prf) {
      out.prf = {};
      if (ext.prf.enabled !== undefined) { out.prf.enabled = ext.prf.enabled; }
      if (ext.prf.results && ext.prf.results.first) { out.prf.results = { first: toB64(ext.prf.results.first) }; }
    }
    return out;
  }
  // credJSON encodes a new credential or an assertion with the browser's
  // toJSON (WebAuthn Level 3), or by hand; the extension results always by
  // hand (PRF results are bytes).
  function credJSON(c, byHand) {
    var out = null;
    if (typeof c.toJSON === "function") {
      try { out = c.toJSON(); } catch (e) { out = null; }
    }
    if (!out || !out.response) { out = byHand(c); }
    out.clientExtensionResults = extOut(c);
    return out;
  }
  function attestationJSON(c) {
    return credJSON(c, function (c) {
      var r = c.response;
      return {
        id: c.id, rawId: toB64(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
        response: {
          clientDataJSON: toB64(r.clientDataJSON), attestationObject: toB64(r.attestationObject),
          transports: r.getTransports ? r.getTransports() : []
        }
      };
    });
  }
  function assertionJSON(c) {
    return credJSON(c, function (c) {
      var r = c.response;
      return {
        id: c.id, rawId: toB64(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
        response: {
          clientDataJSON: toB64(r.clientDataJSON), authenticatorData: toB64(r.authenticatorData),
          signature: toB64(r.signature), userHandle: r.userHandle ? toB64(r.userHandle) : undefined
        }
      };
    });
  }
  // signal passes what the server said to the Signal API (WebAuthn Level
  // 3), so that the password manager forgets passkeys removed here. It
  // never fails, and gives up after a second.
  function signal(name, data) {
    var PKC = window.PublicKeyCredential;
    if (!data || typeof PKC[name] !== "function") { return Promise.resolve(); }
    var p;
    try { p = Promise.resolve(PKC[name](data)); } catch (e) { return Promise.resolve(); }
    return Promise.race([p.catch(function () {}), new Promise(function (ok) { setTimeout(ok, 1000); })]);
  }
  // post sends a request; a failure throws an Error with the server's
  // message, its status and its whole answer (data).
  function post(url, csrf, body, json, abort) {
    var headers = {};
    if (csrf) { headers["X-CSRF-Token"] = csrf; }
    if (json) { headers["Content-Type"] = "application/json"; }
    return fetch(url, { method: "POST", headers: headers, body: body, credentials: "same-origin", signal: abort })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          if (!res.ok) {
            var err = new Error(data.error || "");
            err.status = res.status;
            err.data = data;
            throw err;
          }
          return data;
        });
      });
  }
  function errorBox(el) {
    var scope = el.closest("li, section, .card, dialog") || document;
    return scope.querySelector("[data-webauthn-error]");
  }
  function showError(el, err) {
    var box = errorBox(el);
    if (!box) { return; }
    var msg;
    if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
      msg = box.getAttribute("data-cancelled");
    } else if (err && err.name === "Error" && err.message) {
      msg = err.message; // the server's message
    } else {
      msg = box.getAttribute("data-failed");
    }
    box.textContent = msg;
    box.hidden = false;
  }
  function clearError(el) {
    var box = errorBox(el);
    if (box) { box.hidden = true; box.textContent = ""; }
  }
  function busy(el, on) {
    if (el.tagName === "BUTTON") {
      el.disabled = on;
      return;
    }
    el.querySelectorAll("button").forEach(function (b) { b.disabled = on; });
    var st = el.querySelector("[data-webauthn-status]");
    if (st) { st.hidden = !on; }
  }

  // The page to go on with after signing in or opening a database.
  function nextQuery(btn) {
    var next = btn.getAttribute("data-next");
    return next ? "?next=" + encodeURIComponent(next) : "";
  }

  function baseOf(el) {
    return el.getAttribute("data-base") || "/db/" + encodeURIComponent(el.getAttribute("data-db"));
  }

  // Login and re-confirmation: one assertion with the keys of the database
  // or account.
  function assert(btn, purpose) {
    var csrf = btn.getAttribute("data-csrf");
    var base = baseOf(btn) + "/webauthn/" + purpose + "/";
    stopUpgrade();
    clearError(btn);
    busy(btn, true);
    var finish = "finish" + nextQuery(btn), fields = null;
    if (btn.tagName === "FORM") {
      fields = new URLSearchParams(new FormData(btn));
    } else if (btn.hasAttribute("data-approve")) {
      fields = new URLSearchParams({ approve: btn.getAttribute("data-approve") });
    }
    post(base + "begin", csrf, fields, false)
      .then(function (opts) { return navigator.credentials.get(requestOptions(opts)); })
      .then(function (cred) { return post(base + finish, csrf, JSON.stringify(assertionJSON(cred)), true); })
      .then(function (data) {
        // In the authentication dialog the pending change goes on instead.
        if (btn.hasAttribute("data-reauth-key")) {
          busy(btn, false);
          document.dispatchEvent(new CustomEvent("okca:reauthed", { detail: data.approval }));
          return;
        }
        window.location.assign(data.redirect);
      })
      .catch(function (err) { busy(btn, false); showError(btn, err); });
  }

  // Registration: create, then (if the key did not evaluate the PRF while
  // creating) one assertion for the new credential.
  function register(form) {
    var csrf = form.getAttribute("data-csrf"), base = baseOf(form) + "/webauthn/register/";
    var fields = new URLSearchParams(new FormData(form));
    stopUpgrade();
    clearError(form);
    busy(form, true);
    post(base + "begin", csrf, fields, false)
      .then(function (opts) { return navigator.credentials.create(creationOptions(opts)); })
      .then(function (cred) { return post(base + "finish", csrf, JSON.stringify(attestationJSON(cred)), true); })
      .then(function (data) {
        if (!data.assert) { return data; }
        return navigator.credentials.get(requestOptions(data.assert)).then(function (cred) {
          return post(base + "prf", csrf, JSON.stringify(assertionJSON(cred)), true);
        });
      })
      .then(function (data) { window.location.assign(data.redirect); })
      .catch(function (err) {
        if (base.indexOf("/profile/") === 0) { reportBrowserFailure(base + "abort", csrf, err); }
        busy(form, false);
        showError(form, err);
      });
  }

  // A failure inside the browser (navigator.credentials) never reaches the
  // server otherwise: report its name and message for the server log.
  function reportBrowserFailure(url, csrf, err) {
    if (typeof console !== "undefined") { console.warn("passkey:", err); }
    if (!(err instanceof DOMException)) { return; } // the server's own answer
    post(url, csrf, JSON.stringify({ name: err.name || "", message: err.message || "" }), true)
      .catch(function () {});
  }

  // A passkey login the server refused: tell the password manager when the
  // passkey is not registered any more.
  function refused(err) {
    if (err && err.data && err.data.unknown) { signal("signalUnknownCredential", err.data.unknown); }
  }
  function loggedIn(data) {
    signal("signalAllAcceptedCredentials", data.signal).then(function () { window.location.assign(data.redirect); });
  }

  // Server login with a passkey from the login field's autofill list
  // (conditional mediation): the request waits until the user picks one.
  // It is aborted when the button is used, and started again before the
  // server forgets it. Its own AbortError is no failure and is not
  // reported: /login/passkey/abort could end the button's ceremony.
  var autofill = { on: false, ctl: null, timer: 0 };
  function stopAutofill() {
    clearTimeout(autofill.timer);
    var ctl = autofill.ctl;
    autofill.ctl = null;
    if (ctl) { ctl.abort(); }
  }
  function startAutofill(btn) {
    if (!autofill.on || typeof AbortController === "undefined") { return; }
    stopAutofill();
    var ctl = new AbortController();
    autofill.ctl = ctl;
    autofill.timer = setTimeout(function () { startAutofill(btn); }, 9 * 60 * 1000);
    post("/login/passkey/begin?mediation=conditional", "", null, false, ctl.signal)
      .then(function (opts) {
        var o = requestOptions(opts);
        o.mediation = "conditional";
        o.signal = ctl.signal;
        return navigator.credentials.get(o);
      })
      .then(function (cred) {
        if (autofill.ctl !== ctl) { throw new DOMException("replaced", "AbortError"); }
        clearTimeout(autofill.timer);
        clearError(btn);
        busy(btn, true);
        return post("/login/passkey/finish" + nextQuery(btn), "", JSON.stringify(assertionJSON(cred)), true);
      })
      .then(loggedIn)
      .catch(function (err) {
        if (autofill.ctl !== ctl || (err && err.name === "AbortError")) { return; }
        autofill.ctl = null;
        clearTimeout(autofill.timer);
        busy(btn, false);
        refused(err);
        if (err instanceof DOMException) {
          reportBrowserFailure("/login/passkey/abort", "", err);
          return;
        }
        showError(btn, err);
        // Refused by the server: offer the list again, unless rate limited.
        if (err.status !== 429) { startAutofill(btn); }
      });
  }
  function setupAutofill(btn) {
    var PKC = window.PublicKeyCredential;
    if (typeof PKC.isConditionalMediationAvailable !== "function") { return; }
    PKC.isConditionalMediationAvailable().then(function (ok) {
      if (!ok) { return; }
      autofill.on = true;
      startAutofill(btn);
    }).catch(function () {});
  }

  // Server login with a passkey: a discoverable assertion, no session yet.
  function passkeyLogin(btn) {
    stopAutofill();
    clearError(btn);
    busy(btn, true);
    post("/login/passkey/begin", "", null, false)
      .then(function (opts) { return navigator.credentials.get(requestOptions(opts)); })
      .then(function (cred) { return post("/login/passkey/finish" + nextQuery(btn), "", JSON.stringify(assertionJSON(cred)), true); })
      .then(loggedIn)
      .catch(function (err) {
        reportBrowserFailure("/login/passkey/abort", "", err);
        refused(err);
        busy(btn, false);
        showError(btn, err);
        startAutofill(btn);
      });
  }

  // Server login with a security key, which needs the username: it does not
  // say whose it is.
  function keySignIn(username) {
    return post("/login/key/begin", "", new URLSearchParams({ username: username }), false)
      .then(function (opts) { return navigator.credentials.get(requestOptions(opts)); });
  }
  function keyLogin(btn) {
    var name = document.getElementById("username"), other = document.querySelector("button[data-passkey-login]");
    if (!name.reportValidity()) { return; }
    stopAutofill();
    clearError(btn);
    busy(btn, true);
    keySignIn(name.value)
      .then(function (cred) { return post("/login/key/finish" + nextQuery(btn), "", JSON.stringify(assertionJSON(cred)), true); })
      .then(loggedIn)
      .catch(function (err) {
        busy(btn, false);
        showError(btn, err);
        if (other) { startAutofill(other); }
      });
  }

  // For the dialog over a page whose session ended (below): sign in, or
  // open a database, and stay on the page.
  window.okcaWebAuthn = {
    signIn: function () {
      stopUpgrade();
      return post("/login/passkey/begin", "", null, false)
        .then(function (opts) { return navigator.credentials.get(requestOptions(opts)); })
        .then(function (cred) { return post("/login/passkey/finish", "", JSON.stringify(assertionJSON(cred)), true); })
        .then(function (data) { signal("signalAllAcceptedCredentials", data.signal); })
        .catch(function (err) {
          reportBrowserFailure("/login/passkey/abort", "", err);
          refused(err);
          throw err;
        });
    },
    signInWithKey: function (username) {
      stopUpgrade();
      return keySignIn(username)
        .then(function (cred) { return post("/login/key/finish", "", JSON.stringify(assertionJSON(cred)), true); });
    },
    openDB: function (db, csrf) {
      stopUpgrade();
      var base = "/db/" + encodeURIComponent(db) + "/webauthn/login/";
      return post(base + "begin", csrf, null, false)
        .then(function (opts) { return navigator.credentials.get(requestOptions(opts)); })
        .then(function (cred) { return post(base + "finish", csrf, JSON.stringify(assertionJSON(cred)), true); });
    }
  };

  // Right after a login with the password, the password manager
  // may add a passkey for the server login on its own (conditional
  // create), if the browser can. Nothing is shown when it does not. A
  // browser takes one request at a time: whatever the user starts
  // meanwhile ends this one first (stopUpgrade).
  var upgrading = null;
  function stopUpgrade() {
    if (upgrading) { upgrading.abort(); upgrading = null; }
  }
  function upgrade(body) {
    var PKC = window.PublicKeyCredential, csrf = body.getAttribute("data-csrf");
    if (typeof PKC.getClientCapabilities !== "function" || typeof AbortController === "undefined") { return; }
    var ctl = new AbortController();
    upgrading = ctl;
    PKC.getClientCapabilities()
      .then(function (caps) {
        if (!caps || !caps.conditionalCreate) { return null; }
        return post("/passkeys/upgrade/begin", csrf, null, false, ctl.signal)
          .then(function (opts) {
            var o = creationOptions(opts);
            o.mediation = "conditional";
            o.signal = ctl.signal;
            return navigator.credentials.create(o);
          })
          .then(function (cred) { return post("/passkeys/upgrade/finish", csrf, JSON.stringify(attestationJSON(cred)), true); });
      })
      .then(function (data) {
        if (data && data.added && typeof console !== "undefined") { console.info("passkey: added for the server login"); }
      })
      .catch(function (err) {
        if (typeof console !== "undefined") { console.info("passkey: not added automatically:", err); }
      });
  }

  // The Profile and Methods pages list every passkey they accept; the
  // password manager drops the others.
  function signalAccepted(root) {
    var els = Array.prototype.slice.call(root.querySelectorAll("[data-passkey-signal]"));
    if (root.matches && root.matches("[data-passkey-signal]")) { els.push(root); }
    els.forEach(function (el) {
      try { signal("signalAllAcceptedCredentials", JSON.parse(el.getAttribute("data-passkey-signal"))); } catch (e) {}
    });
    // The username the passkeys of the server login are shown with.
    root.querySelectorAll("[data-passkey-user]").forEach(function (el) {
      try { signal("signalCurrentUserDetails", JSON.parse(el.getAttribute("data-passkey-user"))); } catch (e) {}
    });
  }

  function setup(root) {
    root.querySelectorAll("button[data-passkey-login]").forEach(function (btn) {
      btn.hidden = false;
      var section = btn.closest("[data-passkey-section]");
      if (section) { section.hidden = false; }
      btn.addEventListener("click", function () { passkeyLogin(btn); });
      setupAutofill(btn);
    });
    root.querySelectorAll("button[data-key-login]").forEach(function (btn) {
      btn.hidden = false;
      btn.closest("[data-passkey-section]").hidden = false;
      btn.addEventListener("click", function () { keyLogin(btn); });
    });
    signalAccepted(root);
    root.querySelectorAll("button[data-webauthn]").forEach(function (btn) {
      btn.hidden = false;
      btn.addEventListener("click", function () { assert(btn, btn.getAttribute("data-webauthn")); });
    });
    root.querySelectorAll("form[data-webauthn=register]").forEach(function (form) {
      form.addEventListener("submit", function (ev) { ev.preventDefault(); register(form); });
    });
    // A server passkey for the database: one assertion, like a login.
    root.querySelectorAll("form[data-webauthn=server]").forEach(function (form) {
      form.addEventListener("submit", function (ev) { ev.preventDefault(); assert(form, "server"); });
    });
  }
  document.addEventListener("DOMContentLoaded", function () {
    setup(document);
    if (document.body.hasAttribute("data-passkey-upgrade")) { upgrade(document.body); }
  });
  document.addEventListener("htmx:afterSwap", function (ev) { signalAccepted(ev.target); });
})();

// Registration form without WebAuthn support in this browser.
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    if (window.PublicKeyCredential && navigator.credentials) { return; }
    document.querySelectorAll("form[data-webauthn=register], form[data-webauthn=server]").forEach(function (form) {
      form.querySelectorAll("button:not([data-close-dialog])").forEach(function (b) { b.disabled = true; });
      var note = form.querySelector("[data-webauthn-unsupported]");
      if (note) { note.hidden = false; }
    });
  });
})();

// Backup code: download as a text file, print.
(function () {
  "use strict";
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest ? ev.target.closest("button[data-download], button[data-print]") : null;
    if (!t) { return; }
    // The desktop app's window can neither print nor download by itself.
    var csrf = document.body.getAttribute("data-desktop");
    if (t.hasAttribute("data-print")) {
      if (!csrf) { window.print(); return; }
      fetch("/desktop/print", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf } }).catch(function () {});
      return;
    }
    var src = document.getElementById(t.getAttribute("data-download"));
    if (!src) { return; }
    if (csrf) {
      fetch("/desktop/save", { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf },
        body: new URLSearchParams({ name: t.getAttribute("data-filename") || "backup-code.txt", text: src.textContent + "\n" }) })
        .catch(function () {});
      return;
    }
    var url = URL.createObjectURL(new Blob([src.textContent + "\n"], { type: "text/plain" }));
    var a = document.createElement("a");
    a.href = url;
    a.download = t.getAttribute("data-filename") || "backup-code.txt";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });
})();

// The desktop app's window shows nothing but OpenKCA: a file dropped next to
// a field for files would otherwise take the page's place.
(function () {
  "use strict";
  ["dragover", "drop"].forEach(function (type) {
    window.addEventListener(type, function (ev) {
      if (document.body.hasAttribute("data-desktop") && !ev.defaultPrevented) {
        ev.preventDefault();
        if (type === "dragover") { ev.dataTransfer.dropEffect = "none"; }
      }
    });
  });
})();

// Plain HTTP note on the login page: the server renders it hidden when it
// sees plain HTTP, but it cannot always tell that a TLS proxy (Cloudflare,
// nginx, ...) encrypts the connection; the browser can. The note shows only
// when the page really came over http://.
(function () {
  "use strict";
  document.addEventListener("DOMContentLoaded", function () {
    if (location.protocol === "https:") { return; }
    document.querySelectorAll("[data-insecure-note]").forEach(function (el) { el.hidden = false; });
  });
})();

// A switch with data-hides hides the element of that id while it is on.
(function () {
  "use strict";
  document.addEventListener("change", function (e) {
    var id = e.target.dataset && e.target.dataset.hides, el = id && document.getElementById(id);
    if (el) { el.hidden = e.target.checked; }
  });
})();

// Theme switch (System / Light / Dark): stores the choice; theme.js applies
// it before the first paint and follows the system setting.
(function () {
  "use strict";
  var root = document.documentElement;
  function sync() {
    var pref = root.getAttribute("data-theme-pref") || "system";
    document.querySelectorAll("[data-theme-set]").forEach(function (b) {
      b.setAttribute("aria-checked", b.getAttribute("data-theme-set") === pref ? "true" : "false");
    });
  }
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest("[data-theme-set]") : null;
    if (!b) { return; }
    var pref = b.getAttribute("data-theme-set");
    var stored = true;
    try {
      if (pref === "system") { localStorage.removeItem("openkca-theme"); } else { localStorage.setItem("openkca-theme", pref); }
    } catch (e) { stored = false; }
    if (stored && window.openkcaApplyTheme) {
      window.openkcaApplyTheme();
    } else { // storage unavailable: this page only
      root.setAttribute("data-theme-pref", pref);
      if (pref !== "system") { root.setAttribute("data-theme", pref); }
    }
    sync();
  });
  document.addEventListener("DOMContentLoaded", sync);
})();

// Small screens: narrow ones, and low ones such as a phone held sideways.
// style.css lays the page out by the same condition: keep them in step.
window.okcaSmall = window.matchMedia("(max-width: 900px), (max-height: 540px)");

// Sidebar: the collapse button narrows it to icons (remembered); on small
// screens the menu button slides it in over the page, which is then locked:
// it does not scroll (html.sidebar-open) and takes no input (inert).
(function () {
  "use strict";
  var root = document.documentElement;
  function syncCollapse() {
    var collapsed = root.classList.contains("sidebar-collapsed");
    document.querySelectorAll("[data-sidebar-collapse]").forEach(function (b) {
      var label = b.getAttribute(collapsed ? "data-label-expand" : "data-label-collapse") || "";
      b.setAttribute("aria-expanded", collapsed ? "false" : "true");
      b.setAttribute("aria-label", label);
      b.title = label;
    });
  }
  function setOpen(open) {
    if (open === root.classList.contains("sidebar-open")) { return; }
    var bar = document.getElementById("sidebar"), had = bar.contains(document.activeElement);
    root.classList.toggle("sidebar-open", open);
    document.querySelectorAll(".main-col, .skip-link").forEach(function (el) { el.inert = open; });
    document.querySelectorAll("[data-sidebar-open]").forEach(function (b) {
      b.setAttribute("aria-expanded", open ? "true" : "false");
      if (!open && had) { b.focus({ preventScroll: true }); }
    });
    if (open) { bar.querySelector(".sidebar-close").focus({ preventScroll: true }); }
  }
  window.okcaCloseSidebar = function () { setOpen(false); };
  window.okcaSmall.addEventListener("change", function () { setOpen(false); });
  document.addEventListener("click", function (ev) {
    var t = ev.target.closest ? ev.target : null;
    if (!t) { return; }
    if (t.closest("[data-sidebar-collapse]")) {
      var collapsed = root.classList.toggle("sidebar-collapsed");
      try { localStorage.setItem("openkca-sidebar", collapsed ? "collapsed" : "open"); } catch (e) { /* not stored */ }
      syncCollapse();
    } else if (t.closest("[data-sidebar-open]")) {
      setOpen(!root.classList.contains("sidebar-open"));
    } else if (t.closest("[data-sidebar-close]") || (root.classList.contains("sidebar-open") && t.closest(".sidebar nav a"))) {
      setOpen(false);
    }
  });
  document.addEventListener("keydown", function (ev) {
    // A menu or dialog above the sidebar takes the key first.
    if (ev.key === "Escape" && !document.querySelector("dialog:modal")) { setOpen(false); }
  });
  document.addEventListener("DOMContentLoaded", syncCollapse);
})();

// Menus: their panel is a dialog.menu-panel, in a details.menu or the target
// of a popover button. On larger screens it drops down at the button, and a
// click outside or Escape closes it. On small screens it opens as a modal
// overlay with a title and a close button: it lies above everything, the page
// behind it neither scrolls nor takes input, and only its entries scroll. A
// popover's panel gets the event okca:menuopen then, as it fires no toggle.
(function () {
  "use strict";
  var OVERLAY = "dialog.menu-panel:modal";
  function overlay(panel) {
    if (panel.open) { return; }
    panel.style.left = panel.style.top = ""; // where it dropped down before
    panel.showModal();
    var body = panel.querySelector(".menu-body");
    if (body) { body.scrollTop = 0; }
  }
  function close(menu, focus) {
    var panel = menu.querySelector("dialog.menu-panel");
    if (panel && panel.open) { panel.close(); }
    menu.open = false;
    var s = focus && menu.querySelector("summary");
    if (s) { s.focus(); }
  }
  function closeOverlays() {
    document.querySelectorAll(OVERLAY).forEach(function (p) { p.close(); });
  }
  window.okcaCloseMenus = function () {
    closeOverlays();
    document.querySelectorAll("details.menu[open]").forEach(function (d) { close(d, false); });
    document.querySelectorAll("dialog.menu-panel:popover-open").forEach(function (p) { p.hidePopover(); });
  };
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest) { return; }
    document.querySelectorAll("details.menu[open]").forEach(function (d) {
      if (!d.contains(t)) { close(d, false); }
    });
    // The close button, or the backdrop (outside the panel's content).
    if (t.closest("[data-menu-close]") || t.matches(OVERLAY)) { t.closest("dialog").close(); return; }
    // An entry that acts closes its overlay, a switch does not. Later: the
    // entry's own action comes first.
    var item = t.closest("a.menu-item, button.menu-item"), from = item && item.closest(OVERLAY);
    if (from) { setTimeout(function () { if (from.open) { from.close(); } }, 0); return; }
    if (!window.okcaSmall.matches || ev.defaultPrevented) { return; }
    var sum = t.closest("details.menu > summary"), btn = t.closest("[popovertarget]");
    var panel = sum ? sum.parentNode.querySelector("dialog.menu-panel") :
      btn && !btn.disabled ? document.getElementById(btn.getAttribute("popovertarget")) : null;
    if (!panel || !panel.matches("dialog.menu-panel")) { return; }
    ev.preventDefault();
    if (sum) { sum.parentNode.open = true; }
    overlay(panel);
    if (btn) { panel.dispatchEvent(new CustomEvent("okca:menuopen", { bubbles: true })); }
  });
  // Closed in any way (the button, Escape, a phone's back gesture).
  document.addEventListener("close", function (ev) {
    var menu = ev.target.matches && ev.target.matches("dialog.menu-panel") ? ev.target.closest("details.menu") : null;
    if (menu) { menu.open = false; }
  }, true);
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape" || document.querySelector("dialog:modal")) { return; }
    document.querySelectorAll("details.menu[open]").forEach(function (d) { close(d, true); });
  });
  window.okcaSmall.addEventListener("change", window.okcaCloseMenus);
  // Back to a page the browser kept: without the menu that led away.
  window.addEventListener("pageshow", function (ev) { if (ev.persisted) { closeOverlays(); } });
})();

// Text boxes in dialogs grow with their text, so that the dialog has one
// scroll area: by CSS (field-sizing) or, where that is missing, here.
(function () {
  "use strict";
  var css = window.CSS && CSS.supports && CSS.supports("field-sizing", "content");
  window.okcaFitText = function (el) {
    if (css) { return; }
    el.style.height = "auto";
    if (el.scrollHeight) { el.style.height = el.scrollHeight + 2 + "px"; }
  };
  document.addEventListener("input", function (ev) {
    if (ev.target.matches && ev.target.matches("dialog textarea")) { window.okcaFitText(ev.target); }
  });
})();

// Opening a database: a sidebar entry with data-open-dialog shows that
// database's password dialog. The server renders the dialog of ?db= open
// (data-autoopen), so it works without JavaScript; here it becomes modal.
(function () {
  "use strict";
  function show(dlg) {
    if (!dlg || typeof dlg.showModal !== "function") { return false; }
    // A dialog rendered open is shown again as modal; removing the attribute
    // (unlike close()) fires no close event.
    if (dlg.open) { dlg.removeAttribute("open"); }
    dlg.showModal();
    var first = dlg.querySelector(".dialog-box:not([hidden]) .dialog-content input[type=radio]:checked") ||
      dlg.querySelector(".dialog-box:not([hidden]) .dialog-content input:not([type=hidden]):not([type=radio]), .dialog-box:not([hidden]) .dialog-content textarea");
    if (first) { first.focus(); }
    return true;
  }
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest ? ev.target.closest("a[data-open-dialog], button[data-confirm-dialog], a.nav-disabled, tr[data-open-dialog]") : null;
    if (a && a.tagName === "TR" && ev.target.closest("a, button, input, select, label, summary, [popover]")) { return; }
    if (!a) {
      // A click on the backdrop (outside the box) closes the dialog.
      if (ev.target.tagName === "DIALOG" && ev.target.classList.contains("dialog") && !ev.target.hasAttribute("data-keep")) { ev.target.close(); }
      return;
    }
    if (a.classList.contains("nav-disabled")) { ev.preventDefault(); return; }
    // A submit button with data-confirm-dialog asks in that dialog first;
    // without JavaScript the server shows the same dialog.
    var dlg = document.getElementById(a.getAttribute("data-open-dialog") || a.getAttribute("data-confirm-dialog"));
    if (!dlg) { return; }
    // The menu and the sidebar it was opened from go first, so that the
    // focus they give back does not leave the dialog.
    window.okcaCloseMenus();
    window.okcaCloseSidebar();
    if (show(dlg)) {
      ev.preventDefault();
      // A folded part of the dialog to open with it, such as a password change.
      var part = document.getElementById(a.getAttribute("data-open-section"));
      if (part) {
        part.open = true;
        var field = part.querySelector("input:not([type=hidden])");
        if (field) { field.focus(); }
      }
    }
  });
  // A clickable table row opens its dialog with Enter or Space too.
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Enter" && ev.key !== " ") { return; }
    var tr = ev.target;
    if (!tr.matches || !tr.matches("tr[data-open-dialog]")) { return; }
    if (show(document.getElementById(tr.getAttribute("data-open-dialog")))) { ev.preventDefault(); }
  });
  document.addEventListener("DOMContentLoaded", function () {
    // The authentication dialog opens over the dialog it asks for.
    document.querySelectorAll("dialog[data-autoopen]").forEach(function (dlg) {
      if (dlg.id !== "reauth") { show(dlg); }
    });
    var re = document.querySelector("dialog#reauth[data-autoopen]");
    if (re) { show(re); }
  });
  window.okcaShowDialog = show;
  // An item dialog opened by ?dialog= drops the parameter when it closes,
  // so that a reload does not open it again.
  document.addEventListener("close", function (ev) {
    var dlg = ev.target;
    if (!dlg || dlg.tagName !== "DIALOG" || !/^(dlg|dbdlg|opt)-/.test(dlg.id || "")) { return; }
    var url = new URL(location.href);
    if (url.searchParams.has("dialog") || url.searchParams.has("edit")) {
      ["dialog", "edit", "error"].forEach(function (k) { url.searchParams.delete(k); });
      history.replaceState(null, "", url.pathname + url.search + url.hash);
      var err = dlg.querySelector(".dialog-content > .error");
      if (err) { err.remove(); }
    }
  }, true);
  // An export download leaves the page as it is: close its dialog.
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    var dlg = form.closest ? form.closest("dialog") : null;
    if (!dlg) { return; }
    if (form.hasAttribute("data-dump-form") && form.checkValidity() &&
        form.elements.password.value === form.elements.password2.value) {
      setTimeout(function () { dlg.close(); form.reset(); }, 300);
      return;
    }
    if (!form.hasAttribute("data-export-form")) { return; }
    if (ev.submitter && ev.submitter.value === "download") {
      setTimeout(function () { dlg.close(); }, 300);
    }
  });
})();

// The export form: the dropdown's option tells what applies to a format,
// its help, the chain switch, the export password and "Show as", whose
// result opens in an overlay (#export-show) above the form.
(function () {
  "use strict";
  function sync(form) {
    var sel = form.querySelector("select[data-export-format]");
    var opt = sel && sel.options[sel.selectedIndex];
    if (!opt) { return; }
    var chain = form.querySelector("[data-export-chain]");
    chain.disabled = !opt.hasAttribute("data-chain");
    if (chain.disabled) { chain.checked = false; }
    form.querySelector("[data-export-help]").textContent = opt.getAttribute(chain.checked ? "data-chain" : "data-help");
    form.querySelector("[data-export-private]").hidden = !opt.hasAttribute("data-private");
    form.querySelector("[data-export-crypt]").hidden = !opt.hasAttribute("data-crypt");
    var pw = form.querySelector("[data-export-password]");
    if (pw) {
      pw.hidden = !opt.hasAttribute("data-crypt");
      pw.querySelectorAll("input").forEach(function (i) { i.disabled = pw.hidden; i.required = !pw.hidden; });
    }
    form.querySelector("[data-export-showas]").disabled = false;
    // binary formats have no plain text
    form.querySelector('[data-showas-panel] [value="show-text"]').disabled = !opt.hasAttribute("data-text");
  }
  function fail(form, text) {
    var err = form.querySelector("[data-export-error]");
    err.textContent = text;
    err.hidden = !text;
    if (text) { err.scrollIntoView({ block: "nearest" }); }
  }
  document.addEventListener("change", function (ev) {
    var form = ev.target.closest ? ev.target.closest("form[data-export-form]") : null;
    if (!form) { return; }
    fail(form, "");
    sync(form);
  });
  function init() { document.querySelectorAll("form[data-export-form]").forEach(sync); }
  document.addEventListener("DOMContentLoaded", init);
  document.addEventListener("htmx:afterSwap", init);
  window.addEventListener("pageshow", init); // the browser may restore the form

  // The menu of "Show as" lies in the top layer, below its button or, when
  // there is no room, above it.
  function place(panel) {
    var btn = document.querySelector('[popovertarget="' + panel.id + '"]');
    if (!btn) { return; }
    var r = btn.getBoundingClientRect(), w = panel.offsetWidth, h = panel.offsetHeight;
    var y = r.bottom + 6;
    if (y + h > window.innerHeight - 8 && r.top - 6 - h >= 8) { y = r.top - 6 - h; }
    panel.style.left = Math.max(8, Math.min(r.left, document.documentElement.clientWidth - w - 8)) + "px";
    panel.style.top = y + "px";
  }
  document.addEventListener("toggle", function (ev) {
    if (ev.newState === "open" && ev.target.matches && ev.target.matches("[data-showas-panel]:popover-open")) { place(ev.target); }
  }, true);
  function hideMenus() {
    document.querySelectorAll("[data-showas-panel]").forEach(function (p) {
      if (p.hidePopover && p.matches(":popover-open")) { p.hidePopover(); }
    });
  }
  window.addEventListener("resize", hideMenus);
  document.addEventListener("scroll", hideMenus, true);

  document.addEventListener("submit", function (ev) {
    var form = ev.target, btn = ev.submitter;
    if (!form.matches || !form.matches("form[data-export-form]")) { return; }
    fail(form, "");
    var dlg = document.getElementById("export-show");
    if (!btn || btn.value.indexOf("show-") !== 0 || !dlg || !window.fetch) { return; }
    ev.preventDefault();
    window.okcaCloseMenus();
    var data = new URLSearchParams(new FormData(form));
    data.set("action", btn.value);
    var open = form.querySelector("[data-export-showas]");
    open.disabled = true;
    // form.action would be the buttons of that name
    fetch(form.getAttribute("action"), { method: "POST", credentials: "same-origin", headers: { "Accept": "application/json" }, body: data })
      .then(function (res) {
        // Not JSON: the session ended and the answer is the login page.
        return res.json().catch(function () { window.location.reload(); return null; });
      })
      .then(function (out) {
        sync(form);
        if (!out) { return; }
        if (out.text === undefined) { fail(form, out.error || ""); return; }
        dlg.querySelector(".dialog-body p").textContent = out.filename;
        var text = dlg.querySelector("textarea");
        text.value = out.text;
        window.okcaShowDialog(dlg);
        window.okcaFitText(text);
        text.scrollTop = dlg.querySelector(".dialog-content").scrollTop = 0;
      })
      .catch(function () { sync(form); });
  });
  // The overlay may have shown a private key: forget it.
  document.addEventListener("close", function (ev) {
    if (ev.target.id !== "export-show") { return; }
    var text = ev.target.querySelector("textarea");
    text.value = text.defaultValue = "";
  }, true);
})();

// Dialogs in steps (data-steps), such as the Create overlay of unlock
// methods: a link with data-step-to shows that step in place (without
// JavaScript it loads the page with the step open); closing the dialog
// clears its forms and returns to the first step.
(function () {
  "use strict";
  function go(dlg, name, focus) {
    var box = null;
    dlg.querySelectorAll(".dialog-box[data-step]").forEach(function (b) {
      var on = b.getAttribute("data-step") === name;
      b.hidden = !on;
      if (on) { box = b; }
    });
    if (!box) { return; }
    var h = box.querySelector("h2[id]");
    if (h) { dlg.setAttribute("aria-labelledby", h.id); }
    if (!focus) { return; }
    var first = box.querySelector(".dialog-content input:not([type=hidden]), .dialog-content a[data-step-to], .dialog-content button");
    if (first) { first.focus(); }
  }
  document.addEventListener("click", function (ev) {
    var a = ev.target.closest ? ev.target.closest("dialog [data-step-to], dialog [data-close-dialog]") : null;
    if (!a) { return; }
    var dlg = a.closest("dialog");
    ev.preventDefault();
    if (a.hasAttribute("data-close-dialog")) { dlg.close(); return; }
    go(dlg, a.getAttribute("data-step-to"), true);
  });
  document.addEventListener("close", function (ev) {
    var dlg = ev.target;
    if (!dlg || !dlg.matches || !dlg.matches("dialog[data-steps]")) { return; }
    dlg.querySelectorAll("form:not([method=dialog])").forEach(function (f) { f.reset(); });
    dlg.querySelectorAll(".dialog-content > p.error").forEach(function (p) {
      if (p.hasAttribute("data-webauthn-error")) { p.hidden = true; p.textContent = ""; } else { p.remove(); }
    });
    var first = dlg.querySelector(".dialog-box[data-step]");
    if (first) { go(dlg, first.getAttribute("data-step"), false); }
  }, true);
})();

// Import: the upload overlay collects files from the file dialog, drag
// and drop and the clipboard into its file field, which htmx sends; pasted
// text goes into the text field. The review counts the items switched on.
(function () {
  "use strict";
  function sizeText(n) {
    if (n < 1024) { return n + " B"; }
    if (n < 1048576) { return (n / 1024).toFixed(1) + " KB"; }
    return (n / 1048576).toFixed(1) + " MB";
  }
  function setup(form) {
    var list = [];
    var input = form.querySelector("[data-dropinput]");
    var zone = form.querySelector("[data-dropzone]");
    var ul = form.querySelector("[data-dropfiles]");
    var check = form.querySelector("[data-import-check]");
    var err = form.querySelector("[data-import-error]");
    var pem = form.elements.pem;
    function update() {
      check.disabled = list.length === 0 && pem.value.trim() === "";
      err.hidden = true;
    }
    function sync() {
      try {
        var dt = new DataTransfer();
        list.forEach(function (f) { dt.items.add(f); });
        input.files = dt.files;
      } catch (e) { /* the browser keeps what the file dialog chose */ }
      ul.textContent = "";
      list.forEach(function (f, i) {
        var li = document.createElement("li");
        var name = document.createElement("span");
        name.className = "fname";
        name.textContent = f.name;
        name.title = f.name;
        var size = document.createElement("span");
        size.className = "fsize";
        size.textContent = sizeText(f.size);
        var rm = document.createElement("button");
        rm.type = "button";
        rm.className = "icon-button";
        rm.textContent = "\u00d7";
        rm.setAttribute("aria-label", ul.getAttribute("data-remove") + ": " + f.name);
        rm.addEventListener("click", function () { list.splice(i, 1); sync(); });
        li.append(name, size, rm);
        ul.appendChild(li);
      });
      ul.hidden = list.length === 0;
      update();
    }
    function add(files) {
      Array.prototype.forEach.call(files, function (f) {
        if (!list.some(function (g) { return g.name === f.name && g.size === f.size && g.lastModified === f.lastModified; })) {
          list.push(f);
        }
      });
      sync();
    }
    function addText(t) {
      form.querySelector("[data-pastebox]").open = true;
      pem.value = pem.value ? pem.value.replace(/\s*$/, "\n") + t : t;
      update();
    }
    input.addEventListener("change", function () { add(Array.prototype.slice.call(input.files)); });
    pem.addEventListener("input", update);
    var depth = 0;
    zone.addEventListener("dragenter", function (ev) { ev.preventDefault(); depth++; zone.classList.add("is-over"); });
    zone.addEventListener("dragover", function (ev) { ev.preventDefault(); ev.dataTransfer.dropEffect = "copy"; });
    zone.addEventListener("dragleave", function () {
      if (--depth <= 0) { depth = 0; zone.classList.remove("is-over"); }
    });
    zone.addEventListener("drop", function (ev) {
      ev.preventDefault();
      depth = 0;
      zone.classList.remove("is-over");
      if (ev.dataTransfer.files && ev.dataTransfer.files.length) { add(ev.dataTransfer.files); return; }
      var t = ev.dataTransfer.getData("text/plain");
      if (t) { addText(t); }
    });
    var dlg = form.closest("dialog");
    // Paste anywhere in the overlay (or, for a form on a page, anywhere
    // on the page): files become chips, text goes into the text field (a
    // text field of its own takes a paste as usual).
    (dlg || document).addEventListener("paste", function (ev) {
      if (!dlg && document.querySelector("dialog[open]")) { return; }
      var cd = ev.clipboardData;
      if (!cd) { return; }
      if (cd.files && cd.files.length) { ev.preventDefault(); add(cd.files); return; }
      var tag = ev.target.tagName, type = ev.target.type;
      if (tag === "TEXTAREA" || (tag === "INPUT" && type !== "file")) { return; }
      var t = cd.getData("text/plain");
      if (!t) { return; }
      ev.preventDefault();
      addText(t);
    });
    form.addEventListener("htmx:beforeRequest", function (ev) {
      var total = list.reduce(function (n, f) { return n + f.size; }, 0) + pem.value.length;
      if (total > Number(form.getAttribute("data-max")) * 1048576) {
        ev.preventDefault();
        err.textContent = form.getAttribute("data-toolarge");
        err.hidden = false;
        return;
      }
      check.disabled = true;
      check.setAttribute("aria-busy", "true");
    });
    function clearForm() {
      list = [];
      form.reset();
      form.querySelector("[data-pastebox]").open = false;
      sync();
    }
    form.addEventListener("htmx:afterRequest", function (ev) {
      check.removeAttribute("aria-busy");
      // A form on a page stays for the next files.
      if (!dlg && ev.detail && ev.detail.successful) { clearForm(); return; }
      // An overlay that only adds to the page (the inspector) closes; its
      // close listener clears it for the next files.
      if (dlg && form.hasAttribute("data-close-on-success") && ev.detail && ev.detail.successful) { dlg.close(); return; }
      update();
    });
    if (dlg) { dlg.addEventListener("close", clearForm); }
    update();
  }
  function count(dlg) {
    var c = dlg.querySelector("[data-import-count]");
    if (!c) { return; }
    var n = dlg.querySelectorAll(".ii-toggle input:checked").length;
    c.textContent = n;
    c.closest("button").disabled = n === 0;
  }
  document.addEventListener("change", function (ev) {
    var dlg = ev.target.closest ? ev.target.closest("dialog[data-import-review]") : null;
    if (dlg) { count(dlg); }
  });
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("form[data-import-form]").forEach(setup);
  });
})();

// View settings menu: the gear is marked while an option in it (such as
// "Hide unusable") narrows the list; only the rows are swapped on change.
(function () {
  document.addEventListener("change", function (e) {
    if (!e.target.matches || !e.target.matches(".listopts input")) { return; }
    var menu = e.target.closest("details.settings");
    if (!menu) { return; }
    var on = menu.querySelector(".listopts input:checked") !== null;
    menu.querySelector("summary").classList.toggle("active", on);
  });
})();

// Rows of name and value ([data-rows]: subject attributes, alternative
// names): as soon as the last row gets a value, an empty row is added
// below it for the next one (the server reads prefix.N.* and drops rows
// without a value). With data-rows-keep-type the new row keeps the type
// of the one above. A select with data-ph-select sets the placeholder of
// the value field from its option's data-ph.
(function () {
  "use strict";
  function placeholder(sel) {
    var opt = sel.options[sel.selectedIndex];
    var val = sel.closest(".subjectrow").querySelector("input");
    if (val) { val.placeholder = (opt && opt.getAttribute("data-ph")) || ""; }
  }
  document.addEventListener("input", function (ev) {
    var input = ev.target;
    if (!input.matches || !input.matches("[data-rows] .subjectrow input")) { return; }
    var row = input.closest(".subjectrow");
    var list = row.parentNode;
    if (row !== list.lastElementChild || input.value === "") { return; }
    var n = list.children.length;
    if (n >= 64) { return; }
    var next = row.cloneNode(true);
    var sel = next.querySelector("select");
    var val = next.querySelector("input");
    [sel, val].forEach(function (el) { el.name = el.name.replace(/\.\d+\./, "." + n + "."); });
    sel.value = list.hasAttribute("data-rows-keep-type") ? row.querySelector("select").value : "";
    val.value = "";
    list.appendChild(next);
    if (sel.hasAttribute("data-ph-select")) { placeholder(sel); }
  });
  document.addEventListener("change", function (ev) {
    var sel = ev.target;
    if (sel.matches && sel.matches("select[data-ph-select]")) { placeholder(sel); }
  });
})();

// Enter in a field of a long form ([data-ignore-enter]) does nothing: the
// browser would press the form's first button, which is the app bar's
// expert switch. Buttons, lists and text areas keep their Enter.
(function () {
  "use strict";
  document.addEventListener("keydown", function (ev) {
    var el = ev.target;
    if (ev.key !== "Enter" || ev.isComposing || !el.matches || !el.matches("input")) { return; }
    if (/^(submit|button|reset|image|file|color)$/.test(el.type)) { return; }
    if (el.form && el.form.hasAttribute("data-ignore-enter")) { ev.preventDefault(); }
  });
})();

// Connector subject rules ([data-rules]): the last row is switched off,
// with a + in front. The + switches it on and adds a new switched-off row
// below it (without JavaScript the + asks the server for one more row).
// Switched-off fields are not sent; rows without an attribute are not
// stored.
(function () {
  "use strict";
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest && ev.target.closest("[data-rules] tr.rule-off .col-add button");
    if (!btn) { return; }
    ev.preventDefault();
    var row = btn.closest("tr");
    var list = row.parentNode;
    var n = list.querySelectorAll("tr").length;
    if (n < 64) {
      var next = row.cloneNode(true);
      next.querySelectorAll("input, select").forEach(function (el) {
        el.name = el.name.replace(/\.\d+$/, "." + n);
        el.value = /^c\.rmode\./.test(el.name) ? "optional" : "";
      });
      list.appendChild(next);
    }
    row.classList.remove("rule-off");
    row.classList.add("rule-on");
    btn.remove();
    row.querySelectorAll("input, select").forEach(function (el) { el.disabled = false; });
    row.querySelector("select, input").focus();
  });
})();

// Basic constraints: the path length counts only for a CA, the critical
// flag only when the extension is defined at all. The path length is empty
// or a whole number from 0; its arrows count up and down, and down from 0
// empties it.
(function () {
  "use strict";
  function buttons(pl) {
    var box = pl.closest(".stepper");
    if (!box) { return; }
    box.querySelectorAll("[data-step]").forEach(function (b) {
      b.disabled = pl.disabled || (b.getAttribute("data-step") === "-1" && pl.value === "");
    });
  }
  function clean(v) {
    v = v.replace(/[^0-9]/g, "").slice(0, 3);
    return v === "" ? "" : String(parseInt(v, 10));
  }
  document.addEventListener("change", function (ev) {
    var sel = ev.target;
    if (!sel.matches || !sel.matches("select[data-bc]")) { return; }
    var box = sel.closest(".inline-fields");
    var pl = box.querySelector("[data-bc-pathlen]"), crit = box.querySelector("[data-bc-critical]");
    if (pl) { pl.disabled = sel.value !== "1"; buttons(pl); }
    if (crit) { crit.disabled = sel.value === "0"; }
  });
  document.addEventListener("input", function (ev) {
    var pl = ev.target;
    if (!pl.matches || !pl.matches("[data-bc-pathlen]")) { return; }
    var v = clean(pl.value);
    if (v !== pl.value) { pl.value = v; }
    buttons(pl);
  });
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest(".stepper [data-step]") : null;
    if (!b || b.disabled) { return; }
    var pl = b.closest(".stepper").querySelector("[data-bc-pathlen]");
    var v = pl.value === "" ? -1 : parseInt(pl.value, 10);
    v = Math.min(999, Math.max(-1, v + parseInt(b.getAttribute("data-step"), 10)));
    pl.value = v < 0 ? "" : String(v);
    pl.dispatchEvent(new Event("change", { bubbles: true }));
    buttons(pl);
  });
  function init() { document.querySelectorAll("[data-bc-pathlen]").forEach(buttons); }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", init); } else { init(); }
  document.addEventListener("htmx:afterSwap", init);
})();

// Folded editor sections ([data-fold]) report whether they are open in
// their hidden fold.* field, so that a reload of the form (the expert
// switch, Apply) keeps them as they are.
(function () {
  "use strict";
  document.addEventListener("toggle", function (ev) {
    var d = ev.target;
    if (!d.matches || !d.matches("details[data-fold]")) { return; }
    var input = d.querySelector('input[name="fold.' + d.getAttribute("data-fold") + '"]');
    if (input) { input.value = d.open ? "1" : "0"; }
  }, true);
})();

// In-place refresh: a submit button with data-inplace (the app bar's
// expert switch, Apply in the editors) sends its form in the background
// and puts the answer's main column, expert switch and popups into the
// page, which so keeps its scroll position and focus. Sections marked
// data-keepopen stay open or folded as they were. An answer for
// another page (a redirect elsewhere, the sign-in page) or none at all
// makes it a plain submit, as without JavaScript.
(function () {
  "use strict";
  function plain(form, by) {
    if (by.name) {
      var h = document.createElement("input");
      h.type = "hidden";
      h.name = by.name;
      h.value = by.value;
      form.appendChild(h);
    }
    // No submit event, so this module and the others stay out of it.
    HTMLFormElement.prototype.submit.call(form);
  }
  // The app bar's expert switch: its own form, or the button of the page's form.
  function expertSwitch(root) {
    return root.querySelector(".appbar .expert-switch-form") || root.querySelector(".appbar .expert-switch");
  }
  function swap(doc, by) {
    var main = document.getElementById("main"), next = doc.getElementById("main");
    // Focus goes back to the same button (the n-th of its name and value).
    var isSwitch = by.matches(".expert-switch");
    var sel = 'button[data-inplace][name="' + by.name + '"][value="' + by.value + '"]';
    var nth = isSwitch ? 0 : Array.prototype.indexOf.call(document.querySelectorAll(sel), by);
    var open = {};
    main.querySelectorAll("details[data-keepopen]").forEach(function (d) { open[d.getAttribute("data-keepopen")] = d.open; });
    next.querySelectorAll("details[data-keepopen]").forEach(function (d) {
      var key = d.getAttribute("data-keepopen");
      if (key in open) { d.open = open[key]; }
    });
    // A copy first: adopting a node takes it out of the live childNodes.
    main.replaceChildren.apply(main, Array.from(next.childNodes).map(function (n) { return document.adoptNode(n); }));
    var sw = expertSwitch(document), nsw = expertSwitch(doc);
    if (sw && nsw) { sw.replaceWith(document.adoptNode(nsw)); }
    if (doc.title) { document.title = doc.title; }
    // The answer's popups (an error, a notice) are taken over like those of htmx.
    var region = document.querySelector("section[data-toasts]");
    if (region) {
      doc.querySelectorAll("section[data-toasts] > [data-toast]").forEach(function (t) {
        region.appendChild(document.adoptNode(t));
      });
    }
    if (window.htmx) { window.htmx.process(main); }
    main.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true, detail: { target: main, elt: main } }));
    document.dispatchEvent(new CustomEvent("htmx:afterSettle", { detail: { target: main, elt: main } }));
    var again = isSwitch ? document.querySelector(".appbar .expert-switch") : document.querySelectorAll(sel)[nth];
    // A field the answer marks ([data-swap-focus]) goes before the button.
    var want = main.querySelector("[data-swap-focus]") || again;
    if (want) { want.focus({ preventScroll: true }); }
  }
  document.addEventListener("submit", function (ev) {
    var form = ev.target, by = ev.submitter;
    if (ev.defaultPrevented || !by || !by.hasAttribute("data-inplace") || !window.fetch || !window.DOMParser) { return; }
    ev.preventDefault();
    if (form.hasAttribute("data-inplace-busy")) { return; }
    form.setAttribute("data-inplace-busy", "");
    var fd = new FormData(form, by);
    if (by.name && !fd.has(by.name)) { fd.append(by.name, by.value); } // browsers without the submitter argument
    var csrf = form.querySelector("input[name=csrf]");
    var headers = { "Accept": "text/html" };
    if (csrf) { headers["X-CSRF-Token"] = csrf.value; }
    // Not form.action: the form's buttons are named "action".
    fetch(form.getAttribute("action") || location.pathname, {
      method: "POST", credentials: "same-origin", headers: headers,
      body: form.enctype === "multipart/form-data" ? fd : new URLSearchParams(fd)
    }).then(function (res) {
      var type = res.headers.get("Content-Type") || "";
      if (type.indexOf("text/html") !== 0) { throw new Error("not a page"); }
      // The expert switch's own form returns to this page; elsewhere is a real visit.
      if (res.redirected && new URL(res.url).pathname !== location.pathname) { throw new Error("elsewhere"); }
      return res.text();
    }).then(function (html) {
      var doc = new DOMParser().parseFromString(html, "text/html");
      if (!doc.getElementById("main") || !document.getElementById("main")) { throw new Error("no page"); }
      swap(doc, by);
      form.removeAttribute("data-inplace-busy");
    }).catch(function () {
      form.removeAttribute("data-inplace-busy");
      plain(form, by);
    });
  });
})();

// Tabs inside a form ([data-tabs], the profiles of an ACME connector): they
// change without asking the server, which draws the same when it is asked
// (a tab is a submit button). Every panel is sent; [data-tab-open] says
// which one is open. A tab shows the name typed in its panel and which one
// is the default. A field the browser refuses opens its tab.
(function () {
  "use strict";
  function tabsOf(box) { return Array.from(box.querySelectorAll("[role=tab]")); }
  function open(box, tab, focus) {
    tabsOf(box).forEach(function (t, i) {
      var on = t === tab, panel = document.getElementById(t.getAttribute("aria-controls"));
      t.setAttribute("aria-selected", on ? "true" : "false");
      if (on) { t.removeAttribute("tabindex"); } else { t.setAttribute("tabindex", "-1"); }
      if (panel) { panel.hidden = !on; }
      if (on) { box.querySelector("[data-tab-open]").value = i; }
    });
    tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    if (focus) { tab.focus({ preventScroll: true }); }
  }
  function tabOf(el) {
    var panel = el.closest && el.closest("[data-tabs] [role=tabpanel]");
    return panel ? document.getElementById(panel.getAttribute("aria-labelledby")) : null;
  }
  document.addEventListener("click", function (ev) {
    var tab = ev.target.closest && ev.target.closest("[data-tabs] [role=tab]");
    if (!tab) { return; }
    ev.preventDefault();
    open(tab.closest("[data-tabs]"), tab, true);
  });
  document.addEventListener("keydown", function (ev) {
    var tab = ev.target.closest && ev.target.closest("[data-tabs] [role=tab]");
    if (!tab || ev.altKey || ev.ctrlKey || ev.metaKey) { return; }
    var box = tab.closest("[data-tabs]"), l = tabsOf(box), i = l.indexOf(tab);
    var to = { ArrowRight: i + 1, ArrowLeft: i - 1 + l.length, Home: 0, End: l.length - 1 }[ev.key];
    if (to === undefined) { return; }
    ev.preventDefault();
    open(box, l[to % l.length], true);
  });
  document.addEventListener("input", function (ev) {
    if (!ev.target.matches || !ev.target.matches("[data-tab-label]")) { return; }
    var tab = tabOf(ev.target), name = tab && tab.querySelector("[data-tab-name]");
    if (name) { name.textContent = ev.target.value.trim() || name.getAttribute("data-empty"); }
  });
  document.addEventListener("change", function (ev) {
    var tab = ev.target.matches && ev.target.matches("[data-tabs] input[type=radio]") && tabOf(ev.target);
    if (!tab) { return; }
    var l = tabsOf(tab.closest("[data-tabs]"));
    l.forEach(function (t) { t.querySelector(".tab-default").hidden = l.length < 2 || t !== tab; });
  });
  document.addEventListener("invalid", function (ev) {
    var tab = tabOf(ev.target);
    if (tab && tab.getAttribute("aria-selected") !== "true") { open(tab.closest("[data-tabs]"), tab, false); }
  }, true);
})();

// Forms that need the user to prove who they are first. data-auth: a
// login or confirmation within the last 2 minutes will do. data-approve
// (with data-approve-if: only while an element matches that selector)
// names an action that is confirmed every time: the answer is a token that
// allows it once, sent in the form's field "approval". Before sending, ask
// the server; if needed the authentication dialog asks for a password,
// security key or passkey, then the form is sent.
(function () {
  "use strict";
  var pending = null; // the form that waits for the dialog
  var held = null;    // an approval given before its form was sent
  function dialog() { return document.getElementById("reauth"); }
  function proceed(p) {
    p.form.setAttribute("data-authed", "");
    if (p.form.requestSubmit) {
      p.form.requestSubmit(p.submitter && p.submitter.form === p.form ? p.submitter : undefined);
    } else {
      p.form.submit();
    }
  }
  function approve(p, token) {
    var field = p.form.querySelector("input[name=approval]");
    if (field) { field.value = token || ""; }
    proceed(p);
  }
  function reauthed(token) {
    var dlg = dialog(), p = pending, action = dlg ? dlg.querySelector("input[name=approve]").value : "";
    pending = null;
    if (dlg && dlg.open) { dlg.close(); }
    if (p) { approve(p, token); return; }
    if (action) { held = { action: action, token: token }; return; }
    window.location.reload();
  }
  document.addEventListener("okca:reauthed", function (ev) { reauthed(ev.detail); });
  // ask opens the dialog for the pending form; data is the server's answer.
  function ask(dlg, action, data) {
    var err = dlg.querySelector("[data-reauth-error]"), key = dlg.querySelector("[data-reauth-key]");
    if (err) { err.hidden = true; }
    dlg.querySelector("[data-webauthn-error]").hidden = true;
    dlg.querySelector("input[name=approve]").value = action;
    if (key) { key.setAttribute("data-approve", action); }
    dlg.querySelector("[data-reauth-what]").textContent = data.text || "";
    dlg.querySelector("[data-reauth-what]").hidden = !action;
    dlg.querySelector("[data-reauth-once]").hidden = !action;
    dlg.querySelector("[data-reauth-window]").hidden = !!action;
    window.okcaShowDialog(dlg);
    // Opened with a security key or passkey: ask for it right away.
    if (data.key && key && !key.hidden && !key.disabled) { key.click(); }
  }
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form.matches || !form.matches("form[data-auth], form[data-approve]")) { return; }
    var only = form.getAttribute("data-approve-if"), action = form.getAttribute("data-approve") || "";
    if (only && !form.querySelector(only)) { return; }
    // Cancel buttons close the dialog.
    if (ev.submitter && ev.submitter.getAttribute("formmethod") === "dialog") { return; }
    if (form.hasAttribute("data-authed")) { form.removeAttribute("data-authed"); return; }
    // Two passwords that differ are refused before anything else.
    var pw = form.querySelector("input[name=password]"), pw2 = form.querySelector("input[name=password2]");
    if (pw && pw2 && !pw.disabled && pw.value !== pw2.value) { return; }
    var dlg = dialog();
    if (!dlg || !window.fetch) { return; } // the server asks instead
    ev.preventDefault();
    ev.stopImmediatePropagation();
    var p = { form: form, submitter: ev.submitter };
    if (action && held && held.action === action) {
      var token = held.token;
      held = null;
      approve(p, token);
      return;
    }
    fetch(dlg.querySelector("form[data-reauth]").getAttribute("data-base") + "/auth" +
      (action ? "?approve=" + encodeURIComponent(action) : ""), { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (res) { if (!res.ok) { throw new Error(); } return res.json(); })
      .then(function (data) {
        if (data.confirmed) { proceed(p); return; }
        pending = p;
        ask(dlg, action, data);
      })
      .catch(function () { proceed(p); });
  }, true);
  // The authentication dialog's password form, sent in the background.
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (!form.matches || !form.matches("form[data-reauth]") || !window.fetch) { return; }
    ev.preventDefault();
    var csrf = form.querySelector("input[name=csrf]").value;
    var btn = form.querySelector("button[type=submit]");
    var err = form.closest("dialog").querySelector("[data-reauth-error]");
    btn.disabled = true;
    fetch(form.action, { method: "POST", credentials: "same-origin", headers: { "X-CSRF-Token": csrf }, body: new FormData(form) })
      .then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (data) {
          btn.disabled = false;
          if (res.ok && data.confirmed) {
            form.reset();
            reauthed(data.approval);
            return;
          }
          if (err) { err.textContent = data.error || ""; err.hidden = false; }
          var pw = form.querySelector("input[type=password]");
          if (pw) { pw.select(); }
        });
      })
      .catch(function () { btn.disabled = false; });
  });
  // Closed without an answer, the waiting form is not sent; a dialog opened
  // on load drops the parameters that opened it.
  document.addEventListener("close", function (ev) {
    if (ev.target.id !== "reauth") { return; }
    pending = null;
    var url = new URL(location.href);
    if (url.searchParams.has("reauth")) {
      ["reauth", "reauth_error", "approve"].forEach(function (k) { url.searchParams.delete(k); });
      history.replaceState(null, "", url.pathname + url.search + url.hash);
    }
  }, true);
})();

// The database menu in the sidebar on larger screens: its panel is fixed, placed under the
// three dots (or beside them while the sidebar is collapsed), as the
// sidebar clips what overflows it.
(function () {
  "use strict";
  function place(menu) {
    var panel = menu.querySelector(".menu-panel");
    var r = menu.querySelector("summary").getBoundingClientRect();
    var w = panel.offsetWidth, h = panel.offsetHeight;
    var collapsed = document.documentElement.classList.contains("sidebar-collapsed");
    var x = collapsed ? r.right + 8 : Math.max(8, r.right - w);
    var y = collapsed ? r.top : r.bottom + 6;
    y = Math.max(8, Math.min(y, window.innerHeight - h - 8));
    panel.style.left = x + "px";
    panel.style.top = y + "px";
  }
  document.addEventListener("toggle", function (ev) {
    var menu = ev.target;
    if (menu.matches && menu.matches("details.dbmenu") && menu.open && !menu.querySelector("dialog:modal")) { place(menu); }
  }, true);
  window.addEventListener("resize", function () {
    document.querySelectorAll("details.dbmenu[open]").forEach(function (m) {
      if (!m.querySelector("dialog:modal")) { m.open = false; }
    });
  });
})();

// Row menus ([data-rowmenu], rowmenu.html): the panel goes below its three
// dots or, when there is no room, above them; on small screens it is an
// overlay. With data-src its entries
// and their dialogs are loaded when it opens; the address of this page goes
// along as back, where the actions return to. The dialogs lie outside the
// table, in #rowdialogs. After a failed action the address names its row
// and dialog (row, rowdialog, rowerror), which opens again.
(function () {
  "use strict";
  // Parameters that are not part of the page's address (render.go oneTimeParams).
  var ONCE = ["notice", "n", "error", "dialog", "reauth", "reauth_error", "approve", "approval", "activity", "row", "rowdialog", "rowerror"];
  function here() {
    var url = new URL(location.href);
    ONCE.forEach(function (k) { url.searchParams.delete(k); });
    return url.pathname + url.search;
  }
  function button(panel) { return document.querySelector('[popovertarget="' + panel.id + '"]'); }
  function place(panel) {
    var btn = button(panel);
    if (!btn) { return; }
    var r = btn.getBoundingClientRect(), w = panel.offsetWidth, h = panel.offsetHeight;
    var y = r.bottom + 4;
    if (y + h > window.innerHeight - 8) { y = r.top - 4 - h >= 8 ? r.top - 4 - h : Math.max(8, window.innerHeight - h - 8); }
    panel.style.left = Math.max(8, Math.min(r.right, document.documentElement.clientWidth - 8) - w) + "px";
    panel.style.top = y + "px";
  }
  function fetchMenu(panel, extra) {
    var q = new URLSearchParams(extra || {});
    q.set("back", here());
    return fetch(panel.getAttribute("data-src") + "?" + q, { credentials: "same-origin", headers: { "Accept": "text/html" } })
      .then(function (res) { return res.text(); })
      .then(function (html) {
        var doc = new DOMParser().parseFromString(html, "text/html");
        var items = doc.querySelector("[data-rowmenu-items]"), dialogs = doc.querySelector("[data-rowmenu-dialogs]");
        // Not a menu: the session ended, or the row is gone.
        if (!items || !dialogs) { throw new Error("no menu"); }
        return { items: items, dialogs: dialogs };
      });
  }
  // Only one menu is open at a time, so its dialogs replace the last ones.
  function setDialogs(dialogs) {
    var box = document.getElementById("rowdialogs");
    if (!box) {
      box = document.createElement("div");
      box.id = "rowdialogs";
      document.getElementById("main").appendChild(box);
    }
    box.replaceChildren();
    // An item's page has the overlay for exports already.
    var show = dialogs.querySelector("#export-show");
    if (show && document.getElementById("export-show")) { show.remove(); }
    box.append.apply(box, Array.from(dialogs.childNodes));
    if (window.htmx) { window.htmx.process(box); }
    box.dispatchEvent(new CustomEvent("htmx:afterSwap", { bubbles: true, detail: { target: box, elt: box } }));
    return box;
  }
  document.addEventListener("toggle", function (ev) {
    var panel = ev.target;
    if (!panel.matches || !panel.matches("[data-rowmenu]")) { return; }
    var btn = button(panel), open = panel.matches(":popover-open");
    if (btn) { btn.classList.toggle("active", open); }
    if (!open) { return; }
    place(panel);
    load(panel);
  }, true);
  document.addEventListener("okca:menuopen", function (ev) {
    if (ev.target.matches("[data-rowmenu]")) { load(ev.target); }
  });
  function load(panel) {
    if (!panel.hasAttribute("data-src")) { return; }
    panel.setAttribute("aria-busy", "true");
    fetchMenu(panel).then(function (menu) {
      panel.removeAttribute("aria-busy");
      var drop = panel.matches(":popover-open");
      if (!panel.isConnected || (!drop && !panel.open)) { return; }
      var body = panel.querySelector(".menu-body");
      body.replaceChildren.apply(body, Array.from(menu.items.childNodes));
      setDialogs(menu.dialogs);
      if (drop) { place(panel); }
    }).catch(function () { window.location.reload(); });
  }
  function hide(ev) {
    document.querySelectorAll("[data-rowmenu]:popover-open").forEach(function (p) {
      if (!ev || !ev.target.closest || !p.contains(ev.target)) { p.hidePopover(); }
    });
  }
  window.addEventListener("resize", function () { hide(null); });
  document.addEventListener("scroll", hide, true);

  // The dialog of a failed action.
  document.addEventListener("DOMContentLoaded", function () {
    var url = new URL(location.href), row = url.searchParams.get("row"), dialog = url.searchParams.get("rowdialog");
    if (!row || !dialog) { return; }
    var err = url.searchParams.get("rowerror") || "";
    ["row", "rowdialog", "rowerror"].forEach(function (k) { url.searchParams.delete(k); });
    history.replaceState(history.state, "", url.pathname + url.search + url.hash);
    var panel = document.getElementById("rm-" + row);
    if (!panel || !panel.hasAttribute("data-src")) { return; }
    fetchMenu(panel, { dialog: dialog, error: err }).then(function (menu) {
      var dlg = setDialogs(menu.dialogs).querySelector("dialog[data-autoopen]");
      if (dlg) { window.okcaShowDialog(dlg); }
    }).catch(function () { /* the list stays as it is */ });
  });

  // The column's edge shows while the table goes on below it.
  function edge(wrap) {
    wrap.classList.toggle("more-right", wrap.scrollLeft + wrap.clientWidth < wrap.scrollWidth - 1);
  }
  var sizes = window.ResizeObserver ? new ResizeObserver(function (entries) {
    entries.forEach(function (e) { edge(e.target.closest(".tablewrap")); });
  }) : null;
  function watch() {
    document.querySelectorAll(".tablewrap:has(.col-actions)").forEach(function (wrap) {
      edge(wrap);
      if (sizes) { sizes.observe(wrap); sizes.observe(wrap.querySelector("table")); }
    });
  }
  document.addEventListener("scroll", function (ev) {
    if (ev.target.matches && ev.target.matches(".tablewrap")) { edge(ev.target); }
  }, true);
  document.addEventListener("DOMContentLoaded", watch);
  document.addEventListener("htmx:afterSwap", watch);
})();

// Folded editor sections: the summary next to a section's heading
// ([data-sum]) follows the form. The server words it (action=summaries
// answers JSON), so it reads as when the page was rendered.
(function () {
  "use strict";
  var timers = new WeakMap(), seqs = new WeakMap();
  function refresh(form) {
    var fd = new FormData(form);
    fd.set("action", "summaries");
    var csrf = form.querySelector("input[name=csrf]");
    var seq = (seqs.get(form) || 0) + 1;
    seqs.set(form, seq);
    // Not form.action: the form's buttons are named "action".
    fetch(form.getAttribute("action") || location.pathname, {
      method: "POST", credentials: "same-origin", body: new URLSearchParams(fd),
      headers: csrf ? { "X-CSRF-Token": csrf.value } : {}
    }).then(function (res) {
      if (!res.ok) { throw new Error(); }
      return res.json();
    }).then(function (sums) {
      if (seqs.get(form) !== seq) { return; }
      Object.keys(sums).forEach(function (k) {
        var el = form.querySelector('[data-sum="' + k + '"]');
        if (el && typeof sums[k] === "string") { el.textContent = sums[k]; }
      });
    }).catch(function () { /* the summary stays as it was */ });
  }
  function changed(ev) {
    var form = ev.target.closest && ev.target.closest("form");
    if (!form || !form.querySelector("[data-sum]")) { return; }
    clearTimeout(timers.get(form));
    timers.set(form, setTimeout(function () { refresh(form); }, 300));
  }
  document.addEventListener("input", changed);
  document.addEventListener("change", changed);
})();

// Validity (profilefields.html): the midnight switch shows the times it
// issues with at once, not before at 00:00 and an explicit not after at
// 23:59:59 (editor.go snapMidnight, as the page is drawn). Turned off, a
// field it changed gets its earlier time back. "No well-defined
// expiration" disables the period and the explicit end ([data-expiry]);
// they are still sent, so that a template keeps its period. A period in
// hours has no midnight: its switch is off then.
(function () {
  "use strict";
  var TIMES = { start: "00:00", end: "23:59:59" };
  function datePart(v) { return /^\d{4}-\d{2}-\d{2}/.test(v) ? v.slice(0, 10) : ""; }
  function timePart(v) { return v.length > 11 ? v.slice(11) : ""; }
  function snap(el) {
    var d = datePart(el.value), t = TIMES[el.getAttribute("data-midnight")];
    if (d && t && el.value !== d + "T" + t) { el.value = d + "T" + t; }
  }
  function midnight(sw) {
    var form = sw.form;
    if (!form) { return; }
    form.querySelectorAll("[data-midnight]").forEach(function (el) {
      var t = TIMES[el.getAttribute("data-midnight")];
      if (!datePart(el.value)) { return; }
      if (sw.checked) {
        if (timePart(el.value) !== t) { el.setAttribute("data-time-before", timePart(el.value)); }
        snap(el);
      } else if (el.hasAttribute("data-time-before")) {
        if (timePart(el.value) === t) { el.value = datePart(el.value) + "T" + el.getAttribute("data-time-before"); }
        el.removeAttribute("data-time-before");
      }
    });
  }
  function expiry(sw) {
    if (!sw.form) { return; }
    sw.form.querySelectorAll("[data-expiry]").forEach(function (el) { el.disabled = sw.checked; });
  }
  function init(root) {
    root.querySelectorAll("[data-noexpiry-switch]").forEach(expiry);
  }
  document.addEventListener("change", function (ev) {
    var el = ev.target;
    if (!el.matches) { return; }
    if (el.matches("[data-midnight-switch]")) {
      midnight(el);
    } else if (el.matches("[data-noexpiry-switch]")) {
      expiry(el);
    } else if (el.matches("[data-validunit]") && el.form) {
      var m = el.form.querySelector("[data-midnight-switch]");
      if (!m) { return; }
      m.disabled = el.value === "h";
      if (m.disabled && m.checked) { m.checked = false; midnight(m); }
    } else if (el.matches("[data-midnight]") && el.form) {
      var sw = el.form.querySelector("[data-midnight-switch]");
      if (sw && sw.checked) { snap(el); }
    }
  });
  // Disabled fields are left out of a form's data: put them back.
  document.addEventListener("formdata", function (ev) {
    ev.target.querySelectorAll("[data-expiry]:disabled").forEach(function (el) {
      if (el.name && !ev.formData.has(el.name)) { ev.formData.append(el.name, el.value); }
    });
  }, true);
  document.addEventListener("DOMContentLoaded", function () { init(document); });
  document.addEventListener("htmx:afterSwap", function (ev) { init(ev.target); });
})();

// Notifications: popups in the bottom right corner, coloured by state
// (running and warning yellow, success green, error red). The server
// renders the page's notice and error into section[data-toasts]; this
// keeps every popup in sessionStorage, so that it stays for its 15 seconds
// across pages of this tab, shows at most three (a fourth closes the
// oldest), and lets the close button and hovering work.
// A form or submit button with data-activity starts a lengthy job: on
// submit it opens a "running" popup and sends its id as "activity"; the
// server hands the id back to the result's popup (activity.go), which then
// updates the running one instead of opening another. With
// data-activity-poll the popup asks that URL for the job's state every
// two seconds, from any page. An update to a closed popup shows it again.
(function () {
  "use strict";
  var KEY = "openkca.toasts", LIFE = 15000, MAX = 3, POLL = 2000;
  var region, tpl, labels = {}, list = [], seq = 0, lastPoll = 0, polling = false;

  function load() {
    try { list = JSON.parse(sessionStorage.getItem(KEY) || "[]"); } catch (e) { list = []; }
    if (!Array.isArray(list)) { list = []; }
    list.forEach(function (t) { seq = Math.max(seq, t.order || 0); });
  }
  function save() {
    try { sessionStorage.setItem(KEY, JSON.stringify(list)); } catch (e) { /* storage unavailable */ }
  }
  function newID() {
    return "t" + Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
  }
  function find(id) {
    for (var i = 0; i < list.length; i++) { if (list[i].id === id) { return list[i]; } }
    return null;
  }
  function visible(t) { return !t.dismissed; }
  function remove(t) { list = list.filter(function (x) { return x !== t; }); }

  // close hides a popup; a running job's popup is kept (hidden) so that
  // its result can show it again.
  function close(t) {
    if (t.level === "running") { t.dismissed = true; } else { remove(t); }
  }
  // show (re)starts a popup's 15 seconds and makes room for it.
  function show(t, reorder) {
    var hovered = !t.dismissed && t.left != null;
    if (t.dismissed || reorder) { t.order = ++seq; }
    t.dismissed = false;
    t.deadline = Date.now() + LIFE;
    t.left = hovered ? LIFE : null;
    var shown = list.filter(visible).sort(function (a, b) { return a.order - b.order; });
    while (shown.length > MAX) { close(shown.shift()); }
  }

  function fill(el, t) {
    el.className = "toast toast-" + t.level;
    el.setAttribute("role", t.level === "error" ? "alert" : "status");
    el.setAttribute("data-level", t.level);
    el.querySelector("[data-toast-state]").textContent = labels[t.level] || t.level;
    el.querySelector("[data-toast-cat]").textContent = t.cat || "";
    el.querySelector("[data-toast-msg]").textContent = t.msg || "";
    var sub = el.querySelector("[data-toast-sub]");
    sub.textContent = t.sub || "";
    sub.hidden = !t.sub;
    var a = el.querySelector("[data-toast-link]");
    if (t.link) { a.href = t.link; a.textContent = t.linkText || t.link; a.hidden = false; } else { a.removeAttribute("href"); a.hidden = true; }
    el.querySelector("[data-toast-close]").hidden = false;
  }
  function render() {
    if (!region) { return; }
    var want = list.filter(visible).sort(function (a, b) { return a.order - b.order; });
    var ids = {};
    want.forEach(function (t) { ids[t.id] = true; });
    region.querySelectorAll("[data-toast-id]").forEach(function (el) {
      if (!ids[el.getAttribute("data-toast-id")]) { el.remove(); }
    });
    want.forEach(function (t) {
      var el = region.querySelector('[data-toast-id="' + t.id + '"]');
      if (!el) {
        el = tpl.content.firstElementChild.cloneNode(true);
        el.setAttribute("data-toast-id", t.id);
        region.appendChild(el);
      }
      fill(el, t);
    });
    save();
  }

  // Hovering or focusing a popup stops its clock.
  function pause(el, on) {
    var t = find(el.getAttribute("data-toast-id"));
    if (!t || t.dismissed) { return; }
    if (on && t.left == null) { t.left = Math.max(t.deadline - Date.now(), 1000); }
    if (!on && t.left != null) { t.deadline = Date.now() + t.left; t.left = null; }
    save();
  }

  // expire closes the popups whose time is up.
  function expire() {
    var now = Date.now(), changed = false;
    list.slice().forEach(function (t) {
      if (visible(t) && t.left == null && t.deadline <= now) { close(t); changed = true; }
    });
    return changed;
  }
  function tick() {
    var now = Date.now();
    if (expire()) { render(); }
    if (!polling && now - lastPoll >= POLL) { lastPoll = now; poll(); }
  }

  // update applies a new state to a job's popup: a new state shows it
  // again for 15 seconds; new progress text only changes what it says.
  function update(t, level, msg, extra) {
    var newState = t.level !== level;
    t.level = level;
    t.msg = msg;
    extra = extra || {};
    t.link = extra.link || null;
    t.linkText = extra.linkText || null;
    if (level !== "running") { t.poll = null; }
    if (newState) { show(t, false); }
  }

  function poll() {
    var jobs = list.filter(function (t) { return t.level === "running" && t.poll; });
    if (!jobs.length) { return; }
    polling = true;
    Promise.all(jobs.map(function (t) {
      return fetch(t.poll, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (res) { if (!res.ok) { throw new Error(); } return res.json(); })
        .then(function (st) {
          if (!st || st.state === "none") { remove(t); return; }
          if (["running", "success", "warning", "error"].indexOf(st.state) < 0) { return; }
          update(t, st.state, st.msg || t.msg, st);
        })
        .catch(function () { /* try again at the next tick */ });
    })).then(function () { polling = false; render(); });
  }

  // A submitted form with data-activity opens a running popup.
  document.addEventListener("submit", function (ev) {
    var form = ev.target, by = ev.submitter;
    var src = by && by.hasAttribute("data-activity") ? by : (form.hasAttribute && form.hasAttribute("data-activity") ? form : null);
    if (!src || !region) { return; }
    var id = newID();
    form.querySelectorAll("input[name=activity][data-activity-input]").forEach(function (i) { i.remove(); });
    var input = document.createElement("input");
    input.type = "hidden";
    input.name = "activity";
    input.value = id;
    input.setAttribute("data-activity-input", "");
    form.appendChild(input);
    var t = { id: id, activity: true, level: "running", cat: src.getAttribute("data-activity-label") || "",
      // "{activity}" in the poll URL stands for this popup's id, which the
      // server takes as the job's.
      msg: src.getAttribute("data-activity-text") || "", poll: (src.getAttribute("data-activity-poll") || "").replace("{activity}", id) || null,
      dismissed: true, started: Date.now() };
    list.push(t);
    show(t, true);
    render();
  }, true);

  function adopt() {
    var url = new URL(location.href), mine = url.searchParams.get("activity");
    // A job's request ended without a result page (a download, the back
    // button): its popup has nothing to wait for. Jobs that poll go on.
    list.slice().forEach(function (t) {
      if (t.activity && t.level === "running" && !t.poll && t.id !== mine) { remove(t); }
    });
    region.querySelectorAll(":scope > [data-toast]").forEach(function (el) {
      var level = el.getAttribute("data-level"), msg = el.querySelector("[data-toast-msg]").textContent;
      var job = el.getAttribute("data-activity") && find(el.getAttribute("data-activity"));
      el.remove();
      if (job) {
        update(job, level, msg);
        return;
      }
      var t = { id: newID(), level: level, cat: el.querySelector("[data-toast-cat]").textContent, msg: msg, dismissed: true };
      list.push(t);
      show(t, true);
    });
    // A job whose result page has no popup (nothing to report) ends quietly.
    var left = mine && find(mine);
    if (left && left.level === "running" && !left.poll) { remove(left); }
    if (mine) {
      url.searchParams.delete("activity");
      try { history.replaceState(history.state, "", url.pathname + url.search + url.hash); } catch (e) { /* keep the address */ }
    }
  }

  // Popups an htmx response added to the region (hx-swap-oob) are taken
  // over like those of a page.
  document.addEventListener("htmx:afterSettle", function () {
    if (!region) { return; }
    var fresh = region.querySelectorAll(":scope > [data-toast]:not([data-toast-id])");
    if (!fresh.length) { return; }
    fresh.forEach(function (el) {
      var t = { id: newID(), level: el.getAttribute("data-level"), cat: el.querySelector("[data-toast-cat]").textContent,
        msg: el.querySelector("[data-toast-msg]").textContent, dismissed: true };
      el.remove();
      list.push(t);
      show(t, true);
    });
    render();
  });

  function init() {
    region = document.querySelector("section[data-toasts]");
    if (!region) { return; }
    tpl = region.querySelector("template[data-toast-tpl]");
    var l = region.querySelector("[data-toast-l-running]");
    ["running", "success", "warning", "error"].forEach(function (k) {
      labels[k] = l ? l.getAttribute("data-toast-l-" + k) : k;
    });
    load();
    // A popup hovered when the last page was left keeps no clock.
    list.forEach(function (t) { if (t.left != null) { t.deadline = Date.now() + t.left; t.left = null; } });
    expire();
    adopt();
    render();
    region.addEventListener("click", function (ev) {
      var btn = ev.target.closest("[data-toast-close]");
      if (!btn) { return; }
      var t = find(btn.closest("[data-toast-id]").getAttribute("data-toast-id"));
      if (t) { close(t); render(); }
    });
    region.addEventListener("mouseover", function (ev) {
      var el = ev.target.closest("[data-toast-id]");
      if (el && !el.contains(ev.relatedTarget)) { pause(el, true); }
    });
    region.addEventListener("mouseout", function (ev) {
      var el = ev.target.closest("[data-toast-id]");
      if (el && !el.contains(ev.relatedTarget)) { pause(el, false); }
    });
    region.addEventListener("focusin", function (ev) {
      var el = ev.target.closest("[data-toast-id]");
      if (el) { pause(el, true); }
    });
    region.addEventListener("focusout", function (ev) {
      var el = ev.target.closest("[data-toast-id]");
      if (el && !el.contains(ev.relatedTarget)) { pause(el, false); }
    });
    setInterval(tick, 250);
  }
  document.addEventListener("DOMContentLoaded", init);
  // Back to a page from the browser's cache: show what is current.
  window.addEventListener("pageshow", function (ev) {
    if (ev.persisted && region) { load(); expire(); render(); }
  });
})();

// Why a card is disabled: its info icon (data-why) opens a bubble that
// points at the icon, with the card's title and the reason. It closes after
// 10 seconds (not while the pointer or focus is on it), with its close
// button, Escape, a click elsewhere or another click on the icon. Inside a
// modal dialog it lives in the dialog, so it shows above the backdrop.
(function () {
  "use strict";
  var LIFE = 10000, GAP = 10, EDGE = 8;
  var pop = null, anchor = null, timer = null, deadline = 0, left = null;

  function close() {
    if (!pop) { return; }
    clearTimeout(timer);
    timer = null;
    left = null;
    pop.remove();
    pop = null;
    if (anchor) { anchor.setAttribute("aria-expanded", "false"); anchor.removeAttribute("aria-controls"); }
    anchor = null;
  }
  function arm(ms) {
    clearTimeout(timer);
    deadline = Date.now() + ms;
    timer = setTimeout(close, ms);
  }
  function pause(on) {
    if (!pop) { return; }
    if (on && left == null) { left = Math.max(deadline - Date.now(), 1000); clearTimeout(timer); timer = null; }
    if (!on && left != null) { arm(left); left = null; }
  }

  // place puts the bubble below the icon, its arrow at the icon's centre,
  // the bubble reaching from there towards the card; above the icon when
  // there is no room below.
  function place() {
    if (!pop || !anchor) { return; }
    var r = anchor.getBoundingClientRect();
    if (!anchor.isConnected || (r.width === 0 && r.height === 0)) { close(); return; }
    var vw = document.documentElement.clientWidth, vh = window.innerHeight;
    var w = pop.offsetWidth, h = pop.offsetHeight, cx = r.left + r.width / 2;
    var x = Math.max(EDGE, Math.min(cx - w + 24, vw - EDGE - w));
    var y = r.bottom + GAP, up = false;
    if (y + h > vh - EDGE && r.top - GAP - h >= EDGE) { y = r.top - GAP - h; up = true; }
    pop.classList.toggle("whypop-up", up);
    pop.style.left = x + "px";
    pop.style.top = y + "px";
    pop.style.setProperty("--arrow-x", Math.max(14, Math.min(cx - x, w - 14)) + "px");
  }

  function open(btn) {
    close();
    var tpl = document.querySelector("template[data-whypop-tpl]");
    if (!tpl) { return; }
    pop = tpl.content.firstElementChild.cloneNode(true);
    anchor = btn;
    pop.querySelector("[data-whypop-cat]").textContent = btn.getAttribute("data-why-cat") || "";
    pop.querySelector("[data-whypop-msg]").textContent = btn.getAttribute("data-why") || "";
    pop.addEventListener("mouseenter", function () { pause(true); });
    pop.addEventListener("mouseleave", function () { if (!pop.contains(document.activeElement)) { pause(false); } });
    pop.addEventListener("focusin", function () { pause(true); });
    pop.addEventListener("focusout", function (ev) { if (!pop.contains(ev.relatedTarget) && !pop.matches(":hover")) { pause(false); } });
    (btn.closest("dialog[open]") || document.body).appendChild(pop);
    btn.setAttribute("aria-expanded", "true");
    btn.setAttribute("aria-controls", pop.id);
    place();
    arm(LIFE);
  }

  // Capture: the click on an icon or the bubble must not reach the handler
  // that closes a dialog on a click outside its box.
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t.closest) { return; }
    var btn = t.closest("[data-why]");
    if (btn) {
      ev.preventDefault();
      ev.stopPropagation();
      if (btn === anchor) { close(); } else { open(btn); }
      return;
    }
    if (!pop) { return; }
    if (t.closest("[data-whypop-close]")) {
      ev.stopPropagation();
      var a = anchor;
      close();
      if (a) { a.focus(); }
      return;
    }
    if (pop.contains(t)) { ev.stopPropagation(); return; }
    close();
  }, true);
  // Escape closes the bubble first, not the dialog around it: browsers
  // close a modal dialog on Escape even when the keydown is cancelled, so
  // the dialog's cancel event that follows is cancelled too.
  var swallow = false;
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape" || !pop) { return; }
    ev.preventDefault();
    ev.stopPropagation();
    var a = anchor;
    close();
    if (a) { a.focus(); }
    swallow = true;
    setTimeout(function () { swallow = false; }, 0);
  }, true);
  document.addEventListener("cancel", function (ev) {
    if (swallow) { ev.preventDefault(); swallow = false; }
  }, true);
  document.addEventListener("close", function () { close(); }, true);
  window.addEventListener("resize", place);
  document.addEventListener("scroll", place, true);
})();

// Inspector: related cards lie in a stack; the arrows, the small kind
// buttons, the arrow keys or a click on a card behind bring a card to the
// top, which is remembered for the tab. Details and ASN.1 load into one
// overlay. Revealing secrets in the ASN.1 tree is done by CSS (:has).
(function () {
  "use strict";
  var KEY = "openkca.stack.";
  function top(stack) { return Number(stack.getAttribute("data-top") || 0); }
  function apply(stack, t, remember) {
    var slots = stack.querySelectorAll(":scope > .stack-cards > .stack-slot");
    var n = slots.length;
    if (!n) { return; }
    t = ((t % n) + n) % n;
    stack.setAttribute("data-top", t);
    slots.forEach(function (slot, i) {
      var pos = (i - t + n) % n;
      slot.className = "stack-slot pos-" + Math.min(pos, 4);
      var card = slot.firstElementChild;
      if (card) { card.inert = pos !== 0; }
      slot.setAttribute("aria-hidden", pos === 0 ? "false" : "true");
    });
    var p = stack.querySelector("[data-stack-pos]");
    if (p) { p.textContent = String(t + 1); }
    stack.querySelectorAll("[data-stack-go]").forEach(function (b) {
      var on = Number(b.getAttribute("data-stack-go")) === t;
      b.classList.toggle("on", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    if (remember) {
      try { sessionStorage.setItem(KEY + stack.getAttribute("data-stack"), String(t)); } catch (e) { /* storage unavailable */ }
    }
  }
  function init() {
    document.querySelectorAll("[data-stack]").forEach(function (stack) {
      var t = 0;
      try { t = Number(sessionStorage.getItem(KEY + stack.getAttribute("data-stack")) || 0); } catch (e) { t = 0; }
      apply(stack, t || 0, false);
    });
  }
  document.addEventListener("click", function (ev) {
    var stack = ev.target.closest ? ev.target.closest("[data-stack]") : null;
    if (!stack) { return; }
    var step = ev.target.closest("[data-stack-step]");
    var go = ev.target.closest("[data-stack-go]");
    var slot = ev.target.closest(".stack-slot");
    if (step) {
      apply(stack, top(stack) + Number(step.getAttribute("data-stack-step")), true);
    } else if (go) {
      apply(stack, Number(go.getAttribute("data-stack-go")), true);
    } else if (slot && !slot.classList.contains("pos-0")) {
      ev.preventDefault();
      apply(stack, Number(slot.getAttribute("data-slot")), true);
    }
  });
  document.addEventListener("keydown", function (ev) {
    var stack = ev.target;
    if (!stack.matches || !stack.matches("[data-stack]")) { return; }
    if (ev.key === "ArrowRight" || ev.key === "ArrowDown") { ev.preventDefault(); apply(stack, top(stack) + 1, true); }
    if (ev.key === "ArrowLeft" || ev.key === "ArrowUp") { ev.preventDefault(); apply(stack, top(stack) - 1, true); }
  });
  document.addEventListener("htmx:afterSwap", function (ev) {
    var target = ev.detail && ev.detail.target;
    if (!target) { return; }
    if (target.id === "inspect-dlg-body") {
      var dlg = target.closest("dialog");
      if (dlg && !dlg.open && window.okcaShowDialog) { window.okcaShowDialog(dlg); }
      var body = target.querySelector(".confirm-body");
      if (body) { body.scrollTop = 0; }
      return;
    }
    init();
  });
  document.addEventListener("DOMContentLoaded", init);
})();
