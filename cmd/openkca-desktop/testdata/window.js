// Goes through the app in its own window (TestWindow): every page runs this
// again, and sessionStorage has the number of the step that is next.
(function () {
  "use strict";
  var state = JSON.parse(sessionStorage.getItem("window-test") || '{"next":0,"steps":[],"facts":{}}');
  var password = "correct horse battery staple";

  function save() { sessionStorage.setItem("window-test", JSON.stringify(state)); }
  function report(failed) {
    state.next = -1;
    save();
    return fetch("/window-test", { method: "POST", body: JSON.stringify({ Failed: failed || "", Steps: state.steps, Facts: state.facts }) });
  }
  function need(ok, what) { if (!ok) { throw new Error(what + " (at " + location.pathname + location.search + ")"); } }
  function find(selector) {
    var el = document.querySelector(selector);
    need(el, "there is no " + selector);
    return el;
  }
  // until waits for something to become true.
  function until(what, f) {
    var end = Date.now() + 20000;
    return new Promise(function (ok, no) {
      (function look() {
        if (f()) { ok(); return; }
        if (Date.now() > end) { no(new Error("waited in vain: " + what + " (at " + location.pathname + ")")); return; }
        setTimeout(look, 50);
      })();
    });
  }
  function wait(ms) { return new Promise(function (ok) { setTimeout(ok, ms); }); }
  function go(path) { location.assign(path); }

  // Each step ends by leaving the page, except for those that return true.
  var steps = [
    function start() {
      need(location.pathname === "/", "the app does not begin with the dashboard");
      need(!document.querySelector("#session, .user-chip"), "the app has a login");
      state.facts = {
        agent: navigator.userAgent, secure: window.isSecureContext, clipboard: !!navigator.clipboard,
        popover: "popover" in HTMLElement.prototype, requestSubmit: "requestSubmit" in HTMLFormElement.prototype,
        colorMix: CSS.supports("color", "color-mix(in srgb, red 50%, blue)"), has: CSS.supports("selector(:has(a))"),
        width: window.innerWidth, height: window.innerHeight, scale: window.devicePixelRatio,
        sidebar: Math.round(find("#sidebar").getBoundingClientRect().width),
        tooWide: document.documentElement.scrollWidth > window.innerWidth, font: document.fonts.check("16px Inter")
      };
      save();
      need(state.facts.sidebar > 100 && !state.facts.tooWide, "the page does not fit the window");
      need(state.facts.popover, "the web view is too old for OpenKCA's pages");
      find("[data-theme-set=dark]").click();
      need(localStorage.getItem("openkca-theme") === "dark", "the window does not keep the theme");
      go("/new/create");
    },
    function create() {
      need(document.documentElement.getAttribute("data-theme") === "dark", "the theme is gone");
      find("#new-name").value = "desk";
      find("#new-pw").value = find("#new-pw2").value = password;
      find("#new-name").form.requestSubmit();
    },
    function open() {
      need(location.search.indexOf("notice=created") > 0, "the database was not created");
      find("#pw-desk").value = password;
      find("#pw-desk").form.requestSubmit();
    },
    function opened() {
      need(location.pathname === "/db/desk/certs", "the database is not open");
      go("/db/desk/audit");
    },
    function exportLog() {
      // A download: the file is saved and the page stays as it is.
      window.stays = true;
      find("form[action$='/audit/export']").requestSubmit();
      return wait(3000).then(function () {
        need(window.stays && location.pathname === "/db/desk/audit", "the window left its page for a download");
        return true;
      });
    },
    function backupCode() {
      var code = document.createElement("pre"), down = document.createElement("button"), print = document.createElement("button");
      code.id = "test-code";
      code.textContent = "ABCD-1234";
      down.setAttribute("data-download", "test-code");
      down.setAttribute("data-filename", "code.txt");
      print.setAttribute("data-print", "");
      document.body.append(code, down, print);
      down.click();
      print.click();
      return wait(1000).then(function () { go("/inspect"); });
    },
    function upload() {
      var files = new DataTransfer(), form = find("form.inspect-form");
      files.items.add(new File(["-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=\n-----END PUBLIC KEY-----\n"], "test-key.pem"));
      find("form.inspect-form input[type=file]").files = files.files;
      form.requestSubmit();
      return until("the uploaded file", function () { return document.body.textContent.indexOf("test-key.pem") >= 0 && document.querySelector("#inspect-board [id^=ic-], #inspect-board form"); })
        .then(function () { go("/new/import"); });
    },
    function readOnly() {
      // "Import database" off: a file that is only opened.
      var on = find(".importdb [name=import]"), submit = find(".importdb button[type=submit]");
      need(on.checked && submit.innerText.indexOf("import") > 0, "the switch is not on");
      on.click();
      need(submit.innerText.indexOf("read-only") > 0, "the page does not follow its switch");
      return fetch("/window-test.xdb").then(function (r) { return r.blob(); }).then(function (data) {
        var files = new DataTransfer();
        files.items.add(new File([data], "old.xdb"));
        find("#import-file").files = files.files;
        on.form.requestSubmit();
      });
    },
    function readOnlyPassword() {
      need(location.search === "?db=old", "the file was not opened");
      find("#pw-old").value = "secret";
      find("#pw-old").form.requestSubmit();
    },
    function readOnlyOpen() {
      need(location.pathname === "/db/old/keys", "the database was not converted");
      need(!document.querySelector("a[href*='/new']:not([href='/new']), form[action$='/delete']"), "the database can be changed");
      go("/db/desk/keys");
    },
    function stillOpen() {
      need(location.pathname === "/db/desk/keys", "the database closed by itself");
      return report().then(function () { return false; });
    }
  ];

  function run() {
    // The progress page of a conversion is there only if that takes a while,
    // and leads on by itself.
    if (/\/converting$/.test(location.pathname)) { return; }
    var step = steps[state.next];
    if (!step) { return; }
    state.steps.push(step.name);
    state.next++;
    save();
    Promise.resolve().then(step).then(function (stay) {
      if (stay === true) { run(); }
    }).catch(function (err) { report(step.name + ": " + err.message); });
  }
  // After the page's own scripts.
  window.addEventListener("load", function () { setTimeout(run, 100); });
})();
