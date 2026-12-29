"use strict";

(() => {
  const el = id => document.getElementById(id);
  const core = Scanner;
  const sampleButtons = [...document.querySelectorAll("[data-sample]")];
  let current = null;
  let latest = null;
  let version = 0;
  let blocked = 0;
  let outbound = 0;
  const uploaded = 0;

  function monitor() {
    el("monitor").textContent = `Outbound requests: ${outbound} · Bytes uploaded: ${uploaded} B`;
    el("blocked").hidden = blocked === 0;
    el("blocked").textContent = `Blocked by page policy: ${blocked}`;
  }

  // Observe completed page resource loads. Same-origin startup files and
  // local file/blob reads are excluded. CSP blocks script-initiated network I/O.
  if ("PerformanceObserver" in window) {
    const watcher = new PerformanceObserver(list => {
      for (const entry of list.getEntries()) {
        const url = new URL(entry.name, location.href);
        if (["http:", "https:"].includes(url.protocol) && url.origin !== location.origin) outbound++;
      }
      monitor();
    });
    watcher.observe({ type: "resource", buffered: true });
  }
  document.addEventListener("securitypolicyviolation", event => {
    if (event.effectiveDirective === "connect-src") blocked++;
    monitor();
  });

  function status(text, error = false) {
    el("status").textContent = text;
    el("status").classList.toggle("error", error);
  }

  function items(id, entries, tag = "li") {
    el(id).replaceChildren(...entries.map(entry => {
      const item = document.createElement(tag);
      item.textContent = entry;
      return item;
    }));
  }

  function render() {
    el("specific").hidden = el("mode").value !== "specific";
    el("age").textContent = el("months").value === "36" ? "36+" : el("months").value;
    el("result").hidden = !current;
    el("placeholder").hidden = Boolean(current);
    el("export").disabled = !current;
    if (!current) {
      latest = null;
      el("penalty").textContent = "+0 modeled points";
      items("runtime", ["Scan a manifest to simulate access."], "p");
      return;
    }

    const settings = { months: Number(el("months").value), changed: el("publisher").checked,
      autoUpdate: el("updates").checked };
    const audit = core.score(current.manifest, settings);
    const mode = el("mode").value;
    const target = el("target").value;
    const allowed = el("allow").value;
    let runtime = null;
    try {
      runtime = core.exposure(current.manifest, mode, target, allowed);
      items("runtime", [
        `${runtime.points} / 100 modeled passive exposure at ${runtime.target}`,
        `Host-based cookie access: ${runtime.cookies ? "Possible" : "No passive path in this model"}`,
        `Page script access: ${runtime.dom ? "Possible" : "No passive path in this model"}`,
        runtime.temporary ? "A user action may still grant temporary access here." : "A temporary click grant was not identified here.",
        ...(runtime.independent.length ? [`Review other capabilities separately: ${runtime.independent.join(", ")}.`] : []),
      ], "p");
    } catch (error) {
      items("runtime", [error.message], "p");
    }
    latest = {
      schema: 1, source: current.label, manifest: current.manifest, score: audit,
      ownership: settings, simulator: { mode, target, allowed, result: runtime },
      lint: { files: current.files, skipped: current.skipped, signals: current.lint },
    };
    const ring = document.querySelector?.(".risk-ring");
    if (ring) ring.setAttribute("stroke-dasharray", audit.total + " 100");
    el("score").textContent = audit.total;
    el("band").textContent = audit.band;
    el("band").className = `small-code ${audit.band.toLowerCase()}`;
    el("name").textContent = `${current.manifest.name} · ${current.label}`;
    el("penalty").textContent = `+${audit.stale} modeled points`;
    items("breakdown", [
      ...audit.matched.map(row => `+${row.points} · ${row.label}`),
      ...audit.bonuses.map(combo => `+${combo.bonus_pts} · ${combo.requires.join(" + ")}`),
      ...(audit.stale ? [`+${audit.stale} · Ownership model`] : []),
    ].concat(audit.raw > 100 ? [`Raw total ${audit.raw}, capped at 100.`] : []));
    items("notes", [...(audit.hosts.length ? audit.hosts : ["No host patterns declared."]), ...audit.notes]);
    el("lint-summary").textContent = current.files
      ? `${current.files} file(s) scanned · ${current.lint.length} signal(s) · ${current.skipped} skipped. Includes strings and comments.`
      : `No readable JavaScript supplied · ${current.skipped} skipped. Provide a CRX or ZIP to lint code.`;
    items("lint", current.lint.map(({ file, signal }) => `${file} · ${signal}`));
  }

  function reset(sample = "") {
    current = null;
    version++;
    for (const button of sampleButtons) button.setAttribute("aria-pressed", String(button.dataset.sample === sample));
    render();
    return version;
  }

  function report(label, manifest, sources = {}, skipped = 0) {
    current = { label, manifest, lint: core.lint(sources), files: Object.keys(sources).length, skipped };
    el("manifest").value = JSON.stringify(manifest, null, 2);
    status("Scan complete. The audit is ready to export.");
    render();
  }

  async function openFile(file) {
    if (!file) return;
    const request = reset();
    status("Reading locally…");
    try {
      if (file.name.toLowerCase().endsWith(".json")) {
        if (file.size > 1024 * 1024) throw new Error("Choose a manifest up to 1 MiB.");
        const manifest = core.parseManifest(await file.text());
        if (request === version) report(file.name, manifest);
      } else {
        if (file.size > core.maxInput) throw new Error("Choose a package up to 64 MiB.");
        const buffer = await file.arrayBuffer();
        if (request !== version) return;
        const { manifest, sources, skipped } = core.inspectPackage(new Uint8Array(buffer));
        report(file.name, manifest, sources, skipped);
      }
    } catch (error) {
      if (request === version) status(`Could not scan the file. ${error.message}`, true);
    }
  }

  for (const button of sampleButtons) {
    button.addEventListener("click", () => {
      const key = button.dataset.sample;
      reset(key);
      const { manifest } = core.samples[key];
      report("Fictional manifest sample", manifest);
    });
  }
  el("pick").addEventListener("click", () => el("file").click());
  el("file").addEventListener("change", event => {
    openFile(event.target.files[0]);
    event.target.value = "";
  });
  for (const name of ["dragover", "drop"]) {
    document.addEventListener(name, event => {
      if (event.dataTransfer?.types.includes("Files")) event.preventDefault();
    });
  }
  el("drop").addEventListener("dragover", () => el("drop").classList.add("is-over"));
  el("drop").addEventListener("dragleave", () => el("drop").classList.remove("is-over"));
  el("drop").addEventListener("drop", event => {
    el("drop").classList.remove("is-over");
    openFile(event.dataTransfer.files[0]);
  });
  el("paste").addEventListener("click", () => {
    reset();
    try {
      const text = el("manifest").value;
      if (text.length > 1024 * 1024) throw new Error("Paste a manifest up to 1 MiB.");
      report("Pasted manifest", core.parseManifest(text));
    } catch (error) { status(`Could not scan the manifest. ${error.message}`, true); }
  });
  for (const name of ["mode", "target", "allow", "months", "publisher", "updates"]) {
    el(name).addEventListener("input", render);
  }
  el("export").addEventListener("click", () => {
    if (!latest) return;
    const file = new Blob([JSON.stringify(latest, null, 2) + "\n"], { type: "application/json" });
    const url = URL.createObjectURL(file);
    const link = document.createElement("a");
    link.href = url;
    link.download = "extension-audit.json";
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  });
})();
