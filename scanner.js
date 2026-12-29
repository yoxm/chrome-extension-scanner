"use strict";

globalThis.Scanner = (() => {
  const { rules, samples } = AUDIT_DATA;
  const broad = new Set(["<all_urls>", "*://*/*", "https://*/*"]);
  const mib = 1024 * 1024;
  const maxInput = 64 * mib;
  const maxText = 12 * mib;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  const array = value => Array.isArray(value) ? value : [];
  const strings = value => array(value).filter(entry => typeof entry === "string");
  const warKey = "web_accessible_resources_broad";
  const weights = rules.permissions.map(rule => {
    const label = rule.permission;
    const key = label.startsWith("web_accessible_resources") ? warKey : label.split(" / ")[0];
    return { key, points: rule.risk_weight, label };
  });

  function parseManifest(text) {
    const m = JSON.parse(text.replace(/^\uFEFF/, ""));
    if (!m || typeof m !== "object" || Array.isArray(m) ||
        ![2, 3].includes(m.manifest_version) || typeof m.name !== "string" ||
        !m.name.trim() || typeof m.version !== "string" || !m.version.trim()) {
      throw new Error("Expected a Chrome manifest with manifest_version 2 or 3, name and version.");
    }
    return m;
  }

  function openZip(bytes) {
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    if (bytes.length < 4) throw new Error("The package is too short.");
    let offset = 0;
    if (view.getUint32(0, true) === 0x34327243) {
      if (bytes.length < 12) throw new Error("Truncated CRX header.");
      const version = view.getUint32(4, true);
      if (version === 3) offset = 12 + view.getUint32(8, true);
      else if (version === 2 && bytes.length >= 16) {
        offset = 16 + view.getUint32(8, true) + view.getUint32(12, true);
      } else {
        throw new Error("Expected a complete CRX2 or CRX3 header.");
      }
    }
    if (offset > bytes.length - 4 || view.getUint32(offset, true) !== 0x04034b50) {
      throw new Error("The package has no readable ZIP payload.");
    }
    return bytes.subarray(offset);
  }

  function inspectPackage(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.byteLength > maxInput) {
      throw new Error("Choose a CRX or ZIP file up to 64 MiB.");
    }
    let textBytes = 0;
    let entryCount = 0;
    let skipped = 0;
    const filenames = new Set();
    const entries = fflate.unzipSync(openZip(bytes), {
      filter({ name, compression, size, originalSize }) {
        if (++entryCount > 25000) throw new Error("Too many archive entries.");
        if (name !== "manifest.json" && !/\.(?:m?js|cjs)$/i.test(name)) return false;
        if (name.startsWith("/") || name.split("/").some(part => ["..", ".", ""].includes(part)) ||
            /[\\\u0000-\u001f]/.test(name) || filenames.has(name)) {
          throw new Error("The package contains an ambiguous file path.");
        }
        filenames.add(name);
        const limit = name === "manifest.json" ? mib : 4 * mib;
        if ((compression !== 0 && compression !== 8) || Math.max(size, originalSize) > limit ||
            textBytes + Math.max(size, originalSize) > maxText) {
          if (name === "manifest.json") throw new Error("The manifest exceeds the supported size or compression limits.");
          skipped++;
          return false;
        }
        textBytes += Math.max(size, originalSize);
        return true;
      },
    });
    if (!Object.hasOwn(entries, "manifest.json")) throw new Error("No manifest.json at the ZIP root.");
    const manifest = parseManifest(decoder.decode(entries["manifest.json"]));
    const sources = {};
    for (const [name, bytes] of Object.entries(entries)) {
      if (name === "manifest.json") continue;
      try { sources[name] = decoder.decode(bytes); }
      catch { skipped++; }
    }
    return { manifest, sources, skipped };
  }

  function capabilitySet(m) {
    const required = strings(m.permissions);
    const optional = strings(m.optional_permissions);
    const contentHosts = array(m.content_scripts).flatMap(script => strings(script?.matches));
    const isHost = value => value === "<all_urls>" || value.includes("://");
    const hosts = [...strings(m.host_permissions), ...strings(m.optional_host_permissions),
      ...required.filter(isHost), ...optional.filter(isHost), ...contentHosts];
    const grants = new Set([...required, ...optional].filter(value => !isHost(value)));
    if (hosts.some(value => broad.has(value))) grants.add("<all_urls>");
    if (grants.has("declarativeNetRequestWithHostAccess")) grants.add("webRequest");
    const resources = array(m.web_accessible_resources);
    if ((m.manifest_version === 2 && resources.some(resource => typeof resource === "string")) ||
        resources.some(resource => strings(resource?.matches).some(value => broad.has(value)))) {
      grants.add(warKey);
    }
    return { grants, hosts: [...new Set(hosts)], contentHosts };
  }

  function score(manifest, { months = 0, changed = false, autoUpdate = true } = {}) {
    const { grants, hosts } = capabilitySet(manifest);
    const matched = weights.filter(weight => grants.has(weight.key));
    const bonuses = rules.toxic_combination_bonuses.filter(combo => combo.requires.every(key => grants.has(key)));
    const age = Math.max(0, Math.min(36, Number(months) || 0));
    const stale = autoUpdate && grants.has("<all_urls>") ? Math.round(age / 3) + (changed ? 8 : 0) : 0;
    const raw = [...matched.map(weight => weight.points), ...bonuses.map(combo => combo.bonus_pts), stale]
      .reduce((sum, points) => sum + points, 0);
    const total = Math.min(100, raw);
    const band = Object.entries(rules.severity_bands).find(([, [lo, hi]]) => total >= lo && total <= hi)[0];
    const csp = manifest.content_security_policy;
    const policy = typeof csp === "string" ? csp : csp?.extension_pages ?? "";
    const notes = [];
    if (manifest.background?.service_worker) notes.push("Service worker declared. Review its source and imports.");
    if (typeof policy === "string" && /unsafe-eval|\b(?:https?|wss?):/i.test(policy)) {
      notes.push("Extension page CSP contains a remote protocol or evaluation keyword. Check the browser's applicable policy.");
    }
    if (strings(manifest.optional_permissions).length || strings(manifest.optional_host_permissions).length) {
      notes.push("Score includes optional permissions as potential grants.");
    }
    return { total, raw, band, matched, bonuses, stale, hosts, notes };
  }

  function site(value) {
    try {
      const cleaned = value.trim();
      if (!cleaned) return null;
      const url = new URL(cleaned.includes("://") ? cleaned : "https:" + "//" + cleaned);
      return ["http:", "https:"].includes(url.protocol) && url.hostname &&
        !url.username && !url.password ? url : null;
    } catch { return null; }
  }

  function hostMatches(pattern, target) {
    if (pattern === "<all_urls>") return true;
    const match = /^(\*|https?):\/\/([^/]+)(\/.*)?$/.exec(pattern);
    if (!match || (match[1] !== "*" && target.protocol !== match[1] + ":")) return false;
    const host = match[2].toLowerCase();
    return host === "*" || host === target.hostname ||
      (host.startsWith("*.") && (target.hostname === host.slice(2) || target.hostname.endsWith(host.slice(1))));
  }

  function exposure(manifest, mode, targetInput, allowedInput = "") {
    const { grants, hosts, contentHosts } = capabilitySet(manifest);
    const target = site(targetInput);
    if (!target) throw new Error("Enter the hostname of a test site.");
    const allowed = allowedInput.split(/[\n,]/).map(site).filter(Boolean);
    const included = mode === "all" || (mode === "specific" && allowed.some(url => url.origin === target.origin));
    const hostGrant = included && hosts.some(pattern => hostMatches(pattern, target));
    const pageCode = hostGrant && contentHosts.some(pattern => hostMatches(pattern, target));
    const cookies = hostGrant && grants.has("cookies");
    const dom = pageCode || (hostGrant && grants.has("scripting"));
    const hostDependent = new Set(["<all_urls>", "cookies", "scripting", "webRequest"]);
    const passive = weights.filter(({ key }) => grants.has(key) && key !== "activeTab" && key !== "storage" &&
      (!hostDependent.has(key) || hostGrant));
    let points = passive.reduce((sum, rule) => sum + rule.points, 0);
    points += rules.toxic_combination_bonuses
      .filter(combo => hostGrant && combo.requires.every(key => grants.has(key)))
      .reduce((sum, combo) => sum + combo.bonus_pts, 0);
    return { mode, target: target.origin, hostGrant, cookies, dom, points: Math.min(100, points),
      temporary: grants.has("activeTab") || (mode === "click" && hosts.some(pattern => hostMatches(pattern, target))),
      independent: passive.filter(({ key }) => !hostDependent.has(key)).map(({ key }) => key) };
  }

  function entropy(text) {
    const counts = new Map();
    for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
    return [...counts.values()].reduce((sum, count) => {
      const p = count / text.length;
      return sum - p * Math.log2(p);
    }, 0);
  }

  function lint(sources) {
    const checks = [
      ["Cookie API reference", text => /\bchrome\s*\.\s*cookies\s*\.\s*getAll\b/.test(text)],
      ["Dynamic script element", text => /\bcreateElement\s*\(\s*["'`]\s*script\s*["'`]/i.test(text)],
      ["Hardcoded network endpoint", text => /\b(?:fetch|WebSocket)\s*\(\s*["'`](?:https?|wss?):\/\//i.test(text)],
      ["One-day or longer timer", text => {
        for (const match of text.matchAll(/\b(?:setTimeout\s*\([^\n]{0,400}?,\s*|(?:delayInMinutes|periodInMinutes)\s*:\s*)([\d_]+(?:\.\d+)?(?:e\+?\d+)?(?:\s*\*\s*[\d_]+){0,6})/gi)) {
          const delay = match[1].split("*").reduce((product, part) => product * Number(part.replaceAll("_", "")), 1);
          if (delay >= (match[0].startsWith("setTimeout") ? 86400000 : 1440)) return true;
        }
        return false;
      }],
      ["Long high-entropy encoded string", text => {
        for (const [token] of text.matchAll(/[a-z0-9+/=_-]{48,}/gi)) {
          const hex = /^[a-f0-9]+$/i.test(token);
          if (entropy(token) >= (hex ? 3.5 : 4.6)) return true;
        }
        return false;
      }],
    ];
    return Object.entries(sources).flatMap(([file, text]) =>
      checks.filter(([, found]) => found(text)).map(([signal]) => ({ file, signal })));
  }

  return { samples, maxInput, parseManifest, openZip, inspectPackage, score, exposure, lint };
})();
