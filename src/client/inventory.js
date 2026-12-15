// Browser view never follows an imported URI. Only app-owned links and API routes.
import { NATIVE_PRODUCERS, parseNativeReport } from "./native-reports";
import { hostTimeline, legacyHistory } from "./history.js";
import { blueTeam } from "./blue.js";
const query = new URLSearchParams(location.search);
const view = document.querySelector("#view"),
  heading = document.querySelector("#heading"),
  notice = document.querySelector("#notice");
function el(tag, text, parent = view) {
  const node = document.createElement(tag);
  if (text != null) node.textContent = text;
  parent.append(node);
  return node;
}
function link(text, href, parent = view) {
  const a = el("a", text, parent);
  a.href = href;
  return a;
}
function appUrl(params) {
  return "/?" + new URLSearchParams(params);
}
function title(text) {
  heading.textContent = text;
  document.title = text + " · Aegis";
  heading.focus();
}
function report(error) {
  notice.textContent = error.message;
}
function button(text, work, parent = view) {
  const b = el("button", text, parent);
  b.type = "button";
  b.addEventListener("click", async () => {
    if (b.disabled) return;
    b.disabled = true;
    try {
      await work(b);
    } catch (e) {
      report(e);
    } finally {
      b.disabled = false;
    }
  });
  return b;
}
function field(label, type, parent) {
  const l = el("label", label + " ", parent),
    i = el("input", null, l);
  i.type = type;
  return i;
}
async function api(path, method = "GET", body, headers = {}) {
  const r = await fetch("/api/" + path, {
    method,
    headers: { "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const v = await r.json();
  if (!r.ok) {
    if (r.status === 401) {
      view.replaceChildren();
      link("Sign in again", "/auth/google/start");
    }
    throw Error(
      r.status === 401
        ? "Session expired or access removed."
        : v.error || "Data unavailable.",
    );
  }
  return v;
}
function pager(path, parent, render, empty) {
  let cursor = "",
    busy = false;
  const rows = el("div", null, parent),
    next = button("Load more", load, parent);
  next.hidden = true;
  async function load() {
    if (busy) return;
    busy = true;
    try {
      const p = await api(
        path +
          (cursor
            ? (path.includes("?") ? "&" : "?") +
              "cursor=" +
              encodeURIComponent(cursor)
            : ""),
      );
      p.items.forEach((x) => render(x, rows));
      if (!rows.childElementCount) el("p", empty, rows);
      cursor = p.nextCursor;
      next.hidden = !cursor;
    } finally {
      busy = false;
    }
  }
  return load();
}
const reviewStates = ["unreviewed", "needs-review", "accepted", "dismissed"];
function reviewControls(f, parent, save) {
  const label = el("label", "Review state ", parent),
    select = el("select", null, label);
  for (const state of reviewStates) el("option", state, select).value = state;
  select.value = f.reviewState;
  button(
    "Save review",
    async () => {
      await save(select.value);
      notice.textContent = "Review saved.";
    },
    parent,
  );
}
function sample() {
  title("example.com · Inventory snapshot");
  notice.textContent =
    "Local sample · Synthetic records · 11 Dec 2026, 10:00 UTC";
  el("h3", "2 hostnames observed. 1 first seen.");
  el(
    "p",
    "Coverage: partial. One out-of-scope name excluded. Absence does not prove removal.",
  );
  for (const [name, status] of [
    ["docs.example.com", "First seen"],
    ["www.example.com", "Still observed"],
  ]) {
    const d = el("details");
    el("summary", `${name} · ${status}`, d);
    el(
      "p",
      "Sample certificate metadata · record cert-02 · reachability unknown.",
      d,
    );
  }
  const d = el("details");
  el("summary", "Needs review · missing-content-type-options", d);
  el(
    "p",
    "https://www.example.com/ · Sample SARIF · source severity: low. Source reported header absent. Verify deployment configuration.",
    d,
  );
  el("p", "Fingerprint: fixture-missing-header · observed 11 Dec 2026.", d);
  reviewControls({ reviewState: "needs-review" }, d, async (state) =>
    el("p", "Sample history: " + state + " (local only)", d),
  );
  const doc = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "sample" } },
        properties: {
          coverage: "partial",
          exportScope: "full sample snapshot",
        },
        results: [
          {
            ruleId: "missing-content-type-options",
            level: "note",
            message: { text: "Sample: source reported header absent." },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "https://www.example.com/" },
                },
              },
            ],
          },
        ],
      },
    ],
  };
  const a = link(
    "Download sample SARIF",
    URL.createObjectURL(
      new Blob([JSON.stringify(doc)], { type: "application/sarif+json" }),
    ),
  );
  a.download = "aegis-sample.sarif";
}
async function home() {
  title("Domain inventory");
  notice.textContent =
    "Select an enrolled domain to inspect source coverage or import observations.";
  el("h3", "Enrolled domains");
  await pager(
    "scopes",
    view,
    (s, p) => link(s.domain, appUrl({ scope: s.scopeId }), el("p", null, p)),
    "No domains yet. Enroll an approved root, then import observations.",
  );
  const root = field("Approved root domain", "text", view);
  button("Enroll domain", async () => {
    const s = await api("scopes", "POST", { domain: root.value });
    location.assign(appUrl({ scope: s.scopeId }));
  });
  link("Read-only legacy history", appUrl({ legacy: "1" }), el("p"));
}
async function scopeView(id) {
  const path = "scopes/" + encodeURIComponent(id),
    list = await api(path + "/snapshots");
  title(list.domain + " · Snapshots");
  notice.textContent = "Coverage describes the supplied records only.";
  link("Blue Team review and registration", appUrl({ scope: id, blue: "1" }), el("p"));
  el("h3", "Import observations or SARIF");
  const instructions = el("details");
  el("summary", "Accepted file format", instructions);
  el(
    "pre",
    JSON.stringify(
      {
        format: "aegis-observations-v1",
        source: { name: "inventory", reference: "record-01" },
        observedAt: new Date().toISOString(),
        records: [{ kind: "hostname", host: list.domain, value: list.domain }],
      },
      null,
      2,
    ),
    instructions,
  );
  el(
    "p",
    "For SARIF use format sarif-2.1.0 and log instead of records. File limit: 256 KiB; 200 records.",
    instructions,
  );
  const input = field("JSON envelope", "file", view);
  input.accept = "application/json,.json";
  let key = crypto.randomUUID();
  input.onchange = () => {
    key = crypto.randomUUID();
  };
  button("Import observations", async () => {
    const f = input.files[0];
    if (!f) throw Error("Choose a JSON envelope first.");
    if (f.size > 262144) throw Error("File exceeds 256 KiB.");
    input.disabled = true;
    notice.textContent = "Importing…";
    try {
      const body = JSON.parse(await f.text());
      const r = await api(path + "/imports", "POST", body, {
        "Idempotency-Key": key,
      });
      location.assign(appUrl({ snapshot: r.snapshotId }));
    } finally {
      input.disabled = false;
    }
  });
  el("h3", "Import native scanner report (offline)");
  el(
    "p",
    "Parsed locally in this browser. DNS classes, HTTP status and technology detail stay local only — local preview only — not stored. Publishing sends only supported hostname or SARIF projections, marked imported/unverified, with the coverage the server returns.",
  );
  const nativeSelectLabel = el("label", "Producer ", view),
    producerSelect = el("select", null, nativeSelectLabel);
  for (const p of NATIVE_PRODUCERS) el("option", p, producerSelect).value = p;
  const sourceRefInput = field("Source reference", "text", view),
    observedAtInput = field("Observed at", "text", view),
    nativeFile = field("Native report file", "file", view);
  observedAtInput.placeholder = "2026-12-11T10:00:00Z";
  nativeFile.accept = ".json,.jsonl";
  const reviewedHttp = [];
  let nativeEnvelope = null,
    lastNativeReview = "",
    nativeKey = null;
  let publishButton;
  let nativeSummary;
  function renderNative(result, producer) {
    nativeSummary.replaceChildren();
    const acceptedLocal =
      producer === "nuclei" ||
      producer === "zap-baseline" ||
      producer === "zap-full"
        ? result.findings.length
        : producer === "httpx" || producer === "katana"
          ? result.http.length
          : result.claims.length;
    el(
      "p",
      result.defects.length
        ? `Submitted ${result.submitted} · excluded ${result.excluded} · defects ${result.defects.length} · no records ready to publish`
        : `Submitted ${result.submitted} · accepted locally ${acceptedLocal} · excluded ${result.excluded} · defects ${result.defects.length}`,
      nativeSummary,
    );
    if (result.defects.length) {
      el(
        "p",
        "Defects: nothing was published. Fix the report and review again.",
        nativeSummary,
      );
      for (const d of result.defects)
        el(
          "p",
          `Record ${d.record ? d.record : "file"}: ${d.message}`,
          nativeSummary,
        );
    } else if (result.envelope) {
      el(
        "p",
        `Supported records ready to publish: ${acceptedLocal}. Local preview only — not stored until you publish.`,
        nativeSummary,
      );
    }
    if (!result.defects.length && producer === "subfinder" && result.claims.length) {
      el("h4", "Subfinder claims (local preview only — not stored)", nativeSummary);
      const claims = el("ul", null, nativeSummary);
      for (const claim of result.claims)
        el("li", `Record ${claim.record} · ${claim.host} · source ${claim.source ?? "not supplied"}`, claims);
    }
    if (result.dns.distinctHosts) {
      const d = result.dns;
      el(
        "p",
        `DNS distinct hosts ${d.distinctHosts} · IPv4-only ${d.ipv4Only} · IPv6-only ${d.ipv6Only} · both ${d.both} · no address evidence ${d.noAddress} (local preview only — not stored)`,
        nativeSummary,
      );
    }
    if (!result.defects.length && (producer === "httpx" || producer === "katana") && reviewedHttp.length) {
      el(
        "h4",
        "HTTP observations by location (local preview only — not stored)",
        nativeSummary,
      );
      const grouped = new Map();
      for (const o of reviewedHttp) {
        if (!grouped.has(o.location)) grouped.set(o.location, []);
        grouped.get(o.location).push(o);
      }
      for (const [location, entries] of grouped) {
        el(
          "p",
          `${location} — ${entries.length} observation(s)`,
          nativeSummary,
        );
        const known = entries.filter((o) => o.techState !== "missing").length,
          empty = entries.filter((o) => o.techState === "empty").length;
        el("p", `Technology list supplied: ${known}/${entries.length} · empty ${empty} · missing ${entries.length - known}`, nativeSummary);
        for (const o of entries)
          el(
            "p",
            `${o.observedAt} · ${o.producer} · status ${o.status ?? "unknown"} · tech ${o.techState}${o.techState === "present" ? ": " + o.tech.join(", ") : ""}`,
            nativeSummary,
          );
      }
    }
    if (result.findings.length) {
      el("h4", "Findings by producer and rule", nativeSummary);
      const grouped = new Map();
      for (const f of result.findings) {
        const k = f.producer + "\n" + (f.ruleId ?? "");
        grouped.set(k, (grouped.get(k) ?? 0) + 1);
      }
      for (const [k, n] of grouped) {
        const [producerName, ruleId] = k.split("\n");
        el(
          "p",
          `${producerName} · ${ruleId || "no rule"} · ${n}`,
          nativeSummary,
        );
      }
      if (result.uncertainRule || result.uncertainSeverity)
        el(
          "p",
          `Uncertain rule identity: ${result.uncertainRule} · uncertain severity: ${result.uncertainSeverity} (local counts)`,
          nativeSummary,
        );
    }
  }
  const resetNative = () => {
    nativeEnvelope = null;
    nativeKey = null;
    publishButton.disabled = true;
  };
  for (const control of [producerSelect, sourceRefInput, observedAtInput, nativeFile])
    control.addEventListener("change", resetNative);
  button("Review native report", async () => {
    const f = nativeFile.files[0];
    if (!f) throw Error("Choose a native report file first.");
    if (f.size > 262144) throw Error("File exceeds 256 KiB.");
    const result = parseNativeReport({
      producer: producerSelect.value,
      bytes: new Uint8Array(await f.arrayBuffer()),
      sourceRef: sourceRefInput.value,
      observedAt: observedAtInput.value,
      scopeDomain: list.domain,
    });
    const signature = [
      producerSelect.value,
      f.name,
      f.size,
      f.lastModified,
      sourceRefInput.value,
      observedAtInput.value,
    ].join("|");
    if (signature !== lastNativeReview) {
      lastNativeReview = signature;
      if (!result.defects.length && (producerSelect.value === "httpx" || producerSelect.value === "katana"))
        reviewedHttp.push(...result.http);
      nativeKey = result.envelope ? crypto.randomUUID() : null;
    }
    nativeEnvelope = result.envelope;
    if (nativeEnvelope && !nativeKey) nativeKey = crypto.randomUUID();
    publishButton.disabled = !nativeEnvelope;
    renderNative(result, producerSelect.value);
    if (result.defects.length)
      notice.textContent = "Native report has defects. Nothing was published.";
    else
      notice.textContent =
        "Native report reviewed locally. Nothing published yet.";
  });
  publishButton = el("button", "Publish supported records", view);
  publishButton.type = "button";
  publishButton.addEventListener("click", async () => {
    if (publishButton.disabled) return;
    if (!nativeEnvelope || !nativeKey) {
      report(Error("Review a native report first."));
      return;
    }
    const env = nativeEnvelope,
      key = nativeKey;
    publishButton.disabled = true;
    try {
      const r = await api(path + "/imports", "POST", env, {
        "Idempotency-Key": key,
      });
      location.assign(appUrl({ snapshot: r.snapshotId }));
    } catch (e) {
      report(e);
    } finally {
      publishButton.disabled = nativeEnvelope !== env ? true : !nativeEnvelope;
    }
  });
  publishButton.disabled = true;
  nativeSummary = el("div");
  nativeSummary.setAttribute("aria-live", "polite");
  el("h3", "Snapshot history");
  await pager(
    path + "/snapshots",
    view,
    (s, p) =>
      link(
        `${s.observedAt} · ${s.source.name} / ${s.source.reference} · ${s.coverage.status}`,
        appUrl({ snapshot: s.id }),
        el("p", null, p),
      ),
    "No snapshots yet. Import a local evidence file above.",
  );
  const timeline = el("details");
  el("summary", "Host timeline", timeline);
  await hostTimeline(el("div", null, timeline), id, { el, link, appUrl, api, button, field });
}
async function detail(id) {
  const path = "snapshots/" + encodeURIComponent(id),
    s = await api(path);
  title("Snapshot · " + s.source.name);
  notice.textContent = `${s.coverage.status} coverage · ${s.coverage.accepted} accepted · ${s.coverage.excluded} excluded`;
  link("Domain overview", appUrl({ scope: s.scopeId }));
  el(
    "p",
    `${s.source.reference} · ${s.observedAt} · imported/unverified by ${s.actor} · ${s.id}`,
  );
  const exportLink = link(
    "Download full snapshot SARIF",
    "/api/" + path + "/sarif",
  );
  exportLink.download = "";
  el("h3", "Compare snapshots");
  const baseline = el("select");
  baseline.setAttribute("aria-label", "Baseline snapshot");
  el("option", "Choose comparable baseline", baseline).value = "";
  await pager(
    "scopes/" + s.scopeId + "/snapshots",
    view,
    (b) => {
      if (
        b.id !== s.id &&
        b.source.name === s.source.name &&
        b.format === s.format
      ) {
        const opt = el(
          "option",
          b.observedAt + " · " + b.source.reference,
          baseline,
        );
        opt.value = b.id;
        opt.selected = b.id === query.get("baseline");
      }
    },
    "",
  );
  button("Compare", async () => {
    if (!baseline.value) throw Error("Choose a comparable baseline.");
    location.assign(appUrl({ snapshot: id, baseline: baseline.value }));
  });
  if (query.get("baseline")) {
    el(
      "p",
      "Absence is not removal. Compare only the two supplied collections.",
    );
    await pager(
      path + "/compare?baseline=" + encodeURIComponent(query.get("baseline")),
      view,
      (r, p) => el("p", r.change + " · " + r.label, p),
      "No comparable records.",
    );
    link("Baseline evidence", appUrl({ snapshot: query.get("baseline") }));
  }
  el("h3", "Evidence");
  const search = field("Filter loaded evidence", "search", view),
    message = el("p"),
    rows = el("div");
  function filter() {
    let n = 0;
    for (const child of rows.querySelectorAll("[data-record]")) {
      child.hidden = !child.textContent
        .toLowerCase()
        .includes(search.value.toLowerCase());
      if (!child.hidden) n++;
    }
    message.textContent =
      search.value && !n ? "No loaded evidence matches." : "";
  }
  search.oninput = filter;
  const obs = s.format === "aegis-observations-v1";
  await pager(
    path + (obs ? "/observations" : "/findings"),
    rows,
    (r, p) => {
      const d = el("details", null, p);
      d.dataset.record = "";
      el(
        "summary",
        obs
          ? r.host
          : (r.sourceRuleId || "Unidentified rule") + " · " + r.location,
        d,
      );
      el("p", r.summary, d);
      el(
        "p",
        `${s.source.name} / ${s.source.reference} · ${s.observedAt} · ${r.assetId || r.fingerprint}`,
        d,
      );
      if (!obs) {
        el(
          "p",
          `Source level: ${r.severity} · ${r.uncertain ? "Uncertain identity" : "Stable identity"}`,
          d,
        );
        const route = `scopes/${s.scopeId}/findings/${r.fingerprint}`,
          history = el("div", null, d);
        const load = async () => {
          history.replaceChildren();
          await pager(
            route + "/history",
            history,
            (v, x) =>
              el(
                "p",
                `${v.at}: ${v.actor} · ${v.previous} to ${v.reviewState}`,
                x,
              ),
            "No review history.",
          );
        };
        button("Read history", load, d);
        reviewControls(r, d, async (state) => {
          const updated = await api(route, "PATCH", {
            reviewState: state,
            version: r.version,
          });
          Object.assign(r, updated);
          await load();
        });
      }
      filter();
    },
    s.coverage.status === "unavailable"
      ? "Evidence unavailable for this collection."
      : "No accepted evidence in this snapshot.",
  );
}
async function main() {
  if (query.has("sample")) {
    document.querySelector("#session").hidden = true;
    return sample();
  }
  const me = await fetch("/auth/me").then((r) => r.json());
  if (!me.authenticated) {
    title("Evidence inventory");
    notice.textContent =
      "Sign in to import observations or open the local sample without credentials.";
    link("Import observations · sign in", "/auth/google/start");
    return;
  }
  const session = document.querySelector("#session");
  session.textContent = "Sign out · " + me.email;
  session.href = "/auth/logout";
  if (query.has("scope") && query.get("blue") === "1")
    return blueTeam(query.get("scope"), { view, notice, title, el, link, appUrl, api, button, field, actor: me.email });
  if (query.has("scope")) return scopeView(query.get("scope"));
  if (query.has("snapshot")) return detail(query.get("snapshot"));
  if (query.has("legacy")) {
    title("Legacy history");
    notice.textContent =
      "Read only. Stored status does not establish that a remote job stopped. Raw evidence withheld.";
    return legacyHistory(view, { el, api, button });
  }
  await home();
}
main().catch(report);
