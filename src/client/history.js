// R6/R7 read-only history. Helpers are injected from inventory.js; all API
// text is rendered as text nodes and only app-owned snapshot links are made.
const SNAPSHOT_PAGE = 5;
const EVIDENCE_PAGE = 50;
const MAX_EVIDENCE = 200;
const COVERAGE = new Set(["complete", "partial", "unavailable"]);

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const text = (v) => (typeof v === "string" && v.length ? v : null);
const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
const shown = (v) => text(v) ?? (typeof v === "number" ? String(v) : "unknown");

function normalizeHost(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.trim().toLowerCase();
  if (
    !value ||
    value.length > 253 ||
    /[\s/?#@:*\[\]%_]/.test(value) ||
    value.startsWith(".") ||
    value.includes("..")
  )
    return null;
  let host;
  try {
    host = new URL("https://" + value).hostname.replace(/\.$/, "");
  } catch {
    return null;
  }
  if (
    !host ||
    host !== value.replace(/\.$/, "") ||
    !host.split(".").every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  )
    return null;
  return host;
}

function hostFromLocation(location) {
  if (!text(location)) return null;
  try {
    const url = new URL(location);
    return ["http:", "https:"].includes(url.protocol)
      ? url.hostname.toLowerCase().replace(/\.$/, "") || null
      : null;
  } catch {
    return null;
  }
}

const timeOf = (value) => {
  const parsed = Date.parse(value ?? "");
  return Number.isFinite(parsed) ? parsed : null;
};

function chronological(a, b) {
  const ao = timeOf(a.observedAt),
    bo = timeOf(b.observedAt);
  if (ao !== null && bo !== null && ao !== bo) return ao - bo;
  const byObserved = String(a.observedAt ?? "").localeCompare(String(b.observedAt ?? ""));
  if (byObserved) return byObserved;
  const ai = timeOf(a.importedAt),
    bi = timeOf(b.importedAt);
  if (ai !== null && bi !== null && ai !== bi) return ai - bi;
  const byImported = String(a.importedAt ?? "").localeCompare(String(b.importedAt ?? ""));
  return byImported || String(a.id).localeCompare(String(b.id));
}

function validSnapshot(row, scopeId) {
  if (!isObject(row)) return null;
  const id = text(row.id),
    accepted = count(row.coverage?.accepted),
    excluded = count(row.coverage?.excluded),
    status = text(row.coverage?.status);
  if (
    !id ||
    row.scopeId !== scopeId ||
    !text(row.source?.name) ||
    !text(row.source?.reference) ||
    !text(row.observedAt) ||
    accepted === null ||
    excluded === null ||
    !COVERAGE.has(status)
  )
    return null;
  return {
    id,
    scopeId,
    format: text(row.format),
    source: { name: row.source.name, reference: row.source.reference },
    observedAt: row.observedAt,
    importedAt: text(row.importedAt),
    coverage: { status, accepted, excluded },
  };
}

export async function hostTimeline(parent, scopeId, { el, link, appUrl, api, button, field }) {
  const scopeKey = typeof scopeId === "string" ? scopeId : "";
  let sequence = 0,
    currentHost = null,
    cursor = null,
    loadedPage = false,
    busy = false;
  let snapshots = [];
  const evidence = new Map();

  el("h3", "Host timeline", parent);
  el(
    "p",
    "Enter a host exactly as imported. History is built only from snapshots in this scope. Absence means not observed in loaded evidence, not removed.",
    parent,
  );
  const controls = el("div", null, parent);
  const hostInput = field("Host", "text", controls);
  hostInput.setAttribute("autocomplete", "off");
  const showButton = button("Show host history", () => run(true), controls);
  el(
    "p",
    "Snapshot counts show submitted (accepted + excluded), accepted and excluded for the supplied collection. Per-producer submitted and excluded counts are unknown unless a finding row names its producer; a source name alone does not prove tool execution.",
    parent,
  );
  const status = el("p", "Enter a host to load its timeline.", parent);
  status.setAttribute("aria-live", "polite");
  const error = el("p", "", parent);
  error.hidden = true;
  error.setAttribute("role", "alert");
  const results = el("div", null, parent);
  results.setAttribute("tabindex", "-1");
  const moreButton = button("Load more snapshots", () => run(false), parent);
  moreButton.hidden = true;
  if (!scopeKey) {
    error.textContent = "Host timeline unavailable: scope is missing.";
    error.hidden = false;
    showButton.disabled = true;
  }
  hostInput.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      showButton.click();
    }
  });

  function fail(message) {
    error.textContent = message;
    error.hidden = false;
  }

  function snapshotCounts(snap) {
    const { accepted, excluded, status: coverage } = snap.coverage;
    return `Snapshot counts: submitted ${accepted + excluded} · accepted ${accepted} · excluded ${excluded} · coverage ${coverage}`;
  }

  function producerLine(snap, state) {
    if (snap.format === "aegis-observations-v1")
      return "Per producer: unknown. Source name alone does not prove tool execution.";
    if (snap.format !== "sarif-2.1.0" || state?.kind === "error" || state?.kind === "unavailable")
      return "Per producer: unknown (evidence unavailable).";
    if (!state) return "Per producer: loading.";
    const scanned = [...state.producerScanned.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, n]) => `${name}: ${n}`)
      .join(" · ");
    const scopeNote = state.complete
      ? "Submitted or excluded per producer: unknown; the snapshot excluded total is not assigned to a producer."
      : "Scan truncated, so per-producer accepted totals are unknown beyond loaded rows. Submitted or excluded per producer: unknown.";
    return `Per producer in ${state.complete ? "accepted finding rows" : "loaded finding rows"}: ${scanned || "none"} · ${scopeNote}`;
  }

  function render() {
    results.replaceChildren();
    if (!loadedPage) return;
    if (!snapshots.length) {
      el("p", "No snapshots in this scope yet. Import a collection before building a host timeline.", results);
      status.textContent = "No snapshots loaded.";
      return;
    }
    const ordered = [...snapshots].sort(chronological);
    let incomplete = false,
      observedSnapshots = 0,
      earlierComplete = true,
      previousMatched = false;
    for (const snap of ordered) {
      const state = evidence.get(snap.id);
      const usable = state && (state.kind === "complete" || state.kind === "truncated");
      const matched = usable ? state.matched.length > 0 : false;
      if (matched) observedSnapshots++;
      const entry = el("div", null, results);
      el("h4", `${snap.observedAt} · ${snap.source.name} / ${snap.source.reference}`, entry);
      const linkRow = el("p", null, entry);
      link("Open snapshot", appUrl({ snapshot: snap.id }), linkRow);
      el("p", snapshotCounts(snap), entry);
      el("p", producerLine(snap, state), entry);
      if (!state) {
        el("p", "Loading evidence…", entry);
        incomplete = true;
      } else if (state.kind === "unavailable") {
        el("p", "Evidence unavailable for this snapshot (coverage unavailable); not shown as zero.", entry);
        incomplete = true;
      } else if (state.kind === "unknown") {
        el("p", "Evidence format unknown for this snapshot; host history unavailable for this snapshot.", entry);
        incomplete = true;
      } else if (state.kind === "error") {
        el("p", "Evidence unavailable for this snapshot (failed or expired); not treated as zero.", entry);
        incomplete = true;
      } else {
        if (state.kind === "truncated") incomplete = true;
        el(
          "p",
          `Evidence scanned: ${state.scanned} of ${snap.coverage.accepted} accepted rows.${state.kind === "truncated" ? " Scan truncated at 200 rows; later rows were not checked." : ""}`,
          entry,
        );
        if (!matched) {
          el(
            "p",
            state.kind === "truncated"
              ? "Host not found in scanned rows for this snapshot. Scan truncated, so absence is not removal."
              : "Host not observed in this snapshot's scanned evidence. Absence is not removal.",
            entry,
          );
        } else {
          const label = !earlierComplete
            ? "Observed"
            : observedSnapshots > 1 && previousMatched
              ? "Still observed in loaded history"
              : observedSnapshots > 1
                ? "Observed again in loaded history"
                : "First seen in loaded history";
          const list = el("ul", null, entry);
          for (const row of state.matched) {
            const record = `Accepted record #${row.ordinal + 1}`;
            const attribution = `${snap.source.name} / ${snap.source.reference} · observed ${snap.observedAt}`;
            el(
              "li",
              row.kind === "observation"
                ? `${label} · ${record} · ${row.observationKind} · ${row.host} · ${attribution}`
                : `${label} · ${record} · producer ${row.producer ?? "unknown"} · rule ${row.sourceRuleId ?? "unidentified"} · ${row.location} · severity ${row.severity ?? "unknown"}${row.parameter ? ` · parameter ${row.parameter}` : ""} · ${attribution}`,
              list,
            );
          }
        }
      }
      if (state?.kind !== "complete") earlierComplete = false;
      previousMatched = matched;
    }
    status.textContent =
      `Loaded ${snapshots.length} snapshot${snapshots.length === 1 ? "" : "s"}. ` +
      `Host observed in ${observedSnapshots} loaded snapshot${observedSnapshots === 1 ? "" : "s"}.` +
      (incomplete ? " Some snapshot evidence is unavailable, unknown, or truncated; absence there is unknown." : "");
  }

  async function loadEvidence(snap, mySequence) {
    if (snap.coverage.status === "unavailable")
      return { kind: "unavailable", matched: [], scanned: 0 };
    const isObservations = snap.format === "aegis-observations-v1";
    const isFindings = snap.format === "sarif-2.1.0";
    if (!isObservations && !isFindings)
      return { kind: "unknown", matched: [], scanned: 0 };
    const endpoint = isObservations ? "observations" : "findings";
    const matched = [];
    const producerScanned = new Map();
    let scanned = 0,
      pageCursor = "",
      previousCursor = null,
      complete = false;
    try {
      while (scanned < MAX_EVIDENCE) {
        const limit = Math.min(EVIDENCE_PAGE, MAX_EVIDENCE - scanned);
        const page = await api(
          `snapshots/${encodeURIComponent(snap.id)}/${endpoint}?limit=${limit}` +
            (pageCursor ? `&cursor=${encodeURIComponent(pageCursor)}` : ""),
        );
        if (mySequence !== sequence) return { kind: "stale", matched: [], scanned };
        if (!isObject(page) || !Array.isArray(page.items)) throw Error("invalid page");
        const nextCursor =
          page.nextCursor === null || page.nextCursor === undefined || text(page.nextCursor)
            ? page.nextCursor ?? null
            : undefined;
        if (nextCursor === undefined) throw Error("invalid cursor");
        const rows = page.items.slice(0, limit);
        for (const row of rows) {
          scanned++;
          if (!isObject(row) || row.snapshotId !== snap.id) throw Error("scope mismatch");
          const ordinal = count(row.ordinal);
          if (ordinal === null) throw Error("invalid ordinal");
          if (isObject(row.asset) && row.asset.scopeId !== undefined && row.asset.scopeId !== scopeKey)
            throw Error("scope mismatch");
          if (
            isObject(row.source) &&
            ((row.source.name !== undefined && row.source.name !== snap.source.name) ||
              (row.source.reference !== undefined && row.source.reference !== snap.source.reference))
          )
            throw Error("source mismatch");
          if (row.observedAt !== undefined && row.observedAt !== snap.observedAt)
            throw Error("observedAt mismatch");
          if (isObservations) {
            const host = normalizeHost(text(row.host) ?? "");
            if (!host || !text(row.kind)) throw Error("invalid observation");
            if (host === currentHost)
              matched.push({ kind: "observation", ordinal, host, observationKind: row.kind });
          } else {
            const producer = text(row.producer) ?? "unknown";
            producerScanned.set(producer, (producerScanned.get(producer) ?? 0) + 1);
            if (!text(row.location)) throw Error("invalid finding");
            if (hostFromLocation(row.location) === currentHost)
              matched.push({
                kind: "finding",
                ordinal,
                producer: text(row.producer),
                sourceRuleId: text(row.sourceRuleId),
                location: row.location,
                parameter: text(row.parameter),
                severity: text(row.severity),
              });
          }
        }
        if (!nextCursor) {
          complete =
            page.items.length <= limit &&
            (snap.coverage.accepted === 0 || scanned >= snap.coverage.accepted);
          break;
        }
        if (scanned >= snap.coverage.accepted && snap.coverage.accepted > 0) {
          complete = true;
          break;
        }
        if (!rows.length || nextCursor === previousCursor || scanned >= MAX_EVIDENCE) break;
        previousCursor = pageCursor;
        pageCursor = nextCursor;
      }
    } catch {
      if (mySequence !== sequence) return { kind: "stale", matched: [], scanned };
      return { kind: "error", matched: [], scanned, producerScanned };
    }
    if (scanned >= snap.coverage.accepted && snap.coverage.accepted > 0) complete = true;
    return {
      kind: complete ? "complete" : "truncated",
      complete,
      matched,
      scanned,
      producerScanned,
    };
  }

  async function run(reset) {
    if (busy || !scopeKey) return;
    busy = true;
    const mySequence = ++sequence;
    error.textContent = "";
    error.hidden = true;
    try {
      if (reset) {
        const host = normalizeHost(hostInput.value);
        if (!host) {
          currentHost = null;
          snapshots = [];
          evidence.clear();
          cursor = null;
          loadedPage = false;
          moreButton.hidden = true;
          render();
          fail("Enter a host name only (no URL, port, wildcard, or path).");
          status.textContent = "Enter a host to load its timeline.";
          hostInput.focus();
          return;
        }
        currentHost = host;
        snapshots = [];
        evidence.clear();
        cursor = "";
        loadedPage = false;
        moreButton.hidden = true;
        render();
        status.textContent = "Loading host history…";
      } else if (!currentHost) {
        fail("Enter a host name only (no URL, port, wildcard, or path).");
        hostInput.focus();
        return;
      }
      const page = await api(
        `scopes/${encodeURIComponent(scopeKey)}/snapshots?limit=${SNAPSHOT_PAGE}` +
          (cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""),
      );
      if (mySequence !== sequence) return;
      if (!isObject(page) || !Array.isArray(page.items)) throw Error("invalid page");
      const nextCursor =
        page.nextCursor === null || page.nextCursor === undefined || text(page.nextCursor)
          ? page.nextCursor ?? null
          : undefined;
      if (nextCursor === undefined) throw Error("invalid page");
      const fresh = page.items.map((row) => validSnapshot(row, scopeKey));
      const seen = new Set(snapshots.map((s) => s.id));
      if (fresh.some((s) => !s)) throw Error("invalid snapshot");
      const freshIds = new Set();
      for (const s of fresh) {
        if (seen.has(s.id) || freshIds.has(s.id)) throw Error("duplicate snapshot");
        freshIds.add(s.id);
      }
      snapshots = [...snapshots, ...fresh];
      cursor = nextCursor;
      loadedPage = true;
      moreButton.hidden = !cursor;
      render();
      for (const snap of fresh) {
        if (mySequence !== sequence) return;
        const state = await loadEvidence(snap, mySequence);
        if (mySequence !== sequence || state.kind === "stale") return;
        evidence.set(snap.id, state);
        render();
      }
      if (!reset && !cursor) results.focus();
    } catch {
      if (mySequence !== sequence) return;
      fail(
        reset
          ? "Host timeline unavailable. No results are shown as zero; try again."
          : "More snapshots unavailable. Loaded snapshots are unchanged; try again.",
      );
      if (!loadedPage) {
        moreButton.hidden = true;
        status.textContent = "Host timeline unavailable.";
        render();
      }
    } finally {
      if (mySequence === sequence) busy = false;
    }
  }

  render();
}

export async function legacyHistory(parent, { el, api, button }) {
  let cursor = "",
    sequence = 0,
    loaded = false;
  const list = el("div", null, parent);
  list.setAttribute("tabindex", "-1");
  const error = el("p", "", parent);
  error.hidden = true;
  error.setAttribute("role", "alert");
  const more = button("Load more", load, parent);
  more.hidden = true;
  const retry = button("Retry legacy history", load, parent);
  retry.hidden = true;

  async function load(sourceButton) {
    const mySequence = ++sequence;
    error.textContent = "";
    error.hidden = true;
    retry.hidden = true;
    try {
      const page = await api("scans?cursor=" + encodeURIComponent(cursor));
      if (mySequence !== sequence) return;
      if (!isObject(page) || !Array.isArray(page.scans)) throw Error("invalid page");
      for (const scan of page.scans) {
        const row = isObject(scan) ? scan : {};
        const notes = [];
        if (row.timeoutRecorded === true) notes.push("local timeout recorded");
        if (shown(row.status) === "cancelled") notes.push("local cancellation");
        else if (!notes.length && shown(row.status) === "failed")
          notes.push("local failure recorded");
        notes.push("termination unknown");
        el(
          "p",
          `${shown(row.id)} · ${shown(row.phase)} · ${shown(row.status)} · ${shown(row.created_at)} · ${notes.join(" · ")}`,
          list,
        );
      }
      if (!loaded && !list.childElementCount) el("p", "No legacy scans.", list);
      loaded = true;
      cursor = text(page.nextCursor) ?? "";
      more.hidden = !cursor;
      if (sourceButton?.hidden) list.focus();
    } catch {
      if (mySequence !== sequence) return;
      error.textContent = "Legacy history unavailable. No scans are shown as zero; try again.";
      error.hidden = false;
      retry.hidden = Boolean(cursor);
      more.hidden = !cursor;
    }
  }

  await load();
}
