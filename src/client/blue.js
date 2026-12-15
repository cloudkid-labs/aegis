// Blue Team reviews imported evidence only. Imported values are always text.
const ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const states = ["open", "in-progress", "mitigated", "verified"];

function mappingsFrom(text) {
  const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length > 200) throw Error("Use at most 200 advisory mappings.");
  const seen = new Set();
  return lines.map((line, index) => {
    const parts = line.split(",").map((part) => part.trim());
    if (parts.length !== 3 || parts.some((part) => !ID.test(part)))
      throw Error(`Mapping line ${index + 1}: use three inert IDs separated by commas.`);
    const [producer, sourceRuleId, advisoryId] = parts;
    const key = `${producer}:${sourceRuleId}`;
    if (seen.has(key)) throw Error(`Mapping line ${index + 1}: duplicate producer and rule.`);
    seen.add(key);
    return { producer, sourceRuleId, advisoryId };
  });
}

export async function blueTeam(id, { view, notice, title, el, link, appUrl, api, button, field, actor }) {
  const path = `scopes/${encodeURIComponent(id)}`;
  const first = await api(path + "/snapshots");
  title(first.domain + " · Blue Team review");
  notice.textContent = "Review is separate from domain enrollment, imports, and registration checks.";
  const root = el("div", null, view);
  root.className = "blue-team";
  link("Back to domain overview", appUrl({ scope: id }), el("p", null, root));
  el("p", `Approved root: ${first.domain}`, root);
  el("p", "Imported evidence is unverified. Coverage describes supplied records only; absence does not prove removal or remediation. Advisory matches are candidates, not confirmed risk.", root);

  let changing = false,
    reloadRequired = false;
  async function mutate(route, method, body) {
    if (changing || reloadRequired) throw Error("Reload this page before another change.");
    changing = true;
    try {
      await api(route, method, body);
      location.reload();
    } catch (error) {
      reloadRequired = true;
      throw Error(`${error.message} Reload before retrying; the result may have changed.`);
    } finally {
      changing = false;
    }
  }

  function snapshotText(s) {
    return `${s.source?.name ?? "Unknown source"} / ${s.source?.reference ?? "unknown"} · ID ${s.id} · observed ${s.observedAt ?? "unknown"} · coverage ${s.coverage?.status ?? "unknown"} (${s.coverage?.accepted ?? "?"} accepted, ${s.coverage?.excluded ?? "?"} excluded)`;
  }
  function source(label, s, parent) {
    if (!s?.id) {
      el("p", `${label}: source unavailable.`, parent);
      return;
    }
    el("p", `${label}: ${snapshotText(s)}`, parent);
    link(`Open ${label.toLowerCase()} snapshot`, appUrl({ snapshot: s.id }), el("p", null, parent));
  }

  // Page controls retain loaded rows on failure and never silently treat failure as empty.
  function pages(parent, route, label, empty, render, initial, valid = () => true, invalid = () => {}) {
    let cursor = "", started = false, busy = false;
    const seen = new Set();
    const rows = el("div", null, parent);
    rows.tabIndex = -1;
    const status = el("p", "Loading…", parent);
    status.setAttribute("role", "status");
    const more = button(`Load more ${label}`, load, parent);
    more.hidden = true;
    async function load() {
      if (busy) return;
      busy = true;
      status.textContent = `Loading ${label}…`;
      try {
        const page = !started && initial ? initial : await api(route + (cursor ? `?cursor=${encodeURIComponent(cursor)}` : ""));
        if (!valid(page)) {
          rows.replaceChildren();
          more.hidden = true;
          status.textContent = "Approval expired, was revoked, or changed. Reload to review current evidence.";
          invalid();
          return;
        }
        if (!Array.isArray(page.items) || (page.nextCursor != null && typeof page.nextCursor !== "string"))
          throw Error("Invalid page");
        if (page.nextCursor && seen.has(page.nextCursor)) throw Error("Repeated cursor");
        if (page.nextCursor) seen.add(page.nextCursor);
        page.items.forEach((item) => render(item, rows));
        if (!started && !rows.childElementCount) el("p", empty, rows);
        const wasStarted = started;
        started = true;
        cursor = page.nextCursor || "";
        more.hidden = !cursor;
        more.textContent = `Load more ${label}`;
        status.textContent = cursor ? `More ${label} available.` : `End of ${label}.`;
        if (wasStarted && more.hidden) rows.focus();
      } catch {
        status.textContent = `${label} unavailable. Loaded results are unchanged; retry.`;
        more.hidden = false;
        more.textContent = started ? `Retry more ${label}` : `Retry ${label}`;
      } finally {
        busy = false;
      }
    }
    return { load, more, rows };
  }

  const review = el("div", null, root);
  el("h3", "Blue Team review approval", review);
  const reviewContent = el("div", null, review);
  const rdap = el("div", null, root);
  el("h3", "Domain registration · independent RDAP permission", rdap);
  const rdapContent = el("div", null, rdap);
  const audit = el("div", null, root);
  el("h3", "Scoped audit history", audit);
  const auditList = pages(audit, path + "/blue/audit", "audit events", "No audit events in this scope.", (entry, parent) => {
    el("p", `${entry.at} · ${entry.actor} · ${entry.action} · grant ${entry.grantId}${entry.ordinal == null ? "" : ` · occurrence #${entry.ordinal}`} ${entry.status ? `· ${entry.status}` : ""}`, parent);
  });

  function approvalForm() {
    el("p", `Named operator: ${actor}. Select one unexpired inventory and one SARIF report from this root. Approval covers only that pair and the mappings below; it does not authorize testing or provider checks.`, reviewContent);
    const inventoryLabel = el("label", "Inventory snapshot ", reviewContent),
      inventory = el("select", null, inventoryLabel),
      reportLabel = el("label", "SARIF report snapshot ", reviewContent),
      report = el("select", null, reportLabel);
    el("option", "Choose inventory snapshot", inventory).value = "";
    el("option", "Choose SARIF report snapshot", report).value = "";
    const selected = new Map();
    const selection = el("div", null, reviewContent);
    selection.setAttribute("aria-live", "polite");
    const mapLabel = el("label", "Optional advisory mappings (producer, rule ID, advisory ID; one per line)", reviewContent),
      mappings = el("textarea", null, mapLabel);
    mappings.rows = 4;
    mappings.placeholder = "fixture,missing-header,CVE-2026-1234";
    el("p", "Example: fixture,missing-header,CVE-2026-1234. Up to 200 exact ID triples; no inferred matches or outbound advisory requests. Mappings remain in this browser until you approve.", reviewContent);
    const confirmation = el("label", `I, ${actor}, approve review of the selected pair and these mappings. `, reviewContent),
      confirm = el("input", null, confirmation);
    confirm.type = "checkbox";
    function showSelection() {
      confirm.checked = false;
      selection.replaceChildren();
      if (selected.has(inventory.value)) source("Inventory", selected.get(inventory.value), selection);
      if (selected.has(report.value)) source("Report", selected.get(report.value), selection);
      if (inventory.value || report.value)
        el("p", "Coverage may be incomplete. The review cannot establish domain completeness, ownership, reachability or a fix.", selection);
    }
    inventory.addEventListener("change", showSelection);
    report.addEventListener("change", showSelection);
    mappings.addEventListener("input", () => { confirm.checked = false; });
    button("Approve selected pair", async () => {
      if (!inventory.value || !report.value) throw Error("Choose both snapshots before approval.");
      if (!confirm.checked) throw Error("Confirm your named approval of this pair first.");
      const submitted = { confirm: true, inventoryId: inventory.value, reportId: report.value, mappings: mappingsFrom(mappings.value) };
      inventory.disabled = report.disabled = mappings.disabled = confirm.disabled = snapshots.more.disabled = true;
      await mutate(path + "/blue", "POST", submitted);
    }, reviewContent);
    const snapshots = pages(reviewContent, path + "/snapshots", "snapshots", "No snapshots available. Import inventory and SARIF on the domain overview.", (s) => {
      if (!s?.id || !["complete", "partial"].includes(s.coverage?.status)) return;
      const select = s.format === "aegis-observations-v1" ? inventory : s.format === "sarif-2.1.0" ? report : null;
      if (!select) return;
      selected.set(s.id, s);
      el("option", snapshotText(s), select).value = s.id;
    }, first);
    return snapshots.load();
  }

  function queue(page) {
    const grant = page.grant;
    el("p", `Approval ${grant.id} · operator ${grant.actor} · approved ${grant.at} · expires ${grant.expiresAt}`, reviewContent);
    if (grant.disabled) {
      el("p", "This approval is blocked and its review queue is unavailable. Revoke it before approving a new pair.", reviewContent);
    } else {
      el("h4", "Currently approved pair", reviewContent);
      source("Inventory", grant.inventory, reviewContent);
      source("Report", grant.report, reviewContent);
      el("p", "Source coverage may be incomplete. Findings and advisory candidates are imported/unverified, not confirmed risk. Remediation states are human attestations, not automatic fixes.", reviewContent);
    }
    button("Revoke review approval", () => mutate(path + "/blue/" + encodeURIComponent(grant.id), "DELETE"), reviewContent);
    if (grant.disabled) return;

    el("h4", "Prioritized report queue", reviewContent);
    const queueList = pages(reviewContent, path + "/blue", "queue items", "No accepted findings in the approved report.", (item, parent) => {
      const row = el("details", null, parent);
      row.dataset.blueItem = String(item.ordinal);
      el("summary", `#${item.ordinal} · ${item.priority ?? "unknown"} priority · ${item.severity ?? "unknown"} severity · ${item.sourceRuleId || "unidentified rule"}`, row);
      el("p", `Producer ${item.producer ?? "unknown"} · rule ${item.sourceRuleId || "unidentified"} · location ${item.location ?? "unknown"}${item.parameter ? ` · parameter ${item.parameter}` : ""} · ${item.uncertain ? "uncertain identity" : "source-reported identity"}`, row);
      el("p", item.matchedHost ? `Matched inventory host: ${item.matchedHost}` : "Matched inventory host: no exact match in supplied inventory.", row);
      el("p", item.advisoryId ? `Advisory candidate: ${item.advisoryId} (operator-supplied exact match; not confirmed risk).` : "Advisory candidate: no exact operator-supplied match.", row);
      el("p", `Remediation: ${item.state} · version ${item.version}${item.evidenceRef ? ` · evidence ID ${item.evidenceRef}` : ""}`, row);
      const stateLabel = el("label", `Remediation state #${item.ordinal} `, row),
        state = el("select", null, stateLabel);
      for (const value of states) el("option", value, state).value = value;
      state.value = item.state;
      const evidence = field(`Evidence ID #${item.ordinal} (not a URL)`, "text", row);
      evidence.maxLength = 96;
      evidence.value = item.evidenceRef ?? "";
      button("Save remediation", async () => {
        if (!ID.test(evidence.value)) throw Error("Evidence ID must be 1–96 letters, numbers, dots, underscores or hyphens; start with a letter or number.");
        await mutate(`${path}/blue/${encodeURIComponent(grant.id)}/items/${encodeURIComponent(item.ordinal)}`, "PATCH", { version: item.version, state: state.value, evidenceRef: evidence.value });
      }, row);
      const history = el("div", null, row);
      let historyOpened = false;
      button("Read remediation history", async (control) => {
        if (historyOpened) return;
        historyOpened = true;
        control.hidden = true;
        const list = pages(history, `${path}/blue/${encodeURIComponent(grant.id)}/items/${encodeURIComponent(item.ordinal)}/history`, "history entries", "No remediation history for this occurrence.", (event, target) => {
          el("p", `Version ${event.version} · ${event.state} · evidence ID ${event.evidenceRef} · ${event.actor} · ${event.at}`, target);
        });
        await list.load();
      }, row);
    }, page, (next) => next.grant?.id === grant.id && !next.grant.disabled, () => { reviewContent.replaceChildren(); el("p", "Approval expired, was revoked, or changed. Reload to review current evidence.", reviewContent); });
    queueList.load();
  }

  async function loadReview() {
    try {
      const page = await api(path + "/blue");
      if (page.grant) queue(page);
      else await approvalForm();
    } catch (error) {
      el("p", `Review status unavailable: ${error.message}. Reload to retry; no approval is assumed.`, reviewContent);
    }
  }
  async function loadRdap() {
    try {
      const status = await api(path + "/rdap");
      el("p", "Verisign RDAP checks are separate, read-only, and off by default. Only scheduled server work may check the exact enrolled two-label .com or .net root; opening this page and importing evidence do not fetch the provider.", rdapContent);
      el("p", status.eligible ? "Root eligibility: eligible for this provider." : "Root eligibility: not eligible; no new registration permission can be approved.", rdapContent);
      el("p", status.termsApproved ? "Provider terms gate: approved by deployment configuration." : "Provider terms gate: blocked. Deployment-side provider terms and limits must be approved before any check or new permission.", rdapContent);
      if (status.grant) {
        const grant = status.grant;
        el("p", `Registration permission ${grant.id} · operator ${grant.actor} · approved ${grant.at} · expires ${grant.expiresAt}. ${status.termsApproved && status.eligible && !grant.disabled ? "Scheduled checks remain subject to server policy." : "Checks are blocked; this permission can still be revoked."}`, rdapContent);
        button("Revoke registration permission", () => mutate(path + "/rdap/" + encodeURIComponent(grant.id), "DELETE"), rdapContent);
      } else if (status.eligible && status.termsApproved) {
        el("p", `Named operator ${actor}: approval permits only scheduled passive registration checks; it does not approve review of a snapshot pair.`, rdapContent);
        button("Approve registration permission", () => mutate(path + "/rdap", "POST", { confirm: true }), rdapContent);
      } else {
        el("p", "No active registration permission.", rdapContent);
      }
      if (status.latest) {
        const latest = status.latest;
        el("p", `Latest check: ${latest.at} · outcome ${latest.outcome} · registered ${latest.registeredAt ?? "unavailable"} · registration expires ${latest.registrationExpiresAt ?? "unavailable"}`, rdapContent);
      } else el("p", "No registration check outcome available.", rdapContent);
    } catch (error) {
      el("p", `Registration status unavailable: ${error.message}. No permission is assumed.`, rdapContent);
    }
  }
  await Promise.all([loadReview(), loadRdap(), auditList.load()]);
}
