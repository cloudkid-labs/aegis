import { spawnSync } from "node:child_process";
// Only these build-time advisories are reviewed. Fail closed on service errors/new IDs.
const reviewed = new Set([
  "GHSA-4x64-245j-54h4",
  "GHSA-2xp8-p559-r942",
  "GHSA-9j36-46c5-8qff",
]);
const r = spawnSync("yarn", ["audit", "--json"], {
  encoding: "utf8",
  maxBuffer: 8 * 1024 * 1024,
});
let summary = false;
for (const line of (r.stdout || "").trim().split("\n").filter(Boolean)) {
  const entry = JSON.parse(line);
  if (entry.type === "auditSummary") summary = true;
  if (entry.type === "auditAdvisory") {
    const a = entry.data.advisory;
    if (
      a.module_name !== "css-what" ||
      a.severity !== "moderate" ||
      !reviewed.has(a.url?.split("/").pop()) ||
      Date.now() >= Date.parse("2027-01-11T00:00:00Z")
    )
      throw Error("Unreviewed dependency advisory: " + a.url);
  }
}
if (!summary || ![0, 4].includes(r.status))
  throw Error("Dependency audit incomplete or new severity");
