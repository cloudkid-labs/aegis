import { expect, it } from "vitest";
import { project } from "./input";
import { sarif } from "./store";

it("V7 V8 groups projected SARIF by producer without exporting private input", async () => {
  const scope = { id: "scope", domain: "example.com" };
  const run = (name: string, ruleId: string) => ({
    tool: { driver: { name } },
    results: [
      {
        ruleId,
        message: { text: "private-message" },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: "https://private-user@example.com/private-path?q=private-value#private-fragment",
              },
            },
          },
        ],
      },
    ],
  });
  const data = await project(
    {
      format: "sarif-2.1.0",
      source: { name: "fixture", reference: "reference" },
      observedAt: "2026-12-11T10:00:00Z",
      log: {
        version: "2.1.0",
        runs: [run("alpha", "one"), run("beta", "two"), run("alpha", "three")],
      },
    },
    scope,
    "snapshot",
  );
  const log = sarif(
    {
      ...data,
      id: "snapshot",
      scopeId: scope.id,
      actor: "private-actor",
      importedAt: data.observedAt,
    },
    data.findings,
  );
  expect(log.version).toBe("2.1.0");
  expect(
    log.runs.map(({ tool, results }) => [
      tool.driver.name,
      results.map((r) => r.ruleId),
    ]),
  ).toEqual([
    ["alpha", ["one", "three"]],
    ["beta", ["two"]],
  ]);
  for (const { properties, results } of log.runs) {
    expect(properties.coverage).toEqual({
      status: "complete",
      accepted: 3,
      excluded: 0,
    });
    for (const result of results) {
      expect(result.locations).toEqual([
        {
          physicalLocation: {
            artifactLocation: { uri: "https://example.com/" },
          },
        },
      ]);
      expect(result.properties).toEqual({
        "aegis/uncertain": true,
        "aegis/parameter": "q",
      });
    }
  }
  expect(JSON.stringify(log)).not.toMatch(/private-user|private-path|private-value|private-fragment|private-actor|private-message/);
});
