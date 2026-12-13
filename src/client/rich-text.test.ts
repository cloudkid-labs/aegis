import { describe, expect, it } from "vitest";
import { parseRichText, plainTextFromRich, type RichTextNode } from "./rich-text";

function textOf(nodes: RichTextNode[]): string {
  return nodes
    .map((node) => {
      switch (node.type) {
        case "text":
          return node.text;
        case "break":
          return "\n";
        case "list":
          return node.items.map((item) => textOf(item)).join("\n");
        default:
          return textOf(node.children);
      }
    })
    .join("");
}

function walk(nodes: RichTextNode[], visit: (node: RichTextNode) => void): void {
  for (const node of nodes) {
    visit(node);
    if (node.type === "list") {
      for (const item of node.items) walk(item, visit);
    } else if (node.type !== "text" && node.type !== "break") {
      walk(node.children, visit);
    }
  }
}

function linkHrefs(nodes: RichTextNode[]): string[] {
  const hrefs: string[] = [];
  walk(nodes, (node) => {
    if (node.type === "link") hrefs.push(node.href);
  });
  return hrefs;
}

function nodeTypes(nodes: RichTextNode[]): string[] {
  const types: string[] = [];
  walk(nodes, (node) => types.push(node.type));
  return types;
}

describe("parseRichText", () => {
  it("yields two paragraphs for a two-paragraph input", () => {
    const nodes = parseRichText("<p>One</p><p>Two</p>");
    const paragraphs = nodes.filter((n) => n.type === "paragraph");
    expect(paragraphs).toHaveLength(2);
    expect(paragraphs.map((p) => textOf([p]))).toEqual(["One", "Two"]);
  });

  it("keeps a br as a break node", () => {
    const nodes = parseRichText("<p>One<br>Two</p>");
    expect(nodeTypes(nodes)).toContain("break");
    expect(textOf(nodes)).toBe("One\nTwo");
  });

  it("keeps an https anchor with its href", () => {
    const nodes = parseRichText('<p>See <a href="https://example.com/docs">docs</a></p>');
    expect(linkHrefs(nodes)).toEqual(["https://example.com/docs"]);
    expect(textOf(nodes)).toContain("docs");
  });

  it("renders a javascript: anchor as text only, with no href", () => {
    const nodes = parseRichText('<p><a href="javascript:alert(1)">click me</a></p>');
    expect(linkHrefs(nodes)).toEqual([]);
    expect(textOf(nodes)).toContain("click me");
    expect(JSON.stringify(nodes)).not.toContain("javascript:");
  });

  it("drops a script element and its payload", () => {
    const nodes = parseRichText("<p>Hi</p><script>alert('pwned')</script><p>Bye</p>");
    expect(textOf(nodes)).toContain("Hi");
    expect(textOf(nodes)).toContain("Bye");
    expect(JSON.stringify(nodes)).not.toContain("pwned");
  });

  it("drops an img tag and its attributes", () => {
    const nodes = parseRichText('<p>Before <img src="pic.png" onerror="boom()"> after</p>');
    expect(textOf(nodes)).toBe("Before after");
    expect(JSON.stringify(nodes)).not.toContain("boom");
    expect(JSON.stringify(nodes)).not.toContain("pic.png");
  });

  it("drops other void elements without swallowing following text", () => {
    const nodes = parseRichText("<p>One<hr>Two<input value='x'>Three<br>Four</p>");
    expect(textOf(nodes)).toBe("OneTwoThree\nFour");
    expect(JSON.stringify(nodes)).not.toContain("value");
  });

  it("drops a style element and its payload", () => {
    const nodes = parseRichText("<p>Hi</p><style>.x{color:red}</style><p>Bye</p>");
    expect(textOf(nodes)).toContain("Bye");
    expect(JSON.stringify(nodes)).not.toContain("color:red");
  });

  it("preserves a stray less-than sign as literal text", () => {
    expect(textOf(parseRichText("a < b"))).toBe("a < b");
  });

  it("still yields the text of an unclosed paragraph", () => {
    const nodes = parseRichText("<p>still here");
    const paragraphs = nodes.filter((n) => n.type === "paragraph");
    expect(paragraphs).toHaveLength(1);
    expect(textOf(nodes)).toBe("still here");
  });

  it("decodes basic and numeric entities", () => {
    const nodes = parseRichText(
      "<p>Fish &amp; Chips &lt;ok&gt; &quot;q&quot; &apos;a&apos; &#65;&#x42;</p>",
    );
    expect(textOf(nodes)).toBe(`Fish & Chips <ok> "q" 'a' AB`);
  });

  it("decodes nbsp to a plain space", () => {
    expect(textOf(parseRichText("<p>a&nbsp;b</p>"))).toBe("a b");
  });

  it("collapses whitespace and newlines inside text", () => {
    expect(textOf(parseRichText("<p>line one\n\n   line\ttwo</p>"))).toBe("line one line two");
  });

  it("ignores unmatched closing tags", () => {
    expect(textOf(parseRichText("hi</p> there"))).toBe("hi there");
  });

  it("represents unordered and ordered lists with items", () => {
    const ul = parseRichText("<ul><li>One</li><li>Two</li></ul>");
    const list = ul.find((n) => n.type === "list");
    expect(list?.type).toBe("list");
    if (list?.type === "list") {
      expect(list.ordered).toBe(false);
      expect(list.items.map((item) => textOf(item))).toEqual(["One", "Two"]);
    }

    const ol = parseRichText("<ol><li>First</li></ol>");
    const ordered = ol.find((n) => n.type === "list");
    expect(ordered?.type).toBe("list");
    if (ordered?.type === "list") expect(ordered.ordered).toBe(true);
  });

  it("represents strong, em and code spans", () => {
    const nodes = parseRichText("<p><strong>B</strong> <em>E</em> <code>C</code></p>");
    const types = nodeTypes(nodes);
    expect(types).toContain("strong");
    expect(types).toContain("em");
    expect(types).toContain("code");
    expect(textOf(nodes)).toBe("B E C");
  });

  it("never throws on garbage input", () => {
    expect(() => parseRichText("<<<p><script")).not.toThrow();
    expect(Array.isArray(parseRichText("<<<"))).toBe(true);
    expect(Array.isArray(parseRichText("<p><a href="))).toBe(true);
  });

  it("yields an empty array for null, a number, and empty or blank strings", () => {
    expect(parseRichText(null)).toEqual([]);
    expect(parseRichText(42)).toEqual([]);
    expect(parseRichText("")).toEqual([]);
    expect(parseRichText("   \n  ")).toEqual([]);
  });
});

describe("plainTextFromRich", () => {
  it("turns closing paragraphs and br tags into newlines", () => {
    expect(plainTextFromRich("<p>One</p><p>Two<br>Three</p>")).toBe("One\nTwo\nThree");
  });

  it("removes other tags but keeps anchor text", () => {
    expect(plainTextFromRich('<p>See <a href="https://example.com/help">docs</a> now</p>')).toBe(
      "See docs now",
    );
  });

  it("decodes entities", () => {
    expect(plainTextFromRich("<p>Fish &amp; Chips &lt;ok&gt;</p>")).toBe("Fish & Chips <ok>");
  });

  it("drops script payloads", () => {
    expect(plainTextFromRich("<p>Hi</p><script>secret()</script>")).toBe("Hi");
  });

  it("drops void elements without swallowing following text", () => {
    expect(plainTextFromRich("<p>One<hr>Two<img src='x.png'>Three</p>")).toBe("OneTwoThree");
  });

  it("drops style payloads", () => {
    expect(plainTextFromRich("<p>Hi</p><style>.x{color:red}</style><p>Bye</p>")).toBe("Hi\nBye");
  });

  it("returns an empty string for null, a number, and empty input", () => {
    expect(plainTextFromRich(null)).toBe("");
    expect(plainTextFromRich(42)).toBe("");
    expect(plainTextFromRich("")).toBe("");
  });
});
