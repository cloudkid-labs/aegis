/**
 * Sale rich-text rendering for tool-supplied HTML (ZAP descriptions and
 * remediation text carry <p>, <br> and links).
 *
 * This module is a pure parser: no DOM access, no markup execution. It
 * converts an HTML-ish string into a small node tree the dashboard renders
 * with createElement/textContent only. The shipped script must never
 * contain the string the assets workers test forbids, so nothing here
 * builds markup strings either.
 *
 * Allowlist: p, br, ul, ol, li, strong, b, em, i, code, a.
 * script/style/iframe/object/embed/form/img/svg/math are dropped WITH
 * their contents; every other unknown tag is unwrapped (children kept,
 * tag ignored). All attributes are dropped except a validated http(s)
 * anchor href. Unparseable input degrades to plain text runs, never a
 * throw.
 */

export type RichTextNode =
  | { type: "text"; text: string }
  | { type: "break" }
  | { type: "paragraph"; children: RichTextNode[] }
  | { type: "strong"; children: RichTextNode[] }
  | { type: "em"; children: RichTextNode[] }
  | { type: "code"; children: RichTextNode[] }
  | { type: "list"; ordered: boolean; items: RichTextNode[][] }
  | { type: "link"; href: string; children: RichTextNode[] };

type ContainerNode = Exclude<RichTextNode, { type: "text" } | { type: "break" }>;

const DROP_WITH_CONTENTS = new Set([
  "script", "style", "iframe", "object", "embed", "form", "svg", "math",
]);

/**
 * Void elements of the drop list: there is no closing tag and no children,
 * so the tag and its attributes vanish but following text stays.
 */
const DROP_VOID = new Set([
  "img", "hr", "input", "meta", "link", "area", "base", "col", "embed",
  "source", "track", "wbr",
]);

const NAMED_ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: "\u00a0",
};

export function decodeRichTextEntities(value: string): string {
  return value.replace(
    /&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos|nbsp);/g,
    (whole, ref: string) => {
      if (ref.startsWith("#x")) {
        const code = Number.parseInt(ref.slice(2), 16);
        return isValidCodePoint(code) ? String.fromCodePoint(code) : whole;
      }
      if (ref.startsWith("#")) {
        const code = Number.parseInt(ref.slice(1), 10);
        return isValidCodePoint(code) ? String.fromCodePoint(code) : whole;
      }
      return NAMED_ENTITIES[ref] ?? whole;
    },
  );
}

function isValidCodePoint(code: number): boolean {
  return Number.isInteger(code) && code >= 0 && code <= 0x10ffff;
}

function collapseWhitespace(text: string): string {
  return text.replace(/[\s\u00a0]+/g, " ");
}

interface TagToken {
  name: string;
  closing: boolean;
  selfClosing: boolean;
  attrs: string;
  end: number;
}

/**
 * Reads one tag starting at `start` (index of "<"). Returns null when the
 * "<" does not begin a real tag — no letter after it, or no ">" ahead —
 * so a stray less-than sign stays literal text.
 */
function readTag(source: string, start: number): TagToken | null {
  let i = start + 1;
  let closing = false;
  if (source[i] === "/") {
    closing = true;
    i += 1;
  }
  const nameStart = i;
  while (i < source.length && /[A-Za-z0-9-]/.test(source[i]!)) i += 1;
  if (i === nameStart || !/[A-Za-z]/.test(source[nameStart]!)) return null;
  const name = source.slice(nameStart, i).toLowerCase();
  // Find the closing ">" while respecting quoted attribute values, so a ">"
  // inside quotes does not end the tag early.
  let quote: string | null = null;
  let j = i;
  for (; j < source.length; j += 1) {
    const ch = source[j]!;
    if (quote !== null) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === ">") {
      break;
    }
  }
  if (j >= source.length) return null;
  const rawAttrs = source.slice(i, j);
  const selfClosing = /\/\s*$/.test(rawAttrs);
  return { name, closing, selfClosing, attrs: rawAttrs, end: j + 1 };
}

/** The one attribute that survives: an anchor href, only for http(s). */
function anchorHref(attrs: string): string | null {
  const match = /href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>]+))/i.exec(attrs);
  if (!match) return null;
  const raw = match[1] ?? match[2] ?? match[3] ?? "";
  const decoded = decodeRichTextEntities(raw).trim();
  try {
    const url = new URL(decoded);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    return url.toString();
  } catch {
    return null;
  }
}

/**
 * Parses tool-supplied HTML-ish text into a node tree. Null, non-string
 * and blank inputs yield an empty array; callers fall back to plain text
 * when a non-blank value still parses to nothing.
 */
export function parseRichText(value: unknown): RichTextNode[] {
  if (typeof value !== "string" || value.trim() === "") return [];

  const root: RichTextNode[] = [];
  // Open containers, innermost last. Text and breaks land in the innermost
  // container's children (or the root).
  const stack: { node: ContainerNode; listTag?: "ul" | "ol" }[] = [];

  const childrenOf = (): RichTextNode[] => {
    const top = stack[stack.length - 1];
    if (!top) return root;
    if (top.node.type === "list") {
      const items = top.node.items;
      if (items.length === 0) items.push([]);
      return items[items.length - 1]!;
    }
    return top.node.children;
  };

  const pushText = (raw: string): void => {
    if (raw === "") return;
    const collapsed = collapseWhitespace(decodeRichTextEntities(raw));
    if (collapsed === "") return;
    const siblings = childrenOf();
    const last = siblings[siblings.length - 1];
    if (last && last.type === "text") {
      // Text split by a dropped void element (or a dropped unknown tag)
      // arrives as two runs; re-collapse the seam so "a " + " b" reads
      // as single-spaced text.
      last.text = collapseWhitespace(last.text + collapsed);
    } else {
      siblings.push({ type: "text", text: collapsed });
    }
  };

  const pushBreak = (): void => {
    childrenOf().push({ type: "break" });
  };

  const openContainer = (node: ContainerNode, listTag?: "ul" | "ol"): void => {
    childrenOf().push(node);
    stack.push(listTag ? { node, listTag } : { node });
  };

  const innermostIndexOf = (types: ContainerNode["type"][]): number => {
    for (let i = stack.length - 1; i >= 0; i -= 1) {
      if (types.includes(stack[i]!.node.type)) return i;
    }
    return -1;
  };

  const closeTo = (index: number): void => {
    stack.length = index;
  };

  let i = 0;
  let dropping: string | null = null;
  let dropDepth = 0;

  while (i < value.length) {
    const lt = value.indexOf("<", i);
    if (lt === -1) {
      if (dropping === null) pushText(value.slice(i));
      break;
    }
    if (lt > i) {
      if (dropping === null) pushText(value.slice(i, lt));
      i = lt;
      continue;
    }
    const tag = readTag(value, i);
    if (!tag) {
      if (dropping === null) pushText("<");
      i += 1;
      continue;
    }
    i = tag.end;

    if (dropping !== null) {
      if (tag.closing && tag.name === dropping) {
        dropDepth -= 1;
        if (dropDepth <= 0) dropping = null;
      } else if (!tag.closing && tag.name === dropping) {
        dropDepth += 1;
      }
      continue;
    }

    if (DROP_WITH_CONTENTS.has(tag.name)) {
      if (!tag.closing && !tag.selfClosing) {
        dropping = tag.name;
        dropDepth = 1;
      }
      continue;
    }
    if (DROP_VOID.has(tag.name)) continue;

    if (tag.closing) {
      // Unmatched closers are ignored; a matched one also closes anything
      // opened inside it (auto-close semantics).
      const index = innermostIndexOf(tagToTypes(tag.name));
      if (index !== -1) closeTo(index);
      continue;
    }

    switch (tag.name) {
      case "br":
        pushBreak();
        break;
      case "p": {
        // A new paragraph implicitly closes a dangling one.
        const dangling = innermostIndexOf(["paragraph"]);
        if (dangling !== -1) closeTo(dangling);
        openContainer({ type: "paragraph", children: [] });
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      }
      case "ul":
      case "ol": {
        const dangling = innermostIndexOf(["paragraph"]);
        if (dangling !== -1) closeTo(dangling);
        openContainer(
          { type: "list", ordered: tag.name === "ol", items: [] },
          tag.name,
        );
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      }
      case "li": {
        const listIndex = (() => {
          for (let s = stack.length - 1; s >= 0; s -= 1) {
            if (stack[s]!.node.type === "list") return s;
          }
          return -1;
        })();
        if (listIndex === -1) {
          // An li outside a list reads as plain paragraph text.
          openContainer({ type: "paragraph", children: [] });
        } else {
          // A new item implicitly closes the previous item's inline spans.
          stack.length = listIndex + 1;
          const list = stack[listIndex]!.node;
          if (list.type === "list") list.items.push([]);
        }
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      }
      case "strong":
      case "b":
        openContainer({ type: "strong", children: [] });
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      case "em":
      case "i":
        openContainer({ type: "em", children: [] });
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      case "code":
        openContainer({ type: "code", children: [] });
        if (tag.selfClosing) closeTo(stack.length - 1);
        break;
      case "a": {
        const href = anchorHref(tag.attrs);
        if (href !== null) {
          openContainer({ type: "link", href, children: [] });
          if (tag.selfClosing) closeTo(stack.length - 1);
        }
        // Without a validated href the anchor contributes only its text.
        break;
      }
      default:
        // Unknown tags are unwrapped: children kept, tag ignored. (A stray
        // closing tag for one is likewise ignored by the closer branch.)
        break;
    }
  }

  // Anything still open at end of input is implicitly closed: the nodes
  // are already linked into the tree, so only whitespace hygiene remains.
  return finishNodes(root);
}

function tagToTypes(name: string): ContainerNode["type"][] {
  switch (name) {
    case "p":
    case "li":
      return ["paragraph"];
    case "ul":
    case "ol":
      return ["list"];
    case "strong":
    case "b":
      return ["strong"];
    case "em":
    case "i":
      return ["em"];
    case "code":
      return ["code"];
    case "a":
      return ["link"];
    default:
      return [];
  }
}

/**
 * Trims whitespace at container edges and drops containers that hold no
 * text at all, so rendered output carries no stray leading/trailing
 * spaces from surrounding markup. A container with only breaks is kept:
 * the breaks are content.
 */
function finishNodes(nodes: RichTextNode[]): RichTextNode[] {
  const finished = nodes.map(finishNode).filter((n): n is RichTextNode => n !== null);
  trimEdgeText(finished, 0, finished.length - 1);
  return finished;
}

function finishNode(node: RichTextNode): RichTextNode | null {
  if (node.type === "text") {
    return node.text === "" ? null : node;
  }
  if (node.type === "break") return node;
  if (node.type === "list") {
    node.items = node.items
      .map((item) => finishNodes(item))
      .filter((item) => item.length > 0);
    return node.items.length > 0 ? node : null;
  }
  node.children = finishNodes(node.children);
  if (node.children.length === 0) return null;
  return node;
}

function trimEdgeText(nodes: RichTextNode[], from: number, to: number): void {
  for (let k = from; k <= to; k += 1) {
    const node = nodes[k];
    if (!node || node.type !== "text") break;
    node.text = node.text.replace(/^ +/, "");
    if (node.text !== "") break;
  }
  for (let k = to; k >= from; k -= 1) {
    const node = nodes[k];
    if (!node || node.type !== "text") break;
    node.text = node.text.replace(/ +$/, "");
    if (node.text !== "") break;
  }
}

/**
 * Readable plain text for contexts that cannot render the tree (the PDF
 * export): closing paragraphs and breaks become newlines, other tags are
 * removed, the same entities are decoded, script-style payloads dropped.
 */
export function plainTextFromRich(value: unknown): string {
  if (typeof value !== "string" || value.trim() === "") return "";
  let out = "";
  let dropping: string | null = null;
  let dropDepth = 0;
  let i = 0;
  const push = (raw: string): void => {
    if (dropping === null) out += decodeRichTextEntities(raw);
  };
  while (i < value.length) {
    const lt = value.indexOf("<", i);
    if (lt === -1) {
      push(value.slice(i));
      break;
    }
    if (lt > i) {
      push(value.slice(i, lt));
      i = lt;
      continue;
    }
    const tag = readTag(value, i);
    if (!tag) {
      push("<");
      i += 1;
      continue;
    }
    i = tag.end;
    if (dropping !== null) {
      if (tag.closing && tag.name === dropping) {
        dropDepth -= 1;
        if (dropDepth <= 0) dropping = null;
      } else if (!tag.closing && tag.name === dropping) {
        dropDepth += 1;
      }
      continue;
    }
    if (DROP_WITH_CONTENTS.has(tag.name)) {
      if (!tag.closing && !tag.selfClosing) {
        dropping = tag.name;
        dropDepth = 1;
      }
      continue;
    }
    if (DROP_VOID.has(tag.name)) continue;
    if (tag.name === "br") {
      out += "\n";
    } else if ((tag.name === "p" || tag.name === "li") && tag.closing) {
      out += "\n";
    }
  }
  return out
    .replace(/[ \t]+/g, " ")
    .replace(/ *\n */g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}
