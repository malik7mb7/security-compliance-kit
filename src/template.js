// A very small template engine, adapted from jordan-privacy-kit (MIT, malik7mb7).
// {{a.b}} value, {{.}} the current list item, {{#a}}...{{/a}} for each item of a list (or once when true),
// {{^a}}...{{/a}} when false or empty. Every value passes through the escape function given to render.

const TOKEN = /\{\{([#^/]?)([\w.]+)\}\}/g;

function parse(template) {
  const root = [];
  const stack = [{ name: null, children: root }];
  let last = 0;
  for (const m of template.matchAll(TOKEN)) {
    const children = stack[stack.length - 1].children;
    children.push(template.slice(last, m.index));
    last = m.index + m[0].length;
    const [, sign, name] = m;
    if (sign === "#" || sign === "^") {
      const node = { sign, name, children: [] };
      children.push(node);
      stack.push(node);
    } else if (sign === "/") {
      if (stack.pop().name !== name || !stack.length) throw new Error(`Template: unexpected {{/${name}}}`);
    } else children.push({ sign: "", name });
  }
  if (stack.length !== 1) throw new Error(`Template: {{#${stack.at(-1).name}}} is not closed`);
  root.push(template.slice(last));
  return root;
}

function lookup(contexts, name) {
  if (name === ".") return contexts[contexts.length - 1];
  const [first, ...rest] = name.split(".");
  for (let i = contexts.length - 1; i >= 0; i--) {
    const c = contexts[i];
    if (c !== null && typeof c === "object" && Object.hasOwn(c, first)) {
      return rest.reduce((v, k) => (v !== null && v !== undefined && Object.hasOwn(Object(v), k) ? v[k] : undefined), c[first]);
    }
  }
  return undefined;
}

function walk(nodes, contexts, missing, escape) {
  let out = "";
  for (const node of nodes) {
    if (typeof node === "string") {
      out += node;
      continue;
    }
    const value = lookup(contexts, node.name);
    if (node.sign === "") {
      if ((typeof value === "string" && value.trim()) || typeof value === "number") out += escape(value);
      else missing.add(node.name);
      continue;
    }
    const empty = !value || (Array.isArray(value) && !value.length);
    if (node.sign === "^") {
      if (empty) out += walk(node.children, contexts, missing, escape);
    } else if (!empty) {
      for (const item of Array.isArray(value) ? value : [value]) out += walk(node.children, [...contexts, item], missing, escape);
    }
  }
  return out;
}

/** Fill a template. Returns { text, missing } where missing lists the values that were not given. */
export function render(template, data, escape = String) {
  const missing = new Set();
  const text = walk(parse(template), [data], missing, escape);
  return { text, missing: [...missing] };
}
