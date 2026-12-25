// The DOM half of fields.js against a minimal fake DOM, with properties shadowed the way
// named form controls shadow them. Not a browser: it checks the code path, not Chrome.
import test from "node:test";
import assert from "node:assert/strict";
import "../fields.js";

class Target {
  dispatchEvent(event) {
    this.events.push(event.type);
  }
}
class FakeNode extends Target {
  #parent = null;
  get parentElement() {
    return this.#parent;
  }
  append(...children) {
    for (const child of children) child.#parent = this;
  }
}
class FakeElement extends FakeNode {
  attributes = {};
  events = [];
  style = { display: "block", visibility: "visible", opacity: "1" };
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  getClientRects() {
    return [{}];
  }
  getBoundingClientRect() {
    return { width: 100, height: 20, right: 200, bottom: 100 };
  }
  matches() {
    return false;
  }
}
class FakeHTMLElement extends FakeElement {
  focus() {
    this.focused = true;
  }
}
class FakeInput extends FakeHTMLElement {
  #value = "";
  #type;
  owner = null;
  constructor(type, attributes = {}) {
    super();
    this.#type = type;
    this.attributes = attributes;
  }
  get type() {
    return this.#type;
  }
  get readOnly() {
    return false;
  }
  get form() {
    return this.owner;
  }
  get value() {
    return this.#value;
  }
  set value(value) {
    this.#value = value;
  }
}
let inputs = [];
class FakeDocument {
  querySelectorAll() {
    return inputs;
  }
}

Object.assign(globalThis, {
  EventTarget: Target,
  Node: FakeNode,
  Element: FakeElement,
  HTMLElement: FakeHTMLElement,
  HTMLInputElement: FakeInput,
  Document: FakeDocument,
  document: new FakeDocument(),
  window: { scrollX: 0, scrollY: 0 },
  getComputedStyle: (el) => el.style,
});

// Own properties that hide the prototype's, as <input name="..."> does on a form.
const shadow = (node, ...names) => {
  for (const name of names) Object.defineProperty(node, name, { value: {} });
};

function loginPage() {
  const body = new FakeHTMLElement();
  const form = new FakeHTMLElement();
  const user = new FakeInput("text", { name: "username" });
  const password = new FakeInput("password");
  body.append(form);
  form.append(user, password);
  user.owner = password.owner = form;
  inputs = [user, password];
  return { body, form, user, password };
}

test("fills a form whose properties are shadowed, and the document's", () => {
  const { form, user, password } = loginPage();
  shadow(form, "parentElement", "getAttribute");
  shadow(globalThis.document, "forms", "querySelectorAll");
  assert.deepEqual(globalThis.keedexFields.fill("me", "secret"), { filled: "both" });
  assert.equal(user.value, "me");
  assert.equal(password.value, "secret");
  assert.deepEqual(password.events, ["input", "change"]);
  assert.equal(password.focused, true);
});

test("a hidden ancestor hides the fields", () => {
  const { body, password } = loginPage();
  body.attributes["aria-hidden"] = "true";
  assert.deepEqual(globalThis.keedexFields.fill("me", "secret"), { filled: "none" });
  assert.equal(password.value, "");
});

test("an endless chain of ancestors ends", () => {
  const { body, form } = loginPage();
  form.append(body); // a cycle
  assert.deepEqual(globalThis.keedexFields.fill("me", "secret"), { filled: "none" });
});
