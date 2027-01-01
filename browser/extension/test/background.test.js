// The real service worker against a fake chrome: where does the password go?
import test from "node:test";
import assert from "node:assert/strict";

const SECRET = "hunter2-secret";
const ID = "oiokonpeaacicididojjmcliiicbjegn";
const POPUP = `chrome-extension://${ID}/popup.html`;

let listener;
let tab;
let kind;
let calls;

function connectNative() {
  const listeners = [];
  return {
    onMessage: { addListener: (f) => listeners.push(f) },
    onDisconnect: { addListener: () => {} },
    disconnect: () => {},
    postMessage(message) {
      calls.sent.push(message);
      const reply =
        message.type === "logins"
          ? { type: "logins", host: "a.com", site: "a.com", matches: [{ entry: "e", title: "t", user: "u", kind: "exact" }] }
          : { type: "login", user: "u", password: SECRET, kind };
      queueMicrotask(() => listeners.forEach((f) => f({ ...reply, id: message.id })));
    },
  };
}

globalThis.chrome = {
  runtime: {
    id: ID,
    getURL: (path) => `chrome-extension://${ID}/${path}`,
    connectNative,
    onMessage: { addListener: (f) => (listener = f) },
  },
  storage: {
    local: {
      setAccessLevel: async () => {},
      get: async () => ({}),
      set: async (values) => calls.stored.push(values),
    },
  },
  tabs: { get: async () => ({ ...tab }) },
  scripting: {
    executeScript: async (options) => {
      calls.scripts.push(options);
      return options.files ? [{ documentId: "doc1" }] : [{ result: { filled: "both" } }];
    },
  },
};
await import("../background.js");

function reset() {
  tab = { url: "https://a.com/login?token=1", active: true };
  kind = "exact";
  calls = { sent: [], stored: [], scripts: [] };
}

const send = (message, sender = { id: ID, url: POPUP }) =>
  new Promise((resolve) => {
    if (!listener(message, sender, resolve)) resolve(undefined);
  });

test("the password goes to executeScript for that document and nowhere else", async () => {
  reset();
  const view = await send({ type: "start", tabId: 1 });
  assert.deepEqual(view, { state: "filled" });
  const withSecret = calls.scripts.filter((c) => JSON.stringify(c.args ?? []).includes(SECRET));
  assert.equal(withSecret.length, 1);
  assert.deepEqual(withSecret[0].target, { tabId: 1, documentIds: ["doc1"] });
  for (const elsewhere of [view, calls.stored, calls.sent]) {
    assert.equal(JSON.stringify(elsewhere).includes(SECRET), false);
  }
  assert.deepEqual(calls.sent.map((m) => m.url), ["https://a.com/", "https://a.com/"]);
});

test("a login that turns out not to be exact is not filled unpicked", async () => {
  reset();
  kind = "site";
  assert.deepEqual(await send({ type: "start", tabId: 1 }), { state: "error" });
  assert.equal(calls.scripts.some((c) => c.args), false);
});

test("an inactive tab gets no automatic fill, and no password is asked for", async () => {
  reset();
  tab.active = false;
  assert.deepEqual(await send({ type: "start", tabId: 1 }), { state: "inactive" });
  assert.equal(calls.sent.some((m) => m.type === "login"), false);
  assert.equal(calls.scripts.length, 0);
});

test("a message from a page is ignored", async () => {
  reset();
  const sender = { id: ID, url: "https://a.com/", tab: { id: 1 } };
  assert.equal(await send({ type: "fill", tabId: 1, entry: "e" }, sender), undefined);
  assert.equal(calls.sent.length, 0);
});
