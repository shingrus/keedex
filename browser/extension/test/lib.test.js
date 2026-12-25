import test from "node:test";
import assert from "node:assert/strict";
import {
  NotRunning,
  autoFillEntry,
  browserName,
  bytesToBase64,
  createSession,
  isUnsupportedUrl,
  pageAddress,
  sameOrigin,
  viewFromLogins,
} from "../lib.js";

test("unsupported addresses", () => {
  for (const url of [
    undefined,
    "",
    "chrome://extensions",
    "about:blank",
    "file:///tmp/a.html",
    "chrome-extension://abc/popup.html",
    "https://chromewebstore.google.com/detail/x",
    "https://chrome.google.com/webstore/category/extensions",
    "https://example.com/paper.PDF",
  ]) {
    assert.equal(isUnsupportedUrl(url), true, String(url));
  }
  for (const url of ["http://localhost:8080/", "https://github.com/login", "https://chrome.google.com/"]) {
    assert.equal(isUnsupportedUrl(url), false, url);
  }
});

test("only the origin of a page is sent to the app", () => {
  assert.equal(pageAddress("https://a.com/login/x?token=1#frag"), "https://a.com/");
  assert.equal(pageAddress("https://me:secret@a.com/x"), "https://a.com/");
  assert.equal(pageAddress("http://localhost:8080/x"), "http://localhost:8080/");
  assert.equal(pageAddress(`https://a.com/?q=${"x".repeat(5000)}`), "https://a.com/");
  for (const url of [undefined, "", "file:///tmp/a", "chrome://extensions", "about:blank", "ftp://a.com/"]) {
    assert.equal(pageAddress(url), null, String(url));
  }
});

test("same origin", () => {
  assert.equal(sameOrigin("https://a.com/x", "https://a.com/y?z"), true);
  assert.equal(sameOrigin("https://a.com/", "http://a.com/"), false);
  assert.equal(sameOrigin("https://a.com/", "https://b.a.com/"), false);
  assert.equal(sameOrigin("https://a.com/", undefined), false);
});

test("the key is 44 characters of standard base64", () => {
  const bytes = new Uint8Array(32).fill(251);
  assert.equal(bytesToBase64(bytes), Buffer.from(bytes).toString("base64"));
  assert.equal(bytesToBase64(bytes).length, 44);
});

const exact = (entry) => ({ entry, title: "t", user: "u", kind: "exact" });
const site = (entry) => ({ entry, title: "t", user: "u", kind: "site" });

test("only a single exact match is filled", () => {
  assert.equal(autoFillEntry([exact("a")]), "a");
  assert.equal(autoFillEntry([exact("a"), site("b")]), null); // one exact plus one site
  assert.equal(autoFillEntry([site("b")]), null);
  assert.equal(autoFillEntry([exact("a"), exact("c")]), null);
  assert.equal(autoFillEntry([]), null);
});

test("view from a logins response", () => {
  const url = "https://login.github.com/x";
  const base = { host: "login.github.com", site: "github.com" };
  assert.deepEqual(viewFromLogins({ ...base, matches: [] }, url), { state: "none", host: base.host });
  assert.deepEqual(viewFromLogins({ ...base, matches: [exact("a")] }, url), { state: "fill", entry: "a" });
  const list = viewFromLogins({ ...base, matches: [{ ...site("b"), password: "x" }] }, url);
  assert.equal(list.state, "list");
  const mixed = viewFromLogins({ ...base, matches: [exact("a"), site("b")] }, url);
  assert.equal(mixed.state, "list");
  assert.deepEqual(mixed.matches, [exact("a"), site("b")]);
  assert.equal(list.site, "github.com");
  assert.equal(list.origin, "https://login.github.com");
  assert.deepEqual(list.matches, [site("b")]);
});

test("view falls back to the page's host", () => {
  const view = viewFromLogins({ host: null, site: null, matches: [] }, "https://a.test:8443/");
  assert.equal(view.host, "a.test:8443");
});

test("browser names", () => {
  const brands = (...names) => ({ userAgentData: { brands: names.map((brand) => ({ brand })) } });
  assert.equal(browserName({ brave: {} }), "Brave");
  assert.equal(browserName(brands("Chromium", "Microsoft Edge")), "Edge");
  assert.equal(browserName(brands("Chromium")), "Chromium");
  assert.equal(browserName(brands("Chromium", "Google Chrome")), "Chrome");
  assert.equal(browserName({}), "Chrome");
});

function fakePort() {
  const on = () => {
    const listeners = [];
    return { addListener: (f) => listeners.push(f), emit: (m) => listeners.forEach((f) => f(m)) };
  };
  const port = { sent: [], closed: false, onMessage: on(), onDisconnect: on() };
  port.postMessage = (m) => port.sent.push(m);
  port.disconnect = () => (port.closed = true);
  return port;
}

test("session matches responses to requests by id", async () => {
  const port = fakePort();
  const session = createSession(port);
  const first = session.request({ type: "a" });
  const second = session.request({ type: "b" });
  port.onMessage.emit({ id: port.sent[1].id, type: "B" });
  port.onMessage.emit({ id: port.sent[0].id, type: "A" });
  assert.equal((await first).type, "A");
  assert.equal((await second).type, "B");
  session.close();
  assert.equal(port.closed, true);
});

test("a disconnect or a close rejects waiting requests as not running", async () => {
  for (const end of [(port) => port.onDisconnect.emit(), (_, session) => session.close()]) {
    const port = fakePort();
    const session = createSession(port);
    const waiting = session.request({ type: "a" });
    end(port, session);
    await assert.rejects(waiting, NotRunning);
    await assert.rejects(session.request({ type: "b" }), NotRunning);
  }
});
