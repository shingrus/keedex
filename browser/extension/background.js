// The service worker. It owns all native messaging: the popup closes whenever the Keedex
// window comes forward, so waiting for an unlock or for the connect question happens here.
//
// A password lives only in local variables of fillEntry(). Nothing here logs anything.

import {
  HOST,
  NotRunning,
  browserName,
  bytesToBase64,
  createSession,
  isUnsupportedUrl,
  pageAddress,
  sameOrigin,
  viewFromLogins,
} from "./lib.js";

// --- the pairing key (the only thing stored) ---

let keyPromise = null;

function getKey() {
  keyPromise ??= (async () => {
    const { key } = await chrome.storage.local.get("key");
    if (key) return key;
    const made = bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
    await chrome.storage.local.set({ key: made });
    return made;
  })().catch((error) => {
    keyPromise = null;
    throw error;
  });
  return keyPromise;
}

// --- talking to the app ---

function connect() {
  // lastError has to be read, or Chrome reports it as unchecked.
  return createSession(chrome.runtime.connectNative(HOST), () => void chrome.runtime.lastError);
}

async function send(session, message) {
  try {
    return await session.request(message);
  } catch (error) {
    if (error instanceof NotRunning) return { type: "not_running" };
    throw error;
  }
}

async function ask(message) {
  const session = connect();
  try {
    return await send(session, message);
  } finally {
    session.close();
  }
}

const askLogins = async (url) =>
  ask({ type: "logins", key: await getKey(), url: pageAddress(url) });

// The view for a response that is not the one hoped for.
function otherView(response) {
  if (response.type === "locked") return { state: "locked" };
  if (response.type === "not_running") return { state: "not_running" };
  return { state: "error" };
}

// --- the page ---

// The address as Chrome tells it to the extension, never anything a page says.
async function tabUrl(tabId) {
  try {
    return (await chrome.tabs.get(tabId)).url;
  } catch {
    return undefined;
  }
}

// Serialised into the page by executeScript: it must not use anything from this file.
function fillLogin(user, password, origin) {
  if (location.origin !== origin) return { filled: "none" };
  return globalThis.keedexFields.fill(user, password);
}

// Fills one entry into the tab's top frame. `picked` is true when the person chose it from
// the list; otherwise only an exact match is filled.
async function fillEntry(tabId, entry, picked) {
  if (isUnsupportedUrl(await tabUrl(tabId))) return { state: "unsupported" };

  // Put the field code into the page first: the documentId it returns ties the password to
  // this very document, so a page that navigates meanwhile gets nothing.
  let documentId;
  try {
    const [injected] = await chrome.scripting.executeScript({
      target: { tabId },
      files: ["fields.js"],
    });
    documentId = injected.documentId;
  } catch {
    return { state: "unsupported" };
  }

  const url = await tabUrl(tabId); // read again, immediately before asking
  if (isUnsupportedUrl(url)) return { state: "unsupported" };
  const response = await ask({ type: "login", key: await getKey(), url: pageAddress(url), entry });
  if (response.type === "not_paired") return beginPairing(tabId);
  if (response.type !== "login") return otherView(response);
  if (!picked && response.kind !== "exact") return { state: "error" };
  if (!sameOrigin(url, await tabUrl(tabId))) return { state: "error" };

  let result;
  try {
    [result] = await chrome.scripting.executeScript({
      target: { tabId, documentIds: [documentId] },
      func: fillLogin,
      args: [response.user, response.password, new URL(url).origin],
    });
  } catch {
    // Not passing the error on: it has no use and the call held the password.
    return { state: "error" };
  }
  const filled = result?.result?.filled;
  if (filled === "both" || filled === "password" || filled === "user") return { state: "filled" };
  return filled === "none" ? { state: "no_fields" } : { state: "error" };
}

// Looks up the tab's logins and fills at once when there is exactly one exact match.
async function viewForLogins(tabId, url, response) {
  const view = viewFromLogins(response, url);
  return view.state === "fill" ? fillEntry(tabId, view.entry, false) : view;
}

// --- after an unlock or a new pairing ---

async function showPopup(tabId) {
  try {
    if (!(await chrome.tabs.get(tabId)).active) return;
    await chrome.action.openPopup();
  } catch {
    // The window is not focused, or the popup is open already: the person presses the
    // shortcut again.
  }
}

async function continueFill(tabId) {
  const url = await tabUrl(tabId);
  if (isUnsupportedUrl(url)) return { state: "unsupported" };
  const response = await askLogins(url);
  if (response.type !== "logins") return otherView(response);
  const view = await viewForLogins(tabId, url, response);
  if (view.state !== "filled") await showPopup(tabId);
  return view;
}

let pairing = null; // {tabId, done} while the question is open in Keedex
let refused = false; // the question was refused and the popup may not have seen it

async function beginPairing(tabId) {
  const browser = browserName(navigator);
  if (pairing) {
    pairing.tabId = tabId;
    return { state: "connecting", browser };
  }
  const job = { tabId };
  pairing = job;
  refused = false;
  job.done = (async () => {
    let response;
    try {
      response = await ask({ type: "pair", key: await getKey(), browser });
    } finally {
      pairing = null;
    }
    if (response.type !== "pair") return otherView(response);
    if (response.result === "paired") return continueFill(job.tabId);
    refused = response.result === "refused";
    return { state: refused ? "refused" : "busy" };
  })().catch(() => ({ state: "error" }));

  // An answer that needs no question (Keedex busy, not running) comes at once.
  const early = await Promise.race([
    job.done,
    new Promise((resolve) => setTimeout(resolve, 300, null)),
  ]);
  if (!early) return { state: "connecting", browser };
  refused = false;
  return early;
}

let unlocking = null; // {session, tabId, done} while Keedex shows its unlock screen

function unlock(tabId) {
  // A second press asks again, so that the window comes forward again.
  unlocking?.session.close();
  const job = { session: connect(), tabId };
  unlocking = job;
  job.done = (async () => {
    try {
      const response = await send(job.session, { type: "unlock", key: await getKey() });
      if (unlocking !== job) return { state: "locked" }; // replaced by a newer press
      if (response.type === "unlocked") return await continueFill(job.tabId);
      if (response.type === "not_paired") return await beginPairing(job.tabId);
      if (response.type === "error" && response.code === "timeout") return { state: "locked" };
      return otherView(response);
    } finally {
      job.session.close();
      if (unlocking === job) unlocking = null;
    }
  })();
  return job.done;
}

// --- messages from the popup ---

async function start(tabId) {
  if (pairing) return beginPairing(tabId);
  const url = await tabUrl(tabId);
  if (isUnsupportedUrl(url)) return { state: "unsupported" };
  const response = await askLogins(url);
  if (response.type === "logins") {
    refused = false;
    return viewForLogins(tabId, url, response);
  }
  if (response.type === "not_paired") {
    if (!refused) return beginPairing(tabId);
    refused = false; // shown once
    return { state: "refused" };
  }
  return otherView(response);
}

async function handle(message) {
  const { type, tabId } = message;
  if (type === "open") {
    const response = await ask({ type: "open" });
    return { state: response.type === "opened" ? "opened" : "error" };
  }
  if (!Number.isInteger(tabId)) return { state: "error" };
  switch (type) {
    case "start":
      if (message.again) refused = false; // "Try again" asks anew
      return start(tabId);
    case "wait": // the popup is still open while the connect question waits
      return pairing ? pairing.done : start(tabId);
    case "unlock":
      return unlock(tabId);
    case "fill": {
      if (typeof message.entry !== "string") return { state: "error" };
      // The list was made for one origin; if the tab left it, look again.
      if (!sameOrigin(message.origin, await tabUrl(tabId))) return start(tabId);
      return fillEntry(tabId, message.entry, true);
    }
    default:
      return { state: "error" };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const fromPopup =
    sender.id === chrome.runtime.id &&
    !sender.tab &&
    sender.url === chrome.runtime.getURL("popup.html");
  if (!fromPopup || !message) return false;
  handle(message)
    .catch(() => ({ state: "error" }))
    .then(sendResponse);
  return true; // the answer comes later
});
