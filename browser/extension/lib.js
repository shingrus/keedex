// Pure helpers, shared by the service worker and the node tests. No chrome.* here.

export const HOST = "app.keedex.browser";

// Pages Keedex does not fill, decided from the tab's address alone. A missing address
// (no permission for that tab, chrome:// pages) counts as unsupported too.
export function isUnsupportedUrl(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return true;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return true;
  // Chrome blocks scripting on the Web Store.
  const host = u.hostname.replace(/\.$/, "");
  if (host === "chromewebstore.google.com") return true;
  if (host === "chrome.google.com" && u.pathname.startsWith("/webstore")) return true;
  // Chrome's PDF viewer.
  return /\.pdf$/i.test(u.pathname);
}

// The only form of a page's address that is sent to the app: its origin. Path, query,
// fragment and user-info stay in the browser. null for anything but http and https.
export function pageAddress(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    return null;
  }
  return u.protocol === "http:" || u.protocol === "https:" ? `${u.origin}/` : null;
}

export function sameOrigin(a, b) {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}

export function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

// The entry to fill without asking: the only match there is, and only if it is exact.
export function autoFillEntry(matches) {
  return matches.length === 1 && matches[0].kind === "exact" ? matches[0].entry : null;
}

// What to do with a `logins` response: {state: "fill"|"list"|"none", ...}.
export function viewFromLogins(response, url) {
  const matches = (Array.isArray(response.matches) ? response.matches : []).map((m) => ({
    entry: String(m.entry),
    title: String(m.title ?? ""),
    user: String(m.user ?? ""),
    kind: m.kind === "exact" ? "exact" : "site",
  }));
  const host = response.host || new URL(url).host;
  if (matches.length === 0) return { state: "none", host };
  const entry = autoFillEntry(matches);
  if (entry !== null) return { state: "fill", entry };
  return { state: "list", host, site: response.site || host, origin: new URL(url).origin, matches };
}

// Messages are taken from our own popup page only: not from a tab, a script injected into
// a page, or another extension.
export function isFromPopup(sender, extensionId, popupUrl) {
  return sender?.id === extensionId && !sender.tab && sender.url === popupUrl;
}

// A login the person did not pick is filled only when the app calls it exact.
export function kindAllowsFill(kind, picked) {
  return picked === true || kind === "exact";
}

// The tab must still be on the origin the password was asked for and, unless the person
// picked the login just now, still be the active tab of its window.
export function tabAllowsFill(tab, askedUrl, picked) {
  if (!tab || !sameOrigin(askedUrl, tab.url)) return false;
  return picked === true || tab.active === true;
}

// The pairing key, made once. The storage area is first closed to injected scripts; if
// that fails, the key is neither read nor written.
export async function loadKey(area, randomBytes) {
  if (typeof area.setAccessLevel === "function") {
    await area.setAccessLevel({ accessLevel: "TRUSTED_CONTEXTS" });
  }
  const { key } = await area.get("key");
  if (key) return key;
  const made = bytesToBase64(randomBytes());
  await area.set({ key: made });
  return made;
}

// Cosmetic only: the name shown in Keedex's question.
export function browserName(nav) {
  if (nav?.brave) return "Brave";
  const brands = (nav?.userAgentData?.brands ?? []).map((b) => b.brand);
  if (brands.includes("Microsoft Edge")) return "Edge";
  if (brands.includes("Vivaldi")) return "Vivaldi";
  if (brands.includes("Chromium") && !brands.includes("Google Chrome") && !brands.includes("Opera")) {
    return "Chromium";
  }
  return "Chrome";
}

export class NotRunning extends Error {}

// Requests and responses with numeric ids over one native messaging port.
export function createSession(port, onDisconnected = () => {}) {
  const waiting = new Map();
  let nextId = 1;
  let open = true;

  function end() {
    open = false;
    for (const { reject } of waiting.values()) reject(new NotRunning());
    waiting.clear();
  }

  port.onMessage.addListener((message) => {
    const request = waiting.get(message?.id);
    if (!request) return;
    waiting.delete(message.id);
    request.resolve(message);
  });
  port.onDisconnect.addListener(() => {
    onDisconnected();
    end();
  });

  return {
    request(message) {
      return new Promise((resolve, reject) => {
        if (!open) return reject(new NotRunning());
        const id = nextId++;
        waiting.set(id, { resolve, reject });
        try {
          port.postMessage({ ...message, id });
        } catch {
          waiting.delete(id);
          reject(new NotRunning());
        }
      });
    },
    close() {
      if (!open) return;
      end();
      port.disconnect();
    },
  };
}
