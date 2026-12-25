// Shows what the service worker says. Never sees a password. All text goes in with
// textContent: titles and user names come from a database and may hold markup.

const view = document.getElementById("view");
let tabId;
let rows = [];
let selected = 0;
let working = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function send(message) {
  try {
    return (await chrome.runtime.sendMessage({ ...message, tabId })) ?? { state: "error" };
  } catch {
    return { state: "error" };
  }
}

function message(title, detail, action) {
  rows = [];
  const box = element("div", "message");
  box.append(element("p", "title", title));
  if (detail) box.append(element("p", "quiet", detail));
  let button;
  if (action) {
    button = element("button", "action", action.label);
    button.type = "button";
    button.addEventListener("click", action.run);
    box.append(button);
  }
  view.replaceChildren(box);
  button?.focus();
  return box;
}

function select(index) {
  if (index < 0 || index >= rows.length) return;
  rows[selected]?.classList.remove("selected");
  selected = index;
  rows[selected].classList.add("selected");
  rows[selected].focus();
}

function row(match, origin) {
  const button = element("button", "row");
  button.type = "button";
  if (match.title || !match.user) button.append(element("span", "", match.title || "(no title)"));
  if (match.user) button.append(element("span", match.title ? "quiet" : "", match.user));
  button.addEventListener("focus", () => {
    if (rows[selected] !== button) select(rows.indexOf(button));
  });
  button.addEventListener("click", async () => {
    if (working) return;
    working = true;
    render(await send({ type: "fill", entry: match.entry, origin }));
    working = false;
  });
  return button;
}

function list({ host, site, origin, matches }) {
  const exact = matches.filter((m) => m.kind === "exact");
  const same = matches.filter((m) => m.kind !== "exact");
  rows = [];
  view.replaceChildren(element("p", "quiet host", host));
  const add = (match) => {
    const button = row(match, origin);
    rows.push(button);
    view.append(button);
  };
  exact.forEach(add);
  if (same.length) {
    const caption = `Saved for ${site || host}`;
    view.append(element("p", exact.length ? "quiet divider" : "quiet host", caption));
    same.forEach(add);
  }
  view.append(element("p", "quiet hint", "↑↓ choose · Enter fills"));
  selected = 0;
  select(0);
}

async function start(again) {
  render(await send({ type: "start", again }));
}

const tryAgain = { label: "Try again", run: () => start(true) };

async function openKeedex(event) {
  const button = event.currentTarget;
  button.disabled = true;
  button.parentElement.append(element("p", "quiet", "Opening…"));
  const opened = await send({ type: "open" });
  // With browser integration off there is no helper to start the app with.
  if (opened.state !== "opened") {
    return message(
      "Keedex could not be opened",
      "Open it yourself and turn on Browser integration in Settings",
    );
  }
  // Up to about 5 s for the app to come up.
  for (let attempt = 0; attempt < 8; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 600));
    const next = await send({ type: "start" });
    if (next.state !== "not_running") return render(next);
  }
  render({ state: "not_running" });
}

function render(state) {
  switch (state.state) {
    case "filled":
    case "inactive": // another tab is in front now: nothing was done
      return window.close();
    case "list":
      return list(state);
    case "locked":
      return message("Keedex is locked", "Unlock it, then the page is filled", {
        label: "Unlock",
        run: async () => render(await send({ type: "unlock" })),
      });
    case "not_running":
      return message("Keedex is not running", "Or browser integration is off", {
        label: "Open Keedex",
        run: openKeedex,
      });
    case "connecting":
      message(`Connect ${state.browser} to Keedex`, "Answer the question in Keedex");
      return send({ type: "wait" }).then(render);
    case "refused":
      return message("Not connected", "Keedex did not connect this browser", tryAgain);
    case "busy":
      return message("Keedex is busy", "Finish what is open there, then try again");
    case "none":
      return message(`No logins saved for ${state.host}`);
    case "no_fields":
      return message("No login fields on this page");
    case "unsupported":
      return message("Keedex cannot fill this page");
    default:
      return message("Something went wrong", "", tryAgain);
  }
}

document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") return window.close();
  if (!rows.length) return;
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    event.preventDefault();
    select(selected + (event.key === "ArrowDown" ? 1 : -1));
  } else if (event.key === "Enter") {
    event.preventDefault();
    if (!event.repeat) rows[selected].click();
  }
});

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
tabId = tab?.id;
start();
