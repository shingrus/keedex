// Finding and filling the login fields of a page.
//
// This is a plain script, not a module, because chrome.scripting.executeScript can only
// inject classic files. The worker injects it into the page's isolated world (which page
// scripts cannot see) and then calls globalThis.keedexFields.fill(); the node tests import
// the very same file and call chooseFields(). It may be injected more than once, so it
// declares nothing at the top level.
(() => {
  const USER_TYPES = ["text", "email", "tel"];
  const USER_NAME = /user|login|email|identifier/i;

  const hasToken = (candidate, ...tokens) =>
    String(candidate.autocomplete || "")
      .toLowerCase()
      .split(/\s+/)
      .some((t) => tokens.includes(t));

  const usable = (c) => c.tag === "input" && c.visible && !c.disabled && !c.readOnly;

  // The best of the user-name candidates by hint, or undefined when none has a hint.
  const hinted = (list) =>
    list.find((c) => hasToken(c, "username", "email")) ||
    list.find((c) => c.type === "email") ||
    list.find((c) => USER_NAME.test(c.name || "") || USER_NAME.test(c.id || ""));

  // candidates: the page's inputs in document order, as plain objects
  // {index, tag, type, autocomplete, name, id, visible, disabled, readOnly, inForm}.
  function chooseFields(candidates) {
    const ready = candidates.filter(usable);
    const passwords = ready.filter((c) => c.type === "password");
    // Sign-up and change forms have several: only ever one is filled, the first that fits.
    const password =
      passwords.find((c) => hasToken(c, "current-password")) ||
      passwords.find((c) => !hasToken(c, "new-password")) ||
      passwords[0];
    const users = ready.filter((c) => USER_TYPES.includes(c.type));

    if (!password) {
      // Two-step sign-in: only a field that says it is for the user name.
      const user = hinted(users);
      return { user: user ? user.index : null, password: null };
    }

    const at = candidates.indexOf(password);
    const before = users
      .filter((c) => candidates.indexOf(c) < at && c.inForm === password.inForm)
      .reverse(); // nearest first
    const user = hinted(before) || before[0];
    return { user: user ? user.index : null, password: password.index };
  }

  // A page can shadow DOM properties (<input name="parentElement"> replaces its form's
  // parentElement, <form name="forms"> replaces document.forms), so what is read from the
  // page goes through the prototypes' own getters and methods.
  const read = (proto, property, node) =>
    Object.getOwnPropertyDescriptor(proto, property).get.call(node);
  const attribute = (el, name) => Element.prototype.getAttribute.call(el, name);
  const MAX_DEPTH = 200;

  function isVisible(el) {
    if (Element.prototype.getClientRects.call(el).length === 0) return false;
    const box = Element.prototype.getBoundingClientRect.call(el);
    if (box.width < 2 || box.height < 2) return false;
    // Pushed off the top or left edge of the page.
    if (box.right + window.scrollX <= 0 || box.bottom + window.scrollY <= 0) return false;
    if (getComputedStyle(el).visibility !== "visible") return false;
    let node = el;
    for (let depth = 0; node; depth++) {
      if (depth >= MAX_DEPTH) return false;
      const style = getComputedStyle(node);
      if (style.display === "none" || style.opacity === "0") return false;
      if (attribute(node, "aria-hidden") === "true") return false;
      node = read(Node.prototype, "parentElement", node);
    }
    return true;
  }

  function setValue(el, value) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    EventTarget.prototype.dispatchEvent.call(el, new Event("input", { bubbles: true }));
    EventTarget.prototype.dispatchEvent.call(el, new Event("change", { bubbles: true }));
  }

  function fillPage(user, password) {
    const inputs = Array.from(
      Document.prototype.querySelectorAll.call(document, "input"),
    ).filter((el) => el instanceof HTMLInputElement);
    const forms = []; // the distinct forms of these inputs; a field's inForm is the index
    const formIndex = (el) => {
      const form = read(HTMLInputElement.prototype, "form", el);
      if (!form) return null;
      if (!forms.includes(form)) forms.push(form);
      return forms.indexOf(form);
    };
    const chosen = chooseFields(
      inputs.map((el, index) => ({
        index,
        tag: "input",
        type: read(HTMLInputElement.prototype, "type", el),
        autocomplete: attribute(el, "autocomplete") || "",
        name: attribute(el, "name") || "",
        id: attribute(el, "id") || "",
        visible: isVisible(el),
        disabled: Element.prototype.matches.call(el, ":disabled"),
        readOnly: read(HTMLInputElement.prototype, "readOnly", el),
        inForm: formIndex(el),
      })),
    );
    const userField = chosen.user !== null && user ? inputs[chosen.user] : null;
    const passwordField = chosen.password !== null && password ? inputs[chosen.password] : null;
    if (userField) setValue(userField, user);
    if (passwordField) setValue(passwordField, password);
    const last = passwordField || userField;
    if (last) HTMLElement.prototype.focus.call(last);
    if (userField && passwordField) return { filled: "both" };
    if (passwordField) return { filled: "password" };
    return { filled: userField ? "user" : "none" };
  }

  // Fills the page and says what was filled. Does not submit. Never throws: an error could
  // otherwise carry the arguments out of here.
  function fill(user, password) {
    try {
      return fillPage(user, password);
    } catch {
      return { filled: "none" };
    }
  }

  globalThis.keedexFields = { chooseFields, fill };
})();
