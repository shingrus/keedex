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

  function isVisible(el) {
    if (el.getClientRects().length === 0) return false;
    const box = el.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return false;
    // Pushed off the top or left edge of the page.
    if (box.right + window.scrollX <= 0 || box.bottom + window.scrollY <= 0) return false;
    if (getComputedStyle(el).visibility !== "visible") return false;
    for (let node = el; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.display === "none" || style.opacity === "0") return false;
      if (node.getAttribute("aria-hidden") === "true") return false;
    }
    return true;
  }

  function setValue(el, value) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  // Fills the page and says what was filled. Does not submit.
  function fill(user, password) {
    const inputs = Array.from(document.querySelectorAll("input"));
    const forms = Array.from(document.forms);
    const chosen = chooseFields(
      inputs.map((el, index) => ({
        index,
        tag: "input",
        type: el.type,
        autocomplete: el.getAttribute("autocomplete") || "",
        name: el.getAttribute("name") || "",
        id: el.getAttribute("id") || "",
        visible: isVisible(el),
        disabled: el.matches(":disabled"),
        readOnly: el.readOnly,
        inForm: el.form ? forms.indexOf(el.form) : null,
      })),
    );
    const userField = chosen.user !== null && user ? inputs[chosen.user] : null;
    const passwordField = chosen.password !== null && password ? inputs[chosen.password] : null;
    if (userField) setValue(userField, user);
    if (passwordField) setValue(passwordField, password);
    (passwordField || userField)?.focus();
    if (userField && passwordField) return { filled: "both" };
    if (passwordField) return { filled: "password" };
    return { filled: userField ? "user" : "none" };
  }

  globalThis.keedexFields = { chooseFields, fill };
})();
