import test from "node:test";
import assert from "node:assert/strict";
import "../fields.js";

const { chooseFields } = globalThis.keedexFields;

// Short form: each field is a type plus what differs from a plain visible input.
const page = (...fields) =>
  fields.map((f, index) => ({
    index,
    tag: "input",
    type: "text",
    autocomplete: "",
    name: "",
    id: "",
    visible: true,
    disabled: false,
    readOnly: false,
    inForm: 0,
    ...f,
  }));
const pw = (more) => ({ type: "password", ...more });

test("login form", () => {
  assert.deepEqual(chooseFields(page({ name: "username" }, pw())), { user: 0, password: 1 });
});

test("sign-up form with two password fields: only the first", () => {
  const fields = page(
    { type: "email" },
    pw({ autocomplete: "new-password" }),
    pw({ autocomplete: "new-password" }),
  );
  assert.deepEqual(chooseFields(fields), { user: 0, password: 1 });
});

test("new-password is skipped when another password field exists", () => {
  const fields = page({ name: "user" }, pw({ autocomplete: "new-password" }), pw());
  assert.equal(chooseFields(fields).password, 2);
});

test("current-password is preferred", () => {
  const fields = page(pw(), pw({ autocomplete: "section-a current-password" }));
  assert.equal(chooseFields(fields).password, 1);
});

test("two-step: the user field only", () => {
  const fields = page({ name: "q" }, { autocomplete: "username webauthn" });
  assert.deepEqual(chooseFields(fields), { user: 1, password: null });
});

test("two-step: a field with no hint is not filled", () => {
  assert.deepEqual(chooseFields(page({ name: "q" })), { user: null, password: null });
});

test("hidden fields are ignored", () => {
  const fields = page(
    { name: "email", visible: false },
    { name: "login" },
    pw({ visible: false }),
    pw(),
  );
  assert.deepEqual(chooseFields(fields), { user: 1, password: 3 });
});

test("no fields", () => {
  assert.deepEqual(chooseFields([]), { user: null, password: null });
});

test("a user field after the password is not chosen", () => {
  assert.deepEqual(chooseFields(page(pw(), { name: "email" })), { user: null, password: 0 });
});

test("disabled and readonly fields are skipped", () => {
  const fields = page(
    { name: "user" },
    { name: "username", disabled: true },
    { name: "email", readOnly: true },
    pw({ disabled: true }),
    pw({ readOnly: true }),
    pw(),
  );
  assert.deepEqual(chooseFields(fields), { user: 0, password: 5 });
});

test("the user field comes from the password's form", () => {
  const fields = page({ name: "email", inForm: 0 }, { inForm: 1 }, pw({ inForm: 1 }));
  assert.deepEqual(chooseFields(fields), { user: 1, password: 2 });
});

test("without a form, document order; hints beat nearness", () => {
  const fields = page(
    { autocomplete: "username", inForm: null },
    { inForm: null },
    pw({ inForm: null }),
  );
  assert.deepEqual(chooseFields(fields), { user: 0, password: 2 });
});

test("fill never throws: with no page to read it fills nothing", () => {
  assert.deepEqual(globalThis.keedexFields.fill("me", "secret"), { filled: "none" });
});

test("search and other types are never the user field", () => {
  const fields = page({ type: "search", name: "user" }, pw());
  assert.equal(chooseFields(fields).user, null);
});
