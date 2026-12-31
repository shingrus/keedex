# Test vectors for the `share` crate

`vectors.json` is produced by running the canonical JavaScript protocol
(`frontend/src/lib/protocol.mjs` in the 1time.io repository, imported read-only) under Node. Both
scripts need the root of a 1time.io checkout, given as the first argument or in the environment
variable `ONETIME_REPO`; there is no default, and they exit with a message when it is missing:

    node crates/share/tests/vectors/make_vectors.mjs /path/to/1time.io > crates/share/tests/vectors/vectors.json

The script:

* asserts first that the JS still reproduces every value printed in 1time.io's agent spec
  (`frontend/src/lib/agent-spec.md` section 7: V1 to V6 and the expiry example), so a drifted
  `protocol.mjs` fails loudly instead of writing wrong vectors;
* pins `crypto.getRandomValues` to a fixed 12-byte IV (the same trick the 1time.io tests use) to
  produce deterministic ciphertext, which the Rust side must reproduce byte for byte;
* also records secrets made by the JS encrypt path (`js_encrypted`). Their tokens and IVs are fixed
  too, which makes the whole file reproducible: running the generator twice gives byte-identical
  output;
* records what the JS answers, or that it throws, for expiry codes, read windows, link formats,
  link parsing, origin normalisation, API URLs and base64url.

`tests/vectors.rs` consumes the file (only the parts about making a link). No test touches the network. The `*_with_iv` functions it uses
are behind the `test-vectors` cargo feature (this crate's tests turn it on through a dev-dependency
on itself).

## The other direction: JS decrypts what Rust encrypted

Rust ciphertext with a random IV cannot be pinned, so this is a script run on demand (needs Node):

    cargo run -q -p share --example emit | node crates/share/tests/vectors/verify_rust_output.mjs /path/to/1time.io

It prints `ok: JS decrypted and re-derived N secrets encrypted by Rust`. With fixed IVs the same
guarantee is a plain Rust test (`rust_reproduces_js_ciphertext_for_fixed_ivs`).
