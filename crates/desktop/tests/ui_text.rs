//! Every piece of text in the window is a `Label` (see `ui/components.slint`), which gives the
//! system font the letter spacing the mockups' text has. A plain `Text` added later would be set
//! tighter than the rest: this finds it.

use std::path::Path;

#[test]
fn no_slint_file_sets_text_without_the_label() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&ui).expect("the ui folder") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|e| e != "slint") {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("a readable file");
        for (number, line) in source.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            // `Label` itself is the one place that inherits `Text`.
            if code.contains("inherits Text {") && code.contains("component Label") {
                continue;
            }
            let plain = code.contains("Text {")
                && !code.contains("TextInput")
                && code
                    .match_indices("Text {")
                    .any(|(at, _)| !code[..at].ends_with(|c: char| c.is_alphanumeric()));
            if plain {
                found.push(format!(
                    "{}:{}: {}",
                    path.file_name().unwrap().to_string_lossy(),
                    number + 1,
                    line.trim()
                ));
            }
        }
    }
    assert!(
        found.is_empty(),
        "use `Label` instead of `Text` (replace `Text {{` with `Label {{`):\n{}",
        found.join("\n")
    );
}
