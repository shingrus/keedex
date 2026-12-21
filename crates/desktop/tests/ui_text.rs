//! Every piece of text in the window is a `Label` (see `ui/components.slint`), which gives the
//! system font the letter spacing the mockups' text has. A plain `Text` added later would be set
//! tighter than the rest: this finds it, in every `.slint` file under `ui`, in subfolders too.

use std::path::{Path, PathBuf};

/// `source` with the comments and the string literals blanked out (newlines kept, so that the
/// line numbers stay).
fn code_only(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            out.push_str("  ");
            i += 2;
            while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                out.push(blank(chars[i]));
                i += 1;
            }
            if i < chars.len() {
                out.push_str("  ");
                i += 2;
            }
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    out.push(' ');
                    i += 1;
                }
                out.push(blank(chars[i]));
                i += 1;
            }
            out.push(' ');
            i += 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The lines (counted from 1) where a plain `Text` is made or inherited: `Text {`, `Text` with the
/// brace on a later line, `x := Text {`, `inherits Text`. The one place that may inherit `Text` is
/// `Label` itself.
fn plain_text_lines(source: &str) -> Vec<usize> {
    let code = code_only(source);
    let chars: Vec<char> = code.chars().collect();
    let is_word = |c: char| c.is_alphanumeric() || c == '_' || c == '-';
    let mut words: Vec<(String, usize, usize)> = Vec::new(); // (word, line, index after it)
    let mut line = 1;
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\n' {
            line += 1;
            i += 1;
        } else if is_word(chars[i]) {
            let start = i;
            while i < chars.len() && is_word(chars[i]) {
                i += 1;
            }
            words.push((chars[start..i].iter().collect(), line, i));
        } else {
            i += 1;
        }
    }
    let mut found = Vec::new();
    for (n, (word, line, end)) in words.iter().enumerate() {
        if word != "Text" {
            continue;
        }
        let opens = chars[*end..].iter().find(|c| !c.is_whitespace()) == Some(&'{');
        let inherits = n > 0 && words[n - 1].0 == "inherits";
        let is_label = inherits && n > 1 && words[n - 2].0 == "Label";
        if (opens || inherits) && !is_label {
            found.push(*line);
        }
    }
    found
}

fn slint_files(folder: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(folder).expect("a readable folder") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            slint_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "slint") {
            out.push(path);
        }
    }
}

#[test]
fn no_slint_file_sets_text_without_the_label() {
    let ui = Path::new(env!("CARGO_MANIFEST_DIR")).join("ui");
    let mut files = Vec::new();
    slint_files(&ui, &mut files);
    assert!(!files.is_empty(), "no .slint file found under {ui:?}");
    let mut found = Vec::new();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("a readable file");
        for line in plain_text_lines(&source) {
            found.push(format!(
                "{}:{line}: {}",
                path.strip_prefix(&ui).unwrap().display(),
                source.lines().nth(line - 1).unwrap_or("").trim()
            ));
        }
    }
    assert!(
        found.is_empty(),
        "use `Label` instead of `Text` (replace `Text {{` with `Label {{`):\n{}",
        found.join("\n")
    );
}

#[test]
fn the_finder_sees_every_way_to_write_a_plain_text() {
    assert_eq!(plain_text_lines("Text { text: \"a\"; }"), [1]);
    assert_eq!(plain_text_lines("Text{ }"), [1]);
    assert_eq!(plain_text_lines("a := Text {\n}"), [1]);
    assert_eq!(plain_text_lines("x\nText\n{\n}"), [2]);
    assert_eq!(plain_text_lines("Text\n\n   {"), [1]);
    assert_eq!(plain_text_lines("component A inherits Text {"), [1]);
    assert_eq!(plain_text_lines("component A inherits\n Text\n {"), [2]);
}

#[test]
fn the_finder_leaves_alone_what_is_not_a_plain_text() {
    // The one component that inherits `Text` is `Label`.
    assert!(plain_text_lines("export component Label inherits Text {").is_empty());
    // Other names that end or start with it.
    assert!(plain_text_lines("TextInput { }\nLabel { }\nMyText { }\nText-x { }").is_empty());
    // Comments and strings.
    assert!(plain_text_lines("// Text {\n").is_empty());
    assert!(plain_text_lines("/* a\n Text {\n */ Label { }").is_empty());
    assert!(plain_text_lines("text: \"Text {\";").is_empty());
    assert!(plain_text_lines("text: \"a \\\" Text {\";").is_empty());
    // After a comment or a string, the code goes on being read, and the lines are counted.
    assert_eq!(plain_text_lines("/* a\nb */\n\"x\" Text {"), [3]);
    // The word alone, not followed by a brace (a type name in a declaration).
    assert!(plain_text_lines("in property <string> Text;").is_empty());
}
