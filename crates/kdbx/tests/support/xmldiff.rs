//! Structural comparison of two KeePass inner XML documents.
//!
//! Works on the raw XML, not on any parsed model, so it sees elements and attributes that a
//! reader would ignore. Entries and groups are matched by UUID, fields by key.

use std::collections::BTreeMap;

use super::{Finding, Kind, short};

#[derive(Debug)]
pub struct Node {
    pub name: String,
    pub attrs: BTreeMap<String, String>,
    /// Text content; empty when the element has child elements.
    pub text: String,
    pub children: Vec<Node>,
}

pub fn parse(xml: &[u8]) -> Result<Node, String> {
    let text = std::str::from_utf8(xml).map_err(|e| e.to_string())?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let doc = roxmltree::Document::parse(text).map_err(|e| e.to_string())?;
    Ok(build(doc.root_element()))
}

fn build(node: roxmltree::Node<'_, '_>) -> Node {
    let children: Vec<Node> = node
        .children()
        .filter(|c| c.is_element())
        .map(build)
        .collect();
    let text = if children.is_empty() {
        node.children().filter_map(|c| c.text()).collect()
    } else {
        String::new()
    };
    Node {
        name: node.tag_name().name().to_string(),
        attrs: node
            .attributes()
            .map(|a| (a.name().to_string(), a.value().to_string()))
            .collect(),
        text,
        children,
    }
}

impl Node {
    fn child_text(&self, name: &str) -> Option<&str> {
        self.children
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.text.as_str())
    }

    fn is_empty(&self) -> bool {
        self.text.is_empty() && self.children.is_empty() && self.attrs.is_empty()
    }

    fn is_protected(&self) -> bool {
        self.attrs
            .get("Protected")
            .is_some_and(|v| v.eq_ignore_ascii_case("true") || v == "1")
    }

    fn title(&self) -> Option<&str> {
        self.children
            .iter()
            .find(|c| c.name == "String" && c.child_text("Key") == Some("Title"))
            .and_then(|c| c.child_text("Value"))
    }

    fn summary(&self) -> String {
        if self.children.is_empty() {
            format!("\"{}\"", short(&self.text))
        } else {
            format!("{} child elements", self.children.len())
        }
    }
}

/// What to leave out of the comparison.
#[derive(Default)]
pub struct Options {
    /// Base64 UUIDs of entries the test itself added.
    pub added_entries: Vec<String>,
    /// Findings a save is meant to produce: path, kind and the reason.
    pub expected: Vec<(&'static str, Kind, &'static str)>,
    /// Compare the text of `Protected="True"` values. Only meaningful when both documents hold
    /// plaintext, as in a client's XML export.
    pub compare_protected_text: bool,
}

/// Element kinds whose order among their siblings is checked, and whether that order carries
/// meaning. Groups, entries, fields and auto-type rules are shown in file order by clients;
/// custom data and deleted objects are sets.
const ORDERED: [(&str, bool); 7] = [
    ("Group", true),
    ("Entry", true),
    ("String", true),
    ("Binary", true),
    ("Association", true),
    ("Item", false),
    ("DeletedObject", false),
];

/// Elements that a writer may add with this value without changing anything: the value is the
/// default a reader assumes when the element is missing.
const DEFAULTS: [(&str, &str); 4] = [
    ("QualityCheck", "True"),
    ("IsExpanded", "True"),
    ("EnableAutoType", "null"),
    ("EnableSearching", "null"),
];

fn is_bool(value: &str) -> bool {
    ["true", "false", "null"]
        .iter()
        .any(|b| value.eq_ignore_ascii_case(b))
}

/// A KDBX timestamp as seconds since 0001-01-01: KDBX 3 writes ISO 8601 text
/// (`2016-01-28T18:56:59Z`), KDBX 4 the same count as base64 of a little-endian 64-bit integer.
fn timestamp(value: &str) -> Option<i64> {
    let bytes = value.as_bytes();
    if bytes.len() == 20 && bytes[4] == b'-' && bytes[10] == b'T' && bytes[19] == b'Z' {
        let number = |range: std::ops::Range<usize>| value.get(range)?.parse::<i64>().ok();
        let (year, month, day) = (number(0..4)?, number(5..7)?, number(8..10)?);
        let (hour, minute, second) = (number(11..13)?, number(14..16)?, number(17..19)?);
        // Days since 0001-01-01 in the proleptic Gregorian calendar.
        let y = if month <= 2 { year - 1 } else { year };
        let era = y.div_euclid(400);
        let year_of_era = y.rem_euclid(400);
        let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        let days = era * 146_097 + day_of_era - 306;
        return Some(days * 86_400 + hour * 3_600 + minute * 60 + second);
    }
    if bytes.len() == 12 && bytes[11] == b'=' {
        let mut n: u128 = 0;
        for &c in &bytes[..11] {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => return None,
            };
            n = (n << 6) | u128::from(v);
        }
        // 11 characters hold 66 bits: 8 bytes and 2 bits of padding.
        let raw = ((n >> 2) as u64).to_be_bytes();
        return Some(i64::from_le_bytes(raw));
    }
    None
}

/// The same instant in the two encodings.
fn same_instant(a: &str, b: &str) -> bool {
    a != b && matches!((timestamp(a), timestamp(b)), (Some(x), Some(y)) if x == y)
}

/// Tags as a list, whichever of the two separators the writer used.
fn tags(value: &str) -> Vec<&str> {
    value
        .split([';', ','])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect()
}

struct Keyed<'a> {
    key: String,
    label: String,
    node: &'a Node,
}

/// Give each child a key that identifies the same item in the other document.
fn keyed<'a>(parent: &'a Node) -> Vec<Keyed<'a>> {
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for child in &parent.children {
        let (id, label) = match (child.name.as_str(), parent.name.as_str()) {
            ("Entry", "History") => (None, "version".to_string()),
            ("Group", _) => (
                child.child_text("UUID").map(str::to_string),
                format!("Group \"{}\"", child.child_text("Name").unwrap_or("")),
            ),
            ("Entry", _) => (
                child.child_text("UUID").map(str::to_string),
                format!("Entry \"{}\"", child.title().unwrap_or("")),
            ),
            ("String" | "Binary" | "Item", _) if child.child_text("Key").is_some() => {
                let key = child.child_text("Key").unwrap_or_default();
                (Some(key.to_string()), format!("{} \"{}\"", child.name, key))
            }
            ("DeletedObject" | "Icon", _) => {
                let uuid = child.child_text("UUID").unwrap_or_default();
                (Some(uuid.to_string()), format!("{} {}", child.name, uuid))
            }
            ("Binary", "Binaries") => {
                let id = child.attrs.get("ID").cloned().unwrap_or_default();
                (Some(id.clone()), format!("Binary ID={id}"))
            }
            _ => (None, child.name.clone()),
        };

        // Items without an identity, and duplicates of one, are told apart by their position.
        let base = format!("{}\u{1}{}", child.name, id.unwrap_or_default());
        let n = seen.entry(base.clone()).or_insert(0);
        let (key, label) = if *n == 0 && label != "version" {
            (base, label)
        } else {
            (format!("{base}\u{1}{n}"), format!("{label} #{}", *n + 1))
        };
        *n += 1;

        out.push(Keyed {
            key,
            label,
            node: child,
        });
    }
    out
}

/// The UUIDs of the custom icons a document holds in `Meta/CustomIcons`.
pub fn custom_icon_uuids(root: &Node) -> std::collections::BTreeSet<String> {
    fn child<'a>(node: &'a Node, name: &'a str) -> impl Iterator<Item = &'a Node> {
        node.children.iter().filter(move |c| c.name == name)
    }
    let mut out = std::collections::BTreeSet::new();
    for meta in child(root, "Meta") {
        for icons in child(meta, "CustomIcons") {
            for icon in child(icons, "Icon") {
                if let Some(uuid) = icon.child_text("UUID") {
                    out.insert(uuid.to_string());
                }
            }
        }
    }
    out
}

/// The path of every element in a document, as `diff` reports them.
pub fn paths(root: &Node) -> std::collections::BTreeSet<String> {
    fn collect(node: &Node, path: &str, out: &mut std::collections::BTreeSet<String>) {
        for item in keyed(node) {
            let child_path = if path.is_empty() {
                item.label.clone()
            } else {
                format!("{path}/{}", item.label)
            };
            collect(item.node, &child_path, out);
            out.insert(child_path);
        }
    }
    let mut out = std::collections::BTreeSet::new();
    collect(root, "", &mut out);
    out
}

pub fn diff(a: &Node, b: &Node, options: &Options) -> Vec<Finding> {
    let mut out = Vec::new();
    walk(a, b, &a.name.clone(), options, &mut out);
    for finding in &mut out {
        // Paths are reported without the document element.
        if let Some(rest) = finding.path.strip_prefix("KeePassFile/") {
            finding.path = rest.to_string();
        }
        if let Some((_, _, reason)) = options
            .expected
            .iter()
            .find(|(path, kind, _)| *path == finding.path && *kind == finding.kind)
        {
            finding.kind = Kind::Expected;
            finding.detail = format!("{} ({reason})", finding.detail);
        }
    }
    out
}

fn walk(a: &Node, b: &Node, path: &str, options: &Options, out: &mut Vec<Finding>) {
    for (name, value) in &a.attrs {
        // Attachment references are positions in the file's pool; the pool is compared by content.
        if a.name == "Value" && name == "Ref" {
            continue;
        }
        match b.attrs.get(name) {
            // `Protected="False"` says what a missing attribute already means.
            None => out.push(Finding::new(
                if name == "Protected" && value.eq_ignore_ascii_case("false") {
                    Kind::Equivalent
                } else {
                    Kind::Lost
                },
                format!("{path}/@{name}"),
                format!("was \"{}\"", short(value)),
            )),
            Some(other) if other != value => out.push(Finding::new(
                Kind::Changed,
                format!("{path}/@{name}"),
                format!("\"{}\" → \"{}\"", short(value), short(other)),
            )),
            _ => {}
        }
    }
    for (name, value) in &b.attrs {
        if !a.attrs.contains_key(name) {
            out.push(Finding::new(
                Kind::Added,
                format!("{path}/@{name}"),
                format!("now \"{}\"", short(value)),
            ));
        }
    }

    let skip_text = (a.is_protected() || b.is_protected()) && !options.compare_protected_text;
    if a.children.is_empty() && b.children.is_empty() && !skip_text && a.text != b.text {
        let same_meaning = (is_bool(&a.text) && a.text.eq_ignore_ascii_case(&b.text))
            || (a.name == "Tags" && tags(&a.text) == tags(&b.text))
            || (a.name.ends_with("Color") && a.text.eq_ignore_ascii_case(&b.text))
            || same_instant(&a.text, &b.text);
        out.push(Finding::new(
            if same_meaning {
                Kind::Equivalent
            } else {
                Kind::Changed
            },
            path,
            format!("\"{}\" → \"{}\"", short(&a.text), short(&b.text)),
        ));
    }

    let ka = keyed(a);
    let kb = keyed(b);

    for item in &ka {
        let child_path = format!("{path}/{}", item.label);
        match kb.iter().find(|other| other.key == item.key) {
            Some(other) => walk(item.node, other.node, &child_path, options, out),
            None if item.node.is_empty() => out.push(Finding::new(
                Kind::EmptyElement,
                child_path,
                "empty element not written back",
            )),
            None => out.push(Finding::new(
                Kind::Lost,
                child_path,
                format!("was {}", item.node.summary()),
            )),
        }
    }
    for item in &kb {
        if ka.iter().any(|other| other.key == item.key) {
            continue;
        }
        if item.node.name == "Entry"
            && item
                .node
                .child_text("UUID")
                .is_some_and(|uuid| options.added_entries.iter().any(|added| added == uuid))
        {
            continue;
        }
        let child_path = format!("{path}/{}", item.label);
        if item.node.is_empty() {
            out.push(Finding::new(
                Kind::EmptyElement,
                child_path,
                "empty element added",
            ));
        } else if DEFAULTS.contains(&(item.node.name.as_str(), item.node.text.as_str())) {
            out.push(Finding::new(
                Kind::Equivalent,
                child_path,
                format!("default value {} now written out", item.node.summary()),
            ));
        } else {
            out.push(Finding::new(
                Kind::Added,
                child_path,
                format!("now {}", item.node.summary()),
            ));
        }
    }

    for (name, meaningful) in ORDERED {
        let order = |items: &[Keyed<'_>], others: &[Keyed<'_>]| -> Vec<String> {
            items
                .iter()
                .filter(|i| i.node.name == name && others.iter().any(|o| o.key == i.key))
                .map(|i| i.label.clone())
                .collect()
        };
        let (before, after) = (order(&ka, &kb), order(&kb, &ka));
        if before != after {
            out.push(Finding::new(
                if meaningful {
                    Kind::Reordered
                } else {
                    Kind::Equivalent
                },
                format!("{path}/<{name}> order"),
                format!("[{}] → [{}]", before.join(", "), after.join(", ")),
            ));
        }
    }
}
