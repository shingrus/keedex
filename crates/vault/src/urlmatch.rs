//! Which entries belong to a web page's address.
//!
//! The answer is for the site in the address bar and no other: a look-alike domain gets
//! nothing, and a list of matches carries titles and user names, never a password. The password
//! of one match is asked for separately ([`Vault::login_password`]), with the page's address
//! again, and is given only if that entry matches it.
//!
//! # Rules
//!
//! 1. The page address must parse (WHATWG, the `url` crate) with the scheme `http` or `https`
//!    and a host. Anything else (`file:`, `about:blank`, `chrome://…`, `data:`, `javascript:`,
//!    `blob:`, empty, unparsable) matches nothing. User information is not part of the host:
//!    `https://github.com@evil.io/` is the host `evil.io`. A backslash is a slash, as in a
//!    browser: `https://github.com\@evil.io/` is the host `github.com`.
//! 2. An entry's addresses are its URL field and its custom fields named exactly `KP2A_URL` or
//!    starting with `KP2A_URL_` (the "additional URLs" of KeePassXC-Browser and Keepass2Android),
//!    case-sensitive. Only the current version of the entry counts, not its history. The value
//!    is trimmed. A value the file protects counts too (it is compared, never shown).
//! 3. An address that starts with `http://` or `https://` (in any letter case) is read as it
//!    is; it may hold user information, which is ignored. Any other one with `://` anywhere
//!    never matches (`cmd://`, `ssh://`, `androidapp://`, `kdbx://`, `https:/a.com/?u=x://y` and
//!    the like). One without `://` is read as `https://<text>`, but only if it is not empty,
//!    has no whitespace and no backslash, does not start with `/`, and has no `@` before the
//!    first `/`, `?` or `#`: mail addresses, paths and most placeholders never match, while
//!    `medium.com/@me` is the host `medium.com`. `github.com:8080/x` is the host `github.com`,
//!    port 8080. Such a text is an IPv4 address only if its host is written as four decimal
//!    numbers with dots and without leading zeros, so `1234`, `10.1`, `192.168.1` and `0x7f.1`
//!    never match. A bracketed IPv6 address (`[::1]:8080`) is read as usual.
//! 4. Hosts are compared as the `url` crate normalises them: lower case, and international names
//!    in punycode. So a name written with look-alike letters of another script is a different
//!    host. One trailing dot is removed on both sides.
//! 5. Equal hosts are an exact match ([`MatchKind::ExactHost`]).
//! 6. Otherwise, on an `https` page only, two hosts are of the same site
//!    ([`MatchKind::SameSite`]) when both are domain names with the same registrable domain by
//!    the Public Suffix List (its ICANN and private sections, compiled into the program). So
//!    `login.github.com` and `github.com` are one site, `a.github.io` and `b.github.io` are
//!    not, and a host that is itself a public suffix matches only exactly. A top-level domain
//!    the list does not have (`.lan`, `.internal`) gives no same-site match, and neither does a
//!    name with an empty label. A service that gives its users subdomains but is not on the
//!    list counts as one site (`a.wordpress.com` and `b.wordpress.com`), which is why the kind
//!    of a match is returned, also with the password.
//! 7. IP addresses (in any spelling the `url` crate normalises, but see rule 3) and
//!    single-label names (`localhost`, `intranet`) match only exactly.
//! 8. When an entry's address names a port, even the default one, the page's port must be that
//!    one. When it names none, any port matches.
//! 9. An `https` address (or one without a scheme) is not offered on an `http` page. An `http`
//!    address is offered on both, on an `http` page only for the exact host (rule 6). This holds
//!    for each address of an entry by itself.
//! 10. Path, query and fragment are ignored.
//! 11. Entries in the recycle bin, or in a group inside it, are never offered. That is the group
//!     the database names as its bin (unless it is the root), also while the bin is switched off.
//! 12. An entry is listed once, with the best kind of its addresses. All exact matches come
//!     before all same-site ones; within a kind by title (ignoring case, then as written), ties
//!     in database order.

use url::{Host, Url};

use crate::groups::is_within;
use crate::ids::{EntryId, GroupId};
use crate::model::{Filter, StandardField};
use crate::reveal::FieldRef;
use crate::secret::Secret;
use crate::vault::Vault;

/// The custom field KeePassXC-Browser and Keepass2Android keep a further address in.
const EXTRA_URL: &str = "KP2A_URL";
/// The start of the names of the further ones: `KP2A_URL_1`, `KP2A_URL_2`, …
const EXTRA_URL_PREFIX: &str = "KP2A_URL_";

/// How closely an entry's address fits a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MatchKind {
    /// The same host.
    ExactHost,
    /// Another host of the same registrable domain.
    SameSite,
}

/// An entry that belongs to a page. It holds no secret: a title or user name the file protects
/// is empty here, as in the rest of the read API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginMatch {
    pub id: EntryId,
    pub title: String,
    pub user_name: String,
    /// Which of the standard fields the file protects, as in
    /// [`EntrySummary::hidden`](crate::EntrySummary::hidden): an empty title or user name named
    /// here is hidden, not blank.
    pub hidden: Vec<StandardField>,
    pub kind: MatchKind,
}

/// The password of a match, with how the entry matched, so a shell can ask before filling a
/// same-site match. `Debug` does not print the password.
#[derive(Debug, Clone)]
pub struct LoginPassword {
    pub kind: MatchKind,
    pub password: Secret,
}

/// The parts of a web address that matching looks at.
struct PageAddress {
    https: bool,
    /// Normalised, without the trailing dot.
    host: String,
    /// Whether the host is a name (not an IP address).
    is_domain: bool,
    /// The port in use: the one named, else the scheme's default.
    port: u16,
}

impl PageAddress {
    /// `None` for anything but an `http` or `https` address with a host.
    fn parse(text: &str) -> Option<Self> {
        let url = Url::parse(text).ok()?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let (host, is_domain) = match url.host()? {
            Host::Domain(name) => (name.strip_suffix('.').unwrap_or(name).to_owned(), true),
            Host::Ipv4(_) | Host::Ipv6(_) => (url.host_str()?.to_owned(), false),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            https,
            host,
            is_domain,
            port: url.port_or_known_default()?,
        })
    }
}

/// What a page's address says about where the page is, as matching sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSite {
    /// The host, normalised as for matching.
    pub host: String,
    /// The registrable domain; `None` for an IP address, a single label or an unknown suffix.
    pub site: Option<String>,
}

/// The host and site of the page at `page_url`; `None` for an address that is not a web page's
/// (the same rules as [`Vault::logins_for`]).
pub fn page_site(page_url: &str) -> Option<PageSite> {
    let page = PageAddress::parse(page_url)?;
    let site = page
        .is_domain
        .then(|| registrable_domain(&page.host))
        .flatten()
        .and_then(|site| std::str::from_utf8(site).ok())
        .map(str::to_owned);
    Some(PageSite {
        host: page.host,
        site,
    })
}

/// Whether an address of an entry fits the page, and how closely.
fn match_kind(entry_url: &str, page: &PageAddress) -> Option<MatchKind> {
    let (entry, names_port) = entry_address(entry_url)?;
    if entry.https && !page.https {
        return None;
    }
    if names_port && entry.port != page.port {
        return None;
    }
    if entry.host == page.host {
        return Some(MatchKind::ExactHost);
    }
    if page.https && entry.is_domain && page.is_domain {
        let site = registrable_domain(&entry.host)?;
        if registrable_domain(&page.host)? == site {
            return Some(MatchKind::SameSite);
        }
    }
    None
}

/// The address an entry's text stands for (rule 3), and whether the text names a port.
fn entry_address(entry_url: &str) -> Option<(PageAddress, bool)> {
    let text = entry_url.trim();
    let has_web_scheme = ["http://", "https://"].iter().any(|scheme| {
        text.get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    });
    if has_web_scheme {
        return Some((PageAddress::parse(text)?, names_port(text)));
    }
    if text.contains("://")
        || text.starts_with('/')
        || text.contains(|c: char| c.is_whitespace() || c == '\\')
    {
        return None;
    }
    let authority = text.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    let full = format!("https://{text}");
    let address = PageAddress::parse(&full)?;
    // The parser also takes `1234` or `10.1` for an IPv4 address; only the usual spelling is one.
    if !address.is_domain && !address.host.starts_with('[') {
        let written = authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host);
        if written != address.host {
            return None;
        }
    }
    Some((address, names_port(&full)))
}

/// Whether the text of an address names a port. The text starts with `http://` or `https://`
/// and parses. The parsed `Url` cannot tell: it drops a default port.
fn names_port(text: &str) -> bool {
    // As the parser does: tabs and line breaks are not there, and `\` is `/`.
    let text: String = text
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let Some((_, rest)) = text.split_once("://") else {
        return false;
    };
    let rest = rest.trim_start_matches(['/', '\\']);
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host_and_port = authority.rsplit('@').next().unwrap_or("");
    // The colons of a bracketed IPv6 address are not the port's.
    let after_host = match host_and_port.rsplit_once(']') {
        Some((_, after)) => after,
        None => host_and_port,
    };
    after_host
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.trim().is_empty())
}

/// The registrable domain of a normalised host name (the list knows international suffixes in
/// punycode too, so no conversion is needed). `None` when the name is itself a public suffix,
/// is under no suffix of the list, or has an empty label.
fn registrable_domain(host: &str) -> Option<&[u8]> {
    if host.split('.').any(str::is_empty) {
        return None;
    }
    let domain = psl::domain(host.as_bytes())?;
    domain.suffix().is_known().then(|| domain.as_bytes())
}

impl Vault {
    /// The entries that belong to the page at `page_url`, exact hosts first. Empty for an
    /// address that is not a web page's. The rules are in the source of this module.
    pub fn logins_for(&self, page_url: &str) -> Vec<LoginMatch> {
        let Some(page) = PageAddress::parse(page_url) else {
            return Vec::new();
        };
        // `entries(Filter::All)` keeps the order of the file. It leaves out the recycle bin only
        // while that is switched on, so the bin is looked for here as well (rule 11).
        let bin = self
            .db()
            .meta
            .recyclebin_uuid
            .filter(|uuid| !uuid.is_nil())
            .map(|uuid| GroupId::from_uuid(uuid).to_kdbx())
            .filter(|&bin| bin != self.db().root().id());
        let mut matches: Vec<LoginMatch> = self
            .entries(Filter::All)
            .into_iter()
            .filter_map(|summary| {
                if bin.is_some_and(|bin| is_within(self.db(), summary.group.to_kdbx(), bin)) {
                    return None;
                }
                let kind = self.entry_match(summary.id, &page)?;
                Some(LoginMatch {
                    id: summary.id,
                    title: summary.title,
                    user_name: summary.username,
                    hidden: summary.hidden,
                    kind,
                })
            })
            .collect();
        matches.sort_by_cached_key(|m| {
            (
                m.kind != MatchKind::ExactHost,
                m.title.to_lowercase(),
                m.title.clone(),
            )
        });
        matches
    }

    /// The password of `entry`, only if that entry is among [`Vault::logins_for`] the page at
    /// `page_url` right now. `None` otherwise, also for an unknown ID, an entry in the recycle
    /// bin and an address that is not a web page's: the caller cannot tell these apart.
    ///
    /// The limit of this: it ties an entry to an address, it does not prove that a browser is on
    /// that page. The shell has to cover that, by pairing and the user's approval.
    pub fn login_password(&self, entry: EntryId, page_url: &str) -> Option<LoginPassword> {
        let kind = self
            .logins_for(page_url)
            .iter()
            .find(|m| m.id == entry)?
            .kind;
        let password = self.reveal(entry, &FieldRef::Password).ok()?;
        Some(LoginPassword { kind, password })
    }

    /// The best kind over the addresses of one entry.
    fn entry_match(&self, id: EntryId, page: &PageAddress) -> Option<MatchKind> {
        let entry = self.db().entry(id.to_kdbx())?;
        let mut best = None;
        for (name, value) in &entry.fields {
            let is_url = name == kdbx::db::fields::URL
                || name == EXTRA_URL
                || name.starts_with(EXTRA_URL_PREFIX);
            if !is_url {
                continue;
            }
            match match_kind(value.get(), page) {
                Some(MatchKind::ExactHost) => return Some(MatchKind::ExactHost),
                Some(kind) => best = Some(kind),
                None => {}
            }
        }
        best
    }
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::{Credentials, EntryChanges, GroupId, NewEntry, NewField, NewGroup};

    use MatchKind::{ExactHost, SameSite};

    fn kind(entry: &str, page: &str) -> Option<MatchKind> {
        match_kind(entry, &PageAddress::parse(page)?)
    }

    #[track_caller]
    fn check(entry: &str, page: &str, expected: Option<MatchKind>) {
        assert_eq!(
            kind(entry, page),
            expected,
            "entry {entry:?}, page {page:?}"
        );
    }

    #[test]
    fn page_site_names_the_host_and_the_registrable_domain() {
        let of = |url: &str| page_site(url).map(|page| (page.host, page.site));
        let is = |host: &str, site: Option<&str>| Some((host.to_owned(), site.map(str::to_owned)));
        assert_eq!(
            of("https://GitHub.com./x?y"),
            is("github.com", Some("github.com"))
        );
        assert_eq!(
            of("http://login.a.co.uk:8080/"),
            is("login.a.co.uk", Some("a.co.uk"))
        );
        assert_eq!(
            of("https://x.a.github.io/"),
            is("x.a.github.io", Some("a.github.io"))
        );
        assert_eq!(of("https://192.168.0.1/"), is("192.168.0.1", None));
        assert_eq!(of("https://[::1]/"), is("[::1]", None));
        assert_eq!(of("https://localhost/"), is("localhost", None));
        assert_eq!(
            of("https://printer.home.lan/"),
            is("printer.home.lan", None)
        );
        for other in [
            "file:///x",
            "about:blank",
            "chrome://settings",
            "github.com",
            "",
        ] {
            assert_eq!(of(other), None, "{other:?}");
        }
    }

    #[test]
    fn rule_1_only_web_pages_match() {
        for page in [
            "file:///etc/passwd",
            "file://github.com/x",
            "about:blank",
            "chrome://settings",
            "chrome-extension://github.com/",
            "data:text/html,github.com",
            "javascript:alert(1)",
            "blob:https://github.com/0b5a",
            "ftp://github.com/",
            "ws://github.com/",
            "github.com",
            "",
            "   ",
            "https://",
            "https://./",
            "https://exa mple.com/",
        ] {
            assert!(PageAddress::parse(page).is_none(), "{page:?}");
        }
        check(
            "https://evil.io",
            "https://github.com@evil.io/",
            Some(ExactHost),
        );
        check(
            "HTTPS://GitHub.com",
            " https://github.com/ ",
            Some(ExactHost),
        );
    }

    #[test]
    fn rule_3_what_is_an_entry_address() {
        let page = "https://github.com/";
        for entry in [
            "github.com",
            "  github.com/login  ",
            "github.com:443",
            "https://user@github.com",
            "https://user:pw@github.com/x",
        ] {
            check(entry, page, Some(ExactHost));
        }
        check(
            "github.com:8080/x",
            "https://github.com:8080/",
            Some(ExactHost),
        );
        for entry in [
            "",
            "  ",
            "cmd://github.com",
            "ssh://github.com",
            "androidapp://github.com",
            "ftp://github.com",
            "otpauth://github.com",
            "kdbx://github.com",
            "file://github.com",
            "https://",
            "mailto:a@github.com",
            "mailto:github.com",
            "user@github.com",
            r"C:\github.com",
            r"github.com\x",
            "github.com login",
            "my bank",
            "{REF:U@I:46C9B1FFBD4ABC4BBB260C6190BAD20C}",
            "{REF:A}",
            "javascript:alert(1)",
            "github.com/?next=https://github.com",
            "//github.com",
            "/github.com",
            "https:/github.com:443/?n=https://x",
            " ftp://github.com",
        ] {
            check(entry, page, None);
        }
        check("mailto:a@evil.io", "https://evil.io/", None);
        check("user@evil.io", "https://evil.io/", None);
    }

    #[test]
    fn rule_3_scheme_less_oddities() {
        for (entry, page) in [
            ("1234", "https://0.0.4.210/"),
            ("10.1", "https://10.0.0.1/"),
            ("192.168.1", "https://192.168.0.1/"),
            ("0x7f.1", "https://127.0.0.1/"),
            ("010.0.0.1", "https://8.0.0.1/"),
            ("1234:80", "https://0.0.4.210:80/"),
            ("/etc/passwd", "https://etc/passwd"),
            ("C:/x", "https://x/"),
            ("tel:123", "https://123/"),
            ("tel:123", "https://tel/"),
            ("ftp://github.com", "https://github.com/"),
            (
                "https:/github.com:443/?n=https://x",
                "https://github.com:8443/",
            ),
        ] {
            check(entry, page, None);
        }
        check("HTTPS://GitHub.com", "https://github.com/", Some(ExactHost));
        check("Http://github.com", "http://github.com/", Some(ExactHost));
        check("medium.com/@me", "https://medium.com/", Some(ExactHost));
        check("medium.com?u=@me", "https://medium.com/", Some(ExactHost));
        check("medium.com#@me", "https://medium.com/", Some(ExactHost));
        check("192.168.0.1", "https://192.168.0.1/", Some(ExactHost));
        check(
            "192.168.0.1:8080/x",
            "https://192.168.0.1:8080/",
            Some(ExactHost),
        );
        check("[::1]:8080", "https://[::1]:8080/", Some(ExactHost));
    }

    #[test]
    fn rule_4_hosts_are_normalised() {
        check("GitHub.COM", "https://github.com/", Some(ExactHost));
        check("github.com.", "https://github.com/", Some(ExactHost));
        check("github.com", "https://GITHUB.com./", Some(ExactHost));
        check("github.com", "https://github%2ecom/", Some(ExactHost));
        // Cyrillic `а` in place of the Latin one.
        check("apple.com", "https://аpple.com/", None);
        check("https://аpple.com", "https://apple.com/", None);
        check("apple.com", "https://www.аpple.com/", None);
        check("аpple.com", "https://xn--pple-43d.com/", Some(ExactHost));
        check("bücher.de", "https://xn--bcher-kva.de/", Some(ExactHost));
    }

    #[test]
    fn rules_5_and_6_exact_and_same_site() {
        check("github.com", "https://github.com/", Some(ExactHost));
        check("github.com", "https://login.github.com/", Some(SameSite));
        check("login.github.com", "https://github.com/", Some(SameSite));
        check("a.github.com", "https://b.github.com/", Some(SameSite));
        // github.io is a public suffix of the private section.
        check("a.github.io", "https://b.github.io/", None);
        check("a.github.io", "https://x.a.github.io/", Some(SameSite));
        check("x.a.github.io", "https://a.github.io/", Some(SameSite));
        check("github.io", "https://a.github.io/", None);
        check("a.github.io", "https://github.io/", None);
        check("github.io", "https://github.io/", Some(ExactHost));
        check("co.uk", "https://a.co.uk/", None);
        check("co.uk", "https://co.uk/", Some(ExactHost));
        // Suffixes of several labels and international ones.
        check("a.co.uk", "https://b.co.uk/", None);
        check("a.co.uk", "https://www.a.co.uk/", Some(SameSite));
        check("a.xn--55qx5d.cn", "https://b.xn--55qx5d.cn/", None);
        check("a.公司.cn", "https://b.公司.cn/", None);
        check("a.公司.cn", "https://www.a.公司.cn/", Some(SameSite));
        check("bücher.de", "https://www.bücher.de/", Some(SameSite));
        // A top-level domain that is not in the list.
        check("nas.home.lan", "https://printer.home.lan/", None);
        check("nas.home.lan", "https://nas.home.lan/", Some(ExactHost));
        // Wildcard (`*.ck`) and exception (`!www.ck`) rules of the list.
        check("a.foo.ck", "https://b.foo.ck/", None);
        check("www.ck", "https://a.www.ck/", Some(SameSite));
        // Not on an `http` page.
        check("http://github.com", "http://evil.github.com/", None);
        check("http://a.github.com", "http://github.com/", None);
        check(
            "http://github.com",
            "https://login.github.com/",
            Some(SameSite),
        );
        // Empty labels.
        check("github.com", "https://a..github.com/", None);
        check("github.com", "https://github.com../", None);
    }

    #[test]
    fn rule_7_addresses_and_single_labels_match_only_exactly() {
        check("192.168.1.1", "https://192.168.1.1/", Some(ExactHost));
        check("192.168.1.1", "https://10.168.1.1/", None);
        check("https://127.0.0.1", "https://0x7f.1/", Some(ExactHost));
        check("http://0x7f.1/", "http://127.0.0.1/", Some(ExactHost));
        check("127.0.0.1", "https://127.0.0.1./", Some(ExactHost));
        check(
            "https://[::1]",
            "https://[0:0:0:0:0:0:0:1]/",
            Some(ExactHost),
        );
        check("https://[::1]", "https://[::2]/", None);
        check("localhost", "https://localhost/", Some(ExactHost));
        check("localhost", "https://a.localhost/", None);
        check("intranet", "https://www.intranet/", None);
        check("www.intranet", "https://intranet/", None);
    }

    #[test]
    fn rule_8_a_named_port_must_be_the_pages() {
        check("github.com", "https://github.com:8443/", Some(ExactHost));
        check(
            "https://github.com/",
            "https://github.com:8443/",
            Some(ExactHost),
        );
        check("github.com:", "https://github.com:8443/", Some(ExactHost));
        for entry in [
            "https://github.com:443",
            "github.com:443",
            "https://user:pw@github.com:443/x",
            r"https://github.com:443\x",
            "https://github.com:0443?q",
            "https://github.com:4\t43",
        ] {
            check(entry, "https://github.com/", Some(ExactHost));
            check(entry, "https://github.com:443/", Some(ExactHost));
            check(entry, "https://github.com:8443/", None);
        }
        check(
            "http://github.com:80",
            "http://github.com/",
            Some(ExactHost),
        );
        check("http://github.com:80", "https://github.com/", None);
        check(
            "https://github.com:443/?x=://y",
            "https://github.com:8443/",
            None,
        );
        check("github.com:8443", "https://github.com/", None);
        check(
            "github.com:8443",
            "https://www.github.com:8443/",
            Some(SameSite),
        );
        check("https://[::1]:443", "https://[::1]/", Some(ExactHost));
        check("https://[::1]:443", "https://[::1]:8443/", None);
        check("https://[::1]", "https://[::1]:8443/", Some(ExactHost));
        // A colon in the user information, path or query names no port.
        check(
            "https://u:1@github.com/a:2?b=:3",
            "https://github.com:9/",
            Some(ExactHost),
        );
    }

    #[test]
    fn rule_9_no_downgrade_to_http() {
        check("https://github.com", "http://github.com/", None);
        check("github.com", "http://github.com/", None);
        check("github.com", "http://www.github.com/", None);
        check("http://github.com", "http://github.com/", Some(ExactHost));
        check("http://github.com", "https://github.com/", Some(ExactHost));
    }

    #[test]
    fn rule_10_path_query_and_fragment_are_ignored() {
        check(
            "https://github.com/a/b?c=d#e",
            "https://github.com/z?y#x",
            Some(ExactHost),
        );
    }

    #[test]
    fn look_alike_pages_get_nothing() {
        for page in [
            "https://github.com.evil.io/",
            "https://evil.io/github.com",
            "https://evil.io/?u=https://github.com",
            "https://evil.io/#https://github.com",
            "https://github.com@evil.io/",
            "https://github.com:pw@evil.io/",
            "https://githubcom/",
            "https://evilgithub.com/",
            "https://github.co/",
            "https://github.io/",
            "https://xn--github-xxx.com/",
            "https://gıthub.com/",
            "https://github.com%2eevil.io/",
            "https://github.com-evil.io/",
            "http://github.com/",
        ] {
            check("https://github.com", page, None);
        }
    }

    #[test]
    fn a_backslash_ends_the_host_as_in_a_browser() {
        let page = r"https://github.com\@evil.io/";
        let url = Url::parse(page).unwrap();
        assert_eq!(url.host_str(), Some("github.com"));
        assert_eq!(url.as_str(), "https://github.com/@evil.io/");
        check("https://github.com", page, Some(ExactHost));
        check("https://evil.io", page, None);
    }

    // ---- with a database ------------------------------------------------------------------

    fn vault() -> Vault {
        Vault::create(&Credentials::password("x"), "Db").unwrap()
    }

    fn root(vault: &Vault) -> GroupId {
        vault.groups().root.id
    }

    fn add(vault: &mut Vault, title: &str, url: &str) -> EntryId {
        let root = root(vault);
        let new = NewEntry::new(title)
            .with_user_name(format!("{title}-user"))
            .with_password("hunter2-secret")
            .with_url(url);
        vault.add_entry(root, new).unwrap()
    }

    fn titles(vault: &Vault, page: &str) -> Vec<(String, MatchKind)> {
        vault
            .logins_for(page)
            .into_iter()
            .map(|m| (m.title, m.kind))
            .collect()
    }

    fn password(vault: &Vault, id: EntryId, page: &str) -> Option<String> {
        vault
            .login_password(id, page)
            .map(|login| login.password.expose().to_owned())
    }

    #[test]
    fn rule_2_addresses_come_from_the_url_and_kp2a_fields() {
        let mut vault = vault();
        let root = root(&vault);
        let mut new = NewEntry::new("Many").with_url("one.com");
        for (name, value, protected) in [
            ("KP2A_URL", " two.com ", false),
            ("KP2A_URL_1", "three.com", false),
            ("KP2A_URL_extra", "four.com", true),
            ("kp2a_url", "five.com", false),
            ("KP2A_URL2", "six.com", false),
            ("Other URL", "seven.com", false),
        ] {
            new = new.with_field(NewField::new(name, value, protected));
        }
        vault.add_entry(root, new).unwrap();
        for host in ["one.com", "two.com", "three.com", "four.com"] {
            assert_eq!(
                vault.logins_for(&format!("https://{host}/")).len(),
                1,
                "{host}"
            );
        }
        for host in ["five.com", "six.com", "seven.com"] {
            assert!(
                vault.logins_for(&format!("https://{host}/")).is_empty(),
                "{host}"
            );
        }
    }

    #[test]
    fn rule_2_history_does_not_count() {
        let mut vault = vault();
        let id = add(&mut vault, "Moved", "old.com");
        vault
            .update_entry(id, EntryChanges::new().with_url("new.com"))
            .unwrap();
        assert!(!vault.entry(id).unwrap().history.is_empty());
        assert!(vault.logins_for("https://old.com/").is_empty());
        assert_eq!(vault.logins_for("https://new.com/").len(), 1);
    }

    #[test]
    fn rule_9_is_per_address() {
        let mut vault = vault();
        let root = root(&vault);
        let new = NewEntry::new("Both")
            .with_url("https://a.com")
            .with_field(NewField::new("KP2A_URL_1", "http://a.com", false));
        vault.add_entry(root, new).unwrap();
        assert_eq!(vault.logins_for("http://a.com/").len(), 1);
    }

    #[test]
    fn rule_11_the_recycle_bin_is_left_out() {
        let mut vault = vault();
        let kept = add(&mut vault, "Kept", "github.com");
        let binned = add(&mut vault, "Binned", "github.com");
        let parent = root(&vault);
        let group = vault.add_group(parent, NewGroup::new("Old")).unwrap();
        let grouped = vault
            .add_entry(group, NewEntry::new("Grouped").with_url("github.com"))
            .unwrap();
        vault.delete_entry(binned).unwrap();
        vault.delete_group(group).unwrap();
        assert!(vault.is_in_recycle_bin(binned).unwrap());
        assert!(vault.is_in_recycle_bin(grouped).unwrap());

        let page = "https://github.com/";
        assert_eq!(titles(&vault, page), [("Kept".to_owned(), ExactHost)]);
        assert_eq!(
            password(&vault, kept, page).as_deref(),
            Some("hunter2-secret")
        );
        assert_eq!(password(&vault, binned, page), None);
        assert_eq!(password(&vault, grouped, page), None);

        // Switching the bin off offers nothing of what it still holds.
        assert!(vault.set_recycle_bin_enabled(false));
        assert_eq!(titles(&vault, page), [("Kept".to_owned(), ExactHost)]);
        assert_eq!(password(&vault, binned, page), None);
        assert_eq!(password(&vault, grouped, page), None);
    }

    #[test]
    fn rule_12_one_line_per_entry_exact_first_then_title() {
        let mut vault = vault();
        add(&mut vault, "alpha", "www.github.com");
        add(&mut vault, "zeta", "github.com");
        add(&mut vault, "beta", "github.com");
        add(&mut vault, "Beta", "github.com");
        add(&mut vault, "Aardvark", "api.github.com");
        let root = root(&vault);
        // Same-site by the URL, exact by a further address: exact, once.
        let new = NewEntry::new("Gamma")
            .with_url("www.github.com")
            .with_field(NewField::new("KP2A_URL", "github.com", false))
            .with_field(NewField::new("KP2A_URL_1", "api.github.com", false));
        vault.add_entry(root, new).unwrap();

        let expected = [
            ("Beta", ExactHost),
            ("beta", ExactHost),
            ("Gamma", ExactHost),
            ("zeta", ExactHost),
            ("Aardvark", SameSite),
            ("alpha", SameSite),
        ]
        .map(|(title, kind)| (title.to_owned(), kind));
        assert_eq!(titles(&vault, "https://github.com/"), expected);
    }

    #[test]
    fn rule_12_ties_keep_the_order_of_the_database() {
        let mut vault = vault();
        let ids: Vec<EntryId> = (0..5)
            .map(|_| add(&mut vault, "Same", "github.com"))
            .collect();
        let found: Vec<EntryId> = vault
            .logins_for("https://github.com/")
            .iter()
            .map(|m| m.id)
            .collect();
        assert_eq!(found, ids);
    }

    #[test]
    fn a_password_is_given_only_to_a_matching_page() {
        let mut vault = vault();
        let id = add(&mut vault, "GitHub", "https://github.com");
        assert_eq!(
            password(&vault, id, "https://github.com/login").as_deref(),
            Some("hunter2-secret")
        );
        assert_eq!(
            password(&vault, id, "https://gist.github.com/").as_deref(),
            Some("hunter2-secret")
        );
        for page in [
            "https://github.com.evil.io/",
            "https://gıthub.com/",
            "https://example.com/",
            "http://github.com/",
            "file:///github.com",
            "",
        ] {
            assert_eq!(password(&vault, id, page), None, "{page:?}");
        }
        let unknown = EntryId::from_uuid(Uuid::from_u128(1));
        assert_eq!(password(&vault, unknown, "https://github.com/"), None);
    }

    #[test]
    fn a_password_comes_with_the_kind_and_is_not_printed_by_debug() {
        let mut vault = vault();
        let id = add(&mut vault, "GitHub", "github.com");
        for (page, kind) in [
            ("https://github.com/", ExactHost),
            ("https://gist.github.com/", SameSite),
        ] {
            let login = vault.login_password(id, page).unwrap();
            assert_eq!(login.kind, kind);
            assert_eq!(login.password.expose(), "hunter2-secret");
            assert!(!format!("{login:?} {login:#?}").contains("hunter2"));
        }
    }

    #[test]
    fn a_password_is_given_through_a_further_address_alone() {
        let mut vault = vault();
        let root = root(&vault);
        let new = NewEntry::new("Further")
            .with_password("hunter2-secret")
            .with_field(NewField::new("KP2A_URL_1", "github.com", false));
        let id = vault.add_entry(root, new).unwrap();
        assert_eq!(
            password(&vault, id, "https://github.com/").as_deref(),
            Some("hunter2-secret")
        );
    }

    #[test]
    fn a_match_holds_no_password_and_no_protected_value() {
        let mut vault = vault();
        add(&mut vault, "GitHub", "github.com");
        let matches = vault.logins_for("https://github.com/");
        assert_eq!(matches[0].user_name, "GitHub-user");
        assert!(!format!("{:?}", matches[0]).contains("hunter2"));
    }

    #[test]
    fn a_protected_title_or_user_name_stays_hidden() {
        let mut vault = vault();
        let id = add(&mut vault, "GitHub", "github.com");
        {
            let mut entry = vault.db_mut().entry_mut(id.to_kdbx()).unwrap();
            entry.set_protected("Title", "secret-title");
            entry.set_protected("UserName", "secret-user");
            entry.set_protected("URL", "github.com");
        }
        let matches = vault.logins_for("https://github.com/");
        assert_eq!(matches.len(), 1, "a protected URL still matches");
        assert_eq!(matches[0].title, "");
        assert_eq!(matches[0].user_name, "");
        for field in [StandardField::Title, StandardField::UserName] {
            assert!(matches[0].hidden.contains(&field), "{field:?}");
        }
        assert!(!format!("{:?}", matches[0]).contains("secret"));
    }
}
