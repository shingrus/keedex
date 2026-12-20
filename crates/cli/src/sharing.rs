//! `share`: send one field of an entry to 1time.io as a one-time link.
//!
//! The value leaves the computer, so nothing is sent before the user has said yes (on the
//! terminal, or with `--yes`), and a run that has no terminal to ask on and no `--yes` is
//! refused before the database is even opened. The link goes to standard output like any
//! secret; what was shared (the entry's path and the field's name, never the value) goes to
//! standard error.

use std::io::{self, IsTerminal, Write};

use clap::Args;
use share::{Client, CreateOptions, CreatedLink, Transport, UreqTransport};
use vault::{FieldRef, StandardField};

use crate::out::{OutError, SecretOut};
use crate::secrets::{LineError, expect_end_of_input, read_line, read_secret_to_send};
use crate::text::neutralize;
use crate::{
    Failure, Open, exit, field_secret, hidden, note, open_vault, parse_entry_spec, path_text,
    resolve_entry, reveal_target,
};

/// The service, by the host name the confirmation shows.
const SERVICE_HOST: &str = "1time.io";

/// The attribution name sent with every call (`?src=`), and the user agent.
const SRC: &str = "keedex";
const USER_AGENT: &str = concat!("keedex-cli/", env!("CARGO_PKG_VERSION"));

/// The environment variable that points `share` at a server of the tests.
pub const TEST_URL_VARIABLE: &str = "KEEDEX_TEST_SHARE_URL";

#[derive(Args)]
pub struct ShareArgs {
    #[command(flatten)]
    pub open: Open,

    /// ID or path of the entry (see `show --help`).
    pub entry: String,

    /// The field to share: title, username, password, url or notes (any letter case), or the
    /// exact name of a custom field. The default is the password.
    #[arg(
        long,
        value_name = "NAME",
        conflicts_with = "custom_field",
        default_value = "password"
    )]
    pub field: String,

    /// The custom field with exactly this name, whatever the name (this reaches a custom field
    /// that is called `password`). Cannot be combined with --field.
    #[arg(long, value_name = "NAME")]
    pub custom_field: Option<String>,

    /// Send without asking for a confirmation.
    #[arg(long)]
    pub yes: bool,

    /// How long the link works: `90s`, `30m`, `12h`, `7d`, or a number of seconds; at most 30
    /// days. The default is one day.
    #[arg(long, value_name = "TIME", value_parser = parse_duration)]
    pub expires: Option<u64>,

    /// How many times the link can be opened, 1 to 10. The default is 1.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u8).range(1..=10))]
    pub views: Option<u8>,

    /// Ask for a passphrase that the reader needs besides the link. It is read like the other
    /// secrets: KEEDEX_SHARE_PASSPHRASE, else typed twice, else a line of standard input. It
    /// has to reach the reader another way than the link.
    #[arg(long)]
    pub passphrase: bool,
}

/// A time as `90s`, `30m`, `12h`, `7d` or plain seconds, in seconds; 1 second to 30 days.
fn parse_duration(text: &str) -> Result<u64, String> {
    let text = text.trim();
    let (digits, unit) = match text.char_indices().last() {
        Some((index, unit @ ('s' | 'm' | 'h' | 'd'))) => (&text[..index], unit),
        _ => (text, 's'),
    };
    let number: u64 = digits
        .parse()
        .map_err(|_| "expected a number with s, m, h or d after it, such as 30m".to_string())?;
    let seconds = number
        .checked_mul(match unit {
            'm' => 60,
            'h' => 3_600,
            'd' => 86_400,
            _ => 1,
        })
        .ok_or_else(|| "that is too long".to_string())?;
    if !(1..=share::client::MAX_DURATION_SECS).contains(&seconds) {
        return Err("the time must be from 1 second to 30 days".to_string());
    }
    Ok(seconds)
}

/// The origin the link is made on: the service, or a loopback server of the tests.
fn origin_from(test_url: Option<&str>) -> Result<String, Failure> {
    let Some(url) = test_url else {
        return Ok(format!("https://{SERVICE_HOST}"));
    };
    let origin = share::link::normalize_origin(url).map_err(|e| {
        Failure::new(
            exit::USAGE,
            format!("{TEST_URL_VARIABLE} cannot be used: {e}"),
        )
    })?;
    // `http://host:port` or `https://host:port` with nothing else: the host is what is between
    // the scheme and the port.
    let host = origin.split_once("://").map_or("", |(_, rest)| rest);
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        bracketed.split_once(']').map_or("", |(inside, _)| inside)
    } else {
        host.split(':').next().unwrap_or("")
    };
    if matches!(host, "localhost" | "127.0.0.1" | "::1") {
        Ok(origin)
    } else {
        Err(Failure::new(
            exit::USAGE,
            format!(
                "{TEST_URL_VARIABLE} is for testing and takes only a loopback host (localhost, \
                 127.0.0.1 or [::1]); nothing was sent"
            ),
        ))
    }
}

/// What the confirmation and the report call the server.
fn host_of(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, host)| host)
}

/// `y` or `yes`, in any letter case, is a yes; anything else, an empty line included, is a no.
fn is_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// How the field is named in the confirmation and the report.
fn field_label(field: &FieldRef) -> String {
    match field {
        FieldRef::Title => "title".to_string(),
        FieldRef::UserName => "user name".to_string(),
        FieldRef::Password => "password".to_string(),
        FieldRef::Url => "URL".to_string(),
        FieldRef::Notes => "notes".to_string(),
        FieldRef::Custom(name) => format!("field '{}'", neutralize(name)),
        _ => "field".to_string(),
    }
}

/// Ask on the terminal whether to send. The question goes to standard error, the answer is a
/// line of standard input.
fn confirm(question: &str) -> Result<bool, Failure> {
    let mut stderr = io::stderr();
    let _ = write!(stderr, "{question} [y/N] ");
    let _ = stderr.flush();
    let mut stdin = io::stdin().lock();
    let answer = match read_line(&mut stdin) {
        Ok(answer) => answer,
        Err(LineError::Empty) => return Ok(false),
        Err(_) => return Ok(false),
    };
    Ok(is_yes(&answer))
}

/// The question the confirmation asks (the entry's path as `list` prints it, and the field).
fn confirmation_question(label: &str, entry_path: &str, host: &str) -> String {
    format!("Send the {label} of '{entry_path}' to {host}?")
}

/// The failure for a link that could not be written to standard output after the secret had
/// been uploaded. The link is the only copy of the key, so it is never put anywhere else (not on
/// standard error either); what is said instead is what happened and what to do.
fn undelivered_link(error: &OutError, host: &str) -> Failure {
    Failure::new(
        exit::OTHER,
        format!(
            "a secret was uploaded to {host}, but the link could not be delivered ({}): the key \
             that opens it was in the link alone and is gone, so that copy can never be read; \
             share again, with standard output going somewhere that is read",
            error.error
        ),
    )
}

/// A failure of the sharing client, in words. These hold no secret.
fn share_failure(error: share::Error) -> Failure {
    let code = match error {
        share::Error::InvalidInput(_) => exit::USAGE,
        _ => exit::OTHER,
    };
    Failure::new(code, format!("cannot share: {error}; nothing was shared"))
}

/// Make the link through `transport`. The value is encrypted here with a key that goes only into
/// the link; the server gets ciphertext.
fn create_link<T: Transport>(
    transport: T,
    origin: &str,
    text: &str,
    passphrase: &str,
    options: &CreateOptions,
) -> Result<CreatedLink, Failure> {
    let client = Client::new(transport, origin, SRC).map_err(share_failure)?;
    client
        .create_text(text, passphrase, options)
        .map_err(share_failure)
}

pub fn share(args: ShareArgs) -> Result<(), Failure> {
    let names = parse_entry_spec(&args.entry)?;
    let test_url = match std::env::var(TEST_URL_VARIABLE) {
        Ok(url) => Some(url),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            return Err(Failure::new(
                exit::USAGE,
                format!("{TEST_URL_VARIABLE} is not valid UTF-8"),
            ));
        }
    };
    let origin = origin_from(test_url.as_deref())?;
    // Nothing that sends a secret away is done without a yes, and a run that cannot ask for one
    // is refused before the database is opened.
    if !args.yes && !io::stdin().is_terminal() {
        return Err(Failure::new(
            exit::USAGE,
            format!(
                "this sends a secret to {}, which is outside this computer, and there is no \
                 terminal to ask on: give --yes to send it; nothing was sent",
                host_of(&origin)
            ),
        ));
    }
    let field = match &args.custom_field {
        Some(name) => reveal_target(None, Some(name)),
        None => reveal_target(Some(&args.field), None),
    }
    .expect("one of the two names is given");

    let vault = open_vault(&args.open)?;
    let id = resolve_entry(&vault, &args.entry, &names)?;
    let value = field_secret(&vault, id, &field)?;
    if value.is_empty() {
        return Err(Failure::new(
            exit::OTHER,
            format!(
                "the {} of this entry is empty, so there is nothing to share",
                field_label(&field)
            ),
        ));
    }
    let summary = vault.entry(id)?.summary;
    let entry_path = path_text(
        &summary.group_path,
        &summary.title,
        hidden(&summary, StandardField::Title),
    );
    let label = field_label(&field);
    if !args.yes {
        let question = confirmation_question(&label, &entry_path, host_of(&origin));
        if !confirm(&question)? {
            return Err(Failure::new(exit::OTHER, "not sent"));
        }
    }
    let passphrase = if args.passphrase {
        read_secret_to_send("the passphrase of the link", "KEEDEX_SHARE_PASSPHRASE")?
    } else {
        zeroize::Zeroizing::new(String::new())
    };
    expect_end_of_input()?;
    let options = CreateOptions {
        duration_secs: args
            .expires
            .unwrap_or(CreateOptions::default().duration_secs),
        views: args.views.unwrap_or(CreateOptions::default().views),
        ..CreateOptions::default()
    };
    let created = create_link(
        UreqTransport::new(USER_AGENT),
        &origin,
        value.expose(),
        &passphrase,
        &options,
    )?;

    let host = host_of(&origin);
    let deliver = |link: &str| -> Result<(), OutError> {
        let mut out = SecretOut::open()?;
        out.secret_line(link)?;
        out.finish()
    };
    deliver(created.link.expose()).map_err(|error| undelivered_link(&error, host))?;
    note(&format!(
        "shared the {label} of '{entry_path}' as a one-time link on {} that works {} for {}{}\n",
        host_of(&origin),
        match options.views {
            1 => "once".to_string(),
            n => format!("{n} times"),
        },
        describe_duration(options.duration_secs),
        if args.passphrase {
            ", with a passphrase"
        } else {
            ""
        }
    ));
    Ok(())
}

/// A number of seconds in the largest unit that holds it exactly: `1 day`, `90 minutes`.
fn describe_duration(seconds: u64) -> String {
    let (number, unit) = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ]
    .into_iter()
    .find(|(size, _)| seconds.is_multiple_of(*size))
    .map(|(size, unit)| (seconds / size, unit))
    .unwrap_or((seconds, "second"));
    format!("{number} {unit}{}", if number == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::*;
    use share::{HttpRequest, HttpResponse, TransportError};
    use std::cell::RefCell;

    #[test]
    fn durations_are_numbers_with_a_unit() {
        assert_eq!(parse_duration("90s"), Ok(90));
        assert_eq!(parse_duration("30m"), Ok(1_800));
        assert_eq!(parse_duration("12h"), Ok(43_200));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("30d"), Ok(2_592_000));
        assert_eq!(parse_duration("3600"), Ok(3_600));
        assert_eq!(parse_duration(" 5m "), Ok(300));
        for bad in [
            "", "m", "0", "0s", "31d", "2592001", "-5", "1.5h", "5x", "1e3",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad:?}");
        }
        assert!(parse_duration("99999999999999999999d").is_err());
        assert!(parse_duration(&format!("{}d", u64::MAX)).is_err());
    }

    #[test]
    fn durations_are_described_in_words() {
        assert_eq!(describe_duration(86_400), "1 day");
        assert_eq!(describe_duration(172_800), "2 days");
        assert_eq!(describe_duration(3_600), "1 hour");
        assert_eq!(describe_duration(5_400), "90 minutes");
        assert_eq!(describe_duration(1), "1 second");
        assert_eq!(describe_duration(61), "61 seconds");
    }

    #[test]
    fn only_a_loopback_server_replaces_the_service() {
        assert_eq!(origin_from(None).unwrap(), "https://1time.io");
        assert_eq!(
            origin_from(Some("http://127.0.0.1:8080")).unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            origin_from(Some("http://localhost:1")).unwrap(),
            "http://localhost:1"
        );
        assert_eq!(
            origin_from(Some("http://[::1]:9")).unwrap(),
            "http://[::1]:9"
        );
        // A bare host is https, but it is a loopback host all the same.
        assert_eq!(
            origin_from(Some(" 127.0.0.1:9 ")).unwrap(),
            "https://127.0.0.1:9"
        );
    }

    #[test]
    fn a_server_that_is_not_on_this_computer_is_refused() {
        for url in [
            "https://example.invalid",
            "https://sub.example.invalid",
            "http://sub.example.invalid",
            "http://localhost.sub.example.invalid",
            "http://127.0.0.1.sub.example.invalid",
            "http://127.0.0.1@sub.example.invalid",
            "https://127.0.0.1@sub.example.invalid",
            "http://127.0.0.2:80",
            "http://10.0.0.1",
            "http://[::2]",
            "ftp://127.0.0.1",
            "",
            "not a url",
        ] {
            let failure = origin_from(Some(url)).unwrap_err();
            assert_eq!(failure.code, exit::USAGE, "{url:?}");
            assert!(
                failure.message.contains(TEST_URL_VARIABLE),
                "{url:?}: {}",
                failure.message
            );
        }
    }

    #[test]
    fn the_confirmation_names_the_field_and_the_entry_and_the_host() {
        assert_eq!(
            confirmation_question("password", "Work/Mail", "1time.io"),
            "Send the password of 'Work/Mail' to 1time.io?"
        );
        assert_eq!(
            confirmation_question(&field_label(&FieldRef::Custom("PIN".into())), "A/B", "h"),
            "Send the field 'PIN' of 'A/B' to h?"
        );
    }

    #[test]
    fn a_link_that_cannot_be_delivered_says_so_and_never_holds_the_link() {
        let error = OutError {
            error: io::ErrorKind::BrokenPipe.into(),
            delivered_lines: 0,
        };
        let failure = undelivered_link(&error, "1time.io");
        assert_eq!(failure.code, exit::OTHER);
        assert!(
            failure
                .message
                .contains("a secret was uploaded to 1time.io")
                && failure.message.contains("could not be delivered"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn only_yes_is_a_yes() {
        for yes in ["y", "Y", "yes", "YES", " yes ", "Yes\n"] {
            assert!(is_yes(yes), "{yes:?}");
        }
        for no in ["", "n", "no", "yep", "yes please", "ja", "1", " "] {
            assert!(!is_yes(no), "{no:?}");
        }
    }

    #[test]
    fn fields_are_labelled_without_their_values() {
        assert_eq!(field_label(&FieldRef::Password), "password");
        assert_eq!(field_label(&FieldRef::UserName), "user name");
        assert_eq!(
            field_label(&FieldRef::Custom("PIN\u{1b}".into())),
            "field 'PIN\\u{1B}'"
        );
    }

    #[test]
    fn errors_of_the_service_are_in_words_and_name_no_secret() {
        let failure = share_failure(share::Error::RateLimited);
        assert_eq!(failure.code, exit::OTHER);
        assert!(failure.message.contains("too many requests"));
        assert!(failure.message.ends_with("nothing was shared"));
        let failure = share_failure(share::Error::Transport("connection refused".into()));
        assert!(failure.message.contains("connection refused"));
        assert_eq!(
            share_failure(share::Error::InvalidInput("views must be 1 to 10")).code,
            exit::USAGE
        );
    }

    /// A transport that answers a save the way the server does and keeps what it was sent.
    #[derive(Default)]
    struct Fake {
        seen: RefCell<Vec<(String, String)>>,
    }

    impl Transport for &Fake {
        fn send(&self, request: &HttpRequest<'_>) -> Result<HttpResponse, TransportError> {
            let body = String::from_utf8_lossy(request.body).into_owned();
            self.seen
                .borrow_mut()
                .push((request.url.to_string(), body.clone()));
            let id = body
                .split("\"id\":\"")
                .nth(1)
                .and_then(|rest| rest.split('"').next())
                .unwrap_or("")
                .to_string();
            Ok(HttpResponse {
                status: 200,
                headers: Vec::new(),
                body: format!("{{\"status\":\"ok\",\"newId\":\"{id}\"}}").into_bytes(),
            })
        }
    }

    #[test]
    fn the_link_is_made_on_the_origin_and_the_value_is_not_sent_as_it_is() {
        let fake = Fake::default();
        let created = create_link(
            &fake,
            "http://127.0.0.1:1",
            "the-secret-value",
            "",
            &CreateOptions::default(),
        )
        .unwrap();
        assert!(created.link.expose().starts_with("http://127.0.0.1:1/"));
        let seen = fake.seen.borrow();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].0, "http://127.0.0.1:1/api/saveSecret?src=keedex");
        assert!(!seen[0].1.contains("the-secret-value"));
        // The key is in the link only.
        let key = created.link.expose().rsplit('/').next().unwrap();
        assert!(!seen[0].1.contains(key));
    }

    #[test]
    fn an_empty_value_cannot_be_made_into_a_link() {
        let fake = Fake::default();
        let failure = create_link(
            &fake,
            "http://127.0.0.1:1",
            "",
            "",
            &CreateOptions::default(),
        )
        .unwrap_err();
        assert_eq!(failure.code, exit::USAGE);
        assert!(fake.seen.borrow().is_empty());
    }
}
