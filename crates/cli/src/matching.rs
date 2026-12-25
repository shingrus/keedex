//! `match`: the entries that belong to a web page's address. It only reads: the database is
//! opened, the vault is asked and nothing is saved.

use clap::Args;
use vault::{LoginMatch, MatchKind, StandardField};

use crate::out::SecretOut;
use crate::{Failure, Open, hidden_or, open_vault, out_failure};

#[derive(Args)]
pub struct MatchArgs {
    #[command(flatten)]
    open: Open,

    /// Address of the page, as in the address bar: `https://github.com/login`.
    url: String,
}

pub fn matching(args: MatchArgs) -> Result<(), Failure> {
    let vault = open_vault(&args.open)?;
    let mut out = SecretOut::open().map_err(out_failure)?;
    for found in vault.logins_for(&args.url) {
        out.text(&match_line(&found)).map_err(out_failure)?;
    }
    out.finish().map_err(out_failure)
}

fn match_line(found: &LoginMatch) -> String {
    let kind = match found.kind {
        MatchKind::ExactHost => "exact",
        _ => "site",
    };
    let hidden = |field| found.hidden.contains(&field);
    format!(
        "{}\t{}\t{kind}\t{}\n",
        hidden_or(&found.title, hidden(StandardField::Title)),
        hidden_or(&found.user_name, hidden(StandardField::UserName)),
        found.id
    )
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use vault::{EntryId, LoginMatch, MatchKind, StandardField};

    use super::match_line;
    use crate::{Cli, Command};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("keedex").chain(args.iter().copied()))
    }

    #[test]
    fn match_takes_a_database_and_an_address() {
        let cli = parse(&["match", "db.kdbx", "https://github.com/", "-k", "key"]).unwrap();
        let Command::Match(args) = cli.command else {
            panic!("not match");
        };
        assert_eq!(args.url, "https://github.com/");
        assert_eq!(args.open.database.to_str(), Some("db.kdbx"));
        assert_eq!(args.open.key_file.unwrap().to_str(), Some("key"));

        for args in [
            &["match"][..],
            &["match", "db.kdbx"],
            &["match", "db.kdbx", "a", "b"],
            &["match", "db.kdbx", "a", "--reveal"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn a_hidden_title_or_user_name_is_shown_as_list_does() {
        let mut found = LoginMatch {
            id: EntryId::from_uuid(uuid::Uuid::from_u128(1)),
            title: String::new(),
            user_name: "me".to_owned(),
            hidden: vec![StandardField::Title],
            kind: MatchKind::ExactHost,
        };
        let id = found.id;
        assert_eq!(match_line(&found), format!("********\tme\texact\t{id}\n"));
        found.title = "Git".to_owned();
        found.user_name = String::new();
        found.hidden = vec![StandardField::UserName];
        assert_eq!(match_line(&found), format!("Git\t********\texact\t{id}\n"));
    }

    #[test]
    fn the_help_says_what_matches() {
        let mut cmd = <Cli as clap::CommandFactory>::command();
        let help = cmd
            .find_subcommand_mut("match")
            .unwrap()
            .render_long_help()
            .to_string();
        for part in [
            "look-alike",
            "exits with code 0",
            "No password is ever printed",
        ] {
            assert!(help.contains(part), "{part}\n{help}");
        }
    }
}
