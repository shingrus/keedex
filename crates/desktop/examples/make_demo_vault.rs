//! Makes a small throwaway database that looks like the mockup, for looking at the screens and for
//! the self-test: a few groups, tags, entries with a one-time code, notes, custom fields (one
//! protected), an attachment and earlier versions, and one entry in the recycle bin.
//!
//! `KEEDEX_PASSWORD=… cargo run -p keedex-desktop --example make_demo_vault -- out.kdbx`
//!
//! The password comes from the environment, never from the command line. Write it under a temp
//! directory, never into `samples/`.

use std::process::ExitCode;

use vault::{Credentials, EntryChanges, NewEntry, NewField, NewGroup, Vault};

const OTP: &str = "otpauth://totp/Example:admin?secret=JBSWY3DPEHPK3PXP&issuer=Example";

fn main() -> ExitCode {
    let (Some(path), Ok(password)) = (std::env::args().nth(1), std::env::var("KEEDEX_PASSWORD"))
    else {
        eprintln!("usage: KEEDEX_PASSWORD=… make_demo_vault out.kdbx");
        return ExitCode::FAILURE;
    };
    match make(&path, &password) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cannot make the database: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Also used by the window tests (`tests/selftest.rs`), which include this file.
pub fn make(path: &str, password: &str) -> vault::Result<()> {
    let mut vault = Vault::create(&Credentials::password(password), "Work")?;
    let root = vault.groups().root.id;
    let servers = vault.add_group(root, NewGroup::new("Servers"))?;
    let databases = vault.add_group(servers, NewGroup::new("Databases"))?;
    let clients = vault.add_group(root, NewGroup::new("Clients"))?;
    let personal = vault.add_group(root, NewGroup::new("Personal"))?;

    let prod = vault.add_entry(
        databases,
        NewEntry::new("Production database")
            .with_user_name("admin")
            .with_password("v7#Kq2-mTz9!rLw4@Yc")
            .with_url("https://db.example.com:5432")
            .with_notes("Rotate every 90 days.")
            .with_tags(["prod", "postgres"])
            .with_totp(OTP)
            .with_field(NewField::new(
                "Replica host",
                "db-replica.example.com",
                false,
            ))
            .with_field(NewField::new("Recovery key", "AB12-CD34-EF56", true)),
    )?;
    vault.add_attachment(prod, "runbook.txt", &[b'x'; 4200])?;
    for round in 1..=4 {
        vault.update_entry(
            prod,
            EntryChanges::new().with_password(format!("older-password-{round}")),
        )?;
    }
    vault.update_entry(
        prod,
        EntryChanges::new().with_password("v7#Kq2-mTz9!rLw4@Yc"),
    )?;

    type Row<'a> = (
        vault::GroupId,
        &'a str,
        &'a str,
        &'a str,
        &'a [&'a str],
        bool,
    );
    let more: &[Row] = &[
        (
            servers,
            "GitHub",
            "deploy-bot",
            "https://github.com/login",
            &["prod"],
            false,
        ),
        (
            servers,
            "Cloud console",
            "ops@example.com",
            "https://console.example.com",
            &["prod"],
            true,
        ),
        (
            servers,
            "Mail admin",
            "postmaster",
            "https://mail.example.com/admin",
            &[],
            false,
        ),
        (
            servers,
            "SSH key, staging",
            "ed25519",
            "ssh://staging.example.com",
            &["staging"],
            false,
        ),
        (
            clients,
            "Payments dashboard",
            "billing@example.com",
            "https://pay.example.com",
            &["prod", "billing"],
            false,
        ),
        (
            clients,
            "Acme Corp portal",
            "ann@acme.example",
            "https://portal.acme.example",
            &["billing"],
            true,
        ),
        (clients, "Globex VPN", "ann", "", &[], false),
        (personal, "Office Wi-Fi", "guest network", "", &[], false),
        (
            personal,
            "Bank",
            "ann.k",
            "https://bank.example",
            &["billing"],
            true,
        ),
        (personal, "Library card", "4412 9981", "", &[], false),
    ];
    for (group, title, user, url, tags, code) in more {
        let mut new = NewEntry::new(*title)
            .with_user_name(*user)
            .with_password(format!("pw-{title}"))
            .with_tags(tags.iter().copied());
        if !url.is_empty() {
            new = new.with_url(*url);
        }
        if *code {
            new = new.with_totp(OTP);
        }
        vault.add_entry(*group, new)?;
    }
    let old = vault.add_entry(personal, NewEntry::new("Old router").with_password("old"))?;
    vault.delete_entry(old)?;
    vault.save_as(path)?;
    Ok(())
}
