//! Makes a throwaway database with the data of the mockups' main window (screens 3, 9 and 15), so
//! that the app's pictures can be laid beside the mockups' and measured: the same titles, user
//! names, groups and tags, and the Production database with a one-time code. With `full` as the
//! third argument the Production database has the extra rows of screen 9c (a recovery key, a
//! region, notes, two attachments); the Recycle Bin has the three entries of screen 9d. With
//! `form` the database is the `full` one with what the edit form's screens 4, 10 and 15 draw: the
//! ten groups of the group picker (screen 10f) and the attachments of screen 10d (`ca-bundle.pem`
//! and `old-notes.txt`; `id_ed25519.pub` is the file the picture chooses).
//!
//! `KEEDEX_PASSWORD=… cargo run -p keedex-desktop --example make_mockup_vault -- Work.kdbx [full|form]`
//!
//! The password comes from the environment, never from the command line. Write it under a temp
//! directory, never into `samples/`.

use std::process::ExitCode;

use vault::{Credentials, EntryChanges, NewEntry, NewField, NewGroup, Vault};

const OTP: &str = "otpauth://totp/Example:admin?secret=JBSWY3DPEHPK3PXP&issuer=Example";

fn main() -> ExitCode {
    let (Some(path), Ok(password)) = (std::env::args().nth(1), std::env::var("KEEDEX_PASSWORD"))
    else {
        eprintln!("usage: KEEDEX_PASSWORD=… make_mockup_vault out.kdbx [full|form]");
        return ExitCode::FAILURE;
    };
    let mode = std::env::args().nth(2).unwrap_or_default();
    let form = mode == "form";
    let full = form || mode == "full";
    match make(&path, &password, full, form) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cannot make the database: {error}");
            ExitCode::FAILURE
        }
    }
}

fn make(path: &str, password: &str, full: bool, form: bool) -> vault::Result<()> {
    let mut vault = Vault::create(&Credentials::password(password), "Work")?;
    let root = vault.groups().root.id;
    let servers = vault.add_group(root, NewGroup::new("Servers"))?;
    let clients = vault.add_group(root, NewGroup::new("Clients"))?;
    let personal = vault.add_group(root, NewGroup::new("Personal"))?;
    if form {
        // The group picker of screen 10f: ten groups, three levels.
        let databases = vault.add_group(servers, NewGroup::new("Databases"))?;
        vault.add_group(databases, NewGroup::new("Replicas"))?;
        vault.add_group(servers, NewGroup::new("Staging"))?;
        vault.add_group(clients, NewGroup::new("Acme Ltd"))?;
        vault.add_group(clients, NewGroup::new("Globex"))?;
        vault.add_group(personal, NewGroup::new("Family"))?;
        vault.add_group(personal, NewGroup::new("Travel"))?;
    }

    vault.add_entry(
        servers,
        NewEntry::new("GitHub")
            .with_user_name("deploy-bot")
            .with_password("pw-github")
            .with_url("https://github.com/login"),
    )?;
    let mut prod = NewEntry::new("Production database")
        .with_user_name("admin")
        .with_password("v7#Kq2-mTz9!rLw4@Yc")
        .with_url("https://db.example.com:5432")
        .with_tags(["prod", "postgres"])
        .with_totp(OTP);
    if full {
        prod = prod
            .with_field(NewField::new("Recovery key", "AB12-CD34-EF56", true))
            .with_field(NewField::new("Region", "eu-west-1", false))
            .with_notes("Rotate every 90 days.");
    }
    let prod = vault.add_entry(servers, prod)?;
    if full {
        vault.add_attachment(prod, "ca-bundle.pem", &[b'x'; 2100])?;
        if form {
            vault.add_attachment(prod, "old-notes.txt", &[b'x'; 400])?;
        } else {
            vault.add_attachment(prod, "runbook.pdf", &[b'x'; 184_000])?;
        }
    }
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
    for (title, user, url, tags) in [
        (
            "Cloud console",
            "ops@example.com",
            "https://console.example.com",
            &["prod"][..],
        ),
        (
            "Mail admin",
            "postmaster",
            "https://mail.example.com/admin",
            &[],
        ),
        (
            "Payments dashboard",
            "billing@example.com",
            "https://pay.example.com",
            &["billing"],
        ),
        (
            "SSH key, staging",
            "ed25519",
            "ssh://staging.example.com",
            &[],
        ),
        ("Office Wi-Fi", "guest network", "", &[]),
        ("Acme invoices", "accounts@example.org", "", &[]),
    ] {
        let mut new = NewEntry::new(title)
            .with_user_name(user)
            .with_password(format!("pw-{title}"))
            .with_tags(tags.iter().copied());
        if !url.is_empty() {
            new = new.with_url(url);
        }
        vault.add_entry(servers, new)?;
    }
    for (title, user) in [
        ("Staging database", "postgres"),
        ("Old VPN gateway", "admin"),
        ("Temp notes", "scratch"),
    ] {
        let id = vault.add_entry(
            servers,
            NewEntry::new(title)
                .with_user_name(user)
                .with_password("old")
                .with_url("staging.example.com:5432"),
        )?;
        vault.delete_entry(id)?;
    }
    vault.save_as(path)?;
    Ok(())
}
