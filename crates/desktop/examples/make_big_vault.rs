//! Makes a throwaway database with fake data for trying the desktop app with a long list.
//!
//! `KEEDEX_PASSWORD=… cargo run --release -p keedex-desktop --example make_big_vault -- out.kdbx [entries] [groups]`
//!
//! Defaults: 5,000 entries in 40 groups, nested up to four levels deep. The password comes from
//! the environment, never from the command line. Write it under `target/` or a temp directory,
//! never into `samples/`.

use std::process::ExitCode;

use vault::{Credentials, GroupId, NewEntry, NewGroup, Vault};

const COMPANIES: &[&str] = &[
    "Acme",
    "Northwind",
    "Globex",
    "Initech",
    "Umbrella",
    "Hooli",
    "Stark",
    "Wayne",
    "Wonka",
    "Tyrell",
    "Cyberdyne",
    "Soylent",
    "Vandelay",
    "Pied Piper",
    "Dunder",
    "Massive Dynamic",
    "Oscorp",
    "Aperture",
    "Gringotts",
    "Monsters",
    "Sterling",
    "Prestige",
    "Bluth",
    "Gekko",
];
const SERVICES: &[&str] = &[
    "Mail", "Bank", "Cloud", "Git", "Wiki", "VPN", "Payroll", "Support", "Shop", "Travel", "Cards",
    "Photos", "Docs", "Chat", "Billing", "Admin",
];
const FIRST: &[&str] = &[
    "anna", "boris", "carla", "dmitri", "elena", "farid", "greta", "hugo", "irina", "jonas",
    "katya", "luca",
];
const LAST: &[&str] = &[
    "ivanov", "mueller", "rossi", "smith", "tanaka", "nowak", "garcia", "dubois", "kowalski",
    "petrov",
];
const GROUPS: &[&str] = &[
    "Work", "Personal", "Finance", "Family", "Travel", "Shopping", "Social", "Servers", "Clients",
    "Archive",
];

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(out) = args.next() else {
        eprintln!("usage: KEEDEX_PASSWORD=… make_big_vault OUT.kdbx [entries] [groups]");
        return ExitCode::from(2);
    };
    let entries: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(5000);
    let groups: usize = args.next().and_then(|a| a.parse().ok()).unwrap_or(40);
    let Ok(password) = std::env::var("KEEDEX_PASSWORD") else {
        eprintln!("set KEEDEX_PASSWORD (a password is never taken from the command line)");
        return ExitCode::from(2);
    };

    let mut vault = Vault::create(&Credentials::password(password), "Big test vault").unwrap();
    let root = vault.groups().root.id;

    // A tree of `groups` groups: each new one goes under an earlier one, never deeper than four.
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let mut tree: Vec<(GroupId, usize)> = vec![(root, 0)];
    for i in 0..groups {
        let candidates: Vec<_> = tree.iter().filter(|(_, depth)| *depth < 4).collect();
        let (parent, depth) = *candidates[next() as usize % candidates.len()];
        let name = format!("{} {}", GROUPS[i % GROUPS.len()], i + 1);
        let id = vault.add_group(parent, NewGroup::new(name)).unwrap();
        tree.push((id, depth + 1));
    }

    for i in 0..entries {
        let company = COMPANIES[next() as usize % COMPANIES.len()];
        let service = SERVICES[next() as usize % SERVICES.len()];
        let user = format!(
            "{}.{}@{}.example",
            FIRST[next() as usize % FIRST.len()],
            LAST[next() as usize % LAST.len()],
            company.to_lowercase().replace(' ', "")
        );
        let url = format!(
            "https://{}.{}.example/login",
            service.to_lowercase(),
            company.to_lowercase().replace(' ', "")
        );
        let mut entry = NewEntry::new(format!("{company} {service} {}", i + 1))
            .with_user_name(user)
            .with_url(url)
            .with_password(format!("fake-password-{i}"));
        if i % 50 == 0 {
            entry = entry.with_notes(format!("Account number {}\nRenewal in March.", 100_000 + i));
        }
        let (group, _) = tree[next() as usize % tree.len()];
        vault.add_entry(group, entry).unwrap();
    }

    vault.save_as(&out).unwrap();
    println!("wrote {out}: {entries} entries in {groups} groups");
    ExitCode::SUCCESS
}
