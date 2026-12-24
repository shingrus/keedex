//! What the sidebar does to groups: "New group" (the plus on the "Groups" caption), and "New
//! subgroup", "Rename", "Move" and "Delete" (a row's right-click menu). A new name is typed in
//! place; where a group moves to is picked by a click on that group.
//!
//! The row with the field is part of the sidebar's lines (see `side_lines`); what is typed stays
//! in the window until Enter, and is dropped by anything else (Esc, the focus going elsewhere,
//! another place picked, a form opened, a lock or quit). It is not an unsaved change and nothing
//! is ever asked about it.

use super::editing::Confirm;
use super::*;
use crate::worker::{GroupAction, GroupDeleteWhy, capitalised};

impl App {
    /// Whether a group may be changed now: as for an entry action, and not while a copy of the
    /// database is being saved.
    fn can_change_groups(&self) -> bool {
        self.can_start_editing() && !self.is_busy()
    }

    /// The plus on the caption: a new top group.
    pub(super) fn new_top_group(&self) {
        if self.can_change_groups() {
            self.start_new_group(None);
        }
    }

    /// The secondary button on the sidebar row `line`: note whose menu it is, and say which menu
    /// to open (see `SideRow::menu`), 0 for none. A name half typed is given up.
    pub(super) fn group_menu(&self, line: i32) -> i32 {
        if !self.can_change_groups() || self.browsing.borrow().moving.is_some() {
            return MENU_NONE;
        }
        let found = {
            let b = self.browsing.borrow();
            menu_on_line(&b.lines, &b.sidebar, line)
        };
        let Some((group, menu)) = found else {
            return MENU_NONE;
        };
        self.drop_group_edit();
        self.browsing.borrow_mut().menu_group = Some((group, menu));
        menu
    }

    /// A row of that menu, counted from 0: "New subgroup", "Rename", "Move" (which waits for a
    /// click on the destination), "Delete" (which asks first), or "Restore" alone for a group in
    /// the recycle bin. It goes by the group, not by
    /// the row (the sidebar may have changed meanwhile), does nothing if the group has another
    /// menu by now, and nothing after a lock.
    pub(super) fn group_menu_chosen(&self, what: i32) {
        let Some((id, menu)) = self.browsing.borrow_mut().menu_group.take() else {
            return;
        };
        if !self.can_change_groups() {
            return;
        }
        if menu == MENU_RESTORE {
            let binned = {
                let b = self.browsing.borrow();
                b.sidebar.bin_groups.iter().any(|g| g.id == id)
            };
            if binned && menu_choice(menu, what) == Some(MenuChoice::Restore) {
                self.send_group_action(GroupAction::Restore { group: id });
            }
            return;
        }
        let found = {
            let b = self.browsing.borrow();
            let group = b.sidebar.groups.iter().find(|g| g.id == id);
            group
                .filter(|g| group_menu_kind(g) == menu)
                .map(|g| (g.direct_only, g.name.clone()))
        };
        let Some((root, name)) = found else {
            return;
        };
        match menu_choice(menu, what) {
            // The root group's own row stands for the root: its subgroups are the top groups.
            Some(MenuChoice::NewSubgroup) => self.start_new_group((!root).then_some(id)),
            Some(MenuChoice::Rename) => {
                self.browsing.borrow_mut().group_edit = Some(GroupEdit::Rename { group: id });
                self.show_group_field(&name);
            }
            Some(MenuChoice::Move) => {
                self.drop_undo();
                self.browsing.borrow_mut().moving = Some(id);
                self.list_sync.borrow_mut().drop_pending();
                self.rebuild_side();
            }
            Some(MenuChoice::Delete) => self.ask_delete_group(id),
            Some(MenuChoice::Restore) | None => {}
        }
    }

    /// A click on the sidebar row `line` while a group is moved: the move goes to the worker if
    /// the row is a destination and a group may be changed now, else nothing happens.
    pub(super) fn move_to_line(&self, line: i32) {
        let picked = {
            let b = self.browsing.borrow();
            picked_on_line(&b.lines, &b.sidebar, line)
        };
        if let Some((index, to)) = picked {
            self.send_move(Some(index), to);
        }
    }

    /// A click on the pinned row of the top group.
    pub(super) fn move_to_top(&self) {
        let to = {
            let b = self.browsing.borrow();
            b.moving.and_then(|moving| picked_top(&b.sidebar, moving))
        };
        if let Some(to) = to {
            self.send_move(None, to);
        }
    }

    /// Send the move to `to`, which is at `index` in the sidebar's groups if it has a row there.
    fn send_move(&self, index: Option<usize>, to: GroupId) {
        if !self.can_change_groups() {
            return;
        }
        let (group, opened) = {
            let mut b = self.browsing.borrow_mut();
            let Some(group) = b.moving.take() else {
                return;
            };
            b.moved_at = Some(Instant::now());
            // The destination is open, so that the moved group is in view.
            let mut opened = false;
            if let Some(i) = index
                && !b.sidebar.groups[i].direct_only
                && !b.expanded[i]
            {
                b.expanded[i] = true;
                opened = true;
            }
            (group, opened)
        };
        if opened {
            self.worker.send(Command::SetExpanded {
                group: to,
                expanded: true,
            });
        }
        self.rebuild_side();
        self.send_group_action(GroupAction::Move { group, to });
    }

    /// Ask before the group goes, saying what goes with it.
    fn ask_delete_group(&self, id: GroupId) {
        let question = {
            let b = self.browsing.borrow();
            let groups = &b.sidebar.groups;
            let Some(index) = groups.iter().position(|g| g.id == id) else {
                return;
            };
            let why = if b.sidebar.bin_enabled {
                GroupDeleteWhy::ToBin
            } else {
                GroupDeleteWhy::NoBin
            };
            Confirm::DeleteGroup {
                group: id,
                why,
                name: groups[index].name.clone(),
                entries: groups[index].count,
                subgroups: subgroups_of(groups, index),
            }
        };
        self.ask(question);
    }

    fn start_new_group(&self, parent: Option<GroupId>) {
        let opened = {
            let mut b = self.browsing.borrow_mut();
            // The parent is open, so that the new row is in view.
            let index = parent.and_then(|id| b.sidebar.groups.iter().position(|g| g.id == id));
            let mut opened = None;
            if let Some(i) = index
                && !b.expanded[i]
            {
                b.expanded[i] = true;
                opened = parent;
            }
            b.group_edit = Some(GroupEdit::New { parent });
            opened
        };
        if let Some(group) = opened {
            self.worker.send(Command::SetExpanded {
                group,
                expanded: true,
            });
        }
        self.show_group_field("");
    }

    /// Put up the field of the edit that has just been noted, with `name` in it.
    fn show_group_field(&self, name: &str) {
        // Naming a group, like opening a form, ends the offer to undo.
        self.drop_undo();
        let Some(ui) = self.ui.upgrade() else { return };
        self.list_sync.borrow_mut().drop_pending();
        ui.set_group_name(name.into());
        ui.set_group_name_typed(false);
        self.rebuild_side();
    }

    /// Enter in the field. A blank name does nothing. A name the vault would refuse stays in the
    /// field, and the person is told why.
    pub(super) fn group_name_accepted(&self, name: &str) {
        let refused = {
            let b = self.browsing.borrow();
            let Some(edit) = b.group_edit else {
                return;
            };
            refused_group_name(name, current_name(edit, &b.sidebar))
        };
        if let Some(why) = refused
            && matches!(*self.phase.borrow(), Phase::Open)
            && !self.closing()
            && !self.is_busy()
        {
            self.toast(&why);
            return;
        }
        let Some(edit) = self.browsing.borrow_mut().group_edit.take() else {
            return;
        };
        if let Some(ui) = self.ui.upgrade() {
            self.clear_group_name(&ui);
        }
        self.rebuild_side();
        // Nothing is changed while a copy is being saved, as by the other group actions.
        if name.trim().is_empty()
            || !matches!(*self.phase.borrow(), Phase::Open)
            || self.closing()
            || self.is_busy()
        {
            return;
        }
        let name = name.to_owned();
        if matches!(edit, GroupEdit::New { .. }) {
            let mut b = self.browsing.borrow_mut();
            b.add_sent = Some(b.picks);
        }
        self.send_group_action(match edit {
            GroupEdit::New { parent } => GroupAction::Add { parent, name },
            GroupEdit::Rename { group } => GroupAction::Rename { group, name },
        });
    }

    /// Give up what the sidebar is in the middle of: the name that is being typed, or the move
    /// whose destination is being picked. Every lock and close path calls this.
    pub(super) fn drop_group_edit(&self) {
        self.drop_move();
        self.drop_group_name();
    }

    /// Give up picking where a group moves to, if one is being moved.
    pub(super) fn drop_move(&self) {
        if self.browsing.borrow_mut().moving.take().is_some() {
            self.rebuild_side();
        }
    }

    /// Give up the name that is being typed, if one is.
    pub(super) fn drop_group_name(&self) {
        if self.browsing.borrow_mut().group_edit.take().is_none() {
            return;
        }
        if let Some(ui) = self.ui.upgrade() {
            self.clear_group_name(&ui);
        }
        self.rebuild_side();
    }

    pub(super) fn clear_group_name(&self, ui: &MainWindow) {
        ui.set_group_name(SharedString::new());
        ui.set_group_name_typed(false);
    }

    /// Scroll the sidebar so that the row of `group` is in view, if it is the one selected.
    pub(super) fn reveal_selected_group(&self, ui: &MainWindow, group: GroupId) {
        let line = {
            let b = self.browsing.borrow();
            selected_group_line(&b.lines, &b.sidebar, b.scope_target.as_ref(), group)
        };
        if let Some(line) = line.and_then(|line| i32::try_from(line).ok()) {
            ui.set_reveal_side_row(line);
        }
    }

    /// A group was added: take the new sidebar, and go to the new group, unless the person has
    /// gone on to something else meanwhile.
    pub(super) fn apply_group_added(&self, group: GroupId, sidebar: Sidebar) {
        self.apply_mutated(sidebar, None);
        let follow = {
            let mut b = self.browsing.borrow_mut();
            let sent_at = b.add_sent.take();
            follows_new_group(sent_at, b.picks)
        };
        if self.closing() || !follow {
            return;
        }
        let index = self
            .browsing
            .borrow()
            .sidebar
            .groups
            .iter()
            .position(|g| g.id == group);
        if let Some(index) = index {
            self.select_target(Target::Group { index });
        }
    }
}

/// The sidebar line of `group` in the "Groups" tree, if it is what is selected.
pub(super) fn selected_group_line(
    lines: &[SideLine],
    sidebar: &Sidebar,
    selected: Option<&Target>,
    group: GroupId,
) -> Option<usize> {
    let Some(Target::Group { index }) = selected else {
        return None;
    };
    if sidebar.groups.get(*index)?.id != group {
        return None;
    }
    lines.iter().position(|l| l.target.as_ref() == selected)
}

/// The name of the group that is being renamed; None for a new one.
fn current_name(edit: GroupEdit, sidebar: &Sidebar) -> Option<&str> {
    let GroupEdit::Rename { group } = edit else {
        return None;
    };
    let found = sidebar.groups.iter().find(|g| g.id == group);
    found.map(|g| g.name.as_str())
}

/// Why the vault would refuse `name`, typed for a group that is called `current` now, in the
/// vault's words; None if it takes it. A name left as it is changes nothing and is not refused
/// (another program may have written one that the vault would not).
fn refused_group_name(name: &str, current: Option<&str>) -> Option<String> {
    let trimmed = name.trim();
    if current == Some(name) || vault::strip_unstorable(trimmed) == trimmed {
        return None;
    }
    let error = vault::Error::InvalidText {
        what: vault::TextInput::GroupName,
    };
    Some(capitalised(&error.to_string()))
}

/// The group of the sidebar line `line` and its menu, if it is a row that has one.
pub(super) fn menu_on_line(
    lines: &[SideLine],
    sidebar: &Sidebar,
    line: i32,
) -> Option<(GroupId, i32)> {
    let line = lines.get(usize::try_from(line).ok()?)?;
    let id = match line.target {
        Some(Target::Group { index }) => sidebar.groups.get(index)?.id,
        Some(Target::BinGroup(id)) => id,
        _ => return None,
    };
    (line.menu != MENU_NONE).then_some((id, line.menu))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_group_name_is_refused_exactly_when_the_vault_refuses_it_and_in_its_words() {
        let password = vault::Credentials::password("test only");
        let mut vault = vault::Vault::create(&password, "Names").unwrap();
        let root = vault.groups().root.id;
        for name in [
            "Work",
            " Work\t",
            "a\u{1}b",
            "a\u{b}",
            "\u{1b}[0m",
            "x\u{fffe}",
        ] {
            // The worker trims before it asks the vault.
            let added = vault.add_group(root, vault::NewGroup::new(name.trim()));
            let expected = added.err().map(|e| capitalised(&e.to_string()));
            assert_eq!(refused_group_name(name, None), expected, "{name:?}");
        }
        assert!(refused_group_name("a\u{1}b", None).is_some());
        assert_eq!(refused_group_name("a\u{1}b", Some("a\u{1}b")), None);
    }
}
