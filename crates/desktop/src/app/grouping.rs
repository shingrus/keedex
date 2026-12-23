//! What the sidebar does to groups: "New group" (the plus on the "Groups" caption), and "New
//! subgroup", "Rename" and "Delete" (a row's right-click menu). A new name is typed in place.
//!
//! The row with the field is part of the sidebar's lines (see `side_lines`); what is typed stays
//! in the window until Enter, and is dropped by anything else (Esc, the focus going elsewhere,
//! another place picked, a form opened, a lock or quit). It is not an unsaved change and nothing
//! is ever asked about it.

use super::editing::Confirm;
use super::*;
use crate::worker::{GroupAction, GroupDeleteWhy};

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
        if !self.can_change_groups() {
            return 0;
        }
        let (group, menu) = {
            let b = self.browsing.borrow();
            let Some(index) = group_on_line(&b.lines, line) else {
                return 0;
            };
            let group = &b.sidebar.groups[index];
            (group.id, if group.direct_only { 1 } else { 2 })
        };
        self.drop_group_edit();
        self.browsing.borrow_mut().menu_group = Some(group);
        menu
    }

    /// A row of that menu: 0 "New subgroup", 1 "Rename", 2 "Delete" (which asks first). It goes
    /// by the group, not by the row (the sidebar may have changed meanwhile), and does nothing
    /// after a lock.
    pub(super) fn group_menu_chosen(&self, what: i32) {
        let Some(id) = self.browsing.borrow_mut().menu_group.take() else {
            return;
        };
        if !self.can_change_groups() {
            return;
        }
        let found = {
            let b = self.browsing.borrow();
            let group = b.sidebar.groups.iter().find(|g| g.id == id);
            group.map(|g| (g.direct_only, g.name.clone()))
        };
        let Some((root, name)) = found else {
            return;
        };
        match what {
            // The root group's own row stands for the root: its subgroups are the top groups.
            0 => self.start_new_group((!root).then_some(id)),
            1 if !root => {
                self.browsing.borrow_mut().group_edit = Some(GroupEdit::Rename { group: id });
                self.show_group_field(&name);
            }
            2 if !root => self.ask_delete_group(id),
            _ => {}
        }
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
        let Some(ui) = self.ui.upgrade() else { return };
        self.list_sync.borrow_mut().drop_pending();
        ui.set_group_name(name.into());
        ui.set_group_name_typed(false);
        self.rebuild_side();
    }

    /// Enter in the field. A blank name does nothing.
    pub(super) fn group_name_accepted(&self, name: &str) {
        let Some(edit) = self.browsing.borrow_mut().group_edit.take() else {
            return;
        };
        if let Some(ui) = self.ui.upgrade() {
            self.clear_group_name(&ui);
        }
        self.rebuild_side();
        if name.trim().is_empty() || !matches!(*self.phase.borrow(), Phase::Open) || self.closing()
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

    /// Give up the name that is being typed, if one is.
    pub(super) fn drop_group_edit(&self) {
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

/// The group item on the sidebar line `line`, if it is one.
pub(super) fn group_on_line(lines: &[SideLine], line: i32) -> Option<usize> {
    match lines.get(usize::try_from(line).ok()?)?.target {
        Some(Target::Group { index }) => Some(index),
        _ => None,
    }
}
