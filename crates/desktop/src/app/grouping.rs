//! A group's name typed in the sidebar: "New group" (the plus on the "Groups" caption), "New
//! subgroup" and "Rename" (a row's right-click menu).
//!
//! The row with the field is part of the sidebar's lines (see `side_lines`); what is typed stays
//! in the window until Enter, and is dropped by anything else (Esc, the focus going elsewhere,
//! another place picked, a form opened, a lock or quit). It is not an unsaved change and nothing
//! is ever asked about it.

use super::*;
use crate::worker::GroupAction;

impl App {
    /// "New group" (`line` is -1) or "New subgroup" of the sidebar row `line`.
    pub(super) fn new_group(&self, line: i32) {
        if !self.can_start_editing() {
            return;
        }
        let opened = {
            let mut b = self.browsing.borrow_mut();
            let index = if line < 0 {
                None
            } else {
                match group_on_line(&b.lines, line) {
                    Some(index) => Some(index),
                    None => return,
                }
            };
            // The root group's own row stands for the root: its subgroups are the top groups.
            let index = index.filter(|&i| !b.sidebar.groups[i].direct_only);
            let parent = index.map(|i| b.sidebar.groups[i].id);
            // The parent is open, so that the new row is in view.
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

    /// "Rename" of the sidebar row `line`.
    pub(super) fn rename_group(&self, line: i32) {
        if !self.can_start_editing() {
            return;
        }
        let name = {
            let mut b = self.browsing.borrow_mut();
            let Some(index) = group_on_line(&b.lines, line) else {
                return;
            };
            let group = &b.sidebar.groups[index];
            if group.direct_only {
                return;
            }
            let (id, name) = (group.id, group.name.clone());
            b.group_edit = Some(GroupEdit::Rename { group: id });
            name
        };
        self.show_group_field(&name);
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

    /// A group was added: take the new sidebar, and go to the new group.
    pub(super) fn apply_group_added(&self, group: GroupId, sidebar: Sidebar) {
        self.apply_mutated(sidebar, None);
        if self.closing() {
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
fn group_on_line(lines: &[SideLine], line: i32) -> Option<usize> {
    match lines.get(usize::try_from(line).ok()?)?.target {
        Some(Target::Group { index }) => Some(index),
        _ => None,
    }
}
