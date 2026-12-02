// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Search of the objects to add to the members of a group (J2.5), without a toolkit: what
//! the dialog « Add Members » holds while a search runs. The text typed becomes a filter
//! ([`Picker::begin`]); the interface feeds the pages of the flux to [`Picker::receive`],
//! which shows the first [`MAX_RESULTS`] and keeps the rest for « Show more »
//! ([`Picker::show_more`]); [`Picker::finish`] says what the end of the search changes. A
//! result chosen ([`Picker::choose`]) goes to the draft of the sheet; nothing is written
//! here. The same dialog chooses an account elsewhere (RBCD, owner of a computer).

use annuaire_core::source::Item;

use crate::i18n::{fill, tr, tr_n};
use crate::sheet_views::{self as sv, ElementView};
use crate::views;

/// Results shown at once; « Show more » shows the next slice (`RESULTATS_MAX`).
pub const MAX_RESULTS: usize = 50;

/// The page of the dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickerPage {
    /// Nothing typed that can be searched: the invitation.
    Invitation,
    Results,
}

/// The line under the results, and whether « Show more » is offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerCount {
    pub text: String,
    pub more: bool,
}

/// What the end of a search changes in the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PickerEnd {
    /// Nothing was received: the empty page, with this title (the error, or « No results »).
    Empty(String),
    /// The search failed after some results: the error in place of the count.
    Failed(String),
    /// The results stay as they are.
    Done,
}

/// The results of the search in progress.
#[derive(Debug, Default)]
pub struct Picker {
    /// Every result received, in the order of the flux.
    all: Vec<ElementView>,
    /// How many of them are shown.
    shown: usize,
    reading: bool,
}

impl Picker {
    /// The text typed changed: the results are forgotten. Returns the filter of the search to
    /// start (`Source::search_under`), None when the text gives none.
    pub fn begin(&mut self, typed: &str) -> Option<String> {
        self.all.clear();
        self.shown = 0;
        let filter = sv::candidates_filter(typed);
        self.reading = filter.is_some();
        filter
    }

    /// The same, for the groups and accounts that can receive a permission (the share and
    /// NTFS permissions, the owner of a file, the effective access): the filter of the
    /// delegations, which leaves out the contacts (they have no SID).
    pub fn begin_principals(&mut self, typed: &str) -> Option<String> {
        self.all.clear();
        self.shown = 0;
        let filter = crate::security_views::delegates_filter(typed);
        self.reading = filter.is_some();
        filter
    }

    /// The same, with a filter made by the screen that searches (the group to restrict of a
    /// GPO: `gpo_security_model::Principals::filter`); None: nothing to search.
    pub fn begin_filter(&mut self, filter: Option<String>) -> Option<String> {
        self.all.clear();
        self.shown = 0;
        self.reading = filter.is_some();
        filter
    }

    pub fn page(&self) -> PickerPage {
        if self.reading || !self.all.is_empty() {
            PickerPage::Results
        } else {
            PickerPage::Invitation
        }
    }

    /// A page of the flux; returns the results to show after those already shown.
    pub fn receive(&mut self, items: &[Item]) -> Vec<ElementView> {
        let elements: Vec<ElementView> = items.iter().map(sv::element_from_item).collect();
        let room = MAX_RESULTS.saturating_sub(self.shown);
        let shown: Vec<ElementView> = elements.iter().take(room).cloned().collect();
        self.shown += shown.len();
        self.all.extend(elements);
        shown
    }

    /// The search ended (`error`: its message if it failed) or was stopped.
    pub fn finish(&mut self, error: Option<String>) -> PickerEnd {
        self.reading = false;
        match (error, self.all.is_empty()) {
            (Some(message), true) => PickerEnd::Empty(message),
            (Some(message), false) => PickerEnd::Failed(message),
            (None, true) => PickerEnd::Empty(tr("No results")),
            (None, false) => PickerEnd::Done,
        }
    }

    /// The search is stopped (dialog closed, text changed).
    pub fn stop(&mut self) {
        self.reading = false;
    }

    /// `_compter`.
    pub fn count(&self) -> PickerCount {
        let (shown, received) = (self.shown, self.all.len());
        let text = if shown < received || self.reading {
            let text = fill(
                &tr("{montres} results shown out of {recus}"),
                &[
                    ("montres", &views::number(shown as u64)),
                    ("recus", &views::number(received as u64)),
                ],
            );
            if self.reading {
                fill(&tr("{texte}, reading…"), &[("texte", &text)])
            } else {
                text
            }
        } else {
            fill(
                &tr_n("{n} result", "{n} results", received as u64),
                &[("n", &views::number(received as u64))],
            )
        };
        PickerCount {
            text,
            more: shown < received,
        }
    }

    /// « Show more »: the position of the first result added, and the next slice.
    pub fn show_more(&mut self) -> (usize, Vec<ElementView>) {
        let start = self.shown;
        let next: Vec<ElementView> = self
            .all
            .iter()
            .skip(start)
            .take(MAX_RESULTS)
            .cloned()
            .collect();
        self.shown += next.len();
        (start, next)
    }

    /// The result of this DN, when its row is chosen.
    pub fn choose(&self, dn: &str) -> Option<ElementView> {
        self.all.iter().find(|e| e.dn == dn).cloned()
    }
}

/// The tooltip of a result.
pub fn result_tooltip() -> String {
    tr("Add to the Members")
}

/// What the row of a result chosen says.
pub fn chosen_text() -> String {
    tr("Added (pending)")
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn items(from: usize, n: usize) -> Vec<Item> {
        (from..from + n)
            .map(|i| Item::Unreadable {
                dn: format!("CN=u{i},DC=lab,DC=test"),
                name: format!("u{i}"),
                error: String::new(),
            })
            .collect()
    }

    #[test]
    fn nothing_to_search() {
        let mut picker = Picker::default();
        assert_eq!(picker.begin("  "), None);
        assert_eq!(picker.page(), PickerPage::Invitation);
        assert_eq!(
            picker.count(),
            PickerCount {
                text: "0 results".to_owned(),
                more: false
            }
        );
    }

    #[test]
    fn filter_made_elsewhere() {
        let mut picker = Picker::default();
        picker.receive(&items(0, 3));
        assert_eq!(picker.begin_filter(None), None);
        assert_eq!(picker.page(), PickerPage::Invitation);
        let filter = Some("(objectClass=group)".to_owned());
        assert_eq!(picker.begin_filter(filter.clone()), filter);
        // The results of the search before are forgotten; this one is reading.
        assert_eq!(picker.page(), PickerPage::Results);
        assert_eq!(picker.receive(&items(0, 2)).len(), 2);
    }

    #[test]
    fn results_by_slices() {
        let mut picker = Picker::default();
        assert!(picker.begin("mich").is_some());
        assert_eq!(picker.page(), PickerPage::Results);
        assert_eq!(picker.count().text, "0 results shown out of 0, reading…");
        // The first page fills the slice shown; the rest is kept.
        assert_eq!(picker.receive(&items(0, 40)).len(), 40);
        let shown = picker.receive(&items(40, 40));
        assert_eq!(shown.len(), 10);
        assert_eq!(shown[9].dn, "CN=u49,DC=lab,DC=test");
        assert!(picker.receive(&items(80, 40)).is_empty());
        let count = picker.count();
        assert_eq!(count.text, "50 results shown out of 120, reading…");
        assert!(count.more);
        assert_eq!(picker.finish(None), PickerEnd::Done);
        assert_eq!(picker.count().text, "50 results shown out of 120");

        let (start, next) = picker.show_more();
        assert_eq!((start, next.len()), (50, 50));
        assert_eq!(next[0].dn, "CN=u50,DC=lab,DC=test");
        let (start, next) = picker.show_more();
        assert_eq!((start, next.len()), (100, 20));
        let count = picker.count();
        assert_eq!(count.text, "120 results");
        assert!(!count.more);
        // Nothing left: nothing more.
        assert_eq!(picker.show_more(), (120, Vec::new()));

        assert_eq!(
            picker
                .choose("CN=u119,DC=lab,DC=test")
                .map(|e| e.title)
                .as_deref(),
            Some("u119")
        );
        assert_eq!(picker.choose("CN=absent,DC=lab,DC=test"), None);

        // A new text forgets everything.
        assert!(picker.begin("x").is_some());
        assert_eq!(picker.count().text, "0 results shown out of 0, reading…");
        assert_eq!(picker.choose("CN=u1,DC=lab,DC=test"), None);
    }

    #[test]
    fn principals_leave_the_contacts_out() {
        let mut picker = Picker::default();
        assert_eq!(picker.begin_principals("  "), None);
        assert_eq!(picker.page(), PickerPage::Invitation);
        let filter = picker.begin_principals("gaë").unwrap();
        assert_eq!(picker.page(), PickerPage::Results);
        assert!(filter.contains("(objectClass=group)"));
        assert!(filter.contains("(objectCategory=person)"));
        assert!(!filter.contains("contact"));
        // The same slices and the same choice as a search of members.
        picker.receive(&items(0, 3));
        assert_eq!(picker.finish(None), PickerEnd::Done);
        assert_eq!(picker.count().text, "3 results");
        assert!(picker.choose("CN=u2,DC=lab,DC=test").is_some());
        assert!(picker.begin_principals("x").is_some());
        assert_eq!(picker.choose("CN=u2,DC=lab,DC=test"), None);
    }

    #[test]
    fn ends_of_a_search() {
        let mut picker = Picker::default();
        picker.begin("a");
        assert_eq!(
            picker.finish(None),
            PickerEnd::Empty("No results".to_owned())
        );
        assert_eq!(picker.count().text, "0 results");
        picker.begin("a");
        assert_eq!(
            picker.finish(Some("Refused".to_owned())),
            PickerEnd::Empty("Refused".to_owned())
        );
        picker.begin("a");
        picker.receive(&items(0, 1));
        assert_eq!(picker.count().text, "1 results shown out of 1, reading…");
        assert_eq!(
            picker.finish(Some("Cut".to_owned())),
            PickerEnd::Failed("Cut".to_owned())
        );
        assert_eq!(picker.count().text, "1 result");
        // Stopped: no longer reading, the results stay.
        picker.begin("a");
        picker.receive(&items(0, 2));
        picker.stop();
        assert_eq!(picker.count().text, "2 results");
        assert_eq!(picker.page(), PickerPage::Results);
        assert_eq!(result_tooltip(), "Add to the Members");
        assert_eq!(chosen_text(), "Added (pending)");
    }
}
