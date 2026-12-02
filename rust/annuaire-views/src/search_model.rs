// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! The global search and the saved queries of a domain (J2.3, `annuaire.vue.recherche`),
//! without a toolkit. The filters come from `annuaire_core::queries`. A search of the bar or
//! a ready query becomes what the table is to show ([`Shown`]): a title and a reading the
//! interface opens again at each refresh ([`Reading::open`]). [`SearchBar`] keeps what the
//! bar remembers between two gestures: the policy of the domain once read, the last search
//! started (what « Save » keeps) and what a change of kind or state starts again.
//!
//! The searches the user saves ([`Saved`]) are plain fields ([`Saved::to_fields`]): where
//! they are kept belongs to the interface (the GSettings key `recherches` for GNOME), as the
//! number of days of the inactive accounts.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use annuaire_codecs::time;
use annuaire_core::cache::{Pages, Source};
use annuaire_core::connection::Failure;
use annuaire_core::model::{DomainPolicy, Object};
use annuaire_core::queries::{self, Execution, Kind, Query, State};
use annuaire_core::search::SearchError;
use annuaire_core::source::{CAPACITY, Item, Notifier, ObjectFlux, SurveyError};

use crate::i18n::{fill, tr, tr_n};
use crate::views::normalize;

/// Proposed for "inactive for N days" (six months), then the last number chosen.
pub const INACTIVE_DAYS: i64 = 180;
/// The most days a search of inactive accounts goes back.
pub const MAX_DAYS: i64 = 3650;
const NTTIME_PER_DAY: i64 = 86_400 * 10_000_000;

pub fn kind_label(kind: Kind) -> String {
    match kind {
        Kind::All => tr("All types"),
        Kind::User => tr("Users"),
        Kind::Computer => tr("Computers"),
        Kind::Group => tr("Groups"),
        Kind::Contact => tr("Contacts"),
        Kind::Ou => tr("Organizational units"),
    }
}

pub fn state_label(state: State) -> String {
    match state {
        State::All => tr("All states"),
        State::Enabled => tr("Enabled accounts"),
        State::Disabled => tr("Disabled accounts"),
    }
}

/// The kinds of the list of the bar, in its order ([`Kind::ALL`]).
pub fn kind_labels() -> Vec<String> {
    Kind::ALL.into_iter().map(kind_label).collect()
}

/// The states of the list of the bar, in its order ([`State::ALL`]).
pub fn state_labels() -> Vec<String> {
    State::ALL.into_iter().map(state_label).collect()
}

/// The kind at this rank of the list; every kind for an unknown rank.
pub fn kind_at(index: usize) -> Kind {
    Kind::ALL.get(index).copied().unwrap_or(Kind::All)
}

/// The state at this rank of the list; every state for an unknown rank.
pub fn state_at(index: usize) -> State {
    State::ALL.get(index).copied().unwrap_or(State::All)
}

/// The rank of a kind in the list of the bar.
pub fn kind_index(kind: Kind) -> usize {
    Kind::ALL.iter().position(|&k| k == kind).unwrap_or(0)
}

/// The rank of a state in the list of the bar.
pub fn state_index(state: State) -> usize {
    State::ALL.iter().position(|&s| s == state).unwrap_or(0)
}

/// Title of the section of the menu that lists the saved searches.
pub fn saved_section_title() -> String {
    tr("My searches")
}

/// Title of the submenu that forgets a saved search.
pub fn forget_title() -> String {
    tr("Forget a search")
}

fn with_details(title: String, kind: Kind, state: State) -> String {
    let mut parts = Vec::new();
    if kind != Kind::All {
        parts.push(kind_label(kind).to_lowercase());
    }
    if state != State::All {
        parts.push(state_label(state).to_lowercase());
    }
    if parts.is_empty() {
        title
    } else {
        format!("{title} ({})", parts.join(", "))
    }
}

fn joined(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Title of the table for a search: « Search “dupont” (users) » (`titre_recherche`).
pub fn search_title(input: &str, kind: Kind, state: State) -> String {
    let text = joined(input);
    let title = if text.is_empty() {
        tr("All objects in the domain")
    } else {
        fill(&tr("Search “{texte}”"), &[("texte", &text)])
    };
    with_details(title, kind, state)
}

/// Title of a ready query (`titre_requete`).
pub fn query_title(query: Query, kind: Kind, state: State, days: i64) -> String {
    let title = match query {
        Query::Inactive => fill(
            &tr_n(
                "Inactive for {n} day",
                "Inactive for {n} days",
                days.unsigned_abs(),
            ),
            &[("n", &days.to_string())],
        ),
        Query::Disabled => tr("Disabled accounts"),
        Query::Locked => tr("Locked-out accounts"),
        Query::PasswordNeverExpires => tr("Password that never expires"),
        Query::Administrators => tr("Administrators (recursive)"),
        Query::NeverLoggedOn => tr("Accounts that never logged on"),
        Query::Conflicts => tr("Conflicting objects (CNF)"),
    };
    with_details(title, kind, state)
}

/// Now, as NTTIME.
pub fn now_nttime() -> i64 {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    time::unix_to_nttime(seconds).unwrap_or(0)
}

/// A search kept by the user under a name (`RechercheEnregistree`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Saved {
    pub name: String,
    pub text: String,
    pub kind: Kind,
    pub state: State,
    pub query: Option<Query>,
    pub days: i64,
}

impl Saved {
    /// The fields kept: `nom`, `texte`, `type`, `etat`, and for a ready query `requete` and
    /// `jours`.
    pub fn to_fields(&self) -> BTreeMap<&'static str, String> {
        let mut fields = BTreeMap::new();
        fields.insert("nom", self.name.clone());
        fields.insert("texte", self.text.clone());
        fields.insert("type", self.kind.name().into());
        fields.insert("etat", self.state.name().into());
        if let Some(query) = self.query {
            fields.insert("requete", query.name().into());
            if query == Query::Inactive {
                fields.insert("jours", self.days.to_string());
            }
        }
        fields
    }

    /// Inverse of `to_fields`; None if the name is missing or a value unknown.
    pub fn from_fields(fields: &BTreeMap<String, String>) -> Option<Self> {
        let get = |k: &str| fields.get(k).map(String::as_str);
        let name = get("nom")?.trim().to_owned();
        if name.is_empty() {
            return None;
        }
        let days = match get("jours") {
            Some(d) => d.parse().ok()?,
            None => INACTIVE_DAYS,
        };
        if !(0..=MAX_DAYS).contains(&days) {
            return None;
        }
        let query = match get("requete").filter(|q| !q.is_empty()) {
            Some(q) => Some(Query::from_name(q)?),
            None => None,
        };
        Some(Self {
            name,
            text: get("texte").unwrap_or_default().to_owned(),
            kind: Kind::from_name(get("type").unwrap_or("tous"))?,
            state: State::from_name(get("etat").unwrap_or("tous"))?,
            query,
            days,
        })
    }

    /// Name proposed when saving: the input, or the title of the query.
    pub fn proposed_name(&self) -> String {
        match self.query {
            None => joined(&self.text),
            Some(query) => query_title(query, self.kind, self.state, self.days),
        }
    }
}

/// List where `new` replaces the search of the same name, sorted by name.
pub fn with_saved(list: Vec<Saved>, new: Saved) -> Vec<Saved> {
    let mut list: Vec<Saved> = list.into_iter().filter(|s| s.name != new.name).collect();
    list.push(new);
    list.sort_by_cached_key(|s| (normalize(&s.name), s.name.clone()));
    list
}

/// List without the search of this name.
pub fn without_saved(list: Vec<Saved>, name: &str) -> Vec<Saved> {
    list.into_iter().filter(|s| s.name != name).collect()
}

/// The toast of a search saved.
pub fn saved_notice(name: &str) -> String {
    fill(&tr("Search “{nom}” saved."), &[("nom", name)])
}

/// The search error of a failure to connect or to read (a survey that did not end).
fn search_error(failure: Failure) -> SearchError {
    match failure {
        Failure::Connect(f) => SearchError::Connect(f),
        Failure::Ldap { dc, error } => SearchError::Ldap { dc, error },
    }
}

/// How a search reads its rows, again at each refresh.
#[derive(Debug, Clone)]
pub enum Reading {
    /// One filter, on the whole domain.
    Filter(String),
    /// Locked out: the filter needs the policy of the domain, and the end of lockout is judged
    /// at the instant of each reading.
    Policy {
        query: Query,
        kind: Kind,
        state: State,
        policy: DomainPolicy,
    },
    /// Inactive or never logged on: a survey on every DC (in a thread), then a selection; the
    /// rows show the activity on every DC (`ligne_avec_activite`).
    Survey {
        query: Query,
        filter: String,
        days: i64,
        /// The DCs that did not answer the last survey.
        failures: Arc<Mutex<Vec<String>>>,
    },
}

impl Reading {
    /// Starts the reading on `source`; the pages arrive in the flux, `notifier` wakes the
    /// interface up (`annuaire_views::feed`).
    pub fn open(&self, source: &Arc<dyn Source>, notifier: Notifier) -> Pages {
        match self {
            Self::Filter(filter) => source.search_under(filter.clone(), None, notifier),
            Self::Policy {
                query,
                kind,
                state,
                policy,
            } => {
                // End of lockout judged at the instant of each reading (refresh included).
                let filter = query
                    .filter(*kind, *state, Some((policy, now_nttime())))
                    .unwrap_or_default();
                source.search_under(filter, None, notifier)
            }
            Self::Survey {
                query,
                filter,
                days,
                failures,
            } => survey(source, *query, filter, *days, failures, notifier),
        }
    }
}

fn survey(
    source: &Arc<dyn Source>,
    query: Query,
    filter: &str,
    days: i64,
    failures: &Arc<Mutex<Vec<String>>>,
    notifier: Notifier,
) -> Pages {
    let flux = ObjectFlux::new(CAPACITY, Some(notifier));
    let (source, filter, out) = (source.clone(), filter.to_owned(), flux.clone());
    let failures = failures.clone();
    std::thread::spawn(move || {
        // Threshold computed at each reading (refresh included).
        let now = now_nttime();
        let watched = out.clone();
        let cancelled = move || watched.cancelled();
        match source.survey(&filter, &cancelled) {
            Ok(survey) => {
                failures
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .extend(survey.failures.iter().map(|f| f.dc.clone()));
                let accounts = survey.accounts();
                let chosen = if query == Query::Inactive {
                    queries::select_inactive(accounts, now - days * NTTIME_PER_DAY)
                } else {
                    queries::select_never(accounts)
                };
                let items: Vec<Item> = chosen
                    .into_iter()
                    .map(|(mut object, activity)| {
                        // The column « last logon » shows the activity on every DC,
                        // not the replicated `lastLogonTimestamp` alone.
                        if let Object::User { account, .. } | Object::Computer { account, .. } =
                            &mut object
                        {
                            account.last_logon_timestamp =
                                (activity.nttime != 0).then_some(activity.nttime);
                        }
                        Item::Object(Box::new(object))
                    })
                    .collect();
                out.put(items, None);
            }
            Err(SurveyError::Cancelled) => out.finish(None),
            Err(SurveyError::Search(error)) => out.finish(Some(error)),
            Err(SurveyError::Failure(failure)) => out.finish(Some(search_error(failure))),
        }
    });
    // Always read on the DCs.
    Pages {
        flux,
        copy_date: None,
    }
}

/// What the table is to show for a search: its title, how to read it, and what to say once
/// a reading ended without error.
#[derive(Debug, Clone)]
pub struct Shown {
    pub title: String,
    pub reading: Reading,
}

impl Shown {
    /// A row read again keeps its activity (survey on every DC:
    /// `ligne_relue_avec_activite`).
    pub fn keep_activity(&self) -> bool {
        matches!(self.reading, Reading::Survey { .. })
    }

    /// Whether something may be to say after a reading ([`Self::notices`]).
    pub fn has_notices(&self) -> bool {
        matches!(self.reading, Reading::Survey { .. })
    }

    /// Once a reading ended without error: a toast per DC that did not answer the survey.
    pub fn notices(&self) -> Vec<String> {
        let Reading::Survey { failures, .. } = &self.reading else {
            return Vec::new();
        };
        let dcs: Vec<String> = failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(..)
            .collect();
        dcs.iter()
            .map(|dc| {
                fill(
                    &tr("{dc} unreachable: activity dates may be too old."),
                    &[("dc", dc)],
                )
            })
            .collect()
    }
}

/// What a change of kind or state starts again, if the last search is still shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relaunch {
    /// The search of the bar, with the text of the input at that time.
    Bar,
    /// This ready query, with these days.
    Query(Query, i64),
}

/// A ready query that waits for the policy of the domain ([`SearchBar::policy_read`]).
#[derive(Debug, Clone)]
pub struct Pending {
    query: Query,
    title: String,
    kind: Kind,
    state: State,
}

/// What a ready query asks of the interface.
#[derive(Debug, Clone)]
pub enum QueryStep {
    /// Show this; `notice` is a toast to show first (a slow query).
    Show {
        shown: Shown,
        notice: Option<String>,
    },
    /// The policy of the domain is to read first (`Source::policy`, blocking), then
    /// [`SearchBar::policy_read`].
    ReadPolicy(Pending),
    /// Nothing to run.
    Nothing,
}

/// Title of the message when the policy of the domain cannot be read.
pub fn unreadable_policy_title() -> String {
    tr("Unreadable domain policy")
}

/// What the search bar of an open domain remembers.
#[derive(Debug, Clone, Default)]
pub struct SearchBar {
    /// The policy of the domain, read once per domain (locked-out accounts).
    policy: Option<DomainPolicy>,
    /// The last search started from the bar, with its parameters.
    last: Option<Saved>,
    relaunch: Option<Relaunch>,
}

impl SearchBar {
    /// At the closing of the domain: the policy read is no longer the right one.
    pub fn forget_domain(&mut self) {
        self.policy = None;
        self.relaunch = None;
    }

    /// A search of the bar with these criteria.
    pub fn search(&mut self, text: &str, kind: Kind, state: State) -> Shown {
        let filter = queries::search_filter(text, kind, state);
        // With the text of the input at that time.
        self.relaunch = Some(Relaunch::Bar);
        self.last = Some(Saved {
            name: String::new(),
            text: joined(text),
            kind,
            state,
            query: None,
            days: INACTIVE_DAYS,
        });
        Shown {
            title: search_title(text, kind, state),
            reading: Reading::Filter(filter),
        }
    }

    /// A ready query, with the kind and the state of the bar.
    pub fn query(&mut self, query: Query, days: i64, kind: Kind, state: State) -> QueryStep {
        // IN_CHAIN queries sent to the DC are not started again by a change of kind or state:
        // one page, which Samba takes up to 30 s to give, keeps the connection busy even when
        // abandoned. A survey of activity stops at the next page.
        let slow = query.slow(false);
        self.relaunch = (!slow).then_some(Relaunch::Query(query, days));
        self.last = Some(Saved {
            name: String::new(),
            text: String::new(),
            kind,
            state,
            query: Some(query),
            days,
        });
        let title = query_title(query, kind, state, days);
        match query.execution() {
            Execution::Activity => match query.filter(kind, state, None) {
                Some(filter) => QueryStep::Show {
                    shown: Shown {
                        title,
                        reading: Reading::Survey {
                            query,
                            filter,
                            days,
                            failures: Arc::default(),
                        },
                    },
                    notice: None,
                },
                None => QueryStep::Nothing,
            },
            Execution::Policy => {
                let pending = Pending {
                    query,
                    title,
                    kind,
                    state,
                };
                match self.policy {
                    Some(policy) => QueryStep::Show {
                        shown: pending.shown(policy),
                        notice: None,
                    },
                    None => QueryStep::ReadPolicy(pending),
                }
            }
            Execution::Filter => match query.filter(kind, state, None) {
                Some(filter) => QueryStep::Show {
                    shown: Shown {
                        title,
                        reading: Reading::Filter(filter),
                    },
                    notice: slow.then(|| {
                        tr("Recursive membership computed by the DC: up to 30 s with Samba.")
                    }),
                },
                None => QueryStep::Nothing,
            },
        }
    }

    /// The policy of the domain was read for `pending`: kept for the next queries, and what
    /// to show.
    pub fn policy_read(&mut self, policy: DomainPolicy, pending: &Pending) -> Shown {
        self.policy = Some(policy);
        pending.shown(policy)
    }

    /// What a change of kind or state starts again, if the last search is still shown.
    pub fn relaunch(&self) -> Option<Relaunch> {
        self.relaunch
    }

    /// A saved search is about to run: setting the lists of the bar to its kind and state
    /// must not start the old search again.
    pub fn stop_relaunch(&mut self) {
        self.relaunch = None;
    }

    /// What « Save » keeps: what is shown if it was started from the bar (search or query
    /// with its parameters), otherwise the search the bar describes. The name is to ask
    /// ([`Saved::proposed_name`]).
    pub fn to_save(&self, shown: bool, text: &str, kind: Kind, state: State) -> Saved {
        match &self.last {
            Some(last) if shown => last.clone(),
            _ => Saved {
                name: String::new(),
                text: joined(text),
                kind,
                state,
                query: None,
                days: INACTIVE_DAYS,
            },
        }
    }
}

impl Pending {
    fn shown(&self, policy: DomainPolicy) -> Shown {
        Shown {
            title: self.title.clone(),
            reading: Reading::Policy {
                query: self.query,
                kind: self.kind,
                state: self.state,
                policy,
            },
        }
    }
}

/// The search to save under the name typed; None without a name.
pub fn named(pending: Saved, name: &str) -> Option<Saved> {
    let name = name.trim();
    (!name.is_empty()).then(|| Saved {
        name: name.to_owned(),
        ..pending
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn titles() {
        assert_eq!(
            search_title(" dupont  jean ", Kind::User, State::All),
            "Search “dupont jean” (users)"
        );
        assert_eq!(
            search_title("", Kind::All, State::All),
            "All objects in the domain"
        );
        assert_eq!(
            query_title(Query::Inactive, Kind::All, State::Disabled, 1),
            "Inactive for 1 day (disabled accounts)"
        );
    }

    #[test]
    fn saved_round_trip() {
        let saved = Saved {
            name: "Inactifs".into(),
            text: String::new(),
            kind: Kind::User,
            state: State::Enabled,
            query: Some(Query::Inactive),
            days: 90,
        };
        let fields: BTreeMap<String, String> = saved
            .to_fields()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v))
            .collect();
        assert_eq!(fields.get("jours").map(String::as_str), Some("90"));
        assert_eq!(Saved::from_fields(&fields), Some(saved.clone()));
        let mut bad = fields.clone();
        bad.insert("jours".into(), "9999".into());
        assert_eq!(Saved::from_fields(&bad), None);
        let other = Saved {
            name: "b".into(),
            ..saved.clone()
        };
        let first = Saved {
            name: "A".into(),
            ..saved
        };
        let list = with_saved(vec![other], first);
        assert_eq!(
            list.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
            ["A", "b"]
        );
    }

    #[test]
    fn lists_of_the_bar() {
        assert_eq!(kind_labels().len(), Kind::ALL.len());
        assert_eq!(kind_at(kind_index(Kind::Group)), Kind::Group);
        assert_eq!(kind_at(99), Kind::All);
        assert_eq!(state_at(state_index(State::Disabled)), State::Disabled);
        assert_eq!(state_at(99), State::All);
    }

    #[test]
    fn a_search_of_the_bar_is_remembered() {
        let mut bar = SearchBar::default();
        assert_eq!(bar.relaunch(), None);
        let shown = bar.search(" dupont  jean ", Kind::User, State::All);
        assert_eq!(shown.title, "Search “dupont jean” (users)");
        assert!(matches!(shown.reading, Reading::Filter(_)));
        assert!(!shown.keep_activity());
        assert!(shown.notices().is_empty());
        assert_eq!(bar.relaunch(), Some(Relaunch::Bar));
        // Still shown: what was started is saved, whatever the bar says now.
        let saved = bar.to_save(true, "autre", Kind::Group, State::All);
        assert_eq!(saved.text, "dupont jean");
        assert_eq!(saved.kind, Kind::User);
        assert_eq!(saved.proposed_name(), "dupont jean");
        // Something else is shown: the bar as it is.
        let saved = bar.to_save(false, " autre ", Kind::Group, State::All);
        assert_eq!(saved.text, "autre");
        assert_eq!(saved.kind, Kind::Group);
        assert_eq!(named(saved.clone(), "  "), None);
        assert_eq!(
            named(saved, " Mes groupes ").map(|s| s.name),
            Some("Mes groupes".into())
        );
    }

    #[test]
    fn ready_queries() {
        let mut bar = SearchBar::default();
        // A filter sent as is, started again by a change of kind.
        match bar.query(Query::Disabled, INACTIVE_DAYS, Kind::All, State::All) {
            QueryStep::Show { shown, notice } => {
                assert_eq!(shown.title, "Disabled accounts");
                assert!(matches!(shown.reading, Reading::Filter(_)));
                assert_eq!(notice, None);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            bar.relaunch(),
            Some(Relaunch::Query(Query::Disabled, INACTIVE_DAYS))
        );
        // Recursive membership: slow, said, and not started again.
        match bar.query(Query::Administrators, INACTIVE_DAYS, Kind::All, State::All) {
            QueryStep::Show { notice, .. } => assert!(notice.is_some()),
            other => panic!("{other:?}"),
        }
        assert_eq!(bar.relaunch(), None);
        // Inactive accounts: a survey, whose rows keep their activity.
        match bar.query(Query::Inactive, 90, Kind::User, State::All) {
            QueryStep::Show { shown, .. } => {
                assert_eq!(shown.title, "Inactive for 90 days (users)");
                assert!(shown.keep_activity());
                let Reading::Survey { failures, days, .. } = &shown.reading else {
                    panic!("survey expected");
                };
                assert_eq!(*days, 90);
                failures
                    .lock()
                    .expect("failures")
                    .push("dc2.lab.test".into());
                assert_eq!(
                    shown.notices(),
                    ["dc2.lab.test unreachable: activity dates may be too old."]
                );
                // Said once.
                assert!(shown.notices().is_empty());
            }
            other => panic!("{other:?}"),
        }
        let saved = bar.to_save(true, "", Kind::All, State::All);
        assert_eq!(saved.query, Some(Query::Inactive));
        assert_eq!(saved.days, 90);
        assert_eq!(saved.proposed_name(), "Inactive for 90 days (users)");
    }

    #[test]
    fn locked_out_accounts_wait_for_the_policy() {
        let mut bar = SearchBar::default();
        let step = bar.query(Query::Locked, INACTIVE_DAYS, Kind::All, State::All);
        let QueryStep::ReadPolicy(pending) = step else {
            panic!("the policy is to read first");
        };
        let shown = bar.policy_read(DomainPolicy::default(), &pending);
        assert_eq!(shown.title, "Locked-out accounts");
        assert!(matches!(shown.reading, Reading::Policy { .. }));
        // Read once per domain.
        assert!(matches!(
            bar.query(Query::Locked, INACTIVE_DAYS, Kind::All, State::All),
            QueryStep::Show { .. }
        ));
        bar.forget_domain();
        assert!(matches!(
            bar.query(Query::Locked, INACTIVE_DAYS, Kind::All, State::All),
            QueryStep::ReadPolicy(_)
        ));
    }

    #[test]
    fn forgetting_a_saved_search() {
        let saved = |name: &str| Saved {
            name: name.into(),
            text: String::new(),
            kind: Kind::All,
            state: State::All,
            query: None,
            days: INACTIVE_DAYS,
        };
        let list = without_saved(vec![saved("a"), saved("b")], "a");
        assert_eq!(list, [saved("b")]);
        assert_eq!(saved_notice("a"), "Search “a” saved.");
    }
}
