// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Texts of the fine-grained password policies (PSO, `annuaire.vue.pso`): durations in clear
//! and as typed, summary of a PSO, what it targets.
//!
//! And what the two screens decide without a widget: the list of the window ([`PsoList`]:
//! what was read, the rows, the forms it opens, the deletion) and the form of a policy
//! ([`PsoForm`]: initial values, check, targets, candidates of the search, changeset). The
//! blocking steps ([`read_listing`], [`read_again`]) are run by the interface outside its
//! main thread; the models are plain data, driven from the main thread.
//!
//! The AD durations (hundreds of nanoseconds, negative) show in days, hours, minutes and
//! seconds, and are typed alike: « 42 d », « 1 d 12 h », « 30 min », « 90 s », « never ». A
//! number alone takes the unit of the setting (days for the ages of the password, minutes for
//! the lockout), as in the GPMC. A field left unchanged keeps the value read, even if it was
//! not a whole number of seconds.

use std::collections::HashMap;

use annuaire_codecs::uac::Scope;
use annuaire_core::changes::Changeset;
use annuaire_core::connection::{Connection, Failure};
use annuaire_core::dn;
use annuaire_core::model::Object;
use annuaire_core::pso::{self as p, Problem, PsoError, PsoRead, Settings};
use annuaire_core::source::Item;

use crate::errors;
use crate::i18n::{fill, tr, tr_ctx, tr_n};
use crate::security_views as sv;
use crate::sheet_views::{self as shv, ElementView};

const SECOND: i64 = p::SECOND;

/// Units recognised when typing, in French and in English, whatever the language
/// (`UNITES_SAISIE`).
fn unit(text: &str) -> Option<i64> {
    Some(match text {
        "j" | "jour" | "jours" | "d" | "day" | "days" => p::DAY,
        "h" | "heure" | "heures" | "hour" | "hours" => p::HOUR,
        "min" | "mn" | "minute" | "minutes" | "m" => p::MINUTE,
        "s" | "sec" | "seconde" | "secondes" | "second" | "seconds" => SECOND,
        _ => return None,
    })
}

const NEVER_WORDS: [&str; 6] = [
    "jamais",
    "never",
    "aucune",
    "none",
    "illimitée",
    "unlimited",
];

/// Unit of a number typed alone (`UNITE_PAR_DEFAUT`).
fn default_unit(name: &str) -> i64 {
    match name {
        "age_minimal" | "age_maximal" => p::DAY,
        "duree_verrouillage" | "fenetre_verrouillage" => p::MINUTE,
        _ => SECOND,
    }
}

/// (number, unit) of the days, hours, minutes and seconds of a duration (positive)
/// (`_morceaux`).
fn pieces(duration: i128) -> Vec<(i128, i64)> {
    let mut rest = duration / i128::from(SECOND);
    let mut out = Vec::new();
    for u in [p::DAY, p::HOUR, p::MINUTE, SECOND] {
        let size = i128::from(u / SECOND);
        let n = rest / size;
        rest %= size;
        if n != 0 {
            out.push((n, u));
        }
    }
    out
}

/// `round(x, 3)` as Python prints it.
fn seconds_text(value: i64) -> String {
    let x = -(value as f64) / SECOND as f64;
    let rounded = (x * 1000.0).round() / 1000.0;
    let text = format!("{rounded}");
    if text.contains('.') {
        text
    } else {
        format!("{text}.0")
    }
}

/// The short form, the one the field reads back: « 1 d 12 h », « 30 min », « never »
/// (`duree_saisie`).
pub fn duration_input(value: i64) -> String {
    if value == p::NEVER {
        return tr("never");
    }
    if value == 0 {
        return "0".into();
    }
    let short = |u: i64| match u {
        p::DAY => tr("d"),
        p::HOUR => tr("h"),
        p::MINUTE => tr("min"),
        _ => tr("s"),
    };
    let found = pieces(-i128::from(value));
    if found.is_empty() {
        return fill(&tr("{n} s"), &[("n", &seconds_text(value))]);
    }
    found
        .iter()
        .map(|(n, u)| format!("{n} {}", short(*u)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A duration in words; « never » said by the setting `name`. A maximum age of zero means
/// « never expires » (`duree_en_clair`).
pub fn duration_text(value: i64, name: &str) -> String {
    if value == p::NEVER || (value == 0 && name == "age_maximal") {
        return match name {
            "age_maximal" => tr("Never expires"),
            "duree_verrouillage" => tr("Until an administrator unlocks it"),
            _ => tr("Never"),
        };
    }
    if value == 0 {
        return if name == "age_minimal" {
            tr("None (changes allowed at any time)")
        } else {
            tr_ctx("feminine", "None")
        };
    }
    let found = pieces(-i128::from(value));
    if found.is_empty() {
        return fill(&tr("{n} s"), &[("n", &seconds_text(value))]);
    }
    found
        .iter()
        .map(|(n, u)| {
            let count = u64::try_from(*n).unwrap_or(u64::MAX);
            let template = match *u {
                p::DAY => tr_n("{n} day", "{n} days", count),
                p::HOUR => tr_n("{n} hour", "{n} hours", count),
                p::MINUTE => tr_n("{n} minute", "{n} minutes", count),
                _ => tr_n("{n} second", "{n} seconds", count),
            };
            fill(&template, &[("n", &n.to_string())])
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The AD duration of a field, or a clear message if it does not read (`duree_depuis_saisie`).
pub fn duration_from_input(text: &str, name: &str) -> Result<i64, String> {
    let clean = text.trim().to_lowercase();
    if clean.is_empty() {
        return Err(tr("Empty duration."));
    }
    if NEVER_WORDS.contains(&clean.as_str()) {
        return Ok(p::NEVER);
    }
    let unreadable = || {
        fill(
            &tr("Unreadable duration: “{texte}” (examples: 42 d, 1 d 12 h, 30 min)."),
            &[("texte", text.trim())],
        )
    };
    let chars: Vec<char> = clean.chars().collect();
    let mut total = 0.0_f64;
    let mut i = 0;
    while i < chars.len() {
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let start = i;
        while chars.get(i).is_some_and(char::is_ascii_digit) {
            i += 1;
        }
        if i == start {
            return Err(unreadable());
        }
        if chars.get(i).is_some_and(|c| *c == '.' || *c == ',')
            && chars.get(i + 1).is_some_and(char::is_ascii_digit)
        {
            i += 1;
            while chars.get(i).is_some_and(char::is_ascii_digit) {
                i += 1;
            }
        }
        let number: String = chars
            .get(start..i)
            .unwrap_or_default()
            .iter()
            .collect::<String>()
            .replace(',', ".");
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        let unit_start = i;
        while chars
            .get(i)
            .is_some_and(|c| !c.is_ascii_digit() && !c.is_whitespace() && *c != '.' && *c != ',')
        {
            i += 1;
        }
        let word: String = chars
            .get(unit_start..i)
            .unwrap_or_default()
            .iter()
            .collect();
        let factor = if word.is_empty() {
            default_unit(name)
        } else {
            unit(&word).ok_or_else(|| {
                fill(
                    &tr("Unknown unit: “{unite}” (d, h, min, s)."),
                    &[("unite", &word)],
                )
            })?
        };
        let value: f64 = number.parse().map_err(|_| unreadable())?;
        total += value * factor as f64;
    }
    let value = -total.round();
    if value < (p::NEVER as f64) + 1.0 {
        return Err(tr("Duration too long."));
    }
    Ok(value as i64)
}

// --- Summaries ------------------------------------------------------------------------------------

/// The name of a target: its first RDN (`nom_cible`).
pub fn target_name(dn_text: &str) -> String {
    dn::split(dn_text)
        .ok()
        .and_then(|c| c.first().map(|c| c.value.clone()))
        .unwrap_or_else(|| dn_text.to_owned())
}

/// Why a PSO would have no effect on this object; empty if it applies to it (user account,
/// global security group) (`sans_effet`).
pub fn without_effect(object: &Object) -> String {
    match object {
        Object::Group { group_type, .. } => match group_type {
            Some(t) if t.scope == Some(Scope::Global) && t.security => String::new(),
            _ => tr("no effect: not a global security group"),
        },
        Object::User { .. } => String::new(),
        _ => tr("no effect: not a user account"),
    }
}

pub fn targets_text(targets: &[String]) -> String {
    if targets.is_empty() {
        return tr("Applies to nobody");
    }
    fill(
        &tr("Applies to: {cibles}"),
        &[(
            "cibles",
            &targets
                .iter()
                .map(|d| target_name(d))
                .collect::<Vec<_>>()
                .join(", "),
        )],
    )
}

/// One line: length, complexity, maximum age, lockout (`resume`).
pub fn summary(settings: &Settings) -> String {
    let n = u64::try_from(settings.min_length).unwrap_or(0);
    let mut pieces = vec![
        fill(
            &tr_n("at least {n} character", "at least {n} characters", n),
            &[("n", &settings.min_length.to_string())],
        ),
        if settings.complexity {
            tr("complexity required")
        } else {
            tr("no complexity")
        },
        fill(
            &tr("history of {n}"),
            &[("n", &settings.history.to_string())],
        ),
        fill(
            &tr("expiration: {d}"),
            &[("d", &duration_text(settings.max_age, "age_maximal"))],
        ),
    ];
    if settings.lockout_threshold != 0 {
        pieces.push(fill(
            &tr("locked out after {n} failures ({d})"),
            &[
                ("n", &settings.lockout_threshold.to_string()),
                (
                    "d",
                    &duration_text(settings.lockout_duration, "duree_verrouillage"),
                ),
            ],
        ));
    } else {
        pieces.push(tr("never locked out"));
    }
    if settings.reversible {
        pieces.push(tr("reversible encryption"));
    }
    pieces.join(" · ")
}

pub fn title(pso: &PsoRead) -> String {
    fill(
        &tr("{nom} (precedence {n})"),
        &[
            ("nom", &pso.name),
            ("n", &pso.settings.precedence.to_string()),
        ],
    )
}

/// Title of a field (`TITRES`).
pub fn field_title(name: &str) -> String {
    match name {
        "priorite" => tr("Priority"),
        "longueur_minimale" => tr("Minimum password length"),
        "historique" => tr("Enforce password history"),
        "complexite" => tr("Password must meet complexity requirements"),
        "chiffrement_reversible" => tr("Store passwords using reversible encryption"),
        "age_minimal" => tr("Minimum password age"),
        "age_maximal" => tr("Maximum password age"),
        "seuil_verrouillage" => tr("Account lockout threshold"),
        "duree_verrouillage" => tr("Account lockout duration"),
        _ => tr("Reset account lockout counter after"),
    }
}

/// What the common preview says besides the diff (`remarques`).
pub fn remarks(without_effect_on: &[String]) -> Vec<String> {
    let mut out = vec![tr(
        "The fine-grained password policy replaces the domain policy for the accounts it applies to; among several policies, the lowest precedence wins, and a policy linked to the account itself wins over those of its groups.",
    )];
    if !without_effect_on.is_empty() {
        out.push(fill(
            &tr(
                "No effect on {cibles}: a fine-grained password policy only applies to user accounts and global security groups.",
            ),
            &[("cibles", &without_effect_on.join(", "))],
        ));
    }
    out
}

/// A check of the settings said plainly (`problemes`).
pub fn problem_text(problem: &Problem) -> String {
    match problem {
        Problem::OutOfRange {
            field,
            value,
            minimum,
            maximum,
        } => fill(
            &tr("{champ}: {n} is out of range ({mini} to {maxi})."),
            &[
                ("champ", &field_title(field)),
                ("n", &value.to_string()),
                ("mini", &minimum.to_string()),
                ("maxi", &maximum.to_string()),
            ],
        ),
        Problem::InvalidDuration { field, value } => fill(
            &tr("{champ}: invalid duration ({n})."),
            &[("champ", &field_title(field)), ("n", &value.to_string())],
        ),
        Problem::MinAgeNotBelowMax => {
            tr("The minimum password age must be less than the maximum password age.")
        }
        Problem::WindowLongerThanDuration => {
            tr("The lockout counter reset cannot be longer than the lockout duration.")
        }
    }
}

pub fn pso_error_text(error: &PsoError) -> String {
    match error {
        PsoError::EmptyName => tr("The policy name is empty."),
        PsoError::NameTooLong => tr("The policy name is longer than 64 characters."),
        PsoError::Problems(found) => found.iter().map(problem_text).collect::<Vec<_>>().join(" "),
        PsoError::Invalid(detail) => crate::codec_texts::codec_message(detail),
    }
}

/// Why a changeset cannot be proposed: the title and the message of the error shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub title: String,
    pub message: String,
}

fn invalid(error: &PsoError) -> Refusal {
    Refusal {
        title: tr("Invalid policy"),
        message: pso_error_text(error),
    }
}

// --- The window: the domain policy and the PSOs ---------------------------------------------------

/// What the window reads: the PSOs by precedence and the policy of the domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsoListing {
    pub psos: Vec<PsoRead>,
    pub domain: Settings,
}

/// Blocking: the PSOs, then the domain policy, on the write connection.
pub fn read_listing(connection: &Connection) -> Result<PsoListing, Failure> {
    Ok(PsoListing {
        psos: p::read_psos(connection)?,
        domain: p::read_domain(connection)?,
    })
}

/// Blocking: the PSO read again just before a write; None if it no longer exists.
pub fn read_again(connection: &Connection, dn_text: &str) -> Result<Option<PsoRead>, Failure> {
    p::read_pso(connection, dn_text)
}

/// What a PSO read again leads to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reread {
    /// The write goes on with the version read.
    Found(PsoRead),
    /// The PSO was deleted meanwhile: the message to announce, then the list is read again.
    Gone(String),
    /// The error to show.
    Failed {
        title: String,
        message: String,
        detail: String,
    },
}

/// What follows [`read_again`]; `domain` names the domain in the messages of a failure.
pub fn reread_outcome(read: Result<Option<PsoRead>, Failure>, domain: &str) -> Reread {
    match read {
        Ok(Some(again)) => Reread::Found(again),
        Ok(None) => Reread::Gone(tr("This policy no longer exists.")),
        Err(failure) => {
            let problem = errors::failure_problem(&failure, domain);
            Reread::Failed {
                title: tr("Policy cannot be read"),
                message: problem.message,
                detail: problem.detail,
            }
        }
    }
}

/// What the window shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListView {
    Loading,
    /// The domain policy and the rows of [`PsoList::rows`].
    Content,
    /// `detail` None: the description of the error page is left as it is.
    Failed {
        title: String,
        detail: Option<String>,
    },
}

/// A button of a row: its tooltip, and its accessible label, which names the PSO.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowAction {
    pub tooltip: String,
    pub label: String,
}

/// A PSO in the list; `index` finds it again ([`PsoList::at`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsoRow {
    pub index: usize,
    pub title: String,
    /// Two lines: the summary of the settings, then what the PSO applies to.
    pub subtitle: String,
    pub edit: RowAction,
    pub delete: RowAction,
}

/// State of the window: what was read, and the generation that tells a reading overtaken by
/// a later one (or by the closing of the window).
#[derive(Debug, Clone, Default)]
pub struct PsoList {
    read_only: bool,
    psos: Vec<PsoRead>,
    domain: Option<Settings>,
    generation: u64,
}

impl PsoList {
    pub fn new(read_only: bool) -> Self {
        Self {
            read_only,
            ..Self::default()
        }
    }

    /// Read-only profile: the list only, no row activates, no button.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// No write connection: nothing can be read.
    pub fn no_domain() -> ListView {
        ListView::Failed {
            title: tr("No domain is open."),
            detail: None,
        }
    }

    /// A reading starts ([`ListView::Loading`]): the generation to give back to
    /// [`PsoList::loaded`] with what [`read_listing`] returned.
    pub fn begin(&mut self) -> u64 {
        self.generation += 1;
        self.generation
    }

    /// The window closes: a reading still running is dropped when it ends.
    pub fn close(&mut self) {
        self.generation += 1;
    }

    /// The end of the reading started at `generation`; None if it was overtaken.
    pub fn loaded(
        &mut self,
        generation: u64,
        read: Result<PsoListing, Failure>,
        domain: &str,
    ) -> Option<ListView> {
        if generation != self.generation {
            return None;
        }
        Some(match read {
            Ok(listing) => {
                self.psos = listing.psos;
                self.domain = Some(listing.domain);
                ListView::Content
            }
            Err(failure) => ListView::Failed {
                title: tr("Policies cannot be read"),
                detail: Some(errors::failure_problem(&failure, domain).message),
            },
        })
    }

    /// The summary of the domain policy, once read.
    pub fn domain_summary(&self) -> Option<String> {
        self.domain.as_ref().map(summary)
    }

    pub fn psos(&self) -> &[PsoRead] {
        &self.psos
    }

    pub fn rows(&self) -> Vec<PsoRow> {
        let action = |text: String, pso: &PsoRead| RowAction {
            label: format!("{text} : {}", pso.name),
            tooltip: text,
        };
        self.psos
            .iter()
            .enumerate()
            .map(|(index, pso)| PsoRow {
                index,
                title: title(pso),
                subtitle: format!("{}\n{}", summary(&pso.settings), targets_text(&pso.targets)),
                edit: action(tr("Edit"), pso),
                delete: action(tr("Delete"), pso),
            })
            .collect()
    }

    pub fn at(&self, index: usize) -> Option<&PsoRead> {
        self.psos.get(index)
    }

    pub fn named(&self, name: &str) -> Option<&PsoRead> {
        self.psos.iter().find(|x| x.name == name)
    }

    /// The form of a new policy: it starts from the domain policy, as
    /// `samba-tool domain passwordsettings pso create`, ten above the highest precedence.
    pub fn new_form(&self) -> PsoForm {
        let start = self.domain.unwrap_or_default();
        let settings = Settings {
            precedence: self
                .psos
                .iter()
                .map(|x| x.settings.precedence)
                .max()
                .map_or(10, |m| m + 10),
            ..start
        };
        let others: Vec<String> = self.psos.iter().map(|x| x.name.clone()).collect();
        PsoForm::new(None, settings, &others)
    }

    /// The form of a PSO to modify, as just read again.
    pub fn edit_form(&self, again: PsoRead) -> PsoForm {
        let others: Vec<String> = self
            .psos
            .iter()
            .filter(|x| x.dn != again.dn)
            .map(|x| x.name.clone())
            .collect();
        let settings = again.settings;
        PsoForm::new(Some(again), settings, &others)
    }
}

/// The deletion of a PSO just read again, with what the common preview says of it.
pub fn deletion(again: &PsoRead) -> Result<Changeset, Refusal> {
    let changeset = p::delete(again).map_err(|e| invalid(&e))?;
    let remarks = vec![
        fill(
            &tr("Deletion of the fine-grained password policy “{nom}”; {cibles}."),
            &[
                ("nom", &again.name),
                ("cibles", &targets_text(&again.targets).to_lowercase()),
            ],
        ),
        tr(
            "The accounts it applied to fall back to the domain policy, or to the next policy by precedence. Undoing recreates the policy with the accounts and groups it applies to.",
        ),
    ];
    Ok(Changeset {
        operations: changeset.operations,
        remarks,
    })
}

// --- The form of a policy -------------------------------------------------------------------------

/// The integers of the form, in the order of [`PsoInput::numbers`].
pub const NUMBERS: [&str; 4] = [
    "priorite",
    "longueur_minimale",
    "historique",
    "seuil_verrouillage",
];
/// The durations of the form, in the order of [`PsoInput::durations`].
pub const DURATIONS: [&str; 4] = [
    "age_minimal",
    "age_maximal",
    "duree_verrouillage",
    "fenetre_verrouillage",
];

/// Results of the search of accounts and groups shown at most; the others are counted.
pub const MAX_RESULTS: usize = 20;

/// What the fields of the form hold: the integers as numbers, the durations as typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsoInput {
    pub name: String,
    pub description: String,
    /// In the order of [`NUMBERS`].
    pub numbers: [i64; 4],
    pub complexity: bool,
    pub reversible: bool,
    /// In the order of [`DURATIONS`].
    pub durations: [String; 4],
}

/// What a check of the form found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PsoCheck {
    /// The reasons that prevent writing; empty: the form can go on.
    pub errors: Vec<String>,
    /// The durations that do not read, in the order of [`DURATIONS`].
    pub unreadable: [bool; 4],
}

impl PsoCheck {
    pub fn valid(&self) -> bool {
        self.errors.is_empty()
    }

    /// The problems, one per line.
    pub fn text(&self) -> String {
        self.errors.join("\n")
    }
}

/// An account or a group the PSO applies to, in the form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRow {
    pub dn: String,
    pub name: String,
    /// The DN, after the reason why the PSO has no effect on it if there is one.
    pub subtitle: String,
    pub remove_tooltip: String,
    pub remove_label: String,
}

/// State of the dialog of a policy, new (`pso` None) or to modify: what the fields start
/// from, the last settings checked, the targets, the results of the search of targets.
#[derive(Debug, Clone, Default)]
pub struct PsoForm {
    pso: Option<PsoRead>,
    /// Names of the other PSOs, in lower case.
    others: Vec<String>,
    initial: PsoInput,
    /// Durations read: text shown and exact value, kept if the text does not change.
    origins: HashMap<&'static str, (String, i64)>,
    settings: Option<Settings>,
    targets: Vec<String>,
    /// Targets added on which a PSO has no effect (key: DN in lower case).
    without_effect: HashMap<String, String>,
    received: Vec<(ElementView, String)>,
}

impl PsoForm {
    /// `settings`: what the fields start from; `others`: the names already taken.
    pub fn new(pso: Option<PsoRead>, settings: Settings, others: &[String]) -> Self {
        let mut initial = PsoInput {
            complexity: settings.complexity,
            reversible: settings.reversible,
            ..PsoInput::default()
        };
        for (name, number) in NUMBERS.iter().zip(&mut initial.numbers) {
            if let p::FieldValue::Number(n) = settings.get(name) {
                *number = n;
            }
        }
        let mut origins = HashMap::new();
        for (name, shown) in DURATIONS.iter().zip(&mut initial.durations) {
            if let p::FieldValue::Number(value) = settings.get(name) {
                let text = duration_input(value);
                origins.insert(*name, (text.clone(), value));
                *shown = text;
            }
        }
        if let Some(pso) = &pso {
            initial.name.clone_from(&pso.name);
            initial.description.clone_from(&pso.description);
        }
        Self {
            others: others.iter().map(|n| n.to_lowercase()).collect(),
            initial,
            origins,
            settings: None,
            targets: pso.as_ref().map(|x| x.targets.clone()).unwrap_or_default(),
            without_effect: HashMap::new(),
            received: Vec::new(),
            pso,
        }
    }

    /// True for a new policy; false for a PSO to modify, whose name does not change.
    pub fn creation(&self) -> bool {
        self.pso.is_none()
    }

    /// Under the title of the dialog: the name of the PSO, or « New policy ».
    pub fn subtitle(&self) -> String {
        match &self.pso {
            Some(pso) => pso.name.clone(),
            None => tr("New policy"),
        }
    }

    /// Why the name is not editable, when it is not.
    pub fn name_tooltip(&self) -> Option<String> {
        self.pso
            .as_ref()
            .map(|_| tr("A policy name cannot be changed here."))
    }

    /// What the fields show when the dialog opens.
    pub fn initial(&self) -> &PsoInput {
        &self.initial
    }

    /// The settings typed, or the reasons that prevent writing them; called at each change
    /// of a field, and before going on (`_lire`, `changed`).
    pub fn check(&mut self, input: &PsoInput) -> PsoCheck {
        let mut check = PsoCheck::default();
        let mut settings = Settings::default();
        for (name, number) in NUMBERS.iter().zip(input.numbers) {
            settings.set(name, p::FieldValue::Number(number));
        }
        settings.complexity = input.complexity;
        settings.reversible = input.reversible;
        for ((name, text), unreadable) in DURATIONS
            .iter()
            .zip(&input.durations)
            .zip(&mut check.unreadable)
        {
            let value = match self.origins.get(name) {
                Some((shown, value)) if text.trim() == shown => Ok(*value),
                _ => duration_from_input(text, name),
            };
            match value {
                Ok(v) => settings.set(name, p::FieldValue::Number(v)),
                Err(e) => {
                    *unreadable = true;
                    check.errors.push(format!("{} : {e}", field_title(name)));
                }
            }
        }
        if self.creation() {
            match p::check_name(&input.name) {
                Ok(name) => {
                    if self.others.contains(&name.to_lowercase()) {
                        check
                            .errors
                            .push(tr("A policy with this name already exists."));
                    }
                }
                Err(e) => check.errors.push(pso_error_text(&e)),
            }
        }
        if check.errors.is_empty() {
            check.errors = p::problems(&settings).iter().map(problem_text).collect();
        }
        self.settings = check.valid().then_some(settings);
        check
    }

    /// The settings of the last check, if it found nothing.
    pub fn settings(&self) -> Option<Settings> {
        self.settings
    }

    // --- Targets --------------------------------------------------------------------------------

    pub fn targets(&self) -> Vec<TargetRow> {
        self.targets
            .iter()
            .map(|dn| {
                let mut subtitle = dn.clone();
                if let Some(why) = self.without_effect.get(&dn.to_lowercase()) {
                    subtitle = format!("{why} · {dn}");
                }
                let name = target_name(dn);
                TargetRow {
                    dn: dn.clone(),
                    subtitle,
                    remove_tooltip: tr("Remove"),
                    remove_label: fill(&tr("Remove: {nom}"), &[("nom", &name)]),
                    name,
                }
            })
            .collect()
    }

    pub fn remove_target(&mut self, dn_text: &str) {
        self.targets.retain(|x| !x.eq_ignore_ascii_case(dn_text));
    }

    /// A search of targets starts: the results of the previous one are forgotten. The LDAP
    /// filter to run, or None when there is nothing to search (`search`).
    pub fn search(&mut self, input: &str) -> Option<String> {
        self.received.clear();
        sv::delegates_filter(input)
    }

    /// Results of the running search: those to show as candidates, the first
    /// [`MAX_RESULTS`] only; all of them count ([`PsoForm::received`]).
    pub fn deliver(&mut self, items: &[Item]) -> Vec<ElementView> {
        let mut shown = Vec::new();
        for item in items {
            let view = shv::element_from_item(item);
            if self.received.len() < MAX_RESULTS {
                shown.push(view.clone());
            }
            let why = match item {
                Item::Object(object) => without_effect(object),
                Item::Unreadable { .. } => String::new(),
            };
            self.received.push((view, why));
        }
        shown
    }

    /// How many results the running search returned so far.
    pub fn received(&self) -> usize {
        self.received.len()
    }

    /// The candidate chosen becomes a target, unless it already is one. False if `dn_text`
    /// is not a result of the search: nothing changes (`selected`).
    pub fn choose(&mut self, dn_text: &str) -> bool {
        let Some((view, why)) = self.received.iter().find(|(v, _)| v.dn == dn_text).cloned() else {
            return false;
        };
        let known = self
            .targets
            .iter()
            .any(|x| x.eq_ignore_ascii_case(&view.dn));
        if !known {
            self.targets.push(view.dn.clone());
            if !why.is_empty() {
                self.without_effect.insert(view.dn.to_lowercase(), why);
            }
        }
        true
    }

    // --- Writing --------------------------------------------------------------------------------

    /// What the common preview is asked to write, under the domain `base`: the creation, or
    /// the attributes that change. None while the last check found problems (`next`).
    pub fn changeset(&self, base: &str, input: &PsoInput) -> Option<Result<Changeset, Refusal>> {
        let settings = self.settings?;
        let built = match &self.pso {
            None => p::create(
                base,
                &input.name,
                &settings,
                &self.targets,
                &input.description,
            ),
            Some(pso) => p::modify(
                pso,
                &settings,
                Some(&self.targets),
                Some(&input.description),
            ),
        };
        let without: Vec<String> = self
            .targets
            .iter()
            .filter(|d| self.without_effect.contains_key(&d.to_lowercase()))
            .map(|d| target_name(d))
            .collect();
        Some(match built {
            Ok(changeset) => Ok(Changeset {
                operations: changeset.operations,
                remarks: remarks(&without),
            }),
            Err(e) => Err(invalid(&e)),
        })
    }
}

/// The count of the results while the search runs.
pub fn searching_text() -> String {
    tr("Searching…")
}

/// Tooltip of a candidate of the search.
pub fn add_text() -> String {
    tr("Add")
}

#[cfg(test)]
mod tests {
    use annuaire_core::changes::{Operation, Read};
    use annuaire_core::error::LdapError;
    use annuaire_core::model::object_from_entry;
    use annuaire_core::session::Entry;

    use super::*;

    const BASE: &str = "DC=lab,DC=test";

    fn entry(dn_text: &str, attributes: &[(&str, &[&str])]) -> Entry {
        Entry {
            dn: dn_text.into(),
            attributes: attributes
                .iter()
                .map(|(a, v)| {
                    (
                        (*a).to_owned(),
                        v.iter().map(|x| x.as_bytes().to_vec()).collect(),
                    )
                })
                .collect(),
        }
    }

    fn pso(name: &str, precedence: &str, targets: &[&str]) -> PsoRead {
        p::pso_from_entry(
            &entry(
                &p::pso_dn(BASE, name),
                &[
                    ("name", &[name]),
                    ("description", &["Read on the DC"]),
                    ("msDS-PasswordSettingsPrecedence", &[precedence]),
                    (p::TARGETS, targets),
                ],
            ),
            Some(Read {
                dc: "dc1".into(),
                usn: 3,
            }),
        )
    }

    fn listing() -> PsoListing {
        PsoListing {
            psos: vec![
                pso("Admins", "5", &["CN=G,DC=lab,DC=test"]),
                pso("Service", "20", &[]),
            ],
            domain: Settings {
                min_length: 12,
                ..Settings::default()
            },
        }
    }

    fn list() -> PsoList {
        let mut list = PsoList::new(false);
        let generation = list.begin();
        assert_eq!(
            list.loaded(generation, Ok(listing()), "lab.test"),
            Some(ListView::Content)
        );
        list
    }

    fn down() -> Failure {
        Failure::Ldap {
            dc: "dc1.lab.test".into(),
            error: LdapError::server_down(""),
        }
    }

    /// A group read by a search: `group_type` as stored in `groupType`.
    fn group(dn_text: &str, group_type: &str) -> Item {
        let object = object_from_entry(&entry(
            dn_text,
            &[("objectClass", &["group"]), ("groupType", &[group_type])],
        ))
        .unwrap();
        Item::Object(Box::new(object))
    }

    fn unreadable(n: usize) -> Item {
        Item::Unreadable {
            dn: format!("CN=u{n},DC=lab,DC=test"),
            name: format!("u{n}"),
            error: String::new(),
        }
    }

    #[test]
    fn list_shows_what_the_last_reading_returned() {
        let mut list = PsoList::new(false);
        assert!(!list.read_only());
        assert_eq!(list.domain_summary(), None);
        assert!(list.rows().is_empty());
        let first = list.begin();
        let second = list.begin();
        // The first reading ends after the second one started: dropped.
        assert_eq!(list.loaded(first, Ok(listing()), "lab.test"), None);
        assert!(list.psos().is_empty());
        assert_eq!(
            list.loaded(second, Ok(listing()), "lab.test"),
            Some(ListView::Content)
        );
        assert_eq!(
            list.domain_summary().unwrap(),
            "at least 12 characters · complexity required · history of 24 · expiration: 42 days · never locked out"
        );
        let rows = list.rows();
        let [admins, service] = rows.as_slice() else {
            panic!("two rows expected");
        };
        assert_eq!(admins.index, 0);
        assert_eq!(admins.title, "Admins (precedence 5)");
        assert_eq!(
            admins.subtitle,
            "at least 7 characters · complexity required · history of 24 · expiration: 42 days · never locked out\nApplies to: G"
        );
        assert_eq!(admins.edit.tooltip, "Edit");
        assert_eq!(admins.edit.label, "Edit : Admins");
        assert_eq!(admins.delete.tooltip, "Delete");
        assert_eq!(admins.delete.label, "Delete : Admins");
        assert_eq!(service.index, 1);
        assert!(service.subtitle.ends_with("\nApplies to nobody"));
        assert_eq!(list.at(1).unwrap().name, "Service");
        assert!(list.at(2).is_none());
        assert_eq!(list.named("Admins").unwrap().settings.precedence, 5);
        assert!(list.named("admins").is_none());
    }

    #[test]
    fn list_failures_and_closing() {
        let mut list = PsoList::new(true);
        assert!(list.read_only());
        assert_eq!(
            PsoList::no_domain(),
            ListView::Failed {
                title: "No domain is open.".into(),
                detail: None,
            }
        );
        let generation = list.begin();
        assert_eq!(
            list.loaded(generation, Err(down()), "lab.test"),
            Some(ListView::Failed {
                title: "Policies cannot be read".into(),
                detail: Some("The domain controller is not responding (dc1.lab.test).".into()),
            })
        );
        // A failure keeps what was read before; here, nothing.
        assert_eq!(list.domain_summary(), None);
        // The window closed while reading: the answer is dropped.
        let generation = list.begin();
        list.close();
        assert_eq!(list.loaded(generation, Ok(listing()), "lab.test"), None);
        assert!(list.psos().is_empty());
    }

    #[test]
    fn reading_again() {
        let again = pso("Admins", "5", &[]);
        assert_eq!(
            reread_outcome(Ok(Some(again.clone())), "lab.test"),
            Reread::Found(again)
        );
        assert_eq!(
            reread_outcome(Ok(None), "lab.test"),
            Reread::Gone("This policy no longer exists.".into())
        );
        let Reread::Failed { title, message, .. } = reread_outcome(Err(down()), "lab.test") else {
            panic!("failure expected");
        };
        assert_eq!(title, "Policy cannot be read");
        assert_eq!(
            message,
            "The domain controller is not responding (dc1.lab.test)."
        );
    }

    #[test]
    fn new_form_starts_from_the_domain_policy() {
        let form = list().new_form();
        assert!(form.creation());
        assert_eq!(form.subtitle(), "New policy");
        assert_eq!(form.name_tooltip(), None);
        assert_eq!(form.settings(), None);
        assert!(form.targets().is_empty());
        assert_eq!(
            *form.initial(),
            PsoInput {
                name: String::new(),
                description: String::new(),
                // Ten above the highest precedence; the minimum length of the domain.
                numbers: [30, 12, 24, 0],
                complexity: true,
                reversible: false,
                durations: [
                    "1 d".into(),
                    "42 d".into(),
                    "30 min".into(),
                    "30 min".into()
                ],
            }
        );
        // Nothing read: the defaults, precedence 10.
        let form = PsoList::new(false).new_form();
        assert_eq!(form.initial().numbers, [10, 7, 24, 0]);
    }

    #[test]
    fn edit_form_starts_from_the_pso() {
        let list = list();
        let again = PsoRead {
            settings: Settings {
                reversible: true,
                lockout_threshold: 3,
                lockout_duration: p::NEVER,
                ..list.at(0).unwrap().settings
            },
            ..list.at(0).unwrap().clone()
        };
        let mut form = list.edit_form(again);
        assert!(!form.creation());
        assert_eq!(form.subtitle(), "Admins");
        assert_eq!(
            form.name_tooltip().unwrap(),
            "A policy name cannot be changed here."
        );
        let initial = form.initial().clone();
        assert_eq!(initial.name, "Admins");
        assert_eq!(initial.description, "Read on the DC");
        assert_eq!(initial.numbers, [5, 7, 24, 3]);
        assert!(initial.reversible);
        assert_eq!(initial.durations[2], "never");
        assert_eq!(form.targets().len(), 1);
        // Its own name is not one of the others, and the name is not checked at all.
        assert!(form.check(&initial).valid());
        let unnamed = PsoInput {
            name: String::new(),
            ..initial
        };
        assert!(form.check(&unnamed).valid());
    }

    #[test]
    fn check_says_what_prevents_writing() {
        let mut form = list().new_form();
        let initial = form.initial().clone();
        let typed = |name: &str| PsoInput {
            name: name.into(),
            ..initial.clone()
        };
        let good = typed("Stagiaires");
        let check = form.check(&typed(" "));
        assert_eq!(check.errors, ["The policy name is empty."]);
        assert_eq!(check.unreadable, [false; 4]);
        assert!(!check.valid());
        assert_eq!(form.settings(), None);
        assert_eq!(
            form.check(&typed(&"x".repeat(65))).errors,
            ["The policy name is longer than 64 characters."]
        );
        // The name of another PSO, whatever the case and the spaces around.
        assert_eq!(
            form.check(&typed(" admins ")).errors,
            ["A policy with this name already exists."]
        );
        // A duration that does not read, before the name; the consistency checks wait.
        let mut input = typed("");
        input.durations[1] = "3 lunes".into();
        input.durations[3] = String::new();
        input.numbers[1] = 300;
        let check = form.check(&input);
        assert_eq!(
            check.errors,
            [
                "Maximum password age : Unknown unit: “lunes” (d, h, min, s).",
                "Reset account lockout counter after : Empty duration.",
                "The policy name is empty.",
            ]
        );
        assert_eq!(check.unreadable, [false, true, false, true]);
        assert_eq!(
            check.text(),
            "Maximum password age : Unknown unit: “lunes” (d, h, min, s).\nReset account lockout counter after : Empty duration.\nThe policy name is empty."
        );
        // Everything reads: the bounds and the consistency of the settings.
        let mut input = good.clone();
        input.numbers[1] = 300;
        input.durations[0] = "50 d".into();
        input.durations[3] = "1 h".into();
        assert_eq!(
            form.check(&input).errors,
            [
                "Minimum password length: 300 is out of range (0 to 255).",
                "The minimum password age must be less than the maximum password age.",
                "The lockout counter reset cannot be longer than the lockout duration.",
            ]
        );
        assert_eq!(form.settings(), None);
        // And what is written when nothing is wrong.
        let mut input = good.clone();
        input.numbers = [3, 14, 10, 5];
        input.complexity = false;
        input.reversible = true;
        input.durations = ["2".into(), "jamais".into(), "1 h".into(), "15".into()];
        let check = form.check(&input);
        assert!(check.valid());
        assert_eq!(check.text(), "");
        assert_eq!(
            form.settings(),
            Some(Settings {
                precedence: 3,
                min_length: 14,
                history: 10,
                complexity: false,
                reversible: true,
                min_age: -2 * p::DAY,
                max_age: p::NEVER,
                lockout_threshold: 5,
                lockout_duration: -p::HOUR,
                lockout_window: -15 * p::MINUTE,
            })
        );
        // A later refusal forgets the settings checked before.
        form.check(&typed(""));
        assert_eq!(form.settings(), None);
    }

    #[test]
    fn a_duration_left_as_shown_keeps_the_value_read() {
        // Not a whole number of seconds: « 42 d » shown, the exact value kept.
        let exact = -(42 * p::DAY + 5);
        let again = PsoRead {
            settings: Settings {
                max_age: exact,
                ..Settings::default()
            },
            ..pso("Admins", "5", &[])
        };
        let mut form = PsoList::new(false).edit_form(again);
        let mut input = form.initial().clone();
        assert_eq!(input.durations[1], "42 d");
        assert!(form.check(&input).valid());
        assert_eq!(form.settings().unwrap().max_age, exact);
        input.durations[1] = " 42 d ".into();
        form.check(&input);
        assert_eq!(form.settings().unwrap().max_age, exact);
        // Typed again in another form: read as typed.
        input.durations[1] = "42 j".into();
        form.check(&input);
        assert_eq!(form.settings().unwrap().max_age, -42 * p::DAY);
    }

    #[test]
    fn targets_come_from_the_search() {
        let mut form = list().new_form();
        assert_eq!(form.search("  "), None);
        assert!(form.search("adm").is_some());
        assert_eq!(form.received(), 0);
        // A global security group, then a domain local one: no effect on the second.
        let global = "CN=Globaux,OU=Groupes,DC=lab,DC=test";
        let local = "CN=Locaux,OU=Groupes,DC=lab,DC=test";
        let shown = form.deliver(&[group(global, "-2147483646"), group(local, "-2147483644")]);
        assert_eq!(shown.len(), 2);
        assert_eq!(shown.first().unwrap().dn, global);
        // Only the first results are shown; all of them count.
        let more: Vec<Item> = (0..30).map(unreadable).collect();
        assert_eq!(form.deliver(&more).len(), MAX_RESULTS - 2);
        assert_eq!(form.received(), 32);
        assert!(form.deliver(&[unreadable(99)]).is_empty());
        assert_eq!(form.received(), 33);

        assert!(!form.choose("CN=Absent,DC=lab,DC=test"));
        assert!(form.targets().is_empty());
        assert!(form.choose(global));
        assert!(form.choose(local));
        // Chosen twice: once in the list.
        assert!(form.choose(local));
        let targets = form.targets();
        let [first, second] = targets.as_slice() else {
            panic!("two targets expected");
        };
        assert_eq!(first.name, "Globaux");
        assert_eq!(first.subtitle, global);
        assert_eq!(first.remove_tooltip, "Remove");
        assert_eq!(first.remove_label, "Remove: Globaux");
        assert_eq!(
            second.subtitle,
            format!("no effect: not a global security group · {local}")
        );
        // A new search forgets the results, not the targets.
        assert!(form.search("glo").is_some());
        assert_eq!(form.received(), 0);
        assert!(!form.choose(global));
        form.remove_target(&global.to_lowercase());
        let targets = form.targets();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets.first().unwrap().dn, local);
        assert_eq!(searching_text(), "Searching…");
        assert_eq!(add_text(), "Add");
    }

    #[test]
    fn changeset_of_a_creation() {
        let mut form = list().new_form();
        let mut input = PsoInput {
            name: " Stagiaires ".into(),
            description: "Trainees".into(),
            ..form.initial().clone()
        };
        // Not checked yet, then refused: nothing to propose.
        assert!(form.changeset(BASE, &input).is_none());
        input.durations[0] = "?".into();
        form.check(&input);
        assert!(form.changeset(BASE, &input).is_none());
        input.durations[0] = "1 d".into();

        let local = "CN=Locaux,OU=Groupes,DC=lab,DC=test";
        form.search("loc");
        form.deliver(&[group(local, "-2147483644")]);
        assert!(form.choose(local));
        assert!(form.check(&input).valid());
        let changeset = form.changeset(BASE, &input).unwrap().unwrap();
        let [Operation::Add { dn, attributes }] = changeset.operations.as_slice() else {
            panic!("creation expected");
        };
        assert_eq!(*dn, p::pso_dn(BASE, "Stagiaires"));
        let value = |name: &str| {
            attributes
                .iter()
                .find(|(a, _)| a == name)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        assert_eq!(value("msDS-PasswordSettingsPrecedence"), [b"30".to_vec()]);
        assert_eq!(value("msDS-MinimumPasswordLength"), [b"12".to_vec()]);
        assert_eq!(value(p::TARGETS), [local.as_bytes().to_vec()]);
        assert_eq!(value("description"), [b"Trainees".to_vec()]);
        assert_eq!(
            changeset.remarks,
            [
                "The fine-grained password policy replaces the domain policy for the accounts it applies to; among several policies, the lowest precedence wins, and a policy linked to the account itself wins over those of its groups.",
                "No effect on Locaux: a fine-grained password policy only applies to user accounts and global security groups.",
            ]
        );
        // The target removed: the remark goes with it.
        form.remove_target(local);
        let changeset = form.changeset(BASE, &input).unwrap().unwrap();
        assert_eq!(changeset.remarks.len(), 1);
        // The name emptied after the check: refused by the engine, said as an error.
        input.name = String::new();
        assert_eq!(
            form.changeset(BASE, &input).unwrap().unwrap_err(),
            Refusal {
                title: "Invalid policy".into(),
                message: "The policy name is empty.".into(),
            }
        );
    }

    #[test]
    fn changeset_of_a_modification_and_of_a_deletion() {
        let list = list();
        let again = list.at(0).unwrap().clone();
        let mut form = list.edit_form(again.clone());
        let mut input = form.initial().clone();
        input.numbers[1] = 16;
        input.description = "Administrators".into();
        assert!(form.check(&input).valid());
        let changeset = form.changeset(BASE, &input).unwrap().unwrap();
        let [Operation::Modify { dn, changes, read }] = changeset.operations.as_slice() else {
            panic!("modification expected");
        };
        assert_eq!(*dn, again.dn);
        assert_eq!(*read, again.read);
        let names: Vec<&str> = changes.iter().map(|c| c.attribute.as_str()).collect();
        assert!(names.contains(&"msDS-MinimumPasswordLength"));
        assert!(names.contains(&"description"));
        // Read and unchanged: not written again.
        assert!(!names.contains(&"msDS-PasswordSettingsPrecedence"));
        assert!(!names.contains(&p::TARGETS));
        assert_eq!(changeset.remarks.len(), 1);

        let changeset = deletion(&again).unwrap();
        assert!(matches!(
            changeset.operations.as_slice(),
            [Operation::Delete { dn, read, .. }] if *dn == again.dn && *read == again.read
        ));
        assert_eq!(
            changeset.remarks,
            [
                "Deletion of the fine-grained password policy “Admins”; applies to: g.",
                "The accounts it applied to fall back to the domain policy, or to the next policy by precedence. Undoing recreates the policy with the accounts and groups it applies to.",
            ]
        );
    }

    #[test]
    fn durations() {
        assert_eq!(duration_input(-42 * p::DAY), "42 d");
        assert_eq!(duration_input(-(p::DAY + 12 * p::HOUR)), "1 d 12 h");
        assert_eq!(duration_input(p::NEVER), "never");
        assert_eq!(duration_input(-5_000_000), "0.5 s");
        assert_eq!(
            duration_text(-30 * p::MINUTE, "duree_verrouillage"),
            "30 minutes"
        );
        assert_eq!(duration_text(0, "age_maximal"), "Never expires");
        assert_eq!(duration_from_input("42", "age_maximal"), Ok(-42 * p::DAY));
        assert_eq!(
            duration_from_input("30", "duree_verrouillage"),
            Ok(-30 * p::MINUTE)
        );
        assert_eq!(
            duration_from_input("1 j 12 h", "age_maximal"),
            Ok(-(p::DAY + 12 * p::HOUR))
        );
        assert_eq!(
            duration_from_input("1,5 h", "x"),
            Ok(-(p::HOUR + 30 * p::MINUTE))
        );
        assert_eq!(duration_from_input(" jamais ", "x"), Ok(p::NEVER));
        assert!(duration_from_input("", "x").is_err());
        assert!(duration_from_input("3 lunes", "x").is_err());
        assert!(duration_from_input("abc", "x").is_err());
    }

    #[test]
    fn texts() {
        let s = Settings::default();
        assert_eq!(
            summary(&s),
            "at least 7 characters · complexity required · history of 24 · expiration: 42 days · never locked out"
        );
        assert_eq!(targets_text(&["CN=G,DC=x".into()]), "Applies to: G");
    }
}
