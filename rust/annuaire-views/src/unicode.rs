// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 René Onier

//! Case folding and decomposition of the texts compared by the screens (filter, sort keys,
//! proposed identifiers), the same on every platform: what GLib gave the GTK application
//! (`g_utf8_casefold`, `g_utf8_normalize` with `G_NORMALIZE_ALL`, `g_unichar_combining_class`),
//! without GLib.

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::canonical_combining_class;

/// Case folded form, for comparisons without case (`g_utf8_casefold`): character by character,
/// the full case folding of Unicode where it is not the lowercase mapping ([`FOLDS`]), the
/// lowercase mapping otherwise.
pub fn casefold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let fold = FOLDS
            .binary_search_by_key(&c, |&(from, _)| from)
            .ok()
            .and_then(|at| FOLDS.get(at));
        match fold {
            Some((_, to)) => out.push_str(to),
            None => out.extend(c.to_lowercase()),
        }
    }
    out
}

/// Compatibility decomposition, NFKD (`g_utf8_normalize` with `G_NORMALIZE_ALL`).
pub fn decompose(text: &str) -> String {
    text.nfkd().collect()
}

/// A combining mark that a decomposition leaves after its base: an accent, a cedilla
/// (`g_unichar_combining_class` other than 0).
pub fn is_combining(c: char) -> bool {
    canonical_combining_class(c) != 0
}

/// The characters whose case folding (CaseFolding.txt of Unicode 17, statuses C and F) is not
/// their lowercase mapping, in the order of the code points: the `casefold_table` of GLib.
/// The stability policy of Unicode freezes these lines; a later version only adds some.
const FOLDS: &[(char, &str)] = &[
    ('\u{00B5}', "\u{03BC}"),
    ('\u{00DF}', "\u{0073}\u{0073}"),
    ('\u{0149}', "\u{02BC}\u{006E}"),
    ('\u{017F}', "\u{0073}"),
    ('\u{01F0}', "\u{006A}\u{030C}"),
    ('\u{0345}', "\u{03B9}"),
    ('\u{0390}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{03B0}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{03C2}', "\u{03C3}"),
    ('\u{03D0}', "\u{03B2}"),
    ('\u{03D1}', "\u{03B8}"),
    ('\u{03D5}', "\u{03C6}"),
    ('\u{03D6}', "\u{03C0}"),
    ('\u{03F0}', "\u{03BA}"),
    ('\u{03F1}', "\u{03C1}"),
    ('\u{03F5}', "\u{03B5}"),
    ('\u{0587}', "\u{0565}\u{0582}"),
    ('\u{13F8}', "\u{13F0}"),
    ('\u{13F9}', "\u{13F1}"),
    ('\u{13FA}', "\u{13F2}"),
    ('\u{13FB}', "\u{13F3}"),
    ('\u{13FC}', "\u{13F4}"),
    ('\u{13FD}', "\u{13F5}"),
    ('\u{1C80}', "\u{0432}"),
    ('\u{1C81}', "\u{0434}"),
    ('\u{1C82}', "\u{043E}"),
    ('\u{1C83}', "\u{0441}"),
    ('\u{1C84}', "\u{0442}"),
    ('\u{1C85}', "\u{0442}"),
    ('\u{1C86}', "\u{044A}"),
    ('\u{1C87}', "\u{0463}"),
    ('\u{1C88}', "\u{A64B}"),
    ('\u{1E96}', "\u{0068}\u{0331}"),
    ('\u{1E97}', "\u{0074}\u{0308}"),
    ('\u{1E98}', "\u{0077}\u{030A}"),
    ('\u{1E99}', "\u{0079}\u{030A}"),
    ('\u{1E9A}', "\u{0061}\u{02BE}"),
    ('\u{1E9B}', "\u{1E61}"),
    ('\u{1E9E}', "\u{0073}\u{0073}"),
    ('\u{1F50}', "\u{03C5}\u{0313}"),
    ('\u{1F52}', "\u{03C5}\u{0313}\u{0300}"),
    ('\u{1F54}', "\u{03C5}\u{0313}\u{0301}"),
    ('\u{1F56}', "\u{03C5}\u{0313}\u{0342}"),
    ('\u{1F80}', "\u{1F00}\u{03B9}"),
    ('\u{1F81}', "\u{1F01}\u{03B9}"),
    ('\u{1F82}', "\u{1F02}\u{03B9}"),
    ('\u{1F83}', "\u{1F03}\u{03B9}"),
    ('\u{1F84}', "\u{1F04}\u{03B9}"),
    ('\u{1F85}', "\u{1F05}\u{03B9}"),
    ('\u{1F86}', "\u{1F06}\u{03B9}"),
    ('\u{1F87}', "\u{1F07}\u{03B9}"),
    ('\u{1F88}', "\u{1F00}\u{03B9}"),
    ('\u{1F89}', "\u{1F01}\u{03B9}"),
    ('\u{1F8A}', "\u{1F02}\u{03B9}"),
    ('\u{1F8B}', "\u{1F03}\u{03B9}"),
    ('\u{1F8C}', "\u{1F04}\u{03B9}"),
    ('\u{1F8D}', "\u{1F05}\u{03B9}"),
    ('\u{1F8E}', "\u{1F06}\u{03B9}"),
    ('\u{1F8F}', "\u{1F07}\u{03B9}"),
    ('\u{1F90}', "\u{1F20}\u{03B9}"),
    ('\u{1F91}', "\u{1F21}\u{03B9}"),
    ('\u{1F92}', "\u{1F22}\u{03B9}"),
    ('\u{1F93}', "\u{1F23}\u{03B9}"),
    ('\u{1F94}', "\u{1F24}\u{03B9}"),
    ('\u{1F95}', "\u{1F25}\u{03B9}"),
    ('\u{1F96}', "\u{1F26}\u{03B9}"),
    ('\u{1F97}', "\u{1F27}\u{03B9}"),
    ('\u{1F98}', "\u{1F20}\u{03B9}"),
    ('\u{1F99}', "\u{1F21}\u{03B9}"),
    ('\u{1F9A}', "\u{1F22}\u{03B9}"),
    ('\u{1F9B}', "\u{1F23}\u{03B9}"),
    ('\u{1F9C}', "\u{1F24}\u{03B9}"),
    ('\u{1F9D}', "\u{1F25}\u{03B9}"),
    ('\u{1F9E}', "\u{1F26}\u{03B9}"),
    ('\u{1F9F}', "\u{1F27}\u{03B9}"),
    ('\u{1FA0}', "\u{1F60}\u{03B9}"),
    ('\u{1FA1}', "\u{1F61}\u{03B9}"),
    ('\u{1FA2}', "\u{1F62}\u{03B9}"),
    ('\u{1FA3}', "\u{1F63}\u{03B9}"),
    ('\u{1FA4}', "\u{1F64}\u{03B9}"),
    ('\u{1FA5}', "\u{1F65}\u{03B9}"),
    ('\u{1FA6}', "\u{1F66}\u{03B9}"),
    ('\u{1FA7}', "\u{1F67}\u{03B9}"),
    ('\u{1FA8}', "\u{1F60}\u{03B9}"),
    ('\u{1FA9}', "\u{1F61}\u{03B9}"),
    ('\u{1FAA}', "\u{1F62}\u{03B9}"),
    ('\u{1FAB}', "\u{1F63}\u{03B9}"),
    ('\u{1FAC}', "\u{1F64}\u{03B9}"),
    ('\u{1FAD}', "\u{1F65}\u{03B9}"),
    ('\u{1FAE}', "\u{1F66}\u{03B9}"),
    ('\u{1FAF}', "\u{1F67}\u{03B9}"),
    ('\u{1FB2}', "\u{1F70}\u{03B9}"),
    ('\u{1FB3}', "\u{03B1}\u{03B9}"),
    ('\u{1FB4}', "\u{03AC}\u{03B9}"),
    ('\u{1FB6}', "\u{03B1}\u{0342}"),
    ('\u{1FB7}', "\u{03B1}\u{0342}\u{03B9}"),
    ('\u{1FBC}', "\u{03B1}\u{03B9}"),
    ('\u{1FBE}', "\u{03B9}"),
    ('\u{1FC2}', "\u{1F74}\u{03B9}"),
    ('\u{1FC3}', "\u{03B7}\u{03B9}"),
    ('\u{1FC4}', "\u{03AE}\u{03B9}"),
    ('\u{1FC6}', "\u{03B7}\u{0342}"),
    ('\u{1FC7}', "\u{03B7}\u{0342}\u{03B9}"),
    ('\u{1FCC}', "\u{03B7}\u{03B9}"),
    ('\u{1FD2}', "\u{03B9}\u{0308}\u{0300}"),
    ('\u{1FD3}', "\u{03B9}\u{0308}\u{0301}"),
    ('\u{1FD6}', "\u{03B9}\u{0342}"),
    ('\u{1FD7}', "\u{03B9}\u{0308}\u{0342}"),
    ('\u{1FE2}', "\u{03C5}\u{0308}\u{0300}"),
    ('\u{1FE3}', "\u{03C5}\u{0308}\u{0301}"),
    ('\u{1FE4}', "\u{03C1}\u{0313}"),
    ('\u{1FE6}', "\u{03C5}\u{0342}"),
    ('\u{1FE7}', "\u{03C5}\u{0308}\u{0342}"),
    ('\u{1FF2}', "\u{1F7C}\u{03B9}"),
    ('\u{1FF3}', "\u{03C9}\u{03B9}"),
    ('\u{1FF4}', "\u{03CE}\u{03B9}"),
    ('\u{1FF6}', "\u{03C9}\u{0342}"),
    ('\u{1FF7}', "\u{03C9}\u{0342}\u{03B9}"),
    ('\u{1FFC}', "\u{03C9}\u{03B9}"),
    ('\u{AB70}', "\u{13A0}"),
    ('\u{AB71}', "\u{13A1}"),
    ('\u{AB72}', "\u{13A2}"),
    ('\u{AB73}', "\u{13A3}"),
    ('\u{AB74}', "\u{13A4}"),
    ('\u{AB75}', "\u{13A5}"),
    ('\u{AB76}', "\u{13A6}"),
    ('\u{AB77}', "\u{13A7}"),
    ('\u{AB78}', "\u{13A8}"),
    ('\u{AB79}', "\u{13A9}"),
    ('\u{AB7A}', "\u{13AA}"),
    ('\u{AB7B}', "\u{13AB}"),
    ('\u{AB7C}', "\u{13AC}"),
    ('\u{AB7D}', "\u{13AD}"),
    ('\u{AB7E}', "\u{13AE}"),
    ('\u{AB7F}', "\u{13AF}"),
    ('\u{AB80}', "\u{13B0}"),
    ('\u{AB81}', "\u{13B1}"),
    ('\u{AB82}', "\u{13B2}"),
    ('\u{AB83}', "\u{13B3}"),
    ('\u{AB84}', "\u{13B4}"),
    ('\u{AB85}', "\u{13B5}"),
    ('\u{AB86}', "\u{13B6}"),
    ('\u{AB87}', "\u{13B7}"),
    ('\u{AB88}', "\u{13B8}"),
    ('\u{AB89}', "\u{13B9}"),
    ('\u{AB8A}', "\u{13BA}"),
    ('\u{AB8B}', "\u{13BB}"),
    ('\u{AB8C}', "\u{13BC}"),
    ('\u{AB8D}', "\u{13BD}"),
    ('\u{AB8E}', "\u{13BE}"),
    ('\u{AB8F}', "\u{13BF}"),
    ('\u{AB90}', "\u{13C0}"),
    ('\u{AB91}', "\u{13C1}"),
    ('\u{AB92}', "\u{13C2}"),
    ('\u{AB93}', "\u{13C3}"),
    ('\u{AB94}', "\u{13C4}"),
    ('\u{AB95}', "\u{13C5}"),
    ('\u{AB96}', "\u{13C6}"),
    ('\u{AB97}', "\u{13C7}"),
    ('\u{AB98}', "\u{13C8}"),
    ('\u{AB99}', "\u{13C9}"),
    ('\u{AB9A}', "\u{13CA}"),
    ('\u{AB9B}', "\u{13CB}"),
    ('\u{AB9C}', "\u{13CC}"),
    ('\u{AB9D}', "\u{13CD}"),
    ('\u{AB9E}', "\u{13CE}"),
    ('\u{AB9F}', "\u{13CF}"),
    ('\u{ABA0}', "\u{13D0}"),
    ('\u{ABA1}', "\u{13D1}"),
    ('\u{ABA2}', "\u{13D2}"),
    ('\u{ABA3}', "\u{13D3}"),
    ('\u{ABA4}', "\u{13D4}"),
    ('\u{ABA5}', "\u{13D5}"),
    ('\u{ABA6}', "\u{13D6}"),
    ('\u{ABA7}', "\u{13D7}"),
    ('\u{ABA8}', "\u{13D8}"),
    ('\u{ABA9}', "\u{13D9}"),
    ('\u{ABAA}', "\u{13DA}"),
    ('\u{ABAB}', "\u{13DB}"),
    ('\u{ABAC}', "\u{13DC}"),
    ('\u{ABAD}', "\u{13DD}"),
    ('\u{ABAE}', "\u{13DE}"),
    ('\u{ABAF}', "\u{13DF}"),
    ('\u{ABB0}', "\u{13E0}"),
    ('\u{ABB1}', "\u{13E1}"),
    ('\u{ABB2}', "\u{13E2}"),
    ('\u{ABB3}', "\u{13E3}"),
    ('\u{ABB4}', "\u{13E4}"),
    ('\u{ABB5}', "\u{13E5}"),
    ('\u{ABB6}', "\u{13E6}"),
    ('\u{ABB7}', "\u{13E7}"),
    ('\u{ABB8}', "\u{13E8}"),
    ('\u{ABB9}', "\u{13E9}"),
    ('\u{ABBA}', "\u{13EA}"),
    ('\u{ABBB}', "\u{13EB}"),
    ('\u{ABBC}', "\u{13EC}"),
    ('\u{ABBD}', "\u{13ED}"),
    ('\u{ABBE}', "\u{13EE}"),
    ('\u{ABBF}', "\u{13EF}"),
    ('\u{FB00}', "\u{0066}\u{0066}"),
    ('\u{FB01}', "\u{0066}\u{0069}"),
    ('\u{FB02}', "\u{0066}\u{006C}"),
    ('\u{FB03}', "\u{0066}\u{0066}\u{0069}"),
    ('\u{FB04}', "\u{0066}\u{0066}\u{006C}"),
    ('\u{FB05}', "\u{0073}\u{0074}"),
    ('\u{FB06}', "\u{0073}\u{0074}"),
    ('\u{FB13}', "\u{0574}\u{0576}"),
    ('\u{FB14}', "\u{0574}\u{0565}"),
    ('\u{FB15}', "\u{0574}\u{056B}"),
    ('\u{FB16}', "\u{057E}\u{0576}"),
    ('\u{FB17}', "\u{0574}\u{056D}"),
];

#[cfg(test)]
mod tests {
    use super::{FOLDS, casefold, decompose, is_combining};

    #[test]
    fn folds() {
        assert!(FOLDS.windows(2).all(|w| matches!(w, [a, b] if a.0 < b.0)));
        assert_eq!(casefold("Élodie ŒUF"), "élodie œuf");
        assert_eq!(casefold("Straße"), "strasse");
        assert_eq!(casefold("STRASSE ẞ"), "strasse ss");
        // The final sigma folds to the sigma, the long s to the s.
        assert_eq!(casefold("ΌΣΟΣ ὅσος ſ"), "όσοσ ὅσοσ s");
        // Without a locale: the dotted capital I keeps its dot, the dotless i stays.
        assert_eq!(casefold("İstanbul Iğdır ı"), "i\u{307}stanbul iğdır ı");
        assert_eq!(casefold("ﬁn ﬃ ǅ"), "fin ffi ǆ");
        assert_eq!(casefold("東京 かな"), "東京 かな");
        assert_eq!(casefold(""), "");
    }

    #[test]
    fn decompositions() {
        assert_eq!(decompose("é"), "e\u{301}");
        assert_eq!(decompose("ﬁ ½ Å"), "fi 1\u{2044}2 A\u{30a}");
        assert_eq!(decompose("한"), "\u{1112}\u{1161}\u{11ab}");
        // Marks are put in the canonical order.
        assert_eq!(decompose("a\u{301}\u{323}"), "a\u{323}\u{301}");
        assert!(is_combining('\u{301}'));
        assert!(!is_combining('e') && !is_combining('\u{1161}'));
    }
}
