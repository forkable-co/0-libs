//! Plural-form selection.
//!
//! A catalog lists a locale's plural forms `|`-separated, in CLDR order (`zero`, `one`, `two`,
//! `few`, `many`, `other`, omitting those the language does not use — see
//! `0-i18n/docs/catalog-format.md`): French is `one|many|other` (3 forms), Russian
//! `one|few|many|other` (4), English `one|other` (2).
//!
//! `intl_pluralrules` classifies a count into its CLDR category (the Rust counterpart to JS
//! `Intl.PluralRules`, which `@0/i18n` uses); [`categories`] gives the locale's category list in
//! canonical order, which the forms index into. The `0-i18n` conformance suite asserts the Rust
//! and TS runtimes agree on every case.

use icu::locale::Locale;
use icu::plurals::{PluralCategory, PluralRuleType, PluralRules};

use PluralCategory::{Few, Many, One, Other, Two, Zero};

/// The CLDR cardinal categories a language uses, in canonical order (matches
/// `Intl.PluralRules(lang).resolvedOptions().pluralCategories`). Extend as locales are added; an
/// unknown language is treated as English-like.
fn categories(lang: &str) -> &'static [PluralCategory] {
    match lang {
        "ja" | "zh" | "ko" | "vi" | "th" | "to" => &[Other],
        "fr" => &[One, Many, Other],
        "en" | "de" | "es" | "it" | "nl" | "pt" => &[One, Other],
        "mi" | "sm" | "fj" | "haw" | "ty" | "gil" => &[One, Other],
        "ru" | "uk" | "pl" => &[One, Few, Many, Other],
        "ar" => &[Zero, One, Two, Few, Many, Other],
        _ => &[One, Other],
    }
}

/// Languages that CLDR (and `Intl.PluralRules`, which the catalog format and `@0/i18n` follow) give
/// a `one` category for `n == 1`, but whose `one` rule is **missing from icu4x 2.x's bundled CLDR**
/// (icu4x classifies them as other-only). We classify them explicitly so the Rust runtime agrees
/// with `@0/i18n`; the `0-i18n` conformance suite guards the agreement. Drop an entry once icu4x
/// ships its rule. Their `one` rule is simply `n == 1` (0 and 2+ are `other`).
const ONE_WHEN_N1: &[&str] = &["mi", "sm", "fj", "haw", "ty", "gil"];

/// Pick the plural form from `forms` for `count` in `lang`. Returns `None` only if `forms` is
/// empty; a form list that does not match the language's category count falls back to the last
/// form (`other`), and a locale the rules can't build does too, so the caller shows English.
pub fn select<'a>(lang: &str, count: i64, forms: &[&'a str]) -> Option<&'a str> {
    let base = lang.split('-').next().unwrap_or(lang);
    let cats = categories(base);
    if forms.len() != cats.len() {
        return forms.last().copied();
    }
    let Ok(locale) = lang.parse::<Locale>() else {
        return forms.last().copied();
    };
    let Ok(rules) = PluralRules::try_new((&locale).into(), PluralRuleType::Cardinal.into()) else {
        return forms.last().copied();
    };
    // icu4x 2.x lacks the `one` rule for some Polynesian languages (see `ONE_WHEN_N1`); apply it
    // explicitly so this runtime matches `@0/i18n`. Everything else defers to icu4x's CLDR data.
    let cat = if ONE_WHEN_N1.contains(&base) {
        if count.unsigned_abs() == 1 {
            One
        } else {
            Other
        }
    } else {
        rules.category_for(count.unsigned_abs())
    };
    let idx = cats
        .iter()
        .position(|c| *c == cat)
        .or_else(|| cats.iter().position(|c| *c == Other))
        .unwrap_or(cats.len() - 1);
    forms.get(idx).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn french_has_three_forms_one_many_other() {
        // one | many | other
        let forms = ["{n} épopée", "{n} épopées(many)", "{n} épopées"];
        assert_eq!(select("fr", 1, &forms), Some("{n} épopée"));
        assert_eq!(select("fr", 0, &forms), Some("{n} épopée")); // French 0 is 'one'
        assert_eq!(select("fr", 3, &forms), Some("{n} épopées"));
        assert_eq!(select("fr", 1_000_000, &forms), Some("{n} épopées(many)"));
    }

    #[test]
    fn english_has_two_forms() {
        let forms = ["{n} page", "{n} pages"];
        assert_eq!(select("en", 1, &forms), Some("{n} page"));
        assert_eq!(select("en", 0, &forms), Some("{n} pages"));
    }

    #[test]
    fn region_uses_base_language_rules() {
        let forms = ["{n} page", "{n} pages"];
        assert_eq!(select("pt-br", 1, &forms), Some("{n} page"));
    }

    #[test]
    fn polynesian_two_form_one_at_n1() {
        // mi/sm/… are `one|other` (one when n == 1) — icu4x 2.x lacks the rule, so we apply it.
        // Matches Intl.PluralRules, which @0/i18n uses; the conformance suite guards agreement.
        let forms = ["{n} rā (one)", "{n} rā (other)"];
        for lang in ["mi", "sm", "fj", "haw", "ty", "gil"] {
            assert_eq!(select(lang, 1, &forms), Some("{n} rā (one)"), "{lang} n=1");
            assert_eq!(
                select(lang, 0, &forms),
                Some("{n} rā (other)"),
                "{lang} n=0"
            );
            assert_eq!(
                select(lang, 2, &forms),
                Some("{n} rā (other)"),
                "{lang} n=2"
            );
            assert_eq!(
                select(lang, 11, &forms),
                Some("{n} rā (other)"),
                "{lang} n=11"
            );
        }
    }

    #[test]
    fn tongan_is_other_only_single_form() {
        // Tongan has one cardinal category (other) in both icu4x and Intl: a single form.
        let forms = ["{n} ʻaho"];
        assert_eq!(select("to", 1, &forms), Some("{n} ʻaho"));
        assert_eq!(select("to", 5, &forms), Some("{n} ʻaho"));
    }
}
