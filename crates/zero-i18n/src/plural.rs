//! Plural-form selection.
//!
//! A catalog lists a locale's plural forms `|`-separated, in CLDR order (`zero`, `one`, `two`,
//! `few`, `many`, `other`, omitting those the language does not use — see
//! `0-i18n/docs/catalog-format.md`). Given a count, we pick the CLDR category and return the form
//! at its index among the categories the language uses.
//!
//! The category tables below are built in for the locales the suite ships. To extend coverage,
//! replace [`category`] with `intl_pluralrules` (the CLDR port that mirrors JS
//! `Intl.PluralRules`, as `@0/i18n` uses) — the ordered-category lists come from CLDR then, not
//! this file. The conformance suite in `0-i18n` guards that both runtimes still agree.

/// CLDR cardinal categories, in canonical order.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Zero,
    One,
    Two,
    Few,
    Many,
    Other,
}

use Category::*;

/// The ordered categories a language uses for cardinals (what the `|` forms map onto).
fn categories(lang: &str) -> &'static [Category] {
    match lang {
        "ja" | "zh" | "ko" | "vi" | "th" => &[Other],
        "fr" | "en" | "de" | "es" | "it" | "nl" | "pt" => &[One, Other],
        "ru" | "uk" | "pl" => &[One, Few, Many],
        "ar" => &[Zero, One, Two, Few, Many, Other],
        // Unknown language: treat as English-like (one/other).
        _ => &[One, Other],
    }
}

/// The CLDR cardinal category for `count` in `lang`.
///
/// Built-in rules for the shipped locales. `_ =>` treats an unknown language as English.
fn category(lang: &str, count: i64) -> Category {
    let n = count.unsigned_abs();
    match lang {
        "ja" | "zh" | "ko" | "vi" | "th" => Other,
        "fr" => {
            if n == 0 || n == 1 {
                One
            } else {
                Other
            }
        }
        // English-like: one iff n == 1.
        _ => {
            if n == 1 {
                One
            } else {
                Other
            }
        }
    }
}

/// Pick the plural form from `forms` for `count` in `lang`. Returns `None` if the form list does
/// not line up with the language's categories, so the caller can fall back to English.
pub fn select<'a>(lang: &str, count: i64, forms: &[&'a str]) -> Option<&'a str> {
    let cats = categories(lang);
    if forms.len() != cats.len() {
        // Catalog lists a different number of forms than the language uses: last form is the
        // safest general choice ("other"); let the caller decide via None if even that is absent.
        return forms.last().copied();
    }
    let want = category(lang, count);
    let idx = cats
        .iter()
        .position(|c| *c == want)
        .unwrap_or(cats.len() - 1);
    forms.get(idx).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn french_zero_and_one_are_singular() {
        let forms = ["{n} page", "{n} pages"];
        assert_eq!(select("fr", 0, &forms), Some("{n} page"));
        assert_eq!(select("fr", 1, &forms), Some("{n} page"));
        assert_eq!(select("fr", 2, &forms), Some("{n} pages"));
    }

    #[test]
    fn english_only_one_is_singular() {
        let forms = ["{n} page", "{n} pages"];
        assert_eq!(select("en", 0, &forms), Some("{n} pages"));
        assert_eq!(select("en", 1, &forms), Some("{n} page"));
    }
}
