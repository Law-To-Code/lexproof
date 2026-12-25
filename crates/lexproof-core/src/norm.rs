use unicode_normalization::UnicodeNormalization;

/// The `lp-norm-v1` text normalisation:
///
/// 1. Unicode NFKC;
/// 2. remove soft hyphen U+00AD and zero-width characters U+200B, U+200C, U+200D, U+FEFF;
/// 3. replace every run of Unicode whitespace with one U+0020;
/// 4. trim.
///
/// Case and diacritics are preserved.
pub fn normalise_text(input: &str) -> String {
    let nfkc: String = input.nfkc().collect();
    let mut out = String::with_capacity(nfkc.len());
    let mut pending_space = false;
    for ch in nfkc.chars() {
        match ch {
            '\u{00AD}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}' => continue,
            c if c.is_whitespace() => pending_space = true,
            c => {
                if pending_space && !out.is_empty() {
                    out.push(' ');
                }
                pending_space = false;
                out.push(c);
            }
        }
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuoteMatch {
    /// Byte offset of the first occurrence in the normalised source text.
    pub offset: u64,
    /// Number of non-overlapping occurrences in the normalised source text.
    pub occurrences: u32,
}

/// Find `quote` in `source` after `lp-norm-v1` normalisation.
///
/// Matching is exact substring containment after normalisation; there is no fuzzy matching.
pub fn find_quote(source: &str, quote: &str) -> Option<QuoteMatch> {
    let haystack = normalise_text(source);
    let needle = normalise_text(quote);
    if needle.is_empty() {
        return None;
    }
    let mut first: Option<u64> = None;
    let mut occurrences: u32 = 0;
    let mut start = 0usize;
    while start <= haystack.len() {
        let Some(pos) = haystack[start..].find(&needle) else {
            break;
        };
        let abs = start + pos;
        if first.is_none() {
            first = Some(abs as u64);
        }
        occurrences = occurrences.saturating_add(1);
        start = abs + needle.len();
    }
    first.map(|offset| QuoteMatch {
        offset,
        occurrences,
    })
}

/// Number of non-whitespace characters in a string (used for short-quote warnings).
pub fn non_whitespace_len(input: &str) -> usize {
    input.chars().filter(|c| !c.is_whitespace()).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfkc_and_whitespace() {
        assert_eq!(normalise_text("ﬁle  \t\n body"), "file body");
        assert_eq!(normalise_text("  a\u{00A0}b  "), "a b");
        assert_eq!(normalise_text("a\u{200B}b\u{00AD}c"), "abc");
        // Case and diacritics are preserved.
        assert_eq!(normalise_text("École"), "École");
    }

    #[test]
    fn find_quote_exact_after_normalisation() {
        let source = "Preamble.\nWhere  personal data relating to a data subject\r\nare collected, the controller shall act.";
        let quote = "Where personal data relating to a data subject are collected, the controller shall act.";
        let m = find_quote(source, quote).unwrap();
        assert_eq!(m.occurrences, 1);
        assert!(m.offset > 0);
        assert!(find_quote(source, "Where personal data are collected").is_none());
        assert!(find_quote(source, "").is_none());
    }

    #[test]
    fn find_quote_ligature_and_soft_hyphen() {
        let source = "The controller's ﬁles are kept for no longer than necessary.";
        let quote = "The controller's files are kept for no longer than necessary.";
        assert_eq!(find_quote(source, quote).unwrap().occurrences, 1);
    }

    #[test]
    fn find_quote_counts_occurrences() {
        let source = "alpha beta alpha beta alpha";
        let m = find_quote(source, "alpha beta").unwrap();
        assert_eq!(m.occurrences, 2);
        assert_eq!(m.offset, 0);
    }
}
