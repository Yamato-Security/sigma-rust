use aho_corasick::{AhoCorasick, AhoCorasickKind};

#[derive(Debug, PartialEq)]
pub enum WildcardToken {
    Star,
    QuestionMark,
    Pattern(Vec<char>),
}

/// Tokenize a string into a list of WildcardTokens
/// This method also takes care of converting escape sequences (backslashes) into the actual characters
/// See: https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#escaping
/// Therefore, it is crucial to use this method on a raw string provided in the Sigma rule
pub(crate) fn tokenize(s: &str, lowercase: bool) -> Vec<WildcardToken> {
    let mut result = vec![];
    let mut buffer: Vec<char> = vec![];

    let mut escape_mode = false;

    for char in s.chars() {
        match char {
            '*' => {
                if escape_mode {
                    buffer.push('*');
                    escape_mode = false;
                    continue;
                }

                if !buffer.is_empty() {
                    result.push(WildcardToken::Pattern(buffer.clone()));
                    buffer.clear();
                }
                if let Some(WildcardToken::Star) = result.last() {
                    // Ignore multiple consecutive stars
                } else {
                    result.push(WildcardToken::Star)
                }
            }
            '?' => {
                if escape_mode {
                    buffer.push('?');
                    escape_mode = false;
                    continue;
                }

                if !buffer.is_empty() {
                    result.push(WildcardToken::Pattern(buffer.clone()));
                    buffer.clear();
                }

                result.push(WildcardToken::QuestionMark)
            }
            '\\' => {
                if !escape_mode {
                    escape_mode = true;
                } else {
                    buffer.push('\\');
                    escape_mode = false;
                }
            }
            _ => {
                if escape_mode {
                    buffer.push('\\');
                    escape_mode = false;
                }
                if lowercase {
                    buffer.extend(char.to_lowercase())
                } else {
                    buffer.push(char)
                }
            }
        }
    }
    if escape_mode {
        buffer.push('\\');
    }
    if !buffer.is_empty() {
        result.push(WildcardToken::Pattern(buffer));
    }

    result
}

fn match_tokens(haystack_iterator: impl Iterator<Item = char>, tokens: &[WildcardToken]) -> bool {
    let mut starmode = false;
    let mut haystack_iterator = haystack_iterator.peekable();

    'outer: for (i, token) in tokens.iter().enumerate() {
        let is_last_token = i == tokens.len() - 1;
        match token {
            WildcardToken::QuestionMark => {
                if haystack_iterator.next().is_none() {
                    return false;
                }
            }
            WildcardToken::Pattern(p) if starmode => {
                starmode = false;
                let mut buffer = Vec::with_capacity(p.len());

                while let Some(haystack_char) = haystack_iterator.next() {
                    if buffer.len() == p.len() {
                        buffer.remove(0);
                    }
                    buffer.push(haystack_char);

                    // Loop till a match is found
                    // If we process the last token, make sure we loop till the end of the haystack
                    if buffer == *p && (!is_last_token || haystack_iterator.peek().is_none()) {
                        continue 'outer;
                    }
                }
                return false;
            }
            WildcardToken::Pattern(p) => {
                for c in p {
                    if let Some(haystack_char) = haystack_iterator.next() {
                        if *c != haystack_char {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
            }
            WildcardToken::Star => {
                if is_last_token {
                    return true;
                }
                starmode = true;
            }
        }
    }

    haystack_iterator.peek().is_none()
}
pub(crate) fn match_tokenized(tokens: &[WildcardToken], haystack: &str, lowercase: bool) -> bool {
    if let Some(result) = match_ascii_literal(tokens, haystack, lowercase) {
        return result;
    }
    if lowercase {
        match_tokens(haystack.chars().flat_map(|c| c.to_lowercase()), tokens)
    } else {
        match_tokens(haystack.chars(), tokens)
    }
}

/// A list of `*literal*` patterns with ASCII literals, searched in one pass. A list of
/// `contains` values or keywords is otherwise tried one pattern at a time.
#[derive(Debug)]
pub(crate) struct LiteralSet {
    automaton: AhoCorasick,
    /// The number of token lists the set was built from.
    pub(crate) len: usize,
}

impl LiteralSet {
    /// `None` unless every token list is `*literal*` with an ASCII literal. With
    /// `lowercase`, the literals must already be lowercase, as `tokenize` makes them.
    pub(crate) fn new<'a>(
        token_lists: impl IntoIterator<Item = &'a [WildcardToken]>,
        lowercase: bool,
    ) -> Option<Self> {
        let mut literals = vec![];
        for tokens in token_lists {
            match tokens {
                [
                    WildcardToken::Star,
                    WildcardToken::Pattern(p),
                    WildcardToken::Star,
                ] if p.iter().all(char::is_ascii) => literals.push(p.iter().collect::<String>()),
                _ => return None,
            }
        }
        if literals.len() < 2 {
            return None;
        }
        // Thousands of rules can be resident at once. Avoid a dense DFA per small list.
        let automaton = AhoCorasick::builder()
            .kind(Some(AhoCorasickKind::ContiguousNFA))
            .ascii_case_insensitive(lowercase)
            .build(&literals)
            .ok()?;
        Some(Self {
            automaton,
            len: literals.len(),
        })
    }

    /// Whether the haystack contains any literal. `None` for a non-ASCII haystack, whose
    /// lowercase form can differ in length and must go through the general matcher.
    pub(crate) fn is_match(&self, haystack: &str) -> Option<bool> {
        haystack
            .is_ascii()
            .then(|| self.automaton.is_match(haystack))
    }
}

/// Matches the token shapes that plain values, `startswith`, `endswith`, `contains` and
/// keywords produce (one literal with an optional leading and trailing `*`) when the compared
/// bytes are ASCII. This gives the same result as [`match_tokens`], whose sliding
/// window costs O(haystack x literal) for every comparison. `None` means the general matcher
/// must decide.
fn match_ascii_literal(tokens: &[WildcardToken], haystack: &str, lowercase: bool) -> Option<bool> {
    use WildcardToken::{Pattern, Star};
    let (leading, literal, trailing) = match tokens {
        [] => return Some(haystack.is_empty()),
        [Star] => return Some(true),
        [Pattern(p)] => (false, p, false),
        [Pattern(p), Star] => (false, p, true),
        [Star, Pattern(p)] => (true, p, false),
        [Star, Pattern(p), Star] => (true, p, true),
        _ => return None,
    };
    let haystack = haystack.as_bytes();
    // Exact and prefix comparisons only read the first literal.len() bytes. Slice bytes
    // so a boundary inside a UTF-8 character safely falls back to the Unicode matcher.
    let compared = if leading {
        haystack
    } else {
        haystack.get(..literal.len())?
    };
    if !compared.is_ascii() || !literal.iter().all(char::is_ascii) {
        return None;
    }
    // With `lowercase`, the literal was already lowercased when it was tokenized.
    let equal_at = |start: usize| {
        haystack[start..start + literal.len()]
            .iter()
            .zip(literal)
            .all(|(&h, &c)| {
                let h = if lowercase { h.to_ascii_lowercase() } else { h };
                h == c as u8
            })
    };
    let Some(last_start) = haystack.len().checked_sub(literal.len()) else {
        return Some(false);
    };
    Some(match (leading, trailing) {
        (false, false) => last_start == 0 && equal_at(0),
        (false, true) => equal_at(0),
        (true, false) => equal_at(last_start),
        (true, true) => (0..=last_start).any(equal_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ascii_literal_fast_path_agrees_with_general_matcher() {
        let literals = ["", "a", "ab", "aab", "abab", "AbC", "a\\*b", "x?y", "ü"];
        let haystacks = [
            "", "a", "A", "ab", "aab", "aaab", "abab", "ababab", "xabcx", "ABC", "aBc", "a*b",
            "xayb", "über", "aaaa", "b",
        ];
        for literal in literals {
            for shape in ["{}", "{}*", "*{}", "*{}*", "*"] {
                let pattern = shape.replace("{}", literal);
                for lowercase in [false, true] {
                    let tokens = tokenize(&pattern, lowercase);
                    for haystack in haystacks {
                        let general = if lowercase {
                            match_tokens(haystack.chars().flat_map(|c| c.to_lowercase()), &tokens)
                        } else {
                            match_tokens(haystack.chars(), &tokens)
                        };
                        assert_eq!(
                            match_tokenized(&tokens, haystack, lowercase),
                            general,
                            "pattern {pattern:?}, haystack {haystack:?}, lowercase {lowercase}"
                        );
                        if let Some(fast) = match_ascii_literal(&tokens, haystack, lowercase) {
                            assert_eq!(fast, general, "{pattern:?} {haystack:?} {lowercase}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_exact_and_prefix_only_check_the_compared_bytes() {
        // A non-ASCII byte beyond the prefix must not force a scan of the rest of the field.
        let text = format!("GET {}日", "x".repeat(65_536));
        for (pattern, expected) in [("get *", true), ("get ", false), ("put *", false)] {
            let tokens = tokenize(pattern, true);
            assert_eq!(match_ascii_literal(&tokens, &text, true), Some(expected));
        }

        // The byte boundary can land inside a character. The Kelvin sign lowercases to ASCII k.
        for (pattern, text) in [("k", "K"), ("ak*", "aKabc"), ("*k", "abcK"), ("*k*", "aKb")]
        {
            let tokens = tokenize(pattern, true);
            assert_eq!(match_ascii_literal(&tokens, text, true), None);
            assert!(match_tokenized(&tokens, text, true));
            assert!(!match_tokenized(&tokens, text, false));
        }
    }

    #[test]
    fn test_literal_set_uses_a_compact_automaton() {
        let patterns = [tokenize("*alpha*", true), tokenize("*beta*", true)];
        let set = LiteralSet::new(patterns.iter().map(Vec::as_slice), true).unwrap();
        assert!(matches!(
            set.automaton.kind(),
            AhoCorasickKind::ContiguousNFA
        ));
    }

    #[test]
    fn test_literal_set_agrees_with_matching_each_pattern() {
        let haystacks = [
            "",
            "select",
            "SELECT * FROM",
            "xUnIoNx",
            "union",
            "un ion",
            "über union",
            "ÜBER",
            "a%27b",
            "%27",
            "aaab",
        ];
        let lists: [&[&str]; 4] = [
            &["*select*", "*union*", "*%27*"],
            &["*aab*", "*ab*"],
            &["*über*", "*union*"],
            &["*union*", "union*"],
        ];
        for list in lists {
            for lowercase in [false, true] {
                let tokens: Vec<_> = list.iter().map(|p| tokenize(p, lowercase)).collect();
                let set = LiteralSet::new(tokens.iter().map(Vec::as_slice), lowercase);
                let ascii_contains_only = list
                    .iter()
                    .all(|p| p.is_ascii() && p.starts_with('*') && p.ends_with('*') && p.len() > 2);
                assert_eq!(set.is_some(), ascii_contains_only, "{list:?}");
                for haystack in haystacks {
                    let each = tokens
                        .iter()
                        .any(|t| match_tokenized(t, haystack, lowercase));
                    match set.as_ref().and_then(|s| s.is_match(haystack)) {
                        Some(found) => assert_eq!(found, each, "{list:?} {haystack:?} {lowercase}"),
                        None => assert!(set.is_none() || !haystack.is_ascii()),
                    }
                }
            }
        }
        // A single literal gains nothing from a set.
        assert!(LiteralSet::new([tokenize("*a*", true).as_slice()], true).is_none());
    }

    pub(crate) fn wildcard_match(pattern: &str, haystack: &str) -> bool {
        let tokens = tokenize(pattern, false);
        match_tokenized(&tokens, haystack, false)
    }

    #[test]
    fn test_tokenize() {
        assert_eq!(tokenize("", false), vec![]);
        assert_eq!(
            tokenize("a*b", false),
            vec![
                WildcardToken::Pattern(vec!['a']),
                WildcardToken::Star,
                WildcardToken::Pattern(vec!['b']),
            ]
        );
        assert_eq!(
            tokenize("A*B", false),
            vec![
                WildcardToken::Pattern(vec!['A']),
                WildcardToken::Star,
                WildcardToken::Pattern(vec!['B']),
            ]
        );
        assert_eq!(
            tokenize("A*B", true),
            vec![
                WildcardToken::Pattern(vec!['a']),
                WildcardToken::Star,
                WildcardToken::Pattern(vec!['b']),
            ]
        );
        assert_eq!(
            tokenize("a?b", false),
            vec![
                WildcardToken::Pattern(vec!['a']),
                WildcardToken::QuestionMark,
                WildcardToken::Pattern(vec!['b']),
            ]
        );
        assert_eq!(
            tokenize("a\\*b", false),
            vec![WildcardToken::Pattern(vec!['a', '*', 'b'])]
        );
        assert_eq!(
            tokenize("a\\?b", false),
            vec![WildcardToken::Pattern(vec!['a', '?', 'b']),]
        );
        assert_eq!(
            tokenize("a\\b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', 'b']),]
        );

        //https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md#escaping
        assert_eq!(
            tokenize(r"a\b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', 'b']),]
        );
        assert_eq!(
            tokenize(r"a\\b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', 'b']),]
        );
        assert_eq!(
            tokenize(r"a\\\b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', '\\', 'b']),]
        );
        assert_eq!(
            tokenize(r"a\\\*b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', '*', 'b']),]
        );
        assert_eq!(
            tokenize(r"a\\\\b", false),
            vec![WildcardToken::Pattern(vec!['a', '\\', '\\', 'b']),]
        );

        assert_eq!(
            tokenize(r"hello***?world", false),
            vec![
                WildcardToken::Pattern("hello".chars().collect()),
                WildcardToken::Star,
                WildcardToken::QuestionMark,
                WildcardToken::Pattern("world".chars().collect()),
            ]
        );
    }

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match("ab", "ab"));
        assert!(!wildcard_match("ab", "ac"));
        assert!(!wildcard_match("ab", "abc"));
        assert!(!wildcard_match("abc", "ab"));
        assert!(wildcard_match("a\\*b", "a*b"));
        assert!(wildcard_match("a?c", "abc"));
        assert!(wildcard_match("a?c", "a🔥c"));
        assert!(!wildcard_match("a?c", "a🔥🔥c"));
        assert!(!wildcard_match("a??c", "abc"));
        assert!(!wildcard_match("a?c?", "abc"));
        assert!(wildcard_match("ab?", "abc"));
        assert!(!wildcard_match("ab?", "abcd"));
        assert!(wildcard_match("a*", "a"));
        assert!(wildcard_match("a*", "acb"));
        assert!(wildcard_match("a*b", "ab"));
        assert!(!wildcard_match("a*?b", "ab"));
        assert!(wildcard_match("a*?b", "acb"));
        assert!(wildcard_match("a*b", "ads🔥🔥fggb"));
        assert!(wildcard_match("foo*bar", "foobar"));
        assert!(wildcard_match("foo*bar", "foobarbar"));
        assert!(wildcard_match("foo*bar*fizz", "foobarbarfizzfizz"));
        assert!(!wildcard_match("foo*bar*fizz", "foobarbarfizznope"));
        assert!(wildcard_match(r"hello\*??world", "hello*myworld"));
        assert!(wildcard_match(
            r"C:\\*\\*.exe",
            r"C:\Windows\System32\calc.exe"
        ));
        assert!(!wildcard_match(r"C:\\*\\*.exe", r"C:\test.exe"));
    }

    // Additional tests inspired by
    // https://github.com/cassaundra/wildflower/blob/main/tests/tests.rs

    #[test]
    fn test_simple_match() {
        assert!(wildcard_match("", ""));
        assert!(wildcard_match("a", "a"));
        assert!(wildcard_match("🔥", "🔥"));
        assert!(wildcard_match("abc", "abc"));

        assert!(!wildcard_match("a", ""));
        assert!(!wildcard_match("", "a"));
        assert!(!wildcard_match("abc", "xyz"));
        assert!(!wildcard_match("abc", "a"));
        assert!(!wildcard_match("abc", "ab"));
        assert!(!wildcard_match("abc", "abx"));
    }

    #[test]
    fn test_question_mark() {
        assert!(wildcard_match("?", "x"));
        assert!(wildcard_match("??", "xz"));
        assert!(wildcard_match("??", "🔥🔥"));
        assert!(wildcard_match("a?", "ab"));
        assert!(wildcard_match("hel???", "hello🔥"));
        assert!(wildcard_match("a?aa", "abaa"));
        assert!(wildcard_match("?a?a?", "baaax"));

        assert!(!wildcard_match("?", ""));
        assert!(!wildcard_match("?", "ab"));
        assert!(!wildcard_match("??", "a"));
        assert!(!wildcard_match("??", "🔥"));
        assert!(!wildcard_match("x?", "yx"));
        assert!(!wildcard_match("z?", "z"));
        assert!(!wildcard_match("abc???", "abcxy"));
        assert!(!wildcard_match("a?aa", "aaa"));
        assert!(!wildcard_match("?a?a?", "abcde"));
    }

    #[test]
    fn test_single_star() {
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("*", "♡"));
        assert!(wildcard_match("*", "a"));
        assert!(wildcard_match("*", "abcdef"));
    }

    #[test]
    fn test_multiple_stars() {
        assert!(wildcard_match("***", ""));
        assert!(wildcard_match("***", "a"));
        assert!(wildcard_match("***", "abcdef"));
    }

    #[test]
    fn test_leading_star() {
        assert!(wildcard_match("*a", "a"));
        assert!(wildcard_match("*fast", "breakfast"));

        assert!(!wildcard_match("*a", "ab"));
        assert!(!wildcard_match("*fast", "break"));
    }

    #[test]
    fn test_trailing_star() {
        assert!(wildcard_match("a*", "a"));
        assert!(wildcard_match("break*", "breakfast"));
        assert!(wildcard_match("break\\**", "break*fast"));

        assert!(!wildcard_match("a*", "ba"));
        assert!(!wildcard_match("break*", "fast"));
        assert!(!wildcard_match("break\\**", "breakfast"));
    }

    #[test]
    fn test_inner_star() {
        assert!(wildcard_match("a*b", "ab"));
        assert!(wildcard_match("a*b", "aXb"));
        assert!(wildcard_match("a*b", "aXYZb"));

        assert!(!wildcard_match("a*b", "aX"));
        assert!(!wildcard_match("a*b", "Xb"));
    }

    #[test]
    fn test_mixed_stars() {
        assert!(wildcard_match("*a*b", "ab"));
        assert!(wildcard_match("*a*b", "Xab"));
        assert!(wildcard_match("*a*b", "aXb"));
        assert!(wildcard_match("*a*b", "XaYb"));

        assert!(!wildcard_match("*a*b", "a"));
        assert!(!wildcard_match("*a*b", "b"));

        assert!(wildcard_match("a*b*", "ab"));
        assert!(wildcard_match("a*b*", "abX"));
        assert!(wildcard_match("a*b*", "aXb"));
        assert!(wildcard_match("a*b*", "aXbY"));

        assert!(!wildcard_match("a*b*", "a"));
        assert!(!wildcard_match("a*b*", "b"));

        assert!(wildcard_match("*a*b*", "ab"));
        assert!(wildcard_match("*a*b*", "Xab"));
        assert!(wildcard_match("*a*b*", "aXb"));
        assert!(wildcard_match("*a*b*", "XaYb"));
        assert!(wildcard_match("*a*b*", "abX"));
        assert!(wildcard_match("*a*b*", "XabY"));
        assert!(wildcard_match("*a*b*", "XaYbZ"));

        assert!(!wildcard_match("*a*b*", "a"));
        assert!(!wildcard_match("*a*b*", "b"));

        assert!(wildcard_match("a*X*b", "aXb"));
        assert!(wildcard_match("a*X*b", "aYXb"));
        assert!(wildcard_match("a*X*b", "aXYb"));
        assert!(wildcard_match("a*X*b", "aYXYb"));

        assert!(!wildcard_match("a*X*b", "ab"));
        assert!(!wildcard_match("a*X*b", "aX"));
        assert!(!wildcard_match("a*X*b", "Yb"));
        assert!(!wildcard_match("a*X*b", "aYb"));
        assert!(!wildcard_match("a*X*b", "aZYZb"));
    }

    #[test]
    fn test_mixed_wildcards() {
        assert!(wildcard_match("?*", "h"));
        assert!(wildcard_match("?*", "hi!"));
        assert!(wildcard_match("h?ll*!", "hello world!"));
        assert!(wildcard_match("h?ll*!", "hollow!"));
        assert!(wildcard_match("h?ll*!", "hell!"));
        assert!(wildcard_match("??*", "ab"));
        assert!(wildcard_match("??*", "abc"));
        assert!(wildcard_match("??*", "abcd"));

        assert!(!wildcard_match("?*", ""));
        assert!(!wildcard_match("h?ll*!", "hllo world!"));
        assert!(!wildcard_match("h?ll*!", "hell"));
        assert!(!wildcard_match("??*", "a"));
    }

    #[test]
    fn test_escapes() {
        assert!(wildcard_match(r"\\", r"\"));
        assert!(wildcard_match(r"\\\\", r"\\"));
        assert!(wildcard_match(r"\?", r"?"));
        assert!(wildcard_match(r"\*", r"*"));
        assert!(wildcard_match(r"a\bc", r"a\bc"));
        assert!(wildcard_match(r"\?\*\a", "?*\\a"));
        assert!(wildcard_match(r"h?\?", "hi?"));
        assert!(wildcard_match(r"\??????", "? okay"));
        assert!(wildcard_match(r"\**", "*.*"));
    }

    #[test]
    fn test_whitespace() {
        assert!(wildcard_match("\n", "\n"));
        assert!(wildcard_match("?", "\n"));
        assert!(wildcard_match("\t*\n", "\t\t\n"));
        assert!(!wildcard_match(" ", "\n"));
        assert!(!wildcard_match(" ", "\t"));
    }

    #[test]
    fn test_extra() {
        assert!(!wildcard_match("??*?!?", "hello!"));
        assert!(!wildcard_match("hel*???!?**+", "hello!"));
        assert!(!wildcard_match("?*??ll*??*w\n", "hello!"));
        assert!(!wildcard_match("??*``*", r"``\ȣ?"));
    }
}
