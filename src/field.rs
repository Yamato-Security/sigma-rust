mod modifier;
mod transformation;
mod value;

pub use modifier::*;
pub use value::*;

use crate::basevalue::BaseValue;
use crate::error::ParserError;
use crate::error::ParserError::{IPParsing, InvalidYAML};
use crate::event::{Event, EventValue};
use crate::field::ValueTransformer::{Base64, Base64offset, Windash};
use crate::field::transformation::{encode_base64, encode_base64_offset, windash_variations};
use crate::wildcard::{LiteralSet, WildcardToken, tokenize};
use cidr::IpCidr;
use regex::RegexBuilder;
use std::borrow::Cow;
use std::str::FromStr;
use yaml_serde::Value;

// https://sigmahq.io/docs/basics/modifiers.html
#[derive(Debug)]
pub struct Field {
    pub name: String,
    pub values: Vec<FieldValue>,
    pub(crate) modifier: Modifier,
    /// The `contains` values as one literal set, when they allow it.
    literals: Option<LiteralSet>,
}

impl FromStr for Field {
    type Err = ParserError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let result = Self {
            name: s.split("|").next().unwrap_or("").to_string(),
            values: vec![],
            modifier: Modifier::from_str(s)?,
            literals: None,
        };

        Ok(result)
    }
}

impl Field {
    pub(crate) fn new<S: AsRef<str>>(
        name_with_modifiers: S,
        values: Vec<FieldValue>,
    ) -> Result<Field, ParserError> {
        match Self::from_str(name_with_modifiers.as_ref()) {
            Ok(mut field) => {
                field.values = values;
                match field.bootstrap() {
                    Ok(_) => Ok(field),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn from_yaml<S: AsRef<str>>(name: S, value: Value) -> Result<Field, ParserError> {
        let field_values = match value {
            Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Null => {
                vec![FieldValue::try_from(value)?]
            }
            Value::Sequence(seq) => {
                let mut result = Vec::with_capacity(seq.len());
                for item in seq {
                    result.push(FieldValue::try_from(item)?);
                }
                result
            }
            _ => return Err(InvalidYAML(format!("{:?}", value))),
        };
        Self::new(name, field_values)
    }

    fn bootstrap(&mut self) -> Result<(), ParserError> {
        if self.values.is_empty() {
            return Err(ParserError::EmptyValues(self.name.to_string()));
        }

        if self.modifier.exists.is_some() {
            if self.values.len() != 1 {
                return Err(ParserError::InvalidValueForExists());
            }
            if let FieldValue::Base(BaseValue::Boolean(b)) = self.values[0] {
                self.modifier.exists = Some(b);
            } else {
                return Err(ParserError::InvalidValueForExists());
            }
        }

        if let Some(value_transformer) = self.modifier.value_transformer.as_ref() {
            let mut transformed_values: Vec<FieldValue> = Vec::with_capacity(self.values.len());

            for val in &self.values {
                let s = val.as_string()?;
                match value_transformer {
                    Base64(utf16) => {
                        transformed_values.push(FieldValue::from(encode_base64(s.as_str(), utf16)))
                    }
                    Base64offset(utf16) => transformed_values.extend(
                        encode_base64_offset(s.as_str(), utf16)
                            .into_iter()
                            .map(FieldValue::from),
                    ),
                    Windash => transformed_values.extend(
                        windash_variations(s.as_str())
                            .into_iter()
                            .map(FieldValue::from),
                    ),
                }
            }

            self.values = transformed_values;
        }

        let mut order_modifier_provided = false;
        for v in self.values.iter_mut() {
            match self.modifier.match_modifier {
                Some(
                    MatchModifier::StartsWith | MatchModifier::EndsWith | MatchModifier::Contains,
                ) => {
                    if !matches!(v, FieldValue::Base(BaseValue::String(_))) {
                        return Err(ParserError::InvalidValueForStringModifier(
                            self.name.to_string(),
                        ));
                    }
                }
                Some(MatchModifier::Cidr) => match IpCidr::from_str(v.as_string()?.as_str()) {
                    Ok(ip) => *v = FieldValue::Cidr(ip),
                    Err(err) => return Err(IPParsing(v.as_string()?, err.to_string())),
                },
                Some(MatchModifier::Re) => match RegexBuilder::new(v.as_string()?.as_str())
                    .case_insensitive(self.modifier.regex_case_insensitive)
                    .multi_line(self.modifier.regex_multi_line)
                    .dot_matches_new_line(self.modifier.regex_dot_matches_new_line)
                    .build()
                {
                    Ok(re) => *v = FieldValue::Regex(re),
                    Err(err) => return Err(ParserError::RegexParsing(err)),
                },
                Some(
                    MatchModifier::Lt | MatchModifier::Lte | MatchModifier::Gt | MatchModifier::Gte,
                ) => order_modifier_provided = true,
                None => {}
            }
        }

        if !self.modifier.fieldref && !order_modifier_provided {
            for v in self.values.iter_mut() {
                if let FieldValue::Base(BaseValue::String(s)) = v {
                    let mut tokens = tokenize(s, !self.modifier.cased);
                    match self.modifier.match_modifier {
                        Some(MatchModifier::StartsWith) => {
                            tokens.push(WildcardToken::Star);
                        }
                        Some(MatchModifier::EndsWith) => {
                            tokens.insert(0, WildcardToken::Star);
                        }
                        Some(MatchModifier::Contains) => {
                            tokens.insert(0, WildcardToken::Star);
                            tokens.push(WildcardToken::Star);
                        }
                        _ => {}
                    }

                    *v = FieldValue::WildcardPattern(tokens);
                }
            }
            // The automaton answers "any". With `all`, every pattern must be checked.
            if !self.modifier.match_all
                && self.values.len() >= 2
                && matches!(self.modifier.match_modifier, Some(MatchModifier::Contains))
            {
                self.literals = self
                    .values
                    .iter()
                    .map(|v| match v {
                        FieldValue::WildcardPattern(tokens) => Some(tokens.as_slice()),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()
                    .and_then(|lists| LiteralSet::new(lists, !self.modifier.cased));
            }
        }

        Ok(())
    }

    pub(crate) fn evaluate(&self, event: &Event) -> bool {
        // `neq` (Sigma specification v2.1.0) negates the whole comparison, i.e. the field matches
        // when the comparison does NOT hold. So the plain comparison is evaluated first and the
        // result is inverted: with a list of values the field must differ from ALL of them (the
        // negation of the OR), and with `all` it must fail at least one of them (the negation of
        // the AND).
        self.evaluate_comparison(event) ^ self.modifier.neq
    }

    /// Evaluates the comparison of this field before the `neq` negation is applied.
    fn evaluate_comparison(&self, event: &Event) -> bool {
        let Some(event_value) = event.get(&self.name) else {
            // A missing field only satisfies `exists: false`. Under `neq` it counts as different
            // from every value, so the negation in `evaluate` turns this into a match.
            return matches!(self.modifier.exists, Some(false));
        };

        if matches!(self.modifier.exists, Some(true)) {
            return true;
        };

        // Tests can change modifiers or append values after the set was built.
        if let (Some(literals), EventValue::Value(value)) = (&self.literals, event_value) {
            if !self.modifier.match_all
                && !self.modifier.fieldref
                && literals.len == self.values.len()
            {
                let text = match value {
                    BaseValue::String(s) => Cow::Borrowed(s.as_str()),
                    _ => Cow::Owned(value.value_to_string()),
                };
                if let Some(fired) = literals.is_match(&text) {
                    return fired;
                }
            }
        }

        for val in self.values.iter() {
            let fired = if self.modifier.fieldref {
                let event_fieldref_value = if let FieldValue::Base(BaseValue::String(s)) = val {
                    event.get(s)
                } else if let FieldValue::Base(b) = val {
                    event.get(b.value_to_string().as_str())
                } else {
                    // Should never happen as we do not compile values if fieldref modifier is given
                    continue;
                };

                // A missing (or non-scalar) referenced field cannot equal anything, so this
                // comparison simply does not fire. It must not short-circuit the whole
                // evaluation: with a list of references the remaining ones are still tried
                // (OR), and with `all` the usual handling below fails the field. Otherwise the
                // result would depend on the order of the list, which `neq` would then invert.
                match event_fieldref_value {
                    Some(EventValue::Value(v)) => {
                        event_value.matches(&FieldValue::Base(v.clone()), &self.modifier)
                    }
                    _ => false,
                }
            } else {
                event_value.matches(val, &self.modifier)
            };

            if fired && !self.modifier.match_all {
                return true;
            } else if !fired && self.modifier.match_all {
                return false;
            }
        }
        // After the loop, there are two options:
        // 1. match_all = false: no condition fired  => return false
        // 2. match_all = true: all conditions fired => return true
        self.modifier.match_all || self.values.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_name_only() {
        let field = Field::from_str("a").unwrap();
        assert_eq!(field.name, "a");
        assert!(field.modifier.match_modifier.is_none());
        assert!(field.modifier.value_transformer.is_none());
        assert!(!field.modifier.match_all);
    }

    #[test]
    fn test_parse_contains_modifier() {
        let field = Field::from_str("hello|contains").unwrap();
        assert_eq!(field.name, "hello");
        assert_eq!(
            field.modifier.match_modifier.unwrap(),
            MatchModifier::Contains
        );
        assert!(field.modifier.value_transformer.is_none());
        assert!(!field.modifier.match_all);
    }

    #[test]
    fn test_parse_value_transformer_modifier() {
        let field = Field::from_str("hello|windash|contains").unwrap();
        assert_eq!(field.name, "hello");
        assert_eq!(field.modifier.match_modifier, Some(MatchModifier::Contains));
        assert_eq!(field.modifier.value_transformer, Some(Windash));
    }

    #[test]
    fn test_parse_base64_modifier() {
        let field = Field::from_str("hello|base64|endswith").unwrap();
        assert_eq!(field.name, "hello");
        assert_eq!(field.modifier.match_modifier, Some(MatchModifier::EndsWith));
        assert_eq!(field.modifier.value_transformer, Some(Base64(None)));
    }

    #[test]
    fn test_parse_utf16_modifier() {
        let field = Field::from_str("hello|base64offset|utf16le|endswith").unwrap();
        assert_eq!(field.name, "hello");
        assert_eq!(field.modifier.match_modifier, Some(MatchModifier::EndsWith));
        assert_eq!(
            field.modifier.value_transformer,
            Some(Base64offset(Some(Utf16Modifier::Utf16le)))
        );
    }

    #[test]
    fn test_parse_error() {
        let field = Field::new("hello|utf16le", vec![]).unwrap_err();
        assert!(matches!(field, ParserError::Utf16WithoutBase64));
    }

    #[test]
    fn test_evaluate_equals() {
        let field = Field::new(
            "test",
            vec![
                FieldValue::from("zsh"),
                FieldValue::from("BASH"),
                FieldValue::from("pwsh"),
            ],
        )
        .unwrap();
        let event_no_match = Event::from([("test", "zsh shutdown")]);
        assert!(!field.evaluate(&event_no_match));
        let matching_event = Event::from([("test", "bash")]);
        assert!(field.evaluate(&matching_event));
    }

    #[test]
    fn test_evaluate_equals_cased() {
        let field = Field::new("test|cased", vec![FieldValue::from("bash")]).unwrap();
        let event_no_match = Event::from([("test", "BASH")]);
        assert!(!field.evaluate(&event_no_match));
        let matching_event = Event::from([("test", "bash")]);
        assert!(field.evaluate(&matching_event));
    }

    #[test]
    fn test_evaluate_startswith() {
        let mut field = Field::new(
            "test|startswith",
            vec![
                FieldValue::from("zsh"),
                FieldValue::from("bash"),
                FieldValue::from("pwsh"),
            ],
        )
        .unwrap();
        let event = Event::from([("test", "zsh shutdown")]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_startswith_cased() {
        let field = Field::new("test|startswith|cased", vec![FieldValue::from("zsh")]).unwrap();
        let event = Event::from([("test", "ZSH shutdown")]);
        assert!(!field.evaluate(&event));

        let event = Event::from([("test", "zsh shutdown")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_endswith() {
        let field = Field::new(
            "test|endswith",
            vec![FieldValue::from("h"), FieldValue::from("sh")],
        )
        .unwrap();
        let event = Event::from([("test", "zsh")]);
        assert!(field.evaluate(&event));

        let field = Field::new(
            "test|endswith|all",
            vec![FieldValue::from("h"), FieldValue::from("sh")],
        )
        .unwrap();
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_endswith_cased() {
        let field = Field::new("test|endswith|cased", vec![FieldValue::from("down")]).unwrap();
        let event = Event::from([("test", "ZSH shutdOwn")]);
        assert!(!field.evaluate(&event));

        let event = Event::from([("test", "zsh shutdown")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_contains() {
        let field = Field::new(
            "test|contains",
            vec![FieldValue::from("zsh"), FieldValue::from("python2")],
        )
        .unwrap();
        let event = Event::from([("test", "zsh python3 -c os.remove('/')")]);
        assert!(field.evaluate(&event));

        let field = Field::new(
            "test|contains|all",
            vec![FieldValue::from("zsh"), FieldValue::from("python2")],
        )
        .unwrap();
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_contains_cased() {
        let field = Field::new("test|contains|cased", vec![FieldValue::from("shut")]).unwrap();
        let event = Event::from([("test", "ZSH SHUTDOWN")]);
        assert!(!field.evaluate(&event));

        let event = Event::from([("test", "zsh shutdown")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_lt() {
        let mut field =
            Field::new("test|lt", vec![FieldValue::from(10), FieldValue::from(15)]).unwrap();
        let event = Event::from([("test", 10)]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_lt_string() {
        let field = Field::new("test|lt", vec![FieldValue::from("b")]).unwrap();
        let event = Event::from([("test", "a")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_gte_null() {
        let field = Field::new("test|gte", vec![FieldValue::from(None)]).unwrap();
        let event = Event::from([("test", None)]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_lte() {
        let mut field =
            Field::new("test|lte", vec![FieldValue::from(15), FieldValue::from(20)]).unwrap();
        let event = Event::from([("test", 15)]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_gt() {
        let mut field = Field::new("test|gt", vec![FieldValue::from(10.1)]).unwrap();
        let event = Event::from([("test", 10.2)]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_gte() {
        let mut field =
            Field::new("test|gte", vec![FieldValue::from(15), FieldValue::from(10)]).unwrap();
        let event = Event::from([("test", 15)]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(field.evaluate(&event));

        field.modifier.match_all = false;

        // We enforce strict type checking, so 15.0 will fail to compare against the int values
        let event = Event::from([("test", 14.0)]);
        assert!(!field.evaluate(&event));

        // If we add a float it will work though
        field.values.push(FieldValue::from(12.34));
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_contains_all_does_not_build_an_unused_literal_set() {
        let field = Field::new(
            "test|contains|all",
            vec![FieldValue::from("alpha"), FieldValue::from("beta")],
        )
        .unwrap();
        assert!(field.literals.is_none());
        assert!(!field.evaluate(&Event::from([("test", "alpha")])));
        assert!(field.evaluate(&Event::from([("test", "Beta and Alpha")])));
    }

    #[test]
    fn test_evaluate_contains_list_uses_one_pass_consistently() {
        let values = || {
            vec![
                FieldValue::from("select"),
                FieldValue::from("union"),
                FieldValue::from("%27"),
            ]
        };
        let mut field = Field::new("test|contains", values()).unwrap();
        assert!(field.literals.is_some());
        for (value, expected) in [
            ("x UNION y", true),
            ("a%27b", true),
            ("nothing here", false),
            ("ÜBER UNION", true),
            ("ÜBER", false),
        ] {
            assert_eq!(
                field.evaluate(&Event::from([("test", value)])),
                expected,
                "{value}"
            );
        }
        assert!(!field.evaluate(&Event::from([("other", "union")])));

        // `all` needs every value, so the set must not decide.
        field.modifier.match_all = true;
        assert!(!field.evaluate(&Event::from([("test", "union")])));
        assert!(field.evaluate(&Event::from([("test", "select union %27")])));

        let cased = Field::new("test|contains|cased", values()).unwrap();
        assert!(cased.literals.is_some());
        assert!(!cased.evaluate(&Event::from([("test", "UNION")])));
        assert!(cased.evaluate(&Event::from([("test", "xunionx")])));

        let neq = Field::new("test|contains|neq", values()).unwrap();
        assert!(!neq.evaluate(&Event::from([("test", "UNION")])));
        assert!(neq.evaluate(&Event::from([("test", "safe")])));
    }

    #[test]
    fn test_evaluate_regex() {
        let mut field = Field::new(
            "test|re",
            vec![
                FieldValue::from(r"hello (.*)d"),
                FieldValue::from(r"goodbye (.*)"),
            ],
        )
        .unwrap();

        for val in &field.values {
            assert!(matches!(val, FieldValue::Regex(_)));
        }

        let event = Event::from([("test", "hello world")]);
        assert!(field.evaluate(&event));

        field.modifier.match_all = true;
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_invalid_regex() {
        for field in [
            "test|re",
            "test|re|i",
            "test|re|m",
            "test|re|s",
            "test|re|i|m|s",
        ] {
            let err = Field::new(field, vec![FieldValue::from(r"[")]).unwrap_err();
            assert!(matches!(err, ParserError::RegexParsing(_)));
        }
    }

    #[test]
    fn test_regex_submodifiers_require_string_values() {
        for value in [
            FieldValue::from(42),
            FieldValue::from(true),
            FieldValue::from(None),
        ] {
            let err = Field::new("test|re|i|m|s", vec![value]).unwrap_err();
            assert!(matches!(err, ParserError::NotAString(_)));
        }
    }

    #[test]
    fn test_cidr() {
        let cidrs = ["10.0.0.0/16", "10.0.0.0/24"];
        let mut field = Field::new(
            "test|cidr",
            cidrs.into_iter().map(FieldValue::from).collect(),
        )
        .unwrap();

        let event = Event::from([("test", "10.0.1.1")]);
        assert!(field.evaluate(&event));
        field.modifier.match_all = true;

        assert!(!field.evaluate(&event));

        let event = Event::from([("test", "10.1.2.3")]);
        field.modifier.match_all = false;
        assert!(!field.evaluate(&event));
    }

    #[test]
    fn test_cidr_invalid_ip() {
        let err = Field::new("test|cidr", vec![FieldValue::from("1.2.3.4.5.6/16")]).unwrap_err();
        assert!(matches!(err, IPParsing(_, _)));
    }

    #[test]
    fn test_base64_utf16le() {
        let patterns = ["Add-MpPreference ", "Set-MpPreference "];
        let field = Field::new(
            "test|base64|utf16le|contains",
            patterns
                .iter()
                .map(|x| FieldValue::from(x.to_string()))
                .collect(),
        )
        .unwrap();

        let event = Event::from([(
            "test",
            "jkdfgnhjkQQBkAGQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgAioskdfgjk",
        )]);
        assert!(field.evaluate(&event));

        let event = Event::from([(
            "test",
            "23234345UwBlAHQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA3535446d",
        )]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_base64offset_utf16le() {
        let patterns = [
            "Add-MpPreference ",
            "Set-MpPreference ",
            "add-mppreference ",
            "set-mppreference ",
        ];
        let field = Field::new(
            "test|base64offset|utf16le|contains",
            patterns.into_iter().map(FieldValue::from).collect(),
        )
        .unwrap();

        let expected = [
            "QQBkAGQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA",
            "EAZABkAC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA",
            "BAGQAZAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA",
            "UwBlAHQALQBNAHAAUAByAGUAZgBlAHIAZQBuAGMAZQAgA",
            "MAZQB0AC0ATQBwAFAAcgBlAGYAZQByAGUAbgBjAGUAIA",
            "TAGUAdAAtAE0AcABQAHIAZQBmAGUAcgBlAG4AYwBlACAA",
            "YQBkAGQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA",
            "EAZABkAC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA",
            "hAGQAZAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA",
            "cwBlAHQALQBtAHAAcAByAGUAZgBlAHIAZQBuAGMAZQAgA",
            "MAZQB0AC0AbQBwAHAAcgBlAGYAZQByAGUAbgBjAGUAIA",
            "zAGUAdAAtAG0AcABwAHIAZQBmAGUAcgBlAG4AYwBlACAA",
        ];

        for pattern in expected.into_iter() {
            let mut scrambled_pattern = pattern.to_string().clone();
            scrambled_pattern.insert_str(0, "klsenf");
            scrambled_pattern.insert_str(scrambled_pattern.len(), "scvfv");
            let event = Event::from([("test", scrambled_pattern.clone())]);
            assert!(field.evaluate(&event));
        }
    }

    #[test]
    fn test_windash() {
        let patterns = ["-my-param", "/another-param"];
        let field = Field::new(
            "test|windash|contains",
            patterns.into_iter().map(FieldValue::from).collect(),
        )
        .unwrap();

        let event = Event::from([("test", "program.exe /my-param")]);
        assert!(field.evaluate(&event));

        let event = Event::from([("test", "another.exe -another-param")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_empty_values() {
        let values: Vec<FieldValue> = vec![];
        let err = Field::new("test|contains", values).unwrap_err();
        assert!(matches!(err, ParserError::EmptyValues(a) if a == "test"));
    }

    #[test]
    fn test_invalid_contains() {
        let values: Vec<FieldValue> = vec![FieldValue::from("ok"), FieldValue::from(5)];
        let err = Field::new("test|contains", values).unwrap_err();
        assert!(matches!(err, ParserError::InvalidValueForStringModifier(name) if name == "test"));
    }

    #[test]
    fn test_invalid_startswith() {
        let values: Vec<FieldValue> = vec![FieldValue::from("ok"), FieldValue::from(5)];
        let err = Field::new("test|startswith", values).unwrap_err();
        assert!(matches!(err, ParserError::InvalidValueForStringModifier(name) if name == "test"));
    }

    #[test]
    fn test_invalid_endswith() {
        let values: Vec<FieldValue> = vec![FieldValue::from("ok"), FieldValue::from(5)];
        let err = Field::new("test|endswith", values).unwrap_err();
        assert!(matches!(err, ParserError::InvalidValueForStringModifier(name) if name == "test"));
    }

    #[test]
    fn test_parse_exists_modifier() {
        let values: Vec<FieldValue> = vec![FieldValue::from(true)];
        let field = Field::new("test|exists", values).unwrap();
        assert!(field.modifier.exists.unwrap());

        let values: Vec<FieldValue> = vec![FieldValue::from(false)];
        let field = Field::new("test|exists", values).unwrap();
        assert!(!field.modifier.exists.unwrap());
    }

    #[test]
    fn test_parse_exists_modifier_invalid_values() {
        let values_vec: Vec<Vec<FieldValue>> = vec![
            vec![FieldValue::from("not a boolean")],
            vec![FieldValue::from("something"), FieldValue::from(5.0)],
            vec![FieldValue::from(true), FieldValue::from(true)],
        ];

        for values in values_vec {
            let err = Field::new("test|exists", values).unwrap_err();
            assert!(matches!(err, ParserError::InvalidValueForExists()));
        }
    }

    #[test]
    fn test_match_fieldref_startswith_cased() {
        let event = Event::from([("value", "abcdefg"), ("reference", "aBcd")]);
        let field = Field::new(
            "value|fieldref|startswith",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(field.evaluate(&event));

        let field = Field::new(
            "value|cased|fieldref|startswith",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(!field.evaluate(&event));
        let event = Event::from([("value", "abcdefg"), ("reference", "abcd")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_match_fieldref_endswith_cased() {
        let event = Event::from([("value", "abcdefg"), ("reference", "eFg")]);
        let field = Field::new(
            "value|fieldref|endswith",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(field.evaluate(&event));

        let field = Field::new(
            "value|cased|fieldref|endswith",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(!field.evaluate(&event));
        let event = Event::from([("value", "abcdefg"), ("reference", "efg")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_match_fieldref_contains_cased() {
        let event = Event::from([("value", "abcdefg"), ("reference", "cDe")]);
        let field = Field::new(
            "value|fieldref|contains",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(field.evaluate(&event));

        let field = Field::new(
            "value|cased|fieldref|contains",
            vec![FieldValue::from("reference")],
        )
        .unwrap();

        assert!(!field.evaluate(&event));
        let event = Event::from([("value", "abcdefg"), ("reference", "cde")]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_evaluate_neq() {
        let field = Field::new("test|neq", vec![FieldValue::from("Security")]).unwrap();

        // Different value: `neq` matches.
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        // Same value: `neq` does not match.
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
        // Like the plain value match, the comparison is case-insensitive.
        assert!(!field.evaluate(&Event::from([("test", "security")])));
        // A missing field is different from the value, so `neq` matches.
        assert!(field.evaluate(&Event::from([("other", "Security")])));
    }

    #[test]
    fn test_evaluate_neq_cased() {
        let field = Field::new("test|cased|neq", vec![FieldValue::from("Security")]).unwrap();
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
        assert!(field.evaluate(&Event::from([("test", "security")])));
    }

    #[test]
    fn test_evaluate_neq_wildcard() {
        // Wildcards still apply to the value being negated.
        let field = Field::new("test|neq", vec![FieldValue::from("Sec*")]).unwrap();
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
    }

    #[test]
    fn test_evaluate_neq_number() {
        let field = Field::new("test|neq", vec![FieldValue::from(4624)]).unwrap();
        assert!(!field.evaluate(&Event::from([("test", 4624)])));
        assert!(field.evaluate(&Event::from([("test", 4625)])));
    }

    #[test]
    fn test_evaluate_neq_list() {
        // With a list, the field must be different from ALL of the values: NOT(a OR b).
        let field = Field::new(
            "test|neq",
            vec![FieldValue::from("Security"), FieldValue::from("System")],
        )
        .unwrap();
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
        assert!(!field.evaluate(&Event::from([("test", "System")])));
    }

    #[test]
    fn test_evaluate_neq_all() {
        // `all|neq` negates the AND-linked comparison: NOT(contains a AND contains b).
        let field = Field::new(
            "test|contains|all|neq",
            vec![FieldValue::from("cur"), FieldValue::from("ity")],
        )
        .unwrap();
        // Contains "cur" but not "ity": NOT(true AND false) -> match.
        assert!(field.evaluate(&Event::from([("test", "curabc")])));
        // Contains both: NOT(true AND true) -> no match.
        assert!(!field.evaluate(&Event::from([("test", "curity")])));
        // Contains neither: NOT(false AND false) -> match.
        assert!(field.evaluate(&Event::from([("test", "abc")])));
    }

    #[test]
    fn test_evaluate_contains_neq() {
        let field = Field::new("test|contains|neq", vec![FieldValue::from("cur")]).unwrap();
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
    }

    #[test]
    fn test_evaluate_contains_cased_neq() {
        let field = Field::new("test|contains|cased|neq", vec![FieldValue::from("Sec")]).unwrap();
        // "security" does not contain "Sec" case-sensitively, so `neq` matches.
        assert!(field.evaluate(&Event::from([("test", "security")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
    }

    #[test]
    fn test_evaluate_startswith_neq() {
        let field = Field::new("test|startswith|neq", vec![FieldValue::from("Sec")]).unwrap();
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
    }

    #[test]
    fn test_evaluate_endswith_neq() {
        let field = Field::new("test|endswith|neq", vec![FieldValue::from("rity")]).unwrap();
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
    }

    #[test]
    fn test_evaluate_windash_neq() {
        let field = Field::new(
            "test|contains|windash|neq",
            vec![FieldValue::from("-param")],
        )
        .unwrap();
        // Every dash variation is negated, so "/param" is still rejected.
        assert!(!field.evaluate(&Event::from([("test", "program.exe /param")])));
        assert!(!field.evaluate(&Event::from([("test", "program.exe -param")])));
        assert!(field.evaluate(&Event::from([("test", "program.exe")])));
    }

    #[test]
    fn test_evaluate_regex_neq() {
        let field = Field::new("test|re|neq", vec![FieldValue::from(r"^Sec.*")]).unwrap();
        assert!(field.evaluate(&Event::from([("test", "PowerShell")])));
        assert!(!field.evaluate(&Event::from([("test", "Security")])));
        // The regex is case-sensitive, so "security" does not match it and `neq` matches.
        assert!(field.evaluate(&Event::from([("test", "security")])));
    }

    #[test]
    fn test_evaluate_cidr_neq() {
        // `cidr|neq` matches when the IP is NOT in the range, e.g. to exclude an internal subnet.
        let field = Field::new("test|cidr|neq", vec![FieldValue::from("10.0.0.0/8")]).unwrap();
        assert!(field.evaluate(&Event::from([("test", "192.0.2.1")])));
        assert!(!field.evaluate(&Event::from([("test", "10.1.2.3")])));
        // A value that is not an IP address is not in the range either.
        assert!(field.evaluate(&Event::from([("test", "not an ip")])));
    }

    #[test]
    fn test_evaluate_gt_neq() {
        let field = Field::new("test|gt|neq", vec![FieldValue::from(1040)]).unwrap();
        // 1040 is not greater than 1040, so the base `gt` is false and `neq` matches.
        assert!(field.evaluate(&Event::from([("test", 1040)])));
        assert!(!field.evaluate(&Event::from([("test", 1041)])));
        // A missing field makes the base comparison false, so `neq` matches.
        assert!(field.evaluate(&Event::from([("other", 2000)])));
    }

    #[test]
    fn test_evaluate_fieldref_neq() {
        let field = Field::new("value|fieldref|neq", vec![FieldValue::from("reference")]).unwrap();
        // Different values: `fieldref|neq` matches.
        assert!(field.evaluate(&Event::from([("value", "abc"), ("reference", "def")])));
        // Same values: no match.
        assert!(!field.evaluate(&Event::from([("value", "abc"), ("reference", "abc")])));
        // A missing referenced field counts as different, so `fieldref|neq` matches.
        assert!(field.evaluate(&Event::from([("value", "abc"), ("other", "abc")])));
        // So does a missing left-hand field.
        assert!(field.evaluate(&Event::from([("reference", "abc")])));
    }

    #[test]
    fn test_evaluate_fieldref_list_missing_reference_is_order_independent() {
        // A missing referenced field is a non-match for that reference only: the remaining
        // references in the list are still tried (OR), whatever the order of the list.
        let matching = Event::from([("value", "abc"), ("present", "abc")]);
        let differing = Event::from([("value", "abc"), ("present", "xyz")]);
        for refs in [["missing", "present"], ["present", "missing"]] {
            let values = refs.iter().map(|r| FieldValue::from(*r)).collect();
            let field = Field::new("value|fieldref", values).unwrap();
            assert!(field.evaluate(&matching), "refs: {refs:?}");
            assert!(!field.evaluate(&differing), "refs: {refs:?}");
        }
    }

    #[test]
    fn test_evaluate_fieldref_list_neq_is_order_independent() {
        // `neq` negates the whole OR: the value must differ from every present reference.
        let matching = Event::from([("value", "abc"), ("present", "abc")]);
        let differing = Event::from([("value", "abc"), ("present", "xyz")]);
        for refs in [["missing", "present"], ["present", "missing"]] {
            let values = refs.iter().map(|r| FieldValue::from(*r)).collect();
            let field = Field::new("value|fieldref|neq", values).unwrap();
            assert!(!field.evaluate(&matching), "refs: {refs:?}");
            assert!(field.evaluate(&differing), "refs: {refs:?}");
        }
    }

    #[test]
    fn test_evaluate_fieldref_all_missing_reference() {
        // With `all` a missing reference fails the field regardless of its position, and
        // `neq` turns that into a match.
        let event = Event::from([("value", "abc"), ("present", "abc")]);
        for refs in [["missing", "present"], ["present", "missing"]] {
            let values = || refs.iter().map(|r| FieldValue::from(*r)).collect();
            let field = Field::new("value|fieldref|all", values()).unwrap();
            assert!(!field.evaluate(&event), "refs: {refs:?}");
            let field = Field::new("value|fieldref|all|neq", values()).unwrap();
            assert!(field.evaluate(&event), "refs: {refs:?}");
        }
        // Sanity check: with both references present and equal, `all` holds.
        let field = Field::new(
            "value|fieldref|all",
            vec![FieldValue::from("present"), FieldValue::from("other")],
        )
        .unwrap();
        assert!(field.evaluate(&Event::from([
            ("value", "abc"),
            ("present", "abc"),
            ("other", "abc"),
        ])));
    }

    #[test]
    fn test_evaluate_fieldref_contains_neq() {
        let field = Field::new(
            "value|fieldref|contains|neq",
            vec![FieldValue::from("reference")],
        )
        .unwrap();
        assert!(field.evaluate(&Event::from([("value", "abcdefg"), ("reference", "xyz")])));
        assert!(!field.evaluate(&Event::from([("value", "abcdefg"), ("reference", "cDe")])));
    }

    #[test]
    fn test_evaluate_base64_neq() {
        let field = Field::new(
            "test|base64|contains|neq",
            vec![FieldValue::from("Add-MpPreference ")],
        )
        .unwrap();
        // "Add-MpPreference " base64-encodes to "QWRkLU1wUHJlZmVyZW5jZSA=".
        assert!(!field.evaluate(&Event::from([("test", "xxQWRkLU1wUHJlZmVyZW5jZSA=xx")])));
        assert!(field.evaluate(&Event::from([("test", "Add-MpPreference ")])));
    }

    #[test]
    fn test_evaluate_neq_sequence_value() {
        // Matching against list values is not supported (the plain comparison never fires), so
        // `neq` — being its negation — matches, consistent with a condition-level `not`.
        let field = Field::new("test|neq", vec![FieldValue::from("a")]).unwrap();
        let event = Event::from([("test", EventValue::Sequence(vec![EventValue::from("a")]))]);
        assert!(field.evaluate(&event));
    }

    #[test]
    fn test_invalid_contains_neq() {
        // `neq` does not relax the value type checks of the modifier it negates.
        let values: Vec<FieldValue> = vec![FieldValue::from("ok"), FieldValue::from(5)];
        let err = Field::new("test|contains|neq", values).unwrap_err();
        assert!(matches!(err, ParserError::InvalidValueForStringModifier(name) if name == "test"));
    }
}
