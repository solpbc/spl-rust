// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 sol pbc

//! Complete, ordered terminal answers to a journal mark.
use super::{Mark, MarkAssets, MarkError};

/// A malformed answer leaves the pending pairing available for correction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MarkComparison {
    /// Exactly one complete answer, matching every field.
    Match,
    /// Exactly one complete answer, for a different mark.
    Mismatch,
    /// Unsupported, ambiguous or incomplete input.
    Incomplete,
}

impl Mark {
    /// Compare independent terminal input against this locally derived mark.
    /// Spaces may replace asset hyphens. A comma or middot forces a field boundary.
    ///
    /// # Errors
    /// Invalid bundled asset data cannot decide an answer.
    pub fn compare_entry(&self, input: &str) -> Result<MarkComparison, MarkError> {
        let assets = MarkAssets::load()?;
        let first = self.icon1.rot.to_string();
        let second = self.icon2.rot.to_string();
        Ok(compare(
            &assets,
            [
                &self.icon1.color.name,
                &self.icon1.name,
                &first,
                &self.icon2.color.name,
                &self.icon2.name,
                &second,
                &self.words[0],
                &self.words[1],
            ],
            input,
        ))
    }
}

struct Token<'a> {
    text: &'a str,
    boundary: bool,
}

fn tokens(input: &str) -> Option<Vec<Token<'_>>> {
    let mut out = Vec::new();
    for field in input.trim().split([',', '·']) {
        let mut parts = field.split([' ', '\t']).filter(|s| !s.is_empty());
        out.push(Token {
            text: parts.next()?,
            boundary: true,
        });
        for text in parts {
            out.push(Token {
                text,
                boundary: false,
            });
            // Two colors, two angles and up to two parts per glyph and word.
            if out.len() > 12 {
                return None;
            }
        }
        if out.len() > 12 {
            return None;
        }
    }
    Some(out)
}

fn compare(assets: &MarkAssets, expected: [&str; 8], input: &str) -> MarkComparison {
    let Some(tokens) = tokens(input) else {
        return MarkComparison::Incomplete;
    };
    // Keep every valid segmentation through the last word. The expected
    // answer cannot resolve ambiguity in the supplied text.
    let mut paths = vec![(tokens.as_slice(), true)];
    for (index, want) in expected.into_iter().enumerate() {
        let mut next = Vec::new();
        for (left, equal) in paths {
            let Some((head, rest)) = left.split_first() else {
                continue;
            };
            let mut accept = |value: &str, tail| {
                let known = match index {
                    0 | 3 => assets
                        .colors
                        .iter()
                        .any(|c| c.name.eq_ignore_ascii_case(value)),
                    1 | 4 => assets
                        .glyphs
                        .iter()
                        .any(|(n, _)| n.eq_ignore_ascii_case(value)),
                    2 | 5 => matches!(value, "0" | "45"),
                    _ => assets.words.iter().any(|w| w.eq_ignore_ascii_case(value)),
                };
                if known {
                    next.push((tail, equal && value.eq_ignore_ascii_case(want)));
                }
            };
            let value = if matches!(index, 2 | 5) {
                head.text.strip_suffix('°').unwrap_or(head.text)
            } else {
                head.text
            };
            accept(value, rest);
            if matches!(index, 1 | 4 | 6 | 7)
                && let Some((part, tail)) = rest.split_first()
                && !part.boundary
            {
                accept(&format!("{}-{}", value, part.text), tail);
            }
        }
        paths = next;
    }
    let mut answers = paths.into_iter().filter(|(rest, _)| rest.is_empty());
    match (answers.next(), answers.next()) {
        (Some((_, true)), None) => MarkComparison::Match,
        (Some((_, false)), None) => MarkComparison::Mismatch,
        _ => MarkComparison::Incomplete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use MarkComparison::{Incomplete, Match, Mismatch};
    const BOARD: [&str; 8] = [
        "blue", "anchor", "0", "crimson", "gem", "45", "abacus", "ability",
    ];

    #[test]
    fn full_answer_preserves_order_and_all_fields() {
        let assets = MarkAssets::load().unwrap();
        for input in [
            "blue anchor 0 crimson gem 45 abacus ability",
            " Blue  ANCHOR 0,  crimson gem 45   Abacus Ability",
            "blue anchor 0° · crimson gem 45° · abacus · ability",
            "BLUE\tanchor 0,crimson gem 45·abacus ability\n",
        ] {
            assert_eq!(compare(&assets, BOARD, input), Match);
        }
        for (index, value) in [
            "green", "key", "45", "gold", "leaf", "0", "smock", "liquefy",
        ]
        .into_iter()
        .enumerate()
        {
            let mut changed = BOARD;
            changed[index] = value;
            assert_eq!(compare(&assets, BOARD, &changed.join(" ")), Mismatch);
        }
        for input in [
            "abacus ability",
            "blue anchor crimson gem 45 abacus ability",
            "blue anchor 0 crimson gem 45 abacus ability extra",
            "blue anchor 0,,crimson gem 45 abacus ability",
            "blue anchor 0 crimson gem 45 abacus ability,",
            "blue anchor 0 crimson gem 45 abacus abi lity",
        ] {
            assert_eq!(compare(&assets, BOARD, input), Incomplete);
        }
        for bad in ["00", "045", "90", "0°°", "0 °", "zero", "0.0"] {
            let mut changed = BOARD;
            changed[2] = bad;
            assert_eq!(compare(&assets, BOARD, &changed.join(" ")), Incomplete);
        }
    }

    #[test]
    fn asset_hyphens_are_not_general_separators() {
        let mut assets = MarkAssets::load().unwrap();
        let expected = [
            "blue", "dice-5", "0", "crimson", "gem", "45", "yo-yo", "ability",
        ];
        for (glyph, word, answer) in [
            ("dice-5", "yo-yo", Match),
            ("Dice 5", "Yo Yo", Match),
            ("dice 5", "yoyo", Mismatch),
            ("dice,5", "yo yo", Incomplete),
            ("dice 5", "yo·yo", Incomplete),
            ("dice5", "yo yo", Incomplete),
        ] {
            assert_eq!(
                compare(
                    &assets,
                    expected,
                    &format!("blue {glyph} 0 crimson gem 45 {word} ability")
                ),
                answer
            );
        }
        assets
            .words
            .extend(["yo".to_owned(), "yo-ability".to_owned()]);
        assert_eq!(
            compare(
                &assets,
                expected,
                "blue dice 5 0 crimson gem 45 yo yo ability"
            ),
            Incomplete
        );
        assert_eq!(
            compare(
                &assets,
                expected,
                "blue dice 5 0 crimson gem 45 yo yo·ability"
            ),
            Match
        );
    }
}
