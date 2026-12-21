//! Random password generator.
//!
//! Randomness comes from the operating system's CSPRNG (`getrandom`). Every draw is unbiased
//! (rejection sampling) and, when each class is required, positions are shuffled with a
//! Fisher-Yates shuffle driven by the same source.
//!
//! The password is built in a zeroizing byte buffer whose capacity is reserved up front, so no
//! stray copies are left behind by reallocation; the buffer then moves into a [`Secret`]
//! without being copied.

use zeroize::Zeroizing;

use crate::secret::Secret;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()-_=+[]{}|;:,.?/~";
/// Characters that are easy to confuse in many fonts.
const LOOK_ALIKES: &str = "0Oo1lI|";

/// The longest password the generator will produce.
pub const MAX_LENGTH: usize = 1024;

/// What the generator may use. The default matches the entry form: 20 characters from all four
/// classes, look-alikes left out, each class present at least once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordPolicy {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    /// Leave out `0 O o 1 l I |`.
    pub exclude_look_alikes: bool,
    /// Extra characters never to use.
    pub exclude: String,
    /// Every enabled class appears at least once.
    pub require_each_class: bool,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_look_alikes: true,
            exclude: String::new(),
            require_each_class: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GeneratorError {
    #[error("no character class is enabled")]
    NoClassEnabled,
    #[error("no characters are left after the exclusions")]
    EmptyAlphabet,
    #[error("the {0} class is required but every character in it is excluded")]
    EmptyRequiredClass(&'static str),
    #[error("length must be between 1 and {MAX_LENGTH}")]
    InvalidLength,
    #[error("length {length} is shorter than the {required} classes that must each appear")]
    LengthTooShort { length: usize, required: usize },
    #[error("the system random number generator failed")]
    Random,
}

/// The characters each enabled class may use after exclusions, as `(name, chars)`.
/// A class that is enabled but empty is kept with an empty list so callers can tell.
fn classes(policy: &PasswordPolicy) -> Vec<(&'static str, Vec<u8>)> {
    let allowed = |c: char| {
        !(policy.exclude.contains(c) || (policy.exclude_look_alikes && LOOK_ALIKES.contains(c)))
    };
    let pick = |set: &str| -> Vec<u8> {
        set.chars()
            .filter(|c| allowed(*c))
            .map(|c| c as u8) // every built-in class is ASCII
            .collect()
    };
    let mut out = Vec::new();
    if policy.lowercase {
        out.push(("lowercase", pick(LOWERCASE)));
    }
    if policy.uppercase {
        out.push(("uppercase", pick(UPPERCASE)));
    }
    if policy.digits {
        out.push(("digits", pick(DIGITS)));
    }
    if policy.symbols {
        out.push(("symbols", pick(SYMBOLS)));
    }
    out
}

/// A policy that passed validation: the classes and the combined alphabet.
struct Validated {
    classes: Vec<(&'static str, Vec<u8>)>,
    /// Every allowed character of every enabled class.
    all: Zeroizing<Vec<u8>>,
}

/// The single place that decides whether a policy can generate anything. Both
/// [`generate_password`] and [`entropy_bits`] go through it, so they cannot disagree.
fn validate(policy: &PasswordPolicy) -> Result<Validated, GeneratorError> {
    if policy.length == 0 || policy.length > MAX_LENGTH {
        return Err(GeneratorError::InvalidLength);
    }
    let classes = classes(policy);
    if classes.is_empty() {
        return Err(GeneratorError::NoClassEnabled);
    }
    if policy.require_each_class {
        if let Some((name, _)) = classes.iter().find(|(_, c)| c.is_empty()) {
            return Err(GeneratorError::EmptyRequiredClass(name));
        }
        if policy.length < classes.len() {
            return Err(GeneratorError::LengthTooShort {
                length: policy.length,
                required: classes.len(),
            });
        }
    }
    let all: Zeroizing<Vec<u8>> = Zeroizing::new(
        classes
            .iter()
            .flat_map(|(_, c)| c.iter().copied())
            .collect(),
    );
    if all.is_empty() {
        return Err(GeneratorError::EmptyAlphabet);
    }
    Ok(Validated { classes, all })
}

/// An estimate of the password's strength in bits: `length × log2(alphabet size)`, where the
/// alphabet is every character the policy allows.
///
/// Returns 0.0 for every policy that [`generate_password`] would reject.
///
/// With `require_each_class` this **overstates** the true entropy, because passwords missing a
/// class are impossible. The overstatement is noticeable for short passwords (about 4 bits at
/// length 4 with the default classes) and negligible at length 20.
pub fn entropy_bits(policy: &PasswordPolicy) -> f64 {
    match validate(policy) {
        Ok(v) => policy.length as f64 * (v.all.len() as f64).log2(),
        Err(_) => 0.0,
    }
}

/// How strong a typed or generated password looks, as the entry form shows it. A rough guide for
/// a person, not a guarantee: see [`estimate_strength`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Strength {
    Weak,
    Fair,
    Good,
    Strong,
}

impl Strength {
    /// One word for it: "Weak", "Fair", "Good" or "Strong".
    pub fn label(self) -> &'static str {
        match self {
            Strength::Weak => "Weak",
            Strength::Fair => "Fair",
            Strength::Good => "Good",
            Strength::Strong => "Strong",
        }
    }
}

/// What [`estimate_strength`] found.
#[derive(Debug, Clone, Copy, PartialEq)]
#[non_exhaustive]
pub struct StrengthEstimate {
    pub strength: Strength,
    /// The estimate in bits, as the strength was derived from it.
    pub bits: f64,
    /// The number of characters (not bytes).
    pub length: usize,
}

/// A rough estimate of how strong a password is, for showing a bar next to the field. `None` for
/// an empty password.
///
/// The estimate is `effective length × log2(alphabet)`, where the alphabet is the sum of the
/// character classes that appear (lowercase 26, uppercase 26, digits 10, ASCII symbols 33 (a space and the other
/// ASCII characters that are not letters or digits count here), any other character 100) and the effective length counts a
/// character that repeats an earlier one as a quarter. Under 40 bits is [`Strength::Weak`], under 60 [`Strength::Fair`], under 80
/// [`Strength::Good`], and from 80 [`Strength::Strong`]. It knows nothing of dictionary words or
/// keyboard patterns, so a long common phrase scores higher than it should; it is no replacement
/// for a password generator, and the vault does not enforce it anywhere.
pub fn estimate_strength(password: &str) -> Option<StrengthEstimate> {
    if password.is_empty() {
        return None;
    }
    let (mut lower, mut upper, mut digit, mut symbol, mut other) =
        (false, false, false, false, false);
    // Which ASCII characters were seen, in a bit set on the stack (no copy of the password is
    // made); every other character counts as new each time it comes.
    let mut seen = [0u64; 2];
    let mut length = 0usize;
    let mut distinct = 0usize;
    for c in password.chars() {
        length += 1;
        if c.is_ascii() {
            let (word, bit) = (usize::from(c as u8 / 64), 1u64 << (c as u8 % 64));
            if seen[word] & bit == 0 {
                seen[word] |= bit;
                distinct += 1;
            }
        } else {
            distinct += 1;
        }
        match c {
            'a'..='z' => lower = true,
            'A'..='Z' => upper = true,
            '0'..='9' => digit = true,
            c if c.is_ascii() => symbol = true,
            _ => other = true,
        }
    }
    let alphabet = [
        (lower, 26.0),
        (upper, 26.0),
        (digit, 10.0),
        (symbol, 33.0),
        (other, 100.0),
    ]
    .iter()
    .filter(|(used, _)| *used)
    .map(|(_, size)| size)
    .sum::<f64>()
    .max(2.0);
    let effective = distinct as f64 + (length - distinct) as f64 / 4.0;
    let bits = effective * alphabet.log2();
    let strength = match bits {
        b if b < 40.0 => Strength::Weak,
        b if b < 60.0 => Strength::Fair,
        b if b < 80.0 => Strength::Good,
        _ => Strength::Strong,
    };
    Some(StrengthEstimate {
        strength,
        bits,
        length,
    })
}

/// A source of random bytes.
trait ByteSource {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GeneratorError>;
}

/// The operating system's CSPRNG, read in blocks to avoid a system call per character.
struct OsRandom {
    pool: Zeroizing<[u8; 256]>,
    next: usize,
}

impl OsRandom {
    fn new() -> Self {
        Self {
            pool: Zeroizing::new([0; 256]),
            next: 256,
        }
    }
}

impl ByteSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), GeneratorError> {
        for b in buf {
            if self.next == self.pool.len() {
                getrandom::fill(&mut self.pool[..]).map_err(|_| GeneratorError::Random)?;
                self.next = 0;
            }
            *b = self.pool[self.next];
            self.pool[self.next] = 0;
            self.next += 1;
        }
        Ok(())
    }
}

/// A uniform integer in `0..n` (`n` > 0) by rejection sampling over 32-bit draws.
fn uniform_below(src: &mut impl ByteSource, n: usize) -> Result<usize, GeneratorError> {
    debug_assert!(n > 0 && n <= u32::MAX as usize);
    let n = n as u64;
    let range = 1u64 << 32;
    let limit = range - range % n; // largest multiple of n that fits
    loop {
        // The draw is secret: `Zeroizing` wipes the buffer at the end of every iteration and on
        // every return, including the early one when the source fails.
        let mut b = Zeroizing::new([0u8; 4]);
        src.fill(&mut *b)?;
        let x = u32::from_le_bytes(*b) as u64;
        if x < limit {
            return Ok((x % n) as usize);
        }
    }
}

fn generate_with(
    policy: &PasswordPolicy,
    src: &mut impl ByteSource,
) -> Result<Secret, GeneratorError> {
    let Validated { classes, all } = validate(policy)?;

    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(policy.length));
    if policy.require_each_class {
        for (_, chars) in &classes {
            out.push(chars[uniform_below(src, chars.len())?]);
        }
    }
    while out.len() < policy.length {
        out.push(all[uniform_below(src, all.len())?]);
    }
    if policy.require_each_class {
        // Fisher-Yates: the guaranteed characters were placed first and must not stay there.
        for i in (1..out.len()).rev() {
            let j = uniform_below(src, i + 1)?;
            out.swap(i, j);
        }
    }
    // Moves the buffer; no copy is made. The alphabet is ASCII, so this cannot fail.
    let bytes = std::mem::take(&mut *out);
    let text = String::from_utf8(bytes).map_err(|_| GeneratorError::EmptyAlphabet)?;
    Ok(Secret::new(text))
}

/// Generate a password under `policy`.
///
/// With `require_each_class`, one character per class is drawn and placed first, the rest is
/// filled from the whole alphabet, and then everything is shuffled. The result is therefore
/// very slightly non-uniform over the set of valid passwords (under 0.1 bit at length 20):
/// passwords that contain more than one character of some class are marginally more likely
/// than a uniform draw over valid passwords would make them.
pub fn generate_password(policy: &PasswordPolicy) -> Result<Secret, GeneratorError> {
    generate_with(policy, &mut OsRandom::new())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn only(lower: bool, upper: bool, digits: bool, symbols: bool) -> PasswordPolicy {
        PasswordPolicy {
            lowercase: lower,
            uppercase: upper,
            digits,
            symbols,
            ..PasswordPolicy::default()
        }
    }

    fn gen_text(p: &PasswordPolicy) -> String {
        generate_password(p).unwrap().expose().to_owned()
    }

    #[test]
    fn default_matches_the_entry_form() {
        let p = PasswordPolicy::default();
        assert_eq!(p.length, 20);
        assert!(p.lowercase && p.uppercase && p.digits && p.symbols);
        assert!(p.exclude_look_alikes && p.require_each_class);
        assert!(p.exclude.is_empty());
        assert_eq!(gen_text(&p).chars().count(), 20);
    }

    #[test]
    fn length_is_honoured() {
        for length in [4, 5, 20, 64, MAX_LENGTH] {
            let p = PasswordPolicy {
                length,
                ..PasswordPolicy::default()
            };
            assert_eq!(gen_text(&p).len(), length);
        }
    }

    #[test]
    fn each_class_alone() {
        type Case = (PasswordPolicy, fn(char) -> bool);
        let cases: [Case; 4] = [
            (only(true, false, false, false), |c| c.is_ascii_lowercase()),
            (only(false, true, false, false), |c| c.is_ascii_uppercase()),
            (only(false, false, true, false), |c| c.is_ascii_digit()),
            (only(false, false, false, true), |c| SYMBOLS.contains(c)),
        ];
        for (p, test) in cases {
            for _ in 0..200 {
                assert!(gen_text(&p).chars().all(test));
            }
        }
    }

    #[test]
    fn each_class_is_guaranteed_when_required() {
        // Length equal to the class count is the hardest case.
        for length in [4, 5, 8] {
            let p = PasswordPolicy {
                length,
                ..PasswordPolicy::default()
            };
            for _ in 0..2000 {
                let s = gen_text(&p);
                assert!(s.chars().any(|c| c.is_ascii_lowercase()), "{s}");
                assert!(s.chars().any(|c| c.is_ascii_uppercase()), "{s}");
                assert!(s.chars().any(|c| c.is_ascii_digit()), "{s}");
                assert!(s.chars().any(|c| SYMBOLS.contains(c)), "{s}");
            }
        }
    }

    #[test]
    fn classes_may_be_missing_when_not_required() {
        let p = PasswordPolicy {
            length: 4,
            require_each_class: false,
            ..PasswordPolicy::default()
        };
        // With 4 characters from ~70, a digit-free result is very common.
        assert!((0..500).any(|_| !gen_text(&p).chars().any(|c| c.is_ascii_digit())));
    }

    #[test]
    fn look_alikes_are_excluded_when_asked() {
        let p = PasswordPolicy {
            length: 200,
            ..PasswordPolicy::default()
        };
        for _ in 0..200 {
            assert!(!gen_text(&p).chars().any(|c| LOOK_ALIKES.contains(c)));
        }
    }

    #[test]
    fn look_alikes_appear_when_allowed() {
        let p = PasswordPolicy {
            length: 200,
            exclude_look_alikes: false,
            ..PasswordPolicy::default()
        };
        let s: String = (0..20).map(|_| gen_text(&p)).collect();
        for c in LOOK_ALIKES.chars() {
            assert!(s.contains(c), "{c} never appeared in 4000 characters");
        }
    }

    #[test]
    fn extra_exclusions_are_honoured() {
        let p = PasswordPolicy {
            length: 200,
            exclude: "aeiouAEIOU5#-".to_string(),
            ..PasswordPolicy::default()
        };
        for _ in 0..200 {
            assert!(!gen_text(&p).chars().any(|c| p.exclude.contains(c)));
        }
    }

    #[test]
    fn non_ascii_exclusions_are_harmless() {
        let p = PasswordPolicy {
            exclude: "é€😀".to_string(),
            ..PasswordPolicy::default()
        };
        assert_eq!(gen_text(&p).len(), 20);
    }

    #[test]
    fn error_no_class_enabled() {
        let p = only(false, false, false, false);
        assert_eq!(
            generate_password(&p).unwrap_err(),
            GeneratorError::NoClassEnabled
        );
    }

    #[test]
    fn error_invalid_length() {
        for length in [0, MAX_LENGTH + 1] {
            let p = PasswordPolicy {
                length,
                ..PasswordPolicy::default()
            };
            assert_eq!(
                generate_password(&p).unwrap_err(),
                GeneratorError::InvalidLength
            );
        }
    }

    #[test]
    fn error_length_shorter_than_required_classes() {
        let p = PasswordPolicy {
            length: 3,
            ..PasswordPolicy::default()
        };
        assert_eq!(
            generate_password(&p).unwrap_err(),
            GeneratorError::LengthTooShort {
                length: 3,
                required: 4
            }
        );
        // Not an error when the classes are not required.
        let p = PasswordPolicy {
            length: 3,
            require_each_class: false,
            ..PasswordPolicy::default()
        };
        assert_eq!(gen_text(&p).len(), 3);
    }

    #[test]
    fn error_required_class_fully_excluded() {
        let p = PasswordPolicy {
            exclude: "0123456789".to_string(),
            ..PasswordPolicy::default()
        };
        assert_eq!(
            generate_password(&p).unwrap_err(),
            GeneratorError::EmptyRequiredClass("digits")
        );
        // When classes are not required, the empty class is just skipped.
        let p = PasswordPolicy {
            require_each_class: false,
            ..p
        };
        assert!(!gen_text(&p).chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn error_nothing_left_overall() {
        let p = PasswordPolicy {
            require_each_class: false,
            exclude: DIGITS.to_string(),
            ..only(false, false, true, false)
        };
        assert_eq!(
            generate_password(&p).unwrap_err(),
            GeneratorError::EmptyAlphabet
        );
    }

    #[test]
    fn entropy_is_length_times_log2_alphabet() {
        let p = only(false, false, true, false);
        let p = PasswordPolicy {
            exclude_look_alikes: false,
            length: 10,
            ..p
        };
        assert!((entropy_bits(&p) - 10.0 * 10f64.log2()).abs() < 1e-9);

        // Default: 26+26+10+26 = 88 characters, minus the 7 look-alikes 0 O o 1 l I | = 81.
        let d = PasswordPolicy::default();
        assert_eq!(validate(&d).unwrap().all.len(), 81);
        assert!((entropy_bits(&d) - 20.0 * 81f64.log2()).abs() < 1e-9);
        assert!(entropy_bits(&d) > 120.0);
    }

    #[test]
    fn entropy_is_zero_when_nothing_can_be_generated() {
        assert_eq!(entropy_bits(&only(false, false, false, false)), 0.0);
        let p = PasswordPolicy {
            length: 0,
            ..PasswordPolicy::default()
        };
        assert_eq!(entropy_bits(&p), 0.0);
    }

    #[test]
    fn entropy_is_zero_for_every_rejected_policy() {
        let base = PasswordPolicy::default();
        let rejected = [
            only(false, false, false, false),
            PasswordPolicy {
                length: 0,
                ..base.clone()
            },
            PasswordPolicy {
                length: MAX_LENGTH + 1,
                ..base.clone()
            },
            PasswordPolicy {
                length: 3,
                ..base.clone()
            },
            PasswordPolicy {
                exclude: DIGITS.to_string(),
                ..base.clone()
            },
            PasswordPolicy {
                require_each_class: false,
                exclude: DIGITS.to_string(),
                ..only(false, false, true, false)
            },
        ];
        for p in rejected {
            assert!(generate_password(&p).is_err(), "{p:?}");
            assert_eq!(entropy_bits(&p), 0.0, "{p:?}");
        }
        // And the same policies are accepted by both when the constraint is lifted.
        let ok = PasswordPolicy {
            length: 3,
            require_each_class: false,
            ..base
        };
        assert!(generate_password(&ok).is_ok());
        assert!(entropy_bits(&ok) > 0.0);
    }

    #[test]
    fn characters_are_roughly_uniform() {
        // 100 × 1000 draws over 26 letters: expect ~3846 each, sd ~61. ±25% never flakes.
        let p = PasswordPolicy {
            length: 1000,
            require_each_class: false,
            ..only(true, false, false, false)
        };
        let mut counts: HashMap<char, usize> = HashMap::new();
        for _ in 0..100 {
            for c in gen_text(&p).chars() {
                *counts.entry(c).or_default() += 1;
            }
        }
        // Look-alikes are excluded by default: 'l' and 'o' are not drawn.
        assert_eq!(counts.len(), 24);
        let expected = 100_000.0 / 24.0;
        for (c, n) in counts {
            let n = n as f64;
            assert!(
                (n - expected).abs() < expected * 0.25,
                "{c}: {n} vs {expected}"
            );
        }
    }

    #[test]
    fn positions_are_shuffled_uniformly() {
        // Exactly one character of each class: at every position the class should be uniform
        // over 4. 8000 samples: expect 2000 per cell, sd ~39.
        let p = PasswordPolicy {
            length: 4,
            ..PasswordPolicy::default()
        };
        let mut counts = [[0usize; 4]; 4];
        for _ in 0..8000 {
            let s = gen_text(&p);
            for (pos, c) in s.chars().enumerate() {
                let class = if c.is_ascii_lowercase() {
                    0
                } else if c.is_ascii_uppercase() {
                    1
                } else if c.is_ascii_digit() {
                    2
                } else {
                    3
                };
                counts[pos][class] += 1;
            }
        }
        for (pos, row) in counts.iter().enumerate() {
            for n in row {
                assert!((1500..2500).contains(n), "position {pos}: {counts:?}");
            }
        }
    }

    #[test]
    fn passwords_differ_between_calls() {
        let p = PasswordPolicy::default();
        assert_ne!(gen_text(&p), gen_text(&p));
    }

    /// A scripted byte source for testing the sampler itself.
    struct Script(Vec<u8>, usize);
    impl ByteSource for Script {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), GeneratorError> {
            for b in buf {
                *b = self.0[self.1];
                self.1 += 1;
            }
            Ok(())
        }
    }

    #[test]
    fn sampler_rejects_the_biased_tail() {
        // n = 3: 2^32 % 3 == 1, so 0xFFFF_FFFF is the one rejected value.
        let mut src = Script(vec![0xFF, 0xFF, 0xFF, 0xFF, 7, 0, 0, 0], 0);
        assert_eq!(uniform_below(&mut src, 3).unwrap(), 7 % 3);
        assert_eq!(src.1, 8, "the rejected draw must be discarded, not reduced");
        // A power of two never rejects.
        let mut src = Script(vec![0xFF, 0xFF, 0xFF, 0xFF], 0);
        assert_eq!(uniform_below(&mut src, 16).unwrap(), 15);
    }

    #[test]
    fn source_failure_is_an_error() {
        struct Broken;
        impl ByteSource for Broken {
            fn fill(&mut self, _: &mut [u8]) -> Result<(), GeneratorError> {
                Err(GeneratorError::Random)
            }
        }
        assert_eq!(
            generate_with(&PasswordPolicy::default(), &mut Broken).unwrap_err(),
            GeneratorError::Random
        );
    }

    /// One scripted draw below `n` per value: each takes four bytes, little endian.
    fn script_of(values: &[u32]) -> Script {
        Script(values.iter().flat_map(|v| v.to_le_bytes()).collect(), 0)
    }

    /// Default policy at length 4 (no look-alikes): the first picks are 'a', 'A', '2', '!'.
    /// Fisher-Yates then draws j in 0..=3, 0..=2, 0..=1 for i = 3, 2, 1.
    #[test]
    fn shuffle_indices_are_in_bounds_and_exact() {
        let p = PasswordPolicy {
            length: 4,
            ..PasswordPolicy::default()
        };
        let picks = [0u32; 4];
        let run = |js: [u32; 3]| {
            let all: Vec<u32> = picks.iter().chain(js.iter()).copied().collect();
            let mut src = script_of(&all);
            let out = generate_with(&p, &mut src).unwrap();
            assert_eq!(src.1, src.0.len(), "every scripted draw is consumed");
            out.expose().to_owned()
        };
        // The last index of each range: every swap is with itself, order unchanged.
        assert_eq!(run([3, 2, 1]), "aA2!");
        // The first index of each range.
        assert_eq!(run([0, 0, 0]), "A2!a");
        // Mixed: swap(3,1), swap(2,2), swap(1,0).
        assert_eq!(run([1, 2, 0]), "!a2A");
        // Values beyond the range wrap by modulo, never out of bounds: 7%4=3, 5%3=2, 3%2=1.
        assert_eq!(run([7, 5, 3]), "aA2!");
    }

    #[test]
    fn strength_is_none_for_nothing_and_grows_with_length_and_variety() {
        assert_eq!(estimate_strength(""), None);
        let level = |p: &str| estimate_strength(p).unwrap().strength;
        assert_eq!(level("abc"), Strength::Weak);
        assert_eq!(level("password"), Strength::Weak);
        assert_eq!(level("Tr0ub4dor&3"), Strength::Good);
        assert_eq!(level("v7#Kq2-mTz9!rLw4@Yc"), Strength::Strong);
        // A repeated character adds little.
        assert_eq!(level("aaaaaaaaaaaaaaaaaaaaaaaa"), Strength::Weak);
        // Longer is never weaker for the same kind of characters.
        assert!(level("correct horse battery staple") >= level("correct horse"));
        let estimate = estimate_strength("héllo wörld").unwrap();
        assert_eq!(estimate.length, 11, "characters, not bytes");
        assert_eq!(Strength::Strong.label(), "Strong");
        // A space (and any ASCII character that is not a letter or a digit) is in the 33-symbol
        // class, not the 100 class of "any other character".
        let bits = |p: &str| estimate_strength(p).unwrap().bits;
        let alphabet_of = |p: &str| {
            let n = estimate_strength(p).unwrap();
            (n.bits / p.chars().count() as f64).exp2().round() as u32
        };
        assert_eq!(alphabet_of("a b"), 59, "26 letters + 33");
        assert_eq!(alphabet_of("a\tb"), 59);
        assert_eq!(alphabet_of("a\u{7f}b"), 59);
        assert_eq!(alphabet_of("aé"), 126, "26 + 100");
        assert!(bits("      ") < bits("éééééé"));
    }

    #[test]
    fn generated_passwords_of_the_default_policy_are_strong() {
        let secret = generate_password(&PasswordPolicy::default()).unwrap();
        let estimate = estimate_strength(secret.expose()).unwrap();
        assert_eq!(estimate.strength, Strength::Strong);
        assert_eq!(estimate.length, 20);
    }
}
