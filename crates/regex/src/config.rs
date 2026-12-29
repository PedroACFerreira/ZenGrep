use {
    grep_matcher::{ByteSet, LineTerminator},
    regex_automata::meta::Regex,
    regex_syntax::{
        ast,
        hir::{self, Hir},
    },
};

use crate::{
    ast::AstAnalysis, ban, error::Error, non_matching::non_matching_bytes,
    strip::strip_from_match,
};

/// Config represents the configuration of a regex matcher in this crate.
#[derive(Clone, Debug)]
pub(crate) struct Config {
    pub(crate) case_insensitive: bool,
    pub(crate) case_smart: bool,
    pub(crate) multi_line: bool,
    pub(crate) dot_matches_new_line: bool,
    pub(crate) swap_greed: bool,
    pub(crate) ignore_whitespace: bool,
    pub(crate) unicode: bool,
    pub(crate) octal: bool,
    pub(crate) size_limit: usize,
    pub(crate) dfa_size_limit: usize,
    pub(crate) nest_limit: u32,
    pub(crate) line_terminator: Option<LineTerminator>,
    pub(crate) ban: Option<u8>,
    pub(crate) crlf: bool,
    pub(crate) word: bool,
    pub(crate) fixed_strings: bool,
    pub(crate) whole_line: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            case_insensitive: false,
            case_smart: false,
            multi_line: false,
            dot_matches_new_line: false,
            swap_greed: false,
            ignore_whitespace: false,
            unicode: true,
            octal: false,
            size_limit: 100 * (1 << 20),
            dfa_size_limit: 2 * (1 << 20),
            nest_limit: 250,
            line_terminator: None,
            ban: None,
            crlf: false,
            word: false,
            fixed_strings: false,
            whole_line: false,
        }
    }
}

impl Config {
    /// Use this configuration to build an HIR from the given patterns.
    pub(crate) fn build_many<P: AsRef<str>>(
        &self,
        patterns: &[P],
    ) -> Result<ConfiguredHIR, Error> {
        ConfiguredHIR::new(self.clone(), patterns)
    }

    /// Accounting for the `smart_case` config knob, return true if and only if
    /// this pattern should be matched case insensitively.
    fn is_case_insensitive(&self, analysis: &AstAnalysis) -> bool {
        self.case_insensitive
            || (self.case_smart
                && analysis.any_literal()
                && !analysis.any_uppercase())
    }

    /// Returns whether the given patterns can be assembled directly into an
    /// alternation of `hir::Literal` values without AST parsing/translation.
    fn is_fixed_strings<P: AsRef<str>>(&self, patterns: &[P]) -> bool {
        if self.case_insensitive
            || (!self.fixed_strings && self.ignore_whitespace)
        {
            return false;
        }
        if !self.fixed_strings
            && patterns.iter().any(|p| {
                p.as_ref().chars().any(regex_syntax::is_meta_character)
            })
        {
            return false;
        }
        if self.case_smart {
            let any_non_empty =
                patterns.iter().any(|p| !p.as_ref().is_empty());
            let any_upper = patterns
                .iter()
                .any(|p| p.as_ref().chars().any(char::is_uppercase));
            if any_non_empty && !any_upper {
                return false;
            }
        }
        if let Some(ban) = self.ban
            && patterns.iter().any(|p| p.as_ref().as_bytes().contains(&ban))
        {
            return false;
        }
        self.line_terminator.is_none_or(|lt| {
            !patterns.iter().any(|p| has_line_terminator(lt, p.as_ref()))
        })
    }

    fn ast_parser(&self) -> ast::parse::Parser {
        ast::parse::ParserBuilder::new()
            .nest_limit(self.nest_limit)
            .octal(self.octal)
            .ignore_whitespace(self.ignore_whitespace && !self.fixed_strings)
            .build()
    }

    /// Whether `pattern` ends inside a `(?x)` comment, which would swallow the
    /// `)` of a group wrapped around it unless a newline ends the comment.
    ///
    /// Only the parser knows whether a `#` starts a comment, but it is asked
    /// solely about patterns that could have one on their last line.
    fn ends_in_comment(&self, pattern: &str) -> bool {
        let last_line = pattern.rsplit('\n').next().unwrap_or(pattern);
        if !last_line.contains('#')
            || !(self.ignore_whitespace || pattern.contains("(?"))
        {
            return false;
        }
        let probe = format!("(?:{pattern}\n)");
        self.ast_parser().parse_with_comments(&probe).is_ok_and(|parsed| {
            let end = probe.len() - 1;
            parsed.comments.iter().any(|c| c.span.end.offset == end)
        })
    }
}

/// A "configured" HIR expression, which is aware of the configuration which
/// produced this HIR.
#[derive(Clone, Debug)]
pub(crate) struct ConfiguredHIR {
    config: Config,
    hir: Hir,
}

impl ConfiguredHIR {
    /// Parse the given patterns into a single HIR expression that represents
    /// an alternation of the patterns given.
    fn new<P: AsRef<str>>(
        mut config: Config,
        patterns: &[P],
    ) -> Result<ConfiguredHIR, Error> {
        let hir = if config.is_fixed_strings(patterns) {
            if patterns.len() == 1 {
                Hir::literal(patterns[0].as_ref().as_bytes())
            } else {
                let alts: Vec<Hir> = patterns
                    .iter()
                    .map(|p| Hir::literal(p.as_ref().as_bytes()))
                    .collect();
                log::debug!(
                    "assembling HIR from {} fixed literals",
                    alts.len()
                );
                Hir::alternation(alts)
            }
        } else {
            Self::parse_non_fixed_hir(&mut config, patterns)?
        };
        Ok(ConfiguredHIR { config, hir })
    }

    #[inline(never)]
    fn parse_non_fixed_hir<P: AsRef<str>>(
        config: &mut Config,
        patterns: &[P],
    ) -> Result<Hir, Error> {
        let cap: usize = patterns.iter().map(|p| p.as_ref().len() + 6).sum();
        let mut pattern = String::with_capacity(cap);
        for (i, p) in patterns.iter().enumerate() {
            if i > 0 {
                pattern.push('|');
            }
            pattern.push_str("(?:");
            if config.fixed_strings {
                regex_syntax::escape_into(p.as_ref(), &mut pattern);
            } else {
                pattern.push_str(p.as_ref());
                if config.ends_in_comment(p.as_ref()) {
                    pattern.push('\n');
                }
            }
            pattern.push(')');
        }
        let ast =
            config.ast_parser().parse(&pattern).map_err(Error::generic)?;
        let analysis = AstAnalysis::from_ast(&ast);
        config.case_insensitive = config.is_case_insensitive(&analysis);
        let mut hir = hir::translate::TranslatorBuilder::new()
            .utf8(false)
            .case_insensitive(config.case_insensitive)
            .multi_line(config.multi_line)
            .dot_matches_new_line(config.dot_matches_new_line)
            .crlf(config.crlf)
            .swap_greed(config.swap_greed)
            .unicode(config.unicode)
            .build()
            .translate(&pattern, &ast)
            .map_err(Error::generic)?;
        if let Some(byte) = config.ban {
            ban::check(&hir, byte)?;
        }
        if let Some(line_term) = config.line_terminator {
            hir = strip_from_match(hir, line_term)?;
        }
        Ok(hir)
    }

    /// Return a reference to the underlying configuration.
    pub(crate) fn config(&self) -> &Config {
        &self.config
    }

    /// Return a reference to the underlying HIR.
    pub(crate) fn hir(&self) -> &Hir {
        &self.hir
    }

    fn build_meta_regex(
        &self,
        mut meta: regex_automata::meta::Config,
    ) -> Result<Regex, Error> {
        meta = meta
            .utf8_empty(false)
            .nfa_size_limit(Some(self.config.size_limit));
        if let Some(line_term) = self.config.line_terminator
            && !line_term.is_crlf()
        {
            meta = meta.line_terminator(line_term.as_byte());
        }
        Regex::builder()
            .configure(meta)
            .build_from_hir(&self.hir)
            .map_err(Error::regex)
    }

    /// Convert this HIR to a regex that can be used for matching.
    pub(crate) fn to_regex(&self) -> Result<Regex, Error> {
        self.to_regex_opts(false)
    }

    /// Convert this HIR to a regex, skipping eager dense-DFA construction
    /// when ZenGrep's external SIMD prefilter already screens the haystack.
    #[inline(never)]
    pub(crate) fn to_regex_opts(
        &self,
        has_external_simd_prefilter: bool,
    ) -> Result<Regex, Error> {
        self.build_meta_regex(
            Regex::config()
                .onepass_size_limit(Some(if has_external_simd_prefilter {
                    256 * 1024
                } else {
                    10 * (1 << 20)
                }))
                .dfa(!has_external_simd_prefilter)
                .dfa_size_limit(Some(256 * 1024))
                .dfa_state_limit(Some(512))
                .hybrid_cache_capacity(if has_external_simd_prefilter {
                    self.config.dfa_size_limit.min(128 * 1024)
                } else {
                    self.config.dfa_size_limit
                }),
        )
    }

    /// Convert this HIR to a leftmost-longest (`MatchKind::All`) regex when
    /// supported, falling back to `to_regex()` if lazy quantifiers are present.
    pub(crate) fn to_regex_longest(&self) -> Result<Regex, Error> {
        self.build_meta_regex(
            Regex::config()
                .match_kind(regex_automata::MatchKind::All)
                .onepass_size_limit(Some(10 * (1 << 20)))
                .dfa_size_limit(Some(1 << 20))
                .dfa_state_limit(Some(1_000))
                .hybrid_cache_capacity(self.config.dfa_size_limit),
        )
        .or_else(|_| self.to_regex())
    }

    /// Compute the set of non-matching bytes for this HIR expression.
    pub(crate) fn non_matching_bytes(&self) -> ByteSet {
        non_matching_bytes(&self.hir)
    }

    /// Returns the line terminator configured on this expression, disabled
    /// when haystack-boundary anchors (`\A`/`\z`) are present (ripgrep #2260).
    pub(crate) fn line_terminator(&self) -> Option<LineTerminator> {
        if self.hir.properties().look_set().contains_anchor_haystack() {
            None
        } else {
            self.config.line_terminator
        }
    }

    /// Turns this configured HIR into an equivalent one matching full lines.
    pub(crate) fn into_whole_line(self) -> ConfiguredHIR {
        let (start, end) = if self.config.crlf {
            (hir::Look::StartCRLF, hir::Look::EndCRLF)
        } else {
            (hir::Look::StartLF, hir::Look::EndLF)
        };
        let hir =
            Hir::concat(vec![Hir::look(start), self.hir, Hir::look(end)]);
        ConfiguredHIR { config: self.config, hir }
    }

    /// Turns this configured HIR into an equivalent one matching on word boundaries.
    pub(crate) fn into_word(self) -> ConfiguredHIR {
        let (start, end) = if self.config.unicode {
            (hir::Look::WordStartHalfUnicode, hir::Look::WordEndHalfUnicode)
        } else {
            (hir::Look::WordStartHalfAscii, hir::Look::WordEndHalfAscii)
        };
        let hir =
            Hir::concat(vec![Hir::look(start), self.hir, Hir::look(end)]);
        ConfiguredHIR { config: self.config, hir }
    }
}

/// Returns true if the given literal string contains any byte from `lineterm`.
fn has_line_terminator(lineterm: LineTerminator, literal: &str) -> bool {
    if lineterm.is_crlf() {
        literal.as_bytes().iter().any(|&b| b == b'\r' || b == b'\n')
    } else {
        literal.as_bytes().contains(&lineterm.as_byte())
    }
}
