use bstr::ByteSlice;

use grep_matcher::{LineMatchKind, Matcher};

use crate::{
    line_buffer::{BinaryDetection, DEFAULT_BUFFER_CAPACITY},
    lines::{self, LineStep},
    searcher::{Config, Range, Searcher},
    sink::{
        Sink, SinkContext, SinkContextKind, SinkError, SinkFinish, SinkMatch,
    },
};

pub(crate) enum SliceProbe {
    ZeroHits,
    Unseeded,
    Seeded(LineMatchKind),
}

enum FastMatchResult {
    Continue,
    Stop,
    SwitchToSlow,
}

#[derive(Debug)]
pub(crate) struct Core<'s, M: 's, S> {
    pub(crate) config: &'s Config,
    matcher: M,
    searcher: &'s Searcher,
    sink: S,
    binary: bool,
    pos: usize,
    absolute_byte_offset: u64,
    /// Absolute offset of the first binary byte, so that it stays valid when
    /// the buffer is rolled.
    binary_byte_offset: Option<u64>,
    line_number: Option<u64>,
    last_line_counted: usize,
    last_line_visited: usize,
    after_context_left: usize,
    has_sunk: bool,
    force_context_break: bool,
    before_ctx_checked_break: bool,
    in_invert_span_cont: bool,
    has_matched: bool,
    count: u64,
    /// Whether the sink may still accept `matched_lines_bulk`.
    try_bulk: bool,
}

#[doc(hidden)]
#[inline]
pub fn is_glibc_utf8(slice: &[u8]) -> bool {
    if slice.is_utf8() {
        return true;
    }
    let mut i = 0;
    let n = slice.len();
    while i < n {
        let b0 = slice[i];
        if b0 < 0x80 {
            i += 1;
            continue;
        }
        let need = match b0 {
            0xC2..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            0xF8..=0xFB => 5,
            0xFC..=0xFD => 6,
            _ => return false,
        };
        if i + need > n {
            return false;
        }
        let b1 = slice[i + 1];
        let b1_ok = match b0 {
            0xE0 => (0xA0..=0xBF).contains(&b1),
            0xED => (0x80..=0x9F).contains(&b1),
            0xF0 => (0x90..=0xBF).contains(&b1),
            0xF8 => (0x88..=0xBF).contains(&b1),
            0xFC => (0x84..=0xBF).contains(&b1),
            _ => (0x80..=0xBF).contains(&b1),
        };
        if !b1_ok {
            return false;
        }
        for k in 2..need {
            if !(0x80..=0xBF).contains(&slice[i + k]) {
                return false;
            }
        }
        i += need;
    }
    true
}

impl<'s, M: Matcher, S: Sink> Core<'s, M, S> {
    pub(crate) fn new(
        searcher: &'s Searcher,
        matcher: M,
        sink: S,
        binary: bool,
    ) -> Core<'s, M, S> {
        let line_number =
            if searcher.config.line_number { Some(1) } else { None };
        Self::new_with_offsets(searcher, matcher, sink, binary, 0, line_number)
    }

    pub(crate) fn new_with_offsets(
        searcher: &'s Searcher,
        matcher: M,
        sink: S,
        binary: bool,
        absolute_byte_offset: u64,
        line_number: Option<u64>,
    ) -> Core<'s, M, S> {
        let core = Core {
            config: &searcher.config,
            matcher,
            searcher,
            sink,
            binary,
            pos: 0,
            absolute_byte_offset,
            binary_byte_offset: None,
            line_number,
            last_line_counted: 0,
            last_line_visited: 0,
            after_context_left: 0,
            has_sunk: false,
            force_context_break: false,
            before_ctx_checked_break: false,
            in_invert_span_cont: false,
            has_matched: false,
            count: 0,
            try_bulk: searcher.config.max_matches.is_none()
                && searcher.config.max_context() == 0,
        };
        if !core.searcher.multi_line_with_matcher(&core.matcher) {
            if core.is_line_by_line_fast() {
                log::trace!("searcher core: will use fast line searcher");
            } else {
                log::trace!("searcher core: will use slow line searcher");
            }
        }
        core
    }

    pub(crate) fn pos(&self) -> usize {
        self.pos
    }

    pub(crate) fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    pub(crate) fn binary_byte_offset(&self) -> Option<u64> {
        self.binary_byte_offset
    }

    pub(crate) fn matched(
        &mut self,
        buf: &[u8],
        range: &Range,
    ) -> Result<bool, S::Error> {
        self.sink_matched(buf, range)
    }

    pub(crate) fn binary_data(
        &mut self,
        binary_byte_offset: u64,
    ) -> Result<bool, S::Error> {
        self.sink.binary_data(&self.searcher, binary_byte_offset)
    }

    fn is_match(&self, line: &[u8]) -> Result<bool, S::Error> {
        let line = lines::without_terminator(line, self.config.line_term);
        self.matcher.is_match(line).map_err(S::Error::error_message)
    }

    pub(crate) fn increment_count(&mut self) {
        self.count += 1;
    }

    pub(crate) fn find_raw(
        &self,
        slice: &[u8],
    ) -> Result<Option<Range>, S::Error> {
        self.matcher.find(slice).map_err(S::Error::error_message)
    }

    pub(crate) fn find(
        &mut self,
        slice: &[u8],
    ) -> Result<Option<Range>, S::Error> {
        if self.has_exceeded_match_limit() {
            return Ok(None);
        }
        match self.find_raw(slice)? {
            None => Ok(None),
            Some(m) => {
                self.count += 1;
                Ok(Some(m))
            }
        }
    }

    pub(crate) fn begin(&mut self) -> Result<bool, S::Error> {
        self.sink.begin(&self.searcher)
    }

    pub(crate) fn finish(
        &mut self,
        byte_count: u64,
        binary_byte_offset: Option<u64>,
    ) -> Result<(), S::Error> {
        self.sink.finish(
            &self.searcher,
            &SinkFinish { byte_count, binary_byte_offset },
        )
    }

    pub(crate) fn finish_slice(&mut self) -> Result<(), S::Error> {
        let searched = self.pos as u64;
        let byte_count = self
            .binary_byte_offset
            .map_or(searched, |i| searched.min(i - self.absolute_byte_offset));
        self.finish(byte_count, self.binary_byte_offset())
    }

    pub(crate) fn match_by_line(
        &mut self,
        buf: &[u8],
    ) -> Result<bool, S::Error> {
        self.match_by_line_seeded(buf, None)
    }

    pub(crate) fn match_by_line_seeded(
        &mut self,
        buf: &[u8],
        seed: Option<LineMatchKind>,
    ) -> Result<bool, S::Error> {
        if self.is_line_by_line_fast() {
            match self.match_by_line_fast(buf, seed)? {
                FastMatchResult::SwitchToSlow => self.match_by_line_slow(buf),
                FastMatchResult::Continue => Ok(true),
                FastMatchResult::Stop => Ok(false),
            }
        } else {
            self.match_by_line_slow(buf)
        }
    }

    pub(crate) fn roll(&mut self, buf: &[u8]) -> usize {
        let consumed = if self.config.max_context() == 0 {
            buf.len()
        } else if self.gnu_utf8_active() {
            let context_start = if self.config.before_context == 0 {
                buf.len()
            } else {
                lines::preceding(
                    buf,
                    self.config.line_term.as_byte(),
                    self.config.before_context - 1,
                )
            };
            if self.has_sunk && self.last_line_visited < context_start {
                self.force_context_break = true;
            }
            std::cmp::max(context_start, self.last_line_visited)
        } else {
            // It might seem like all we need to care about here is just
            // the "before context," but in order to sink the context
            // separator (when before_context==0 and after_context>0), we
            // need to know something about the position of the previous
            // line visited, even if we're at the beginning of the buffer.
            //
            // ... however, we only need to find the N preceding lines based
            // on before context. We can skip this (potentially costly, for
            // large values of N) step when before_context==0.
            let context_start = lines::preceding(
                buf,
                self.config.line_term.as_byte(),
                self.config.before_context,
            );
            let consumed =
                std::cmp::max(context_start, self.last_line_visited);
            consumed
        };
        self.count_lines(buf, consumed);
        self.absolute_byte_offset += consumed as u64;
        self.last_line_counted = 0;
        self.last_line_visited = 0;
        self.set_pos(buf.len() - consumed);
        consumed
    }

    pub(crate) fn detect_initial_binary(
        &mut self,
        slice: &[u8],
    ) -> Result<bool, S::Error> {
        let upto = slice.len().min(DEFAULT_BUFFER_CAPACITY);
        self.detect_binary(slice, &Range::new(0, upto))
    }

    pub(crate) fn detect_binary(
        &mut self,
        buf: &[u8],
        range: &Range,
    ) -> Result<bool, S::Error> {
        if !self.binary {
            return Ok(false);
        }
        if self.binary_byte_offset.is_some() {
            return Ok(self.config.binary.quit_byte().is_some());
        }
        let binary_byte = match self.config.binary.0 {
            BinaryDetection::Quit(b) => b,
            BinaryDetection::Convert(b) => b,
            _ => return Ok(false),
        };
        if let Some(i) = buf[*range].find_byte(binary_byte) {
            let offset =
                self.absolute_byte_offset + (range.start() + i) as u64;
            self.binary_byte_offset = Some(offset);
            if !self.binary_data(offset)? {
                return Ok(true);
            }
            Ok(self.config.binary.quit_byte().is_some())
        } else {
            Ok(false)
        }
    }

    /// Whether `detect_binary` would return `false`, without recording an
    /// offset, for every part of `range`.
    fn adds_no_binary(&self, buf: &[u8], range: &Range) -> bool {
        let (BinaryDetection::Quit(byte) | BinaryDetection::Convert(byte)) =
            self.config.binary.0
        else {
            return true;
        };
        if !self.binary {
            true
        } else if self.binary_byte_offset.is_some() {
            self.config.binary.quit_byte().is_none()
        } else {
            buf[*range].find_byte(byte).is_none()
        }
    }

    pub(crate) fn before_context_by_line(
        &mut self,
        buf: &[u8],
        upto: usize,
    ) -> Result<bool, S::Error> {
        if self.config.before_context == 0 || self.last_line_visited >= upto {
            return Ok(true);
        }
        let range = Range::new(self.last_line_visited, upto);
        if range.is_empty() {
            return Ok(true);
        }
        let before_context_start = range.start()
            + lines::preceding(
                &buf[range],
                self.config.line_term.as_byte(),
                self.config.before_context - 1,
            );

        let range = Range::new(before_context_start, range.end());
        let mut stepper = LineStep::new(
            self.config.line_term.as_byte(),
            range.start(),
            range.end(),
        );
        if self.gnu_utf8_active() {
            if !self.sink_break_context(range.start())? {
                return Ok(false);
            }
            self.before_ctx_checked_break = true;
            while let Some(line) = stepper.next_match(buf) {
                if !is_glibc_utf8(&buf[line]) {
                    if !self.sink.utf8_binary_line(&self.searcher)? {
                        return Ok(false);
                    }
                    continue;
                }
                if !self.sink_context_line(
                    buf,
                    &line,
                    SinkContextKind::Before,
                )? {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        while let Some(line) = stepper.next_match(buf) {
            if !self.sink_break_context(line.start())? {
                return Ok(false);
            }
            if !self.sink_context_line(buf, &line, SinkContextKind::Before)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(crate) fn after_context_by_line(
        &mut self,
        buf: &[u8],
        upto: usize,
    ) -> Result<bool, S::Error> {
        if self.after_context_left == 0 || self.last_line_visited >= upto {
            return Ok(true);
        }
        let exceeded_match_limit = self.has_exceeded_match_limit();
        let range = Range::new(self.last_line_visited, upto);
        let mut stepper = LineStep::new(
            self.config.line_term.as_byte(),
            range.start(),
            range.end(),
        );
        while let Some(line) = stepper.next_match(buf) {
            if !self.config.strict_after_context_on_limit
                && exceeded_match_limit
                && !(self.config.invert_match
                    && self.searcher.multi_line_with_matcher(&self.matcher))
                && self.is_match(&buf[line])? != self.config.invert_match
            {
                let after_context_left = self.after_context_left;
                self.set_pos(line.end());
                if !self.sink_matched(buf, &line)? {
                    return Ok(false);
                }
                self.after_context_left = after_context_left - 1;
            } else if !self.sink_context_line(
                buf,
                &line,
                SinkContextKind::After,
            )? {
                return Ok(false);
            }
            if self.after_context_left == 0 {
                break;
            }
        }
        Ok(true)
    }

    pub(crate) fn other_context_by_line(
        &mut self,
        buf: &[u8],
        upto: usize,
    ) -> Result<bool, S::Error> {
        let range = Range::new(self.last_line_visited, upto);
        let mut stepper = LineStep::new(
            self.config.line_term.as_byte(),
            range.start(),
            range.end(),
        );
        while let Some(line) = stepper.next_match(buf) {
            if !self.sink_context_line(buf, &line, SinkContextKind::Other)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn match_by_line_slow(&mut self, buf: &[u8]) -> Result<bool, S::Error> {
        debug_assert!(!self.searcher.multi_line_with_matcher(&self.matcher));

        let range = Range::new(self.pos(), buf.len());
        let mut stepper = LineStep::new(
            self.config.line_term.as_byte(),
            range.start(),
            range.end(),
        );
        self.in_invert_span_cont = false;
        while let Some(line) = stepper.next_match(buf) {
            let exhausted = self.has_exceeded_match_limit()
                && self.after_context_left == 0;
            if exhausted && !self.config.passthru {
                self.in_invert_span_cont = false;
                return Ok(false);
            }
            let matched = !exhausted && self.is_match(&buf[line])?;
            self.set_pos(line.end());

            let success = !self.has_exceeded_match_limit()
                && matched != self.config.invert_match;
            if success {
                self.has_matched = true;
                self.count += 1;
                if !self.in_invert_span_cont {
                    if self.gnu_utf8_active()
                        && self.config.max_context() > 0
                        && !self.after_context_by_line(buf, line.start())?
                    {
                        self.in_invert_span_cont = false;
                        return Ok(false);
                    }
                    if !self.before_context_by_line(buf, line.start())? {
                        self.in_invert_span_cont = false;
                        return Ok(false);
                    }
                }
                if !self.sink_matched(buf, &line)? {
                    self.in_invert_span_cont = false;
                    return Ok(false);
                }
                if self.config.invert_match {
                    self.in_invert_span_cont = true;
                }
            } else {
                self.in_invert_span_cont = false;
                if self.after_context_left >= 1 {
                    if self.gnu_utf8_active() {
                        if !self.after_context_by_line(buf, line.end())? {
                            return Ok(false);
                        }
                    } else if !self.sink_context_line(
                        buf,
                        &line,
                        SinkContextKind::After,
                    )? {
                        return Ok(false);
                    }
                } else if self.config.passthru
                    && !self.sink_context_line(
                        buf,
                        &line,
                        SinkContextKind::Other,
                    )?
                {
                    return Ok(false);
                }
            }
            if self.config.stop_on_nonmatch && !success && self.has_matched {
                self.in_invert_span_cont = false;
                return Ok(false);
            }
        }
        self.in_invert_span_cont = false;
        if self.gnu_utf8_active()
            && !self.after_context_by_line(buf, buf.len())?
        {
            return Ok(false);
        }
        Ok(true)
    }

    fn match_by_line_fast(
        &mut self,
        buf: &[u8],
        mut seed: Option<LineMatchKind>,
    ) -> Result<FastMatchResult, S::Error> {
        use FastMatchResult::*;

        debug_assert!(!self.config.passthru);
        while !buf[self.pos()..].is_empty() {
            if self.has_exceeded_match_limit() && self.after_context_left == 0
            {
                break;
            }
            if self.config.stop_on_nonmatch && self.has_matched {
                return Ok(SwitchToSlow);
            }
            if self.config.invert_match {
                if !self.match_by_line_fast_invert(buf)? {
                    return Ok(Stop);
                }
            } else if let Some(line) =
                self.find_by_line_fast(buf, &mut seed)?
            {
                self.has_matched = true;
                self.count += 1;
                if self.config.max_context() > 0 {
                    if !self.after_context_by_line(buf, line.start())? {
                        return Ok(Stop);
                    }
                    if !self.before_context_by_line(buf, line.start())? {
                        return Ok(Stop);
                    }
                }
                self.set_pos(line.end());
                if !self.sink_matched(buf, &line)? {
                    return Ok(Stop);
                }
            } else {
                break;
            }
        }
        if !self.after_context_by_line(buf, buf.len())? {
            return Ok(Stop);
        }
        if self.has_exceeded_match_limit() && self.after_context_left == 0 {
            return Ok(Stop);
        }
        self.set_pos(buf.len());
        Ok(Continue)
    }

    #[inline(always)]
    fn match_by_line_fast_invert(
        &mut self,
        buf: &[u8],
    ) -> Result<bool, S::Error> {
        assert!(self.config.invert_match);

        if self.has_exceeded_match_limit() {
            let end = buf.len();
            let ok = self.after_context_by_line(buf, end)?;
            self.set_pos(end);
            return Ok(ok);
        }

        let invert_match = match self.find_by_line_fast(buf, &mut None)? {
            None => {
                let range = Range::new(self.pos(), buf.len());
                self.set_pos(range.end());
                range
            }
            Some(line) => {
                let range = Range::new(self.pos(), line.start());
                self.set_pos(line.end());
                range
            }
        };
        if invert_match.is_empty() {
            return Ok(true);
        }
        self.has_matched = true;
        if !self.after_context_by_line(buf, invert_match.start())? {
            return Ok(false);
        }
        if !self.before_context_by_line(buf, invert_match.start())? {
            return Ok(false);
        }
        let no_binary = self.adds_no_binary(buf, &invert_match);
        if self.try_bulk && no_binary && !self.gnu_utf8_active() {
            let (span, term) =
                (&buf[invert_match], self.config.line_term.as_byte());
            let lines =
                lines::count(span, term) + u64::from(!span.ends_with(&[term]));
            if let Some(keepgoing) =
                self.sink.matched_lines_bulk(self.searcher, lines)
            {
                self.count += lines;
                self.last_line_visited = invert_match.end();
                self.has_sunk = true;
                return keepgoing;
            }
            self.try_bulk = false;
        }
        let mut stepper = LineStep::new(
            self.config.line_term.as_byte(),
            invert_match.start(),
            invert_match.end(),
        );
        self.in_invert_span_cont = false;
        while let Some(line) = stepper.next_match(buf) {
            if self.has_exceeded_match_limit() {
                self.in_invert_span_cont = false;
                return Ok(true);
            }
            self.count += 1;
            if (!no_binary && self.detect_binary(buf, &line)?)
                || !self.sink_matched_text(buf, &line)?
            {
                self.in_invert_span_cont = false;
                return Ok(false);
            }
            self.in_invert_span_cont = true;
        }
        self.in_invert_span_cont = false;
        Ok(true)
    }

    #[inline(always)]
    fn find_by_line_fast(
        &mut self,
        buf: &[u8],
        seed: &mut Option<LineMatchKind>,
    ) -> Result<Option<Range>, S::Error> {
        debug_assert!(!self.searcher.multi_line_with_matcher(&self.matcher));
        debug_assert!(self.is_line_by_line_fast());

        let mut pos = self.pos();
        while !buf[pos..].is_empty() {
            if self.has_exceeded_match_limit() {
                return Ok(None);
            }
            let cand = match seed.take() {
                Some(kind) => Ok(Some(kind)),
                None => self.matcher.find_candidate_line(&buf[pos..]),
            };
            match cand {
                Err(err) => return Err(S::Error::error_message(err)),
                Ok(None) => return Ok(None),
                Ok(Some(LineMatchKind::Confirmed(i))) => {
                    let line = lines::locate(
                        buf,
                        self.config.line_term.as_byte(),
                        Range::zero(i).offset(pos),
                    );
                    // If we matched beyond the end of the buffer, then we
                    // don't report this as a match.
                    if line.start() == buf.len() {
                        pos = buf.len();
                        continue;
                    }
                    return Ok(Some(line));
                }
                Ok(Some(LineMatchKind::Candidate(i))) => {
                    let line = lines::locate(
                        buf,
                        self.config.line_term.as_byte(),
                        Range::zero(i).offset(pos),
                    );
                    // As above. The empty string there is not a line.
                    if line.start() == buf.len() {
                        pos = buf.len();
                        continue;
                    }
                    if self.is_match(&buf[line])? {
                        return Ok(Some(line));
                    }
                    pos = line.end();
                }
            }
        }
        Ok(None)
    }

    #[inline(always)]
    fn gnu_utf8_active(&self) -> bool {
        self.config.gnu_utf8_line_check
            && (self.config.binary.convert_byte().is_some()
                || self.config.binary.quit_byte().is_some()
                || self.config.line_term.as_byte() == 0)
    }

    #[inline]
    fn sink_gnu_utf8_binary_match(&mut self) -> Result<bool, S::Error> {
        if !self.sink.utf8_binary_line(&self.searcher)? {
            return Ok(false);
        }
        self.has_sunk = true;
        self.after_context_left = self.config.after_context;
        if self.config.after_context == 0
            && self.config.before_context > 0
            && self.last_line_visited == 0
        {
            self.force_context_break = true;
        }
        Ok(true)
    }

    #[inline(always)]
    fn sink_matched(
        &mut self,
        buf: &[u8],
        range: &Range,
    ) -> Result<bool, S::Error> {
        if self.binary && self.detect_binary(buf, range)? {
            return Ok(false);
        }
        self.sink_matched_text(buf, range)
    }

    /// `sink_matched` for a line already checked for binary data.
    #[inline(always)]
    fn sink_matched_text(
        &mut self,
        buf: &[u8],
        range: &Range,
    ) -> Result<bool, S::Error> {
        let already_checked_break =
            std::mem::replace(&mut self.before_ctx_checked_break, false)
                || self.in_invert_span_cont;
        if !already_checked_break && !self.sink_break_context(range.start())? {
            return Ok(false);
        }
        if self.gnu_utf8_active() && !is_glibc_utf8(&buf[*range]) {
            return self.sink_gnu_utf8_binary_match();
        }
        self.count_lines(buf, range.start());
        if self.config.gnu_utf8_only_match_check && !self.config.invert_match {
            let trimmed_len =
                lines::without_terminator(&buf[*range], self.config.line_term)
                    .len();
            let capped = &buf[..range.start() + trimmed_len];
            if let Some(m0) = self
                .matcher
                .find_at(capped, range.start())
                .map_err(S::Error::error_message)?
            {
                if m0.start() < range.end()
                    && !is_glibc_utf8(&capped[m0.start()..m0.end()])
                {
                    self.searcher.set_gnu_only_matching_binary_hit();
                    return self.sink_gnu_utf8_binary_match();
                }
            }
        }
        let offset = self.absolute_byte_offset + range.start() as u64;
        let linebuf = &buf[*range];
        let keepgoing = self.sink.matched(
            &self.searcher,
            &SinkMatch {
                line_term: self.config.line_term,
                bytes: linebuf,
                absolute_byte_offset: offset,
                line_number: self.line_number,
                buffer: buf,
                bytes_range_in_buffer: range.start()..range.end(),
            },
        )?;
        if !keepgoing {
            return Ok(false);
        }
        self.last_line_visited = range.end();
        self.after_context_left = self.config.after_context;
        self.has_sunk = true;
        self.force_context_break = false;
        Ok(true)
    }

    fn sink_context_line(
        &mut self,
        buf: &[u8],
        range: &Range,
        kind: SinkContextKind,
    ) -> Result<bool, S::Error> {
        let is_after = kind == SinkContextKind::After;
        if is_after {
            assert!(self.after_context_left >= 1);
        }
        if self.binary && self.detect_binary(buf, range)? {
            return Ok(false);
        }
        if is_after && self.gnu_utf8_active() && !is_glibc_utf8(&buf[*range]) {
            if !self.sink.utf8_binary_line(&self.searcher)? {
                return Ok(false);
            }
            self.after_context_left = 0;
            return Ok(true);
        }
        self.count_lines(buf, range.start());
        let offset = self.absolute_byte_offset + range.start() as u64;
        if !self.sink.context(
            &self.searcher,
            &SinkContext {
                #[cfg(test)]
                line_term: self.config.line_term,
                bytes: &buf[*range],
                kind,
                absolute_byte_offset: offset,
                line_number: self.line_number,
            },
        )? {
            return Ok(false);
        }
        self.last_line_visited = range.end();
        if is_after {
            self.after_context_left -= 1;
        }
        self.has_sunk = true;
        Ok(true)
    }

    fn sink_break_context(
        &mut self,
        start_of_line: usize,
    ) -> Result<bool, S::Error> {
        let is_gap =
            self.force_context_break || self.last_line_visited < start_of_line;
        self.force_context_break = false;
        let any_context =
            self.config.before_context > 0 || self.config.after_context > 0;

        if !any_context || !self.has_sunk || !is_gap {
            Ok(true)
        } else {
            self.sink.context_break(&self.searcher)
        }
    }

    fn count_lines(&mut self, buf: &[u8], upto: usize) {
        if let Some(ref mut line_number) = self.line_number {
            if self.last_line_counted >= upto {
                return;
            }
            let slice = &buf[self.last_line_counted..upto];
            *line_number +=
                lines::count(slice, self.config.line_term.as_byte());
            self.last_line_counted = upto;
        }
    }

    fn is_line_by_line_fast(&self) -> bool {
        debug_assert!(!self.searcher.multi_line_with_matcher(&self.matcher));
        // The fast inverted search sinks whole spans of lines at once, so it
        // would skip past the matching line that `stop_on_nonmatch` stops at.
        !self.config.passthru
            && !(self.config.stop_on_nonmatch
                && (self.has_matched || self.config.invert_match))
            && self.searcher.matcher_is_single_line(&self.matcher)
    }

    pub(crate) fn has_exceeded_match_limit(&self) -> bool {
        self.config.max_matches.is_some_and(|limit| self.count >= limit)
    }

    #[inline]
    pub(crate) fn probe_slice(
        &self,
        slice: &[u8],
    ) -> Result<SliceProbe, S::Error> {
        if self.config.invert_match
            || self.sink.binary_offset_needed_without_match()
            || !self.is_line_by_line_fast()
            || self.has_exceeded_match_limit()
        {
            return Ok(SliceProbe::Unseeded);
        }
        match self.matcher.find_candidate_line(slice) {
            Err(err) => Err(S::Error::error_message(err)),
            Ok(None) => Ok(SliceProbe::ZeroHits),
            Ok(Some(kind)) => Ok(SliceProbe::Seeded(kind)),
        }
    }
}
