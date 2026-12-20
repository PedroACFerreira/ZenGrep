use std::io::{self, IsTerminal, Write};

use termcolor::HyperlinkSpec;

/// Returns a possibly buffered writer to stdout for the given color choice.
///
/// The writer returned is either line buffered or block buffered. The decision
/// between these two is made automatically based on whether a tty is attached
/// to stdout or not. If a tty is attached, then line buffering is used.
/// Otherwise, block buffering is used. In general, block buffering is more
/// efficient, but may increase the time it takes for the end user to see the
/// first bits of output.
///
/// If you need more fine grained control over the buffering mode, then use one
/// of `stdout_buffered_line` or `stdout_buffered_block`.
///
/// The color choice given is passed along to the underlying writer. To
/// completely disable colors in all cases, use `ColorChoice::Never`.
pub fn stdout(color_choice: termcolor::ColorChoice) -> StandardStream {
    if std::io::stdout().is_terminal() {
        stdout_buffered_line(color_choice)
    } else {
        stdout_buffered_block(color_choice)
    }
}

/// Returns a line buffered writer to stdout for the given color choice.
///
/// This writer is useful when printing results directly to a tty such that
/// users see output as soon as it's written. The downside of this approach
/// is that it can be slower, especially when there is a lot of output.
///
/// You might consider using [`stdout`] instead, which chooses the buffering
/// strategy automatically based on whether stdout is connected to a tty.
pub fn stdout_buffered_line(
    color_choice: termcolor::ColorChoice,
) -> StandardStream {
    let out = termcolor::StandardStream::stdout(color_choice);
    StandardStream {
        kind: StandardStreamKind::LineBuffered(out),
        had_write_error: false,
    }
}

/// Returns a block buffered writer to stdout for the given color choice.
///
/// This writer is useful when printing results to a file since it amortizes
/// the cost of writing data. The downside of this approach is that it can
/// increase the latency of display output when writing to a tty.
///
/// You might consider using [`stdout`] instead, which chooses the buffering
/// strategy automatically based on whether stdout is connected to a tty.
pub fn stdout_buffered_block(
    color_choice: termcolor::ColorChoice,
) -> StandardStream {
    let plain_uncolored = color_choice == termcolor::ColorChoice::Never
        || (color_choice == termcolor::ColorChoice::Auto
            && !std::io::stdout().is_terminal());
    if plain_uncolored {
        return StandardStream {
            kind: StandardStreamKind::PlainBlockBuffered(PlainStdoutBuf::new()),
            had_write_error: false,
        };
    }
    let out = termcolor::BufferedStandardStream::stdout(color_choice);
    StandardStream {
        kind: StandardStreamKind::BlockBuffered(out),
        had_write_error: false,
    }
}

const PLAIN_BLOCK_CAP: usize = 64 * 1024;

#[derive(Debug)]
struct PlainStdoutBuf {
    buf: Vec<u8>,
}

impl PlainStdoutBuf {
    #[inline]
    fn new() -> Self {
        Self { buf: Vec::new() }
    }

    #[inline]
    fn write_all_buf(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        if self.buf.capacity() == 0 && data.len() < PLAIN_BLOCK_CAP {
            self.buf.reserve(PLAIN_BLOCK_CAP);
        }
        if data.len() <= PLAIN_BLOCK_CAP.saturating_sub(self.buf.len()) {
            self.buf.extend_from_slice(data);
            return Ok(());
        }
        self.write_slow(data)
    }

    #[cold]
    #[inline(never)]
    fn write_slow(&mut self, data: &[u8]) -> io::Result<()> {
        let mut out = io::stdout().lock();
        if !self.buf.is_empty() {
            let res = out.write_all(&self.buf);
            self.buf.clear();
            res?;
        }
        if data.len() >= PLAIN_BLOCK_CAP {
            out.write_all(data)?;
            return out.flush();
        }
        out.flush()?;
        if self.buf.capacity() < PLAIN_BLOCK_CAP {
            self.buf.reserve(PLAIN_BLOCK_CAP - self.buf.len());
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    fn flush_buf(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut out = io::stdout().lock();
        let res = out.write_all(&self.buf);
        self.buf.clear();
        res?;
        out.flush()
    }
}

impl Drop for PlainStdoutBuf {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            let _ = self.flush_buf();
        }
    }
}

/// A writer that supports coloring with either line or block buffering.
#[derive(Debug)]
pub struct StandardStream {
    kind: StandardStreamKind,
    had_write_error: bool,
}

impl StandardStream {
    /// Returns and clears whether an underlying stdout write/flush failed.
    #[inline]
    pub fn take_write_error_flag(&mut self) -> bool {
        std::mem::replace(&mut self.had_write_error, false)
    }
}

#[derive(Debug)]
enum StandardStreamKind {
    LineBuffered(termcolor::StandardStream),
    BlockBuffered(termcolor::BufferedStandardStream),
    PlainBlockBuffered(PlainStdoutBuf),
}

impl io::Write for StandardStream {
    #[inline]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.write(buf),
            BlockBuffered(ref mut w) => w.write(buf),
            PlainBlockBuffered(ref mut w) => {
                w.write_all_buf(buf).map(|()| buf.len())
            }
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }

    #[inline]
    fn write_all(&mut self, buf: &[u8]) -> io::Result<()> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.write_all(buf),
            BlockBuffered(ref mut w) => w.write_all(buf),
            PlainBlockBuffered(ref mut w) => w.write_all_buf(buf),
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.flush(),
            BlockBuffered(ref mut w) => w.flush(),
            PlainBlockBuffered(ref mut w) => w.flush_buf(),
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }
}

impl termcolor::WriteColor for StandardStream {
    #[inline]
    fn supports_color(&self) -> bool {
        use self::StandardStreamKind::*;

        match self.kind {
            LineBuffered(ref w) => w.supports_color(),
            BlockBuffered(ref w) => w.supports_color(),
            PlainBlockBuffered(_) => false,
        }
    }

    #[inline]
    fn supports_hyperlinks(&self) -> bool {
        use self::StandardStreamKind::*;

        match self.kind {
            LineBuffered(ref w) => w.supports_hyperlinks(),
            BlockBuffered(ref w) => w.supports_hyperlinks(),
            PlainBlockBuffered(_) => false,
        }
    }

    #[inline]
    fn set_color(&mut self, spec: &termcolor::ColorSpec) -> io::Result<()> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.set_color(spec),
            BlockBuffered(ref mut w) => w.set_color(spec),
            PlainBlockBuffered(_) => Ok(()),
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }

    #[inline]
    fn set_hyperlink(&mut self, link: &HyperlinkSpec) -> io::Result<()> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.set_hyperlink(link),
            BlockBuffered(ref mut w) => w.set_hyperlink(link),
            PlainBlockBuffered(_) => Ok(()),
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }

    #[inline]
    fn reset(&mut self) -> io::Result<()> {
        use self::StandardStreamKind::*;

        let res = match self.kind {
            LineBuffered(ref mut w) => w.reset(),
            BlockBuffered(ref mut w) => w.reset(),
            PlainBlockBuffered(_) => Ok(()),
        };
        if res.is_err() {
            self.had_write_error = true;
        }
        res
    }

    #[inline]
    fn is_synchronous(&self) -> bool {
        use self::StandardStreamKind::*;

        match self.kind {
            LineBuffered(ref w) => w.is_synchronous(),
            BlockBuffered(ref w) => w.is_synchronous(),
            PlainBlockBuffered(_) => false,
        }
    }
}
