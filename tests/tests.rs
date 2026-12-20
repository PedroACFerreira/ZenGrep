// Macros useful for testing.
#[macro_use]
mod macros;

// Corpora.
mod hay;
// Utilities for making tests nicer to read and easier to write.
mod util;

// Tests for ripgrep's handling of binary files.
mod binary;
// Tests related to most features in ripgrep. If you're adding something new
// to ripgrep, tests should probably go in here.
mod feature;
// Tests for ripgrep's handling of input sources.
mod input;
// Tests for ripgrep's JSON format.
mod json;
// Miscellaneous tests grouped in a haphazard manner. Try not to add more.
mod misc;
// Tests for ripgrep's multiline search support.
mod multiline;
// Tests for limiting the number of bytes searched.
mod max_bytes;
// Regression tests.
mod regression;
// ZenGrep ZRGIDX08 trigram index, --files catalog, PCRE2 lookaround pruning, and worktree seeding tests.
mod zengrep_index;
// ZenGrep git/jj/submodule ignore boundary, umbrella crawl guard, doctor, and installer tests.
mod zengrep_security;
// ZenGrep POSIX/GNU grep, egrep, and fgrep loop-safe compatibility shim tests.
mod zengrep_shim;
