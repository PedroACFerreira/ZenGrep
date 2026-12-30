/*!
An implementation of `grep-matcher`'s `Matcher` trait for Rust's regex engine.
*/
#![deny(missing_docs)]

pub use crate::{
    error::{Error, ErrorKind},
    matcher::{RegexCaptures, RegexMatcher, RegexMatcherBuilder},
    simd_accel::{TrigramPlan, active_simd_tier_label},
};

mod ast;
mod ban;
mod config;
mod error;
#[cfg(unix)]
mod gnu_posix;
mod literal;
mod matcher;
mod non_matching;
mod simd_accel;
mod strip;
