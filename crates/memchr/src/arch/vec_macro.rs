/*!
A single implementation of the 128-bit vector `memchr` searchers.

Every 128-bit backend in this crate (`x86_64/sse2`, `aarch64/neon` and
`wasm32/simd128`) is a thin newtype over the same already-generic engine in
[`crate::arch::generic::memchr`]. Only the vector type, the `target_feature`
name and the ISA name differ, so the searchers, their raw-pointer entry points
and their double ended iterators are written exactly once, here.

This mirrors the pattern already used by the 512-bit AVX-512 backend in
`arch/x86_64/avx512/memchr.rs`, which has carried a single macro for the same
reason since it was introduced.
*/

/// Generates `One`/`Two`/`Three` (plus `OneIter`/`TwoIter`/`ThreeIter`) for a
/// single 128-bit vector backend.
///
/// The invocation supplies the vector type, the `target_feature` name that
/// gates it, the human readable ISA name used in documentation, the number of
/// needle bytes, and whether the `One`-style `count` API is generated.
///
/// The generated items are `pub` but intentionally undocumented per item: the
/// enclosing backend module carries the ISA-specific prose, and every module
/// that invokes this macro enables `#![allow(missing_docs)]`, exactly like
/// `arch/x86_64/avx512/mod.rs` does.
///
/// Targets with no 128-bit vector backend at all never invoke this macro, so
/// it is allowed to be unused there.
#[allow(unused_macros)]
macro_rules! impl_vec_searcher {
    (
        $vec:ty,
        $feature:literal,
        $isa:literal,
        $name:ident,
        $iter_name:ident,
        $what:literal,
        [$($needle:ident),+],
        |$this:ident, $b:ident| $eq_expr:expr,
        count = $has_count:tt
    ) => {
        #[doc = concat!("Finds all occurrences of ", $what, " in a haystack.")]
        #[derive(Clone, Copy, Debug)]
        pub struct $name(generic::$name<$vec>);

        impl $name {
            #[doc = concat!(
                "Create a new searcher that finds occurrences of the needle ",
                "bytes given.\n\nThis particular searcher is specialized to ",
                "use ", $isa, " vector instructions that typically make it ",
                "quite fast.\n\nIf ", $isa, " is unavailable in the current ",
                "environment, then `None` is returned."
            )]
            #[inline]
            pub fn new($($needle: u8),+) -> Option<$name> {
                if $name::is_available() {
                    // SAFETY: we check that the target feature is available
                    // above.
                    unsafe { Some($name::new_unchecked($($needle),+)) }
                } else {
                    None
                }
            }

            #[doc = concat!(
                "Create a new finder specific to ", $isa, " vectors and ",
                "routines without checking that ", $isa, " is available.\n\n",
                "# Safety\n\nCallers must guarantee that it is safe to ",
                "execute `", $feature, "` instructions in the current ",
                "environment.\n\nNote that it is a common misconception that ",
                "if one compiles for a target that supports ", $isa, ", then ",
                "they therefore automatically have access to ", $isa, " ",
                "instructions. While this is almost always the case, it isn't ",
                "true in 100% of cases."
            )]
            #[target_feature(enable = $feature)]
            #[inline]
            pub unsafe fn new_unchecked($($needle: u8),+) -> $name {
                $name(generic::$name::new($($needle),+))
            }

            #[doc = concat!(
                "Returns true when the ", $isa, " implementation is ",
                "available in the current environment.\n\nWhen this is true, ",
                "it is guaranteed that [`", stringify!($name), "::new`] will ",
                "return a `Some` value. Similarly, when it is false, it is ",
                "guaranteed that [`", stringify!($name), "::new`] will return ",
                "a `None` value.\n\nNote also that for the lifetime of a ",
                "single program, if this returns true then it will always ",
                "return true."
            )]
            #[inline]
            pub fn is_available() -> bool {
                #[cfg(target_feature = $feature)]
                {
                    true
                }
                #[cfg(not(target_feature = $feature))]
                {
                    false
                }
            }

            /// Return the first occurrence of one of the needle bytes in the
            /// given haystack. If no such occurrence exists, then `None` is
            /// returned.
            ///
            /// The occurrence is reported as an offset into `haystack`. Its
            /// maximum value is `haystack.len() - 1`.
            #[inline]
            pub fn find(&self, haystack: &[u8]) -> Option<usize> {
                // SAFETY: `find_raw` guarantees that if a pointer is
                // returned, it falls within the bounds of the start and end
                // pointers.
                unsafe {
                    generic::search_slice_with_raw(haystack, |s, e| {
                        self.find_raw(s, e)
                    })
                }
            }

            /// Return the last occurrence of one of the needle bytes in the
            /// given haystack. If no such occurrence exists, then `None` is
            /// returned.
            ///
            /// The occurrence is reported as an offset into `haystack`. Its
            /// maximum value is `haystack.len() - 1`.
            #[inline]
            pub fn rfind(&self, haystack: &[u8]) -> Option<usize> {
                // SAFETY: `rfind_raw` guarantees that if a pointer is
                // returned, it falls within the bounds of the start and end
                // pointers.
                unsafe {
                    generic::search_slice_with_raw(haystack, |s, e| {
                        self.rfind_raw(s, e)
                    })
                }
            }

            impl_vec_searcher!(
                @count_methods $has_count,
                $vec, $feature, $isa, $name, [$($needle),+],
                |$this, $b| $eq_expr
            );

            /// Like `find`, but accepts and returns raw pointers.
            ///
            /// When a match is found, the pointer returned is guaranteed to be
            /// `>= start` and `< end`.
            ///
            /// This routine is useful if you're already using raw pointers and
            /// would like to avoid converting back to a slice before executing
            /// a search.
            ///
            /// # Safety
            ///
            /// * Both `start` and `end` must be valid for reads.
            /// * Both `start` and `end` must point to an initialized value.
            /// * Both `start` and `end` must point to the same allocated
            ///   object and must either be in bounds or at most one byte past
            ///   the end of the allocated object.
            /// * Both `start` and `end` must be _derived from_ a pointer to
            ///   the same object.
            /// * The distance between `start` and `end` must not overflow
            ///   `isize`.
            /// * The distance being in bounds must not rely on "wrapping
            ///   around" the address space.
            ///
            /// Note that callers may pass a pair of pointers such that
            /// `start >= end`. In that case, `None` will always be returned.
            #[inline]
            pub unsafe fn find_raw(
                &self,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                if start >= end {
                    return None;
                }
                if end.distance(start) < <$vec as Vector>::BYTES {
                    // SAFETY: We require the caller to pass valid start/end
                    // pointers.
                    return generic::fwd_byte_by_byte(start, end, |$b| {
                        let $this = self.0;
                        $eq_expr
                    });
                }
                // SAFETY: Building a searcher means it's safe to call the
                // target's vector routines. Also, we've checked that our
                // haystack is big enough to run on the vector routine.
                // Pointer validity is caller's responsibility.
                //
                // Note that we could call `self.0.find_raw` directly here. But
                // that means we'd have to annotate this routine with
                // `target_feature`. Which is fine, because this routine is
                // `unsafe` anyway and the `target_feature` obligation is met
                // by virtue of building the searcher. The real problem is that
                // a routine with a `target_feature` annotation generally can't
                // be inlined into caller code unless the caller code has the
                // same target feature annotations. That means that this
                // routine can be inlined which will handle some of the
                // short-haystack cases above without touching the architecture
                // specific code.
                self.find_raw_impl(start, end)
            }

            /// Like `rfind`, but accepts and returns raw pointers.
            ///
            /// When a match is found, the pointer returned is guaranteed to be
            /// `>= start` and `< end`.
            ///
            /// This routine is useful if you're already using raw pointers and
            /// would like to avoid converting back to a slice before executing
            /// a search.
            ///
            /// # Safety
            ///
            /// * Both `start` and `end` must be valid for reads.
            /// * Both `start` and `end` must point to an initialized value.
            /// * Both `start` and `end` must point to the same allocated
            ///   object and must either be in bounds or at most one byte past
            ///   the end of the allocated object.
            /// * Both `start` and `end` must be _derived from_ a pointer to
            ///   the same object.
            /// * The distance between `start` and `end` must not overflow
            ///   `isize`.
            /// * The distance being in bounds must not rely on "wrapping
            ///   around" the address space.
            ///
            /// Note that callers may pass a pair of pointers such that
            /// `start >= end`. In that case, `None` will always be returned.
            #[inline]
            pub unsafe fn rfind_raw(
                &self,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                if start >= end {
                    return None;
                }
                if end.distance(start) < <$vec as Vector>::BYTES {
                    // SAFETY: We require the caller to pass valid start/end
                    // pointers.
                    return generic::rev_byte_by_byte(start, end, |$b| {
                        let $this = self.0;
                        $eq_expr
                    });
                }
                // SAFETY: Building a searcher means it's safe to call the
                // target's vector routines. Also, we've checked that our
                // haystack is big enough to run on the vector routine.
                // Pointer validity is caller's responsibility.
                //
                // See note in forward routine above for why we don't just call
                // `self.0.rfind_raw` directly here.
                self.rfind_raw_impl(start, end)
            }

            #[doc = concat!(
                "Execute a search using ", $isa, " vectors and routines.\n\n",
                "# Safety\n\nSame as [`", stringify!($name), "::find_raw`], ",
                "except the distance between `start` and `end` must be at ",
                "least the size of a ", $isa, " vector (in bytes).\n\n(The ",
                "target feature safety obligation is automatically fulfilled ",
                "by virtue of being a method on `", stringify!($name), "`, ",
                "which can only be constructed when it is safe to call `",
                $feature, "` routines.)"
            )]
            #[target_feature(enable = $feature)]
            #[inline]
            unsafe fn find_raw_impl(
                &self,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                self.0.find_raw(start, end)
            }

            #[doc = concat!(
                "Execute a reverse search using ", $isa, " vectors and ",
                "routines.\n\n# Safety\n\nSame as [`", stringify!($name),
                "::rfind_raw`], except the distance between `start` and `end` ",
                "must be at least the size of a ", $isa, " vector (in ",
                "bytes).\n\n(The target feature safety obligation is ",
                "automatically fulfilled by virtue of being a method on `",
                stringify!($name), "`, which can only be constructed when it ",
                "is safe to call `", $feature, "` routines.)"
            )]
            #[target_feature(enable = $feature)]
            #[inline]
            unsafe fn rfind_raw_impl(
                &self,
                start: *const u8,
                end: *const u8,
            ) -> Option<*const u8> {
                self.0.rfind_raw(start, end)
            }

            #[doc = concat!(
                "Returns an iterator over all occurrences of ", $what, " in ",
                "the given haystack.\n\nThe iterator returned implements ",
                "`DoubleEndedIterator`. This means it can also be used to ",
                "find occurrences in reverse order."
            )]
            #[inline]
            pub fn iter<'a, 'h>(
                &'a self,
                haystack: &'h [u8],
            ) -> $iter_name<'a, 'h> {
                $iter_name { searcher: self, it: generic::Iter::new(haystack) }
            }
        }

        #[doc = concat!(
            "An iterator over all occurrences of ", $what, " in a haystack.\n\n",
            "This iterator implements `DoubleEndedIterator`, which means it ",
            "can also be used to find occurrences in reverse order.\n\nThis ",
            "iterator is created by the [`", stringify!($name), "::iter`] ",
            "method.\n\nThe lifetime parameters are as follows:\n\n* `'a` ",
            "refers to the lifetime of the underlying [`", stringify!($name),
            "`] searcher.\n* `'h` refers to the lifetime of the haystack ",
            "being searched."
        )]
        #[derive(Clone, Debug)]
        pub struct $iter_name<'a, 'h> {
            searcher: &'a $name,
            it: generic::Iter<'h>,
        }

        impl<'a, 'h> Iterator for $iter_name<'a, 'h> {
            type Item = usize;

            #[inline]
            fn next(&mut self) -> Option<usize> {
                // SAFETY: We rely on the generic iterator to provide valid
                // start and end pointers, but we guarantee that any pointer
                // returned by 'find_raw' falls within the bounds of the start
                // and end pointer.
                unsafe { self.it.next(|s, e| self.searcher.find_raw(s, e)) }
            }

            impl_vec_searcher!(@iter_count $has_count);

            #[inline]
            fn size_hint(&self) -> (usize, Option<usize>) {
                self.it.size_hint()
            }
        }

        impl<'a, 'h> DoubleEndedIterator for $iter_name<'a, 'h> {
            #[inline]
            fn next_back(&mut self) -> Option<usize> {
                // SAFETY: We rely on the generic iterator to provide valid
                // start and end pointers, but we guarantee that any pointer
                // returned by 'rfind_raw' falls within the bounds of the start
                // and end pointer.
                unsafe {
                    self.it.next_back(|s, e| self.searcher.rfind_raw(s, e))
                }
            }
        }

        impl<'a, 'h> core::iter::FusedIterator for $iter_name<'a, 'h> {}
    };
    (
        @count_methods true,
        $vec:ty, $feature:literal, $isa:literal, $name:ident,
        [$($needle:ident),+],
        |$this:ident, $b:ident| $eq_expr:expr
    ) => {
        /// Counts all occurrences of this byte in the given haystack.
        #[inline]
        pub fn count(&self, haystack: &[u8]) -> usize {
            // SAFETY: All of our pointers are derived directly from a borrowed
            // slice, which is guaranteed to be valid.
            unsafe {
                let start = haystack.as_ptr();
                let end = start.add(haystack.len());
                self.count_raw(start, end)
            }
        }

        /// Counts all occurrences of this byte in the given haystack
        /// represented by raw pointers.
        ///
        /// This routine is useful if you're already using raw pointers and
        /// would like to avoid converting back to a slice before executing a
        /// search.
        ///
        /// # Safety
        ///
        /// * Both `start` and `end` must be valid for reads.
        /// * Both `start` and `end` must point to an initialized value.
        /// * Both `start` and `end` must point to the same allocated object
        ///   and must either be in bounds or at most one byte past the end of
        ///   the allocated object.
        /// * Both `start` and `end` must be _derived from_ a pointer to the
        ///   same object.
        /// * The distance between `start` and `end` must not overflow `isize`.
        /// * The distance being in bounds must not rely on "wrapping around"
        ///   the address space.
        ///
        /// Note that callers may pass a pair of pointers such that
        /// `start >= end`. In that case, `0` will always be returned.
        #[inline]
        pub unsafe fn count_raw(
            &self,
            start: *const u8,
            end: *const u8,
        ) -> usize {
            if start >= end {
                return 0;
            }
            if end.distance(start) < <$vec as Vector>::BYTES {
                // SAFETY: We require the caller to pass valid start/end
                // pointers.
                return generic::count_byte_by_byte(start, end, |$b| {
                    let $this = self.0;
                    $eq_expr
                });
            }
            // SAFETY: Building a searcher means it's safe to call the target's
            // vector routines. Also, we've checked that our haystack is big
            // enough to run on the vector routine. Pointer validity is
            // caller's responsibility.
            self.count_raw_impl(start, end)
        }

        #[doc = concat!(
            "Execute a count using ", $isa, " vectors and routines.\n\n",
            "# Safety\n\nSame as [`", stringify!($name), "::count_raw`], ",
            "except the distance between `start` and `end` must be at least ",
            "the size of a ", $isa, " vector (in bytes).\n\n(The target ",
            "feature safety obligation is automatically fulfilled by virtue ",
            "of being a method on `", stringify!($name), "`, which can only ",
            "be constructed when it is safe to call `", $feature, "` ",
            "routines.)"
        )]
        #[target_feature(enable = $feature)]
        #[inline]
        unsafe fn count_raw_impl(
            &self,
            start: *const u8,
            end: *const u8,
        ) -> usize {
            self.0.count_raw(start, end)
        }
    };
    (
        @count_methods false,
        $vec:ty, $feature:literal, $isa:literal, $name:ident,
        [$($needle:ident),+],
        |$this:ident, $b:ident| $eq_expr:expr
    ) => {};
    (@iter_count true) => {
        #[inline]
        fn count(self) -> usize {
            self.it.count(|s, e| {
                // SAFETY: We rely on our generic iterator to return valid
                // start and end pointers.
                unsafe { self.searcher.count_raw(s, e) }
            })
        }
    };
    (@iter_count false) => {};
}
