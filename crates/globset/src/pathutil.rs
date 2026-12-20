use std::borrow::Cow;

use bstr::ByteSlice;

/// The final component of the path, if it is a normal file.
///
/// If the path terminates in `..`, or consists solely of a root of prefix,
/// file_name will return `None`.
/// Byte offset of the final path component, or `None` if `path` is empty or ends in `..`.
#[inline]
pub(crate) fn file_name_start(path: &[u8]) -> Option<usize> {
    if path.is_empty() {
        return None;
    }
    let last_slash = path.rfind_byte(b'/').map_or(0, |i| i + 1);
    if &path[last_slash..] == b".." {
        return None;
    }
    Some(last_slash)
}

/// Byte offset of `name`'s extension (including the leading `.`), relative to `name`.
#[inline]
pub(crate) fn file_name_ext_start(name: &[u8]) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    name.rfind_byte(b'.')
}

/// Normalizes a path to use `/` as a separator everywhere, even on platforms
/// that recognize other characters as separators.
#[cfg(unix)]
pub(crate) fn normalize_path(path: Cow<'_, [u8]>) -> Cow<'_, [u8]> {
    // UNIX only uses /, so we're good.
    path
}

/// Normalizes a path to use `/` as a separator everywhere, even on platforms
/// that recognize other characters as separators.
#[cfg(not(unix))]
pub(crate) fn normalize_path(mut path: Cow<[u8]>) -> Cow<[u8]> {
    use std::path::is_separator;

    for i in 0..path.len() {
        if path[i] == b'/' || !is_separator(char::from(path[i])) {
            continue;
        }
        path.to_mut()[i] = b'/';
    }
    path
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use bstr::{B, ByteVec};

    use super::{file_name_ext_start, file_name_start, normalize_path};

    macro_rules! name {
        ($name:ident, $path:expr, $expected:expr) => {
            #[test]
            fn $name() {
                let bs = $path.as_bytes();
                let got = file_name_start(bs).map(|i| &bs[i..]);
                assert_eq!($expected.map(B), got);
            }
        };
    }

    name!(name1, "foo/bar", Some("bar"));
    name!(name2, "foo", Some("foo"));
    name!(name3, "foo/..", None::<&str>);
    name!(name4, "", None::<&str>);

    macro_rules! ext {
        ($name:ident, $file_name:expr, $ext:expr) => {
            #[test]
            fn $name() {
                let bs = $file_name.as_bytes();
                let got = file_name_ext_start(bs).map(|i| &bs[i..]);
                assert_eq!($ext.map(B), got);
            }
        };
    }

    ext!(ext1, "foo.rs", Some(".rs"));
    ext!(ext2, ".rs", Some(".rs"));
    ext!(ext3, "..rs", Some(".rs"));
    ext!(ext4, "", None::<&str>);
    ext!(ext5, "foo", None::<&str>);

    macro_rules! normalize {
        ($name:ident, $path:expr, $expected:expr) => {
            #[test]
            fn $name() {
                let bs = Vec::from_slice($path);
                let got = normalize_path(Cow::Owned(bs));
                assert_eq!($expected.to_vec(), got.into_owned());
            }
        };
    }

    normalize!(normal1, b"foo", b"foo");
    normalize!(normal2, b"foo/bar", b"foo/bar");
    #[cfg(unix)]
    normalize!(normal3, b"foo\\bar", b"foo\\bar");
    #[cfg(not(unix))]
    normalize!(normal3, b"foo\\bar", b"foo/bar");
    #[cfg(unix)]
    normalize!(normal4, b"foo\\bar/baz", b"foo\\bar/baz");
    #[cfg(not(unix))]
    normalize!(normal4, b"foo\\bar/baz", b"foo/bar/baz");
}
