//! Own HTTP/1 receive bytes through parsing, sharing, and release.

use std::fmt;
use std::mem;

use bytes::{Buf, BufMut, Bytes, BytesMut};


/// The receive buffer remains exclusive when wiping is enabled.
#[derive(Clone, Default, PartialEq)]
pub(super) struct ReadBuffer {
    /// Parsing and the transport borrow this buffer without sharing it.
    pub(super) bytes: BytesMut,
    /// Enable wiping before the first byte is read.
    pub(super) wipe: bool,
}

impl ReadBuffer {
    /// Keep pending bytes and wipe old storage before replacing it.
    pub(super) fn reserve(&mut self, additional: usize) {
        if !self.wipe {
            self.bytes.reserve(additional);
        } else if self.bytes.capacity() - self.bytes.len() < additional {
            let mut next = BytesMut::with_capacity(self.bytes.len() + additional);
            next.extend_from_slice(&self.bytes);
            self.erase();
            self.bytes = next;
        }
    }

    /// Append one trailer byte without leaving plaintext in retired storage.
    pub(super) fn put_u8(&mut self, byte: u8) {
        if self.bytes.capacity() == self.bytes.len() {
            self.reserve(self.bytes.capacity().max(64));
        }
        self.bytes.put_u8(byte);
    }

    /// Discard receive bytes and clear their storage before moving the view.
    pub(super) fn advance(&mut self, n: usize) {
        advance(&mut self.bytes, n, self.wipe);
    }

    /// Hand a body frame to a sharing owner that wipes when its last view drops.
    pub(super) fn take(&mut self, n: usize) -> Bytes {
        take(&mut self.bytes, n, self.wipe)
    }

    /// Erase the full allocation, including any logically consumed prefix.
    fn erase(&mut self) {
        drop(WipingBytes(Vec::from(mem::take(&mut self.bytes))));
    }
}

impl Drop for ReadBuffer {
    /// Drop also covers parse errors, timeout, and cancellation.
    fn drop(&mut self) {
        if self.wipe {
            self.erase();
        }
    }
}

impl fmt::Debug for ReadBuffer {
    /// Protect opted-in receive bytes from Debug output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.wipe {
            f.debug_struct("ReadBuffer")
                .field("len", &self.bytes.len())
                .finish()
        } else {
            self.bytes.fmt(f)
        }
    }
}

/// Preserve the ordinary zero-copy path unless the connection opts in.
pub(super) fn take(bytes: &mut BytesMut, n: usize, wipe: bool) -> Bytes {
    if !wipe {
        return bytes.split_to(n).freeze();
    }
    if n == 0 {
        return Bytes::new();
    }
    if n == bytes.len() {
        return Bytes::from_owner(WipingBytes(Vec::from(mem::take(bytes))));
    }
    let owned = copy(&bytes[..n], true);
    advance(bytes, n, true);
    owned
}

/// Copy a parsed value using an owner that wipes when the last slice drops.
pub(super) fn copy(bytes: &[u8], wipe: bool) -> Bytes {
    if wipe {
        Bytes::from_owner(WipingBytes(bytes.to_vec()))
    } else {
        Bytes::copy_from_slice(bytes)
    }
}

/// Clear a consumed part of the exclusive staging view.
fn advance(bytes: &mut BytesMut, n: usize, wipe: bool) {
    if wipe {
        erase(&mut bytes[..n]);
    }
    bytes.advance(n);
}

/// Erase bytes only in builds that offer the opt-in HTTP/1 setting.
#[inline]
pub(super) fn erase(bytes: &mut [u8]) {
    #[cfg(feature = "http1-wiping")]
    zeroize::Zeroize::zeroize(bytes);
    #[cfg(not(feature = "http1-wiping"))]
    let _ = bytes;
}

/// Sharing keeps this allocation alive until all of its views are gone.
pub(super) struct WipingBytes(pub(super) Vec<u8>);

impl AsRef<[u8]> for WipingBytes {
    /// Expose only the live data to Bytes and its slices.
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for WipingBytes {
    /// Erase the initialized data and the spare capacity before freeing it.
    fn drop(&mut self) {
        erase(&mut self.0);
        #[cfg(feature = "http1-wiping")]
        zeroize::Zeroize::zeroize(self.0.spare_capacity_mut());
        #[cfg(test)]
        WIPE_OBSERVED.with(|probe| {
            if probe.get().is_some() {
                probe.set(Some(self.0.iter().all(|&byte| byte == 0)));
            }
        });
    }
}

#[cfg(test)]
thread_local! {
    /// Observe the bytes after wiping, while the allocation is still owned.
    pub(super) static WIPE_OBSERVED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, feature = "http1-wiping"))]
mod tests {
    use super::{copy, ReadBuffer, WIPE_OBSERVED};
    use bytes::BytesMut;

    /// Growing receive storage erases the old allocation before freeing it.
    #[test]
    fn wiping_read_growth_erases_retired_allocation() {
        let mut buffer = ReadBuffer {
            bytes: BytesMut::from("synthetic plaintext"),
            wipe: true,
        };
        WIPE_OBSERVED.with(|probe| {
            probe.set(Some(false));
            buffer.reserve(64);
            assert_eq!(probe.replace(None), Some(true));
        });
        assert_eq!(&buffer.bytes[..], b"synthetic plaintext");
    }

    /// The last shared frame release clears the synthetic bytes before deallocation.
    #[test]
    fn wiping_shared_body_erases_all_live_bytes_at_last_release() {
        WIPE_OBSERVED.with(|probe| {
            probe.set(Some(false));
            let body = copy(b"synthetic plaintext", true);
            let alias = body.slice(10..);
            drop(body);
            assert_eq!(probe.get(), Some(false));
            assert_eq!(&alias[..], b"plaintext");
            drop(alias);
            assert_eq!(probe.replace(None), Some(true));
        });
    }
}
