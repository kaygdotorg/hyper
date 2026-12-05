//! Retire HTTP/1 write staging storage without retaining serialized plaintext.

use std::mem;
use std::ops::Deref;

use bytes::Bytes;

use super::read_buffer::{erase, WipingBytes};

/// Write-side storage used by the header serializer and the flattened body.
#[derive(Default)]
pub(crate) struct WriteBuffer {
    bytes: Vec<u8>,
    pub(super) wipe: bool,
}

impl WriteBuffer {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            bytes: Vec::with_capacity(capacity),
            wipe: false,
        }
    }

    /// Store new data without freeing an unwiped allocation.
    pub(super) fn reserve(&mut self, additional: usize) {
        if !self.wipe {
            self.bytes.reserve(additional);
        } else if self.capacity() - self.len() < additional {
            let mut next = Vec::with_capacity((self.len() + additional).max(self.capacity() * 2));
            next.extend_from_slice(&self.bytes);
            drop(WipingBytes(mem::replace(&mut self.bytes, next)));
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(super) fn push(&mut self, value: u8) {
        if self.wipe {
            self.reserve(1);
        }
        self.bytes.push(value);
    }

    pub(super) fn extend_from_slice(&mut self, bytes: &[u8]) {
        if self.wipe {
            self.reserve(bytes.len());
        }
        self.bytes.extend_from_slice(bytes);
    }

    /// Clear discarded bytes even when the serializer rolls back an invalid head.
    pub(super) fn truncate(&mut self, len: usize) {
        if self.wipe && len < self.len() {
            erase(&mut self.bytes[len..]);
        }
        self.bytes.truncate(len);
    }

    /// Reclaim the space for a sent prefix. Clear the duplicate suffix after the move.
    pub(super) fn shift(&mut self, n: usize) {
        if self.wipe {
            self.bytes.copy_within(n.., 0);
            self.truncate(self.len() - n);
        } else {
            self.bytes.drain(..n);
        }
    }

    /// The queued trailer bytes may outlive this staging buffer.
    pub(super) fn into_bytes(mut self) -> Bytes {
        let bytes = mem::take(&mut self.bytes);
        if self.wipe {
            Bytes::from_owner(WipingBytes(bytes))
        } else {
            Bytes::from(bytes)
        }
    }
}

impl AsRef<[u8]> for WriteBuffer {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Deref for WriteBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        &self.bytes
    }
}

impl Drop for WriteBuffer {
    fn drop(&mut self) {
        if self.wipe {
            drop(WipingBytes(mem::take(&mut self.bytes)));
        }
    }
}

#[cfg(all(test, feature = "http1-wiping"))]
mod tests {
    use super::super::read_buffer::WIPE_OBSERVED;
    use super::WriteBuffer;

    #[test]
    fn wiping_write_growth_and_drop_erase_retired_allocations() {
        let mut buffer = WriteBuffer::with_capacity(4);
        buffer.wipe = true;
        buffer.extend_from_slice(b"head");
        WIPE_OBSERVED.with(|probe| {
            probe.set(Some(false));
            buffer.extend_from_slice(b": secret\r\n");
            assert_eq!(probe.replace(Some(false)), Some(true));
            assert_eq!(&*buffer, b"head: secret\r\n");
            drop(buffer);
            assert_eq!(probe.replace(None), Some(true));
        });
    }
}
