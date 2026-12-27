//! Duplicate *already encrypted* records over an independently authenticated path.
//! This module never creates, opens or resets a RustDesk encryption session. The normal
//! stream remains the sole authority for message authentication, ordering and dispatch.
use super::{BytesCodec, DynTcpStream, Framed};
use bytes::{Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use std::{io, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    time::timeout,
};

pub const MAX_RECORD: usize = 4 * 1024 * 1024;
const MAX_QUEUED: usize = 96;
const MAX_WAIT: u64 = 1200;
type Wire = Framed<DynTcpStream, BytesCodec>;

pub struct Record {
    pub number: u64,
    pub bytes: Bytes,
    _budget: OwnedSemaphorePermit,
}

/// One end is attached to the original transport, the other to a session-bound
/// mutually authenticated tunnel. Backpressure retires the tunnel instead of hiding loss.
pub struct Port {
    tx: Sender,
    rx: mpsc::Receiver<Record>,
}

pub struct Sender {
    tx: mpsc::Sender<Record>,
    budget: Arc<Semaphore>,
}

impl Port {
    pub fn pair() -> (Self, Self) {
        let (tx_a, rx_a) = mpsc::channel(MAX_QUEUED);
        let (tx_b, rx_b) = mpsc::channel(MAX_QUEUED);
        let build = |tx, rx| Self {
            tx: Sender {
                tx,
                budget: Arc::new(Semaphore::new(MAX_RECORD)),
            },
            rx,
        };
        (build(tx_a, rx_b), build(tx_b, rx_a))
    }

    pub fn split(self) -> (Sender, mpsc::Receiver<Record>) {
        (self.tx, self.rx)
    }

    pub fn submit(&self, number: u64, bytes: Bytes) -> io::Result<()> {
        self.tx.submit(number, bytes)
    }

    pub async fn recv(&mut self) -> Option<Record> {
        self.rx.recv().await
    }
}

impl Sender {
    pub fn submit(&self, number: u64, bytes: Bytes) -> io::Result<()> {
        if number == 0
            || !(sodiumoxide::crypto::secretbox::MACBYTES..=MAX_RECORD).contains(&bytes.len())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let permit = self
            .budget
            .clone()
            .try_acquire_many_owned(bytes.len() as u32)
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        self.tx
            .try_send(Record {
                number,
                bytes,
                _budget: permit,
            })
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))
    }
}

/// Retain the primary read position across path changes. It may still be draining
/// earlier copies when the backup has already disappeared, or a new one has joined.
pub struct Merge {
    port: Option<Port>,
    primary: bool,
    primary_read: u64,
    pending: Option<Record>,
}

impl Merge {
    pub(super) fn start(delivered: u64) -> Self {
        Self {
            port: None,
            primary: true,
            primary_read: delivered,
            pending: None,
        }
    }

    pub(super) fn attach(&mut self, port: Port) {
        self.port = Some(port);
        self.pending = None;
    }

    pub(super) fn primary(&self) -> bool {
        self.primary
    }

    pub(super) async fn send(
        &mut self,
        wire: &mut Wire,
        bytes: Bytes,
        seq: u64,
        deadline: u64,
    ) -> io::Result<()> {
        if let Some(port) = &self.port {
            if port.submit(seq, bytes.clone()).is_err() {
                self.port = None;
                self.pending = None;
            }
        }
        if !self.primary {
            return if self.port.is_some() {
                Ok(())
            } else {
                Err(io::ErrorKind::BrokenPipe.into())
            };
        }
        let wait = match (self.port.is_some(), deadline) {
            (true, 0) => MAX_WAIT,
            (true, ms) => ms.min(MAX_WAIT),
            (false, ms) => ms,
        };
        let result = if wait == 0 {
            wire.send(bytes).await
        } else {
            timeout(Duration::from_millis(wait), wire.send(bytes))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        };
        if result.is_err() {
            // A timeout can leave a partial record on TCP. Do not resume that writer.
            self.primary = false;
            if self.port.is_some() {
                return Ok(());
            }
        }
        result
    }

    pub(super) async fn next(
        &mut self,
        wire: &mut Wire,
        delivered: u64,
    ) -> Option<io::Result<BytesMut>> {
        loop {
            if let Some(packet) = self.pending.take() {
                if delivered.checked_add(1) == Some(packet.number) {
                    return Some(Ok(BytesMut::from(packet.bytes.as_ref())));
                }
                if packet.number > delivered {
                    // The peer can attach while an older primary record is still in
                    // flight. Never skip the missing record, even if this costs a session.
                    self.pending = Some(packet);
                }
            }
            let buffered = self.pending.is_some();
            if !self.primary && (self.port.is_none() || buffered) {
                return None;
            }
            tokio::select! {
                result = wire.next(), if self.primary => match result {
                    Some(Ok(bytes)) if bytes.len() <= 1 => return Some(Ok(bytes)),
                    Some(Ok(bytes)) => {
                        let Some(n) = self.primary_read.checked_add(1) else { return None };
                        self.primary_read = n;
                        if n > delivered { return Some(Ok(bytes)); }
                    }
                    closed => {
                        self.primary = false;
                        if self.port.is_none() { return closed; }
                        // A retired TCP leg must not linger in CLOSE_WAIT for a long session.
                        let _ = wire.get_mut().shutdown().await;
                    }
                },
                packet = async {
                    match &mut self.port {
                        Some(port) => port.recv().await,
                        None => std::future::pending().await,
                    }
                }, if !buffered => {
                    if packet.is_none() { self.port = None; }
                    self.pending = packet;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn queue_limits_both_bytes_and_records() {
        let (writer, mut reader) = Port::pair();
        assert!(writer.submit(0, Bytes::from_static(&[0; 32])).is_err());
        assert!(writer.submit(1, Bytes::new()).is_err());
        writer.submit(1, vec![7; MAX_RECORD].into()).unwrap();
        assert!(writer.submit(2, Bytes::from_static(&[0; 32])).is_err());
        drop(reader.recv().await.unwrap());
        for n in 1..=MAX_QUEUED as u64 {
            writer.submit(n, Bytes::from_static(&[0; 32])).unwrap();
        }
        assert!(writer.submit(240, Bytes::from_static(&[0; 32])).is_err());
    }

    async fn tcp_pair() -> (super::super::FramedStream, super::super::FramedStream) {
        use super::super::FramedStream;
        use tokio::net::{TcpListener, TcpStream};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let a = TcpStream::connect(addr).await.unwrap();
        let b = listener.accept().await.unwrap().0;
        let mut tx = FramedStream::from(a, addr);
        let mut rx = FramedStream::from(b, addr);
        let key = sodiumoxide::crypto::secretbox::gen_key();
        tx.set_key(key.clone());
        rx.set_key(key);
        (tx, rx)
    }

    #[tokio::test]
    async fn duplicates_are_not_delivered_again_after_detach_or_tcp_eof() {
        let (mut tx, mut rx) = tcp_pair().await;
        tx.send_raw(b"before".to_vec()).await.unwrap();
        let (a, b) = Port::pair();
        assert!(tx.attach_backup(a) && rx.attach_backup(b));
        for n in 0..30u8 {
            tx.send_raw(vec![n]).await.unwrap();
        }
        assert_eq!(&rx.next().await.unwrap().unwrap()[..], b"before");
        for n in 0..30u8 {
            assert_eq!(&rx.next().await.unwrap().unwrap()[..], &[n]);
        }
        assert!(timeout(Duration::from_millis(30), rx.next()).await.is_err());
        let (a, b) = Port::pair();
        assert!(tx.attach_backup(a) && rx.attach_backup(b));
        tx.0.get_mut().shutdown().await.unwrap();
        for v in [b"after", b"still"] {
            tx.send_raw(v.to_vec()).await.unwrap();
            assert_eq!(
                &timeout(Duration::from_secs(1), rx.next())
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap()[..],
                v
            );
        }
        assert!(!tx.primary_connected());
        drop(tx);
        assert!(timeout(Duration::from_secs(1), rx.next())
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_replaced_session_does_not_keep_the_previous_backup() {
        let (mut tx, mut rx) = tcp_pair().await;
        let (a, mut b) = Port::pair();
        assert!(tx.attach_backup(a));
        let key = sodiumoxide::crypto::secretbox::gen_key();
        tx.set_key(key.clone());
        rx.set_key(key);
        tx.send_raw(b"next".to_vec()).await.unwrap();
        assert_eq!(&rx.next().await.unwrap().unwrap()[..], b"next");
        assert!(timeout(Duration::from_secs(1), b.recv())
            .await
            .unwrap()
            .is_none());
        rx.set_raw();
        assert!(!rx.attach_backup(b));
    }

    #[tokio::test]
    async fn corrupt_or_gapped_copy_cannot_skip_authentication_or_sequence() {
        let (tx, mut rx) = tcp_pair().await;
        let (port, forged) = Port::pair();
        assert!(rx.attach_backup(port));
        forged.submit(1, Bytes::from_static(&[0; 32])).unwrap();
        assert!(rx.next().await.unwrap().is_err());
        drop(tx);
        let (tx, mut rx) = tcp_pair().await;
        let (port, future) = Port::pair();
        assert!(rx.attach_backup(port));
        future.submit(2, Bytes::from_static(&[0; 32])).unwrap();
        drop(tx);
        assert!(timeout(Duration::from_secs(1), rx.next())
            .await
            .unwrap()
            .is_none());
    }
}
