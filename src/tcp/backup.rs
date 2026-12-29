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
    failed: bool,
    pending: Option<Record>,
    // One desktop picture plus bounded controls. Framed owns any partial write.
    pub(super) flushing: Option<(tokio::time::Instant, Arc<tokio::sync::Notify>, usize)>,
}

impl Merge {
    pub(super) fn start(delivered: u64) -> Self {
        Self {
            port: None,
            primary: true,
            primary_read: delivered,
            failed: false,
            pending: None,
            flushing: None,
        }
    }

    pub(super) fn attach(&mut self, port: Port) {
        self.port = Some(port);
        self.pending = None;
    }

    pub(super) fn primary(&self) -> bool {
        self.primary
    }

    pub(super) fn queue(
        &mut self,
        wire: &mut Wire,
        key: &mut super::Encrypt,
        msg: &impl protobuf::Message,
        wake: &Arc<tokio::sync::Notify>,
        deadline: u64,
    ) -> crate::ResultType<bool> {
        // Never bypass a live duplicate writer or a retired primary.
        if self.primary && self.port.as_ref().is_some_and(|p| p.tx.tx.is_closed()) {
            self.port = None;
            self.pending = None;
        }
        if !self.primary || self.port.is_some() || deadline == 0 {
            return Ok(false);
        }
        let len = msg.compute_size() as usize;
        if self
            .flushing
            .as_ref()
            .is_some_and(|(_, _, n)| n.saturating_add(len) > 65536)
        {
            return Ok(false);
        }
        let data = msg.write_to_bytes()?;
        wire.start_send_unpin(Bytes::from(key.enc(&data)))?;
        if let Some((_, _, n)) = self.flushing.as_mut() {
            *n += len;
        } else {
            self.flushing = Some((
                tokio::time::Instant::now() + Duration::from_millis(deadline),
                wake.clone(),
                0,
            ));
        }
        Ok(true)
    }

    fn drained(&mut self) {
        if let Some((_, wake, _)) = self.flushing.take() {
            wake.notify_one();
        }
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
        let result = if let Some((until, _, _)) = &self.flushing {
            tokio::time::timeout_at(*until, wire.send(bytes))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        } else if wait == 0 {
            wire.send(bytes).await
        } else {
            timeout(Duration::from_millis(wait), wire.send(bytes))
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        };
        self.drained();
        if result.is_err() {
            // A timeout can leave a partial record on TCP. Do not resume that writer.
            self.primary = false;
            self.failed = true;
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
                if self.failed && !buffered {
                    return Some(Err(io::ErrorKind::ConnectionAborted.into()));
                }
                return None;
            }
            let deadline = self.flushing.as_ref().map(|p| p.0);
            tokio::select! {
                result = async {
                    if let Some(until) = deadline {
                        if tokio::time::Instant::now() >= until {
                            return Some(Some(Err(io::Error::new(io::ErrorKind::TimedOut, "desktop write timeout"))));
                        }
                        let io = futures::future::poll_fn(|cx| {
                            match wire.poll_flush_unpin(cx) {
                                std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(None),
                                std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Some(Some(Err(e)))),
                                std::task::Poll::Pending => wire.poll_next_unpin(cx).map(Some),
                            }
                        });
                        tokio::time::timeout_at(until, io).await.unwrap_or_else(|_| {
                            Some(Some(Err(io::Error::new(io::ErrorKind::TimedOut, "desktop write timeout"))))
                        })
                    } else {
                        Some(wire.next().await)
                    }
                }, if self.primary => match result {
                    None => { self.drained(); continue; }
                    Some(result) => match result {
                    Some(Ok(bytes)) if bytes.len() <= 1 => return Some(Ok(bytes)),
                    Some(Ok(bytes)) => {
                        let Some(n) = self.primary_read.checked_add(1) else { return None };
                        self.primary_read = n;
                        if n > delivered { return Some(Ok(bytes)); }
                    }
                    closed => {
                        self.primary = false;
                        self.failed = matches!(&closed, Some(Err(e)) if matches!(e.kind(),
                            io::ErrorKind::ConnectionReset | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionAborted));
                        self.drained();
                        if self.port.is_none() { return closed; }
                        // A retired TCP leg must not linger in CLOSE_WAIT for a long session.
                        let _ = wire.get_mut().shutdown().await;
                    }
                }},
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

    #[tokio::test]
    async fn partial_desktop_write_keeps_reads_live_and_never_resumes_after_timeout() {
        use super::super::FramedStream;
        let (a, b) = tokio::io::duplex(64);
        let addr = "127.0.0.1:0".parse().unwrap();
        let mut tx = FramedStream::from(a, addr);
        let mut rx = FramedStream::from(b, addr);
        let key = sodiumoxide::crypto::secretbox::gen_key();
        tx.set_key(key.clone());
        rx.set_key(key);
        tx.set_send_timeout(180);
        let wake = Arc::new(tokio::sync::Notify::new());
        let mut data = protobuf::well_known_types::wrappers::StringValue::new();
        data.value = "a".repeat(4096);
        assert!(tx.queue_desktop(&data, &wake).unwrap());
        rx.send_raw(b"input".to_vec()).await.unwrap();
        assert_eq!(&tx.next().await.unwrap().unwrap()[..], b"input");
        assert!(tx.desktop_pending());
        assert_eq!(
            tx.next().await.unwrap().unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert!(!tx.primary_connected());
        assert!(tx.send_raw(b"next".to_vec()).await.is_err());
        assert!(!tx.attach_backup(Port::pair().0));
    }

    #[tokio::test]
    async fn blocked_primary_cannot_resume_partial_record_after_timeout() {
        let (a, _b) = tokio::io::duplex(64);
        let mut tx = super::super::FramedStream::from(a, "127.0.0.1:0".parse().unwrap());
        tx.set_key(sodiumoxide::crypto::secretbox::gen_key());
        tx.set_send_timeout(35);
        assert!(tx.send_raw(vec![7; 4096]).await.is_err());
        assert!(!tx.primary_connected());
        assert!(tx.send_raw(vec![1]).await.is_err());
        assert!(tx.next().await.unwrap().is_err());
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
