//! Building blocks for UDP carried over a stream (Trojan, VLESS, VMess).
//!
//! Reading and writing happen in background tasks that talk to the
//! `OutboundDatagram` through channels. That keeps `send_to` and `recv_from`
//! cancel-safe: dropping one of those futures half-way can never leave a
//! partial frame on the stream.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;
use bytes::{BufMut, Bytes, BytesMut};
use ferry_common::{BoxStream, OutboundDatagram, Target};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, Mutex};
use tokio::task::AbortHandle;

/// A tunnelled UDP stream with no traffic for this long is closed.
pub const STREAM_IDLE: Duration = Duration::from_secs(120);
const QUEUE: usize = 128;
/// Most streams one association may hold open (one per destination).
const MAX_STREAMS: usize = 64;

pub type Inbox = mpsc::Sender<io::Result<(Bytes, Target)>>;

/// Aborts its tasks when dropped.
pub struct Tasks(pub Vec<AbortHandle>);

impl Drop for Tasks {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Writes every queued frame to `writer`, one `write_all` per frame.
pub fn spawn_writer<W>(mut writer: W, mut frames: mpsc::Receiver<Bytes>) -> AbortHandle
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        while let Ok(Some(frame)) = tokio::time::timeout(STREAM_IDLE, frames.recv()).await {
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
        let _ = writer.shutdown().await;
    })
    .abort_handle()
}

/// Reads `u16 length | payload` packets, all attributed to `from`.
pub fn spawn_len_prefixed_reader<R>(mut reader: R, from: Target, inbox: Inbox) -> AbortHandle
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        loop {
            let packet = async {
                let len = reader.read_u16().await? as usize;
                let mut payload = BytesMut::zeroed(len);
                reader.read_exact(&mut payload).await?;
                Ok::<_, io::Error>(payload.freeze())
            };
            match tokio::time::timeout(STREAM_IDLE, packet).await {
                Ok(Ok(payload)) => {
                    if inbox.send(Ok((payload, from.clone()))).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
    })
    .abort_handle()
}

/// Copies a queued packet into the caller's buffer, truncating if needed.
pub async fn recv_into(
    inbox: &Mutex<mpsc::Receiver<io::Result<(Bytes, Target)>>>,
    buf: &mut [u8],
) -> io::Result<(usize, Target)> {
    let mut inbox = inbox.lock().await;
    match inbox.recv().await {
        Some(Ok((data, from))) => {
            let n = data.len().min(buf.len());
            buf[..n].copy_from_slice(&data[..n]);
            Ok((n, from))
        }
        Some(Err(e)) => Err(e),
        None => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "UDP tunnel closed")),
    }
}

pub type Connect = Box<dyn Fn(Target) -> Pin<Box<dyn Future<Output = io::Result<BoxStream>> + Send>> + Send + Sync>;

struct Conn {
    frames: mpsc::Sender<Bytes>,
    _tasks: Tasks,
}

struct Conns {
    by_target: HashMap<Target, Conn>,
    order: VecDeque<Target>,
}

/// UDP for protocols whose UDP stream is bound to a single destination
/// (VLESS and VMess command 2): one stream per destination, opened on first
/// use. Each stream must take one packet per `write` and yield
/// `u16 length | payload` on read.
pub struct PerTargetDatagram {
    connect: Connect,
    /// Whether packets are written with a `u16` length prefix (VLESS) or as-is
    /// (VMess, where the chunk layer keeps packet boundaries).
    len_prefix: bool,
    conns: Mutex<Conns>,
    inbox_tx: Inbox,
    inbox: Mutex<mpsc::Receiver<io::Result<(Bytes, Target)>>>,
}

impl PerTargetDatagram {
    pub fn new(connect: Connect, len_prefix: bool) -> Self {
        let (inbox_tx, inbox) = mpsc::channel(QUEUE);
        Self {
            connect,
            len_prefix,
            conns: Mutex::new(Conns { by_target: HashMap::new(), order: VecDeque::new() }),
            inbox_tx,
            inbox: Mutex::new(inbox),
        }
    }
}

#[async_trait]
impl OutboundDatagram for PerTargetDatagram {
    async fn send_to(&self, data: &[u8], target: &Target) -> io::Result<()> {
        if data.len() > u16::MAX as usize - 64 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "UDP packet too large"));
        }
        let mut frame = BytesMut::with_capacity(data.len() + 2);
        if self.len_prefix {
            frame.put_u16(data.len() as u16);
        }
        frame.put_slice(data);
        let mut frame = frame.freeze();

        let mut conns = self.conns.lock().await;
        if let Some(conn) = conns.by_target.get(target) {
            match conn.frames.try_send(frame) {
                // A full queue drops the packet, as a congested UDP path would.
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return Ok(()),
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    frame = returned;
                    conns.by_target.remove(target);
                    conns.order.retain(|t| t != target);
                }
            }
        }
        let stream = (self.connect)(target.clone()).await?;
        let (reader, writer) = tokio::io::split(stream);
        let (frames, queue) = mpsc::channel(QUEUE);
        let _ = frames.try_send(frame);
        let tasks = Tasks(vec![
            spawn_writer(writer, queue),
            spawn_len_prefixed_reader(reader, target.clone(), self.inbox_tx.clone()),
        ]);
        if conns.order.len() >= MAX_STREAMS {
            if let Some(oldest) = conns.order.pop_front() {
                conns.by_target.remove(&oldest);
            }
        }
        conns.order.push_back(target.clone());
        conns.by_target.insert(target.clone(), Conn { frames, _tasks: tasks });
        Ok(())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, Target)> {
        recv_into(&self.inbox, buf).await
    }
}
