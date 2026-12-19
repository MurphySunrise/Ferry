//! A byte stream wrapped in a framing or encryption layer.
//!
//! Every protocol that transforms the bytes on the wire (Shadowsocks chunks,
//! VMess chunks, WebSocket frames, the VLESS and Trojan headers) is a [`Codec`];
//! [`FramedStream`] turns a codec plus an inner stream into an
//! `AsyncRead + AsyncWrite` stream again, so layers stack.
//!
//! Writes are buffered: `poll_write` encodes into an internal buffer and pushes
//! as much as the inner stream takes without blocking. Whatever is left goes
//! out on the next write, read or flush, so a relay must flush when it stops
//! writing (`tokio::io::copy` and `copy_bidirectional` do).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll, Waker};
use std::time::Duration;

use bytes::{Buf, BufMut, BytesMut};
use ferry_common::BoxStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// How long a stream waits for the application's first write before sending
/// the protocol header on its own. Long enough for a client-speaks-first
/// protocol to have its first bytes ride along with the header, short enough
/// not to hurt server-speaks-first protocols (SSH, SMTP...).
const HEADER_DELAY: Duration = Duration::from_millis(50);

const READ_CHUNK: usize = 16 * 1024;

/// Once this much is waiting to be written, replies the read side would add
/// (WebSocket pongs) are dropped instead: the peer is not reading, and a peer
/// that keeps pinging without reading must not make the buffer grow forever.
const MAX_REPLY_BACKLOG: usize = 64 * 1024;

pub enum Decoded {
    /// Not enough input to make progress.
    NeedMore,
    /// Consumed some input (it may or may not have produced output).
    Progress,
    /// The peer signalled the end of the stream in-band.
    Eof,
}

pub trait Codec: Send + Unpin + 'static {
    /// Encodes `src` into `dst`, preceded by the handshake header if it has
    /// not been sent yet. `src` may be empty, in which case only the header is
    /// written. Returns how many bytes of `src` were consumed; implementations
    /// consume all of `src` unless noted.
    fn encode(&mut self, src: &[u8], dst: &mut BytesMut) -> io::Result<usize>;

    /// Decodes from the front of `src`, appending plaintext to `dst`. Anything
    /// that must be sent back to the peer (a WebSocket pong) goes to `reply`.
    fn decode(&mut self, src: &mut BytesMut, dst: &mut BytesMut, reply: &mut BytesMut) -> io::Result<Decoded>;

    /// True while a header is waiting to be sent with the first write. Must
    /// become false after any call to `encode`.
    fn header_pending(&self) -> bool {
        false
    }

    /// Called once when the writer shuts down, to emit an in-band end marker.
    fn encode_close(&mut self, _dst: &mut BytesMut) {}

    /// False for a layer that cannot close one direction on its own. Shutting
    /// such a stream down for writing only flushes it; the connection closes
    /// when the stream is dropped.
    fn half_close(&self) -> bool {
        true
    }

    /// True once writes need no transformation and can go straight through.
    fn write_passthrough(&self) -> bool {
        false
    }

    /// True once reads need no transformation and can go straight through.
    fn read_passthrough(&self) -> bool {
        false
    }
}

pub struct FramedStream<C> {
    inner: BoxStream,
    codec: C,
    /// Raw bytes read from `inner`, not yet decoded.
    rbuf: BytesMut,
    /// Decoded bytes the caller has not read yet.
    pbuf: BytesMut,
    /// Encoded bytes not yet written to `inner`.
    wbuf: BytesMut,
    eof: bool,
    close_sent: bool,
    header_timer: Option<Pin<Box<Sleep>>>,
    /// Set while `wbuf` holds bytes the read side put there (a header sent on
    /// its own, a WebSocket pong) and has to push out itself.
    reader_wrote: bool,
    /// The writer's waker while it waits for `wbuf` to drain. The read and
    /// write halves may live in different tasks, and the inner stream keeps
    /// only one waker per direction, so when the read side polls a write it
    /// displaces the writer's waker and must wake the writer by hand.
    write_waker: Option<Waker>,
}

impl<C: Codec> FramedStream<C> {
    pub fn new(inner: BoxStream, codec: C) -> Self {
        Self::with_read_buf(inner, codec, BytesMut::new())
    }

    /// `leftover` is data already read from `inner` that belongs to this layer.
    pub fn with_read_buf(inner: BoxStream, codec: C, leftover: BytesMut) -> Self {
        Self {
            inner,
            codec,
            rbuf: leftover,
            pbuf: BytesMut::new(),
            wbuf: BytesMut::new(),
            eof: false,
            close_sent: false,
            header_timer: None,
            reader_wrote: false,
            write_waker: None,
        }
    }

    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.wbuf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.wbuf))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.wbuf.advance(n);
        }
        Poll::Ready(Ok(()))
    }

    /// `poll_drain` for the write side: remembers who is waiting.
    fn poll_drain_as_writer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = self.poll_drain(cx);
        if result.is_pending() {
            if !self.write_waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                self.write_waker = Some(cx.waker().clone());
            }
        } else {
            self.write_waker = None;
        }
        result
    }

    /// Pushes out what the read side queued, without waiting. Only errors are
    /// reported; leftovers go out on a later read or write.
    fn drain_as_reader(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let result = self.poll_drain(cx);
        // This poll may have replaced the writer's waker on the inner stream.
        if let Some(waker) = self.write_waker.take() {
            waker.wake();
        }
        match result {
            Poll::Ready(Err(e)) => Err(e),
            Poll::Ready(Ok(())) => {
                self.reader_wrote = false;
                Ok(())
            }
            Poll::Pending => Ok(()),
        }
    }

    /// Sends the header alone once the application has gone `HEADER_DELAY`
    /// without writing anything.
    fn poll_header(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.codec.header_pending() {
            self.header_timer = None;
            return Ok(());
        }
        let timer = self
            .header_timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(HEADER_DELAY)));
        if timer.as_mut().poll(cx).is_ready() {
            self.header_timer = None;
            self.codec.encode(&[], &mut self.wbuf)?;
            self.reader_wrote = true;
        }
        Ok(())
    }

    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        self.rbuf.reserve(READ_CHUNK);
        let n = {
            let spare = self.rbuf.chunk_mut();
            // SAFETY: `ReadBuf::uninit` never de-initialises bytes, and only the
            // prefix it reports as filled is exposed below.
            let spare = unsafe { spare.as_uninit_slice_mut() };
            let mut read_buf = ReadBuf::uninit(spare);
            ready!(Pin::new(&mut self.inner).poll_read(cx, &mut read_buf))?;
            read_buf.filled().len()
        };
        // SAFETY: `poll_read` initialised the first `n` bytes of the spare capacity.
        unsafe { self.rbuf.advance_mut(n) };
        Poll::Ready(Ok(n))
    }
}

impl<C: Codec> AsyncRead for FramedStream<C> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.poll_header(cx)?;
        if this.reader_wrote {
            this.drain_as_reader(cx)?;
        }
        loop {
            if !this.pbuf.is_empty() {
                let n = this.pbuf.len().min(out.remaining());
                out.put_slice(&this.pbuf[..n]);
                this.pbuf.advance(n);
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if this.codec.read_passthrough() {
                if this.rbuf.is_empty() {
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                std::mem::swap(&mut this.pbuf, &mut this.rbuf);
                continue;
            }
            if !this.rbuf.is_empty() {
                let before = this.wbuf.len();
                match this.codec.decode(&mut this.rbuf, &mut this.pbuf, &mut this.wbuf)? {
                    Decoded::Progress => {
                        if this.wbuf.len() > before {
                            if before > MAX_REPLY_BACKLOG {
                                this.wbuf.truncate(before);
                            } else {
                                this.reader_wrote = true;
                                this.drain_as_reader(cx)?;
                            }
                        }
                        continue;
                    }
                    Decoded::Eof => {
                        this.eof = true;
                        continue;
                    }
                    Decoded::NeedMore => {}
                }
            }
            if ready!(this.poll_fill(cx))? == 0 {
                this.eof = true;
                if !this.rbuf.is_empty() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed in the middle of a frame",
                    )));
                }
            }
        }
    }
}

impl<C: Codec> AsyncWrite for FramedStream<C> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Backpressure: never buffer more than one write's worth.
        ready!(this.poll_drain_as_writer(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.codec.write_passthrough() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let n = this.codec.encode(buf, &mut this.wbuf)?;
        this.header_timer = None;
        // Push what the inner stream takes right now; the rest waits for the
        // next write or flush.
        if let Poll::Ready(Err(e)) = this.poll_drain(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain_as_writer(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.codec.half_close() {
            // The peer would take a close of our side as the end of the whole
            // connection and cut off whatever it still has to send.
            ready!(this.poll_drain_as_writer(cx))?;
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        if !this.close_sent {
            this.close_sent = true;
            this.codec.encode_close(&mut this.wbuf);
        }
        ready!(this.poll_drain_as_writer(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
