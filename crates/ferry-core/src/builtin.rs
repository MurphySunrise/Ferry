//! Minimal DIRECT and REJECT used when the core is built without the protocol
//! crate (`--no-default-features`), so routing can be tested on its own.

use std::io;

use async_trait::async_trait;
use ferry_common::{BoxStream, Dialer, Outbound, Target};

pub struct Direct(pub Dialer);

#[async_trait]
impl Outbound for Direct {
    fn name(&self) -> &str {
        "DIRECT"
    }
    fn kind(&self) -> &'static str {
        "Direct"
    }
    async fn connect_tcp(&self, target: &Target) -> io::Result<BoxStream> {
        Ok(Box::new(self.0.tcp(target).await?))
    }
}

pub struct Reject;

#[async_trait]
impl Outbound for Reject {
    fn name(&self) -> &str {
        "REJECT"
    }
    fn kind(&self) -> &'static str {
        "Reject"
    }
    async fn connect_tcp(&self, _target: &Target) -> io::Result<BoxStream> {
        Err(io::ErrorKind::ConnectionRefused.into())
    }
}
