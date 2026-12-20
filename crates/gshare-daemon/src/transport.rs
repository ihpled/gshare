//! Length-prefixed framing and migratable encrypted `OfflineFrame` channel.
//!
//! `EncryptedChannel` erases the underlying transport behind `Box<dyn AsyncStream>`
//! so a live Quick Share session started on BLE L2CAP CoC can migrate mid-session
//! onto an upgraded TCP socket (`WIFI_LAN`, `WIFI_HOTSPOT`, or `WIFI_DIRECT`)
//! while preserving exact `D2DConnectionContext` sequence numbers and zero frame loss.

use std::collections::VecDeque;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use gshare_proto::D2DConnectionContext;
use gshare_proto::wire::offline::{BwuEventType, FrameType as OfflineFrameType, OfflineFrame};
use prost::Message;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::{debug, info};

/// Maximum allowed single frame size (32 MiB) to guard against malformed streams.
const MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

/// Maximum idle silence while waiting for `LAST_WRITE` / `SAFE_TO_CLOSE` during BWU drain.
const MIGRATION_DRAIN_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
/// Overall cap for draining queued in-flight BLE frames during BWU migration.
const MIGRATION_DRAIN_MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// Object-safe async bidirectional stream trait for transport migration.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

pub async fn read_raw_frame<S>(stream: &mut S) -> Result<Vec<u8>>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .context("failed to read 4-byte frame length")?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > MAX_FRAME_BYTES {
        bail!("frame length {len} exceeds maximum {MAX_FRAME_BYTES}");
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .with_context(|| format!("failed to read {len}-byte frame body"))?;
    Ok(buf)
}

pub async fn write_raw_frame<S>(stream: &mut S, data: &[u8]) -> Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    let len: u32 = data
        .len()
        .try_into()
        .context("frame exceeds u32::MAX bytes")?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(data).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn read_plain_offline_frame<S>(stream: &mut S) -> Result<OfflineFrame>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let raw = read_raw_frame(stream).await?;
    OfflineFrame::decode(raw.as_slice()).context("failed to decode plaintext OfflineFrame")
}

pub async fn write_plain_offline_frame<S>(stream: &mut S, frame: &OfflineFrame) -> Result<()>
where
    S: AsyncWrite + Unpin + ?Sized,
{
    write_raw_frame(stream, &frame.encode_to_vec()).await
}

/// Encrypted Nearby Connections transport channel using `D2DConnectionContext`,
/// supporting seamless Bandwidth Upgrade (BWU) migration to a new underlying stream.
pub struct EncryptedChannel {
    stream: Box<dyn AsyncStream>,
    ctx: D2DConnectionContext,
    encryption_enabled: bool,
    buffered: VecDeque<OfflineFrame>,
}

impl EncryptedChannel {
    pub fn new<S: AsyncStream + 'static>(stream: S, ctx: D2DConnectionContext) -> Self {
        Self {
            stream: Box::new(stream),
            ctx,
            encryption_enabled: true,
            buffered: VecDeque::new(),
        }
    }

    /// Reads the next `OfflineFrame`, draining any frames buffered during a prior
    /// channel migration before reading from the active transport.
    pub async fn read_offline_frame(&mut self) -> Result<OfflineFrame> {
        if let Some(frame) = self.buffered.pop_front() {
            return Ok(frame);
        }
        self.read_from_wire().await
    }

    /// Cancel-safe timed read of the next `OfflineFrame`: times out ONLY while waiting
    /// for the very first byte of the 4-byte length header, so no partial frame is ever
    /// lost or desynchronized if the timeout expires.
    pub async fn try_read_offline_frame_timeout(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<OfflineFrame>> {
        if let Some(frame) = self.buffered.pop_front() {
            return Ok(Some(frame));
        }
        let mut first = [0u8; 1];
        match tokio::time::timeout(timeout, self.stream.read_exact(&mut first)).await {
            Err(_) => return Ok(None),
            Ok(Err(err)) => {
                return Err(err).context("failed to read first byte of frame length");
            }
            Ok(Ok(_)) => {}
        }
        let mut rest_len = [0u8; 3];
        self.stream
            .read_exact(&mut rest_len)
            .await
            .context("failed to read remaining frame length bytes")?;
        let len = u32::from_be_bytes([first[0], rest_len[0], rest_len[1], rest_len[2]]) as usize;
        if len > MAX_FRAME_BYTES {
            bail!("frame length {len} exceeds maximum {MAX_FRAME_BYTES}");
        }
        let mut raw = vec![0u8; len];
        self.stream
            .read_exact(&mut raw)
            .await
            .with_context(|| format!("failed to read {len}-byte frame body"))?;
        let frame = if self.encryption_enabled {
            let plaintext = self
                .ctx
                .decode_message(&raw)
                .context("failed to decrypt SecureMessage")?;
            OfflineFrame::decode(plaintext.as_slice())
                .context("failed to decode encrypted OfflineFrame")?
        } else {
            OfflineFrame::decode(raw.as_slice())
                .context("failed to decode unencrypted upgraded OfflineFrame")?
        };
        Ok(Some(frame))
    }

    async fn read_from_wire(&mut self) -> Result<OfflineFrame> {
        let raw = read_raw_frame(&mut *self.stream).await?;
        if self.encryption_enabled {
            let plaintext = self.ctx.decode_message(&raw).with_context(|| {
                format!(
                    "failed to decrypt SecureMessage (len={})",
                    raw.len()
                )
            })?;
            OfflineFrame::decode(plaintext.as_slice())
                .context("failed to decode encrypted OfflineFrame")
        } else {
            OfflineFrame::decode(raw.as_slice())
                .context("failed to decode unencrypted upgraded OfflineFrame")
        }
    }

    pub async fn write_offline_frame(&mut self, frame: &OfflineFrame) -> Result<()> {
        let plaintext = frame.encode_to_vec();
        if self.encryption_enabled {
            let ciphertext = self
                .ctx
                .encode_message(&plaintext)
                .context("failed to encrypt SecureMessage")?;
            write_raw_frame(&mut *self.stream, &ciphertext).await
        } else {
            write_raw_frame(&mut *self.stream, &plaintext).await
        }
    }

    async fn write_plain_offline_frame(&mut self, frame: &OfflineFrame) -> Result<()> {
        write_plain_offline_frame(&mut *self.stream, frame).await
    }

    /// Executes the Nearby Connections Bandwidth Upgrade prior-channel drain and
    /// switches this `EncryptedChannel` onto `new_stream` (preserving exact UKEY2
    /// sequence numbers and buffering any in-flight payload frames read during drain).
    pub async fn drain_and_migrate<S: AsyncStream + 'static>(
        &mut self,
        new_stream: S,
        enable_encryption: bool,
        already_saw_peer_last_write: bool,
    ) -> Result<()> {
        // 1. Signal that we will send no further application frames on the prior channel.
        self.write_offline_frame(&OfflineFrame::bwu_last_write_to_prior_channel())
            .await
            .context("failed to write LAST_WRITE_TO_PRIOR_CHANNEL")?;
        info!("BWU: sent LAST_WRITE_TO_PRIOR_CHANNEL on prior channel");

        let mut saw_last_write = already_saw_peer_last_write;
        let mut sent_safe_to_close = false;
        let mut saw_safe_to_close = false;

        if saw_last_write {
            self.write_offline_frame(&OfflineFrame::bwu_safe_to_close_prior_channel())
                .await
                .context("failed to write SAFE_TO_CLOSE_PRIOR_CHANNEL")?;
            sent_safe_to_close = true;
            debug!("BWU: sent SAFE_TO_CLOSE_PRIOR_CHANNEL (peer LAST_WRITE arrived early)");
        }

        // 2. Drain prior channel until both LAST_WRITE and SAFE_TO_CLOSE are observed.
        //    Uses a per-frame idle timeout (10s) plus an overall cap (30s) so queued
        //    in-flight BLE chunks never falsely trip the timeout while actively draining.
        let overall_deadline = tokio::time::Instant::now() + MIGRATION_DRAIN_MAX_TIMEOUT;

        while !saw_last_write || !saw_safe_to_close {
            let now = tokio::time::Instant::now();
            if now >= overall_deadline {
                bail!(
                    "timed out draining prior channel during BWU (buffered={}, saw_last_write={saw_last_write}, saw_safe_to_close={saw_safe_to_close})",
                    self.buffered.len()
                );
            }
            let step_deadline = (now + MIGRATION_DRAIN_IDLE_TIMEOUT).min(overall_deadline);
            let frame = tokio::select! {
                _ = tokio::time::sleep_until(step_deadline) => {
                    bail!(
                        "timed out draining prior channel during BWU (buffered={}, saw_last_write={saw_last_write}, saw_safe_to_close={saw_safe_to_close})",
                        self.buffered.len()
                    );
                }
                res = self.read_from_wire() => {
                    match res {
                        Ok(f) => f,
                        Err(err) if saw_last_write && sent_safe_to_close => {
                            // Peer already closed the prior socket after receiving SAFE_TO_CLOSE
                            debug!(error = %err, "BWU: prior channel closed while awaiting SAFE_TO_CLOSE");
                            break;
                        }
                        Err(err) => return Err(err).context("prior channel failed during BWU drain"),
                    }
                }
            };

            let bwu_event = frame.v1.as_ref().and_then(|v1| {
                if v1.frame_type == Some(OfflineFrameType::BandwidthUpgradeNegotiation as i32) {
                    v1.bandwidth_upgrade_negotiation
                        .as_ref()
                        .and_then(|b| b.event_type)
                } else {
                    None
                }
            });

            match bwu_event {
                Some(e) if e == BwuEventType::LastWriteToPriorChannel as i32 => {
                    info!(buffered = self.buffered.len(), "BWU: received LAST_WRITE_TO_PRIOR_CHANNEL");
                    saw_last_write = true;
                    if !sent_safe_to_close {
                        self.write_offline_frame(&OfflineFrame::bwu_safe_to_close_prior_channel())
                            .await
                            .context("failed to write SAFE_TO_CLOSE_PRIOR_CHANNEL")?;
                        sent_safe_to_close = true;
                        info!("BWU: sent SAFE_TO_CLOSE_PRIOR_CHANNEL");
                    }
                }
                Some(e) if e == BwuEventType::SafeToClosePriorChannel as i32 => {
                    info!("BWU: received SAFE_TO_CLOSE_PRIOR_CHANNEL");
                    saw_safe_to_close = true;
                }
                Some(other) => {
                    debug!(event = other, "BWU: ignoring extra BWU event during drain");
                }
                None => {
                    // Preserve any in-flight PayloadTransfer / KeepAlive frames!
                    self.buffered.push_back(frame);
                }
            }
        }

        // 3. Send unencrypted Disconnection on prior channel (matching Google Nearby's
        //    bwu_manager.cc so D2D crypto sequence numbers do NOT increment here), then
        //    drain until peer EOF (up to 300ms) so the peer finishes receiving our
        //    SAFE_TO_CLOSE_PRIOR_CHANNEL before we drop the prior transport.
        let _ = self
            .write_plain_offline_frame(&OfflineFrame::disconnection(false, false))
            .await;
        let close_deadline = tokio::time::Instant::now() + Duration::from_millis(300);
        while tokio::time::Instant::now() < close_deadline {
            let rem = close_deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(rem, read_raw_frame(&mut *self.stream)).await {
                Ok(Ok(_)) => continue,
                Ok(Err(_)) | Err(_) => break,
            }
        }

        // 4. Swap to the upgraded transport!
        let old_stream = std::mem::replace(&mut self.stream, Box::new(new_stream));
        self.encryption_enabled = enable_encryption;
        drop(old_stream);

        info!(
            buffered_frames = self.buffered.len(),
            encryption_enabled = self.encryption_enabled,
            "BWU: channel migration complete"
        );
        Ok(())
    }
}
