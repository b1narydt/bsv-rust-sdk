//! WebSocket transport for BRC-103 authentication.
//!
//! Implements WebSocketTransport using tokio-tungstenite for persistent
//! bidirectional communication with auto-reconnect and exponential backoff.
//!
//! Translated from Go SDK websocket_transport.go.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use super::Transport;
use crate::auth::error::AuthError;
use crate::auth::types::AuthMessage;

/// RAII guard that restores `outgoing_rx` to its shared slot if `connect()` is
/// cancelled, errors, or panics before handing ownership to the driver task.
struct OutgoingRxGuard {
    slot: Arc<StdMutex<Option<mpsc::Receiver<AuthMessage>>>>,
    rx: Option<mpsc::Receiver<AuthMessage>>,
}

impl OutgoingRxGuard {
    fn take(mut self) -> mpsc::Receiver<AuthMessage> {
        self.rx
            .take()
            .expect("OutgoingRxGuard receiver already taken")
    }
}

impl Drop for OutgoingRxGuard {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            *self.slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(rx);
        }
    }
}

// ---------------------------------------------------------------------------
// WsOptions
// ---------------------------------------------------------------------------

/// Configuration options for WebSocketTransport.
#[derive(Clone, Debug)]
pub struct WsOptions {
    /// Whether to auto-reconnect on connection loss.
    pub reconnect: bool,
    /// Maximum number of reconnection attempts.
    pub max_retries: u32,
    /// Base backoff delay in milliseconds (doubles each attempt).
    pub backoff_ms: u64,
}

impl Default for WsOptions {
    fn default() -> Self {
        WsOptions {
            reconnect: true,
            max_retries: 5,
            backoff_ms: 1000,
        }
    }
}

// ---------------------------------------------------------------------------
// WebSocketTransport
// ---------------------------------------------------------------------------

/// WebSocket transport for BRC-103 authentication.
///
/// Uses tokio-tungstenite for WebSocket connectivity. Messages are sent and
/// received as JSON text frames. Supports auto-reconnect with configurable
/// exponential backoff.
///
/// Call `connect()` to establish the WebSocket connection, then use the
/// `Transport` trait methods to send/receive messages.
pub struct WebSocketTransport {
    url: String,
    options: WsOptions,
    /// Sender for outgoing messages (driver task reads from this).
    outgoing_tx: mpsc::Sender<AuthMessage>,
    /// Receiver for outgoing messages (owned by the active driver task).
    /// Uses `std::sync::Mutex` so cancellation guards can restore it
    /// synchronously in `Drop` without spawning async cleanup tasks.
    outgoing_rx: Arc<StdMutex<Option<mpsc::Receiver<AuthMessage>>>>,
    /// Sender for incoming messages.
    incoming_tx: mpsc::Sender<AuthMessage>,
    /// Receiver for incoming messages (take-once via subscribe).
    /// Uses `std::sync::Mutex` because `subscribe()` is a sync fn invoked from
    /// inside Tokio async tasks (e.g. `Peer::new`), where `tokio::sync::Mutex::blocking_lock`
    /// panics.
    incoming_rx: StdMutex<Option<mpsc::Receiver<AuthMessage>>>,
    /// Whether the transport is currently connected.
    connected: Arc<AtomicBool>,
    /// Shutdown signal broadcast to terminate the background connection driver
    /// cleanly on `disconnect()` or `Drop`.
    shutdown_tx: watch::Sender<bool>,
}

impl WebSocketTransport {
    /// Create a new WebSocketTransport for the given WebSocket URL.
    ///
    /// Uses default WsOptions if `None` is provided.
    pub fn new(url: &str, options: Option<WsOptions>) -> Self {
        let opts = options.unwrap_or_default();
        let (outgoing_tx, outgoing_rx) = mpsc::channel(32);
        let (incoming_tx, incoming_rx) = mpsc::channel(32);
        let (shutdown_tx, _shutdown_rx) = watch::channel(false);

        WebSocketTransport {
            url: url.to_string(),
            options: opts,
            outgoing_tx,
            outgoing_rx: Arc::new(StdMutex::new(Some(outgoing_rx))),
            incoming_tx,
            incoming_rx: StdMutex::new(Some(incoming_rx)),
            connected: Arc::new(AtomicBool::new(false)),
            shutdown_tx,
        }
    }

    /// Establish the WebSocket connection and spawn the unified connection driver task.
    ///
    /// The driver owns both the read and write halves of the active WebSocket stream
    /// inside a single `tokio::select!` loop. Incoming JSON text frames are
    /// deserialized into `AuthMessage`s and pushed to the incoming channel, while
    /// outgoing messages are serialized and written to the active sink.
    ///
    /// If the connection drops and `options.reconnect` is true, the driver reconnects
    /// with bounded exponential backoff and replaces both halves atomically so sends
    /// continue working after reconnect.
    pub async fn connect(&self) -> Result<(), AuthError> {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::connect_async_with_config;
        use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
        use tokio_tungstenite::tungstenite::Message as WsMessage;

        const WS_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
        const WS_CLOSE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);
        const MAX_WS_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
        const MAX_WS_FRAME_BYTES: usize = 4 * 1024 * 1024;

        let make_ws_config = || WebSocketConfig {
            max_message_size: Some(MAX_WS_MESSAGE_BYTES),
            max_frame_size: Some(MAX_WS_FRAME_BYTES),
            ..Default::default()
        };

        // Take the outgoing receiver before dialing so concurrent `connect()` calls
        // cannot spawn competing drivers. Guard it with `OutgoingRxGuard` so
        // cancelling/dropping the `connect()` future mid-dial restores it cleanly.
        let outgoing_rx_guard = {
            let mut guard = self.outgoing_rx.lock().unwrap_or_else(|e| e.into_inner());
            let rx = guard.take().ok_or_else(|| {
                AuthError::TransportError("WebSocket transport is already connected".to_string())
            })?;
            OutgoingRxGuard {
                slot: self.outgoing_rx.clone(),
                rx: Some(rx),
            }
        };

        let ws_stream = match tokio::time::timeout(
            WS_CONNECT_TIMEOUT,
            connect_async_with_config(&self.url, Some(make_ws_config()), false),
        )
        .await
        {
            Ok(Ok((ws_stream, _response))) => ws_stream,
            Ok(Err(e)) => {
                // `outgoing_rx_guard` restores `outgoing_rx` on drop.
                return Err(AuthError::TransportError(format!(
                    "WebSocket connect to {} failed: {}",
                    self.url, e
                )));
            }
            Err(_) => {
                // `outgoing_rx_guard` restores `outgoing_rx` on drop.
                return Err(AuthError::TransportError(format!(
                    "WebSocket connect to {} timed out after {}s",
                    self.url,
                    WS_CONNECT_TIMEOUT.as_secs()
                )));
            }
        };

        let mut outgoing_rx = outgoing_rx_guard.take();
        let _ = self.shutdown_tx.send(false);
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        self.connected.store(true, Ordering::SeqCst);

        let (mut write_half, mut read_half) = ws_stream.split();
        let incoming_tx = self.incoming_tx.clone();
        let connected = self.connected.clone();
        let outgoing_rx_slot = self.outgoing_rx.clone();
        let url = self.url.clone();
        let options = self.options.clone();

        tokio::spawn(async move {
            let mut pending_text: Option<String> = None;
            loop {
                let mut should_reconnect = false;
                let mut channel_closed = false;

                // Retry any message whose write triggered a disconnect before
                // pulling new frames from `outgoing_rx`.
                if let Some(text) = pending_text.take() {
                    if write_half
                        .send(WsMessage::Text(text.clone()))
                        .await
                        .is_err()
                    {
                        pending_text = Some(text);
                        should_reconnect = true;
                    }
                }

                while !should_reconnect {
                    tokio::select! {
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                let _ = tokio::time::timeout(
                                    WS_CLOSE_TIMEOUT,
                                    write_half.send(WsMessage::Close(None)),
                                )
                                .await;
                                if changed.is_err() {
                                    channel_closed = true;
                                }
                                break;
                            }
                        }
                        outgoing = outgoing_rx.recv() => {
                            match outgoing {
                                Some(msg) => {
                                    if let Ok(json) = serde_json::to_string(&msg) {
                                        if write_half.send(WsMessage::Text(json.clone())).await.is_err() {
                                            pending_text = Some(json);
                                            should_reconnect = true;
                                            break;
                                        }
                                    }
                                }
                                None => {
                                    let _ = tokio::time::timeout(
                                        WS_CLOSE_TIMEOUT,
                                        write_half.send(WsMessage::Close(None)),
                                    )
                                    .await;
                                    channel_closed = true;
                                    break;
                                }
                            }
                        }
                        incoming = read_half.next() => {
                            match incoming {
                                Some(Ok(WsMessage::Text(text))) => {
                                    if let Ok(auth_msg) = serde_json::from_str::<AuthMessage>(&text) {
                                        let mut exit_loop = false;
                                        let permit = loop {
                                            tokio::select! {
                                                biased;
                                                changed = shutdown_rx.changed() => {
                                                    if changed.is_err() || *shutdown_rx.borrow() {
                                                        let _ = tokio::time::timeout(
                                                            WS_CLOSE_TIMEOUT,
                                                            write_half.send(WsMessage::Close(None)),
                                                        )
                                                        .await;
                                                        if changed.is_err() {
                                                            channel_closed = true;
                                                        }
                                                        exit_loop = true;
                                                        break None;
                                                    }
                                                }
                                                reserve_res = incoming_tx.reserve() => {
                                                    match reserve_res {
                                                        Ok(permit) => break Some(permit),
                                                        Err(_) => {
                                                            exit_loop = true;
                                                            break None;
                                                        }
                                                    }
                                                }
                                            }
                                        };
                                        if let Some(permit) = permit {
                                            permit.send(auth_msg);
                                        }
                                        if exit_loop {
                                            break;
                                        }
                                    }
                                }
                                Some(Ok(WsMessage::Ping(payload))) => {
                                    if write_half.send(WsMessage::Pong(payload)).await.is_err() {
                                        should_reconnect = true;
                                        break;
                                    }
                                }
                                Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => {
                                    should_reconnect = true;
                                    break;
                                }
                                Some(Ok(_)) => {
                                    // Ignore pong/binary frames
                                }
                            }
                        }
                    }
                }

                connected.store(false, Ordering::SeqCst);

                if !should_reconnect || !options.reconnect || *shutdown_rx.borrow() {
                    if !channel_closed {
                        *outgoing_rx_slot.lock().unwrap_or_else(|e| e.into_inner()) =
                            Some(outgoing_rx);
                    }
                    return;
                }

                // Attempt reconnect with capped exponential backoff (no shift overflow).
                let mut reconnected = false;
                for attempt in 0..options.max_retries {
                    let shift = attempt.min(10);
                    let delay = options.backoff_ms.saturating_mul(1u64 << shift);

                    tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                if changed.is_ok() {
                                    *outgoing_rx_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(outgoing_rx);
                                }
                                return;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(delay)) => {}
                    }

                    let dial_result = tokio::select! {
                        biased;
                        changed = shutdown_rx.changed() => {
                            if changed.is_err() || *shutdown_rx.borrow() {
                                if changed.is_ok() {
                                    *outgoing_rx_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(outgoing_rx);
                                }
                                return;
                            }
                            continue;
                        }
                        res = tokio::time::timeout(
                            WS_CONNECT_TIMEOUT,
                            connect_async_with_config(&url, Some(make_ws_config()), false),
                        ) => res,
                    };

                    match dial_result {
                        Ok(Ok((new_ws_stream, _))) => {
                            let (new_write, new_read) = new_ws_stream.split();
                            write_half = new_write;
                            read_half = new_read;
                            connected.store(true, Ordering::SeqCst);
                            reconnected = true;
                            break;
                        }
                        Ok(Err(_)) | Err(_) => {
                            continue;
                        }
                    }
                }

                if !reconnected {
                    *outgoing_rx_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(outgoing_rx);
                    return;
                }
            }
        });

        Ok(())
    }

    /// Disconnect the transport.
    ///
    /// Signals the background driver task to close the WebSocket stream and stop
    /// any pending reconnect loop.
    pub async fn disconnect(&self) -> Result<(), AuthError> {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        Ok(())
    }

    /// Check whether the transport is currently connected.
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::SeqCst)
    }
}

impl Drop for WebSocketTransport {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
    }
}

#[async_trait]
impl Transport for WebSocketTransport {
    async fn send(&self, message: AuthMessage) -> Result<(), AuthError> {
        if !self.connected.load(Ordering::SeqCst) {
            return Err(AuthError::TransportNotConnected(
                "WebSocket is not connected".to_string(),
            ));
        }

        self.outgoing_tx.send(message).await.map_err(|e| {
            AuthError::TransportError(format!("failed to enqueue outgoing message: {}", e))
        })?;

        Ok(())
    }

    fn subscribe(&self) -> mpsc::Receiver<AuthMessage> {
        self.incoming_rx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            // SAFETY: subscribe() is a take-once API -- callers must only invoke once per transport.
            .expect("subscribe() can only be called once per transport")
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ws_options_default() {
        let opts = WsOptions::default();
        assert!(opts.reconnect);
        assert_eq!(opts.max_retries, 5);
        assert_eq!(opts.backoff_ms, 1000);
    }

    #[test]
    fn test_ws_options_custom() {
        let opts = WsOptions {
            reconnect: false,
            max_retries: 10,
            backoff_ms: 500,
        };
        assert!(!opts.reconnect);
        assert_eq!(opts.max_retries, 10);
        assert_eq!(opts.backoff_ms, 500);
    }

    #[test]
    fn test_websocket_transport_construction() {
        let transport = WebSocketTransport::new("ws://localhost:8080", None);
        assert_eq!(transport.url, "ws://localhost:8080");
        assert!(!transport.is_connected());
        assert!(transport.options.reconnect);
        assert_eq!(transport.options.max_retries, 5);
    }

    #[test]
    fn test_websocket_transport_custom_options() {
        let opts = WsOptions {
            reconnect: false,
            max_retries: 3,
            backoff_ms: 2000,
        };
        let transport = WebSocketTransport::new("wss://example.com/ws", Some(opts));
        assert_eq!(transport.url, "wss://example.com/ws");
        assert!(!transport.options.reconnect);
        assert_eq!(transport.options.max_retries, 3);
        assert_eq!(transport.options.backoff_ms, 2000);
    }

    #[tokio::test]
    async fn test_send_when_not_connected_returns_error() {
        let transport = WebSocketTransport::new("ws://localhost:9999", None);

        let message = AuthMessage {
            version: "0.1".to_string(),
            message_type: crate::auth::types::MessageType::InitialRequest,
            identity_key: "02abc".to_string(),
            nonce: None,
            your_nonce: None,
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };

        let result = transport.send(message).await;
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            format!("{}", err).contains("not connected"),
            "Expected 'not connected' error, got: {}",
            err
        );
    }

    #[tokio::test]
    #[ignore] // Requires a real WebSocket server
    async fn test_websocket_connect_and_send() {
        let transport = WebSocketTransport::new("ws://localhost:8080/auth", None);
        transport.connect().await.unwrap();
        assert!(transport.is_connected());

        let message = AuthMessage {
            version: "0.1".to_string(),
            message_type: crate::auth::types::MessageType::InitialRequest,
            identity_key: "02abc".to_string(),
            nonce: Some("test-nonce".to_string()),
            your_nonce: None,
            initial_nonce: None,
            certificates: None,
            requested_certificates: None,
            payload: None,
            signature: None,
        };

        transport.send(message).await.unwrap();
        transport.disconnect().await.unwrap();
        assert!(!transport.is_connected());
    }
}
