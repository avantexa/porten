//! The close frame that a WebSocket is given when the proxy stops.
//!
//! At its moment in a shutdown a WebSocket is closed, and its client
//! reconnects. Cut with nothing said, the client takes that for the network
//! failing (1006 in a browser). Told with a close frame that the service
//! restarts, it knows what happened, and a library that reconnects does so
//! at once.
//!
//! A close frame can only go between two frames. The proxy passes a
//! WebSocket's bytes on without reading them, so to know where the frames
//! end, the headers of the frames that go to the client are followed as
//! they pass: a few bytes looked at for each frame, the rest counted.
//! Where a frame had only partly gone out when the moment came, nothing can
//! be added, and the connection is cut as before.
//!
//! After its close frame the proxy waits a moment for the client's, which
//! says that it has read the proxy's, and closes the connection then. Closed
//! at once, with what the client sent in the meantime unread, the kernel
//! would answer with a reset, and a reset can take the close frame with it
//! before the client has read it.

use std::io;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The code of the close frame: 1012, "Service Restart", from IANA's
/// registry of WebSocket close codes.
pub const CODE: u16 = 1012;

/// The close frame a server sends: not masked, the code and no reason.
pub const FRAME: [u8; 4] = [0x88, 0x02, (CODE >> 8) as u8, CODE as u8];

/// How long the close frame may take to go out, and the client's to come
/// back. A client that reads nothing gets no more than that.
const WRITE: Duration = Duration::from_secs(1);
const ANSWER: Duration = Duration::from_secs(2);

/// Where the bytes of one direction of a WebSocket stand in its frames.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Frames {
    state: State,
    /// Whether a close frame has begun among the bytes taken in.
    closed: bool,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum State {
    /// In the header of a frame, with this much of it here.
    Head { have: u8, head: [u8; 14] },
    /// In the payload of a frame, with this much of it to come.
    Payload(u64),
    /// Not known: the bytes were not followed from the start, or made no
    /// sense as frames.
    Lost,
}

impl Default for Frames {
    fn default() -> Frames {
        Frames::new()
    }
}

impl Frames {
    /// Frames from the first byte on.
    pub fn new() -> Frames {
        Frames {
            state: State::Head {
                have: 0,
                head: [0; 14],
            },
            closed: false,
        }
    }

    /// Frames that were not followed from their start.
    pub fn lost() -> Frames {
        Frames {
            state: State::Lost,
            closed: false,
        }
    }

    /// Whether the bytes taken in so far end between two frames.
    pub fn between(&self) -> bool {
        matches!(self.state, State::Head { have: 0, .. })
    }

    /// Whether a close frame has begun among the bytes taken in.
    pub fn closed(&self) -> bool {
        self.closed
    }

    /// Takes in bytes that went by.
    pub fn take(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.state {
                State::Lost => return,
                State::Payload(left) => {
                    let passed = (*left).min(bytes.len() as u64);
                    *left -= passed;
                    bytes = &bytes[passed as usize..];
                    if *left == 0 {
                        self.state = State::Head {
                            have: 0,
                            head: [0; 14],
                        };
                    }
                }
                State::Head { have, head } => {
                    let wanted = match *have {
                        0 | 1 => 2,
                        _ => Frames::head_length(head[1]),
                    };
                    let more = (wanted - *have as usize).min(bytes.len());
                    head[*have as usize..*have as usize + more].copy_from_slice(&bytes[..more]);
                    *have += more as u8;
                    bytes = &bytes[more..];
                    if (*have as usize) < wanted {
                        continue;
                    }
                    if *have == 2 && Frames::head_length(head[1]) > 2 {
                        continue;
                    }
                    let head = *head;
                    // RSV2 and RSV3 belong to extensions of unknown
                    // framing: what follows is not followed.
                    if head[0] & 0x30 != 0 {
                        self.state = State::Lost;
                        return;
                    }
                    self.state = Frames::after(&head);
                    if head[0] & 0x0f == 0x8 {
                        self.closed = true;
                    }
                }
            }
        }
    }

    /// The length of a frame's header, from its second byte.
    fn head_length(second: u8) -> usize {
        let length = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask = if second & 0x80 != 0 { 4 } else { 0 };
        2 + length + mask
    }

    /// Where a whole header leaves the frame: in its payload, or at the
    /// next one if it has none.
    fn after(head: &[u8; 14]) -> State {
        let payload = match head[1] & 0x7f {
            126 => u16::from_be_bytes([head[2], head[3]]) as u64,
            127 => {
                let length = u64::from_be_bytes(head[2..10].try_into().expect("eight bytes"));
                // The most significant bit is to be 0.
                if length >> 63 != 0 {
                    return State::Lost;
                }
                length
            }
            short => short as u64,
        };
        match payload {
            0 => State::Head {
                have: 0,
                head: [0; 14],
            },
            payload => State::Payload(payload),
        }
    }
}

/// Says goodbye on `stream`, the client's end of a WebSocket that the proxy
/// stops carrying, whose frames to the client end where `to_client` says
/// and whose frames from it have been followed as `from_client` says: a
/// close frame if one can go there, then a moment for the client's. Then
/// the stream is dropped, which closes it.
pub async fn say<S>(mut stream: S, to_client: Frames, mut from_client: Frames)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // Never a second close: where either end has begun one, the
    // connection is cut as it was.
    if !to_client.between() || to_client.closed() || from_client.closed() {
        return;
    }
    let sent = tokio::time::timeout(WRITE, async {
        stream.write_all(&FRAME).await?;
        stream.flush().await
    })
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return;
    }
    // What the client sends until its close frame is read and dropped: the
    // upstream it was for is gone. Where its frames were not followed, its
    // close frame cannot be told from the rest, and the client is given the
    // moment, or until it closes.
    let _ = tokio::time::timeout(ANSWER, async {
        let mut some = [0u8; 4096];
        loop {
            let read = stream.read(&mut some).await?;
            if read == 0 {
                return io::Result::Ok(());
            }
            from_client.take(&some[..read]);
            if from_client.closed() {
                return Ok(());
            }
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame with the payload's length in the shortest form: masked as
    /// a client sends it, or not as a server does.
    fn frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
        let bit = if mask { 0x80 } else { 0 };
        let mut frame = vec![0x80 | opcode];
        match payload.len() {
            short @ 0..=125 => frame.push(bit | short as u8),
            middle @ 126..=65535 => {
                frame.push(bit | 126);
                frame.extend_from_slice(&(middle as u16).to_be_bytes());
            }
            long => {
                frame.push(bit | 127);
                frame.extend_from_slice(&(long as u64).to_be_bytes());
            }
        }
        if !mask {
            frame.extend_from_slice(payload);
            return frame;
        }
        let key = [1, 2, 3, 4];
        frame.extend_from_slice(&key);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        frame
    }

    fn masked(opcode: u8, payload: &[u8]) -> Vec<u8> {
        frame(opcode, payload, true)
    }

    fn plain(opcode: u8, payload: &[u8]) -> Vec<u8> {
        frame(opcode, payload, false)
    }

    #[test]
    fn frames_are_followed_whatever_the_bytes_come_in() {
        let mut bytes = Vec::new();
        for (opcode, size) in [(1, 0), (2, 5), (1, 125), (2, 126), (2, 300), (2, 70_000)] {
            bytes.extend(plain(opcode, &vec![7; size]));
            bytes.extend(masked(opcode, &vec![9; size]));
        }
        // Each frame's end, and a few places inside frames.
        let mut ends = Vec::new();
        let mut at = 0;
        for (opcode, size) in [(1, 0), (2, 5), (1, 125), (2, 126), (2, 300), (2, 70_000)] {
            at += plain(opcode, &vec![7; size]).len();
            ends.push(at);
            at += masked(opcode, &vec![9; size]).len();
            ends.push(at);
        }
        for step in [1, 2, 3, 7, 13, 4096, bytes.len()] {
            let mut frames = Frames::new();
            let mut taken = 0;
            for chunk in bytes.chunks(step) {
                frames.take(chunk);
                taken += chunk.len();
                assert_eq!(
                    frames.between(),
                    ends.contains(&taken),
                    "after {taken} bytes, taken {step} at a time"
                );
            }
            assert!(frames.between());
            assert!(!frames.closed());
        }
    }

    #[test]
    fn a_close_frame_is_seen_after_others_and_between_fragments() {
        let mut frames = Frames::new();
        // A message in two fragments, a ping between them, then a close.
        let mut first = masked(1, b"hel");
        first[0] &= 0x7f;
        frames.take(&first);
        frames.take(&masked(9, b""));
        assert!(!frames.closed());
        frames.take(&masked(0, b"lo"));
        frames.take(&masked(8, &1000u16.to_be_bytes()));
        assert!(frames.closed());
    }

    #[test]
    fn a_length_with_its_top_bit_set_is_no_frame() {
        let mut frames = Frames::new();
        let mut head = vec![0x82, 127];
        head.extend_from_slice(&(1u64 << 63).to_be_bytes());
        frames.take(&head);
        assert!(!frames.between());
        frames.take(&plain(2, b"more"));
        assert!(!frames.between());
    }

    #[test]
    fn frames_of_an_unknown_extension_are_not_followed() {
        let mut frames = Frames::new();
        let mut odd = plain(2, b"x");
        odd[0] |= 0x20;
        frames.take(&odd);
        assert!(!frames.between());
        // permessage-deflate's bit is known.
        let mut frames = Frames::new();
        let mut compressed = plain(1, b"x");
        compressed[0] |= 0x40;
        frames.take(&compressed);
        assert!(frames.between());
    }

    #[tokio::test]
    async fn no_second_close_is_sent() {
        for (to_client, from_client) in [
            (plain(8, &1000u16.to_be_bytes()), Vec::new()),
            (Vec::new(), masked(8, &1000u16.to_be_bytes())),
        ] {
            let (proxy, mut client) = tokio::io::duplex(1024);
            let (mut out, mut back) = (Frames::new(), Frames::new());
            out.take(&to_client);
            back.take(&from_client);
            say(proxy, out, back).await;
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty(), "{rest:?}");
        }
    }

    #[test]
    fn the_close_frame_says_service_restart() {
        let mut frames = Frames::new();
        frames.take(&FRAME);
        assert!(frames.between());
        assert!(frames.closed());
        assert_eq!(u16::from_be_bytes([FRAME[2], FRAME[3]]), 1012);
    }

    #[tokio::test]
    async fn goodbye_waits_for_the_close_of_the_client() {
        let (proxy, mut client) = tokio::io::duplex(1024);
        let saying = tokio::spawn(say(proxy, Frames::new(), Frames::new()));
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        assert_eq!(got, FRAME);
        // Something it sent before it read the close, then its own close.
        client.write_all(&masked(1, b"late")).await.unwrap();
        assert!(!saying.is_finished());
        client
            .write_all(&masked(8, &1012u16.to_be_bytes()))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), saying)
            .await
            .expect("closed once the client's close came")
            .unwrap();
        // And the connection is closed.
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn nothing_is_said_inside_a_frame() {
        let (proxy, mut client) = tokio::io::duplex(1024);
        let mut to_client = Frames::new();
        to_client.take(&plain(2, b"half")[..3]);
        say(proxy, to_client, Frames::new()).await;
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty(), "{rest:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_answers_nothing_has_a_moment() {
        let (proxy, mut client) = tokio::io::duplex(1024);
        let began = tokio::time::Instant::now();
        let saying = tokio::spawn(say(proxy, Frames::new(), Frames::lost()));
        let mut got = [0u8; 4];
        client.read_exact(&mut got).await.unwrap();
        client.write_all(&masked(8, b"")).await.unwrap();
        // Its frames were not followed, so its close is not known for one.
        saying.await.unwrap();
        assert_eq!(began.elapsed(), ANSWER);
    }
}
