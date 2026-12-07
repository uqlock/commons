//! Frames on the browser-host socket, and the messages and attachments they carry
//! (`docs/plugins/ipc.md`, section 2).
//!
//! ```text
//! frame
//!   length     4   u32 little-endian: bytes after this field
//!   kind       1   1 = message (JSON), 2 = attachment (bytes)
//!   flags      1   zero
//!   reserved   2   zero
//!   body       length - 4
//! ```
//!
//! The [`Decoder`] is fed bytes as they arrive and never reads past the frame it is
//! working on, so it holds at most one frame. It checks every header field as soon as
//! the byte arrives, and knows from the last message whether an attachment, and of what
//! length, must come next: a frame of the wrong kind or length is refused at its header,
//! before its body is buffered. A message is handed out only together with its verified
//! attachment. Anything wrong is a [`Violation`]: the peer is broken or compromised, and
//! the stream must be dropped. The decoder refuses everything after a violation.

use crate::limits::{FRAME_PREFIX, MAX_ATTACHMENT_BYTES, MAX_MESSAGE_BYTES, MAX_MESSAGE_FRAME};
use crate::text::syntax_string;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::io::{self, Read, Write};

/// Bytes of a frame header: length, kind, flags, reserved.
pub const HEADER_LEN: usize = 8;
const KIND_MESSAGE: u8 = 1;
const KIND_ATTACHMENT: u8 = 2;

syntax_string!(
    /// A SHA-256 digest as 64 lowercase hexadecimal digits.
    Sha256,
    "a SHA-256 digest (64 lowercase hex digits)",
    |s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
);

impl Sha256 {
    /// The digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let mut hex = String::with_capacity(64);
        for byte in digest.as_ref() {
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 0xf)]));
        }
        Self(hex)
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// The announcement of the bytes that follow a message in the next frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "ts"), derive(ts_rs::TS), ts(export, export_to = crate::SDK_BINDINGS))]
#[serde(deny_unknown_fields)]
pub struct Attachment {
    /// Bytes, at least 1 (an empty attachment is not sent at all) and at most the
    /// message's [`AttachmentRule`] allows.
    pub len: u32,
    pub sha256: Sha256,
}

impl Attachment {
    /// The announcement for `bytes`, or `None` when they are empty or too many for one
    /// attachment.
    pub fn of(bytes: &[u8]) -> Option<Self> {
        let len = u32::try_from(bytes.len()).ok()?;
        if len == 0 || len > MAX_ATTACHMENT_BYTES {
            return None;
        }
        Some(Self {
            len,
            sha256: Sha256::of(bytes),
        })
    }
}

/// Whether a message may announce an attachment, and how large it may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentRule {
    Forbidden,
    Optional { max: u32 },
    Required { max: u32 },
}

/// A message of one direction of the protocol.
pub trait Message: Serialize + DeserializeOwned {
    /// The attachment the message announces, if any.
    fn attachment(&self) -> Option<&Attachment>;
    /// Whether this message may announce one, and its limit.
    fn attachment_rule(&self) -> AttachmentRule;
    /// The rules beyond what decoding checks (ranges, combinations of fields) whose
    /// breach is a protocol violation.
    fn check(&self) -> Result<(), Violation>;
}

/// A breach of the protocol: the peer is broken or compromised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// A length field under 4 or over the kind's limit.
    FrameLength(u32),
    UnknownKind(u8),
    Flags(u8),
    Reserved,
    /// The body is not a valid message: the kind of error and where, never a value
    /// from the message.
    Json(String),
    /// A rule of the message's content; the rule in words.
    Message(String),
    /// The message may not carry an attachment.
    AttachmentForbidden,
    /// The message must carry an attachment and announced none.
    AttachmentMissing,
    /// An attachment of no bytes was announced.
    AttachmentEmpty,
    AttachmentTooLarge {
        len: u32,
        max: u32,
    },
    /// An attachment frame no message announced.
    UnannouncedAttachment,
    /// A message frame where the announced attachment was due.
    AttachmentExpected,
    /// An attachment frame of another length than announced.
    AttachmentLength {
        announced: u32,
        frame: u32,
    },
    AttachmentDigest,
    /// The stream ended inside a frame, or before an announced attachment.
    Truncated,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameLength(len) => write!(f, "frame length {len} is out of range"),
            Self::UnknownKind(kind) => write!(f, "unknown frame kind {kind}"),
            Self::Flags(flags) => write!(f, "frame flags {flags:#04x} are not zero"),
            Self::Reserved => f.write_str("frame reserved bytes are not zero"),
            Self::Json(reason) => write!(f, "invalid message: {reason}"),
            Self::Message(rule) => write!(f, "message breaks a rule: {rule}"),
            Self::AttachmentForbidden => f.write_str("message may not carry an attachment"),
            Self::AttachmentMissing => f.write_str("message lacks its attachment"),
            Self::AttachmentEmpty => f.write_str("empty attachment announced"),
            Self::AttachmentTooLarge { len, max } => {
                write!(f, "attachment of {len} bytes is over the limit of {max}")
            }
            Self::UnannouncedAttachment => f.write_str("attachment that no message announced"),
            Self::AttachmentExpected => f.write_str("message where an attachment was due"),
            Self::AttachmentLength { announced, frame } => write!(
                f,
                "attachment frame length {frame} does not match the announced {announced} bytes"
            ),
            Self::AttachmentDigest => f.write_str("attachment digest does not match"),
            Self::Truncated => f.write_str("stream ended inside a frame"),
        }
    }
}

impl std::error::Error for Violation {}

/// A decoded message and the bytes it announced.
#[derive(Debug, Clone, PartialEq)]
pub struct Decoded<M> {
    pub message: M,
    pub attachment: Option<Vec<u8>>,
}

/// What the next frame must be.
#[derive(Clone, Copy)]
enum Expected {
    Message,
    Attachment { len: u32 },
}

/// The frame being read.
struct Frame {
    header: [u8; HEADER_LEN],
    filled: usize,
    body: Vec<u8>,
    body_len: usize,
}

impl Frame {
    const EMPTY: Frame = Frame {
        header: [0; HEADER_LEN],
        filled: 0,
        body: Vec::new(),
        body_len: 0,
    };

    /// Checks the header byte that just arrived, at index `filled - 1`.
    fn check_header(&self, expected: Expected) -> Result<(), Violation> {
        match self.filled {
            4 => {
                let length = u32::from_le_bytes([
                    self.header[0],
                    self.header[1],
                    self.header[2],
                    self.header[3],
                ]);
                match expected {
                    Expected::Message if !(FRAME_PREFIX..=MAX_MESSAGE_FRAME).contains(&length) => {
                        Err(Violation::FrameLength(length))
                    }
                    Expected::Attachment { len }
                        if length.checked_sub(FRAME_PREFIX) != Some(len) =>
                    {
                        Err(Violation::AttachmentLength {
                            announced: len,
                            frame: length,
                        })
                    }
                    _ => Ok(()),
                }
            }
            5 => match (self.header[4], expected) {
                (KIND_MESSAGE, Expected::Message)
                | (KIND_ATTACHMENT, Expected::Attachment { .. }) => Ok(()),
                (KIND_MESSAGE, Expected::Attachment { .. }) => Err(Violation::AttachmentExpected),
                (KIND_ATTACHMENT, Expected::Message) => Err(Violation::UnannouncedAttachment),
                (kind, _) => Err(Violation::UnknownKind(kind)),
            },
            6 if self.header[5] != 0 => Err(Violation::Flags(self.header[5])),
            7 | 8 if self.header[self.filled - 1] != 0 => Err(Violation::Reserved),
            _ => Ok(()),
        }
    }
}

/// Reads messages of type `M` (and their attachments) from a byte stream.
pub struct Decoder<M> {
    frame: Frame,
    /// A message whose attachment is due.
    pending: Option<M>,
    failed: Option<Violation>,
}

impl<M: Message> Default for Decoder<M> {
    fn default() -> Self {
        Self::new()
    }
}

impl<M: Message> Decoder<M> {
    pub fn new() -> Self {
        Self {
            frame: Frame::EMPTY,
            pending: None,
            failed: None,
        }
    }

    fn expected(&self) -> Expected {
        match self.pending.as_ref().and_then(Message::attachment) {
            Some(attachment) => Expected::Attachment {
                len: attachment.len,
            },
            None => Expected::Message,
        }
    }

    /// Bytes still missing from the frame being read (at least 1). Reading no more than
    /// this leaves nothing over for the caller to keep.
    pub fn needs(&self) -> usize {
        if self.frame.filled < HEADER_LEN {
            HEADER_LEN - self.frame.filled
        } else {
            (self.frame.body_len - self.frame.body.len()).max(1)
        }
    }

    /// Takes bytes from `input` up to the end of the current frame at most. Returns how
    /// many it took and, when that completed a message (with its attachment, if it
    /// announced one), the message. Call again with the rest of `input`.
    pub fn feed(&mut self, input: &[u8]) -> Result<(usize, Option<Decoded<M>>), Violation> {
        if let Some(violation) = &self.failed {
            return Err(violation.clone());
        }
        let result = self.feed_inner(input);
        if let Err(violation) = &result {
            self.failed = Some(violation.clone());
            self.frame = Frame::EMPTY;
            self.pending = None;
        }
        result
    }

    fn feed_inner(&mut self, input: &[u8]) -> Result<(usize, Option<Decoded<M>>), Violation> {
        let expected = self.expected();
        let mut used = 0;
        while self.frame.filled < HEADER_LEN {
            let Some(&byte) = input.get(used) else {
                return Ok((used, None));
            };
            self.frame.header[self.frame.filled] = byte;
            self.frame.filled += 1;
            used += 1;
            self.frame.check_header(expected)?;
            if self.frame.filled == HEADER_LEN {
                let length = u32::from_le_bytes([
                    self.frame.header[0],
                    self.frame.header[1],
                    self.frame.header[2],
                    self.frame.header[3],
                ]);
                // `check_header` bounded it to at least FRAME_PREFIX.
                self.frame.body_len = (length - FRAME_PREFIX) as usize;
            }
        }
        let rest = &input[used..];
        let take = (self.frame.body_len - self.frame.body.len()).min(rest.len());
        self.frame.body.extend_from_slice(&rest[..take]);
        used += take;
        if self.frame.body.len() < self.frame.body_len {
            return Ok((used, None));
        }
        let body = std::mem::take(&mut self.frame.body);
        self.frame = Frame::EMPTY;
        let decoded = match self.pending.take() {
            Some(message) => {
                // The header check made the frame an attachment of the announced length.
                if message.attachment().map(|a| &a.sha256) != Some(&Sha256::of(&body)) {
                    return Err(Violation::AttachmentDigest);
                }
                Some(Decoded {
                    message,
                    attachment: Some(body),
                })
            }
            None => {
                let message: M = serde_json::from_slice(&body).map_err(|e| json_violation(&e))?;
                check_message(&message)?;
                if message.attachment().is_some() {
                    self.pending = Some(message);
                    None
                } else {
                    Some(Decoded {
                        message,
                        attachment: None,
                    })
                }
            }
        };
        Ok((used, decoded))
    }

    /// Checks that the stream may end here: not inside a frame, and not before an
    /// announced attachment.
    pub fn finish(&self) -> Result<(), Violation> {
        if let Some(violation) = &self.failed {
            return Err(violation.clone());
        }
        if self.frame.filled > 0 || self.pending.is_some() {
            return Err(Violation::Truncated);
        }
        Ok(())
    }

    /// Reads the next message from `reader`, never past its last frame. `Ok(None)` at
    /// the end of the stream between messages.
    pub fn read<R: Read>(&mut self, reader: &mut R) -> Result<Option<Decoded<M>>, ReadError> {
        let mut buffer = [0u8; 64 * 1024];
        loop {
            let want = self.needs().min(buffer.len());
            let n = match reader.read(&mut buffer[..want]) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(ReadError::Io(e)),
            };
            if n == 0 {
                self.finish()?;
                return Ok(None);
            }
            let mut offset = 0;
            while offset < n {
                let (used, decoded) = self.feed(&buffer[offset..n])?;
                offset += used;
                if let Some(decoded) = decoded {
                    // `needs` kept the read within this frame, so nothing is left over.
                    return Ok(Some(decoded));
                }
            }
        }
    }
}

/// The violation for a body that is not a valid message. serde's own messages quote
/// the offending values (an address with its query string, a token), which must not
/// reach a log, so the reason names only the kind of error and where it is.
fn json_violation(error: &serde_json::Error) -> Violation {
    let kind = match error.classify() {
        serde_json::error::Category::Io => "unreadable",
        serde_json::error::Category::Syntax => "not JSON",
        serde_json::error::Category::Data => "not a valid message",
        serde_json::error::Category::Eof => "cut short",
    };
    Violation::Json(format!(
        "{kind} at line {} column {}",
        error.line(),
        error.column()
    ))
}

/// The checks both directions apply to a decoded or outgoing message.
fn check_message<M: Message>(message: &M) -> Result<(), Violation> {
    message.check()?;
    match (message.attachment_rule(), message.attachment()) {
        (_, Some(Attachment { len: 0, .. })) => Err(Violation::AttachmentEmpty),
        (AttachmentRule::Forbidden, Some(_)) => Err(Violation::AttachmentForbidden),
        (AttachmentRule::Required { .. }, None) => Err(Violation::AttachmentMissing),
        (
            AttachmentRule::Optional { max } | AttachmentRule::Required { max },
            Some(Attachment { len, .. }),
        ) if *len > max => Err(Violation::AttachmentTooLarge { len: *len, max }),
        _ => Ok(()),
    }
}

/// Why reading a message failed.
#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    Violation(Violation),
}

impl From<Violation> for ReadError {
    fn from(v: Violation) -> Self {
        Self::Violation(v)
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read from the plugin channel: {e}"),
            Self::Violation(v) => write!(f, "protocol violation: {v}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Why a message cannot be sent.
#[derive(Debug)]
pub enum EncodeError {
    /// The message breaks a rule its receiver would refuse it for.
    Violation(Violation),
    /// The attachment bytes do not match what the message announces.
    AttachmentMismatch,
    /// The serialized message is over [`MAX_MESSAGE_BYTES`].
    TooLarge(usize),
    Json(serde_json::Error),
    Io(io::Error),
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Violation(v) => write!(f, "message would be refused: {v}"),
            Self::AttachmentMismatch => {
                f.write_str("attachment bytes do not match the message's announcement")
            }
            Self::TooLarge(len) => write!(
                f,
                "message of {len} bytes is over the limit of {MAX_MESSAGE_BYTES}"
            ),
            Self::Json(e) => write!(f, "cannot serialize the message: {e}"),
            Self::Io(e) => write!(f, "cannot write to the plugin channel: {e}"),
        }
    }
}

impl std::error::Error for EncodeError {}

fn push_frame(out: &mut Vec<u8>, kind: u8, body: &[u8]) {
    // Callers bound `body` to the frame limits, far below u32::MAX.
    let length = body.len() as u32 + FRAME_PREFIX;
    out.extend_from_slice(&length.to_le_bytes());
    out.extend_from_slice(&[kind, 0, 0, 0]);
    out.extend_from_slice(body);
}

/// The frames for `message` and, when it announces one, its `attachment`, after the
/// checks the receiver will make. `attachment` must be exactly the bytes announced.
pub fn encode<M: Message>(message: &M, attachment: Option<&[u8]>) -> Result<Vec<u8>, EncodeError> {
    check_message(message).map_err(EncodeError::Violation)?;
    match (message.attachment(), attachment) {
        (None, None) => {}
        (Some(announced), Some(bytes)) if Attachment::of(bytes).as_ref() == Some(announced) => {}
        _ => return Err(EncodeError::AttachmentMismatch),
    }
    let json = serde_json::to_vec(message).map_err(EncodeError::Json)?;
    if json.len() > MAX_MESSAGE_BYTES as usize {
        return Err(EncodeError::TooLarge(json.len()));
    }
    let extra = attachment.map_or(0, |a| HEADER_LEN + a.len());
    let mut out = Vec::with_capacity(HEADER_LEN + json.len() + extra);
    push_frame(&mut out, KIND_MESSAGE, &json);
    if let Some(bytes) = attachment {
        push_frame(&mut out, KIND_ATTACHMENT, bytes);
    }
    Ok(out)
}

/// Encodes `message` (see [`encode`]) and writes it to `writer`.
pub fn write<M: Message, W: Write>(
    writer: &mut W,
    message: &M,
    attachment: Option<&[u8]>,
) -> Result<(), EncodeError> {
    let frames = encode(message, attachment)?;
    writer.write_all(&frames).map_err(EncodeError::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::{MAX_ATTACHMENT_FRAME, MAX_MESSAGE_FRAME};

    /// A message type exercising every attachment rule, independent of the protocol's
    /// own messages.
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
    enum Probe {
        Plain {
            n: u32,
        },
        /// May carry up to 16 bytes.
        Opt {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            attachment: Option<Attachment>,
        },
        /// Must carry up to 16 bytes.
        Req {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            attachment: Option<Attachment>,
        },
        /// May not carry any.
        Never {
            #[serde(default, skip_serializing_if = "Option::is_none")]
            attachment: Option<Attachment>,
        },
        /// May carry the largest attachment there is.
        Big {
            attachment: Attachment,
        },
        /// Breaks a message rule.
        Bad {},
    }

    impl Message for Probe {
        fn attachment(&self) -> Option<&Attachment> {
            match self {
                Probe::Opt { attachment }
                | Probe::Req { attachment }
                | Probe::Never { attachment } => attachment.as_ref(),
                Probe::Big { attachment } => Some(attachment),
                Probe::Plain { .. } | Probe::Bad {} => None,
            }
        }

        fn attachment_rule(&self) -> AttachmentRule {
            match self {
                Probe::Opt { .. } => AttachmentRule::Optional { max: 16 },
                Probe::Req { .. } => AttachmentRule::Required { max: 16 },
                Probe::Big { .. } => AttachmentRule::Optional {
                    max: MAX_ATTACHMENT_BYTES,
                },
                Probe::Plain { .. } | Probe::Never { .. } | Probe::Bad {} => {
                    AttachmentRule::Forbidden
                }
            }
        }

        fn check(&self) -> Result<(), Violation> {
            match self {
                Probe::Bad {} => Err(Violation::Message("bad".into())),
                _ => Ok(()),
            }
        }
    }

    fn header(length: u32, kind: u8, flags: u8, reserved: [u8; 2]) -> Vec<u8> {
        let mut out = length.to_le_bytes().to_vec();
        out.extend_from_slice(&[kind, flags, reserved[0], reserved[1]]);
        out
    }

    fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
        let mut out = header(body.len() as u32 + 4, kind, 0, [0, 0]);
        out.extend_from_slice(body);
        out
    }

    fn opt(bytes: &[u8]) -> (Probe, Vec<u8>) {
        let message = Probe::Opt {
            attachment: Attachment::of(bytes),
        };
        let frames = encode(&message, Some(bytes)).unwrap();
        (message, frames)
    }

    /// Feeds `input` in one call after another until it is used up, collecting messages
    /// or stopping at the first violation.
    fn feed_all(
        decoder: &mut Decoder<Probe>,
        input: &[u8],
    ) -> Result<Vec<Decoded<Probe>>, Violation> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < input.len() {
            let (used, decoded) = decoder.feed(&input[offset..])?;
            assert!(used > 0, "no progress");
            offset += used;
            out.extend(decoded);
        }
        Ok(out)
    }

    fn decode_all(input: &[u8]) -> Result<Vec<Decoded<Probe>>, Violation> {
        let mut decoder = Decoder::new();
        let out = feed_all(&mut decoder, input)?;
        decoder.finish()?;
        Ok(out)
    }

    #[test]
    fn messages_and_attachments_round_trip() {
        let plain = Probe::Plain { n: 7 };
        let (with, mut stream) = opt(b"0123456789abcdef");
        stream.extend(encode(&plain, None).unwrap());
        let decoded = decode_all(&stream).unwrap();
        assert_eq!(
            decoded,
            vec![
                Decoded {
                    message: with,
                    attachment: Some(b"0123456789abcdef".to_vec())
                },
                Decoded {
                    message: plain,
                    attachment: None
                },
            ]
        );
    }

    #[test]
    fn truncation_at_every_byte_emits_nothing_incomplete_and_fails_at_the_end() {
        let (first, mut stream) = opt(b"payload");
        let first_end = stream.len();
        let message_end = first_end - HEADER_LEN - b"payload".len();
        stream.extend(encode(&Probe::Plain { n: 1 }, None).unwrap());
        for cut in 0..=stream.len() {
            let prefix = &stream[..cut];
            // In one piece and one byte at a time.
            for chunked in [false, true] {
                let mut decoder = Decoder::new();
                let mut decoded = Vec::new();
                if chunked {
                    for byte in prefix.chunks(1) {
                        decoded.extend(feed_all(&mut decoder, byte).unwrap());
                    }
                } else {
                    decoded = feed_all(&mut decoder, prefix).unwrap();
                }
                let complete = match cut {
                    c if c == stream.len() => 2,
                    c if c >= first_end => 1,
                    _ => 0,
                };
                assert_eq!(decoded.len(), complete, "cut {cut}");
                if complete >= 1 {
                    assert_eq!(decoded[0].message, first);
                }
                let at_boundary = cut == 0 || cut == first_end || cut == stream.len();
                // Between the message and its attachment the stream may not end either.
                assert_eq!(decoder.finish().is_ok(), at_boundary, "cut {cut}");
                if cut == message_end {
                    assert_eq!(decoder.finish(), Err(Violation::Truncated));
                }
            }
        }
    }

    #[test]
    fn length_fields_are_checked_at_and_past_their_limits() {
        for length in 0..FRAME_PREFIX {
            assert_eq!(
                decode_all(&header(length, 1, 0, [0, 0])),
                Err(Violation::FrameLength(length))
            );
        }
        // The largest message frame passes its header; one more byte does not.
        let mut decoder = Decoder::<Probe>::new();
        let (used, _) = decoder
            .feed(&header(MAX_MESSAGE_FRAME, 1, 0, [0, 0]))
            .unwrap();
        assert_eq!(used, HEADER_LEN);
        assert_eq!(decoder.needs(), MAX_MESSAGE_BYTES as usize);
        for length in [MAX_MESSAGE_FRAME + 1, MAX_ATTACHMENT_FRAME, u32::MAX] {
            assert_eq!(
                decode_all(&header(length, 1, 0, [0, 0])),
                Err(Violation::FrameLength(length))
            );
        }
    }

    #[test]
    fn a_message_of_exactly_the_largest_size_is_accepted() {
        let json = br#"{"t":"plain","n":1}"#;
        let mut body = json.to_vec();
        body.resize(MAX_MESSAGE_BYTES as usize, b' ');
        let decoded = decode_all(&frame(1, &body)).unwrap();
        assert_eq!(decoded[0].message, Probe::Plain { n: 1 });
        body.push(b' ');
        assert_eq!(
            decode_all(&frame(1, &body)),
            Err(Violation::FrameLength(MAX_MESSAGE_FRAME + 1))
        );
    }

    #[test]
    fn the_largest_attachment_is_accepted_and_one_byte_more_is_refused() {
        let bytes = vec![0xa5; MAX_ATTACHMENT_BYTES as usize];
        let message = Probe::Big {
            attachment: Attachment::of(&bytes).unwrap(),
        };
        let stream = encode(&message, Some(&bytes)).unwrap();
        let decoded = decode_all(&stream).unwrap();
        assert_eq!(decoded[0].attachment.as_deref(), Some(&bytes[..]));

        let one_more = vec![0xa5; MAX_ATTACHMENT_BYTES as usize + 1];
        assert_eq!(Attachment::of(&one_more), None);
        let announced = Probe::Big {
            attachment: Attachment {
                len: MAX_ATTACHMENT_BYTES + 1,
                sha256: Sha256::of(&one_more),
            },
        };
        let json = serde_json::to_vec(&announced).unwrap();
        assert_eq!(
            decode_all(&frame(1, &json)),
            Err(Violation::AttachmentTooLarge {
                len: MAX_ATTACHMENT_BYTES + 1,
                max: MAX_ATTACHMENT_BYTES
            })
        );
    }

    #[test]
    fn kinds_flags_and_reserved_bytes_must_be_known_and_zero() {
        for kind in [0u8, 3, 4, 0x7f, 0x80, 0xff] {
            assert_eq!(
                decode_all(&header(8, kind, 0, [0, 0])),
                Err(Violation::UnknownKind(kind))
            );
        }
        for flags in [1u8, 2, 0x80, 0xff] {
            assert_eq!(
                decode_all(&header(8, 1, flags, [0, 0])),
                Err(Violation::Flags(flags))
            );
        }
        for reserved in [[1u8, 0], [0, 1], [0xff, 0xff]] {
            assert_eq!(
                decode_all(&header(8, 1, 0, reserved)),
                Err(Violation::Reserved)
            );
        }
    }

    #[test]
    fn an_attachment_nobody_announced_is_refused() {
        assert_eq!(
            decode_all(&frame(2, b"bytes")),
            Err(Violation::UnannouncedAttachment)
        );
        let mut stream = encode(&Probe::Plain { n: 1 }, None).unwrap();
        stream.extend(frame(2, b"bytes"));
        assert_eq!(decode_all(&stream), Err(Violation::UnannouncedAttachment));
    }

    #[test]
    fn a_second_attachment_is_refused() {
        let (_, mut stream) = opt(b"once");
        stream.extend(frame(2, b"once"));
        assert_eq!(decode_all(&stream), Err(Violation::UnannouncedAttachment));
    }

    #[test]
    fn a_message_where_the_attachment_is_due_is_refused() {
        let (_, stream) = opt(b"due");
        let message_end = stream.len() - HEADER_LEN - 3;
        // A message frame of the announced length is refused at its kind byte.
        let mut bad = stream[..message_end].to_vec();
        bad.extend(frame(1, b"{} "));
        assert_eq!(decode_all(&bad), Err(Violation::AttachmentExpected));
        // Any other message frame already at its length.
        let mut bad = stream[..message_end].to_vec();
        bad.extend(encode(&Probe::Plain { n: 1 }, None).unwrap());
        assert!(matches!(
            decode_all(&bad),
            Err(Violation::AttachmentLength { announced: 3, .. })
        ));
    }

    #[test]
    fn attachments_of_another_length_or_digest_are_refused() {
        let (_, stream) = opt(b"exactly");
        let message_end = stream.len() - HEADER_LEN - 7;
        for body in [&b"exactl"[..], b"exactly!"] {
            let mut bad = stream[..message_end].to_vec();
            bad.extend(frame(2, body));
            assert_eq!(
                decode_all(&bad),
                Err(Violation::AttachmentLength {
                    announced: 7,
                    frame: body.len() as u32 + 4
                })
            );
        }
        let mut bad = stream[..message_end].to_vec();
        bad.extend(frame(2, b"Exactly"));
        assert_eq!(decode_all(&bad), Err(Violation::AttachmentDigest));
    }

    #[test]
    fn attachment_rules_of_the_message_are_enforced() {
        let announce = |len: u32| Attachment {
            len,
            sha256: Sha256::of(b""),
        };
        let cases = [
            (
                Probe::Never {
                    attachment: Some(announce(1)),
                },
                Violation::AttachmentForbidden,
            ),
            (
                Probe::Req { attachment: None },
                Violation::AttachmentMissing,
            ),
            (
                Probe::Opt {
                    attachment: Some(announce(17)),
                },
                Violation::AttachmentTooLarge { len: 17, max: 16 },
            ),
            (
                Probe::Req {
                    attachment: Some(announce(17)),
                },
                Violation::AttachmentTooLarge { len: 17, max: 16 },
            ),
            (
                Probe::Opt {
                    attachment: Some(announce(0)),
                },
                Violation::AttachmentEmpty,
            ),
            (Probe::Bad {}, Violation::Message("bad".into())),
        ];
        for (message, violation) in cases {
            let json = serde_json::to_vec(&message).unwrap();
            assert_eq!(
                decode_all(&frame(1, &json)),
                Err(violation.clone()),
                "{message:?}"
            );
            assert!(
                matches!(encode(&message, None), Err(EncodeError::Violation(v)) if v == violation),
                "{message:?}"
            );
        }
        // At the limit.
        let (_, stream) = opt(&[7; 16]);
        assert!(decode_all(&stream).is_ok());
    }

    #[test]
    fn bodies_that_are_not_valid_json_messages_are_refused() {
        for body in [
            &b""[..],
            b"{",
            b"[1]",
            b"\"plain\"",
            b"null",
            b"{\"t\":\"plain\",\"n\":1}x",
            b"{\"t\":\"plain\",\"n\":1}{}",
            b"{\"t\":\"plain\",\"n\":NaN}",
            b"{\"t\":\"plain\",\"n\":Infinity}",
            b"{\"t\":\"plain\",\"n\":1e999}",
            b"{\"t\":\"pl\xffain\",\"n\":1}",
            b"\xef\xbb\xbf{\"t\":\"plain\",\"n\":1}",
        ] {
            let result = decode_all(&frame(1, body));
            assert!(
                matches!(result, Err(Violation::Json(_))),
                "{body:?}: {result:?}"
            );
        }
    }

    #[test]
    fn a_violation_is_final() {
        let mut decoder = Decoder::<Probe>::new();
        assert!(decoder.feed(&header(1, 1, 0, [0, 0])).is_err());
        let good = encode(&Probe::Plain { n: 1 }, None).unwrap();
        assert_eq!(decoder.feed(&good), Err(Violation::FrameLength(1)));
        assert_eq!(decoder.finish(), Err(Violation::FrameLength(1)));
    }

    #[test]
    fn violation_reasons_never_quote_the_message() {
        let secret = "https://bank.example/account?token=s3cr3t";
        for body in [
            format!(r#"{{"t":"plain","n":"{secret}"}}"#),
            format!(r#"{{"t":"{secret}"}}"#),
            format!(r#"{{"t":"plain","n":1,"{secret}":1}}"#),
            format!(r#"{{"t":"plain","n":1"{secret}"#),
        ] {
            let Err(Violation::Json(reason)) = decode_all(&frame(1, body.as_bytes())) else {
                panic!("accepted: {body}");
            };
            assert!(!reason.contains("s3cr3t"), "{reason}");
            assert!(
                !Violation::Json(reason.clone()).to_string().contains("bank"),
                "{reason}"
            );
        }
    }

    #[test]
    fn reading_stops_at_each_message_and_reports_a_cut_stream() {
        let (first, mut stream) = opt(b"abc");
        let first_end = stream.len();
        stream.extend(encode(&Probe::Plain { n: 2 }, None).unwrap());
        let mut reader = io::Cursor::new(stream.clone());
        let mut decoder = Decoder::<Probe>::new();
        let one = decoder.read(&mut reader).unwrap().unwrap();
        assert_eq!(one.message, first);
        assert_eq!(
            reader.position() as usize,
            first_end,
            "read past the message"
        );
        let two = decoder.read(&mut reader).unwrap().unwrap();
        assert_eq!(two.message, Probe::Plain { n: 2 });
        assert!(decoder.read(&mut reader).unwrap().is_none());

        let mut cut = io::Cursor::new(stream[..first_end - 1].to_vec());
        let mut decoder = Decoder::<Probe>::new();
        assert!(matches!(
            decoder.read(&mut cut),
            Err(ReadError::Violation(Violation::Truncated))
        ));
    }

    #[test]
    fn encoding_refuses_bytes_that_do_not_match_the_announcement() {
        let message = Probe::Opt {
            attachment: Attachment::of(b"abc"),
        };
        assert!(matches!(
            encode(&message, None),
            Err(EncodeError::AttachmentMismatch)
        ));
        assert!(matches!(
            encode(&message, Some(b"abd")),
            Err(EncodeError::AttachmentMismatch)
        ));
        assert!(matches!(
            encode(&Probe::Opt { attachment: None }, Some(b"abc")),
            Err(EncodeError::AttachmentMismatch)
        ));
        let mut out = Vec::new();
        write(&mut out, &message, Some(b"abc")).unwrap();
        assert_eq!(out, encode(&message, Some(b"abc")).unwrap());
    }

    #[test]
    fn digests_are_lowercase_hex_sha256() {
        assert_eq!(
            Sha256::of(b"abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(
            Sha256::new("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD")
                .is_err()
        );
        assert!(Sha256::new("ba78").is_err());
        let digest = serde_json::to_string(&Sha256::of(b"abc")).unwrap();
        assert!(serde_json::from_str::<Sha256>(&digest).is_ok());
        assert!(serde_json::from_str::<Sha256>(&digest.replace('a', "g")).is_err());
    }
}
