//! Feeds arbitrary bytes to the frame decoders of both directions, in pieces of the
//! size the first byte picks, and the same bytes as JSON to the message and guest call
//! parsers. Nothing may panic, a decoder must make progress without taking more than
//! it is given, and every decoded message must encode again to frames that decode to
//! the same message.

#![no_main]

use ipc::codec::{Decoded, Decoder, EncodeError, Message, encode};
use ipc::messages::{BrowserMessage, HostMessage};
use ipc::request::GuestCall;
use libfuzzer_sys::fuzz_target;

fn decode_all<M: Message>(data: &[u8], piece: usize) -> Vec<Decoded<M>> {
    let mut decoder = Decoder::<M>::new();
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let end = (offset + piece).min(data.len());
        let Ok((used, decoded)) = decoder.feed(&data[offset..end]) else {
            return out;
        };
        assert!(used > 0 && used <= end - offset, "no progress or over-read");
        offset += used;
        out.extend(decoded);
    }
    let _ = decoder.finish();
    out
}

fn run<M: Message + PartialEq + std::fmt::Debug>(data: &[u8], piece: usize) {
    for decoded in decode_all::<M>(data, piece) {
        let frames = match encode(&decoded.message, decoded.attachment.as_deref()) {
            Ok(frames) => frames,
            // Re-serializing can grow a message (`1e15` becomes `1000000000000000.0`),
            // so one near the limit may not fit again; nothing else may fail.
            Err(EncodeError::TooLarge(_)) => continue,
            Err(e) => panic!("a decoded message does not encode again: {e}"),
        };
        let again = decode_all::<M>(&frames, frames.len());
        assert_eq!(again, vec![decoded]);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    let piece = usize::from(first % 64) + 1;
    run::<HostMessage>(rest, piece);
    run::<BrowserMessage>(rest, piece);
    if let Ok(HostMessage::Request { request, .. }) = serde_json::from_slice::<HostMessage>(rest) {
        let _ = request.validate();
    }
    let _ = serde_json::from_slice::<BrowserMessage>(rest);
    if let Ok(call) = serde_json::from_slice::<GuestCall>(rest) {
        let _ = call.request.validate();
    }
});
