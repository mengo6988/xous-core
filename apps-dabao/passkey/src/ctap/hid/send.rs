#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2019-2022 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use super::{CtapHid, HidPacket, Message};

/// Iterator for HID packets.
///
/// The `new` constructor splits the CTAP `Message` into `HidPacket`s for sending over USB.
pub struct HidPacketIterator(Option<MessageSplitter>);

impl HidPacketIterator {
    pub fn new(message: Message) -> Option<HidPacketIterator> {
        let splitter = MessageSplitter::new(message);
        if splitter.is_some() {
            Some(HidPacketIterator(splitter))
        } else {
            None
        }
    }

    pub fn none() -> HidPacketIterator {
        HidPacketIterator(None)
    }

    pub fn has_data(&self) -> bool {
        if let Some(ms) = &self.0 {
            ms.finished()
        } else {
            false
        }
    }
}

impl Iterator for HidPacketIterator {
    type Item = HidPacket;

    fn next(&mut self) -> Option<HidPacket> {
        match &mut self.0 {
            Some(splitter) => splitter.next(),
            None => None,
        }
    }
}

struct MessageSplitter {
    message: Message,
    packet: HidPacket,
    seq: Option<u8>,
    i: usize,
}

impl MessageSplitter {
    /// Try to split this message into an iterator of HID packets.
    ///
    /// This fails if the message is too long to fit into a sequence of HID packets.
    pub fn new(message: Message) -> Option<MessageSplitter> {
        if message.payload.len() > 7609 {
            None
        } else {
            // Cache the CID, as it is constant for all packets in this message.
            let mut packet = [0; 64];
            packet[..4].copy_from_slice(&message.cid);

            Some(MessageSplitter {
                message,
                packet,
                seq: None,
                i: 0,
            })
        }
    }

    /// Copy as many bytes as possible from data to dst, and return how many bytes are copied.
    ///
    /// Contrary to copy_from_slice, this doesn't require slices of the same length.
    /// All unused bytes in dst are set to zero, as if the data was padded with zeros to match.
    fn consume_data(dst: &mut [u8], data: &[u8]) -> usize {
        let dst_len = dst.len();
        let data_len = data.len();

        if data_len <= dst_len {
            // data fits in dst, copy all the bytes.
            dst[..data_len].copy_from_slice(data);
            for byte in dst[data_len..].iter_mut() {
                *byte = 0;
            }
            data_len
        } else {
            // Fill all of dst.
            dst.copy_from_slice(&data[..dst_len]);
            dst_len
        }
    }

    // Is there more data to iterate over?
    fn finished(&self) -> bool {
        let payload_len = self.message.payload.len();
        match self.seq {
            None => true,
            Some(_) => self.i < payload_len,
        }
    }
}

impl Iterator for MessageSplitter {
    type Item = HidPacket;

    fn next(&mut self) -> Option<HidPacket> {
        let payload_len = self.message.payload.len();
        match self.seq {
            None => {
                // First, send an initialization packet.
                self.packet[4] = self.message.cmd as u8 | CtapHid::TYPE_INIT_BIT;
                self.packet[5] = (payload_len >> 8) as u8;
                self.packet[6] = payload_len as u8;

                self.seq = Some(0);
                self.i =
                    MessageSplitter::consume_data(&mut self.packet[7..], &self.message.payload);
                Some(self.packet)
            }
            Some(seq) => {
                // Send the next continuation packet, if any.
                if self.i < payload_len {
                    self.packet[4] = seq;
                    self.seq = Some(seq + 1);
                    self.i += MessageSplitter::consume_data(
                        &mut self.packet[5..],
                        &self.message.payload[self.i..],
                    );
                    Some(self.packet)
                } else {
                    None
                }
            }
        }
    }
}
