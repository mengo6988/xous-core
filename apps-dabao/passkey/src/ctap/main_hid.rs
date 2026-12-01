#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2022 Google LLC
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

use std::time::Instant;
use crate::ctap::hid::{
    CtapHid, CtapHidCommand, CtapHidError, HidPacket, HidPacketIterator, Message,
};
use crate::ctap::{Channel, CtapState, TimedPermission};
use crate::env::Env;
use std::time::Duration;

/// Implements the standard CTAP command processing for HID.
pub struct MainHid {
    hid: CtapHid,
    wink_permission: TimedPermission,
}

impl MainHid {
    const WINK_TIMEOUT_DURATION: Duration = Duration::from_millis(5000);

    /// Instantiates a HID handler for CTAP1, CTAP2 and Wink.
    pub fn new() -> Self {
        let capabilities =
            CtapHid::CAPABILITY_WINK | CtapHid::CAPABILITY_CBOR | CtapHid::CAPABILITY_NMSG;

        let hid = CtapHid::new(capabilities);
        let wink_permission = TimedPermission::waiting();
        MainHid {
            hid,
            wink_permission,
        }
    }

    /// Processes an incoming USB HID packet, and returns an iterator for all outgoing packets.
    pub fn process_hid_packet(
        &mut self,
        env: &mut impl Env,
        packet: &HidPacket,
        now: Instant,
        ctap_state: &mut CtapState,
    ) -> HidPacketIterator {
        if let Some(message) = self.hid.parse_packet(env, packet, now) {
            let processed_message = self.process_message(env, message, now, ctap_state);
            log::trace!("Sending message: {:02x?}", processed_message);
            CtapHid::split_message(processed_message)
        } else {
            HidPacketIterator::none()
        }
    }

    /// Processes a message's commands that affect the protocol outside HID.
    pub fn process_message(
        &mut self,
        env: &mut impl Env,
        message: Message,
        now: Instant,
        ctap_state: &mut CtapState,
    ) -> Message {
        // If another command arrives, stop winking to prevent accidential button touches.
        self.wink_permission = TimedPermission::waiting();

        let cid = message.cid;
        match message.cmd {
            // CTAP 2.1 from 2021-06-15, section 11.2.9.1.1.
            CtapHidCommand::Msg => {
                // No CTAP1 backward compatibility, so this command is invalid.
                CtapHid::error_message(cid, CtapHidError::InvalidCmd)
            }
            // CTAP 2.1 from 2021-06-15, section 11.2.9.1.2.
            CtapHidCommand::Cbor => {
                // Each transaction is atomic, so we process the command directly here and
                // don't handle any other packet in the meantime.
                // TODO: Send "Processing" type keep-alive packets in the meantime.
                let response =
                    ctap_state.process_command(env, &message.payload, Channel::MainHid(cid), now);
                Message {
                    cid,
                    cmd: CtapHidCommand::Cbor,
                    payload: response,
                }
            }
            // CTAP 2.1 from 2021-06-15, section 11.2.9.2.1.
            CtapHidCommand::Wink => {
                if message.payload.is_empty() {
                    self.wink_permission =
                        TimedPermission::granted(now, Self::WINK_TIMEOUT_DURATION);
                    // The response is empty like the request.
                    message
                } else {
                    CtapHid::error_message(cid, CtapHidError::InvalidLen)
                }
            }
            // All other commands have already been processed, keep them as is.
            _ => message,
        }
    }

    /// Returns whether a wink permission is currently granted.
    pub fn should_wink(&self, now: Instant) -> bool {
        self.wink_permission.is_granted(now)
    }

    /// Updates the timeout for the wink permission.
    pub fn update_wink_timeout(&mut self, now: Instant) {
        self.wink_permission = self.wink_permission.check_expiration(now);
    }
}
