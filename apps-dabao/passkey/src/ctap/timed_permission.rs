#![cfg_attr(rustfmt, rustfmt_skip)]
// Copyright2019-2021 Google LLC
//
// Licensed under the Apache License, Version 2 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::time::Instant;
use std::time::Duration;
#[cfg(feature="xous")]
use crate::env::Env;
#[cfg(feature="xous")]
use crate::api::user_presence::UserPresence;

#[derive(Debug, Copy, Clone)]
pub enum TimedPermission {
    Waiting,
    Granted(Instant),
}

impl TimedPermission {
    pub fn waiting() -> TimedPermission {
        TimedPermission::Waiting
    }

    pub fn granted(now: Instant, grant_duration: Duration) -> TimedPermission {
        // TODO: Should panic or saturate if the grant duration is too big.
        TimedPermission::Granted(now.checked_add(grant_duration).unwrap())
    }

    // Checks if the timeout is not reached, false for differing ClockValue frequencies.
    pub fn is_granted(&self, now: Instant) -> bool {
        if let TimedPermission::Granted(timeout) = self {
            return timeout.checked_duration_since(now).is_some();
        }
        false
    }

    // Consumes the state and returns the current new permission state at time "now".
    // Returns a new state for differing ClockValue frequencies.
    pub fn check_expiration(self, now: Instant) -> TimedPermission {
        if let TimedPermission::Granted(timeout) = self {
            if timeout.checked_duration_since(now).is_some() {
                return TimedPermission::Granted(timeout);
            }
        }
        TimedPermission::Waiting
    }
}

