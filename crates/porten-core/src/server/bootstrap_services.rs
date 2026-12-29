// Copyright 2026 Cloudflare, Inc.
// Modifications copyright 2026 the Porten authors: this file is changed from
// Pingora's, see FORK.md at the top of the repository.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#[cfg(unix)]
pub use super::fds::Fds;
use log::debug;
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::broadcast;

#[cfg(unix)]
use crate::server::ListenFds;

use crate::server::ExecutionPhase;

/// Encapsulation of the data needed to bootstrap the server
pub struct Bootstrap {
    completed: bool,

    execution_phase_watch: broadcast::Sender<ExecutionPhase>,

    #[cfg(unix)]
    listen_fds: ListenFds,
}

impl Bootstrap {
    pub fn new(execution_phase_watch: &broadcast::Sender<ExecutionPhase>) -> Self {
        Bootstrap {
            #[cfg(unix)]
            listen_fds: Arc::new(Mutex::new(Fds::new())),
            execution_phase_watch: execution_phase_watch.clone(),
            completed: false,
        }
    }

    pub fn bootstrap(&mut self) {
        // already bootstrapped
        if self.completed {
            return;
        }

        // Porten: these two were `info`: every worker has a server, and each
        // said them (FORK.md).
        debug!("Bootstrap starting");

        self.execution_phase_watch
            .send(ExecutionPhase::Bootstrap)
            .ok();

        debug!("Bootstrap done");

        self.completed = true;

        self.execution_phase_watch
            .send(ExecutionPhase::BootstrapComplete)
            .ok();
    }

    #[cfg(unix)]
    pub fn get_fds(&self) -> ListenFds {
        self.listen_fds.clone()
    }
}
