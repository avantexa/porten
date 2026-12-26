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

#![warn(clippy::all)]
#![allow(clippy::new_without_default)]
#![allow(clippy::type_complexity)]
#![allow(clippy::match_wild_err_arm)]
#![allow(clippy::missing_safety_doc)]
#![allow(clippy::upper_case_acronyms)]
//! # Pingora
//!
//! Pingora is a framework to build fast, reliable and programmable networked systems at Internet scale.
//!
//! # Features
//! - Http 1.x and Http 2
//! - Modern TLS with rustls
//!
//! # Usage
//! This crate provides low level service and protocol implementation and abstraction.
//!
//! If looking to build a (reverse) proxy, see [`porten-proxy`](https://docs.rs/pingora-proxy) crate.

pub use porten_core::*;

/// HTTP header objects that preserve http header cases
pub mod http {
    pub use porten_http::*;
}

/// Caching services and tooling
pub mod cache {
    pub use porten_cache::*;
}

/// Load balancing recipes
pub mod lb {
    pub use porten_load_balancing::*;
}

/// Proxying recipes
pub mod proxy {
    pub use porten_proxy::*;
}

/// A useful set of types for getting started
pub mod prelude {
    pub use porten_core::prelude::*;
    pub use porten_http::prelude::*;
    pub use porten_timeout::*;

    // The cache's prelude is empty.
    #[allow(unused_imports)]
    pub use porten_cache::prelude::*;

    pub use porten_load_balancing::prelude::*;

    pub use porten_proxy::prelude::*;
}
