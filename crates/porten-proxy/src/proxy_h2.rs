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

use futures::FutureExt;

use super::*;
use crate::proxy_cache::{range_filter::RangeBodyFilter, ServeFromCache};
use crate::proxy_common::*;
use http::{header::CONTENT_LENGTH, Method, StatusCode};
use porten_cache::CachePhase;
use porten_core::protocols::http::authority::{
    raw_target_authority, validate_request_authority, RawTargetAuthority,
};
use porten_core::protocols::http::v2::{client::Http2Session, write_body};

/// Derive H2 `:path`, separating H1 absolute-form components ([RFC 9113 section 8.3.1]).
///
/// Reclassifies after filters and rejects non-UTF-8 or ambiguous targets.
///
/// [RFC 9113 section 8.3.1]: https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1
fn h2_path_and_query(header: &RequestHeader) -> Result<http::uri::PathAndQuery> {
    let target = header.raw_path();
    if !header.raw_path_is_utf8() {
        return Error::e_explain(
            InvalidHTTPHeader,
            "non-UTF-8 request target cannot be forwarded over HTTP/2",
        );
    }
    let Some(uri_path_and_query) = header.uri.path_and_query() else {
        return Ok(http::uri::PathAndQuery::from_static("/"));
    };
    // Preserve origin-form and the server-wide `OPTIONS *` asterisk-form (RFC 9112 section 3.2.4).
    // https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.4
    if target.starts_with(b"/") || target == b"*" {
        return Ok(uri_path_and_query.clone());
    }

    // Origin-form and asterisk-form returned above; classify the remainder to extract an H1
    // absolute-form path/query or reject ambiguous authority syntax.
    let absolute_path_and_query = match raw_target_authority(target) {
        RawTargetAuthority::None => return Ok(uri_path_and_query.clone()),
        RawTargetAuthority::AmbiguousAuthority => {
            return Error::e_explain(
                InvalidHTTPHeader,
                "ambiguous HTTP absolute-form request target",
            )
        }
        RawTargetAuthority::Absolute { path_and_query, .. } => path_and_query,
    };
    if absolute_path_and_query.is_empty() {
        return Ok(http::uri::PathAndQuery::from_static("/"));
    }
    if absolute_path_and_query.first() == Some(&b'?') {
        let mut origin_form = Vec::with_capacity(absolute_path_and_query.len() + 1);
        origin_form.push(b'/');
        origin_form.extend_from_slice(absolute_path_and_query);
        return http::uri::PathAndQuery::try_from(origin_form).or_err(
            InvalidHTTPHeader,
            "invalid query in absolute-form request target",
        );
    }
    http::uri::PathAndQuery::try_from(absolute_path_and_query).or_err(
        InvalidHTTPHeader,
        "invalid path in absolute-form request target",
    )
}

fn update_h2_scheme_authority(
    header: &mut RequestHeader,
    raw_host: &[u8],
    tls: bool,
    path_and_query: http::uri::PathAndQuery,
) -> Result<()> {
    let authority = http::uri::Authority::try_from(raw_host).map_err(|cause| {
        Error::because(
            InvalidHTTPHeader,
            format!("invalid authority from Host {raw_host:?}"),
            cause,
        )
    })?;
    // Last guard before this authority is serialized on the wire.
    if authority.as_str().contains('@') {
        return Error::e_explain(InvalidHTTPHeader, "userinfo in Host header");
    }

    let scheme = if tls { "https" } else { "http" };
    let uri = http::uri::Builder::new()
        .scheme(scheme)
        .authority(authority)
        .path_and_query(path_and_query)
        .build();
    match uri {
        Ok(uri) => {
            header.set_uri(uri);
            Ok(())
        }
        Err(_) => Error::e_explain(
            InvalidHTTPHeader,
            format!("failed to build H2 URI from Host {raw_host:?}"),
        ),
    }
}

impl<SV> HttpProxy<SV> {
    pub(crate) async fn proxy_down_to_up(
        &self,
        session: &mut Session,
        client_session: &mut Http2Session,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, Option<Box<Error>>)
    // (reuse_server, error)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut req = session.req_header().clone();
        let authority_policy = AuthorityPolicy::from(session.downstream_session.is_custom());

        // A patched HTTP/1 parser can preserve non-UTF-8 request-target bytes, but `http::Uri`,
        // which the H2 client API requires, cannot represent them. Reject client input as a
        // downstream error before a filter has a chance to mutate the target. This wire-format
        // constraint applies to both standard and custom downstream authority policies.
        if !req.raw_path_is_utf8() {
            let e = Error::explain(
                InvalidHTTPHeader,
                "non-UTF-8 request target cannot be forwarded over HTTP/2",
            );
            return (false, Some(e.into_down()));
        }

        if req.version != Version::HTTP_2 || authority_policy.is_custom() {
            if let Err(e) =
                sanitize_h2_upstream_request(&mut req, peer.options.http_upstream_request_policy)
            {
                return (false, Some(e.into_down()));
            }
            /* remove H1 specific headers */
            // https://github.com/hyperium/h2/blob/d3b9f1e36aadc1a7a6804e2f8e86d3fe4a244b4f/src/proto/streams/send.rs#L72
            req.remove_header(&http::header::TRANSFER_ENCODING);
            req.remove_header(&http::header::CONNECTION);
            req.remove_header(&http::header::UPGRADE);
            req.remove_header(KEEP_ALIVE);
            req.remove_header(PROXY_CONNECTION);
        }

        /* turn it into h2 */
        req.set_version(Version::HTTP_2);

        if session.cache.enabled() {
            porten_cache::filters::upstream::request_filter(
                &mut req,
                session.cache.maybe_cache_meta(),
            );
            session.mark_upstream_headers_mutated_for_cache();
        }

        match self
            .inner
            .upstream_request_filter(session, &mut req, ctx)
            .await
        {
            Ok(_) => { /* continue */ }
            Err(e) => {
                return (false, Some(e));
            }
        }

        if authority_policy.is_standard() {
            if let Err(e) = reconcile_upstream_authority(&mut req) {
                return (false, Some(e.into_in()));
            }
            if let Err(e) = validate_request_authority(&req) {
                // The final filter-produced request is invalid, so classify this as internal.
                return (false, Some(e.into_in()));
            }
        }

        // A Host-less H1 absolute-form request still needs H2 :authority. Copy its raw target
        // authority into local storage without inserting a temporary Host header.
        let raw_authority =
            if req.headers.get(http::header::HOST).is_none() && authority_policy.is_standard() {
                raw_target_authority(req.raw_path())
                    .authority()
                    .map(<[u8]>::to_owned)
            } else {
                None
            };
        if req.headers.get(http::header::HOST).is_none()
            && req.uri.authority().is_none()
            && raw_authority.is_none()
        {
            // The final filter-produced request has no authority source.
            let e = Error::explain(InvalidHTTPHeader, "no authority for H2 upstream request");
            return (false, Some(e.into_in()));
        }

        // Run for every request, including Host-less HTTP/1.0, before conversion to
        // `http::request::Parts` discards RequestHeader's raw byte fallback. A failure here after
        // the initial check was produced by a filter and is therefore internal.
        let path_and_query = match h2_path_and_query(&req) {
            Ok(path_and_query) => path_and_query,
            Err(e) => return (false, Some(e.into_in())),
        };

        // Remove H1 `Host` header, save it in order to add to :authority
        // We do this because certain H2 servers expect request not to have a host header.
        // The `Host` is removed after the upstream filters above for 2 reasons
        // 1. there is no API to change the :authority header
        // 2. the filter code needs to be aware of the host vs :authority across http versions otherwise
        let host = req.remove_header(&http::header::HOST);

        session.upstream_compression.request_filter(&req);
        let body_empty = session.as_mut().is_body_empty();

        // whether we support sending END_STREAM on HEADERS if body is empty
        let send_end_stream = req.send_end_stream().expect("req must be h2");

        // Host is consumed locally to build :authority and is never sent on the H2 wire.
        let authority = host
            .as_ref()
            .map(|host| host.as_bytes())
            .or(raw_authority.as_deref());
        if let Some(authority) = authority {
            if let Err(e) =
                update_h2_scheme_authority(&mut req, authority, peer.is_tls(), path_and_query)
            {
                return (false, Some(e));
            }
        }

        let req: http::request::Parts = req.into();

        debug!("Request to h2: {req:?}");

        // send END_STREAM on HEADERS
        let send_header_eos = send_end_stream && body_empty;
        debug!("send END_STREAM on HEADERS: {send_end_stream}");

        let req = Box::new(RequestHeader::from(req));
        if let Err(e) = client_session.write_request_header(req, send_header_eos) {
            return (false, Some(e.into_up()));
        }

        if !send_end_stream && body_empty {
            // send END_STREAM on empty DATA frame
            match client_session.write_request_body(Bytes::new(), true).await {
                Ok(()) => debug!("sent empty DATA frame to h2"),
                Err(e) => {
                    return (false, Some(e.into_up()));
                }
            }
        }

        client_session.read_timeout = peer.options.read_timeout;

        // take the body writer out of the client for easy duplex
        let mut client_body = client_session
            .take_request_body_writer()
            .expect("already send request header");

        // need to get the write_timeout here since we pass the h2 SendStream
        // directly to bidirection_down_to_up
        let write_timeout = peer.options.write_timeout;

        let (tx, rx) = mpsc::channel::<HttpTask>(TASK_BUFFER_SIZE);

        session.as_mut().enable_retry_buffering();

        // Shared signal so the upstream half can distinguish an expected task-pipe
        // closure (the downstream half finished and dropped rx) from an unexpected one.
        let pipe_state = Arc::new(AtomicU8::new(PipeState::Active as u8));

        /* read downstream body and upstream response at the same time */

        let ret = tokio::try_join!(
            self.bidirection_down_to_up(
                session,
                &mut client_body,
                rx,
                ctx,
                write_timeout,
                pipe_state.clone(),
            ),
            pipe_up_to_down_response(client_session, tx, pipe_state)
        );

        match ret {
            Ok((downstream_can_reuse, _upstream)) => (downstream_can_reuse, None),
            Err(e) => {
                let upstream_read_timeout =
                    e.esource == ErrorSource::Upstream && matches!(e.etype, ReadTimedout);
                let downstream_error = e.esource == ErrorSource::Downstream;
                // On application level upstream read timeouts, send RST_STREAM CANCEL,
                // we know we have not received END_STREAM at this point since we read timed out.
                // Also cancel the upstream stream when downstream goes away/resets so the
                // upstream peer can release the stream promptly.
                // TODO: implement for write timeouts?
                if upstream_read_timeout || downstream_error {
                    client_body.send_reset(h2::Reason::CANCEL);
                    if upstream_read_timeout {
                        // Mark the underlying H2 connection for shutdown so it's not used
                        // for new streams in case it is hung.
                        client_session.conn.mark_shutdown();
                    }
                }
                (false, Some(e))
            }
        }
    }

    pub(crate) async fn proxy_to_h2_upstream(
        &self,
        session: &mut Session,
        client_session: &mut Http2Session,
        reused: bool,
        peer: &HttpPeer,
        ctx: &mut SV::CTX,
    ) -> (bool, Option<Box<Error>>)
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        #[cfg(unix)]
        let raw = client_session.fd();

        if let Err(e) = self
            .inner
            .connected_to_upstream(session, reused, peer, raw, client_session.digest(), ctx)
            .await
        {
            return (false, Some(e));
        }

        let (server_session_reuse, error) = self
            .proxy_down_to_up(session, client_session, peer, ctx)
            .await;

        // Record upstream response body bytes received (HTTP/2 DATA payload).
        let upstream_bytes_total = client_session.body_bytes_received();
        session.set_upstream_body_bytes_received(upstream_bytes_total);

        // Note: upstream_write_pending_time is not tracked for HTTP/2 (multiplexed streams).

        (server_session_reuse, error)
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_upstream_tasks_h2(
        &self,
        session: &mut Session,
        ctx: &mut SV::CTX,
        initial_task: HttpTask,
        rx: &mut mpsc::Receiver<HttpTask>,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut proxy_cache::range_filter::RangeBodyFilter,
        response_state: &mut ResponseStateMachine,
    ) -> Result<Option<bool>>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        if serve_from_cache.should_discard_upstream() {
            // Serving the cached response and discarding the upstream one; nothing
            // is written downstream this round, so return None and let the caller
            // continue.
            return Ok(None);
        }

        // Batch: pull as many tasks as we can from rx
        let mut tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
        tasks.push(initial_task);
        // tokio::task::unconstrained because now_or_never may yield None when the future is ready
        while let Some(maybe_task) = tokio::task::unconstrained(rx.recv()).now_or_never() {
            if let Some(t) = maybe_task {
                tasks.push(t);
            } else {
                break; // upstream closed
            }
        }

        /* run filters before sending to downstream */
        let mut filtered_tasks = Vec::with_capacity(TASK_BUFFER_SIZE);
        for mut t in tasks {
            if self.revalidate_or_stale(session, &mut t, ctx).await {
                serve_from_cache.enable();
                response_state.enable_cached_response();
                // skip downstream filtering entirely as the 304 will not be sent
                break;
            }
            if let HttpTask::Header(header, end_of_stream) = &t {
                self.inner
                    .adjust_upstream_modules(session, header, *end_of_stream, ctx)
                    .await?;
            }
            session.upstream_modules_filter_task(&mut t).await?;
            session.upstream_compression.response_filter(&mut t);
            // check error and abort
            // otherwise the error is surfaced via write_response_tasks()
            if !serve_from_cache.should_send_to_downstream() {
                if let HttpTask::Failed(e) = t {
                    return Err(e);
                }
            }
            filtered_tasks.push(
                self.h2_response_filter(
                    session,
                    t,
                    ctx,
                    serve_from_cache,
                    range_body_filter,
                    false,
                )
                .await?,
            );
            if serve_from_cache.is_miss_header() {
                response_state.enable_cached_response();
            }
        }

        if !serve_from_cache.should_send_to_downstream() {
            // TODO: need to derive response_done from filtered_tasks in case downstream failed already
            return Ok(None);
        }

        let response_done = session.write_response_tasks(filtered_tasks).await?;

        Ok(Some(response_done))
    }

    // returns whether server (downstream) session can be reused
    async fn bidirection_down_to_up(
        &self,
        session: &mut Session,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        mut rx: mpsc::Receiver<HttpTask>,
        ctx: &mut SV::CTX,
        write_timeout: Option<Duration>,
        pipe_state: Arc<AtomicU8>,
    ) -> Result<bool>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        let mut downstream_state = DownstreamStateMachine::new(session.as_mut().is_body_done());

        // retry, send buffer if it exists
        if let Some(buffer) = session.as_mut().get_retry_buffer() {
            match self
                .send_body_to2(
                    session,
                    Some(buffer),
                    downstream_state.is_done(),
                    client_body,
                    ctx,
                    write_timeout,
                )
                .await
            {
                Ok(_) => {}
                Err(H2BodySendError {
                    error: e,
                    upstream_write_failed: true,
                }) if upstream_ended_stream(client_body) => {
                    // As in the loop below: the upstream may still answer, e.g. with an early
                    // response, so stop sending the body but keep handling the response.
                    self.log_upstream_body_write_error(session, ctx, client_body, &e);
                    downstream_state.to_stopped();
                }
                // E.g. the write timed out: the stream is still open and the upstream may be
                // waiting for the rest of the body, so fail the attempt as before.
                Err(H2BodySendError { error: e, .. }) => return Err(e),
            }
        }

        let mut response_state = ResponseStateMachine::new();

        // these two below can be wrapped into an internal ctx
        // use cache when upstream revalidates (or TODO: error)
        let mut serve_from_cache = ServeFromCache::new();
        let mut range_body_filter = proxy_cache::range_filter::RangeBodyFilter::new();

        let mut next_upstream_task: Option<HttpTask> = None;

        /* duplex mode
         * see the Same function for h1 for more comments
         */
        while !downstream_state.is_done() || !response_state.is_done() {
            // partial read support, this check will also be false if cache is disabled.
            let support_cache_partial_read =
                session.cache.support_streaming_partial_write() == Some(true);
            let upgraded = session.was_upgraded();

            // Similar logic in h1 need to reserve capacity first to avoid deadlock
            // But we don't need to do the same because the h2 client_body pipe is unbounded (never block)
            tokio::select! {
                // NOTE: cannot avoid this copy since h2 owns the buf
                body = session.downstream_session.read_body_or_idle(downstream_state.is_done()), if downstream_state.can_poll() => {
                    debug!("downstream event");
                    let body = match body {
                        Ok(b) => b,
                        Err(e) => {
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            if wait_for_cache_fill {
                                // ignore downstream error so that upstream can continue to write cache
                                downstream_state.to_errored();
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    ProxyWarnLogContext::DownstreamCache,
                                ) {
                                    warn!(
                                        "Downstream Error ignored during caching: {}, {}",
                                        e,
                                        self.inner.request_summary(session, ctx)
                                    );
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                           } else {
                                return Err(e.into_down());
                           }
                        }
                    };
                    let is_body_done = session.is_body_done();
                    match self.send_body_to2(session, body, is_body_done, client_body, ctx, write_timeout).await {
                        Ok(request_done) =>  {
                            downstream_state.maybe_finished(request_done);
                        },
                        Err(H2BodySendError { error: e, .. }) if e.esource == ErrorSource::Downstream => {
                            // Downstream reset/errored while the upstream write was blocked
                            // (e.g. on upstream flow control). Same policy as the read error
                            // handling above: ignore the downstream error if the upstream
                            // response is being admitted to cache, otherwise fail so the
                            // downstream stream handles are dropped promptly.
                            let wait_for_cache_fill = (!serve_from_cache.is_on() && support_cache_partial_read)
                                || serve_from_cache.is_miss();
                            if !wait_for_cache_fill {
                                return Err(e);
                            }
                            // ignore downstream error so that upstream can continue to write cache
                            downstream_state.to_errored();
                            if !self.inner.suppress_proxy_warn_log(
                                session,
                                ctx,
                                &e,
                                ProxyWarnLogContext::DownstreamCache,
                            ) {
                                warn!(
                                    "Downstream Error ignored during caching: {}, {}",
                                    e,
                                    self.inner.request_summary(session, ctx)
                                );
                            }
                            // This will not be treated as a final error, but we should signal to
                            // downstream session anyway.
                            session.downstream_session.on_proxy_failure(e);
                        },
                        Err(H2BodySendError { error: e, upstream_write_failed: true }) => {
                            self.log_upstream_body_write_error(session, ctx, client_body, &e);
                            // Writing the body to the upstream failed, e.g. the upstream
                            // answered early and reset the request stream, or the write timed
                            // out. Stop polling the downstream body, but leave the downstream
                            // as it is: the response decides whether this attempt fails. This
                            // matches the HTTP/1 upstream path.
                            //
                            // Porten: Pingora drains the unread body when the session is
                            // finished, to keep the connection. Here an HTTP/1 connection is
                            // closed after an answer that came before the end of its request,
                            // and finishing in order is what tells its client so as TLS says
                            // it; its client is then waited on (`src/linger.rs`). An HTTP/2
                            // stream is reset with NO_ERROR.
                            //
                            // The upload error is only logged here. If the response then fails,
                            // that error is what the attempt returns.
                            downstream_state.to_stopped();
                        }
                        Err(H2BodySendError { error: e, .. }) => {
                            // A request body filter failed without blaming the client, whatever
                            // source it set. The upstream did not stop the upload, so the
                            // downstream is not reused; stop polling its body.
                            warn!(
                                "h2 request body filter error: {e}, {}",
                                self.inner.request_summary(session, ctx)
                            );
                            downstream_state.to_errored();
                        }
                    };
                },

                // Handle buffered upstream task from previous iteration
                task = async { next_upstream_task.take() }, if next_upstream_task.is_some() => {
                    debug!("buffered upstream event: {:?}", task);
                    if let Some(t) = task {
                        let Some(response_done) = self.process_upstream_tasks_h2(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        if session.was_upgraded() {
                            return Error::e_explain(H2Error, "upgraded while proxying to h2 session");
                        }
                        response_state.maybe_set_upstream_done(response_done);
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                },

                task = rx.recv(), if !response_state.upstream_done() && next_upstream_task.is_none() => {
                    debug!("upstream event: {:?}", task);
                    if let Some(t) = task {
                        let Some(response_done) = self.process_upstream_tasks_h2(
                            session,
                            ctx,
                            t,
                            &mut rx,
                            &mut serve_from_cache,
                            &mut range_body_filter,
                            &mut response_state,
                        ).await? else {
                            // nothing sent downstream e.g. serve_from_cache
                            continue;
                        };
                        if session.was_upgraded() {
                            // it is very weird if the downstream session decides to upgrade
                            // since the client h2 session cannot, return an error on this case
                            return Error::e_explain(H2Error, "upgraded while proxying to h2 session");
                        }
                        response_state.maybe_set_upstream_done(response_done);
                    } else {
                        debug!("empty upstream event");
                        response_state.maybe_set_upstream_done(true);
                    }
                },

                task = serve_from_cache.next_http_task(&mut session.cache, &mut range_body_filter, upgraded),
                    if !response_state.cached_done()
                        && !downstream_state.is_errored()
                        && serve_from_cache.is_on()
                        && !session.has_pending_downstream_tasks() => { // backpressure: don't queue if pending writes

                    let task = self.h2_response_filter(session, task?, ctx,
                        &mut serve_from_cache,
                        &mut range_body_filter, true).await?;
                    debug!("serve_from_cache task {task:?}");

                    if session.downstream_session.supports_proxy_task_api() {
                        session.send_downstream_proxy_task(task).await?;
                    } else {
                        match session.write_response_tasks(vec![task]).await {
                            Ok(b) => response_state.maybe_set_cache_done(b),
                            Err(e) => if serve_from_cache.is_miss() {
                                // give up writing to downstream but wait for upstream cache write to finish
                                downstream_state.to_errored();
                                response_state.maybe_set_cache_done(true);
                                if !self.inner.suppress_proxy_warn_log(
                                    session,
                                    ctx,
                                    &e,
                                    ProxyWarnLogContext::DownstreamCache,
                                ) {
                                    warn!(
                                        "Downstream Error ignored during caching: {}, {}",
                                        e,
                                        self.inner.request_summary(session, ctx)
                                    );
                                }
                                // This will not be treated as a final error, but we should signal to
                                // downstream session regardless
                                session.downstream_session.on_proxy_failure(e);
                                continue;
                            } else {
                                return Err(e);
                            }
                        }
                        // A storage error can disable cache between cached_done
                        // being set and here; see the same guard in proxy_h1.rs.
                        if response_state.cached_done() && session.cache.enabled() {
                            if let Err(e) = session.cache.finish_hit_handler().await {
                                warn!("Error during finish_hit_handler: {}", e);
                            }
                        }
                    }
                }

                // Write queued downstream proxy tasks while also polling for upstream tasks.
                // This allows cache writes to continue even when downstream is stalled.
                //
                // "Gate" branch: ready(()) resolves immediately, so the guard controls
                // whether we enter. This is not a busy-loop because every path through
                // the inner select either (a) drains all pending tasks via
                // write_downstream_proxy_tasks (making the guard false), (b) observes a
                // downstream write error (making downstream_state errored and the guard false),
                // (c) stores an upstream task in next_upstream_task (making the guard false), or
                // (d) blocks on real I/O inside the nested select.
                _ = std::future::ready(()),
                    if !downstream_state.is_errored()
                        && session.has_pending_downstream_tasks()
                        && next_upstream_task.is_none() => {
                    tokio::select! {
                        // Try to write downstream proxy tasks (cancel-safe)
                        write_result = session.write_downstream_proxy_tasks() => {
                            match write_result {
                                Ok(end) => {
                                    response_state.maybe_set_cache_done(end);
                                    // See disabled() guard comment above.
                                    // See enabled() guard comment above.
                                    if response_state.cached_done() && session.cache.enabled() {
                                        if let Err(e) = session.cache.finish_hit_handler().await {
                                            warn!("Error during finish_hit_handler: {}", e);
                                        }
                                    }
                                }
                                Err(e) => if serve_from_cache.is_miss() {
                                    // give up writing to downstream but wait for upstream cache write to finish
                                    downstream_state.to_errored();
                                    response_state.maybe_set_cache_done(true);
                                    if !self.inner.suppress_proxy_warn_log(
                                        session,
                                        ctx,
                                        &e,
                                        ProxyWarnLogContext::DownstreamCache,
                                    ) {
                                        warn!(
                                            "Downstream write error ignored during caching: {}, {}",
                                            e,
                                            self.inner.request_summary(session, ctx)
                                        );
                                    }
                                    session.downstream_session.on_proxy_failure(e);
                                } else {
                                    return Err(e);
                                }
                            }
                        }

                        // Also poll for upstream tasks - if we get one, cancel the write and handle it.
                        upstream_task = rx.recv(), if !response_state.upstream_done() && serve_from_cache.is_on() && next_upstream_task.is_none() => {
                            if let Some(t) = upstream_task {
                                next_upstream_task = Some(t);
                                continue;
                            } else {
                                response_state.maybe_set_upstream_done(true);
                            }
                        }
                    }
                }
                else => {
                    break;
                }
            }
        }

        let mut reuse_downstream = !downstream_state.is_errored();
        if reuse_downstream {
            match session.as_mut().finish_body().await {
                Ok(_) => {
                    debug!("finished sending body to downstream");
                }
                Err(e) => {
                    error!("Error finish sending body to downstream: {}", e);
                    reuse_downstream = false;
                }
            }
        }
        // Signal the upstream half that the downstream half completed cleanly before
        // dropping rx, so a resulting task-pipe closure is treated as benign.
        pipe_state.store(PipeState::DownstreamComplete as u8, Ordering::Release);
        Ok(reuse_downstream)
    }

    async fn h2_response_filter(
        &self,
        session: &mut Session,
        mut task: HttpTask,
        ctx: &mut SV::CTX,
        serve_from_cache: &mut ServeFromCache,
        range_body_filter: &mut RangeBodyFilter,
        from_cache: bool, // are the task from cache already
    ) -> Result<HttpTask>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        if !from_cache {
            if let Some(duration) = self.upstream_filter(session, &mut task, ctx).await? {
                trace!("delaying upstream response for {duration:?}");
                time::sleep(duration).await;
            }

            // cache the original response before any downstream transformation
            // requests that bypassed cache still need to run filters to see if the response has become cacheable
            if session.cache.enabled() || session.cache.bypassing() {
                if let Err(e) = self
                    .cache_http_task(session, &task, ctx, serve_from_cache)
                    .await
                {
                    session.cache.disable(NoCacheReason::StorageError);
                    if serve_from_cache.is_miss_body() {
                        // if the response stream cache body during miss but write fails, it has to
                        // give up the entire request
                        return Err(e);
                    } else {
                        // otherwise, continue processing the response
                        warn!(
                            "Fail to cache response: {}, {}",
                            e,
                            self.inner.request_summary(session, ctx)
                        );
                    }
                }
            }
            // skip the downstream filtering if these tasks are just for cache admission
            if !serve_from_cache.should_send_to_downstream() {
                return Ok(task);
            }
        } // else: cached/local response, no need to trigger upstream filters and caching

        // normally max file size is tracked in cache_http_task filters (when cache enabled),
        // we will track it in these filters before sending to downstream on specific conditions
        // when cache is disabled
        let track_max_cache_size = matches!(
            session.cache.phase(),
            CachePhase::Disabled(NoCacheReason::PredictedResponseTooLarge)
        );

        let res = match task {
            HttpTask::Header(mut header, eos) => {
                /* Downstream revalidation, only needed when cache is on because otherwise origin
                 * will handle it */
                if session.upstream_headers_mutated_for_cache() {
                    self.downstream_response_conditional_filter(
                        serve_from_cache,
                        session,
                        &mut header,
                        ctx,
                    );
                    if !session.ignore_downstream_range {
                        let range_type = self.inner.range_header_filter(session, &mut header, ctx);
                        range_body_filter.set(range_type);
                    }
                }

                self.inner
                    .response_filter(session, &mut header, ctx)
                    .await?;
                /* Downgrade the version so that write_response_header won't panic */
                header.set_version(Version::HTTP_11);

                // these status codes / method cannot have body, so no need to add chunked encoding
                let no_body = session.req_header().method == "HEAD"
                    || matches!(header.status.as_u16(), 204 | 304);

                /* Add chunked header to tell downstream to use chunked encoding
                 * during the absent of content-length in h2 */
                if !no_body
                    && !header.status.is_informational()
                    && header.headers.get(http::header::CONTENT_LENGTH).is_none()
                {
                    header.insert_header(http::header::TRANSFER_ENCODING, "chunked")?;
                }
                Ok(HttpTask::Header(header, eos))
            }
            HttpTask::Body(data, eos) => {
                if track_max_cache_size {
                    session
                        .cache
                        .track_body_bytes_for_max_file_size(data.as_ref().map_or(0, |d| d.len()));
                }

                let mut data = range_body_filter.filter_body(data);
                if let Some(duration) = self
                    .inner
                    .response_body_filter(session, &mut data, eos, ctx)?
                {
                    trace!("delaying downstream response for {duration:?}");
                    time::sleep(duration).await;
                }
                Ok(HttpTask::Body(data, eos))
            }
            HttpTask::UpgradedBody(..) => {
                // An h2 session should not be able to send an h2 upgraded response body,
                // and logically that is impossible unless there is a bug in the client v2 session
                panic!("Unexpected UpgradedBody task while proxy h2");
            }
            HttpTask::Trailer(mut trailers) => {
                let trailer_buffer = match trailers.as_mut() {
                    Some(trailers) => {
                        debug!("Parsing response trailers..");
                        match self
                            .inner
                            .response_trailer_filter(session, trailers, ctx)
                            .await
                        {
                            Ok(buf) => buf,
                            Err(e) => {
                                error!(
                                    "Encountered error while filtering upstream trailers {:?}",
                                    e
                                );
                                None
                            }
                        }
                    }
                    _ => None,
                };
                // if we have a trailer buffer write it to the downstream response body
                if let Some(buffer) = trailer_buffer {
                    // write_body will not write additional bytes after reaching the content-length
                    // for gRPC H2 -> H1 this is not a problem but may be a problem for non gRPC code
                    // https://http2.github.io/http2-spec/#malformed
                    Ok(HttpTask::Body(Some(buffer), true))
                } else {
                    Ok(HttpTask::Trailer(trailers))
                }
            }
            HttpTask::Done => Ok(task),
            HttpTask::Failed(_) => Ok(task), // Do nothing just pass the error down
        };
        // On end, check if the response (based on file size) can be considered cacheable again
        if let Ok(task) = res.as_ref() {
            if track_max_cache_size
                && task.is_end()
                && !matches!(task, HttpTask::Failed(_))
                && !session.cache.exceeded_max_file_size()
            {
                session.cache.response_became_cacheable();
            }
        }
        res
    }

    async fn send_body_to2(
        &self,
        session: &mut Session,
        mut data: Option<Bytes>,
        end_of_body: bool,
        client_body: &mut h2::SendStream<bytes::Bytes>,
        ctx: &mut SV::CTX,
        write_timeout: Option<Duration>,
    ) -> std::result::Result<bool, H2BodySendError>
    where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        session
            .downstream_modules_ctx
            .request_body_filter(&mut data, end_of_body)?;

        self.inner
            .request_body_filter(session, &mut data, end_of_body, ctx)
            .await?;

        /* it is normal to get 0 bytes because of multi-chunk parsing or request_body_filter.
         * Although there is no harm writing empty byte to h2, unlike h1, we ignore it
         * for consistency */
        if !end_of_body && data.as_ref().is_some_and(|d| d.is_empty()) {
            return Ok(false);
        }

        let (data, end) = match data {
            Some(data) => {
                debug!("Write {} bytes body to h2 upstream", data.len());
                (data, end_of_body)
            }
            None => {
                debug!("Read downstream body done");
                /* send a standalone END_STREAM flag */
                (Bytes::new(), true)
            }
        };

        /* For H2 downstreams, race the upstream write against downstream stream
         * closure. A write blocked on upstream flow control would otherwise keep the
         * downstream stream handles referenced while a downstream RST_STREAM goes
         * unobserved, pinning the downstream connection window credit until the
         * write completes. */
        if let Some(stream_close) = session.downstream_session.watch_h2_stream_close() {
            tokio::select! {
                biased;
                res = write_body(client_body, data, end, write_timeout) => {
                    res.map_err(H2BodySendError::upstream_write)?;
                }
                close_result = stream_close => {
                    return match close_result {
                        Ok(reason) => Error::e_explain(
                            H2Error,
                            format!("downstream H2 stream closed (reason: {reason}) while writing body to upstream"),
                        ),
                        Err(e) => Err(e),
                    }
                    .map_err(|e| e.into_down().into());
                }
            }
        } else {
            write_body(client_body, data, end, write_timeout)
                .await
                .map_err(H2BodySendError::upstream_write)?;
        }

        Ok(end_of_body)
    }

    /// Logs a failed write of the request body to the upstream. An upstream that stopped the
    /// upload with `RST_STREAM(NO_ERROR)` answered early, which HTTP/2 allows (RFC 9113 section
    /// 8.1), so that is only logged at debug level.
    fn log_upstream_body_write_error(
        &self,
        session: &Session,
        ctx: &SV::CTX,
        client_body: &mut h2::SendStream<Bytes>,
        e: &Error,
    ) where
        SV: ProxyHttp + Send + Sync,
        SV::CTX: Send + Sync,
    {
        if upstream_stopped_upload_early(client_body) {
            debug!(
                "Upstream h2 stopped the request body early: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        } else {
            warn!(
                "Upstream h2 body send error: {e}, {}",
                self.inner.request_summary(session, ctx)
            );
        }
    }
}

/// Why a piece of the request body did not reach the upstream.
struct H2BodySendError {
    error: Box<Error>,
    /// Whether writing the body to the upstream failed, e.g. because the upstream reset the
    /// request stream or the write timed out. A request body filter error is not a write
    /// failure, even with an upstream source.
    upstream_write_failed: bool,
}

impl H2BodySendError {
    fn upstream_write(error: Box<Error>) -> Self {
        Self {
            error: error.into_up(),
            upstream_write_failed: true,
        }
    }
}

impl From<Box<Error>> for H2BodySendError {
    fn from(error: Box<Error>) -> Self {
        Self {
            error,
            upstream_write_failed: false,
        }
    }
}

/// Whether the upstream ended the request stream, e.g. it reset the stream after answering
/// early, or the connection refused or lost it. A write that timed out leaves the stream open.
fn upstream_ended_stream(client_body: &mut h2::SendStream<Bytes>) -> bool {
    std::future::poll_fn(|cx| client_body.poll_reset(cx))
        .now_or_never()
        .is_some()
}

/// Whether the upstream reset the request stream with `NO_ERROR`, i.e. stopped the upload after
/// answering early.
fn upstream_stopped_upload_early(client_body: &mut h2::SendStream<Bytes>) -> bool {
    matches!(
        std::future::poll_fn(|cx| client_body.poll_reset(cx)).now_or_never(),
        Some(Ok(h2::Reason::NO_ERROR))
    )
}

/* Read response header, body and trailer from h2 upstream and send them to tx */
pub(crate) async fn pipe_up_to_down_response(
    client: &mut Http2Session,
    tx: mpsc::Sender<HttpTask>,
    pipe_state: Arc<AtomicU8>,
) -> Result<()> {
    client
        .read_response_header()
        .await
        .map_err(|e| e.into_up())?; // should we send the error as an HttpTask?

    let resp_header = Box::new(client.response_header().expect("just read").clone());

    match client.check_response_end_or_error() {
        Ok(eos) => {
            // XXX: the h2 crate won't check for content-length underflow
            // if a header frame with END_STREAM is sent without data frames
            // As stated by RFC, "204 or 304 responses contain no content,
            // as does the response to a HEAD request"
            // https://datatracker.ietf.org/doc/html/rfc9113#section-8.1.1
            let req_header = client.request_header().expect("must have sent req");
            if eos
                && req_header.method != Method::HEAD
                && resp_header.status != StatusCode::NO_CONTENT
                && resp_header.status != StatusCode::NOT_MODIFIED
                // RFC technically allows for leading zeroes
                // https://datatracker.ietf.org/doc/html/rfc9110#name-content-length
                && resp_header
                    .headers
                    .get(CONTENT_LENGTH)
                    .is_some_and(|cl| cl.as_bytes().iter().any(|b| *b != b'0'))
            {
                let _ = tx
                    .send(HttpTask::Failed(
                        Error::explain(H2Error, "non-zero content-length on EOS headers frame")
                            .into_up(),
                    ))
                    .await;
                return Ok(());
            }
            tx.send(HttpTask::Header(resp_header, eos))
                .await
                .or_err(InternalError, "sending h2 headers to pipe")?;
        }
        Err(e) => {
            // If upstream errored, then push error to downstream and then quit
            // Don't care if send fails (which means downstream already gone)
            // we were still able to retrieve the headers, so try sending
            let _ = tx.send(HttpTask::Header(resp_header, false)).await;
            let _ = tx.send(HttpTask::Failed(e.into_up())).await;
            return Ok(());
        }
    }

    // Read body from H2 upstream, racing each read against tx.closed().
    //
    // When proxying an H2 upstream response with Content-Length to an H1 downstream,
    // bidirection_down_to_up() may determine the response is complete (all Content-Length
    // bytes written) and exit before the H2 stream signals END_STREAM. This drops the
    // receiving end (rx) of the channel. Without this race, read_response_body() would
    // block until the H2 stream eventually ends (e.g. via trailers or read_timeout),
    // while the downstream side (which could be H1) is in theory already done.
    loop {
        let chunk = tokio::select! {
            biased;
            body = client.read_response_body() => {
                body.map_err(|e| e.into_up()).transpose()
            }
            _ = tx.closed() => None,
        };
        let Some(chunk) = chunk else {
            break;
        };
        let data = match chunk {
            Ok(d) => d,
            Err(e) => {
                // Push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                // Downstream should consume all remaining data and handle the error
                return Ok(());
            }
        };
        match client.check_response_end_or_error() {
            Ok(eos) => {
                let empty = data.is_empty();
                if empty && !eos {
                    /* it is normal to get 0 bytes because of multi-chunk
                     * don't write 0 bytes to downstream since it will be
                     * misread as the terminating chunk */
                    continue;
                }
                // A send failure is benign only when the downstream half signaled it
                // completed (e.g. an H1 downstream finished by Content-Length before the
                // H2 stream signaled end-of-stream): stop reading the upstream stream.
                // Otherwise the closure is unexpected, so surface the original error.
                let send_result = tx.send(HttpTask::Body(Some(data), eos)).await;
                if send_result.is_err()
                    && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
                {
                    return Ok(());
                }
                send_result.or_err(InternalError, "sending h2 body to pipe")?;
            }
            Err(e) => {
                // Similar to above, push the error to downstream and then quit
                let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                return Ok(());
            }
        }
    }

    // If the channel is already closed, the downstream half is finished. This
    // skips trailers/done, but the downstream half has already finished so there
    // is nothing more to send. Benign only if the downstream half signaled
    // completion; otherwise the closure is unexpected, so surface it.
    if tx.is_closed() {
        if PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire)) {
            return Ok(());
        }
        return Error::e_explain(
            InternalError,
            "h2 task pipe closed unexpectedly before trailers",
        );
    }

    // attempt to get trailers, racing against channel close
    let trailers = tokio::select! {
        biased;
        t = client.read_trailers() => {
            match t {
                Ok(t) => t,
                Err(e) => {
                    let _ = tx.send(HttpTask::Failed(e.into_up())).await;
                    return Ok(());
                }
            }
        }
        _ = tx.closed() => {
            // Benign only if the downstream half signaled completion; otherwise
            // the closure is unexpected, so surface it.
            if PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire)) {
                return Ok(());
            }
            return Error::e_explain(InternalError, "h2 task pipe closed unexpectedly while reading trailers");
        }
    };

    let trailers = trailers.map(Box::new);

    if trailers.is_some() {
        // Benign only if the downstream signaled completion, same as the body sends above.
        let send_result = tx.send(HttpTask::Trailer(trailers)).await;
        if send_result.is_err()
            && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
        {
            return Ok(());
        }
        send_result.or_err(InternalError, "sending h2 trailer to pipe")?;
    }

    let send_result = tx.send(HttpTask::Done).await;
    if send_result.is_err() && PipeState::is_downstream_complete(pipe_state.load(Ordering::Acquire))
    {
        debug!("h2 to h1 channel closed!");
        return Ok(());
    }
    send_result.or_err(InternalError, "sending h2 done to pipe")?;

    Ok(())
}

#[test]
fn test_update_h2_scheme_authority() {
    fn update(header: &mut RequestHeader, raw_host: &[u8], tls: bool) -> Result<()> {
        let path_and_query = h2_path_and_query(header)?;
        update_h2_scheme_authority(header, raw_host, tls, path_and_query)
    }

    let parts = http::request::Builder::new()
        .body(())
        .unwrap()
        .into_parts()
        .0;
    let mut header = RequestHeader::from(parts);
    update(&mut header, b"example.com", true).unwrap();
    assert_eq!("example.com", header.uri.authority().unwrap());
    let err = update(&mut header, b"user@example.com", true).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    update(&mut header, b"example.com:456", true).unwrap();
    assert_eq!("example.com:456", header.uri.authority().unwrap());
    update(&mut header, b"example.com:", true).unwrap();
    assert_eq!("example.com:", header.uri.authority().unwrap());
    let err = update(&mut header, b"example.com:123:345", true).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    update(&mut header, b"[::1]", true).unwrap();
    assert_eq!("[::1]", header.uri.authority().unwrap());

    // verify scheme
    update(&mut header, b"example.com", true).unwrap();
    assert_eq!("https://example.com", header.uri);
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!("http://example.com", header.uri);

    // H1 absolute-form is decomposed into H2 pseudo-header components.
    let mut header = RequestHeader::build("GET", b"http://example.com/path?q=1", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/path?q=1");

    let mut header = RequestHeader::build(
        "GET",
        b"http://example.com/caf%C3%A9?q=r%C3%A9sum%C3%A9",
        None,
    )
    .unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(
        header.uri.path_and_query().unwrap().as_str(),
        "/caf%C3%A9?q=r%C3%A9sum%C3%A9"
    );

    let mut header = RequestHeader::build("GET", b"http://example.com?only=query", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(
        header.uri.path_and_query().unwrap().as_str(),
        "/?only=query"
    );

    let mut header = RequestHeader::build("GET", b"http://example.com", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/");

    // Origin-form remains unchanged.
    let mut header = RequestHeader::build("GET", b"/path?q=1", None).unwrap();
    update(&mut header, b"example.com", false).unwrap();
    assert_eq!(header.uri.path_and_query().unwrap().as_str(), "/path?q=1");

    let mut header = RequestHeader::build("GET", b"http:/\\/\\other.example/admin", None).unwrap();
    let err = update(&mut header, b"example.com", false).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    assert_eq!(
        err.context.as_ref().map(|context| context.as_str()),
        Some("ambiguous HTTP absolute-form request target")
    );

    let raw_target = b"http://example.com/\xff";
    let mut header = RequestHeader::build("GET", raw_target, None).unwrap();
    let err = update(&mut header, b"example.com", false).unwrap_err();
    assert_eq!(err.etype(), &InvalidHTTPHeader);
    assert_eq!(
        err.context.as_ref().map(|context| context.as_str()),
        Some("non-UTF-8 request target cannot be forwarded over HTTP/2")
    );
    assert_eq!(header.raw_path(), raw_target);
}

#[test]
fn test_h2_path_is_rooted_for_targets_with_no_authority() {
    // Targets with no absolute-form authority carry no absolute path, so :path is rooted
    // rather than forwarding bytes that are invalid there (RFC 9113 section 8.3.1).
    // Forwarding them would also concatenate against the authority, rendering as
    // "http://example.comfoo/bar".
    for target in [&b"foo/bar"[..], b"myproto:opaque", b"foo?q=1"] {
        let mut header = RequestHeader::build("GET", target, None).unwrap();
        let label = String::from_utf8_lossy(target);
        // The H1 wire serializes these bytes; only the H2 rewrite below discards them.
        assert_eq!(target, header.raw_path(), "{label}");

        let path_and_query = h2_path_and_query(&header).unwrap();
        assert_eq!("/", path_and_query.as_str(), "{label}");

        update_h2_scheme_authority(&mut header, b"example.com", false, path_and_query).unwrap();
        assert_eq!("http://example.com/", header.uri.to_string(), "{label}");
        assert_eq!(
            Some("example.com"),
            header.uri.authority().map(|authority| authority.as_str()),
            "{label}"
        );
    }
}

// Porten: Pingora's tests of 394ae31 and 0720194, which are the first of this file here: its
// others test what was not taken. Without the two of a body that the application buffered
// early (`da2af11`), with a `MemCache` for the cache that streams and an application that does
// nothing in place of the test support of `989ed97`.
#[cfg(test)]
mod tests {
    use super::*;
    use porten_cache::{CacheKey, MemCache};
    use porten_core::protocols::http::v2::server::{
        self as h2_server, H2Accept, HttpSession as SessionV2,
    };
    use std::sync::LazyLock;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    static CACHE_STORAGE: LazyLock<MemCache> = LazyLock::new(MemCache::new);

    /// An application that changes nothing.
    struct Plain;

    impl ProxyHttp for Plain {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }
    }

    /// How the upload stops in [`run_upload_stop`].
    #[derive(Clone, Copy)]
    enum UploadStop {
        /// The upstream reads the start of the upload, then stops it with `RST_STREAM(NO_ERROR)`
        /// without granting more flow-control capacity, and answers once the client connection
        /// has seen the reset.
        UpstreamReset,
        /// The request body filter fails without blaming the client; the upstream answers
        /// without reading anything.
        BodyFilterError,
    }

    /// Where the upload in [`run_upload_stop`] comes from.
    #[derive(Clone, Copy, PartialEq)]
    enum UploadSource {
        /// Read from the client by the transport loop; the client is still sending when the
        /// upstream stops the upload.
        Streamed,
        /// Already read into the retry buffer, as for a retried attempt, and sent before the loop.
        RetryBuffer,
    }

    impl UploadSource {
        /// The bytes sent upstream. Each exceeds the stream window of the test upstream in
        /// [`proxy_upload_to_early_response`], so the upload is still blocked on flow control when
        /// the upstream resets it.
        fn len(self) -> usize {
            match self {
                UploadSource::Streamed => UPLOAD_LEN,
                // Exactly the retry buffer limit.
                UploadSource::RetryBuffer => 64 * 1024,
            }
        }

        /// The `content-length` the client declares.
        fn declared_len(self) -> usize {
            self.len()
        }
    }

    /// Fails `request_body_filter` with an error that has no source set, as `Error::explain`
    /// produces, or with `upstream_source` one that an application tagged as an upstream error.
    struct RejectingBodyFilter {
        upstream_source: bool,
    }

    impl ProxyHttp for RejectingBodyFilter {
        type CTX = ();

        fn new_ctx(&self) -> Self::CTX {}

        async fn upstream_peer(
            &self,
            _session: &mut Session,
            _ctx: &mut Self::CTX,
        ) -> Result<Box<HttpPeer>> {
            unreachable!("test calls the transport loop directly")
        }

        async fn request_body_filter(
            &self,
            _session: &mut Session,
            _body: &mut Option<Bytes>,
            _end_of_stream: bool,
            _ctx: &mut Self::CTX,
        ) -> Result<()> {
            let e = Error::explain(InternalError, "rejected request body");
            Err(if self.upstream_source { e.into_up() } else { e })
        }
    }

    /// What [`run_upload_stop`] saw.
    struct UploadStopOutcome {
        result: Result<bool>,
        /// Whether `finish()` drained the unread upload and returned a reusable connection.
        /// `None` when the loop did not leave the downstream reusable, so it was dropped.
        drained_and_reusable: Option<bool>,
        /// The bytes the client received.
        response: String,
        /// Whether the upstream stopped the upload with `RST_STREAM(NO_ERROR)`, as seen by the
        /// check that picks the log level.
        upstream_stopped_early: bool,
    }

    const UPLOAD_LEN: usize = 256 * 1024;
    const EARLY_RESPONSE_BODY: &[u8] = &[b'r'; 200];

    /// Proxies an HTTP/1 upload from `source` through [`proxy_upload_to_early_response`]. With
    /// `cache_miss` the request is a streaming cache miss.
    async fn run_upload_stop<SV>(
        app: SV,
        path: &str,
        source: UploadSource,
        stop: UploadStop,
        cache_miss: bool,
    ) -> UploadStopOutcome
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let declared_len = source.declared_len();
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!(
                    "POST {path} HTTP/1.1\r\nHost: example.com\r\nContent-Length: {declared_len}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut session = Session::new_h1(Box::new(server) as porten_core::protocols::Stream);
        session.read_request().await.unwrap();
        // As an application that drains unread request bodies after an early response does.
        session
            .downstream_session
            .set_close_on_response_before_downstream_finish(false);
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let client_upload = tokio::spawn(async move {
            let _ = client_write.write_all(&vec![b'u'; declared_len]).await;
            client_write
        });
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) =
            proxy_upload_to_early_response(app, &mut session, path, stop).await;
        let drained_and_reusable = if matches!(result, Ok(true)) {
            assert_eq!(
                session.downstream_session.is_body_done(),
                source != UploadSource::Streamed,
                "only a streamed upload is left unread"
            );
            let reused =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("draining the upload did not finish");
            Some(matches!(reused, Ok(Some(_))))
        } else {
            drop(session);
            None
        };
        let _client_write = client_upload.await.unwrap();

        let mut response = Vec::new();
        client_read.read_to_end(&mut response).await.unwrap();
        UploadStopOutcome {
            result,
            drained_and_reusable,
            response: String::from_utf8(response).unwrap(),
            upstream_stopped_early,
        }
    }

    /// Makes `session` a streaming cache miss for `path`.
    fn start_streaming_cache_miss(session: &mut Session, path: &str) {
        session
            .cache
            .enable(&*CACHE_STORAGE, None, None, None, None);
        session.cache.set_cache_key(CacheKey::new(path, ""));
        session.cache.cache_miss();
        assert_eq!(session.cache.support_streaming_partial_write(), Some(true));
    }

    /// Reads or buffers the upload as `source` says, before the transport loop starts.
    async fn read_upload_source(session: &mut Session, source: UploadSource) {
        match source {
            UploadSource::Streamed => {}
            UploadSource::RetryBuffer => {
                session.as_mut().enable_retry_buffering();
                let mut read = 0;
                while read < source.len() {
                    read += session.read_request_body().await.unwrap().unwrap().len();
                }
                assert!(session.as_mut().is_body_done());
                assert_eq!(
                    session.as_ref().get_retry_buffer().map(|b| b.len()),
                    Some(source.len())
                );
            }
        }
    }

    /// Runs the transport loop for `session` against an HTTP/2 upstream that answers early with
    /// a `413` carrying [`EARLY_RESPONSE_BODY`], stopping the upload as `stop` says. Returns the
    /// loop's result and [`UploadStopOutcome::upstream_stopped_early`].
    async fn proxy_upload_to_early_response<SV>(
        app: SV,
        session: &mut Session,
        path: &str,
        stop: UploadStop,
    ) -> (Result<bool>, bool)
    where
        SV: ProxyHttp<CTX = ()> + Send + Sync,
    {
        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let upstream_server = tokio::spawn(async move {
            // Smaller than every upload, so each one is still blocked on flow control when the
            // upstream resets it, whatever h2's default window is.
            let mut connection = h2::server::Builder::new()
                .initial_window_size(16 * 1024)
                .handshake::<_, Bytes>(upstream_server_io)
                .await
                .unwrap();
            let (request, mut respond) = connection.accept().await.unwrap().unwrap();
            let connection_task =
                tokio::spawn(async move { while connection.accept().await.is_some() {} });
            if matches!(stop, UploadStop::UpstreamReset) {
                let _ = request.into_body().data().await;
                respond.send_reset(h2::Reason::NO_ERROR);
            }
            let _ = connection_task.await;
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        let upstream_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .body(())
            .unwrap();
        let (upstream_response, mut request_body) = h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(app, Arc::new(ServerConf::default()));
        let (response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();
        let proxy_loop = proxy.bidirection_down_to_up(
            session,
            &mut request_body,
            response_rx,
            &mut ctx,
            None,
            Arc::new(AtomicU8::new(PipeState::Active as u8)),
        );
        let upstream = async move {
            if matches!(stop, UploadStop::UpstreamReset) {
                // The client connection has processed the reset, so the next upload write fails.
                assert!(upstream_response.await.is_err());
            }
            let mut header = ResponseHeader::build(413, None).unwrap();
            header
                .insert_header("content-length", EARLY_RESPONSE_BODY.len().to_string())
                .unwrap();
            // A loop that has already ended dropped its receiver; its result says why.
            for task in [
                HttpTask::Header(Box::new(header), false),
                HttpTask::Body(Some(Bytes::from_static(EARLY_RESPONSE_BODY)), true),
                HttpTask::Done,
            ] {
                if response_tx.send(task).await.is_err() {
                    break;
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(proxy_loop, upstream)
        })
        .await
        .expect("H2 transport loop did not finish");

        let upstream_stopped_early = upstream_stopped_upload_early(&mut request_body);
        upstream_server.abort();
        upstream_connection.abort();
        (result, upstream_stopped_early)
    }

    /// Asserts that the client received the complete early `413`, after an upstream that stopped
    /// the upload with `RST_STREAM(NO_ERROR)`.
    fn assert_early_response_after_upstream_reset(upstream_stopped_early: bool, response: &str) {
        assert!(upstream_stopped_early);
        assert_client_received_early_response(response);
    }

    /// Asserts that the client received the complete early `413`.
    fn assert_client_received_early_response(response: &str) {
        assert!(response.starts_with("HTTP/1.1 413 "), "{response:?}");
        assert!(
            response.ends_with(std::str::from_utf8(EARLY_RESPONSE_BODY).unwrap()),
            "{response:?}"
        );
    }

    /// An HTTP/2 upstream answers an upload early and resets the request stream while the
    /// HTTP/1 client is still sending. The upload failure must not condemn the downstream
    /// connection: `finish()` drains the rest of the upload, the connection is reusable, and
    /// the client receives the whole response.
    #[tokio::test]
    async fn upstream_upload_reset_after_early_response_lets_downstream_drain() {
        let outcome = run_upload_stop(
            Plain,
            "/h2-upload-reset",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            false,
        )
        .await;
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
    }

    /// As above for a streaming cache miss. Marking the downstream errored also switched off
    /// the branches that stream the cache fill to the client, so it got nothing at all.
    #[tokio::test]
    async fn upstream_upload_reset_during_cache_miss_still_streams_response() {
        let outcome = run_upload_stop(
            Plain,
            "/h2-upload-reset-cache-miss",
            UploadSource::Streamed,
            UploadStop::UpstreamReset,
            true,
        )
        .await;
        assert_early_response_after_upstream_reset(
            outcome.upstream_stopped_early,
            &outcome.response,
        );
        assert!(
            outcome
                .result
                .expect("a complete early response failed the request"),
            "an upstream upload failure must leave the downstream reusable so it is drained"
        );
        assert_eq!(outcome.drained_and_reusable, Some(true));
    }

    /// A request body filter error is not the upstream stopping the upload, whatever source it
    /// sets: the downstream is still marked errored, so it is neither drained nor reused.
    #[tokio::test]
    async fn body_filter_error_is_not_treated_as_upstream_stopping_upload() {
        for (path, upstream_source) in [
            ("/h2-upload-filter-error-unsourced", false),
            ("/h2-upload-filter-error-upstream-source", true),
        ] {
            let outcome = run_upload_stop(
                RejectingBodyFilter { upstream_source },
                path,
                UploadSource::Streamed,
                UploadStop::BodyFilterError,
                false,
            )
            .await;
            assert!(
                !outcome
                    .result
                    .expect("the filter error is not returned on this path"),
                "a body filter error must not leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, None, "{path}");
        }
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for a body sent
    /// before the loop: a retried attempt replaying the retry buffer, or a body the application
    /// buffered early. The failed write must not end the attempt before the response is read.
    #[tokio::test]
    async fn upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [("/h2-upload-reset-retry-buffer", UploadSource::RetryBuffer)] {
            let outcome =
                run_upload_stop(Plain, path, source, UploadStop::UpstreamReset, false).await;
            assert!(
                outcome
                    .result
                    .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
                "an upstream upload failure must leave the downstream reusable ({path})"
            );
            assert_eq!(outcome.drained_and_reusable, Some(true), "{path}");
            assert_early_response_after_upstream_reset(
                outcome.upstream_stopped_early,
                &outcome.response,
            );
        }
    }

    /// A body sent before the loop whose upstream write times out, against an upstream that
    /// neither reads it nor answers. Unlike a reset, a timeout doesn't mean the upstream stopped
    /// the upload: it is still waiting for the rest of the body and may never answer. So the
    /// attempt must fail with the timeout instead of waiting for a response.
    #[tokio::test]
    async fn upload_write_timeout_before_loop_fails_the_attempt() {
        const LEN: usize = 64 * 1024;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        client
            .write_all(
                format!("POST /t HTTP/1.1\r\nHost: example.com\r\nContent-Length: {LEN}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        client.write_all(&vec![b'u'; LEN]).await.unwrap();
        let mut session = Session::new_h1(Box::new(server) as porten_core::protocols::Stream);
        session.read_request().await.unwrap();
        session.as_mut().enable_retry_buffering();
        let mut read = 0;
        while read < LEN {
            read += session.read_request_body().await.unwrap().unwrap().len();
        }

        let (upstream_client_io, upstream_server_io) = tokio::io::duplex(1 << 20);
        let _upstream_server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(upstream_server_io).await.unwrap();
            // Accept the stream but never read its body, so no capacity is released, and never
            // answer.
            let held = connection.accept().await.unwrap().unwrap();
            while connection.accept().await.is_some() {}
            drop(held);
        });
        let (h2_client, connection) = h2::client::handshake(upstream_client_io).await.unwrap();
        tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut h2_client = h2_client.ready().await.unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri("https://example.com/t")
            .body(())
            .unwrap();
        let (_upstream_response, mut request_body) =
            h2_client.send_request(request, false).unwrap();

        let proxy = HttpProxy::new(Plain, Arc::new(ServerConf::default()));
        // Held open, as by a response reader with no read timeout that is still waiting.
        let (_response_tx, response_rx) = mpsc::channel(TASK_BUFFER_SIZE);
        let mut ctx = ();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            proxy.bidirection_down_to_up(
                &mut session,
                &mut request_body,
                response_rx,
                &mut ctx,
                Some(Duration::from_millis(200)),
                Arc::new(AtomicU8::new(PipeState::Active as u8)),
            ),
        )
        .await
        .expect("the attempt is still waiting for a response 3 s after a 200 ms write timeout");
        let e = result.expect_err("a timed-out upload must fail the attempt");
        assert_eq!(e.etype(), &WriteTimedout, "{e}");
    }

    /// What [`run_h2_client_upload_stop`] saw.
    struct H2ClientOutcome {
        result: Result<bool>,
        /// As in [`UploadStopOutcome`].
        upstream_stopped_early: bool,
        status: http::StatusCode,
        body: Vec<u8>,
        /// How the proxy ended the client's request stream once the session was finished and
        /// dropped. Only polled for a streamed upload, the only one the client leaves open.
        upload_reset: Option<h2::Reason>,
    }

    /// As [`run_upload_stop`] with [`UploadStop::UpstreamReset`], for an HTTP/2 client.
    async fn run_h2_client_upload_stop(
        path: &str,
        source: UploadSource,
        cache_miss: bool,
    ) -> H2ClientOutcome {
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let (mut requests, connection) = h2::client::handshake(client_io).await.unwrap();
        let client_connection = tokio::spawn(async move {
            let _ = connection.await;
        });
        let mut server_connection = h2_server::handshake(Box::new(server_io), None)
            .await
            .unwrap();
        let declared_len = source.declared_len();
        let request = http::Request::builder()
            .method("POST")
            .uri(format!("https://example.com{path}"))
            .header("content-length", declared_len.to_string())
            .body(())
            .unwrap();
        let (response, mut upload) = requests.send_request(request, declared_len == 0).unwrap();
        if declared_len > 0 {
            // Leave a streamed upload open, as a client still sending it does: the proxy drops a
            // closed request stream without a reset.
            let streamed = source == UploadSource::Streamed;
            let sent = if streamed {
                declared_len / 2
            } else {
                declared_len
            };
            upload
                .send_data(Bytes::from(vec![b'u'; sent]), !streamed)
                .unwrap();
        }
        let digest = Arc::new(Digest::default());
        let Some(H2Accept::Session(http)) =
            SessionV2::from_h2_conn(&mut server_connection, digest.clone())
                .await
                .unwrap()
        else {
            panic!("expected the upload request")
        };
        let server_connection = tokio::spawn(async move {
            while let Ok(Some(_)) =
                SessionV2::from_h2_conn(&mut server_connection, digest.clone()).await
            {}
        });
        let modules = HttpModules::new();
        let mut session = Session::new(Box::new(HttpSession::new_http2(http)), &modules, &modules);
        if cache_miss {
            start_streaming_cache_miss(&mut session, path);
        }
        read_upload_source(&mut session, source).await;

        let (result, upstream_stopped_early) =
            proxy_upload_to_early_response(Plain, &mut session, path, UploadStop::UpstreamReset)
                .await;
        if matches!(result, Ok(true)) {
            // As the proxy finishes a reusable session: an HTTP/2 one is ended, never drained.
            let finished =
                tokio::time::timeout(Duration::from_secs(5), session.downstream_session.finish())
                    .await
                    .expect("finishing the HTTP/2 session did not return");
            assert!(finished
                .expect("finishing the HTTP/2 session failed")
                .is_none());
        } else {
            drop(session);
        }

        let response = tokio::time::timeout(Duration::from_secs(5), response)
            .await
            .expect("the client got no response")
            .expect("the client's stream failed instead of returning a response");
        let status = response.status();
        let body = read_h2_body(response.into_body()).await;
        let upload_reset = if source == UploadSource::Streamed {
            let reset = tokio::time::timeout(
                Duration::from_secs(5),
                std::future::poll_fn(|cx| upload.poll_reset(cx)),
            )
            .await
            .expect("the proxy never reset the client's unread upload");
            Some(reset.expect("polling the upload for a reset failed"))
        } else {
            None
        };
        server_connection.abort();
        client_connection.abort();
        H2ClientOutcome {
            result,
            upstream_stopped_early,
            status,
            body,
            upload_reset,
        }
    }

    /// Reads a whole HTTP/2 response body, releasing flow-control capacity as it goes.
    async fn read_h2_body(mut body: h2::RecvStream) -> Vec<u8> {
        let mut read = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.expect("the response body failed");
            let _ = body.flow_control().release_capacity(chunk.len());
            read.extend_from_slice(&chunk);
        }
        read
    }

    /// Asserts that the HTTP/2 client got the complete early `413` after the upstream stopped
    /// the upload with `RST_STREAM(NO_ERROR)`, and that the loop left the downstream healthy.
    fn assert_h2_client_got_early_response(outcome: H2ClientOutcome, path: &str) {
        assert!(outcome.upstream_stopped_early, "{path}");
        assert_eq!(outcome.status, 413, "{path}");
        assert_eq!(outcome.body, EARLY_RESPONSE_BODY, "{path}");
        assert!(
            outcome
                .result
                .unwrap_or_else(|e| panic!("a complete early response failed ({path}): {e}")),
            "an upstream upload failure must not mark the downstream errored ({path})"
        );
    }

    /// As [`upstream_upload_reset_after_early_response_lets_downstream_drain`] for an HTTP/2
    /// client: the upload it is still sending is stopped with `RST_STREAM(NO_ERROR)` instead
    /// of being drained (RFC 9113 section 8.1).
    #[tokio::test]
    async fn h2_client_upload_reset_after_early_response_is_stopped_not_drained() {
        let path = "/h2-client-upload-reset";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, false).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_upload_reset_during_cache_miss_still_streams_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upload_reset_during_cache_miss_still_streams_response() {
        let path = "/h2-client-upload-reset-cache-miss";
        let outcome = run_h2_client_upload_stop(path, UploadSource::Streamed, true).await;
        assert_eq!(outcome.upload_reset, Some(h2::Reason::NO_ERROR));
        assert_h2_client_got_early_response(outcome, path);
    }

    /// As [`upstream_reset_of_body_sent_before_loop_still_delivers_response`] for an HTTP/2
    /// client.
    #[tokio::test]
    async fn h2_client_upstream_reset_of_body_sent_before_loop_still_delivers_response() {
        for (path, source) in [(
            "/h2-client-upload-reset-retry-buffer",
            UploadSource::RetryBuffer,
        )] {
            let outcome = run_h2_client_upload_stop(path, source, false).await;
            assert_h2_client_got_early_response(outcome, path);
        }
    }
}
