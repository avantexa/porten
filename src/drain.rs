//! Closes long-lived connections a few at a time when the proxy shuts down.
//!
//! A WebSocket has no request to finish, and a stream of server-sent events
//! no end, so they would stay open for the whole grace period and be cut
//! together with every other one when the process ends. Their clients would then all reconnect in the same instant, and that
//! is what takes a backend down after the proxy in front of it restarts.
//! Instead each such connection picks a moment of its own in the grace
//! period, at random, and is closed then.
//!
//! Nothing keeps a list of the connections. Each one waits for the shutdown
//! itself, in the task that serves it, so an open connection costs a waiter
//! on the shutdown signal and nothing per message, and a request that is not
//! long-lived costs one look at a flag each time its task runs.

use std::cell::Cell;
use std::future::{Future, pending, poll_fn};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use futures_util::future::Either;
use porten_base::apps::{HttpServerApp, HttpServerOptions, ReusedHttpStream};
use porten_base::protocols::http::ServerSession;
use porten_base::protocols::http::v2::server::H2Options;
use porten_base::server::ShutdownWatch;

use crate::limits::{For, Held, Leave, ROOM};
use crate::metrics;

/// What the handling of a request says about it, for whoever watches over
/// that handling from outside.
#[derive(Default)]
struct Marks {
    /// A request has arrived on the connection.
    busy: Cell<bool>,
    /// It has no end in sight: a WebSocket, or a stream of events.
    long_lived: Cell<bool>,
    /// It may have none: a gRPC call, which is a stream once it has been
    /// open for a while. Since when it has been.
    call_since: Cell<Option<Instant>>,
}

tokio::task_local! {
    static MARKS: Marks;
}

/// Says that the request being handled now stays open with no end in sight,
/// which makes it one to end early when the proxy shuts down.
pub fn long_lived() {
    let _ = MARKS.try_with(|marks| marks.long_lived.set(true));
}

/// How long a gRPC call is taken for one that will end by itself. Nothing
/// in a call says whether it is one message and its answer or a stream
/// that stays open, so it is told by its age.
const CALL: Duration = Duration::from_secs(30);

/// Says that the request being handled now is a gRPC call that began at
/// `since`: one to end early when the proxy shuts down, like a WebSocket,
/// if by then it has been open for longer than a call takes.
pub fn call(since: Instant) {
    let _ = MARKS.try_with(|marks| marks.call_since.set(Some(since)));
}

/// Says that a request has arrived on the connection being served. Until
/// one has, the connection is idle, and may be closed to make room.
pub fn busy() {
    let _ = MARKS.try_with(|marks| marks.busy.set(true));
    crate::head::read();
}

/// What the workers share about a shutdown.
pub struct Drain {
    /// How long the shutdown takes, and so what the closes are spread over.
    grace: Duration,
    /// How long a stop is known to be given, if that is known.
    within: Option<Duration>,
    began: OnceLock<Instant>,
}

impl Drain {
    #[cfg(test)]
    pub fn new(grace: Duration) -> Arc<Drain> {
        Drain::stopped_within(grace, None)
    }

    /// Like `new`, where what stops the proxy is known to kill it after
    /// `within` at the latest: a stop then spreads the closes over that,
    /// if it is less than the grace period.
    pub fn stopped_within(grace: Duration, within: Option<Duration>) -> Arc<Drain> {
        Arc::new(Drain {
            grace,
            within,
            began: OnceLock::new(),
        })
    }

    /// The time that the closes of this shutdown are spread over: the
    /// grace period, or what the proxy is given if that is known to be
    /// less. Not where another proxy has taken over: then nothing stops
    /// this process but itself, and it has its whole grace period.
    fn spread(&self) -> Duration {
        match self.within {
            Some(within) if !crate::takeover::handed_over() => within.min(self.grace),
            _ => self.grace,
        }
    }

    /// When the shutdown began, as noticed by whoever asks first.
    fn began(&self) -> Instant {
        *self.began.get_or_init(|| {
            let open = metrics::LONG_LIVED.load(Relaxed).max(0);
            if open > 0 {
                log::info!(
                    "shutting down: closing {open} WebSockets and event streams a few at a time over {}s",
                    self.spread().as_secs()
                );
            }
            Instant::now()
        })
    }

    /// Runs `serving`, the handling of one request on a connection, to its
    /// end, unless the connection became long-lived and its moment in a
    /// shutdown comes first, or no request has come on it when room is
    /// needed for another connection. Then `serving` is dropped, which
    /// closes the connection and the one to the upstream, and the answer is
    /// `None`.
    ///
    /// What is `held` of the room, the file for the request's upstream, is
    /// held for as long as `serving` runs.
    ///
    /// `serving` makes what is run. Given the future itself, this one would
    /// hold it twice, as what it was given and as what it runs, and this is
    /// what an idle connection holds.
    async fn serve<T, F: Future<Output = Option<T>>>(
        &self,
        shutdown: &ShutdownWatch,
        serving: impl FnOnce() -> F,
        held: Option<Held<'_>>,
    ) -> Option<T> {
        let _held = held;
        if _held.is_some() {
            crate::head::awaited();
        }
        // Where it is from here on: what follows has it by reference. Moved
        // into each of the futures below, this future would hold it once
        // more for each. It is dropped when this function returns, before
        // the room it was given.
        let serving = std::pin::pin!(serving());
        // Until a request arrives, the connection is one to close when
        // room is needed for another. Outside of a request's handling
        // nothing can be told, and it is left alone.
        let leave = Leave::new(
            || MARKS.try_with(|marks| marks.busy.get()).unwrap_or(true),
            crate::head::answered_before(),
        );
        MARKS
            .scope(Marks::default(), async {
                tokio::select! {
                    // In this order, so that a mark set while serving is seen
                    // in the same turn.
                    biased;
                    served = serving => served,
                    // A WebSocket is told why, where it can be. Said before
                    // the moment is over: the serving is dropped, and the
                    // connection with it, as soon as this returns.
                    () = async {
                        self.last_moment(shutdown).await;
                        crate::head::goodbye();
                    } => None,
                    () = leave => None,
                }
            })
            .await
    }

    /// Returns when it is time to close this task's connection: never for an
    /// ordinary one, and for a long-lived one at a random moment of the grace
    /// period once a shutdown has begun.
    async fn last_moment(&self, shutdown: &ShutdownWatch) {
        // No waker is left behind here, and none is needed: the mark is only
        // set by the request being served, which was polled just before this.
        let marked = || MARKS.try_with(|marks| (marks.long_lived.get(), marks.call_since.get()));
        poll_fn(|_| match marked() {
            Ok((true, _) | (_, Some(_))) => Poll::Ready(()),
            _ => Poll::Pending,
        })
        .await;
        // A call is not counted among the long-lived until a shutdown shows
        // it to be one: most are over in a moment.
        let mut counted = matches!(marked(), Ok((true, _))).then(Counted::new);
        let mut shutdown = shutdown.clone();
        if shutdown.wait_for(|stopping| *stopping).await.is_err() {
            // Nothing can announce a shutdown any more.
            pending::<()>().await;
        }
        let began = self.began();
        let counted = counted.get_or_insert_with(Counted::new);
        let mut at = counted.turn.at(began, self.spread());
        // A call that began a moment ago has the time a call takes first:
        // it then ends by itself, or with the grace period.
        if let Ok((false, Some(since))) = marked() {
            at = at.max(since + CALL);
        }
        tokio::time::sleep_until(at.into()).await;
    }
}

/// The shutdown of this process, for the connections that are not served
/// in a task of Pingora's: how it is spread, and what announces it.
static CARRIED: OnceLock<Arc<Drain>> = OnceLock::new();
static SHUTDOWN: OnceLock<ShutdownWatch> = OnceLock::new();

/// Says how a shutdown is spread, for connections carried outside Pingora.
pub fn spread_by(drain: Arc<Drain>) {
    let _ = CARRIED.set(drain);
}

/// Says what announces a shutdown, for connections carried outside Pingora.
pub fn announced_by(shutdown: ShutdownWatch) {
    let _ = SHUTDOWN.set(shutdown);
}

/// Where in the time that a shutdown is spread over a connection is closed,
/// from 0 to 1: drawn once for a connection, for as often as it asks.
///
/// A connection that is carried asks more than once, each time it goes from
/// one way of being served to the next, as every WebSocket does a second
/// after its upgrade. Drawn anew each time, the later draw was often a
/// moment that had passed, and the connection was closed there and then:
/// of WebSockets that had just been opened when their proxy was stopped,
/// six in ten were closed in the first half of the grace period, and one in
/// ten of them all in the one moment a second after its upgrade.
#[derive(Clone, Copy)]
pub struct Turn(f64);

impl Turn {
    /// When it comes in a shutdown that began at `began` and is spread over
    /// `spread`.
    fn at(self, began: Instant, spread: Duration) -> Instant {
        began + spread.mul_f64(self.0)
    }

    /// Returns when it comes in the shutdown that `shutdown` announces,
    /// which is spread as `drain` says once it has begun. Never before.
    async fn comes<'a>(
        self,
        mut shutdown: ShutdownWatch,
        drain: impl FnOnce() -> Option<&'a Drain>,
    ) {
        if shutdown.wait_for(|stopping| *stopping).await.is_err() {
            pending::<()>().await;
        }
        let Some(drain) = drain() else {
            return;
        };
        let at = self.at(drain.began(), drain.spread());
        tokio::time::sleep_until(at.into()).await;
    }
}

/// One long-lived connection in the count of them, for as long as this
/// lives, with its turn in a shutdown.
pub struct Counted {
    turn: Turn,
}

impl Counted {
    pub fn new() -> Counted {
        Counted::with(None)
    }

    /// One that has its turn already, if it has: a connection that was to
    /// go to another proxy and stays is counted anew, and is the same
    /// connection.
    pub fn with(turn: Option<Turn>) -> Counted {
        metrics::LONG_LIVED.fetch_add(1, Relaxed);
        Counted {
            turn: turn.unwrap_or_else(|| Turn(fraction())),
        }
    }

    pub fn turn(&self) -> Turn {
        self.turn
    }

    /// Returns when it is time to close this connection, which is carried
    /// outside Pingora: at a moment of its own in the time that a shutdown
    /// is spread over, like every other long-lived one, and the same one
    /// however often it is asked. Never before a shutdown.
    pub fn moment(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        self.moment_of(&SHUTDOWN, &CARRIED)
    }

    /// As `moment`, in the shutdown that these come to tell of.
    fn moment_of(
        &self,
        shutdown: &'static OnceLock<ShutdownWatch>,
        carried: &'static OnceLock<Arc<Drain>>,
    ) -> impl Future<Output = ()> + Send + 'static + use<> {
        let turn = self.turn;
        async move {
            // A connection taken from the proxy before this one may be here
            // before this one's services have begun.
            let shutdown = loop {
                match shutdown.get() {
                    Some(shutdown) => break shutdown.clone(),
                    None => tokio::time::sleep(Duration::from_millis(200)).await,
                }
            };
            turn.comes(shutdown, || carried.get().map(|drain| &**drain))
                .await;
        }
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        metrics::LONG_LIVED.fetch_sub(1, Relaxed);
    }
}

/// A random number from 0 up to, but not including, 1. Nothing depends on it
/// being unpredictable, so the randomly keyed hasher of the standard library
/// is enough: every one made has a different key.
fn fraction() -> f64 {
    use std::hash::{BuildHasher, Hasher};
    let bits = std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish();
    (bits >> 11) as f64 / (1u64 << 53) as f64
}

/// An application whose long-lived requests are ended a few at a time during
/// a shutdown. Everything else is left to the application inside.
pub struct Staggered<A> {
    app: Arc<A>,
    drain: Arc<Drain>,
}

impl<A> Staggered<A> {
    pub fn new(app: A, drain: Arc<Drain>) -> Staggered<A> {
        Staggered {
            app: Arc::new(app),
            drain,
        }
    }
}

// Requests are handed over one at a time here, whichever protocol they came
// by, each in the task that serves it: an HTTP/1 connection, or one stream of
// an HTTP/2 connection. Dropping the first closes the connection; dropping
// the second ends that stream and leaves the others on its connection alone.
#[async_trait]
impl<A> HttpServerApp for Staggered<A>
where
    A: HttpServerApp + Send + Sync + 'static,
{
    // A plain function that gives the future, which is no box of its own:
    // it is part of the task that serves the connection or the stream. The
    // request is handed to the application here, so its session, which is
    // large, is in the application's future alone.
    fn process_new_http(
        self: &Arc<Self>,
        session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> impl Future<Output = Option<ReusedHttpStream>> + Send {
        // A request over HTTP/2 takes a file for its upstream; the
        // connection it came on was counted when it was opened. So does
        // one over HTTP/3, whose connection is no file at all.
        let multiplexed = session.is_http2() || session.is_custom();
        let mut session = session;
        if !multiplexed {
            // What the connection sends next is the head of a request.
            crate::head::awaited();
            // Requests that a client sends without waiting for the answers
            // are each answered, in their order. Pingora leaves that off
            // unless asked: it then answers the first, closes the connection
            // and drops the rest.
            session.set_pipelining_enabled(true);
        }
        let held = match multiplexed.then(|| ROOM.take_for_request()) {
            None => None,
            Some(Some(held)) => Some(held),
            // No file is left. The request waits its turn for one, and
            // without one it is refused before anything was done with it,
            // in the words that say so: its client may ask again, and a
            // browser does, at once and with nothing shown. Dropped, the
            // stream would say that it was cancelled, which a browser
            // shows as an error. In a box, for the few that come to this:
            // the session is large, and held across the wait here.
            Some(None) => {
                return Either::Right(Box::pin(async move {
                    let Some(held) = ROOM.make(1, For::Request).await else {
                        session.refuse().await;
                        return None;
                    };
                    let serving = move || self.app.process_new_http(session, shutdown);
                    self.drain.serve(shutdown, serving, Some(held)).await
                }));
            }
        };
        let serving = move || self.app.process_new_http(session, shutdown);
        Either::Left(self.drain.serve(shutdown, serving, held))
    }

    fn h2_options(&self) -> Option<H2Options> {
        self.app.h2_options()
    }

    fn server_options(&self) -> Option<&HttpServerOptions> {
        self.app.server_options()
    }

    async fn http_cleanup(&self) {
        self.drain.began();
        // Pingora's own cleanup is not called. It drops every connection
        // that waits for a request, at once, and a client whose next
        // request is on its way then gets no answer: on a connection it
        // had only just made, or on one that it had left idle for a moment,
        // as browsers do. HTTP/1.1 has no word for "ask nothing more
        // here" but in an answer. So these connections are left to ask
        // once more: whatever asks during a shutdown is answered, with
        // `Connection: close`, as Pingora answers every request then. One
        // that asks nothing is closed when its idle time is up, as ever,
        // or with the process.
        //
        // What others do: nginx closes idle connections at once in a
        // graceful shutdown, and got `keepalive_min_timeout` for the
        // requests that lost; HAProxy closes them too and has `option
        // idle-close-on-response` for this; Envoy answers with
        // `Connection: close` through its drain.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Room;
    use tokio::sync::watch;

    /// A request that turns into a long-lived connection after a moment and
    /// then never ends by itself.
    ///
    /// It says that it has arrived, as every request does. A connection
    /// without one is idle, and the idle ones of the whole process are
    /// asked to leave by the tests of the limits, which run next to these.
    async fn upgraded() -> Option<()> {
        busy();
        tokio::time::sleep(Duration::from_millis(5)).await;
        long_lived();
        pending().await
    }

    #[test]
    fn the_random_fraction_covers_its_range() {
        let drawn: Vec<f64> = (0..10_000).map(|_| fraction()).collect();
        assert!(drawn.iter().all(|f| (0.0..1.0).contains(f)));
        for tenth in 0..10 {
            let (from, to) = (tenth as f64 / 10.0, (tenth + 1) as f64 / 10.0);
            let inside = drawn.iter().filter(|f| (from..to).contains(*f)).count();
            assert!((700..1300).contains(&inside), "{inside} in {from}..{to}");
        }
    }

    #[tokio::test]
    async fn an_ordinary_request_is_left_alone() {
        let drain = Drain::new(Duration::from_millis(50));
        let (stop, shutdown) = watch::channel(false);
        let serving = async {
            busy();
            tokio::time::sleep(Duration::from_millis(200)).await;
            Some("finished")
        };
        stop.send(true).unwrap();
        // It runs to its end, well past the grace period.
        assert_eq!(
            drain.serve(&shutdown, || serving, None).await,
            Some("finished")
        );
    }

    /// A request on a connection of many, as HTTP/2 has them, takes a file
    /// for its upstream and is served while it holds one. With none left
    /// it is not served, and what would serve it is not even made.
    #[tokio::test]
    async fn a_request_is_served_with_room_for_it_and_not_without() {
        // A room that is full asks connections to go: those of the tests
        // of the limits too, were they not kept waiting.
        let _clock = crate::limits::CLOCK.lock().await;
        let drain = Drain::new(Duration::from_millis(50));
        let (_stop, shutdown) = watch::channel(false);
        let (room, made) = (Room::new(1), Cell::new(0));
        let serving = || {
            made.set(made.get() + 1);
            async {
                busy();
                Some(room.files())
            }
        };
        // The one file is held while the request is served, and given back.
        let held = room.make(1, For::Request).await;
        assert!(held.is_some());
        assert_eq!(drain.serve(&shutdown, serving, held).await, Some(1));
        assert_eq!((room.files(), made.get()), (0, 1));

        // With none left a request waits a moment for one, and has none.
        let taken = room.make(1, For::Request).await.unwrap();
        assert!(room.make(1, For::Request).await.is_none());
        assert_eq!((room.files(), made.get()), (1, 1));
        assert_eq!(room.requests_refused.load(Relaxed), 1);
        assert_eq!(room.refused.load(Relaxed), 0);
        // Where no room is asked for, as for a request over HTTP/1, whose
        // connection was counted when it came, none is needed.
        assert_eq!(drain.serve(&shutdown, serving, None).await, Some(1));
        // One that is given back while a request waits is that request's.
        let (waits, gives) = tokio::join!(room.make(1, For::Request), async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(taken);
        });
        let () = gives;
        assert_eq!(drain.serve(&shutdown, serving, waits).await, Some(1));
        assert_eq!((room.files(), made.get()), (0, 3));
        assert_eq!(room.requests_refused.load(Relaxed), 1);
    }

    /// What serves a request is part of the future of the connection's
    /// task, and held there once. Handed on by value from one future to the
    /// next it is held once for each hand, and the task of every idle
    /// connection is that much larger: 5,904 and 11,432 bytes where it is
    /// 4,512, with the proxy's own 2,264.
    #[test]
    fn a_connection_holds_what_serves_its_request_once() {
        use porten_base::apps::ServerApp;
        use porten_base::protocols::Stream;

        struct Large;
        #[async_trait]
        impl HttpServerApp for Large {
            // Written out as the trait has it, which an `async fn` is not.
            #[allow(clippy::manual_async_fn)]
            fn process_new_http(
                self: &Arc<Self>,
                session: ServerSession,
                _shutdown: &ShutdownWatch,
            ) -> impl Future<Output = Option<ReusedHttpStream>> + Send {
                async move {
                    let held = [0u8; 4000];
                    pending::<()>().await;
                    drop((session, held));
                    None
                }
            }
        }
        let stream = || -> Stream { Box::new(std::io::Cursor::new(Vec::<u8>::new())) };
        let (_stop, shutdown) = watch::channel(false);

        let app = Arc::new(Large);
        let serving = app.process_new_http(ServerSession::new_http1(stream()), &shutdown);
        let serving = std::mem::size_of_val(&serving);
        assert!(serving > 4000, "{serving}");

        let app = Arc::new(Staggered::new(Large, Drain::new(Duration::from_secs(1))));
        let task = ServerApp::process_new(&app, stream(), &shutdown);
        let task = std::mem::size_of_val(&*task);
        // 2,248 bytes more at the time of writing, which are the task's own.
        assert!(
            task <= serving + 3000,
            "a connection's task holds {task} bytes for a request served with {serving}"
        );
    }

    #[tokio::test]
    async fn a_long_lived_connection_stays_open_until_a_shutdown() {
        let drain = Drain::new(Duration::from_millis(50));
        let (_stop, shutdown) = watch::channel(false);
        let waited = tokio::time::timeout(
            Duration::from_millis(300),
            drain.serve(&shutdown, upgraded, None),
        );
        assert!(waited.await.is_err(), "closed with no shutdown");
    }

    #[tokio::test]
    async fn long_lived_connections_close_at_moments_of_their_own() {
        let grace = Duration::from_millis(600);
        let drain = Drain::new(grace);
        let (stop, shutdown) = watch::channel(false);
        let mut open = Vec::new();
        for _ in 0..60 {
            let (drain, shutdown) = (drain.clone(), shutdown.clone());
            open.push(tokio::spawn(async move {
                let closed = drain.serve(&shutdown, upgraded, None).await;
                assert_eq!(closed, None);
                Instant::now()
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(open.iter().all(|c| !c.is_finished()));

        let began = Instant::now();
        stop.send(true).unwrap();
        let mut closed = Vec::new();
        for connection in open {
            closed.push(connection.await.unwrap().duration_since(began));
        }
        closed.sort();
        let (first, last) = (closed[0], closed[closed.len() - 1]);
        // All of them within the grace period, and not together: of 60 drawn
        // evenly, the first falls in the first third and the last in the last.
        assert!(last < grace + Duration::from_millis(250), "{last:?}");
        assert!(first < grace / 3, "{first:?}");
        assert!(last > grace * 2 / 3, "{last:?}");
        let early = closed.iter().filter(|at| **at < grace / 2).count();
        assert!((15..=45).contains(&early), "{early} in the first half");
    }

    /// A connection that asks for its moment again, as a WebSocket does a
    /// second after its upgrade, is given the one it had. With a new one
    /// each time, the second was often past already and the connection
    /// closed where it asked: of connections that ask again half way
    /// through, seven in eight were closed in the first three quarters.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_connection_that_asks_again_has_the_moment_it_had() {
        // The shutdown of this test, and how it is spread.
        static TOLD: OnceLock<ShutdownWatch> = OnceLock::new();
        static SPREAD: OnceLock<Arc<Drain>> = OnceLock::new();
        let grace = Duration::from_millis(600);
        let (stop, shutdown) = watch::channel(false);
        TOLD.set(shutdown.clone()).unwrap();
        assert!(SPREAD.set(Drain::new(grace)).is_ok());
        let mut open = Vec::new();
        for _ in 0..2000 {
            let mut shutdown = shutdown.clone();
            open.push(tokio::spawn(async move {
                let counted = Counted::new();
                shutdown.wait_for(|stopping| *stopping).await.unwrap();
                let first = counted.moment_of(&TOLD, &SPREAD);
                if tokio::time::timeout(grace / 2, first).await.is_err() {
                    counted.moment_of(&TOLD, &SPREAD).await;
                }
                Instant::now()
            }));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let began = Instant::now();
        stop.send(true).unwrap();
        let mut closed = Vec::new();
        for connection in open {
            closed.push(connection.await.unwrap().duration_since(began));
        }
        let last = closed.iter().max().unwrap();
        assert!(*last < grace + Duration::from_millis(250), "{last:?}");
        // Three quarters of them, give or take: 1,500 with 19 for the
        // spread of a fair draw, 1,750 where the draw is made again. A
        // machine that is slow closes them late, never early.
        let early = closed.iter().filter(|at| **at < grace * 3 / 4).count();
        assert!(early < 1625, "{early} of 2000 in the first three quarters");

        // One that is counted anew with the turn it had has that moment.
        let (drain, began) = (Drain::new(grace), Instant::now());
        let counted = Counted::new();
        let again = Counted::with(Some(counted.turn()));
        assert_eq!(
            again.turn().at(began, drain.spread()),
            counted.turn().at(began, drain.spread())
        );
    }

    /// Where a stop is given less time than the grace period, and that is
    /// known, the closes are spread over what there is: all of them are
    /// done before the proxy would be killed with the rest.
    #[tokio::test]
    async fn the_closes_fit_into_the_time_that_a_stop_is_given() {
        let (grace, given) = (Duration::from_secs(3600), Duration::from_millis(600));
        let drain = Drain::stopped_within(grace, Some(given));
        let (stop, shutdown) = watch::channel(false);
        let mut open = Vec::new();
        for _ in 0..60 {
            let (drain, shutdown) = (drain.clone(), shutdown.clone());
            open.push(tokio::spawn(async move {
                assert_eq!(drain.serve(&shutdown, upgraded, None).await, None);
                Instant::now()
            }));
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let stopped = Instant::now();
        stop.send(true).unwrap();
        let mut closed = Vec::new();
        for connection in open {
            let at = tokio::time::timeout(Duration::from_secs(5), connection).await;
            closed.push(at.expect("closed within what is given").unwrap());
        }
        // From when the shutdown began, as the drain has it: not from before
        // the stop was sent, which a machine that is busy may take a while to
        // get to. Nor is the first close held to a moment by the clock: one
        // that is held up a moment is late, and the rest are not early.
        // Nor does the drain begin late: what it is given runs from the stop.
        let last = closed.iter().max().unwrap();
        assert!(
            *last - stopped < given + Duration::from_millis(500),
            "{:?}",
            *last - stopped
        );
        let began = drain.began();
        let mut closed: Vec<Duration> = closed.into_iter().map(|at| at - began).collect();
        closed.sort();
        assert!(
            closed[59] < given + Duration::from_millis(250),
            "{:?}",
            closed[59]
        );
        // Spread over it, not all at once: at its end, or as they began.
        assert!(closed[59] - closed[0] > given / 2, "{closed:?}");
        assert!(closed[59] > given * 2 / 3, "{:?}", closed[59]);
        // More than the grace period is never taken.
        let drain = Drain::stopped_within(given, Some(grace));
        assert_eq!(drain.spread(), given);
    }

    #[tokio::test]
    async fn a_connection_opened_during_a_shutdown_closes_within_it() {
        let drain = Drain::new(Duration::from_millis(300));
        let (stop, shutdown) = watch::channel(false);
        stop.send(true).unwrap();
        let began = drain.began();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let closed = tokio::time::timeout(
            Duration::from_millis(500),
            drain.serve(&shutdown, upgraded, None),
        );
        assert_eq!(closed.await, Ok(None));
        assert!(began.elapsed() < Duration::from_millis(550));
    }
}
