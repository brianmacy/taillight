//! What runs in the tunnel, and what happens when it breaks (ADR 0007, brianmacy/taillight#6): another engine takes the
//! broken one's place, at once the first time and after a growing pause if that one breaks too. Until it runs, the
//! tunnel is [`Held`]: internet traffic is blocked if the settings say so, and the status says what is wrong.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError, RwLock, RwLockReadGuard,
        mpsc::{self, RecvTimeoutError},
    },
    time::{Duration, Instant},
};

use taillight_core::ipc::{self, Request, Response};
use tailscale::Config;

use crate::{Changes, Engine, Held, Os, lock};

/// How many waits for a change there may be at once: each holds a thread, and Taillight's app has one.
pub(crate) const MOST_WAITING: usize = 8;
/// The pause before the second engine in a row is started, and the longest one. The first starts at once.
const PAUSE: Duration = Duration::from_secs(30);
const LONGEST_PAUSE: Duration = Duration::from_secs(600);
/// An engine that ran this long worked: when it breaks, the next starts at once.
const STEADY: Duration = Duration::from_secs(600);

/// The engine, or, when it could not start or broke, what stands in for it.
enum Running {
    Engine(Engine),
    Held(Held),
}

enum Event {
    /// The engine is broken: what failed.
    Broken(String),
    /// The tunnel stops.
    Stopped,
}

/// The tunnel's engine, from its start to its stop. Messages and packets read it; only a start, a stop and a restart
/// write it.
#[derive(Default, Clone)]
pub struct Keeper(Arc<Kept>);

#[derive(Default)]
struct Kept {
    running: RwLock<Option<Running>>,
    /// Tells the thread that restarts the engine. Held while what runs is changed.
    current: Mutex<Option<mpsc::Sender<Event>>>,
    /// The changes the app waits for, across engines.
    changes: Arc<Changes>,
}

/// What an engine is started with, besides the settings.
struct Start {
    os: Arc<dyn Os>,
    state_dir: PathBuf,
    /// A last change to the device's config, for tests.
    adjust: Box<dyn Fn(&mut Config) + Send>,
    events: mpsc::Sender<Event>,
    changes: Arc<Changes>,
}

impl Start {
    fn engine(&self, settings_yaml: Option<&str>) -> Result<Engine, String> {
        let events = self.events.clone();
        let on_broken = Box::new(move |what: &str| {
            // Nobody listens once the tunnel has stopped.
            events.send(Event::Broken(what.to_owned())).ok();
        });
        catch_unwind(AssertUnwindSafe(|| {
            let os = self.os.clone();
            let changes = self.changes.clone();
            Engine::start_with(
                os,
                settings_yaml,
                &self.state_dir,
                &self.adjust,
                on_broken,
                changes,
            )
        }))
        .unwrap_or_else(|_| Err("it failed inside while starting; see the system log".into()))
    }
}

impl Keeper {
    /// Starts the engine. With `block`, a failure to start keeps internet traffic in the tunnel
    /// rather than letting it out directly.
    pub fn start(
        &self,
        os: Arc<dyn Os>,
        settings_yaml: Option<&str>,
        state_dir: &Path,
    ) -> Result<(), String> {
        self.start_with(os, settings_yaml, state_dir, |_| {})
    }

    pub(crate) fn start_with(
        &self,
        os: Arc<dyn Os>,
        settings_yaml: Option<&str>,
        state_dir: &Path,
        adjust: impl Fn(&mut Config) + Send + 'static,
    ) -> Result<(), String> {
        let mut current = lock(&self.0.current);
        // An old one first: two would share the keys and the UDP port.
        self.0.end(&mut current);
        let (events, happened) = mpsc::channel();
        let start = Start {
            os: os.clone(),
            state_dir: state_dir.to_owned(),
            adjust: Box::new(adjust),
            events: events.clone(),
            changes: self.0.changes.clone(),
        };
        self.0.put(match start.engine(settings_yaml) {
            Ok(engine) => Running::Engine(engine),
            Err(problem) => {
                Running::Held(Held::after_failure(os, settings_yaml, state_dir, problem)?)
            }
        });
        *current = Some(events);
        let kept = self.0.clone();
        let restarts = std::thread::Builder::new()
            .name("taillight-keeper".into())
            .spawn(move || kept.restart_when_broken(&start, &happened));
        if let Err(error) = restarts {
            tracing::error!(%error, "the engine will not be started again if it breaks");
        }
        Ok(())
    }

    /// The count of changes, for tests.
    #[cfg(test)]
    pub(crate) fn changes(&self) -> &Changes {
        &self.0.changes
    }

    /// Makes the engine's refreshes fail after the peers, or work again, for tests.
    #[cfg(test)]
    pub(crate) fn fail_refreshes(&self, fail: bool) {
        self.with_engine(|engine| {
            engine
                .shared
                .fail_after_peers
                .store(fail, std::sync::atomic::Ordering::Relaxed);
            engine.shared.refresh.notify_one();
        });
    }

    /// Stops what runs.
    pub fn stop(&self) {
        self.0.end(&mut lock(&self.0.current));
    }

    /// Answers a message from the app. A wait for a change waits outside the lock, so that it never holds up a stop
    /// or a restart.
    pub fn message(&self, message: &[u8]) -> Vec<u8> {
        self.answer(ipc::read(message))
    }

    /// Answers a message already read: it is read once, here or by the caller, and the request passed down.
    pub fn answer(&self, question: ipc::Question<Request>) -> Vec<u8> {
        if let Ok(Request::WaitForChange { seen }) = question.body {
            // Each wait holds a thread for its time: a few at once, and the others answered at once (#38).
            let changes = &self.0.changes;
            let response = match changes.wait_unless(MOST_WAITING, seen, ipc::WAIT_FOR_CHANGE) {
                Some(count) => Response::Changed { count },
                None => Response::Error {
                    message: "too many waits for a change at once".into(),
                },
            };
            return question.answer(&response);
        }
        let error = |message: &str| Response::Error {
            message: message.into(),
        };
        // A panic is in the system log; the app still gets an answer.
        let response = catch_unwind(AssertUnwindSafe(|| match &*self.0.running() {
            Some(Running::Engine(engine)) => engine.respond(&question.body),
            Some(Running::Held(held)) => {
                // Settings changed while held change the status as well: an app that waits hears of it (#38). So do
                // settings it doesn't show, such as the folder for received files, which the app reads again (#29).
                let before = held.status();
                let response = held.respond(&question.body);
                let applied =
                    matches!(question.body, Ok(Request::Apply { .. })) && response == Response::Ok;
                if applied || held.status() != before {
                    self.0.changes.bump();
                }
                response
            }
            None => error("the tunnel has no engine: it was stopped or did not start"),
        }))
        .unwrap_or_else(|_| error("the tunnel failed while answering; see the system log"));
        question.answer(&response)
    }

    /// Packets from macOS, as [`Engine::packets_from_os`]. Without an engine they are dropped.
    pub fn packets_from_os(&self, packets: &[&[u8]]) {
        self.with_engine(|engine| engine.packets_from_os(packets));
    }

    /// The Mac is about to sleep.
    pub fn sleep(&self) {
        self.with_engine(Engine::sleep);
    }

    /// The Mac woke up.
    pub fn wake(&self) {
        self.with_engine(Engine::wake);
    }

    fn with_engine(&self, act: impl FnOnce(&Engine)) {
        if let Some(Running::Engine(engine)) = &*self.0.running() {
            act(engine);
        }
    }
}

impl Kept {
    fn running(&self) -> RwLockReadGuard<'_, Option<Running>> {
        self.running.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn put(&self, running: Running) {
        *self.running.write().unwrap_or_else(PoisonError::into_inner) = Some(running);
        self.changes.bump();
    }

    /// Takes out what runs. Whoever waits in the engine with packets holds the lock, so they are let go first.
    fn take(&self) -> Option<Running> {
        if let Some(Running::Engine(engine)) = &*self.running() {
            engine.let_go();
        }
        self.running
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn end(&self, current: &mut Option<mpsc::Sender<Event>>) {
        if let Some(events) = current.take() {
            // Nobody listens if that thread could not start.
            events.send(Event::Stopped).ok();
        }
        if let Some(Running::Engine(engine)) = self.take() {
            engine.stop();
        }
        self.changes.set_look(None);
        self.changes.bump();
    }

    /// Puts another engine in the place of one that broke, until the tunnel stops.
    fn restart_when_broken(&self, start: &Start, events: &mpsc::Receiver<Event>) {
        let (mut started, mut pause) = (Instant::now(), Duration::ZERO);
        while let Ok(Event::Broken(what)) = events.recv() {
            if started.elapsed() >= STEADY {
                pause = Duration::ZERO;
            }
            let mut problem = format!("{what} failed again and again; see the system log");
            loop {
                {
                    let _changing = lock(&self.current);
                    if stopped(events) {
                        return;
                    }
                    self.hold(start, problem);
                }
                tracing::warn!(?pause, "another engine starts after a pause");
                if stops_within(events, pause) {
                    return;
                }
                pause = (pause * 2).clamp(PAUSE, LONGEST_PAUSE);
                let _changing = lock(&self.current);
                if stopped(events) {
                    return;
                }
                let settings = match &*self.running() {
                    Some(Running::Held(held)) => held.settings(),
                    _ => return,
                };
                match start.engine(Some(&settings.to_yaml())) {
                    Ok(engine) => {
                        self.put(Running::Engine(engine));
                        started = Instant::now();
                        tracing::info!("another engine runs");
                        break;
                    }
                    Err(why) => problem = why,
                }
            }
        }
    }

    /// Stops what runs and holds its place. macOS keeps the tunnel's settings meanwhile, so that nothing leaves that
    /// did not before.
    fn hold(&self, start: &Start, problem: String) {
        let (settings, blocked) = match self.take() {
            Some(Running::Engine(engine)) => {
                let before = (engine.settings(), engine.keeps_internet_in());
                engine.stop();
                before
            }
            Some(Running::Held(held)) => (held.settings(), held.status().blocking),
            None => return,
        };
        let held = Held::in_place_of(
            start.os.clone(),
            settings,
            &start.state_dir,
            problem,
            blocked,
        );
        self.put(Running::Held(held));
    }
}

/// Whether the tunnel has stopped. What an engine that is gone said is passed over.
fn stopped(events: &mpsc::Receiver<Event>) -> bool {
    events.try_iter().any(|it| matches!(it, Event::Stopped))
}

/// Waits `pause`; whether the tunnel stopped meanwhile.
fn stops_within(events: &mpsc::Receiver<Event>, pause: Duration) -> bool {
    let until = Instant::now() + pause;
    loop {
        match events.recv_timeout(until.saturating_duration_since(Instant::now())) {
            Ok(Event::Broken(_)) => {}
            Err(RecvTimeoutError::Timeout) => return false,
            Ok(Event::Stopped) | Err(RecvTimeoutError::Disconnected) => return true,
        }
    }
}

#[cfg(test)]
impl Keeper {
    /// Runs `act` on the engine, as a packet or a message does, with the lock held.
    pub(crate) fn on_engine<T>(&self, act: impl FnOnce(&Engine) -> T) -> T {
        match &*self.0.running() {
            Some(Running::Engine(engine)) => act(engine),
            _ => panic!("no engine runs"),
        }
    }
}
