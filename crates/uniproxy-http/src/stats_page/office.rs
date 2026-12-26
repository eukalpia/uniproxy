//! Where the pages are made: on one thread beside the event loops, however many ask. With ten
//! thousand servers a page is a good part of a second of work, and no client may wait for that.
//!
//! - Who asks for the same page at the same time gets the same text, and so does who asks within a
//!   second after.
//! - After each job the thread rests three times as long as it has worked: all pages together take a
//!   quarter of one processor at most, whoever asks, and how often.
//! - One address cannot fill the queue.
//! - The texts that clients are still reading have a limit together.

use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::ops::Deref;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use uniproxy_core::names::lookup::owner_key;
use uniproxy_core::stats_page::{Act, Keeper, Page, Told, TooLarge, View};
use uniproxy_rt as rt;

/// So long a text is given to whoever asks for the same.
const KEPT: Duration = Duration::from_secs(1);
/// Different pages, and actions, that may wait for the thread. (It keeps no answers by itself: a text
/// that nobody reads any more has to go.)
const BOUNDS: rt::Bounds = rt::Bounds { at_once: 64, kept: 0 };
/// Of these, those of one address: nobody can keep the others from their page. (Who asks for a page
/// that is being made already does not count.)
const PER_CLIENT: usize = 16;
/// The longest that a client waits for its page.
const PATIENCE: Duration = Duration::from_secs(20);
/// The largest text, and the most that all texts may take that somebody still reads. (Ten thousand
/// servers are 3 MB as HTML, 2 MB as CSV and 67 MB as JSON.)
const MOST_TEXT: usize = 96 << 20;
const MOST_HELD: usize = 256 << 20;
/// The longest rest after a job.
const REST: Duration = Duration::from_secs(3);

/// A page that was made. All who asked for it read this one.
#[derive(Debug)]
pub(crate) struct Text {
    text: String,
    held: Arc<AtomicUsize>,
}

impl Text {
    fn new(mut text: String, held: &Arc<AtomicUsize>) -> Text {
        text.shrink_to_fit();
        held.fetch_add(text.capacity(), Relaxed);
        Text { text, held: held.clone() }
    }
}

impl Deref for Text {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.text.as_bytes()
    }
}

impl Drop for Text {
    fn drop(&mut self) {
        self.held.fetch_sub(self.text.capacity(), Relaxed);
    }
}

/// What the thread is asked. The number is that of the page.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum Ask {
    Page(usize, View),
    Act(usize, Act),
}

#[derive(Debug, Clone)]
pub(crate) enum Answer {
    Text(Arc<Text>),
    Told(Told),
    /// Too many ask, or read too slowly.
    Busy,
    /// The page would be larger than one may be.
    TooLarge,
}

/// Makes the pages of one service.
pub(crate) struct Office {
    pages: Vec<Arc<Page>>,
    open: OnceLock<Open>,
}

struct Open {
    desk: rt::Desk<Ask, Answer>,
    /// The `content-security-policy` of the pages: nothing but the style that is in them.
    policy: String,
}

impl Office {
    /// `None`: there is no page.
    pub(crate) fn of(pages: Vec<Arc<Page>>) -> Option<Office> {
        (!pages.is_empty()).then(|| Office { pages, open: OnceLock::new() })
    }

    /// Starts the thread. Until there is somebody who knows the servers there are no pages. Returns
    /// what the operator should know.
    pub(crate) fn open(&self, keeper: Arc<dyn Keeper>) -> Result<Vec<String>, String> {
        use base64::Engine as _;
        let style = ring::digest::digest(&ring::digest::SHA256, keeper.style().as_bytes());
        let hash = base64::engine::general_purpose::STANDARD.encode(style);
        let policy = format!("default-src 'none'; style-src 'sha256-{hash}'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'");
        let of_nobody = |page: &Arc<Page>| {
            let unknown = keeper.unknown(page).join(", ");
            (!unknown.is_empty()).then(|| format!("stats {}: scope: нет фронтенда, маршрута или TCP-слушателя с именем {unknown}", page.uri))
        };
        let said = self.pages.iter().filter_map(of_nobody).collect();
        let pages = self.pages.clone();
        let desk = rt::Desk::open_per_owner("uniproxy-stats", BOUNDS, PER_CLIENT, move |ask| {
            let (keeper, pages) = (keeper.clone(), pages.clone());
            async move { (ROOM.with(Rc::clone).answer(&*keeper, &pages, ask).await, Duration::ZERO) }
        });
        let desk = desk.map_err(|e| format!("cannot start a thread for the statistics page: {e}"))?;
        _ = self.open.set(Open { desk, policy });
        Ok(said)
    }

    pub(crate) fn policy(&self) -> &str {
        self.open.get().map_or("default-src 'none'", |o| &o.policy)
    }

    /// `client`: who asks.
    pub(crate) async fn ask(&self, ask: Ask, client: Option<IpAddr>) -> Answer {
        let Some(open) = self.open.get() else { return Answer::Busy };
        match rt::timeout(PATIENCE, std::pin::pin!(open.desk.ask_for(ask, client.map(owner_key)))).await {
            Ok(Some(answer)) => answer,
            _ => Answer::Busy,
        }
    }
}

thread_local! {
    /// Of the thread that makes the pages.
    static ROOM: Rc<Room> = Rc::new(Room::default());
}

#[derive(Default)]
struct Room {
    kept: RefCell<Vec<(Ask, Instant, Arc<Text>)>>,
    /// The rest ends then.
    rests: Cell<Option<Instant>>,
    held: Arc<AtomicUsize>,
}

impl Room {
    async fn answer(self: Rc<Self>, keeper: &dyn Keeper, pages: &[Arc<Page>], ask: Ask) -> Answer {
        if let Some(text) = self.fresh(&ask) {
            return Answer::Text(text);
        }
        while let Some(until) = self.rests.get().filter(|until| Instant::now() < *until) {
            rt::sleep_until(until).await;
        }
        let began = Instant::now();
        let answer = match &ask {
            Ask::Page(number, view) => {
                let most = MOST_TEXT.min(MOST_HELD.saturating_sub(self.held.load(Relaxed)));
                match keeper.write(&pages[*number], view, most) {
                    Ok(text) => Answer::Text(Arc::new(Text::new(text, &self.held))),
                    Err(TooLarge) if most == MOST_TEXT => Answer::TooLarge,
                    Err(TooLarge) => Answer::Busy,
                }
            }
            Ask::Act(number, act) => {
                let told = keeper.act(&pages[*number], act);
                // What was made before shows the servers as they were.
                self.kept.borrow_mut().clear();
                Answer::Told(told)
            }
        };
        self.rests.set(Some(Instant::now() + (began.elapsed() * 3).min(REST)));
        if let Answer::Text(text) = &answer {
            self.kept.borrow_mut().push((ask, Instant::now(), text.clone()));
            let room = self.clone();
            rt::spawn(async move {
                rt::sleep(KEPT).await;
                room.kept.borrow_mut().retain(|(_, made, _)| made.elapsed() < KEPT);
            });
        }
        answer
    }

    fn fresh(&self, ask: &Ask) -> Option<Arc<Text>> {
        self.kept.borrow().iter().find(|(a, made, _)| a == ask && made.elapsed() < KEPT).map(|(_, _, text)| text.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::SeqCst;
    use uniproxy_core::stats_page::Deed;

    /// Counts how often it is asked, and takes its time.
    #[derive(Default)]
    struct Slow {
        writes: AtomicUsize,
        work: Duration,
        size: usize,
        panics: bool,
    }

    impl Keeper for Slow {
        fn style(&self) -> &'static str {
            "b{}"
        }
        fn write(&self, _: &Page, _: &View, most: usize) -> Result<String, TooLarge> {
            let n = self.writes.fetch_add(1, SeqCst);
            std::thread::sleep(self.work);
            assert!(!self.panics, "on purpose");
            if self.size > most { Err(TooLarge) } else { Ok(n.to_string() + &"-".repeat(self.size)) }
        }
        fn act(&self, _: &Page, _: &Act) -> Told {
            Told::Done
        }
        fn unknown<'p>(&self, page: &'p Page) -> Vec<&'p str> {
            page.scope.iter().map(String::as_str).collect()
        }
    }

    fn office(keeper: Slow) -> (Rc<Office>, Arc<Slow>) {
        let (office, keeper) = (Rc::new(Office::of(vec![Arc::default()]).unwrap()), Arc::new(keeper));
        assert_eq!(office.open(keeper.clone()), Ok(Vec::new()));
        (office, keeper)
    }

    fn found(name: &str) -> Ask {
        Ask::Page(0, View { find: Some(name.into()), ..View::default() })
    }

    fn act() -> Ask {
        Ask::Act(0, Act { backend: "b".into(), servers: vec!["s".into()], deed: Deed::Drain, who: "ops".into() })
    }

    fn text(answer: Answer) -> Arc<Text> {
        match answer {
            Answer::Text(text) => text,
            other => panic!("{other:?}"),
        }
    }

    /// As when a wall of monitors reloads: all are served, and the page is made once.
    #[test]
    fn five_hundred_who_ask_at_once_get_one_text() {
        rt::block_on(async {
            let (office, keeper) = office(Slow { work: Duration::from_millis(30), ..Slow::default() });
            let done = Rc::new(Cell::new(0));
            for _ in 0..500 {
                let (office, done) = (office.clone(), done.clone());
                rt::spawn(async move {
                    assert_eq!(&text(office.ask(found("x"), None).await)[..], b"0");
                    done.set(done.get() + 1);
                });
            }
            while done.get() < 500 {
                rt::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(keeper.writes.load(SeqCst), 1);
        });
    }

    #[test]
    fn a_text_is_kept_for_a_second_and_not_after_an_action() {
        rt::block_on(async {
            let (office, _) = office(Slow::default());
            let get = async || text(office.ask(found("x"), None).await)[0];
            assert_eq!((get().await, get().await), (b'0', b'0'));
            assert!(matches!(office.ask(act(), None).await, Answer::Told(Told::Done)));
            assert_eq!(get().await, b'1');
            rt::sleep(KEPT + Duration::from_millis(50)).await;
            assert_eq!(get().await, b'2');
        });
    }

    /// Who asks for another page each time gets a quarter of one processor at most.
    #[test]
    fn different_pages_leave_the_processor_to_others() {
        rt::block_on(async {
            let work = Duration::from_millis(10);
            let (office, keeper) = office(Slow { work, ..Slow::default() });
            let began = Instant::now();
            for i in 0..10 {
                text(office.ask(found(&i.to_string()), None).await);
            }
            assert_eq!(keeper.writes.load(SeqCst), 10);
            assert!(began.elapsed() >= work * (10 + 9 * 3), "{:?}", began.elapsed());
        });
    }

    #[test]
    fn too_many_different_ones_are_refused_and_not_queued() {
        rt::block_on(async {
            let (office, _) = office(Slow { work: Duration::from_millis(300), ..Slow::default() });
            let refused = Rc::new(Cell::new(0));
            for i in 0..BOUNDS.at_once + 40 {
                let (office, refused) = (office.clone(), refused.clone());
                rt::spawn(async move {
                    if matches!(office.ask(found(&i.to_string()), None).await, Answer::Busy) {
                        refused.set(refused.get() + 1);
                    }
                });
            }
            rt::sleep(Duration::from_millis(500)).await;
            // (One or two are made by now, and made room.)
            assert!((36..=40).contains(&refused.get()), "{}", refused.get());
        });
    }

    /// One who asks for ever other pages gets no further than his share; a hundred behind one address
    /// who look at the same few pages all get them.
    #[test]
    fn one_address_leaves_room_for_the_others() {
        rt::block_on(async {
            let (office, _) = office(Slow { work: Duration::from_millis(20), ..Slow::default() });
            let (greedy, honest) = (Some("192.0.2.1".parse().unwrap()), Some("192.0.2.2".parse().unwrap()));
            let refused = Rc::new(Cell::new(0));
            for i in 0..BOUNDS.at_once {
                let (office, refused) = (office.clone(), refused.clone());
                rt::spawn(async move {
                    if matches!(office.ask(found(&i.to_string()), greedy).await, Answer::Busy) {
                        refused.set(refused.get() + 1);
                    }
                });
            }
            let served = Rc::new(Cell::new(0));
            for i in 0..100 {
                let (office, served) = (office.clone(), served.clone());
                rt::spawn(async move {
                    text(office.ask(found(["all", "api", "web"][i % 3]), honest).await);
                    served.set(served.get() + 1);
                });
            }
            while served.get() < 100 {
                rt::sleep(Duration::from_millis(10)).await;
            }
            assert_eq!(refused.get(), BOUNDS.at_once - PER_CLIENT);
        });
    }

    #[test]
    fn texts_that_are_still_read_have_a_limit_together() {
        rt::block_on(async {
            let (office, _) = office(Slow { size: 60 << 20, ..Slow::default() });
            let mut read = Vec::new();
            for i in 0..4 {
                read.push(text(office.ask(found(&i.to_string()), None).await));
            }
            assert!(matches!(office.ask(found("one more"), None).await, Answer::Busy));
            read.clear();
            rt::sleep(KEPT * 2).await;
            text(office.ask(found("one more"), None).await);
        });
        rt::block_on(async {
            let (office, _) = office(Slow { size: MOST_TEXT + 1, ..Slow::default() });
            assert!(matches!(office.ask(found("x"), None).await, Answer::TooLarge));
        });
    }

    #[test]
    fn a_panic_ends_neither_the_thread_nor_the_wait() {
        rt::block_on(async {
            let (office, _) = office(Slow { panics: true, ..Slow::default() });
            for name in ["a", "b"] {
                assert!(matches!(office.ask(found(name), None).await, Answer::Busy));
            }
            assert!(matches!(office.ask(act(), None).await, Answer::Told(Told::Done)));
        });
    }

    #[test]
    fn before_anybody_knows_the_servers_there_is_no_page() {
        rt::block_on(async {
            assert!(Office::of(Vec::new()).is_none());
            let page = Page { uri: "/s".into(), scope: vec!["api".into()], ..Page::default() };
            let office = Office::of(vec![Arc::new(page)]).unwrap();
            assert!(matches!(office.ask(found("x"), None).await, Answer::Busy));
            assert!(office.open(Arc::new(Slow::default())).unwrap()[0].contains("api"));
        });
    }
}
