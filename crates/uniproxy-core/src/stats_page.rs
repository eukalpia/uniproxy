//! What the statistics page of a site asks of whoever knows all the servers. The sites serve the
//! page (`uniproxy-http`); the numbers and the controls are those of the runtime API
//! (`uniproxy-admin`), which the sites do not know.

/// What a page shows, from the configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    /// Its address, for the links on it. It has no character that ends an attribute or a header.
    pub uri: String,
    pub title: Option<String>,
    pub description: Option<String>,
    pub node: Option<String>,
    pub version: bool,
    /// It has a link to stop asking for it again and again.
    pub refreshes: bool,
    /// The names of the frontends and backends to show. Empty: all.
    pub scope: Vec<String>,
    pub legends: bool,
}

impl Page {
    /// Whether the page knows of the frontend or backend of that name.
    pub fn shows(&self, name: &str) -> bool {
        self.scope.is_empty() || self.scope.iter().any(|s| covers(s, name))
    }
}

/// Whether `scope` names it. A TCP listener is `tcp:<address>`, as the configuration writes the
/// address (`tcp::5432`), and stands for its routes too (`tcp:<address>/<route>`).
pub fn covers(scope: &str, name: &str) -> bool {
    if scope == name {
        return true;
    }
    let (Some(scope), Some(name)) = (scope.strip_prefix("tcp:"), name.strip_prefix("tcp:")) else { return false };
    let any = || name.strip_prefix("[::]").or_else(|| name.strip_prefix("0.0.0.0"));
    let name = if scope.starts_with(':') { any().unwrap_or(name) } else { name };
    name.strip_prefix(scope).is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// In which form somebody wants the numbers (`;csv`, `;typed`, `;json`, `;json-schema`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Form {
    #[default]
    Html,
    Csv,
    Typed,
    Json,
    Schema,
}

/// How one request wants to see the page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct View {
    pub form: Form,
    /// `;up`: without the servers that are down.
    pub only_up: bool,
    /// `;no-maint`: without those in maintenance.
    pub no_maint: bool,
    /// `;norefresh`
    pub no_refresh: bool,
    /// `scope=`: only the proxies with this in their name. Letters, digits and `_:.-`.
    pub find: Option<String>,
    /// `;st=`: what has become of the last action.
    pub told: Option<Told>,
    /// The visitor may change the state of servers, and shows this for it.
    pub token: Option<String>,
}

/// What has become of an action, by the codes of HAProxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Told {
    Done,
    Nothing,
    Partly,
    /// Something in it is wrong.
    Wrong,
    TooMuch,
    Denied,
    Unknown,
}

impl Told {
    /// As in `;st=`.
    pub fn code(self) -> &'static str {
        match self {
            Told::Done => "DONE",
            Told::Nothing => "NONE",
            Told::Partly => "PART",
            Told::Wrong => "ERRP",
            Told::TooMuch => "EXCD",
            Told::Denied => "DENY",
            Told::Unknown => "UNKN",
        }
    }

    /// (What does not exist is a code that says so.)
    pub fn of(code: &str) -> Told {
        let all = [Told::Done, Told::Nothing, Told::Partly, Told::Wrong, Told::TooMuch, Told::Denied];
        all.into_iter().find(|t| t.code() == code).unwrap_or(Told::Unknown)
    }
}

/// What is done to servers, by the words of HAProxy's form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Deed {
    Ready,
    Drain,
    Maint,
    /// `disable`, `enable`, `stop` and `start`: the older words, which skip a server that is so already.
    Disable,
    Enable,
    Stop,
    Start,
    /// The health checks, off and on.
    ChecksOff,
    ChecksOn,
    HealthUp,
    HealthStopping,
    HealthDown,
    AgentOff,
    AgentOn,
    AgentUp,
    AgentDown,
    /// Ends the sessions.
    Shutdown,
}

const WORDS: [(&str, Deed); 17] = [
    ("ready", Deed::Ready),
    ("drain", Deed::Drain),
    ("maint", Deed::Maint),
    ("dhlth", Deed::ChecksOff),
    ("ehlth", Deed::ChecksOn),
    ("hrunn", Deed::HealthUp),
    ("hnolb", Deed::HealthStopping),
    ("hdown", Deed::HealthDown),
    ("dagent", Deed::AgentOff),
    ("eagent", Deed::AgentOn),
    ("arunn", Deed::AgentUp),
    ("adown", Deed::AgentDown),
    ("shutdown", Deed::Shutdown),
    ("disable", Deed::Disable),
    ("enable", Deed::Enable),
    ("stop", Deed::Stop),
    ("start", Deed::Start),
];

impl Deed {
    pub fn word(self) -> &'static str {
        WORDS.iter().find(|(_, d)| *d == self).map_or("", |(w, _)| w)
    }

    pub fn of(word: &str) -> Option<Deed> {
        WORDS.iter().find(|(w, _)| *w == word).map(|(_, d)| *d)
    }
}

/// One action from the page: `deed` on some servers of a backend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Act {
    /// By name, or `#<id>`.
    pub backend: String,
    pub servers: Vec<String>,
    pub deed: Deed,
    /// Who does it, for the log: the name of the user, if there is one, and the address.
    pub who: String,
}

/// The text of the page would be larger than it may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TooLarge;

/// Knows the servers. It is called on a thread beside the event loops, by one caller at a time.
pub trait Keeper: Send + Sync {
    /// The style of the page, as it stands between `<style>` and `</style>`.
    fn style(&self) -> &'static str;

    /// The page as `view` wants it, in at most `most` bytes.
    fn write(&self, page: &Page, view: &View, most: usize) -> Result<String, TooLarge>;

    /// Changes the servers, those in the scope of the page only, and tells the log of each.
    fn act(&self, page: &Page, act: &Act) -> Told;

    /// Names of `page.scope` that nothing here has.
    fn unknown<'p>(&self, page: &'p Page) -> Vec<&'p str>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_words_and_the_codes_are_read_as_they_are_written() {
        for (word, deed) in WORDS {
            assert_eq!((Deed::of(word), deed.word()), (Some(deed), word));
        }
        assert_eq!(Deed::of("reboot"), None);
        for told in [Told::Done, Told::Nothing, Told::Partly, Told::Wrong, Told::TooMuch, Told::Denied, Told::Unknown] {
            assert_eq!(Told::of(told.code()), told);
        }
        assert_eq!(Told::of("<b>"), Told::Unknown);
    }

    #[test]
    fn a_scope_names_what_is_shown_exactly() {
        let page = Page { scope: vec!["api".into()], ..Page::default() };
        assert!(page.shows("api") && !page.shows("api2") && !page.shows("API") && Page::default().shows("x"));
        for (scope, name, fits) in [
            ("tcp:10.0.0.1:5432", "tcp:10.0.0.1:5432", true),
            ("tcp:10.0.0.1:5432", "tcp:10.0.0.1:5432/replica", true),
            ("tcp:10.0.0.1:543", "tcp:10.0.0.1:5432", false),
            ("tcp::5432", "tcp:[::]:5432", true),
            ("tcp::5432", "tcp:0.0.0.0:5432/replica", true),
            ("tcp::5432", "tcp:10.0.0.1:5432", false),
            ("tcp::543", "tcp:[::]:5432", false),
            ("tcp:", "tcp:10.0.0.1:5432", false),
            ("api", "api/x", false),
        ] {
            assert_eq!(covers(scope, name), fits, "{scope} {name}");
        }
    }
}
