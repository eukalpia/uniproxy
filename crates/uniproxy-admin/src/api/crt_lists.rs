//! The crt-list lines of the listeners, for `show|add|del ssl crt-list` and `show ssl sni`. A file
//! that several listeners use is changed in all of them, or in none: `add` undoes the listeners that
//! already took the line when one fails, and `del` is checked everywhere before it runs. The replies
//! are HAProxy's (`ssl_crtlist.c`).

use std::sync::Arc;

use uniproxy_api::{CrtListFiles, SniLine};
use uniproxy_tls::CrtControl;

use super::Api;

impl Api<'_> {
    /// The listeners that have `file`.
    fn with_file(&self, file: &str) -> Vec<Arc<dyn CrtControl>> {
        self.admin.certs.crt_controls().into_iter().filter(|c| c.files().iter().any(|f| f == file)).collect()
    }
}

impl CrtListFiles for Api<'_> {
    fn files(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for c in self.admin.certs.crt_controls() {
            for f in c.files() {
                if !out.contains(&f) {
                    out.push(f);
                }
            }
        }
        out
    }

    fn lines(&self, file: &str, numbered: bool) -> Option<Vec<String>> {
        let rows = self.admin.certs.crt_controls().iter().find_map(|c| c.lines(file, numbered))?;
        // The first line names the file, as HAProxy's dump does.
        Some(std::iter::once(format!("# {file}")).chain(rows).collect())
    }

    fn add(&mut self, file: &str, line: &str) -> Result<String, String> {
        let controls = self.with_file(file);
        if controls.is_empty() {
            return Err(format!("Can't edit the crt-list: crt-list '{file}' does not exist!\n"));
        }
        let cert = line.split(|c: char| c.is_whitespace() || c == '[').next().unwrap_or_default().to_string();
        let mut done: Vec<(Arc<dyn CrtControl>, usize)> = Vec::new();
        for c in controls {
            match c.add(file, line) {
                Ok(number) => done.push((c, number)),
                Err(e) => {
                    for (d, n) in done.iter().rev() {
                        let _ = d.del(file, &format!("{cert}:{n}"));
                    }
                    return Err(format!("Can't edit the crt-list: {e}\n"));
                }
            }
        }
        Ok(format!("Inserting certificate '{cert}' in crt-list '{file}'\nSuccess!\n"))
    }

    fn del(&mut self, file: &str, spec: &str) -> Result<String, String> {
        let controls = self.with_file(file);
        if controls.is_empty() {
            return Err(format!("Can't delete the entry: crt-list '{file}' does not exist!\n"));
        }
        for c in &controls {
            c.del_check(file, spec).map_err(|e| format!("Can't delete the entry: {e}"))?;
        }
        let mut reply = String::new();
        for c in &controls {
            let text = c.del(file, spec).map_err(|e| format!("Can't delete the entry: {e}"))?;
            if reply.is_empty() {
                reply = text;
            }
        }
        Ok(reply)
    }

    fn sni(&self) -> Vec<SniLine> {
        self.admin
            .certs
            .crt_controls()
            .iter()
            .flat_map(|c| c.sni())
            .map(|r| SniLine {
                // As the frontend is called in the statistics.
                frontend: r.place.strip_prefix("tcp ").map(|rest| format!("tcp:{rest}")).unwrap_or(r.place),
                sni: r.sni,
                negative: r.negative,
                kind: r.kind.to_string(),
                filename: r.filename,
                not_after: r.not_after,
                not_before: r.not_before,
            })
            .collect()
    }
}
