//! The server state file: what HAProxy writes (`show servers state`, version 1) is read, and
//! what is not valid is counted and skipped; a file that cannot be used at all is refused.

use uniproxy_api::state_file::{self, MAX_FILE, MAX_LINE, Refused};
use uniproxy_api::{ServerState, render_servers_state};

/// The `show servers state` output of HAProxy 3.x for a backend `app` with two servers, written
/// as a literal: header from `SRV_STATE_FILE_FIELD_NAMES`, one line per server (`proxy.c`).
const HAPROXY: &str = "1\n\
# be_id be_name srv_id srv_name srv_addr srv_op_state srv_admin_state srv_uweight srv_iweight srv_time_since_last_change srv_check_status srv_check_result srv_check_health srv_check_state srv_agent_state bk_f_forced_id srv_f_forced_id srv_fqdn srv_port srvrecord srv_use_ssl srv_check_port srv_check_addr srv_agent_addr srv_agent_port\n\
3 app 1 a 10.0.0.5 2 0 100 100 1043 6 4 0 3 0 0 0 - 8080 - 0 0 - - 0\n\
3 app 2 b 10.0.0.6 0 4 1 1 17 15 2 0 1 1 0 0 - 8081 - 0 0 - - 0\n";

#[test]
fn a_file_written_by_haproxy_is_read_line_by_line() {
    let file = state_file::read(HAPROXY.as_bytes()).unwrap();
    assert_eq!(file.broken, 0);
    assert_eq!(file.rows.len(), 2);
    let a = &file.rows[0];
    assert_eq!((a.be_name.as_str(), a.srv_name.as_str()), ("app", "a"));
    assert_eq!(a.srv_addr, "10.0.0.5");
    assert_eq!((a.srv_op_state, a.srv_admin_state, a.srv_uweight, a.srv_iweight), (2, 0, 100, 100));
    assert_eq!((a.srv_check_status, a.srv_check_result, a.srv_check_health, a.srv_check_state), (6, 4, 0, 3));
    assert_eq!(a.srv_port, 8080);
    let b = &file.rows[1];
    assert_eq!((b.srv_op_state, b.srv_admin_state, b.srv_fqdn.as_str()), (0, 4, ""));
}

#[test]
fn what_we_write_is_what_we_read() {
    let row = ServerState {
        be_id: 1,
        be_name: "app".into(),
        srv_id: 1,
        srv_name: "a".into(),
        srv_addr: "192.0.2.7".into(),
        srv_op_state: 3,
        srv_admin_state: 8,
        srv_uweight: 40,
        srv_iweight: 50,
        srv_last_change_secs: 9,
        srv_check_status: 15,
        srv_check_result: 3,
        srv_check_health: 1,
        srv_check_state: 6,
        srv_fqdn: "db.example".into(),
        srv_port: 443,
        srv_record: "_http._tcp.example".into(),
        srv_use_ssl: 1,
        srv_check_port: 8443,
        srv_check_addr: "192.0.2.8".into(),
        ..ServerState::default()
    };
    let text = render_servers_state(std::slice::from_ref(&row));
    let back = state_file::read(text.as_bytes()).unwrap();
    assert_eq!(back.rows, vec![row]);
}

#[test]
fn a_file_of_garbage_or_of_another_version_is_refused() {
    assert_eq!(state_file::read(b"hello\n1 app 1 a\n"), Err(Refused::Version));
    assert_eq!(state_file::read(b"2\n"), Err(Refused::Version));
    assert_eq!(state_file::read(b"1"), Err(Refused::Version), "no newline after the version");
    assert_eq!(state_file::read(b""), Err(Refused::Empty));
}

#[test]
fn a_file_too_big_is_refused_before_it_is_read() {
    let mut big = b"1\n".to_vec();
    big.resize(MAX_FILE + 1, b' ');
    assert_eq!(state_file::read(&big), Err(Refused::TooBig));
}

#[test]
fn a_cut_last_line_is_counted_and_the_rest_is_kept() {
    let cut = &HAPROXY.as_bytes()[..HAPROXY.len() - 12];
    let file = state_file::read(cut).unwrap();
    assert_eq!(file.rows.len(), 1);
    assert_eq!(file.broken, 1);
}

/// The fields of a line after `3 app 1 a`, from `srv_addr` to `srv_agent_port`: 21 of them.
const GOOD: [&str; 21] = ["10.0.0.5", "2", "0", "100", "100", "1", "0", "0", "0", "0", "0", "0", "0", "-", "80", "-", "0", "0", "-", "-", "0"];

/// A line of server `a` with the fields at these indexes of [`GOOD`] changed.
fn line(edits: &[(usize, &str)]) -> String {
    let mut f = GOOD.to_vec();
    for (i, v) in edits {
        f[*i] = v;
    }
    format!("3 app 1 a {}\n", f.join(" "))
}

#[test]
fn lines_that_do_not_pass_are_skipped_one_by_one() {
    let bad = [
        line(&[(1, "9")]),                 // srv_op_state
        line(&[(2, "9")]),                 // srv_admin_state that is no combination
        line(&[(3, "300")]),               // weight over 256
        line(&[(0, "not-an-ip")]),         // address
        line(&[(13, "bad_host!")]),        // fqdn with a character no name has
        line(&[(14, "70000")]),            // port over 65535
        line(&[(15, "srv")]),              // srvrecord that does not start with '_'
        line(&[(9, "64")]),                // srv_check_state with an unknown bit
        line(&[(11, "2")]),                // bk_f_forced_id not 0 or 1
        "3 app 1 a 10.0.0.5 2 0 100 100 1 0 0 0\n".to_owned(), // too few fields
    ];
    let mut text = String::from("1\n");
    bad.iter().for_each(|l| text.push_str(l));
    text.push_str(&line(&[]).replace(" a ", " b "));
    let file = state_file::read(text.as_bytes()).unwrap();
    assert_eq!(file.broken, bad.len());
    assert_eq!(file.rows.len(), 1);
    assert_eq!(file.rows[0].srv_name, "b");
}

#[test]
fn a_server_named_twice_keeps_its_first_line() {
    let text = format!("1\n{}{}", line(&[]), line(&[(1, "0")]));
    let file = state_file::read(text.as_bytes()).unwrap();
    assert_eq!((file.rows.len(), file.broken, file.rows[0].srv_op_state), (1, 1, 2));
}

#[test]
fn a_line_too_long_is_skipped_and_comments_and_blank_lines_are_not_broken() {
    let long = line(&[(19, &"x".repeat(MAX_LINE))]);
    let text = format!("1\n\n   # a comment\n{long}{}", line(&[]).replace(" a ", " b "));
    let file = state_file::read(text.as_bytes()).unwrap();
    assert_eq!((file.rows.len(), file.broken), (1, 1));
}

#[test]
fn check_state_and_agent_bits_outside_the_known_ones_are_refused() {
    let text = format!("1\n{}", line(&[(9, "64")]));
    assert_eq!(state_file::read(text.as_bytes()).unwrap().broken, 1);
}

/// Lines of our own files are comments to HAProxy. One that is cut or has another number of words is
/// counted like any other.
#[test]
fn what_an_agent_has_said_is_in_a_line_of_its_own() {
    let text = format!("1\n{}# agent-down app a\n# agent-down app\n# agent-down app a b\n# agent-down app c", line(&[]));
    let file = state_file::read(text.as_bytes()).unwrap();
    assert_eq!((file.rows.len(), file.broken), (1, 3));
    assert_eq!(file.agent_down, [("app".to_owned(), "a".to_owned())].into());
}
