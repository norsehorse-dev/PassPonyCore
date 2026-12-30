//! The credentials hook, against a local HTTP server that wants a login.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use pass_core::git::{CredentialProvider, CredentialRequest, GitError, GitStore, SshConfig};

/// Answers 401 to everything but `Basic <accepted>`, and 404 to that, so an
/// accepted login ends the operation without a real git server. Returns the
/// base URL and the `Authorization` values received.
fn server(accepted: &'static str) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/store.git", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut auth = None;
            for line in BufReader::new(stream.try_clone().unwrap()).lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                if let Some(v) = line.strip_prefix("Authorization: Basic ") {
                    auth = Some(v.to_owned());
                }
            }
            let status = if auth.as_deref() == Some(accepted) {
                "404 Not Found"
            } else {
                "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"store\""
            };
            log.lock().unwrap().extend(auth);
            let _ = write!(
                stream,
                "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
        }
    });
    (url, seen)
}

/// Offers its passwords in order, then gives up.
struct Passwords {
    list: Vec<&'static str>,
    calls: Mutex<Vec<(u32, String)>>,
}

impl Passwords {
    fn new(list: &[&'static str]) -> Arc<Self> {
        Arc::new(Passwords {
            list: list.to_vec(),
            calls: Mutex::new(Vec::new()),
        })
    }
}

impl CredentialProvider for Passwords {
    fn credentials(&self, req: &CredentialRequest<'_>) -> Result<git2::Cred, GitError> {
        assert!(req
            .allowed
            .contains(git2::CredentialType::USER_PASS_PLAINTEXT));
        self.calls
            .lock()
            .unwrap()
            .push((req.attempt, req.username.to_owned()));
        match self.list.get(req.attempt as usize) {
            Some(p) => Ok(git2::Cred::userpass_plaintext(req.username, p)?),
            None => Err(GitError::AuthFailed("no more passwords".into())),
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("passpony-cred-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

const GIT_RIGHT: &str = "Z2l0OnJpZ2h0"; // git:right

#[test]
fn clone_moves_on_to_the_next_credential_after_a_rejection() {
    let (url, seen) = server(GIT_RIGHT);
    let provider = Passwords::new(&["wrong", "right"]);
    let err = GitStore::clone_with(
        &url,
        scratch("retry"),
        None,
        SshConfig::default(),
        Some(provider.clone()),
    )
    .err()
    .expect("the server has no repository");
    // Past the login: the error is the 404, not the provider's.
    assert!(matches!(err, GitError::Git(_)), "{err}");
    assert_eq!(
        *provider.calls.lock().unwrap(),
        [(0, "git".to_owned()), (1, "git".to_owned())]
    );
    assert_eq!(
        seen.lock().unwrap().last().map(String::as_str),
        Some(GIT_RIGHT)
    );
}

#[test]
fn the_error_a_provider_gives_up_with_reaches_the_caller() {
    let (url, _) = server(GIT_RIGHT);
    let err = GitStore::clone_with(
        &url,
        scratch("give-up"),
        None,
        SshConfig::default(),
        Some(Passwords::new(&["wrong"])),
    )
    .err()
    .expect("every password is wrong");
    assert!(
        matches!(&err, GitError::AuthFailed(m) if m == "no more passwords"),
        "{err}"
    );
}

#[test]
fn fetch_and_push_use_the_provider_until_it_is_removed() {
    let (url, _) = server(GIT_RIGHT);
    let root = scratch("set");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("a.age"), b"x").unwrap();
    let mut store = GitStore::init(&root, pass_core::store::StoreFormat::Passage).unwrap();
    store
        .set_remote(&url.replace("http://", "http://alice@"))
        .unwrap();

    let provider = Passwords::new(&[]);
    store.set_credentials(Some(provider.clone()));
    assert!(matches!(store.fetch(), Err(GitError::AuthFailed(_))));
    assert!(matches!(store.push(), Err(GitError::AuthFailed(_))));
    assert_eq!(
        *provider.calls.lock().unwrap(),
        [(0, "alice".to_owned()), (0, "alice".to_owned())]
    );

    // Back to the built-in credentials, which have no token for this URL.
    store.set_credentials(None);
    assert!(matches!(store.fetch(), Err(GitError::Git(_))));
    assert_eq!(provider.calls.lock().unwrap().len(), 2);
    let _ = std::fs::remove_dir_all(&root);
}
