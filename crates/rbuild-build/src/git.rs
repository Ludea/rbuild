//! `ADD <git repository>`: clone a repository over http(s), SSH or git://, check out a
//! reference and expose the working tree as a directory to copy.
//!
//! Syntax: `https://host/repo.git[#<ref>[:<subdir>]]`, where `<ref>` is a branch,
//! a tag or a commit. A `GIT_AUTH_TOKEN` secret is used as the password of
//! private https repositories. SSH uses the agent at `$SSH_AUTH_SOCK` and checks
//! host keys against `~/.ssh/known_hosts`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{bail, Context, Result};
use git2::{
    build::{CheckoutBuilder, RepoBuilder},
    Commit, Cred, CredentialType, FetchOptions, RemoteCallbacks, Repository,
};

use crate::copy::clean_rel;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitSource {
    pub url: String,
    pub reference: Option<String>,
    pub subdir: Option<String>,
}

/// Whether an ADD source is a git repository rather than a plain URL.
pub fn is_git_source(source: &str) -> bool {
    let url = source.split('#').next().unwrap_or(source);
    url.ends_with(".git")
        || url.starts_with("git@")
        || url.starts_with("git://")
        || url.starts_with("ssh://")
}

/// `ssh://...`, or the scp form `git@host:path`.
fn is_ssh(url: &str) -> bool {
    url.starts_with("ssh://") || url.starts_with("git@")
}

impl GitSource {
    pub fn is_ssh(&self) -> bool {
        is_ssh(&self.url)
    }
}

pub fn parse(source: &str) -> Result<GitSource> {
    let (url, fragment) = match source.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (source, None),
    };
    let schemes = ["https://", "http://", "git://"];
    if !(is_ssh(url) || schemes.iter().any(|s| url.starts_with(s))) {
        bail!("unsupported git URL {url:?}: use https://, http://, ssh:// or git://");
    }

    let (reference, subdir) = match fragment {
        None | Some("") => (None, None),
        Some(fragment) => match fragment.split_once(':') {
            Some((r, d)) => (
                (!r.is_empty()).then(|| r.to_owned()),
                (!d.is_empty()).then(|| d.to_owned()),
            ),
            None => (Some(fragment.to_owned()), None),
        },
    };
    Ok(GitSource {
        url: url.to_owned(),
        reference,
        subdir,
    })
}

fn clone_repo(url: &str, dir: &Path, token: Option<&str>) -> Result<Repository> {
    let mut callbacks = RemoteCallbacks::new();
    let token = token.map(str::to_owned);
    let mut attempts = 0;
    callbacks.credentials(move |_url, user, allowed| {
        let user = user.unwrap_or("git");
        if allowed.contains(CredentialType::USERNAME) {
            return Cred::username(user);
        }
        // libgit2 asks again after a rejection: do not loop on bad credentials.
        attempts += 1;
        if attempts > 2 {
            return Err(git2::Error::from_str("authentication failed"));
        }
        if allowed.contains(CredentialType::SSH_KEY) {
            return Cred::ssh_key_from_agent(user);
        }
        match &token {
            Some(token) => Cred::userpass_plaintext("x-access-token", token),
            None => Err(git2::Error::from_str("authentication required")),
        }
    });
    let mut fetch = FetchOptions::new();
    fetch.remote_callbacks(callbacks);

    RepoBuilder::new()
        .fetch_options(fetch)
        .clone(url, dir)
        .with_context(|| format!("cannot clone {url}"))
}

/// A branch, tag or commit of the clone.
fn resolve<'r>(repo: &'r Repository, reference: &str) -> Result<Commit<'r>> {
    for spec in [
        reference.to_owned(),
        format!("origin/{reference}"),
        format!("refs/tags/{reference}"),
    ] {
        if let Ok(object) = repo.revparse_single(&spec) {
            if let Ok(commit) = object.peel_to_commit() {
                return Ok(commit);
            }
        }
    }
    bail!("git reference {reference:?} not found")
}

/// Clone `source` into `dir` and return the directory to copy: the working tree,
/// or its `subdir`. The `.git` directory is dropped unless `keep_git_dir`.
/// `checksum` is a (prefix of a) commit id the checkout must match.
pub fn fetch(
    source: &GitSource,
    dir: &Path,
    keep_git_dir: bool,
    token: Option<&str>,
    checksum: Option<&str>,
) -> Result<PathBuf> {
    let _ = fs::remove_dir_all(dir);

    {
        let repo = clone_repo(&source.url, dir, token)?;
        let commit = match &source.reference {
            Some(reference) => resolve(&repo, reference)?,
            None => repo.head()?.peel_to_commit()?,
        };

        if let Some(expected) = checksum {
            let id = commit.id().to_string();
            if !id.starts_with(&expected.to_ascii_lowercase()) {
                bail!("git checksum mismatch: expected {expected}, got {id}");
            }
        }
        if source.reference.is_some() {
            repo.checkout_tree(commit.as_object(), Some(CheckoutBuilder::new().force()))?;
            repo.set_head_detached(commit.id())?;
        }
    }

    match &source.subdir {
        Some(subdir) => {
            let root = dir.join(clean_rel(subdir)?);
            if !root.is_dir() {
                bail!(
                    "directory {subdir:?} not found in the repository {}",
                    source.url
                );
            }
            Ok(root)
        }
        None => {
            if !keep_git_dir {
                fs::remove_dir_all(dir.join(".git"))?;
            }
            Ok(dir.to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use git2::{Oid, Signature};

    use super::*;

    #[test]
    fn recognizes_git_contexts() {
        for git in [
            "https://h/r.git#main:sub",
            "git@h:o/r.git",
            "github.com/o/r",
        ] {
            assert!(crate::is_git_context(git), "{git}");
        }
        for directory in [".", "./repo.git", "/srv/app"] {
            assert!(!crate::is_git_context(directory), "{directory}");
        }
    }

    #[test]
    fn detects_and_parses_sources() {
        assert!(is_git_source("https://github.com/o/r.git"));
        assert!(is_git_source("https://github.com/o/r.git#v1:sub"));
        assert!(is_git_source("git://host/r"));
        assert!(is_git_source("git@github.com:o/r.git"));
        assert!(!is_git_source("https://example.com/archive.tar.gz"));

        assert_eq!(
            parse("https://h/r.git").unwrap(),
            GitSource {
                url: "https://h/r.git".into(),
                reference: None,
                subdir: None
            }
        );
        assert_eq!(
            parse("https://h/r.git#v1.2").unwrap(),
            GitSource {
                url: "https://h/r.git".into(),
                reference: Some("v1.2".into()),
                subdir: None
            }
        );
        assert_eq!(
            parse("https://h/r.git#main:docs/src").unwrap(),
            GitSource {
                url: "https://h/r.git".into(),
                reference: Some("main".into()),
                subdir: Some("docs/src".into()),
            }
        );
        assert_eq!(parse("https://h/r.git#:docs").unwrap().reference, None);

        let scp = parse("git@github.com:o/r.git#main").unwrap();
        assert_eq!(scp.url, "git@github.com:o/r.git");
        assert!(scp.is_ssh());
        assert!(parse("ssh://git@h/r.git").unwrap().is_ssh());
        assert!(!parse("https://h/r.git").unwrap().is_ssh());
        assert!(parse("ftp://h/r.git").is_err());
    }

    fn commit_file(
        repo: &Repository,
        dir: &Path,
        name: &str,
        content: &str,
        parents: &[&Commit<'_>],
    ) -> Oid {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();

        let mut index = repo.index().unwrap();
        index.add_path(Path::new(name)).unwrap();
        index.write().unwrap();
        let tree = repo.find_tree(index.write_tree().unwrap()).unwrap();
        let sig = Signature::now("test", "test@example.org").unwrap();
        repo.commit(Some("HEAD"), &sig, &sig, name, &tree, parents)
            .unwrap()
    }

    /// A local repository with two commits and a tag `v1` on the first one.
    fn make_repo(name: &str) -> (PathBuf, String, String) {
        let dir = std::env::temp_dir().join(format!("rbuild-git-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let repo = Repository::init(&dir).unwrap();
        let first = commit_file(&repo, &dir, "a.txt", "one", &[]);
        let first_commit = repo.find_commit(first).unwrap();
        repo.tag_lightweight("v1", first_commit.as_object(), false)
            .unwrap();
        let second = commit_file(&repo, &dir, "sub/b.txt", "two", &[&first_commit]);
        (dir, first.to_string(), second.to_string())
    }

    fn source(repo: &Path, reference: Option<&str>, subdir: Option<&str>) -> GitSource {
        GitSource {
            url: repo.to_string_lossy().into_owned(),
            reference: reference.map(String::from),
            subdir: subdir.map(String::from),
        }
    }

    #[test]
    fn checks_out_head_a_tag_or_a_commit() {
        let (repo, first, _second) = make_repo("refs");
        let clone = repo.with_extension("clone");

        let root = fetch(&source(&repo, None, None), &clone, false, None, None).unwrap();
        assert_eq!(fs::read_to_string(root.join("sub/b.txt")).unwrap(), "two");
        assert!(!root.join(".git").exists());

        let root = fetch(&source(&repo, Some("v1"), None), &clone, false, None, None).unwrap();
        assert_eq!(fs::read_to_string(root.join("a.txt")).unwrap(), "one");
        assert!(
            !root.join("sub/b.txt").exists(),
            "the tag points to the first commit"
        );

        let root = fetch(
            &source(&repo, Some(&first), None),
            &clone,
            false,
            None,
            None,
        )
        .unwrap();
        assert!(root.join("a.txt").is_file() && !root.join("sub/b.txt").exists());

        assert!(fetch(
            &source(&repo, Some("nope"), None),
            &clone,
            false,
            None,
            None
        )
        .is_err());
        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&clone);
    }

    #[test]
    fn subdirectory_git_dir_and_checksum() {
        let (repo, first, second) = make_repo("opts");
        let clone = repo.with_extension("clone");

        let root = fetch(&source(&repo, None, Some("sub")), &clone, false, None, None).unwrap();
        assert_eq!(root, clone.join("sub"));
        assert!(root.join("b.txt").is_file());
        assert!(fetch(
            &source(&repo, None, Some("missing")),
            &clone,
            false,
            None,
            None
        )
        .is_err());
        assert!(fetch(
            &source(&repo, None, Some("../x")),
            &clone,
            false,
            None,
            None
        )
        .is_err());

        let root = fetch(&source(&repo, None, None), &clone, true, None, None).unwrap();
        assert!(root.join(".git").is_dir());

        let ok = fetch(
            &source(&repo, None, None),
            &clone,
            false,
            None,
            Some(&second[..8]),
        );
        assert!(ok.is_ok());
        let bad = fetch(
            &source(&repo, None, None),
            &clone,
            false,
            None,
            Some(&first[..8]),
        );
        assert!(bad.unwrap_err().to_string().contains("checksum mismatch"));

        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&clone);
    }
}
