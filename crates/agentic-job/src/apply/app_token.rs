//! `agentic-job app-token-scope`: what each role bound to an App
//! (`client_id` in the caller's role bindings) may do with the
//! installation token apply mints for it, from the checked outputs, for
//! the trusted mint steps (docs/workflow.md#app-installation-tokens).
//! Every mint names its repositories and permissions to avoid granting
//! the whole installation when a scope is omitted.

pub mod mint;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

use super::github::is_repo;
use super::roles::{self, Credential, Role};
use crate::exit::Exit;

/// Permissions in workflow spelling (hyphens rather than underscores).
pub const PERMISSIONS: &[&str] = &["contents", "issues", "metadata", "pull-requests"];

/// Every token can read its repositories' metadata, as GitHub grants an
/// installation with any repository permission.
const METADATA: (&str, &str) = ("metadata", "read");

/// Outputs that write nothing.
const NO_WRITES: &[&str] = &["noop", "missing_data", "missing_tool"];

/// The most repositories a scope can name, all of them the job's own.
const MAX_LISTED: u64 = 100;

/// Which of the job's repositories an output writes to.
#[derive(Clone, Copy)]
enum Place {
    /// The run's item (`ITEM_REPO`).
    Item,
    /// The output repository (`OUTPUT_REPO`), where new issues go too.
    Output,
    /// The output repository and, for a stacked run, the base's
    /// (`STACK_REPO`), where a pull request is opened.
    Pull,
    /// The repository the run worked on (`REPO`), where labels and
    /// closing go.
    Action,
}

/// Permissions by name, each `read` or `write`.
type Needs = &'static [(&'static str, &'static str)];

/// What each native handler's role needs, from gh-aw's
/// `PermissionBuilder`s at apply.yml's pin with their default settings.
/// Apply does not fall back to an issue from a pull request, and pushes
/// with the fork-push role, so publication reads contents but cannot
/// write them. For a branch push, publication only marks the pull request
/// ready or a draft (`push finish`).
const TABLE: &[(&str, Role, Place, Needs)] = &[
    (
        "add_comment",
        Role::Review,
        Place::Item,
        &[("issues", "write"), ("pull-requests", "write")],
    ),
    (
        "create_pull_request_review_comment",
        Role::Review,
        Place::Item,
        &[("pull-requests", "write")],
    ),
    (
        "create_pull_request",
        Role::Publication,
        Place::Pull,
        &[("contents", "read"), ("pull-requests", "write")],
    ),
    (
        "push_to_pull_request_branch",
        Role::Publication,
        Place::Output,
        &[("pull-requests", "write")],
    ),
    (
        "create_issue",
        Role::Publication,
        Place::Output,
        &[("issues", "write")],
    ),
    (
        "add_labels",
        Role::Publication,
        Place::Action,
        &[("issues", "write"), ("pull-requests", "write")],
    ),
    (
        "remove_labels",
        Role::Publication,
        Place::Action,
        &[("issues", "write"), ("pull-requests", "write")],
    ),
    (
        "close_issue",
        Role::Publication,
        Place::Action,
        &[("issues", "write")],
    ),
    (
        "close_pull_request",
        Role::Publication,
        Place::Action,
        &[("pull-requests", "write")],
    ),
];

/// The job's repositories, each `OWNER/NAME`, as apply.yml names them.
#[derive(Debug, clap::Args)]
pub struct Places {
    /// The run's item's repository (`ITEM_REPO`)
    #[arg(long, value_name = "REPO")]
    pub item_repo: Option<String>,
    /// The repository the run worked on (`REPO`)
    #[arg(long, value_name = "REPO")]
    pub repo: Option<String>,
    /// A stacked run's base repository (`STACK_REPO`), empty for none
    #[arg(long, value_name = "REPO", default_value = "")]
    pub stack_repo: String,
}

#[derive(Debug, clap::Args)]
pub struct Args {
    /// Apply's checked request file
    #[arg(long)]
    pub outputs: PathBuf,
    /// The repository apply opens pull requests in (`OUTPUT_REPO`)
    #[arg(long, value_name = "REPO")]
    pub output_repo: String,
    #[command(flatten)]
    pub places: Places,
}

/// One role's installation token, as the mint step asks for it.
#[derive(Debug, PartialEq, Eq)]
pub struct Scope {
    pub client_id: String,
    pub owner: String,
    /// Names, without the owner, in order.
    pub repositories: BTreeSet<String>,
    pub permissions: BTreeMap<&'static str, &'static str>,
}

pub fn run(args: &Args) -> Result<Exit> {
    print!("{}", outputs(&apply_scopes(args)?));
    Ok(Exit::Success)
}

fn apply_scopes(args: &Args) -> Result<BTreeMap<Role, Scope>> {
    let credentials = roles::read(&|key| std::env::var(key).ok())?
        .context("App token scope needs the caller's role bindings")?;
    let items = read_items(&args.outputs)?;
    scopes(&credentials, &items, &args.output_repo, &args.places)
}

pub fn status_scope(credentials: &BTreeMap<Role, Credential>, repo: &str) -> Result<Option<Scope>> {
    credentials[&Role::Status]
        .identity
        .client_id
        .as_deref()
        .map(|client_id| {
            // The issue-comment API accepts Issues: write for both issue and PR comments.
            scope(
                Role::Status,
                client_id,
                &[repo],
                BTreeMap::from([METADATA, ("issues", "write")]),
            )
        })
        .transpose()
}

/// Per-handler permissions before adding the implicit installation metadata grant.
pub fn handler_permissions() -> impl Iterator<Item = (&'static str, Needs)> {
    TABLE
        .iter()
        .map(|(handler, _, _, needs)| (*handler, *needs))
}

/// The output types of the checked request file at PATH.
pub fn read_items(path: &std::path::Path) -> Result<Vec<String>> {
    let bytes = crate::files::read_regular(path, 4 << 20)?;
    let outputs: Value = serde_json::from_slice(&bytes)?;
    outputs["items"]
        .as_array()
        .context("checked outputs have no items")?
        .iter()
        .map(|item| {
            item["type"]
                .as_str()
                .map(str::to_owned)
                .context("output has no type")
        })
        .collect()
}

/// The scope of each role CREDENTIALS bind to an App, for a run that
/// handed back outputs of the types ITEMS. An output with no entry in
/// [`TABLE`] refuses, as its handler's needs are not known.
pub fn scopes(
    credentials: &BTreeMap<Role, Credential>,
    items: &[String],
    output_repo: &str,
    places: &Places,
) -> Result<BTreeMap<Role, Scope>> {
    let minted: Vec<(Role, &str)> = credentials
        .iter()
        .filter(|(role, _)| matches!(role, Role::Review | Role::Publication))
        .filter_map(|(role, c)| Some((*role, c.identity.client_id.as_deref()?)))
        .collect();
    if minted.is_empty() {
        return Ok(BTreeMap::new());
    }
    let item_repo = places
        .item_repo
        .as_deref()
        .context("an App role needs --item-repo")?;
    let action_repo = places.repo.as_deref().context("an App role needs --repo")?;
    let mut scopes = BTreeMap::new();
    for (role, client_id) in minted {
        // What every token is for: checking its identity, and for review
        // the item it comments on.
        let mut listed = vec![match role {
            Role::Review => item_repo,
            _ => output_repo,
        }];
        let mut permissions = BTreeMap::from([METADATA]);
        for item in items
            .iter()
            .filter(|item| !NO_WRITES.contains(&item.as_str()))
        {
            let entries: Vec<_> = TABLE.iter().filter(|entry| entry.0 == item).collect();
            ensure!(
                !entries.is_empty(),
                "{item} has no App token permissions in apply's table: bind user tokens to run it"
            );
            for (_, _, place, needs) in entries.into_iter().filter(|entry| entry.1 == role) {
                match place {
                    Place::Item => listed.push(item_repo),
                    Place::Output => listed.push(output_repo),
                    Place::Pull => {
                        listed.push(output_repo);
                        if !places.stack_repo.is_empty() {
                            listed.push(&places.stack_repo);
                        }
                    }
                    Place::Action => listed.push(action_repo),
                }
                for (name, level) in *needs {
                    let held = permissions.entry(*name).or_insert(*level);
                    if *level == "write" {
                        *held = "write";
                    }
                }
            }
        }
        scopes.insert(role, scope(role, client_id, &listed, permissions)?);
    }
    Ok(scopes)
}

fn scope(
    role: Role,
    client_id: &str,
    listed: &[&str],
    permissions: BTreeMap<&'static str, &'static str>,
) -> Result<Scope> {
    let mut owner: Option<&str> = None;
    let mut repositories = BTreeSet::new();
    for repo in listed {
        ensure!(is_repo(repo), "{repo:?} is not OWNER/NAME");
        let (this, name) = repo.split_once('/').context("OWNER/NAME")?;
        match owner {
            Some(owner) if !owner.eq_ignore_ascii_case(this) => bail!(
                "role {role:?}'s App token would cover repositories of {owner} and {this}; an installation token covers one owner's"
            ),
            _ => owner = Some(this),
        }
        repositories.insert(name.to_ascii_lowercase());
    }
    debug_assert!(permissions.keys().all(|name| PERMISSIONS.contains(name)));
    Ok(Scope {
        client_id: client_id.to_owned(),
        owner: owner
            .context("an App token names its repositories")?
            .to_owned(),
        repositories,
        permissions,
    })
}

/// SCOPES as step outputs: `ROLE-client-id`, `ROLE-owner`,
/// `ROLE-repositories` (comma-separated names) and
/// `ROLE-permission-NAME` for each permission asked for.
pub fn outputs(scopes: &BTreeMap<Role, Scope>) -> String {
    let mut text = String::new();
    for (role, scope) in scopes {
        let prefix = prefix(*role);
        let repositories: Vec<&str> = scope.repositories.iter().map(String::as_str).collect();
        text += &format!("{prefix}-client-id={}\n", scope.client_id);
        text += &format!("{prefix}-owner={}\n", scope.owner);
        text += &format!("{prefix}-repositories={}\n", repositories.join(","));
        for (name, level) in &scope.permissions {
            text += &format!("{prefix}-permission-{name}={level}\n");
        }
    }
    text
}

/// ROLE's step output prefix, as apply.yml's mint step IDs name it.
pub fn prefix(role: Role) -> &'static str {
    match role {
        Role::Status => "status",
        Role::Review => "review",
        Role::ForkPush => "fork-push",
        Role::Publication => "publication",
    }
}

/// Holds ROLE's minted token, which GET reads the API with, to exactly
/// the repositories of SCOPE: a mint without its `repositories` would
/// cover every repository the App is installed on.
pub fn check_repositories(
    role: Role,
    scope: &Scope,
    get: &dyn Fn(&str) -> Result<Value>,
) -> Result<()> {
    let answer = get(&format!("/installation/repositories?per_page={MAX_LISTED}"))
        .with_context(|| format!("listing {}'s repositories", role.token_env()))?;
    let count = answer["total_count"]
        .as_u64()
        .context("the installation's repositories have no total_count")?;
    let listed: BTreeSet<String> = answer["repositories"]
        .as_array()
        .context("the installation's repositories are not a list")?
        .iter()
        .map(|repo| {
            repo["full_name"]
                .as_str()
                .map(str::to_ascii_lowercase)
                .context("a repository has no full_name")
        })
        .collect::<Result<_>>()?;
    let owner = scope.owner.to_ascii_lowercase();
    let expected: BTreeSet<String> = scope
        .repositories
        .iter()
        .map(|name| format!("{owner}/{name}"))
        .collect();
    ensure!(
        count <= MAX_LISTED
            && usize::try_from(count).ok() == Some(listed.len())
            && listed == expected,
        "{}'s App token covers {count} repositories, not just {}",
        role.token_env(),
        expected.into_iter().collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use roles::Identity;
    use serde_json::json;

    const CLIENT: &str = "Iv23liExample0";

    /// Every role bound to a user token but those in APPS, bound to an
    /// App with a client ID.
    fn credentials(apps: &[Role]) -> BTreeMap<Role, Credential> {
        Role::ALL
            .into_iter()
            .map(|role| {
                let app = apps.contains(&role);
                let identity = Identity {
                    actor_id: 7,
                    app_id: app.then_some(42),
                    client_id: app.then(|| CLIENT.to_owned()),
                };
                (
                    role,
                    Credential {
                        identity,
                        token: String::new(),
                    },
                )
            })
            .collect()
    }

    fn places(stack: &str) -> Places {
        Places {
            item_repo: Some("example-org/tracker".into()),
            repo: Some("example-org/example".into()),
            stack_repo: stack.into(),
        }
    }

    #[test]
    fn each_app_role_gets_the_repositories_and_permissions_its_outputs_need() {
        const BOTH: &[Role] = &[Role::Review, Role::Publication];
        type Case = (
            &'static str,
            &'static [Role],
            &'static [&'static str],
            &'static str,
            &'static str,
        );
        let cases: [Case; 6] = [
            ("user tokens alone", &[], &["create_pull_request"], "", ""),
            (
                "a comment",
                BOTH,
                &["add_comment", "noop"],
                "",
                "review-client-id=Iv23liExample0\nreview-owner=example-org\nreview-repositories=tracker\n\
                 review-permission-issues=write\nreview-permission-metadata=read\nreview-permission-pull-requests=write\n\
                 publication-client-id=Iv23liExample0\npublication-owner=example-org\npublication-repositories=output\n\
                 publication-permission-metadata=read\n",
            ),
            (
                "a pull request, stacked",
                &[Role::Publication],
                &["create_pull_request", "add_comment"],
                "example-org/base",
                "publication-client-id=Iv23liExample0\npublication-owner=example-org\npublication-repositories=base,output\n\
                 publication-permission-contents=read\npublication-permission-metadata=read\n\
                 publication-permission-pull-requests=write\n",
            ),
            (
                "issue actions and a push",
                &[Role::Publication],
                &[
                    "create_issue",
                    "close_pull_request",
                    "push_to_pull_request_branch",
                ],
                // Only a new pull request goes to a stack's base.
                "example-org/base",
                "publication-client-id=Iv23liExample0\npublication-owner=example-org\npublication-repositories=example,output\n\
                 publication-permission-issues=write\npublication-permission-metadata=read\n\
                 publication-permission-pull-requests=write\n",
            ),
            (
                "a gist, which needs a user",
                &[Role::Review],
                &["document"],
                "",
                "document has no App token permissions in apply's table",
            ),
            (
                "two owners",
                &[Role::Publication],
                &["create_pull_request"],
                "another-org/base",
                "would cover repositories of example-org and another-org",
            ),
        ];
        for (what, apps, items, stack, expected) in cases {
            let items: Vec<String> = items.iter().map(|item| (*item).to_owned()).collect();
            let result = scopes(
                &credentials(apps),
                &items,
                "example-org/Output",
                &places(stack),
            );
            match result {
                Ok(scopes) => assert_eq!(outputs(&scopes), expected, "{what}"),
                Err(err) => assert!(format!("{err:#}").contains(expected), "{what}: {err:#}"),
            }
        }
    }

    /// Every permission the table asks for is one the mint steps pass.
    #[test]
    fn the_table_names_only_the_mint_steps_permissions() {
        for (output, role, _, needs) in TABLE {
            assert!(matches!(role, Role::Review | Role::Publication), "{output}");
            for (name, level) in *needs {
                assert!(PERMISSIONS.contains(name), "{output}: {name}");
                assert!(["read", "write"].contains(level), "{output}: {level}");
            }
        }
    }

    /// GET /installation/repositories as GitHub answers it for a token
    /// minted for the listed repositories, and as it would without them.
    #[test]
    fn a_token_covers_exactly_its_repositories() {
        let scope = Scope {
            client_id: CLIENT.into(),
            owner: "Example-Org".into(),
            repositories: ["example".to_owned(), "output".to_owned()].into(),
            permissions: BTreeMap::from([METADATA]),
        };
        let repo = |full_name: &str| json!({"id": 1, "name": full_name.split('/').nth(1), "full_name": full_name, "private": false});
        for (what, answer, accepted) in [
            (
                "the listed",
                json!({"total_count": 2, "repository_selection": "selected",
                    "repositories": [repo("example-org/example"), repo("example-org/output")]}),
                true,
            ),
            (
                "the whole installation",
                json!({"total_count": 3, "repository_selection": "all",
                    "repositories": [repo("example-org/example"), repo("example-org/output"), repo("example-org/other")]}),
                false,
            ),
            (
                "more than a page",
                json!({"total_count": 102, "repository_selection": "all",
                    "repositories": [repo("example-org/example"), repo("example-org/output")]}),
                false,
            ),
            (
                "another",
                json!({"total_count": 2, "repository_selection": "selected",
                    "repositories": [repo("example-org/example"), repo("example-org/other")]}),
                false,
            ),
            ("no list", json!({"message": "Bad credentials"}), false),
        ] {
            let asked = std::cell::RefCell::new(Vec::new());
            let result = check_repositories(Role::Publication, &scope, &|path| {
                asked.borrow_mut().push(path.to_owned());
                Ok(answer.clone())
            });
            assert_eq!(result.is_ok(), accepted, "{what}: {result:?}");
            assert_eq!(*asked.borrow(), ["/installation/repositories?per_page=100"]);
        }
    }
}
