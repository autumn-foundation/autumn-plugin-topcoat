//! The tasks of this repository. Each CI step runs one of them.

use crate::{SELF_CHECK, Step, Task};

use std::path::Path;

use smop::prelude::*;
use smop::serde_json::Value;

/// The route source of this plugin in an Autumn route dump.
const SOURCE: &str = "plugin:autumn-plugin-topcoat";

/// Runs an example host with `AUTUMN_DUMP_ROUTES=1` and checks its routes:
/// no omitted routers, `plugin_routes` plugin routes, each `ANY` and
/// public, and no unclassified route.
fn audit_host(root: &Path, example: &str, plugin_routes: usize) -> Result<()> {
    let out = sh::cargo()
        .args(["run", "--locked", "-q", "--example", example])
        .env("AUTUMN_DUMP_ROUTES", "1")
        .dir(root)
        .echo()
        .capture()?;
    ensure!(
        out.success(),
        "example {example} exited with code {}",
        out.code()
    );
    ensure!(
        !out.stderr().contains("[autumn:omitted-routes]"),
        "Autumn reports omitted routers for {example}"
    );
    let routes: Vec<Value> = smop::serde_json::from_str(out.stdout())
        .with_context(|| format!("the route dump of {example}"))?;
    let plugin: Vec<&Value> = routes.iter().filter(|r| r["source"] == SOURCE).collect();
    ensure!(
        plugin.len() == plugin_routes,
        "{example}: want {plugin_routes} plugin routes, got {}",
        plugin.len()
    );
    ensure!(
        plugin
            .iter()
            .all(|r| r["method"] == "ANY" && r["classification"] == "public"),
        "{example}: each plugin route must be ANY and public"
    );
    ensure!(
        routes.iter().all(|r| r["classification"] != "unclassified"),
        "{example}: a route is unclassified"
    );
    println!(
        "{example}: {} routes, {plugin_routes} from the plugin, audit-clean",
        routes.len()
    );
    Ok(())
}

/// Checks that the plugin routes of both example hosts are audit-clean.
fn route_audit(root: &Path) -> Result<()> {
    audit_host(root, "host", 2)?;
    audit_host(root, "prefix_host", 4)
}

/// The tasks, in the order of `cargo xtask list`.
pub const TASKS: &[Task] = &[
    Task {
        name: "fmt",
        about: "Check the format of each crate.",
        steps: &[Step::Cargo(&["fmt", "--all", "--", "--check"])],
    },
    Task {
        name: "clippy",
        about: "Lint each target with warnings denied.",
        steps: &[Step::Cargo(&[
            "clippy",
            "--locked",
            "--all-targets",
            "--all-features",
            "--",
            "-D",
            "warnings",
        ])],
    },
    Task {
        name: "self-check",
        about: "Lint and test the xtask crate: the task table and the CI guards.",
        steps: SELF_CHECK,
    },
    Task {
        name: "test",
        about: "Check that the library builds with only the Topcoat `router` feature, then run the tests and the README and API doc examples.",
        steps: &[
            Step::Cargo(&["check", "--locked", "--lib"]),
            Step::Cargo(&["test", "--locked", "--all-targets", "--all-features"]),
            Step::Cargo(&["test", "--locked", "--doc", "--all-features"]),
        ],
    },
    Task {
        name: "doc",
        about: "Build the API docs with warnings denied.",
        steps: &[Step::CmdEnv(
            "warnings",
            &[("RUSTDOCFLAGS", "-D")],
            &["cargo", "doc", "--locked", "--no-deps"],
        )],
    },
    Task {
        name: "latest-deps",
        about: "Update to the newest compatible releases (autumn-web, axum, topcoat), show them, then run the tests. Changes Cargo.lock: do not commit it.",
        steps: &[
            Step::Cargo(&["update"]),
            Step::Cargo(&["tree", "-i", "axum", "--depth", "0"]),
            Step::Cargo(&["tree", "-i", "autumn-web", "--depth", "0"]),
            Step::Cargo(&["tree", "-i", "topcoat", "--depth", "0"]),
            Step::Cargo(&["test", "--all-targets", "--all-features"]),
        ],
    },
    Task {
        name: "route-audit",
        about: "Dump the routes of the example hosts and check that the plugin routes are audit-clean.",
        steps: &[Step::Run("route-audit", route_audit)],
    },
    Task {
        name: "coverage",
        about: "Run the tests with coverage. Fail under 90% of the production lines (not `src/**/tests.rs`).",
        steps: &[Step::Cargo(&[
            "llvm-cov",
            "--locked",
            "--all-features",
            "--ignore-filename-regex",
            "/tests\\.rs$",
            "--fail-under-lines",
            "90",
        ])],
    },
];

/// The tasks of `cargo xtask ci`, in the order of the CI jobs.
pub const CI: &[&str] = &[
    "fmt",
    "clippy",
    "self-check",
    "test",
    "doc",
    "route-audit",
    "coverage",
];

/// The tasks that only run locally. CI does not run them.
pub const LOCAL: &[&str] = &[];
