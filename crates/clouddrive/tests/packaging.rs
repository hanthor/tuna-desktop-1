//! What the packages ship of the service's unit (ADR 0020, sub-slice 3f): the
//! packaged unit starts no placeholders, and the example drop-in, which nothing
//! installs, turns them on.

use std::path::PathBuf;

fn share(name: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../share/systemd/user");
    std::fs::read_to_string(root.join(name)).unwrap()
}

/// The `Key=value` lines of the `[Service]` section, in order. Comments and
/// other sections are left out.
fn service_settings(unit: &str) -> Vec<(String, String)> {
    let mut in_service = false;
    let mut settings = Vec::new();
    for line in unit.lines().map(str::trim) {
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if line.starts_with('[') {
            in_service = line == "[Service]";
        } else if let (true, Some((key, value))) = (in_service, line.split_once('=')) {
            settings.push((key.to_owned(), value.to_owned()));
        }
    }
    settings
}

fn values<'a>(settings: &'a [(String, String)], key: &str) -> Vec<&'a str> {
    let named = settings.iter().filter(|(name, _)| name == key);
    named.map(|(_, value)| value.as_str()).collect()
}

#[test]
fn the_drop_in_turns_placeholders_on() {
    let text = share("tuna-clouddrive.service.d-example/placeholders.conf");
    let settings = service_settings(&text);
    // The empty one clears the packaged command, then the new one is the only
    // command.
    assert_eq!(
        values(&settings, "ExecStart"),
        ["", "/usr/bin/tuna-clouddrive --placeholders"]
    );
    for option in ["NoNewPrivileges", "LockPersonality", "RestrictRealtime"] {
        assert_eq!(values(&settings, option), ["no"], "{option}");
    }
    // It sets nothing else, so that it changes nothing else.
    assert_eq!(settings.len(), 5, "{settings:?}");
    // It says plainly what it costs, and how it is installed.
    let comments = text.lines().filter(|line| line.starts_with('#'));
    let comments = comments.collect::<Vec<_>>().join(" ");
    let comments = comments.split_whitespace().collect::<Vec<_>>().join(" ");
    for needed in [
        "lowers the hardening of a process that holds app passwords",
        "~/.config/systemd/user/tuna-clouddrive.service.d/placeholders.conf",
        "systemctl --user daemon-reload",
    ] {
        assert!(comments.contains(needed), "{needed}");
    }
    // Nothing starts or enables the service from it.
    assert!(!text.lines().any(|line| line.trim() == "[Install]"));
}

#[test]
fn the_packaged_unit_does_not_turn_placeholders_on() {
    let settings = service_settings(&share("tuna-clouddrive.service"));
    assert_eq!(values(&settings, "ExecStart"), ["/usr/bin/tuna-clouddrive"]);
    for option in ["NoNewPrivileges", "LockPersonality", "RestrictRealtime"] {
        assert_eq!(values(&settings, option), ["yes"], "{option}");
    }
}

/// The example drop-in is a file of the package that a person copies, so it
/// must reach every image. The Arch container images that bootc images are
/// built on set `NoExtract = usr/share/doc/*`, so pacman skips a file below
/// `/usr/share/doc` there, as the marlin-vm-integration run 52241253747 saw
/// (`V-CLOUDDRIVE-MOUNT`: the example drop-in "is missing" while the unit, in
/// `/usr/lib`, was installed). Every package ships it below
/// `/usr/share/tuna-desktop`, the same path as the VM gate reads.
#[test]
fn the_example_drop_in_is_not_shipped_where_pacman_skips_it() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let wanted = "usr/share/tuna-desktop/examples/tuna-clouddrive/placeholders.conf";
    for file in [
        "packaging/arch/PKGBUILD",
        "packaging/copr/tuna-desktop.spec",
        "scripts/tuna-release",
        "packaging/marlin/vm-lane/tuna-vm-app-integration",
    ] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let lines = text
            .lines()
            .filter(|line| line.contains("examples/tuna-clouddrive"))
            .collect::<Vec<_>>();
        assert!(!lines.is_empty(), "{file} names the example");
        for line in lines {
            assert!(!line.contains("share/doc"), "{file}: {line}");
        }
        if file.ends_with("tuna-vm-app-integration") {
            assert!(text.contains(wanted), "{file} reads {wanted}");
        }
    }
}
