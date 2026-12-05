//! `tuna-ext-valent`: Valent's Quick Settings tile and device menu
//! (docs/extension-ports.md, `tuna_extension_ports::valent`).
//!
//! One thread: the default GLib main context delivers Valent's signals
//! (ObjectManager, device properties, action state such as battery) and
//! its bus name coming and going between SDK events; any of them marks
//! the state dirty, and a dirty state is re-read and sent only when the
//! tile changed, so battery, connection and new devices update live.

use std::cell::Cell;
use std::io;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, Instant};

use tuna_extension::protocol::{Event, Request};
use tuna_extension::sdk::Extension;
use tuna_extension_ports::valent::{self, Device};

const ID: &str = "org.tuna.extensions.Valent";
/// Re-check without signals too: an installation is not signalled.
const RECHECK: Duration = Duration::from_secs(10);

/// The XDG data dirs, plus the Flatpak export dirs (where Valent's
/// Flatpak puts its icon and desktop file).
fn data_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var("XDG_DATA_DIRS")
        .unwrap_or_else(|_| "/usr/local/share:/usr/share".into())
        .split(':')
        .filter(|d| d.starts_with('/'))
        .map(PathBuf::from)
        .collect();
    match std::env::var_os("XDG_DATA_HOME").filter(|d| !d.is_empty()) {
        Some(home) => dirs.push(PathBuf::from(home)),
        None => {
            if let Some(home) = std::env::var_os("HOME") {
                dirs.push(PathBuf::from(home).join(".local/share"));
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        dirs.push(PathBuf::from(home).join(".local/share/flatpak/exports/share"));
    }
    dirs.push(PathBuf::from("/var/lib/flatpak/exports/share"));
    dirs
}

fn icon(dirs: &[PathBuf]) -> &'static str {
    let file = format!("{}.svg", valent::ICON);
    let found = dirs
        .iter()
        .any(|d| d.join("icons/hicolor/symbolic/apps").join(&file).exists());
    if found {
        valent::ICON
    } else {
        valent::FALLBACK_ICON
    }
}

fn desktop_installed(dirs: &[PathBuf]) -> bool {
    dirs.iter()
        .any(|d| d.join("applications").join(valent::DESKTOP_FILE).exists())
}

fn main() -> io::Result<()> {
    let context = glib::MainContext::default();
    let _owner = context
        .acquire()
        .map_err(|e| io::Error::other(e.to_string()))?;
    let mut ext = Extension::connect(ID)?;
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .map_err(|e| io::Error::other(e.to_string()))?;
    let dirs = data_dirs();
    let icon = icon(&dirs);

    let dirty = Rc::new(Cell::new(true));
    let _signals = {
        let dirty = dirty.clone();
        bus.subscribe_to_signal(
            Some(valent::BUS_NAME),
            None,
            None,
            None,
            None,
            gio::DBusSignalFlags::NONE,
            move |_| dirty.set(true),
        )
    };
    let _owner_signals = {
        let dirty = dirty.clone();
        bus.subscribe_to_signal(
            Some("org.freedesktop.DBus"),
            Some("org.freedesktop.DBus"),
            Some("NameOwnerChanged"),
            Some("/org/freedesktop/DBus"),
            Some(valent::BUS_NAME),
            gio::DBusSignalFlags::NONE,
            move |_| dirty.set(true),
        )
    };

    let mut last: Option<Request> = None;
    let mut devices: Vec<Device> = Vec::new();
    let mut checked = Instant::now();
    loop {
        while context.pending() {
            context.iteration(false);
        }
        if dirty.replace(false) || checked.elapsed() >= RECHECK {
            checked = Instant::now();
            let next = if valent::installed(&bus, desktop_installed(&dirs)) {
                let active = valent::running(&bus);
                devices = if active {
                    valent::fetch_devices(&bus)
                } else {
                    Vec::new()
                };
                Some(valent::toggle(active, &devices, icon))
            } else {
                // Not installed: no tile until it is.
                devices.clear();
                None
            };
            if next != last {
                match &next {
                    Some(request) => ext.send(request)?,
                    None => ext.send(&Request::Remove {
                        key: valent::TOGGLE_KEY.into(),
                    })?,
                }
                last = next;
            }
        }
        let event = match ext.next_event_timeout(Duration::from_millis(250))? {
            None => return Ok(()),
            Some(None) => continue,
            Some(Some(event)) => event,
        };
        match event {
            Event::Activate { key, active } if key == valent::TOGGLE_KEY => {
                let result = if active {
                    valent::start(&bus)
                } else {
                    valent::app_action(&bus, "quit", None)
                };
                if let Err(e) = result {
                    eprintln!("tuna-ext-valent: {e}");
                }
                dirty.set(true);
            }
            Event::MenuItem { item, .. } => {
                // Valent opens its own windows: it runs with the
                // session's display, which an extension lacks.
                if let Some(command) = valent::command(&devices, &item) {
                    if let Err(e) = valent::run_with_fallback(&bus, &command) {
                        eprintln!("tuna-ext-valent: {item}: {e}");
                    }
                }
            }
            _ => {}
        }
    }
}
