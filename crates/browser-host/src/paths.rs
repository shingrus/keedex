//! Where the app listens.

use std::path::{Path, PathBuf};

use keedex_browser_proto::{SOCKET_DIR, SOCKET_FILE};

/// `dirs::config_dir()/Keedex/browser/keedex-browser.sock`.
pub fn socket_path() -> Option<PathBuf> {
    dirs::config_dir().map(|config| socket_in(&config))
}

fn socket_in(config: &Path) -> PathBuf {
    config.join("Keedex").join(SOCKET_DIR).join(SOCKET_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_socket_is_in_the_browser_folder_of_the_app_data_folder() {
        assert_eq!(
            socket_in(Path::new("/config")),
            Path::new("/config/Keedex/browser/keedex-browser.sock")
        );
    }
}
