//! Renders the project's icon (`site/favicon.svg`) into the PNG files of a macOS `.iconset`.
//!
//! `cargo run -p keedex-desktop --example render_icon -- site/favicon.svg out.iconset`
//!
//! macOS does not round or pad an app icon for you: the artwork sits on a transparent square
//! canvas at 824/1024 of its size (Apple's grid), centred, like the icons next to it in the Dock.
//! Every size is rendered from the SVG itself, not scaled down from the biggest one.
//! `crates/desktop/packaging/macos/make-icon.sh` runs this and then `iconutil`. It uses `resvg`,
//! which the window toolkit already pulls in, as a dev-dependency without any of its features.

use std::path::Path;
use std::process::ExitCode;

use resvg::tiny_skia::{Pixmap, Transform};
use resvg::usvg;

/// The sizes of an `.iconset`: (side in pixels, file name).
const FILES: [(u32, &str); 10] = [
    (16, "icon_16x16.png"),
    (32, "icon_16x16@2x.png"),
    (32, "icon_32x32.png"),
    (64, "icon_32x32@2x.png"),
    (128, "icon_128x128.png"),
    (256, "icon_128x128@2x.png"),
    (256, "icon_256x256.png"),
    (512, "icon_256x256@2x.png"),
    (512, "icon_512x512.png"),
    (1024, "icon_512x512@2x.png"),
];

/// The share of the canvas the artwork takes: Apple's template has 824 of 1024 pixels.
const ARTWORK: f32 = 824.0 / 1024.0;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [svg, out] = args.as_slice() else {
        eprintln!("usage: render_icon <icon.svg> <out.iconset>");
        return ExitCode::FAILURE;
    };
    match run(Path::new(svg), Path::new(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("render_icon: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(svg: &Path, out: &Path) -> Result<(), String> {
    let data = std::fs::read(svg).map_err(|e| format!("cannot read {}: {e}", svg.display()))?;
    let tree = usvg::Tree::from_data(&data, &usvg::Options::default())
        .map_err(|e| format!("cannot parse {}: {e}", svg.display()))?;
    std::fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    for (side, name) in FILES {
        let mut pixmap = Pixmap::new(side, side).ok_or("cannot allocate the image")?;
        let size = tree.size();
        let scale = side as f32 * ARTWORK / size.width().max(size.height());
        let offset = (side as f32 - size.width() * scale) / 2.0;
        let offset_y = (side as f32 - size.height() * scale) / 2.0;
        let transform = Transform::from_scale(scale, scale).post_translate(offset, offset_y);
        resvg::render(&tree, transform, &mut pixmap.as_mut());
        let path = out.join(name);
        pixmap
            .save_png(&path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}
