//! Renders the project's icon (`site/favicon.svg`) into the PNG files of a macOS `.iconset`, into
//! a Windows `.ico` (a name that ends so), or into the icon of the iOS app (a name that ends in
//! `.png`).
//!
//! `cargo run -p keedex-desktop --example render_icon -- site/favicon.svg out.iconset`
//! `cargo run -p keedex-desktop --example render_icon -- site/favicon.svg crates/desktop/packaging/windows/Keedex.ico`
//! `cargo run -p keedex-desktop --example render_icon -- site/favicon.svg ios/Keedex/Assets.xcassets/AppIcon.appiconset/icon-1024.png`
//!
//! macOS does not round or pad an app icon for you: the artwork sits on a transparent square
//! canvas at 824/1024 of its size (Apple's grid), centred, like the icons next to it in the Dock.
//! Every size is rendered from the SVG itself, not scaled down from the biggest one.
//! On Windows the artwork fills the canvas, as the icons beside it on the taskbar do.
//! iOS rounds the corners itself and accepts no transparency: there the tile of the artwork (its
//! rounded, outlined rectangle) is replaced by a square of the same colour over the whole canvas,
//! the mark keeps its place and size on it, and the PNG has no alpha channel.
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

/// The sizes of an `.ico`: what Explorer and the taskbar use at 100 % to 250 %, and the big one.
const ICO_SIDES: [u32; 9] = [16, 20, 24, 32, 40, 48, 64, 128, 256];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [svg, out] = args.as_slice() else {
        eprintln!("usage: render_icon <icon.svg> <out.iconset | out.ico | out.png>");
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
    if out.extension().is_some_and(|e| e == "ico") {
        return std::fs::write(out, ico(&tree)?)
            .map_err(|e| format!("cannot write {}: {e}", out.display()));
    }
    if out.extension().is_some_and(|e| e == "png") {
        return std::fs::write(out, full_bleed(&data)?)
            .map_err(|e| format!("cannot write {}: {e}", out.display()));
    }
    std::fs::create_dir_all(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    for (side, name) in FILES {
        let pixmap = render(&tree, side, ARTWORK)?;
        let path = out.join(name);
        pixmap
            .save_png(&path)
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    }
    Ok(())
}

/// The artwork in the middle of a square of this side, at this share of it.
fn render(tree: &usvg::Tree, side: u32, share: f32) -> Result<Pixmap, String> {
    let mut pixmap = Pixmap::new(side, side).ok_or("cannot allocate the image")?;
    let size = tree.size();
    let scale = side as f32 * share / size.width().max(size.height());
    let offset = (side as f32 - size.width() * scale) / 2.0;
    let offset_y = (side as f32 - size.height() * scale) / 2.0;
    let transform = Transform::from_scale(scale, scale).post_translate(offset, offset_y);
    resvg::render(tree, transform, &mut pixmap.as_mut());
    Ok(pixmap)
}

/// The icon of the iOS app: 1024 pixels square, opaque to every edge, stored as RGB.
fn full_bleed(svg: &[u8]) -> Result<Vec<u8>, String> {
    let svg = std::str::from_utf8(svg).map_err(|e| e.to_string())?;
    let tree = usvg::Tree::from_data(square_tile(svg)?.as_bytes(), &usvg::Options::default())
        .map_err(|e| format!("cannot parse the squared icon: {e}"))?;
    let side = 1024;
    let pixmap = render(&tree, side, 1.0)?;
    if pixmap.pixels().iter().any(|pixel| pixel.alpha() != 255) {
        return Err("the iOS icon would not be opaque".into());
    }
    let rgb: Vec<u8> = pixmap
        .pixels()
        .iter()
        .flat_map(|pixel| [pixel.red(), pixel.green(), pixel.blue()])
        .collect();
    let mut out = Vec::new();
    let mut encoder = png::Encoder::new(&mut out, side, side);
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder
        .write_header()
        .and_then(|mut writer| writer.write_image_data(&rgb))
        .map_err(|e| e.to_string())?;
    Ok(out)
}

/// The SVG with its tile (the one `<rect>`) replaced by a plain square over the whole view box,
/// in the tile's colour.
fn square_tile(svg: &str) -> Result<String, String> {
    let missing = "the icon has no tile to square";
    let start = svg.find("<rect").ok_or(missing)?;
    let end = start + svg[start..].find("/>").ok_or(missing)? + 2;
    let fill = svg[start..end]
        .split_once("fill=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .ok_or(missing)?
        .0;
    Ok(format!(
        "{}<rect width=\"100%\" height=\"100%\" fill=\"{fill}\"/>{}",
        &svg[..start],
        &svg[end..]
    ))
}

/// An `.ico`: a directory of the images and then the images, the biggest as PNG and the others as
/// bitmaps with alpha, as Windows' own icons are.
fn ico(tree: &usvg::Tree) -> Result<Vec<u8>, String> {
    let mut directory = Vec::new();
    let mut images = Vec::new();
    for word in [0, 1, ICO_SIDES.len() as u16] {
        directory.extend(word.to_le_bytes());
    }
    let first = directory.len() + 16 * ICO_SIDES.len();
    for side in ICO_SIDES {
        let pixmap = render(tree, side, 1.0)?;
        let image = if side == 256 {
            pixmap.encode_png().map_err(|e| e.to_string())?
        } else {
            bitmap(&pixmap)
        };
        // (A side of 256 is written as 0.)
        directory.extend([side as u8, side as u8, 0, 0, 1, 0, 32, 0]);
        directory.extend((image.len() as u32).to_le_bytes());
        directory.extend(((first + images.len()) as u32).to_le_bytes());
        images.extend(image);
    }
    directory.extend(images);
    Ok(directory)
}

/// A `BITMAPINFOHEADER`, the pixels from the bottom row up (blue, green, red, alpha), and the
/// one-bit mask, which is empty: the alpha says what is transparent.
fn bitmap(pixmap: &Pixmap) -> Vec<u8> {
    let side = pixmap.width();
    let mask = side.div_ceil(32) * 4 * side;
    let mut out = Vec::new();
    // The height counts the pixels and the mask.
    for value in [
        40,
        side,
        2 * side,
        1 | 32 << 16,
        0,
        side * side * 4 + mask,
        0,
        0,
        0,
        0,
    ] {
        out.extend(value.to_le_bytes());
    }
    for row in pixmap.pixels().chunks(side as usize).rev() {
        for pixel in row {
            let c = pixel.demultiply();
            out.extend([c.blue(), c.green(), c.red(), c.alpha()]);
        }
    }
    out.resize(out.len() + mask as usize, 0);
    out
}
