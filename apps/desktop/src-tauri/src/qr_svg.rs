//! Crisp SVG QR code rendering using `qrcode`.

use qrcode::{Color, QrCode};
use std::fmt::Write;

/// Render `data` as a compact SVG with dark modules on a white quiet zone.
pub fn render_qr_svg(data: &str) -> Result<String, String> {
    let code = QrCode::new(data.as_bytes()).map_err(|e| format!("QR encoding failed: {e}"))?;
    let w = code.width();
    let colors = code.to_colors();
    let quiet = 3usize;
    let total = w + quiet * 2;

    let mut path_data = String::new();
    for y in 0..w {
        for x in 0..w {
            if colors[y * w + x] == Color::Dark {
                let _ = write!(path_data, "M{},{}h1v1h-1z", x + quiet, y + quiet);
            }
        }
    }

    Ok(format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {total} {total}\" shape-rendering=\"crispEdges\">\
         <rect width=\"{total}\" height=\"{total}\" fill=\"#FFFFFF\"/>\
         <path d=\"{path_data}\" fill=\"#18181B\"/>\
         </svg>"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_svg() {
        let svg = render_qr_svg("fileshare://code/4721-violet-otter-tango").unwrap();
        assert!(svg.starts_with("<svg"));
        assert!(svg.contains("</svg>"));
        assert!(svg.contains("#18181B"));
        assert!(svg.contains("#FFFFFF"));
    }
}
