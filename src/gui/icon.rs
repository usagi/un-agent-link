use super::native;
use std::sync::LazyLock;

const PNG: &[u8] = include_bytes!("../../assets/un-agent-link.png");
static RGBA: LazyLock<Vec<u8>> = LazyLock::new(|| decode(PNG));
fn decode(bytes: &[u8]) -> Vec<u8> {
    let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
        .read_info()
        .expect("application icon");
    let mut rgba = vec![0; 256 * 256 * 4];
    let info = reader.next_frame(&mut rgba).expect("application pixels");
    assert_eq!(
        (info.width, info.height, info.color_type, info.bit_depth),
        (256, 256, png::ColorType::Rgba, png::BitDepth::Eight)
    );
    rgba
}

pub(super) fn window() -> native::Result<winit::window::Icon> {
    Ok(winit::window::Icon::from_rgba(RGBA.clone(), 256, 256)?)
}

// The software canvas accepts opaque RGB only. Composite on the panel colour.
#[cfg(test)]
pub(super) static PANEL: LazyLock<Vec<u32>> = LazyLock::new(|| {
    RGBA.as_chunks::<4>()
        .0
        .iter()
        .map(|p| {
            let a = u32::from(p[3]);
            let mix = |i: usize, bg: u32| (u32::from(p[i]) * a + bg * (255 - a) + 127) / 255;
            (mix(0, 0x10) << 16) | (mix(1, 0x23) << 8) | mix(2, 0x38)
        })
        .collect()
});

#[cfg(target_os = "linux")]
pub(crate) fn export(dir: &str) -> anyhow::Result<()> {
    use std::fs;
    let exe = std::env::current_exe()?;
    let dest = std::path::absolute(dir)?;
    let icon = dest.join("un-agent-link.png");
    let path = |p: &std::path::Path| -> anyhow::Result<String> {
        let s = p
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("UTF-8 path required"))?;
        anyhow::ensure!(
            !s.chars().any(char::is_control) && !s.contains(['"', '\\', '`', '$', '%']),
            "unsupported launcher path"
        );
        Ok(s.to_owned())
    };
    let entry = format!(
        "[Desktop Entry]\nType=Application\nName=UN-AgentLink\nExec=\"{}\" --gui\nIcon={}\nTerminal=false\nCategories=Network;\nStartupWMClass=un-agent-link\n",
        path(&exe)?,
        path(&icon)?
    );
    fs::create_dir(&dest)?;
    fs::write(icon, PNG)?;
    fs::write(dest.join("un-agent-link.desktop"), entry)?;
    Ok(())
}

#[test]
fn icon_pixels() {
    let ico = include_bytes!("../../assets/un-agent-link.ico");
    let entry = &ico[6 + 5 * 16..];
    let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
    assert_eq!(decode(&ico[offset..]), *RGBA);
    assert_eq!(PANEL.len(), 256 * 256);
    assert_eq!(PANEL[0], 0x102338);
    assert_ne!(PANEL[128 * 256 + 128], 0x102338);
}
