//! Native desktop host powered by `unuit_ui::dialog::DialogHost` + `Workspace` + `winit` + `softbuffer`.
use super::{
    ACT_APPROVE, ACT_COPY_ADDR, ACT_COPY_LOG, ACT_COPY_SNIPPET, ACT_CREATE, ACT_INVITE, ACT_JOIN,
    ACT_MCP_APPLY, ACT_MCP_REMOVE, ACT_REFRESH_SETTINGS, ACT_RENEW_CERTS, ACT_SCAN, ACT_SERVICE,
    ACT_UNRESOLVED, ACT_WAIT, APPS, CTX_COPY_ADDR, CTX_COPY_LOG, CTX_COPY_PATH, INP_CODE,
    INP_FOLDER, INP_LOG_FILTER, INP_MCP_FILE, INP_NODE, INP_SESSION_FILTER, Id, Job, Model,
    OPT_LANG_JA, RAD_LANG, RAD_THEME, ReplyMsg, ReplyPayload, TAB_LOG, TBL_APPS, TBL_LOGS,
    TBL_SESSIONS, TOOL_HEALTH, TOOL_INTAKE, TOOL_REFRESH, TOOL_RESET_SPLIT, Tab, ThemePref,
    default_mcp_path, icon, instance, panel, set_field_text, state,
};
use crate::{cluster, i18n::Lang};
use softbuffer::Context;
use std::{
    path::PathBuf,
    rc::Rc,
    sync::{Arc, mpsc},
};
use unuit::{Bounds, area, layout::LayoutError};
use unuit_ui::{
    Clipboard, Form, Mode, Outcome, Placed, Severity, SystemClipboard,
    dialog::DialogHost,
    software::{Canvas, Fonts, Run},
    standard::{PaintError, Surface},
};
use winit::{
    application::ApplicationHandler,
    dpi::{LogicalSize, PhysicalPosition},
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy},
    window::{Window, WindowId},
};

const MARGIN: f32 = 14.;
const FOOTER_H: f32 = 34.;
const FOOTER_GAP: f32 = 10.;
const INITIAL_W: f64 = 1040.;
const INITIAL_H: f64 = 680.;
pub(super) const MIN_W: f64 = 620.;
pub(super) const MIN_H: f64 = 540.;

#[derive(Debug)]
pub(super) enum HostEvent {
    Reply,
    Raise(Option<String>),
}

#[derive(Clone)]
pub(super) struct ReplySender {
    tx: mpsc::Sender<ReplyMsg>,
    wake: EventLoopProxy<HostEvent>,
}

impl ReplySender {
    pub(super) fn post(&self, msg: ReplyMsg) -> bool {
        self.tx.send(msg).is_ok() && self.wake.send_event(HostEvent::Reply).is_ok()
    }
}

struct Output {
    window: Rc<Window>,
    surface: softbuffer::Surface<Rc<Window>, Rc<Window>>,
}

struct App {
    model: Model,
    root: Form<Id>,
    host: DialogHost<Id, Arc<Run>>,
    profile_dir: PathBuf,
    saved_geom: Option<instance::WindowGeometry>,
    last_geom: Option<instance::WindowGeometry>,
    _instance: Option<instance::InstanceGuard>,
    fonts: Fonts,
    clip: SystemClipboard,
    tx: mpsc::Sender<ReplyMsg>,
    rx: mpsc::Receiver<ReplyMsg>,
    wake: EventLoopProxy<HostEvent>,
    output: Option<Output>,
    dirty: bool,
    error: Option<Box<dyn std::error::Error>>,
}

fn build_initial(model: &mut Model) -> (Form<Id>, DialogHost<Id, Arc<Run>>) {
    let mut host = DialogHost::default();
    host.router.style = model.palette().panel_style();
    if model.tab == Tab::Setup {
        let root = model.build_setup_form();
        return (root, host);
    }
    let desired = model.tab;
    let (mut root, ws) = model.build_workspace();
    host.install(ws);
    if desired != Tab::Mesh
        && let Some(id) = desired.workspace_id()
    {
        host.select_tab(&mut root, id);
    }
    model.tab = desired;
    model.sync_active_tab(&mut root);
    if let Some(ws) = host.workspace_mut() {
        model.sync_toolbar(ws);
    }
    (root, host)
}

impl App {
    fn sender(&self) -> ReplySender {
        ReplySender {
            tx: self.tx.clone(),
            wake: self.wake.clone(),
        }
    }

    fn apply_palette(&mut self) {
        self.host.router.style = self.model.palette().panel_style();
        self.host.router.invalidate();
    }

    fn rebuild_workspace_preserving_tab(&mut self) {
        let focused = self.output.as_ref().is_some_and(|o| o.window.has_focus());
        let (mut root, mut ws) = self.model.build_workspace();
        let desired = self.model.tab;
        if desired != Tab::Mesh
            && let Some(id) = desired.workspace_id()
        {
            let mut fresh = DialogHost::default();
            fresh.router.style = self.model.palette().panel_style();
            fresh.install(ws);
            fresh.select_tab(&mut root, id);
            root.set_active(focused);
            self.model.sync_active_tab(&mut root);
            if let Some(w) = fresh.workspace_mut() {
                self.model.sync_toolbar(w);
            }
            self.root = root;
            self.host = fresh;
            return;
        }
        self.model.sync_toolbar(&mut ws);
        root.set_active(focused);
        self.model.sync_active_tab(&mut root);
        self.host = DialogHost::default();
        self.host.router.style = self.model.palette().panel_style();
        self.host.install(ws);
        self.root = root;
    }

    fn request_redraw(&mut self) {
        self.dirty = true;
        if let Some(out) = &self.output
            && out.window.is_minimized() != Some(true)
        {
            out.window.request_redraw();
        }
    }

    fn open(&mut self, events: &ActiveEventLoop) -> super::GuiResult<()> {
        let (init_w, init_h) = self
            .saved_geom
            .as_ref()
            .map_or((INITIAL_W, INITIAL_H), |g| (g.width, g.height));
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut attr = Window::default_attributes()
            .with_title("U.N. AgentLink")
            .with_window_icon(Some(icon::window()?))
            .with_inner_size(LogicalSize::new(init_w, init_h))
            .with_min_inner_size(LogicalSize::new(MIN_W, MIN_H));
        if let Some(geom) = &self.saved_geom
            && let (Some(x), Some(y)) = (geom.x, geom.y)
        {
            attr = attr.with_position(PhysicalPosition::new(x, y));
        }
        #[cfg(target_os = "linux")]
        {
            use winit::platform::x11::WindowAttributesExtX11;
            attr = attr.with_name("un-agent-link", "un-agent-link");
        }
        let window = Rc::new(events.create_window(attr)?);
        let context = Context::new(window.clone())?;
        let surface = softbuffer::Surface::new(&context, window.clone())?;
        self.root.set_active(window.has_focus());
        self.apply_palette();
        self.dirty = true;
        window.request_redraw();
        self.output = Some(Output { window, surface });
        self._instance = instance::start_listener(&self.profile_dir, self.wake.clone());
        let sender = self.sender();
        super::trigger_service_path_sync(&self.model, &sender);
        super::ensure_monitor_loop(&mut self.model, &sender);
        Ok(())
    }

    fn record_window_geometry(&mut self) {
        let Some(out) = &self.output else {
            return;
        };
        if out.window.is_minimized() == Some(true) {
            return;
        }
        let logical = out
            .window
            .inner_size()
            .to_logical::<f64>(out.window.scale_factor());
        let (x, y) = out
            .window
            .outer_position()
            .ok()
            .map_or((None, None), |p| (Some(p.x), Some(p.y)));
        self.last_geom = Some(instance::WindowGeometry {
            x,
            y,
            width: logical.width,
            height: logical.height,
            tab: Some(self.model.tab.key().to_owned()),
        });
    }

    fn persist_geometry(&self) {
        let mut geom = self
            .last_geom
            .clone()
            .or_else(|| self.saved_geom.clone())
            .unwrap_or(instance::WindowGeometry {
                x: None,
                y: None,
                width: INITIAL_W,
                height: INITIAL_H,
                tab: None,
            });
        geom.tab = Some(self.model.tab.key().to_owned());
        instance::save_geometry(&self.profile_dir, &geom);
    }

    fn topology_bounds(
        host: &DialogHost<Id, Arc<Run>>,
        tab: Tab,
        workspace_area: Bounds,
    ) -> Option<Bounds> {
        if host.workspace().is_none() || tab != Tab::Mesh {
            return None;
        }
        let btn = host.router.placements().iter().find_map(|p| match p {
            Placed::Widget { target, bounds, .. } if target.id == ACT_COPY_ADDR => Some(*bounds),
            _ => None,
        })?;
        let top = btn.bottom() + 12.;
        let bottom = workspace_area.bottom() - 2.;
        let h = bottom - top;
        if btn.w >= 180. && h >= 135. {
            Some(area(btn.x, top, btn.w, h))
        } else {
            None
        }
    }

    fn draw_footer(model: &Model, b: Bounds, c: &mut Canvas<'_>) -> super::GuiResult<()> {
        let pal = model.palette();
        if let Some((sev, msg)) = model.footer_notice() {
            let (symbol, accent, fill) = match sev {
                Severity::Error => ("!", pal.err, pal.alert_bg),
                Severity::Warning => ("△", pal.warn, pal.alert_bg),
                Severity::Success => ("✓", pal.ok, pal.card),
                Severity::Info => ("i", pal.muted, pal.card),
            };
            c.rect(b, 6., fill, 0.);
            c.rect(b, 6., accent, 1.);
            let sym_run = c
                .prepare(symbol, 13., 20., Mode::End(20.))
                .map_err(|e| format!("{e:?}"))?;
            c.text(area(b.x + 12., b.y + 7., 20., 20.), &sym_run, accent, 0.);
            let text_w = (b.w - 46.).max(24.);
            let text_run = c
                .prepare(&msg, 12., 20., Mode::End(text_w))
                .map_err(|e| format!("{e:?}"))?;
            c.text(
                area(b.x + 34., b.y + 7., text_w, 20.),
                &text_run,
                pal.text,
                0.,
            );
        } else {
            c.rect(b, 6., pal.card, 0.);
            c.rect(b, 6., pal.border, 1.);
            let line = format!("U.N. AgentLink · {}", model.health_label());
            let text_w = (b.w - 24.).max(24.);
            let run = c
                .prepare(&line, 11., 18., Mode::End(text_w))
                .map_err(|e| format!("{e:?}"))?;
            c.text(area(b.x + 12., b.y + 8., text_w, 18.), &run, pal.muted, 0.);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn render_to_buffer(
        model: &Model,
        root: &mut Form<Id>,
        host: &mut DialogHost<Id, Arc<Run>>,
        fonts: &mut Fonts,
        buf: &mut [u32],
        width: usize,
        height: usize,
        scale: f32,
    ) -> super::GuiResult<()> {
        let logical_w = width as f32 / scale;
        let logical_h = height as f32 / scale;
        let workspace_area = area(
            MARGIN,
            MARGIN,
            (logical_w - MARGIN * 2.).max(56.),
            (logical_h - MARGIN * 2. - FOOTER_H - FOOTER_GAP).max(120.),
        );
        let footer_area = area(
            MARGIN,
            workspace_area.bottom() + FOOTER_GAP,
            workspace_area.w,
            FOOTER_H,
        );
        let bar_est = if host.workspace().is_some() { 100. } else { 0. };
        let _ = root.scrollable((workspace_area.h - bar_est).max(160.));

        let pal = model.palette();
        buf.fill(pal.bg);
        let needs_retry = {
            let mut canvas =
                Canvas::new(buf, width, scale, fonts).map_err(|e| format!("Canvas: {e:?}"))?;
            match host.paint(root, workspace_area, &mut canvas) {
                Ok(_) => false,
                Err(PaintError::Layout(LayoutError::TooSmall { .. })) => true,
                Err(e) => return Err(format!("Workspace paint: {e:?}").into()),
            }
        };
        let mut canvas = if needs_retry {
            let _ = root.scrollable((workspace_area.h - 164.).max(120.));
            buf.fill(pal.bg);
            let mut retry_canvas =
                Canvas::new(buf, width, scale, fonts).map_err(|e| format!("Canvas: {e:?}"))?;
            host.paint(root, workspace_area, &mut retry_canvas)
                .map_err(|e| format!("Workspace paint retry: {e:?}"))?;
            retry_canvas
        } else {
            Canvas::new(buf, width, scale, fonts).map_err(|e| format!("Canvas: {e:?}"))?
        };
        if let Some(topo_b) = Self::topology_bounds(host, model.tab, workspace_area) {
            panel::draw_topology(model, topo_b, &mut canvas)?;
        }
        Self::draw_footer(model, footer_area, &mut canvas)?;
        Ok(())
    }

    fn paint_frame(&mut self) -> super::GuiResult<()> {
        let Some(out) = self.output.as_mut() else {
            return Ok(());
        };
        let size = out.window.inner_size();
        if size.width == 0 || size.height == 0 {
            return Ok(());
        }
        let z = out.window.scale_factor() as f32;
        out.surface
            .resize(size.width.try_into()?, size.height.try_into()?)?;
        let mut buf = out.surface.buffer_mut()?;
        Self::render_to_buffer(
            &self.model,
            &mut self.root,
            &mut self.host,
            &mut self.fonts,
            &mut buf,
            size.width as usize,
            size.height as usize,
            z,
        )?;
        self.host.sync_ime(&self.root, &out.window);
        out.window.pre_present_notify();
        buf.present()?;
        self.dirty = false;
        Ok(())
    }

    fn copy_text(&mut self, text: &str, ja_msg: &'static str, en_msg: &'static str) {
        if text.is_empty() {
            return;
        }
        if self.clip.write(text).is_ok() {
            let msg = if self.model.lang == Lang::Ja {
                ja_msg
            } else {
                en_msg
            };
            self.model.info = Some((Severity::Success, msg.into()));
        } else {
            let msg = if self.model.lang == Lang::Ja {
                "クリップボードへコピーできませんでした"
            } else {
                "Could not write to clipboard"
            };
            self.model.info = Some((Severity::Error, msg.into()));
        }
    }

    fn selected_session_address(&self, item: Option<Id>) -> Option<String> {
        let key = item.or_else(|| self.root.selected(TBL_SESSIONS));
        key.and_then(|id| self.model.session_rows.iter().find(|r| r.id == id))
            .or_else(|| self.model.session_rows.first())
            .map(|r| r.address.clone())
    }

    fn selected_log_detail(&self, item: Option<Id>) -> Option<String> {
        let key = item.or_else(|| self.root.selected(TBL_LOGS));
        key.and_then(|id| self.model.log_rows.iter().find(|r| r.id == id))
            .or_else(|| self.model.log_rows.first())
            .map(|r| format!("[{}] {} {} - {}", r.level, r.time_str, r.summary, r.detail))
    }

    fn selected_app_path(&self, item: Option<Id>) -> Option<String> {
        let row_id = item.or_else(|| self.root.selected(TBL_APPS))?;
        let idx = row_id.checked_sub(450)? as usize;
        let (app, _) = APPS.get(idx)?;
        if self.model.selected_app == *app && !self.model.mcp_file_path.trim().is_empty() {
            Some(self.model.mcp_file_path.trim().to_owned())
        } else {
            Some(default_mcp_path(app))
        }
    }

    fn read_setup_inputs(&mut self) {
        if let Some(f) = self.root.field(INP_FOLDER) {
            self.model.draft_folder = f.value().to_owned();
        }
        if let Some(f) = self.root.field(INP_NODE) {
            self.model.draft_node = f.value().to_owned();
        }
        if let Some(f) = self.root.field(INP_CODE) {
            self.model.draft_code = f.value().to_owned();
        }
    }

    fn sync_setup_enabled(&mut self) {
        let enabled = !self.model.busy;
        self.root.set_enabled(ACT_CREATE, enabled);
        self.root.set_enabled(ACT_JOIN, enabled);
        self.root.set_enabled(ACT_WAIT, enabled);
    }

    fn start_job(&mut self, job: Job) {
        if self.model.busy {
            return;
        }
        let sender = self.sender();
        super::spawn_job(job, &mut self.model, sender);
        if self.model.tab == Tab::Setup {
            self.sync_setup_enabled();
        } else {
            self.model.sync_active_tab(&mut self.root);
            if let Some(ws) = self.host.workspace_mut() {
                self.model.sync_toolbar(ws);
            }
        }
        self.request_redraw();
    }

    fn handle_outcome(&mut self, outcome: Outcome<Id>) {
        let cmd = self.host.workspace_mut().and_then(|w| w.take_command());
        match outcome {
            Outcome::Changed(id) if Tab::from_workspace_id(id).is_some() => {
                if let Some(tab) = Tab::from_workspace_id(id) {
                    self.model.tab = tab;
                    self.model.info = None;
                    if tab == Tab::Apps {
                        self.model.refresh_mcp_statuses();
                        self.model.mcp_preview = self.model.compute_mcp_preview();
                    }
                    self.model.sync_active_tab(&mut self.root);
                    if let Some(ws) = self.host.workspace_mut() {
                        self.model.sync_toolbar(ws);
                    }
                    self.request_redraw();
                }
            }
            Outcome::Activate(TOOL_HEALTH) => {
                if self.host.select_tab(&mut self.root, TAB_LOG) {
                    self.model.tab = Tab::Log;
                    self.model.info = None;
                    self.model.sync_log_form(&mut self.root);
                    if let Some(ws) = self.host.workspace_mut() {
                        self.model.sync_toolbar(ws);
                    }
                    self.request_redraw();
                }
            }
            Outcome::Activate(TOOL_INTAKE) => {
                let intake = state::extract_intake_mode(self.model.activity.as_ref());
                if intake.can_pause() {
                    self.start_job(Job::Pause);
                } else if intake.can_resume() {
                    self.start_job(Job::Resume);
                }
            }
            Outcome::Activate(TOOL_REFRESH | ACT_REFRESH_SETTINGS) => {
                self.start_job(Job::Refresh);
            }
            Outcome::Activate(TOOL_RESET_SPLIT) => {
                if let Some(d) = self.root.divider() {
                    d.reset();
                }
                self.request_redraw();
            }
            Outcome::Activate(ACT_CREATE) => {
                self.read_setup_inputs();
                self.start_job(Job::Create);
            }
            Outcome::Activate(ACT_JOIN) => {
                self.read_setup_inputs();
                self.start_job(Job::Join);
            }
            Outcome::Activate(ACT_WAIT) => {
                self.read_setup_inputs();
                self.start_job(Job::Wait);
            }
            Outcome::Activate(ACT_COPY_ADDR | CTX_COPY_ADDR) => {
                let item = cmd.and_then(|c| c.target).and_then(|h| h.item);
                if let Some(addr) = self.selected_session_address(item) {
                    self.copy_text(&addr, "アドレスをコピーしました", "Address copied");
                    self.request_redraw();
                }
            }
            Outcome::Activate(ACT_COPY_LOG | CTX_COPY_LOG) => {
                let item = cmd.and_then(|c| c.target).and_then(|h| h.item);
                if let Some(detail) = self.selected_log_detail(item) {
                    self.copy_text(&detail, "詳細をコピーしました", "Detail copied");
                    self.request_redraw();
                }
            }
            Outcome::Activate(CTX_COPY_PATH) => {
                let item = cmd.and_then(|c| c.target).and_then(|h| h.item);
                if let Some(path) = self.selected_app_path(item) {
                    self.copy_text(&path, "パスをコピーしました", "Path copied");
                    self.request_redraw();
                }
            }
            Outcome::Activate(ACT_COPY_SNIPPET) => {
                let snippet = self.model.mcp_preview.copy_snippet.clone();
                self.copy_text(&snippet, "スニペットをコピーしました", "Snippet copied");
                self.request_redraw();
            }
            Outcome::Activate(ACT_UNRESOLVED) => self.start_job(Job::Unresolved),
            #[cfg(windows)]
            Outcome::Activate(super::WAKE_ON) => self.start_job(Job::ClaudeWake(true)),
            #[cfg(windows)]
            Outcome::Activate(super::WAKE_OFF) => self.start_job(Job::ClaudeWake(false)),
            Outcome::Activate(ACT_MCP_APPLY) => {
                if let Some(f) = self.root.field(INP_MCP_FILE) {
                    self.model.mcp_file_path = f.value().to_owned();
                }
                self.start_job(Job::McpApply);
            }
            Outcome::Activate(ACT_MCP_REMOVE) => {
                if let Some(f) = self.root.field(INP_MCP_FILE) {
                    self.model.mcp_file_path = f.value().to_owned();
                }
                self.start_job(Job::McpRemove);
            }
            Outcome::Activate(ACT_INVITE) => self.start_job(Job::Invite),
            Outcome::Activate(ACT_SCAN) => self.start_job(Job::Scan),
            Outcome::Activate(ACT_APPROVE) => self.start_job(Job::Approve),
            Outcome::Activate(ACT_RENEW_CERTS) => self.start_job(Job::RenewCerts),
            Outcome::Activate(ACT_SERVICE) => self.start_job(Job::ServiceToggle),
            Outcome::Changed(INP_SESSION_FILTER | TBL_SESSIONS) => {
                self.model.sync_mesh_form(&mut self.root);
                self.request_redraw();
            }
            Outcome::Changed(INP_LOG_FILTER | TBL_LOGS) => {
                self.model.sync_log_form(&mut self.root);
                self.request_redraw();
            }
            Outcome::Changed(TBL_APPS) => {
                if let Some(row_id) = self.root.selected(TBL_APPS)
                    && let Some(idx) = row_id.checked_sub(450)
                    && let Some((app, _)) = APPS.get(idx as usize)
                {
                    self.model.selected_app = app;
                    self.model.mcp_file_path = default_mcp_path(app);
                    set_field_text(&mut self.root, INP_MCP_FILE, &self.model.mcp_file_path);
                    self.model.info = None;
                    self.model.sync_apps_form(&mut self.root);
                    self.request_redraw();
                }
            }
            Outcome::Changed(INP_MCP_FILE) | Outcome::Submit(INP_MCP_FILE) => {
                self.model.info = None;
                self.model.sync_apps_form(&mut self.root);
                self.request_redraw();
            }
            Outcome::Changed(RAD_THEME) => {
                if let Some(opt) = self.root.selected(RAD_THEME)
                    && let Some(pref) = ThemePref::from_option_id(opt)
                {
                    self.model.theme_pref = pref;
                    let dir = PathBuf::from(self.model.draft_folder.trim());
                    let saved = matches!(dir.join(".v2-active").try_exists(), Ok(false))
                        && cluster::write_ui_theme(&dir, pref.key()).is_ok();
                    let msg = if !saved {
                        if self.model.lang == Lang::Ja {
                            "テーマは今回のみ適用しました"
                        } else {
                            "Theme applied for this session only"
                        }
                    } else if self.model.lang == Lang::Ja {
                        "テーマを即時反映して保存しました"
                    } else {
                        "Theme applied and saved"
                    };
                    self.model.info = Some((Severity::Success, msg.into()));
                    self.apply_palette();
                    self.request_redraw();
                }
            }
            Outcome::Changed(RAD_LANG) => {
                if let Some(opt) = self.root.selected(RAD_LANG) {
                    let next = if opt == OPT_LANG_JA {
                        Lang::Ja
                    } else {
                        Lang::En
                    };
                    if next != self.model.lang {
                        self.model.lang = next;
                        self.rebuild_workspace_preserving_tab();
                        self.request_redraw();
                    }
                }
            }
            Outcome::Changed(INP_FOLDER | INP_NODE | INP_CODE) => {
                self.read_setup_inputs();
            }
            _ => {}
        }
    }

    fn dispatch(&mut self, events: &ActiveEventLoop, event: WindowEvent) -> super::GuiResult<()> {
        use WindowEvent::*;
        let Some(out) = self.output.as_ref() else {
            return Ok(());
        };
        let window = out.window.clone();
        match event {
            CloseRequested | Destroyed => {
                self.record_window_geometry();
                self.persist_geometry();
                self.model.stop_monitor();
                events.exit();
                return Ok(());
            }
            Moved(_) => {
                self.record_window_geometry();
                return Ok(());
            }
            Resized(_) | ScaleFactorChanged { .. } => {
                self.record_window_geometry();
                self.host.router.invalidate();
                self.request_redraw();
                return Ok(());
            }
            RedrawRequested => {
                self.paint_frame()?;
                return Ok(());
            }
            _ => {}
        }

        let scale = window.scale_factor();
        let focused = if let Focused(f) = event {
            f
        } else {
            window.has_focus()
        };
        if let Ok(d) = self
            .host
            .event(&mut self.root, &event, scale, focused, &mut self.clip)
        {
            match d.outcome {
                Outcome::Forward | Outcome::Consumed => {
                    if d.redraw {
                        self.request_redraw();
                    }
                }
                other => {
                    self.handle_outcome(other);
                    if d.redraw {
                        self.request_redraw();
                    }
                }
            }
        }
        Ok(())
    }
}

impl ApplicationHandler<HostEvent> for App {
    fn resumed(&mut self, events: &ActiveEventLoop) {
        if self.output.is_none()
            && let Err(e) = self.open(events)
        {
            self.error = Some(e);
            events.exit();
        }
    }

    fn user_event(&mut self, _events: &ActiveEventLoop, ev: HostEvent) {
        match ev {
            HostEvent::Reply => {
                let mut need_redraw = false;
                let mut entered_workspace = false;
                let mut had_snapshot = false;
                let mut had_non_tick = false;
                while let Ok((job, res)) = self.rx.try_recv() {
                    if job.is_none() {
                        if matches!(res, Ok(ReplyPayload::ActivityTick(Some(_)))) {
                            had_snapshot = true;
                        } else if matches!(
                            res,
                            Ok(ReplyPayload::ServiceSynced(_) | ReplyPayload::DaemonStarted)
                                | Err(_)
                        ) {
                            had_non_tick = true;
                        }
                    } else {
                        had_non_tick = true;
                    }
                    entered_workspace |= self.model.apply_reply(job, res);
                    need_redraw = true;
                }
                if entered_workspace {
                    self.rebuild_workspace_preserving_tab();
                } else if self.model.tab == Tab::Setup {
                    self.sync_setup_enabled();
                } else {
                    if had_snapshot || had_non_tick {
                        self.model.sync_active_tab(&mut self.root);
                        if let Some(ws) = self.host.workspace_mut() {
                            self.model.sync_toolbar(ws);
                        }
                    }
                }
                let sender = self.sender();
                super::ensure_monitor_loop(&mut self.model, &sender);
                if need_redraw {
                    self.request_redraw();
                }
            }
            HostEvent::Raise(tab_opt) => {
                if let Some(out) = &self.output {
                    out.window.set_minimized(false);
                    out.window.focus_window();
                }
                if let Some(tab_key) = tab_opt.as_deref()
                    && self.model.tab != Tab::Setup
                    && let Some(next_tab) = Tab::from_key(tab_key)
                    && let Some(tab_id) = next_tab.workspace_id()
                    && self.model.tab != next_tab
                    && self.host.select_tab(&mut self.root, tab_id)
                {
                    self.model.tab = next_tab;
                    if next_tab == Tab::Apps {
                        self.model.refresh_mcp_statuses();
                        self.model.mcp_preview = self.model.compute_mcp_preview();
                    }
                    self.model.sync_active_tab(&mut self.root);
                    if let Some(ws) = self.host.workspace_mut() {
                        self.model.sync_toolbar(ws);
                    }
                }
                let sender = self.sender();
                super::trigger_refresh(&self.model, &sender);
                self.request_redraw();
            }
        }
    }

    fn window_event(&mut self, events: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        if !events.exiting()
            && self.output.as_ref().is_some_and(|o| o.window.id() == id)
            && let Err(e) = self.dispatch(events, event)
        {
            self.error = Some(e);
            events.exit();
        }
    }
}

pub(super) fn run(
    mut model: Model,
    fonts: Fonts,
    profile_dir: PathBuf,
    saved_geom: Option<instance::WindowGeometry>,
) -> super::GuiResult<()> {
    let events = EventLoop::<HostEvent>::with_user_event().build()?;
    events.set_control_flow(ControlFlow::Wait);
    let wake = events.create_proxy();
    let (tx, rx) = mpsc::channel();
    let (root, host) = build_initial(&mut model);
    let mut app = App {
        model,
        root,
        host,
        profile_dir,
        saved_geom,
        last_geom: None,
        _instance: None,
        fonts,
        clip: SystemClipboard::default(),
        tx,
        rx,
        wake,
        output: None,
        dirty: true,
        error: None,
    };
    events.run_app(&mut app)?;
    app.model.stop_monitor();
    if let Some(err) = app.error {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn write_rgb_png(path: &std::path::Path, width: usize, height: usize, buf: &[u32]) {
        let file = std::fs::File::create(path).unwrap();
        let w = std::io::BufWriter::new(file);
        let mut enc = png::Encoder::new(w, width as u32, height as u32);
        enc.set_color(png::ColorType::Rgb);
        enc.set_depth(png::BitDepth::Eight);
        let mut writer = enc.write_header().unwrap();
        let mut rgb = Vec::with_capacity(width * height * 3);
        for &px in buf {
            rgb.push(((px >> 16) & 0xff) as u8);
            rgb.push(((px >> 8) & 0xff) as u8);
            rgb.push((px & 0xff) as u8);
        }
        writer.write_image_data(&rgb).unwrap();
    }

    #[test]
    fn offscreen_render_all_tabs_and_narrow_width() {
        let Ok(mut fonts) = Fonts::system_latin() else {
            return;
        };
        fonts.tabular_digits(true);
        let ja = fonts.ensure_japanese().is_ok();
        let lang = if ja { Lang::Ja } else { Lang::En };

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("workstation");
        cluster::init_cluster(cluster::InitOptions {
            dir: Some(dir.clone()),
            node: Some("workstation".into()),
            multicast: true,
            ..Default::default()
        })
        .unwrap();

        let mut model = Model::new(Some(dir.to_str().unwrap()), lang, ja, false);
        model.status = json!({
            "node": "workstation",
            "admin": true,
            "certificate_days_left": 90,
            "cert_epoch": 1,
            "cluster_id": "0a73ee7ab491911a",
            "revoked_nodes": []
        });
        model.service_installed = true;
        model.draft_folder = "/var/lib/un-agent-link/workstation".into();
        model.anim_tick = 10;
        model.activity = Some(json!({
            "self_node": "workstation",
            "mode": "open",
            "health": "ok",
            "as_of": 1_700_000_120,
            "nodes": {
                "workstation": {
                    "description": "Primary Linux workstation",
                    "tags": ["linux", "gpu"],
                    "mailboxes": ["workstation-codex", "workstation-antigravity", "workstation-claude"]
                },
                "laptop": {
                    "description": "Windows 11 desktop",
                    "tags": ["windows", "desktop"],
                    "mailboxes": ["laptop-codex", "laptop-antigravity", "laptop-claude"]
                },
                "edge-box": {
                    "description": "Edge Linux node",
                    "tags": ["linux", "edge"],
                    "mailboxes": ["edge-box-codex", "edge-box-antigravity", "edge-box-claude"]
                }
            },
            "sessions": [
                {
                    "address": "~workstation/codex/a1b2c3d4",
                    "node": "workstation",
                    "agent": "codex",
                    "delivery": "auto",
                    "banner": if ja { "フロントエンド・API 実装" } else { "Frontend & API implementation" },
                    "tags": ["linux", "gpu"]
                },
                {
                    "address": "~laptop/claude/e5f60718",
                    "node": "laptop",
                    "agent": "claude",
                    "delivery": "auto",
                    "banner": if ja { "リリース QA・テスト検証" } else { "Release QA & test verification" },
                    "tags": ["windows", "desktop"]
                },
                {
                    "address": "~edge-box/antigravity/192a3b4c",
                    "node": "edge-box",
                    "agent": "antigravity",
                    "delivery": "auto",
                    "banner": if ja { "エッジ監視・テレメトリ" } else { "Edge telemetry monitor" },
                    "tags": ["linux", "edge"]
                }
            ],
            "events": [
                {
                    "seq": 1,
                    "id": "demo-req-01",
                    "from": "~workstation/codex/a1b2c3d4",
                    "to": "~laptop/claude/e5f60718",
                    "kind": "ask",
                    "timestamp": 1_700_000_115
                },
                {
                    "seq": 2,
                    "id": "demo-req-02",
                    "from": "~laptop/claude/e5f60718",
                    "to": "~edge-box/antigravity/192a3b4c",
                    "kind": "reply",
                    "timestamp": 1_700_000_118
                }
            ],
            "adapter_issues": [],
            "attention":{"jobs":[{"source":"ci","run":"12","attempt":2,"state":"success","owner":"~workstation/codex/a1b2c3d4","at":1700000116}],
             "tracking":[{"phase":"waiting_decision","id":"demo-req-02","owner":"~laptop/claude/e5f60718","at":1700000117}]},
            "recent_log": [
                {
                    "at": 1_700_000_100,
                    "level": "info",
                    "category": "daemon",
                    "summary": "daemon started on workstation"
                },
                {
                    "at": 1_700_000_115,
                    "level": "info",
                    "category": "traffic",
                    "summary": "~workstation/codex/a1b2c3d4 -> ~laptop/claude/e5f60718 [ask]",
                    "request_id": "demo-req-01"
                },
                {
                    "at": 1_700_000_118,
                    "level": "info",
                    "category": "traffic",
                    "summary": "~laptop/claude/e5f60718 -> ~edge-box/antigravity/192a3b4c [reply]",
                    "request_id": "demo-req-02"
                }
            ],
            "status": {
                "drain": { "uncertain": 0 },
                "stalled_notices": 0,
                "expired_unanswered": 0
            }
        }));
        model.session_rows = model.build_session_rows("");
        model.log_rows = model.build_log_rows("");
        model.theme_pref = ThemePref::Moon;

        let (mut root, mut host) = build_initial(&mut model);
        let write_docs = std::env::var_os("UAL_WRITE_DOCS_IMAGES").is_some();

        for (w, h) in [(1040usize, 680usize), (620usize, 540usize)] {
            let mut buf = vec![0u32; w * h];
            for tab in [Tab::Mesh, Tab::Log, Tab::Apps, Tab::Settings] {
                if let Some(id) = tab.workspace_id() {
                    if model.tab != tab {
                        assert!(host.select_tab(&mut root, id));
                        model.tab = tab;
                    }
                    model.sync_active_tab(&mut root);
                    if let Some(ws) = host.workspace_mut() {
                        model.sync_toolbar(ws);
                    }
                }
                App::render_to_buffer(
                    &model, &mut root, &mut host, &mut fonts, &mut buf, w, h, 1.0,
                )
                .unwrap();
                if write_docs && w == 1040 && h == 680 && tab == Tab::Mesh {
                    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("docs/images/live-monitor-moon.png");
                    write_rgb_png(&out, w, h, &buf);
                }
            }
        }

        if write_docs {
            model.theme_pref = ThemePref::Light;
            model.tab = Tab::Settings;
            let (mut light_root, mut light_host) = build_initial(&mut model);
            light_host.router.style = model.palette().panel_style();
            light_host.router.invalidate();
            model.sync_active_tab(&mut light_root);
            if let Some(ws) = light_host.workspace_mut() {
                model.sync_toolbar(ws);
            }
            let (w, h) = (1040usize, 680usize);
            let mut buf = vec![0u32; w * h];
            App::render_to_buffer(
                &model,
                &mut light_root,
                &mut light_host,
                &mut fonts,
                &mut buf,
                w,
                h,
                1.0,
            )
            .unwrap();
            let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("docs/images/settings-light.png");
            write_rgb_png(&out, w, h, &buf);
        }
    }
}
