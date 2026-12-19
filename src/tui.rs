use crate::{
    state::{State, SubscribedWebSocket, WebsocketMessage},
    traffic::{Body, Headers, Traffic, TrafficHead, get_header_value},
    utils::*,
};

use anyhow::Result;
use crossterm::{
    event::{self, KeyCode, KeyEvent, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use http::StatusCode;
use ratatui::{
    backend::CrosstermBackend,
    prelude::*,
    style::palette::material::GRAY,
    text::{Line, Span},
    widgets::{
        Block, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
        TableState, Wrap,
    },
};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tui_input::{Input, backend::crossterm::EventHandler};
use unicode_width::UnicodeWidthStr;

const TICK_INTERVAL: u64 = 250;
const MESSAGE_TIMEOUT: u64 = 5000;
const LARGE_WIDTH: u16 = 100;
const SELECTED_STYLE: Style = Style::new().bg(GRAY.c800).add_modifier(Modifier::BOLD);
const BOLD_STYLE: Style = Style::new().add_modifier(Modifier::BOLD);
const EXPORT_ALL_TRAFFICS: &str = "proxyfor_all_traffics";

const COPY_ACTIONS: [(&str, &str); 5] = [
    ("Copy as Markdown", "markdown"),
    ("Copy as cURL", "curl"),
    ("Copy as HAR", "har"),
    ("Copy Request Body", "req-body"),
    ("Copy Response Body", "res-body"),
];

const EXPORT_ACTIONS: [(&str, &str); 3] = [
    ("Export all as Markdown", "markdown"),
    ("Export all as cURL", "curl"),
    ("Export all as HAR", "har"),
];

const INPUT_KEYBINDINGS: &[(&str, &str)] = &[("↵", "Apply"), ("esc", "Cancel"), ("ctrl-c", "Quit")];

const POPUP_KEYBINDINGS: &[(&str, &str)] =
    &[("↑↓/jk", "Navigate"), ("↵", "Run"), ("esc/q", "Close")];

pub async fn run(state: Arc<State>, addr: &str) -> Result<()> {
    let mut traffic_rx = state.subscribe_traffics();
    let (message_tx, message_rx) = mpsc::unbounded_channel();
    let message_tx_cloned = message_tx.clone();
    tokio::spawn(async move {
        while let Ok(head) = traffic_rx.recv().await {
            let _ = message_tx_cloned.send(Message::TrafficHead(head));
        }
    });

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;

    let mut terminal = Terminal::new(CrosstermBackend::new(stdout))?;

    let ret = App::new(state, addr, message_tx).run(&mut terminal, message_rx);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen,)?;
    terminal.show_cursor()?;

    ret
}

#[derive(Debug)]
struct App {
    state: Arc<State>,
    addr: String,
    message_tx: mpsc::UnboundedSender<Message>,
    selected_traffic_index: usize,
    traffics: Vec<TrafficHead>,
    filtered_traffic_indices: Option<Vec<usize>>,
    details_tab_index: usize,
    details_scroll_offset: u16,
    details_scroll_size: Option<u16>,
    details_page_height: Option<u16>,
    current_view: View,
    current_traffic: Option<Box<TrafficDetails>>,
    current_websocket: Option<Box<SubscribedWebSocket>>,
    current_popup: Option<Popup>,
    current_confirm: Option<Confirm>,
    current_notifier: Option<Notifier>,
    input_mode: bool,
    search_input: Input,
    search_backup: String,
    should_quit: bool,
    step: u64,
}

impl App {
    fn new(state: Arc<State>, addr: &str, message_tx: mpsc::UnboundedSender<Message>) -> Self {
        App {
            state,
            addr: addr.to_string(),
            message_tx,
            selected_traffic_index: 0,
            traffics: Vec::new(),
            filtered_traffic_indices: None,
            details_tab_index: 0,
            details_scroll_offset: 0,
            details_scroll_size: None,
            details_page_height: None,
            current_view: View::Main,
            current_traffic: None,
            current_websocket: None,
            current_popup: None,
            current_confirm: None,
            current_notifier: None,
            input_mode: false,
            search_input: Input::default(),
            search_backup: String::new(),
            should_quit: false,
            step: 0,
        }
    }

    fn run(
        mut self,
        terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
        mut rx: mpsc::UnboundedReceiver<Message>,
    ) -> Result<()> {
        let tick_rate = Duration::from_millis(TICK_INTERVAL);
        let mut last_tick = Instant::now();
        loop {
            if self.should_quit {
                break;
            }

            terminal.draw(|frame| self.draw(frame))?;

            let timeout = tick_rate
                .checked_sub(last_tick.elapsed())
                .unwrap_or_else(|| Duration::from_secs(0));

            while let Ok(message) = rx.try_recv() {
                self.handle_message(message);
            }

            self.handle_websocket_message();

            self.handle_events(timeout)?;

            self.maybe_clear_notifier();

            self.step += 1;

            if last_tick.elapsed() >= tick_rate {
                last_tick = Instant::now();
            }
        }
        Ok(())
    }

    fn search(&mut self) {
        let words = self
            .search_input
            .value()
            .split_whitespace()
            .collect::<Vec<_>>();

        let selected_id = self.selected_traffic().map(|v| v.id);
        if words.is_empty() {
            self.filtered_traffic_indices = None;
            self.selected_traffic_index = selected_id
                .and_then(|id| {
                    self.traffics
                        .iter()
                        .enumerate()
                        .find(|(_, head)| head.id == id)
                        .map(|(i, _)| i)
                })
                .unwrap_or_default();
        } else {
            let mut idx = 0;
            let mut selected_index = None;
            let ids = self
                .traffics
                .iter()
                .enumerate()
                .filter_map(|(i, head)| {
                    if words.iter().all(|word| head.test_filter(word)) {
                        if let Some(true) = selected_id.map(|v| v == head.id) {
                            selected_index = Some(idx);
                        }
                        idx += 1;
                        Some(i)
                    } else {
                        None
                    }
                })
                .collect();
            self.filtered_traffic_indices = Some(ids);
            self.selected_traffic_index = selected_index.unwrap_or_default();
        }
    }

    fn filtered_traffics(&self) -> Vec<&TrafficHead> {
        match &self.filtered_traffic_indices {
            Some(indices) => indices.iter().map(|&i| &self.traffics[i]).collect(),
            None => self.traffics.iter().collect(),
        }
    }

    fn selected_traffic(&self) -> Option<&TrafficHead> {
        self.filtered_traffics()
            .get(self.selected_traffic_index)
            .copied()
    }

    fn update_current_traffic(&mut self) {
        let Some(head) = self.selected_traffic() else {
            return;
        };
        let state = self.state.clone();
        let message_tx = self.message_tx.clone();
        let traffic_id = head.id;
        let websocket_id = head.websocket_id;
        tokio::spawn(async move {
            let Some(traffic) = state.get_traffic(traffic_id).await else {
                return;
            };
            let (req_body, res_body) = traffic.bodies(false).await;
            let _ = message_tx.send(Message::TrafficDetails(
                traffic_id,
                Box::new((traffic, req_body, res_body)),
            ));

            if let Some(websocket_id) = websocket_id
                && let Some(subscribed_websocket) = state.subscribe_websocket(websocket_id).await
            {
                let _ = message_tx.send(Message::SubscribedWebSocket(
                    traffic_id,
                    Box::new(subscribed_websocket),
                ));
            };
        });
        if self.details_tab_index == 2 && websocket_id.is_none() {
            self.details_tab_index = 0;
        }
        self.current_websocket = None;
        self.reset_details_scroll();
    }

    fn run_copy_command(&mut self, idx: usize) {
        let Some(traffic_id) = self.selected_traffic().map(|v| v.id) else {
            return;
        };
        let Some((_, format)) = COPY_ACTIONS.get(idx) else {
            return;
        };
        let state = self.state.clone();
        let message_tx = self.message_tx.clone();
        tokio::spawn(async move {
            match state.export_traffic(traffic_id, format).await {
                Ok((data, _)) => {
                    let message = match set_text(&data) {
                        Ok(_) => Message::Info("Copied".into()),
                        Err(err) => Message::Error(err.to_string()),
                    };
                    let _ = message_tx.send(message);
                }
                Err(err) => {
                    let _ = message_tx.send(Message::Error(err.to_string()));
                }
            };
        });
    }

    fn run_export_command(&mut self, idx: usize) {
        let Some((_, format)) = EXPORT_ACTIONS.get(idx) else {
            return;
        };
        let state = self.state.clone();
        let message_tx = self.message_tx.clone();
        tokio::spawn(async move {
            match state.export_all_traffics(format).await {
                Ok((data, _)) => {
                    let ext = match *format {
                        "markdown" => ".md",
                        "curl" => ".sh",
                        "har" => ".har",
                        _ => ".txt",
                    };
                    let path = format!("{EXPORT_ALL_TRAFFICS}{ext}");
                    let message = match tokio::fs::write(&path, data).await {
                        Ok(_) => Message::Info(format!("Exported to {path}")),
                        Err(err) => Message::Error(err.to_string()),
                    };
                    let _ = message_tx.send(message);
                }
                Err(err) => {
                    let _ = message_tx.send(Message::Error(err.to_string()));
                }
            };
        });
    }

    fn notify(&mut self, message: &str, is_error: bool) {
        let step = MESSAGE_TIMEOUT / TICK_INTERVAL;
        self.current_notifier = Some((message.to_string(), is_error, self.step + step));
    }

    fn maybe_clear_notifier(&mut self) {
        if let Some((_, _, timeout_step)) = &self.current_notifier
            && self.step > *timeout_step
        {
            self.current_notifier = None;
        }
    }

    fn handle_message(&mut self, message: Message) {
        match message {
            Message::TrafficHead(head) => {
                let head_id = head.id;
                let selected_id = self.selected_traffic().map(|v| v.id);
                if let Some(index) = self.traffics.iter().position(|v| v.id == head.id) {
                    self.traffics[index] = head;
                } else {
                    self.traffics.push(head);
                }
                self.search();
                if selected_id == Some(head_id)
                    && self.selected_traffic().map(|v| v.id) == Some(head_id)
                    && self.current_view == View::Details
                {
                    self.update_current_traffic();
                }
            }
            Message::TrafficDetails(traffic_id, mut details) => {
                if self.current_view != View::Details
                    || self.selected_traffic().map(|v| v.id) != Some(traffic_id)
                {
                    return;
                }
                beautify(&mut details);
                self.current_traffic = Some(details);
                self.details_scroll_offset = 0;
                self.details_scroll_size = None;
            }
            Message::SubscribedWebSocket(traffic_id, subscribed_websocket) => {
                if self.current_view == View::Details
                    && self.selected_traffic().map(|v| v.id) == Some(traffic_id)
                {
                    self.current_websocket = Some(subscribed_websocket);
                }
            }
            Message::Error(error) => self.notify(&error, true),
            Message::Info(info) => self.notify(&info, false),
        }
    }

    fn handle_websocket_message(&mut self) {
        let Some((websocket_id, messages, receiver)) = self.current_websocket.as_deref_mut() else {
            return;
        };
        while let Ok((id, message)) = receiver.try_recv() {
            if id == *websocket_id {
                messages.push(message);
            }
        }
    }

    fn reset_details_scroll(&mut self) {
        self.details_scroll_offset = 0;
        self.details_scroll_size = None;
        self.details_page_height = None;
    }

    fn handle_events(&mut self, timeout: Duration) -> Result<()> {
        if crossterm::event::poll(timeout)? {
            self.handle_event(event::read()?);
        }
        Ok(())
    }

    fn handle_event(&mut self, event: event::Event) {
        let event::Event::Key(key) = &event else {
            return;
        };
        if key.kind != event::KeyEventKind::Press {
            return;
        }
        if is_ctrl_c(key) {
            self.handle_ctrl_c();
            return;
        }
        if self.input_mode {
            self.handle_input_key(&event);
        } else if self.current_confirm.is_some() {
            self.handle_confirm_key(key);
        } else if self.current_popup.is_some() {
            self.handle_popup_key(key);
        } else {
            self.handle_view_key(key);
        }
    }

    fn handle_ctrl_c(&mut self) {
        if let Some(Confirm::Quit) = self.current_confirm {
            self.current_confirm = None;
            self.should_quit = true;
            return;
        }
        if self.input_mode {
            self.cancel_input_mode();
        }
        self.current_popup = None;
        self.current_confirm = Some(Confirm::Quit);
    }

    fn enter_input_mode(&mut self) {
        self.search_backup = self.search_input.value().to_string();
        self.input_mode = true;
    }

    fn cancel_input_mode(&mut self) {
        if !self.input_mode {
            return;
        }
        self.input_mode = false;
        self.search_input = Input::new(std::mem::take(&mut self.search_backup));
        self.search();
    }

    fn apply_input_mode(&mut self) {
        self.input_mode = false;
        self.search_backup.clear();
        self.search();
    }

    fn handle_input_key(&mut self, event: &event::Event) {
        let event::Event::Key(key) = event else {
            return;
        };
        match key.code {
            KeyCode::Esc => {
                self.cancel_input_mode();
                return;
            }
            KeyCode::Enter => {
                self.apply_input_mode();
                return;
            }
            _ => {
                self.search_input.handle_event(event);
            }
        }
        self.search();
    }

    fn handle_confirm_key(&mut self, key: &KeyEvent) {
        if is_char_ci(key, 'y') {
            if let Some(Confirm::Quit) = self.current_confirm {
                self.current_confirm = None;
                self.should_quit = true;
            }
        } else if is_char_ci(key, 'n')
            || is_plain_char(key, 'q')
            || matches!(key.code, KeyCode::Esc | KeyCode::Enter)
        {
            self.current_confirm = None;
        }
    }

    fn handle_popup_key(&mut self, key: &KeyEvent) {
        match key.code {
            KeyCode::Down => self.move_popup_selection(true),
            KeyCode::Up => self.move_popup_selection(false),
            KeyCode::Enter => self.run_popup_action(),
            KeyCode::Esc => self.current_popup = None,
            KeyCode::Char('j') if is_plain_char(key, 'j') => self.move_popup_selection(true),
            KeyCode::Char('k') if is_plain_char(key, 'k') => self.move_popup_selection(false),
            KeyCode::Char('q') if is_plain_char(key, 'q') => self.current_popup = None,
            _ => {}
        }
    }

    fn move_popup_selection(&mut self, forward: bool) {
        match self.current_popup.as_mut() {
            Some(Popup::Copy(idx)) => {
                *idx = if forward {
                    next_idx(COPY_ACTIONS.len(), *idx)
                } else {
                    prev_idx(COPY_ACTIONS.len(), *idx)
                };
            }
            Some(Popup::Export(idx)) => {
                *idx = if forward {
                    next_idx(EXPORT_ACTIONS.len(), *idx)
                } else {
                    prev_idx(EXPORT_ACTIONS.len(), *idx)
                };
            }
            None => {}
        }
    }

    fn run_popup_action(&mut self) {
        let Some(popup) = self.current_popup.take() else {
            return;
        };
        match popup {
            Popup::Copy(idx) => self.run_copy_command(idx),
            Popup::Export(idx) => self.run_export_command(idx),
        }
    }

    fn handle_view_key(&mut self, key: &KeyEvent) {
        match key.code {
            KeyCode::Esc => self.leave_view_or_quit(),
            KeyCode::Down => self.handle_down(),
            KeyCode::Up => self.handle_up(),
            KeyCode::Enter => self.handle_enter(),
            KeyCode::Tab if self.current_view == View::Details => {
                self.switch_details_tab(false);
            }
            KeyCode::BackTab if self.current_view == View::Details => {
                self.switch_details_tab(true);
            }
            KeyCode::PageDown if self.current_view == View::Details => {
                self.page_details_scroll(true);
            }
            KeyCode::PageUp if self.current_view == View::Details => {
                self.page_details_scroll(false);
            }
            KeyCode::Home if self.current_view == View::Details => {
                self.scroll_details_to(0);
            }
            KeyCode::End if self.current_view == View::Details => {
                self.scroll_details_to(u16::MAX);
            }
            KeyCode::Char('j') if is_plain_char(key, 'j') => self.handle_down(),
            KeyCode::Char('k') if is_plain_char(key, 'k') => self.handle_up(),
            KeyCode::Char('q') if is_plain_char(key, 'q') => self.leave_view_or_quit(),
            KeyCode::Char('n') if is_plain_char(key, 'n') && self.current_view == View::Details => {
                self.select_relative_traffic(true);
            }
            KeyCode::Char('p') if is_plain_char(key, 'p') && self.current_view == View::Details => {
                self.select_relative_traffic(false);
            }
            KeyCode::Char('c') if is_plain_char(key, 'c') => {
                if self.selected_traffic().is_some() {
                    self.current_popup = Some(Popup::Copy(0));
                }
            }
            KeyCode::Char('e') if is_plain_char(key, 'e') => {
                if !self.traffics.is_empty() {
                    self.current_popup = Some(Popup::Export(0));
                }
            }
            KeyCode::Char('/') if is_plain_char(key, '/') && self.current_view == View::Main => {
                self.enter_input_mode();
            }
            _ => {}
        }
    }

    fn leave_view_or_quit(&mut self) {
        match self.current_view {
            View::Main => self.current_confirm = Some(Confirm::Quit),
            View::Details => {
                self.current_traffic = None;
                self.current_websocket = None;
                self.current_view = View::Main;
                self.details_tab_index = 0;
                self.reset_details_scroll();
            }
        }
    }

    fn handle_down(&mut self) {
        match self.current_view {
            View::Main => {
                let len = self.filtered_traffics().len();
                self.selected_traffic_index = next_idx(len, self.selected_traffic_index);
            }
            View::Details => self.scroll_details(1),
        }
    }

    fn handle_up(&mut self) {
        match self.current_view {
            View::Main => {
                let len = self.filtered_traffics().len();
                self.selected_traffic_index = prev_idx(len, self.selected_traffic_index);
            }
            View::Details => self.scroll_details(-1),
        }
    }

    fn handle_enter(&mut self) {
        if self.current_view == View::Main && self.selected_traffic().is_some() {
            self.current_view = View::Details;
            self.update_current_traffic();
        }
    }

    fn select_relative_traffic(&mut self, forward: bool) {
        let len = self.filtered_traffics().len();
        self.selected_traffic_index = if forward {
            next_idx(len, self.selected_traffic_index)
        } else {
            prev_idx(len, self.selected_traffic_index)
        };
        self.update_current_traffic();
    }

    fn details_tab_count(&self) -> usize {
        if self
            .selected_traffic()
            .is_some_and(|head| head.websocket_id.is_some())
        {
            3
        } else {
            2
        }
    }

    fn switch_details_tab(&mut self, backwards: bool) {
        let count = self.details_tab_count();
        if self.details_tab_index >= count {
            self.details_tab_index = 0;
        }
        self.details_tab_index = if backwards {
            (self.details_tab_index + count - 1) % count
        } else {
            (self.details_tab_index + 1) % count
        };
        self.reset_details_scroll();
    }

    fn scroll_details(&mut self, delta: i32) {
        let Some(max) = self.details_scroll_size else {
            return;
        };
        let offset = self.details_scroll_offset as i32 + delta;
        self.details_scroll_offset = offset.clamp(0, max as i32) as u16;
    }

    fn page_details_scroll(&mut self, forward: bool) {
        let page = self.details_page_height.unwrap_or(1).max(1) as i32;
        self.scroll_details(if forward { page } else { -page });
    }

    fn scroll_details_to(&mut self, offset: u16) {
        let Some(max) = self.details_scroll_size else {
            return;
        };
        self.details_scroll_offset = offset.min(max);
    }

    fn draw(&mut self, frame: &mut Frame) {
        let chunks =
            Layout::vertical([Constraint::Min(5), Constraint::Length(1)]).split(frame.area());
        match self.current_view {
            View::Main => self.render_main_view(frame, chunks[0]),
            View::Details => self.render_details_view(frame, chunks[0]),
        }
        self.render_footer(frame, chunks[1]);
        self.render_popup(frame);
        self.render_input(frame);
    }

    fn render_main_view(&mut self, frame: &mut Frame, area: Rect) {
        let traffics = self.filtered_traffics();
        let traffics_len = traffics.len();
        let mut block = Block::bordered().title(format!("Proxyfor ({})", self.addr));
        let mut table_state = TableState::new();
        if !traffics.is_empty() {
            let pagination = format!("[{}/{traffics_len}]", self.selected_traffic_index + 1);
            block = block.title_bottom(Line::raw(pagination).alignment(Alignment::Right));
            table_state.select(Some(self.selected_traffic_index));
        };
        let show_scrollbar = if area.width > LARGE_WIDTH {
            let method_width = 4;
            let status_width = 3;
            let mime_width = 16;
            let size_width = 7;
            let time_delta_width = 5;
            let uri_width = area.width
                - 9 // 2(borders)+2(highlight-symbol)+5(columns-gap)
                - method_width
                - status_width
                - mime_width
                - size_width
                - time_delta_width;

            let rows = traffics.into_iter().map(|head| {
                let uri = ellipsis_tail(&head.uri, uri_width);
                let method = ellipsis_tail(&head.method, method_width);
                let status = head.status.map(|v| v.to_string()).unwrap_or_default();
                let mime = ellipsis_head(&head.mime.clone(), mime_width);
                let size = format_size(head.size.map(|v| v as _));
                let time_delta = format_time_delta(head.time.map(|v| v as _));
                [
                    Cell::from(method),
                    Cell::from(uri),
                    Cell::from(status),
                    Cell::from(mime),
                    Cell::from(Text::from(size).alignment(Alignment::Right)),
                    Cell::from(Text::from(time_delta).alignment(Alignment::Right)),
                ]
                .into_iter()
                .collect::<Row>()
                .height(1)
            });
            let table = Table::new(
                rows,
                [
                    Constraint::Length(method_width),
                    Constraint::Min(48),
                    Constraint::Length(status_width),
                    Constraint::Length(mime_width),
                    Constraint::Length(size_width),
                    Constraint::Length(time_delta_width),
                ],
            )
            .highlight_symbol("> ")
            .row_highlight_style(SELECTED_STYLE)
            .block(block);

            frame.render_stateful_widget(table, area, &mut table_state);

            traffics_len > area.height.saturating_sub(2) as usize
        } else {
            let width = area.width.saturating_sub(4);
            let rows = traffics.into_iter().map(|head| {
                let title = format!("{} {}", head.method, head.uri);
                let description = match head.status {
                    Some(status) => {
                        let padding = " ".repeat(head.method.len());
                        let mime = &head.mime;
                        let size = format_size(head.size.map(|v| v as _));
                        let time_delta = format_time_delta(head.time.map(|v| v as _));
                        format!("{padding} ← {status} {mime} {size} {time_delta}")
                    }
                    None => "".to_string(),
                };
                let text = format!(
                    "{}\n{}",
                    ellipsis_tail(&title, width),
                    ellipsis_tail(&description, width)
                );
                [Cell::from(text)].into_iter().collect::<Row>().height(2)
            });

            let table = Table::new(rows, [Constraint::Percentage(100)])
                .highlight_symbol("> ")
                .row_highlight_style(SELECTED_STYLE)
                .block(block);

            frame.render_stateful_widget(table, area, &mut table_state);

            let sub = if area.height.is_multiple_of(2) { 2 } else { 3 };
            traffics_len > (area.height.saturating_sub(sub) / 2) as usize
        };

        if show_scrollbar {
            render_scrollbar(frame, area, traffics_len, self.selected_traffic_index);
        }
    }

    fn render_details_view(&mut self, frame: &mut Frame, area: Rect) {
        let Some((traffic, req_body, res_body)) = self.current_traffic.as_deref() else {
            return;
        };

        let traffics = self.filtered_traffics();
        let traffics_len = traffics.len();

        let title_spans = build_details_title_spans(traffic, self.details_tab_index);
        let mut block = Block::bordered().title(Line::from(title_spans));

        if !traffics.is_empty() {
            let pagination = format!("[{}/{traffics_len}]", self.selected_traffic_index + 1);
            block = block.title_bottom(Line::raw(pagination).alignment(Alignment::Right));
        }

        let width = (area.width.saturating_sub(2)) as usize;
        let mut lines = build_details_head_lines(traffic);

        match self.details_tab_index {
            0 => {
                lines.extend(build_headers_lines(traffic.req_headers.as_ref(), width));
                lines.extend(build_body_lines(req_body.as_ref(), "BODY", width));
            }
            1 => match &traffic.error {
                Some(error) => {
                    lines.extend(build_error_lines(error, width));
                }
                None => {
                    lines.extend(build_headers_lines(traffic.res_headers.as_ref(), width));
                    lines.extend(build_body_lines(res_body.as_ref(), "BODY", width));
                }
            },
            2 => {
                if let Some((_, messages, _)) = self.current_websocket.as_deref() {
                    for message in messages {
                        lines.extend(build_websocket_message_lines(message, width));
                    }
                }
            }
            _ => {}
        }

        let paragraph = Paragraph::new(lines)
            .block(block)
            .wrap(Wrap { trim: false })
            .scroll((self.details_scroll_offset, 0));

        let scroll_size = match self.details_scroll_size {
            Some(v) if self.details_tab_index != 2 => v,
            _ => {
                let value = (paragraph.line_count(width as u16) as u16).saturating_sub(area.height);
                self.details_scroll_size = Some(value);
                value
            }
        };
        self.details_page_height = Some(area.height.saturating_sub(2).max(1));
        frame.render_widget(paragraph, area);
        if scroll_size > 0 {
            render_scrollbar(
                frame,
                area,
                (scroll_size + 1) as _,
                self.details_scroll_offset as _,
            );
        }
    }

    fn render_footer(&self, frame: &mut Frame, area: Rect) {
        if let Some(confirm) = &self.current_confirm {
            self.render_confirm(frame, area, confirm);
        } else if self.input_mode {
            self.render_help_banner(frame, area, INPUT_KEYBINDINGS);
        } else if self.current_popup.is_some() {
            self.render_help_banner(frame, area, POPUP_KEYBINDINGS);
        } else if let Some(notifier) = &self.current_notifier {
            self.render_notifier(frame, area, notifier)
        } else {
            self.render_help_banner(frame, area, self.current_view.keybindings());
        }
    }

    fn render_notifier(&self, frame: &mut Frame, area: Rect, (message, is_error, _): &Notifier) {
        let (message, style) = if *is_error {
            (format!("Error: {message}"), Style::new().fg(Color::Red))
        } else {
            (format!("✓ {message}"), Style::new().fg(Color::Green))
        };
        let text = Text::from(message).style(style);
        frame.render_widget(Paragraph::new(text), area);
    }

    fn render_help_banner(&self, frame: &mut Frame, area: Rect, keybindings: &[(&str, &str)]) {
        let style = Style::default().dim();
        let spans = keybindings.iter().enumerate().flat_map(|(i, (key, desc))| {
            let sep: Span = if i == keybindings.len() - 1 {
                "".into()
            } else {
                " | ".into()
            };
            vec![
                Span::raw(*key),
                Span::raw(" "),
                Span::raw(*desc).style(style),
                sep.style(style),
            ]
        });
        frame.render_widget(Paragraph::new(Line::from_iter(spans)), area);
    }

    fn render_confirm(&self, frame: &mut Frame, area: Rect, confirm: &Confirm) {
        let text = match confirm {
            Confirm::Quit => "Quit",
        };
        let style = Style::default().bold().underlined();
        let line = Line::from(vec![
            text.into(),
            " (".into(),
            Span::raw("y").style(style),
            "/".into(),
            Span::raw("n").style(style),
            ")?".into(),
        ]);
        frame.render_widget(Paragraph::new(line), area);
    }

    fn render_popup(&self, frame: &mut Frame) {
        match &self.current_popup {
            Some(Popup::Copy(idx)) => self.render_action_popup(frame, *idx, &COPY_ACTIONS, 24),
            Some(Popup::Export(idx)) => self.render_action_popup(frame, *idx, &EXPORT_ACTIONS, 30),
            None => {}
        }
    }

    fn render_action_popup(
        &self,
        frame: &mut Frame,
        idx: usize,
        actions: &[(&str, &str)],
        width: u16,
    ) {
        let block = Block::bordered().title("Actions");
        let texts = actions
            .iter()
            .enumerate()
            .map(|(i, (v, _))| {
                let style = if i == idx {
                    SELECTED_STYLE
                } else {
                    Style::default()
                };
                Line::raw(v.to_string()).style(style)
            })
            .collect::<Vec<Line>>();
        let paragraph = Paragraph::new(texts).block(block);
        let area = popup_absolute_area(frame.area(), width, actions.len() as u16 + 2);
        frame.render_widget(Clear, area);
        frame.render_widget(paragraph, area);
    }

    fn render_input(&self, frame: &mut Frame) {
        if !self.input_mode && self.search_input.value().is_empty() {
            return;
        }
        let space = if self.input_mode { " " } else { "" };
        let line = Line::raw(format!("|search: {}{}|", self.search_input.value(), space));
        let frame_area = frame.area();
        let y = frame_area.height.saturating_sub(2);
        let w: u16 = line.width() as _;
        let area = Rect {
            x: 1,
            y,
            width: w,
            height: 1,
        };
        frame.render_widget(Clear, area);
        frame.render_widget(line, area);
        if self.input_mode {
            frame.set_cursor_position((w.saturating_sub(1), y));
        }
    }
}

fn beautify((traffic, req_body, res_body): &mut (Traffic, Option<Body>, Option<Body>)) {
    beautify_body(
        req_body,
        get_header_value(&traffic.req_headers, "content-type"),
    );
    beautify_body(
        res_body,
        get_header_value(&traffic.res_headers, "content-type"),
    );
}

fn beautify_body(body: &mut Option<Body>, content_type: Option<&str>) {
    if let (Some(body), Some(content_type)) = (body, content_type)
        && content_type.starts_with("application/json")
        && let Some(beautified) = body
            .value
            .parse::<serde_json::Value>()
            .ok()
            .and_then(|v| serde_json::to_string_pretty(&v).ok())
    {
        *body = Body::text(&beautified);
    }
}

fn render_scrollbar(frame: &mut Frame, area: Rect, len: usize, index: usize) {
    let begin_symbol = if index == 0 { "⤒" } else { "↑" };
    let end_symbol = if index == len - 1 { "⤓" } else { "↓" };
    frame.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight)
            .begin_symbol(Some(begin_symbol))
            .end_symbol(Some(end_symbol)),
        area,
        &mut ScrollbarState::new(len).position(index),
    );
}

fn popup_absolute_area(area: Rect, width: u16, height: u16) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints(
            [
                Constraint::Length(area.height.saturating_sub(height) / 2),
                Constraint::Length(height),
                Constraint::Min(0),
            ]
            .as_ref(),
        )
        .split(area);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints(
            [
                Constraint::Length(area.width.saturating_sub(width) / 2),
                Constraint::Length(width),
                Constraint::Min(0),
            ]
            .as_ref(),
        )
        .split(popup_layout[1])[1]
}

fn build_details_title_spans(traffic: &Traffic, selected: usize) -> Vec<Span<'static>> {
    let tabs = if traffic.websocket_id.is_some() {
        vec!["Request", "Response", "WebSocket"]
    } else if traffic.error.is_some() {
        vec!["Request", "Error"]
    } else {
        vec!["Request", "Response"]
    };
    let mut spans = vec![];
    for (i, tab) in tabs.into_iter().enumerate() {
        let mut span = Span::raw(format!(" {tab} "));
        if i == selected {
            span = span.style(SELECTED_STYLE)
        }
        spans.push(span);
        if i != spans.len() - 1 {
            spans.push(Span::raw(" / "));
        }
    }
    spans
}

fn build_details_head_lines(traffic: &Traffic) -> Vec<Line<'_>> {
    let mut lines = vec![];
    lines.push(Line::raw(format!("{} {}", traffic.method, traffic.uri)));
    let mut head_parts = vec![];
    if let Some(version) = &traffic.http_version {
        head_parts.push(version.clone());
    }
    if let Some(code) = traffic.status.and_then(|v| StatusCode::from_u16(v).ok()) {
        head_parts.push(code.as_str().to_string());
        if let Some(reason) = code.canonical_reason() {
            head_parts.push(reason.to_string());
        }
    }
    lines.push(Line::raw(head_parts.join(" ")));
    lines
}

fn build_headers_lines(headers: Option<&Headers>, width: usize) -> Vec<Line<'_>> {
    let Some(headers) = headers else {
        return vec![];
    };
    let mut lines = vec!["".into(), build_horizontal_line("HEADERS", width as _)];
    for header in &headers.items {
        lines.push(Line::raw(format!("{}: {}", header.name, header.value)));
    }
    lines
}

fn build_body_lines<'a>(
    body: Option<&'a Body>,
    title: &'static str,
    width: usize,
) -> Vec<Line<'a>> {
    let Some(body) = body else {
        return vec![];
    };
    let mut lines = vec!["".into(), build_horizontal_line(title, width)];
    if body.is_utf8() {
        lines.extend(body.value.lines().map(Line::raw));
    } else {
        lines.push(Line::raw(&body.value).underlined());
    }
    lines
}

fn build_error_lines(error: &str, width: usize) -> Vec<Line<'_>> {
    let mut lines = vec!["".into(), build_horizontal_line("ERROR", width)];
    lines.push(Line::raw(error));
    lines
}

fn build_websocket_message_lines(message: &WebsocketMessage, width: usize) -> Vec<Line<'_>> {
    match message {
        WebsocketMessage::Error(error) => build_error_lines(error, width),
        WebsocketMessage::Data(data) => {
            let title = match data.server_to_client {
                true => "Server → Client",
                false => "Client → Server",
            };
            build_body_lines(Some(&data.body), title, width)
        }
    }
}

fn build_horizontal_line(title: &'static str, width: usize) -> Line<'static> {
    Line::from(vec![
        ">>>> ".into(),
        Span::raw(title).style(BOLD_STYLE),
        " <<<<".into(),
        "-".repeat(width.saturating_sub(title.width()).saturating_sub(10))
            .into(),
    ])
}

fn is_modified(key: &KeyEvent) -> bool {
    key.modifiers.intersects(
        KeyModifiers::CONTROL
            | KeyModifiers::ALT
            | KeyModifiers::SUPER
            | KeyModifiers::HYPER
            | KeyModifiers::META,
    )
}

fn is_plain_char(key: &KeyEvent, expected: char) -> bool {
    !is_modified(key) && matches!(key.code, KeyCode::Char(ch) if ch == expected)
}

fn is_char_ci(key: &KeyEvent, expected: char) -> bool {
    !is_modified(key) && matches!(key.code, KeyCode::Char(ch) if ch.eq_ignore_ascii_case(&expected))
}

fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
}

#[derive(Debug, Clone, PartialEq)]
enum View {
    Main,
    Details,
}

impl View {
    fn keybindings(&self) -> &[(&str, &str)] {
        match self {
            View::Main => &[
                ("↵", "Select"),
                ("↑↓/jk", "Navigate"),
                ("/", "Search"),
                ("c", "Copy"),
                ("e", "Export"),
                ("q/esc", "Quit"),
            ],
            View::Details => &[
                ("↹", "Tab"),
                ("↑↓", "Scroll"),
                ("PgUp/Dn", "Page"),
                ("n/p", "Next/Prev"),
                ("c/e", "Copy/Export"),
                ("q/esc", "Back"),
            ],
        }
    }
}

#[derive(Debug)]
enum Message {
    TrafficHead(TrafficHead),
    TrafficDetails(usize, Box<TrafficDetails>),
    SubscribedWebSocket(usize, Box<SubscribedWebSocket>),
    Info(String),
    Error(String),
}

type TrafficDetails = (Traffic, Option<Body>, Option<Body>);

type Notifier = (String, bool, u64); // (message, is_error, timeout_step)

#[derive(Debug, Clone, Copy, PartialEq)]
enum Popup {
    Copy(usize),
    Export(usize),
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Confirm {
    Quit,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::PrintMode;

    fn head(id: usize, uri: &str, websocket_id: Option<usize>) -> TrafficHead {
        TrafficHead {
            id,
            method: "GET".into(),
            uri: uri.into(),
            status: Some(200),
            size: Some(0),
            time: Some(0),
            mime: "text/plain".into(),
            websocket_id,
        }
    }

    fn test_app() -> App {
        let state = Arc::new(State::new(PrintMode::Nothing));
        let (message_tx, _) = mpsc::unbounded_channel();
        App::new(state, "127.0.0.1:8080", message_tx)
    }

    fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) {
        app.handle_event(event::Event::Key(KeyEvent::new(code, modifiers)));
    }

    fn press_plain(app: &mut App, ch: char) {
        press(app, KeyCode::Char(ch), KeyModifiers::NONE);
    }

    #[test]
    fn plain_keys_ignore_modifiers() {
        let mut app = test_app();
        app.traffics = vec![head(1, "/one", None), head(2, "/two", None)];

        press(&mut app, KeyCode::Char('e'), KeyModifiers::CONTROL);
        press(&mut app, KeyCode::Char('c'), KeyModifiers::ALT);
        assert!(app.current_popup.is_none());

        app.current_view = View::Details;
        press(&mut app, KeyCode::Char('n'), KeyModifiers::CONTROL);
        assert_eq!(app.selected_traffic_index, 0);

        press_plain(&mut app, 'e');
        assert!(matches!(app.current_popup, Some(Popup::Export(0))));
    }

    #[test]
    fn popup_is_modal() {
        let mut app = test_app();
        app.traffics = vec![head(1, "/one", Some(1)), head(2, "/two", None)];
        app.current_view = View::Details;
        app.details_tab_index = 1;
        app.current_popup = Some(Popup::Copy(0));

        press_plain(&mut app, 'n');
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        press_plain(&mut app, '/');
        assert_eq!(app.selected_traffic_index, 0);
        assert_eq!(app.details_tab_index, 1);
        assert!(!app.input_mode);

        press_plain(&mut app, 'j');
        assert!(matches!(app.current_popup, Some(Popup::Copy(1))));

        press_plain(&mut app, 'q');
        assert!(app.current_popup.is_none());
        assert!(app.current_confirm.is_none());

        app.current_view = View::Main;
        app.current_popup = Some(Popup::Copy(0));
        press_plain(&mut app, '/');
        assert!(!app.input_mode);
        assert!(app.current_popup.is_some());
    }

    #[test]
    fn ctrl_c_works_across_modes() {
        let mut app = test_app();
        app.input_mode = true;
        app.search_input = Input::new("draft".into());
        app.search_backup = "foo".into();

        press(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(!app.input_mode);
        assert_eq!(app.search_input.value(), "foo");
        assert!(matches!(app.current_confirm, Some(Confirm::Quit)));
        assert!(!app.should_quit);

        press(&mut app, KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert!(app.current_confirm.is_none());
        assert!(app.should_quit);
    }

    #[test]
    fn confirm_accepts_common_keys() {
        for (code, modifiers, should_quit) in [
            (KeyCode::Char('y'), KeyModifiers::NONE, true),
            (KeyCode::Char('Y'), KeyModifiers::SHIFT, true),
            (KeyCode::Char('n'), KeyModifiers::NONE, false),
            (KeyCode::Char('N'), KeyModifiers::SHIFT, false),
            (KeyCode::Char('q'), KeyModifiers::NONE, false),
            (KeyCode::Esc, KeyModifiers::NONE, false),
            (KeyCode::Enter, KeyModifiers::NONE, false),
        ] {
            let mut app = test_app();
            app.current_confirm = Some(Confirm::Quit);
            press(&mut app, code, modifiers);
            assert!(app.current_confirm.is_none());
            assert_eq!(app.should_quit, should_quit);
        }
    }

    #[test]
    fn input_escape_restores_previous_search() {
        let mut app = test_app();
        app.traffics = vec![head(1, "/foo", None), head(2, "/bar", None)];
        app.search_input = Input::new("foo".into());
        app.search();
        assert_eq!(app.filtered_traffics().len(), 1);

        press_plain(&mut app, '/');
        assert!(app.input_mode);
        press_plain(&mut app, 'x');
        assert_eq!(app.filtered_traffics().len(), 0);

        press(&mut app, KeyCode::Esc, KeyModifiers::NONE);
        assert!(!app.input_mode);
        assert_eq!(app.search_input.value(), "foo");
        assert_eq!(app.filtered_traffics().len(), 1);
    }

    #[test]
    fn details_tabs_support_websocket_and_reverse() {
        let mut app = test_app();
        app.traffics = vec![head(1, "/ws", Some(1))];
        app.current_view = View::Details;
        app.details_tab_index = 1;

        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.details_tab_index, 2);
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.details_tab_index, 0);
        press(&mut app, KeyCode::BackTab, KeyModifiers::SHIFT);
        assert_eq!(app.details_tab_index, 2);

        app.traffics = vec![head(1, "/http", None)];
        app.details_tab_index = 1;
        press(&mut app, KeyCode::Tab, KeyModifiers::NONE);
        assert_eq!(app.details_tab_index, 0);
        press(&mut app, KeyCode::BackTab, KeyModifiers::SHIFT);
        assert_eq!(app.details_tab_index, 1);
    }

    #[test]
    fn details_scroll_clamps_and_supports_paging() {
        let mut app = test_app();
        app.current_view = View::Details;
        app.details_scroll_size = Some(5);
        app.details_page_height = Some(2);

        press(&mut app, KeyCode::Up, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 0);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 1);
        press_plain(&mut app, 'k');
        assert_eq!(app.details_scroll_offset, 0);

        press(&mut app, KeyCode::End, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 5);
        press(&mut app, KeyCode::Down, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 5);
        press(&mut app, KeyCode::PageUp, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 3);
        press(&mut app, KeyCode::PageDown, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 5);
        press(&mut app, KeyCode::Home, KeyModifiers::NONE);
        assert_eq!(app.details_scroll_offset, 0);
    }
}
