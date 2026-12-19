//! The Settings window: what Taillight does by itself, the addresses that bypass the exit node, and the
//! account. A change counts at once; there is no Save button.

use std::{
    cell::{Cell, RefCell},
    sync::{Arc, mpsc::Sender},
    thread,
};

use block2::RcBlock;
use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{AnyObject, ProtocolObject},
    sel,
};
use objc2_app_kit::{
    NSAccessibility, NSAlert, NSAlertFirstButtonReturn, NSBorderType, NSButton, NSColor,
    NSControlStateValueOff, NSControlStateValueOn, NSControlTextEditingDelegate, NSImage,
    NSImageView, NSLayoutConstraint, NSModalResponse, NSScrollView, NSSegmentSwitchTracking,
    NSSegmentedControl, NSStackView, NSSwitch, NSTableCellView, NSTableColumn, NSTableView,
    NSTableViewDataSource, NSTableViewDelegate, NSTableViewStyle, NSTextField, NSTextFieldDelegate,
    NSUserInterfaceLayoutOrientation as Orientation, NSView, NSWindow,
};
use objc2_foundation::{
    NSArray, NSIndexSet, NSNotification, NSObject, NSObjectProtocol, NSSize, NSString, ns_string,
};

use crate::{
    views::{
        MARGIN, TEXT, Weight, detail, fill, font, label, on_main, same_width, separator, spacer,
        stack, triangle,
    },
    windows::{self, Watch},
};

/// How wide the window's contents are, and the sentences beside a switch.
const WIDTH: f64 = 440.0;
const SENTENCE: f64 = 370.0;
/// The bypass list's height: about five rows.
const LIST_HEIGHT: f64 = 124.0;
/// Between a setting's name and its sentence, and between settings.
const CLOSE: f64 = 3.0;
const APART: f64 = 14.0;

/// What the window shows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsView {
    /// Whether macOS opens Taillight at login.
    pub open_at_login: bool,
    /// Whether the tailnet's DNS is used.
    pub dns: bool,
    /// Whether other devices' subnet routes are used.
    pub routes: bool,
    /// The bypass list, as written.
    pub bypass: Vec<String>,
    /// The account this Mac is signed in with, or that there is none.
    pub account: String,
    /// A sentence below the account; empty for nothing.
    pub account_detail: String,
    /// The question before signing out; `None` while signing out can't be done.
    pub sign_out: Option<Question>,
}

/// What is asked before something that cuts connections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Question {
    /// The question itself.
    pub title: String,
    /// What will happen.
    pub detail: String,
}

/// A change the user made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsChange {
    /// Have macOS open Taillight at login, or not.
    OpenAtLogin(bool),
    /// Use the tailnet's DNS, or not.
    Dns(bool),
    /// Use other devices' subnet routes, or not.
    Routes(bool),
    /// Put this on the bypass list.
    AddBypass(String),
    /// Take this off the bypass list.
    RemoveBypass(String),
    /// Put `new` where `old` was on the bypass list.
    ReplaceBypass {
        /// The entry as it was.
        old: String,
        /// As the user wrote it.
        new: String,
    },
    /// Sign out.
    SignOut,
}

/// Where the window gets the settings and takes its changes. Called off the main thread.
pub trait SettingsSource: Send + Sync + 'static {
    /// The settings now.
    fn settings(&self) -> Result<SettingsView, String>;
    /// Makes a change. The answer is a sentence to show, if there is one, or why it failed.
    fn change(&self, change: SettingsChange) -> Result<Option<String>, String>;
}

/// The window's controls.
struct Controls {
    window: Retained<NSWindow>,
    login: Retained<NSSwitch>,
    dns: Retained<NSSwitch>,
    routes: Retained<NSSwitch>,
    table: Retained<NSTableView>,
    edit: Retained<NSSegmentedControl>,
    account: Retained<NSTextField>,
    account_detail: Retained<NSTextField>,
    sign_out: Retained<NSButton>,
    /// Beside + and −.
    about_list: Message,
    /// At the foot of the window.
    about_rest: Message,
}

/// A place for a sentence, with the triangle if something went wrong.
struct Message {
    row: Retained<NSStackView>,
    triangle: Retained<NSImageView>,
    text: Retained<NSTextField>,
}

impl Message {
    /// An empty one, its text at most `width` wide.
    fn new(main: MainThreadMarker, width: f64) -> Self {
        let (triangle, text) = (triangle(main), detail(main, "", width));
        let row = stack(main, Orientation::Horizontal, 6.0, &[&triangle, &text]);
        row.setHidden(true);
        Message {
            row,
            triangle,
            text,
        }
    }

    fn show(&self, said: Said) {
        let (text, failed) = match &said {
            None => ("", false),
            Some(Ok(text)) => (text.as_str(), false),
            Some(Err(text)) => (text.as_str(), true),
        };
        self.row.setHidden(text.is_empty());
        self.triangle.setHidden(!failed);
        self.text.setStringValue(&NSString::from_str(text));
        self.text.setTextColor(Some(&*if failed {
            NSColor::labelColor()
        } else {
            NSColor::secondaryLabelColor()
        }));
    }
}

/// What to say about a change: nothing, a sentence, or why it failed.
type Said = Option<Result<String, String>>;

/// What a sentence is about, which is where it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum About {
    List,
    Rest,
}

impl About {
    fn of(change: &SettingsChange) -> Self {
        match change {
            SettingsChange::AddBypass(_)
            | SettingsChange::RemoveBypass(_)
            | SettingsChange::ReplaceBypass { .. } => About::List,
            SettingsChange::OpenAtLogin(_)
            | SettingsChange::Dns(_)
            | SettingsChange::Routes(_)
            | SettingsChange::SignOut => About::Rest,
        }
    }
}

/// The window and what it shows.
pub(crate) struct Model {
    source: Arc<dyn SettingsSource>,
    /// Tells the menu to ask for its state.
    changed: Sender<()>,
    controls: RefCell<Option<Controls>>,
    view: RefCell<SettingsView>,
    /// Whether the list's last row is a new one, still empty.
    adding: Cell<bool>,
    /// How often the settings were asked for: only the last answer is shown.
    asked: Cell<u64>,
}

thread_local! {
    static UI: RefCell<Option<(Retained<Target>, Retained<Watch>)>> = const { RefCell::new(None) };
}

define_class!(
    /// Takes the controls' actions and gives the list its rows.
    // SAFETY: NSObject may be subclassed, and Target does not implement Drop.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = Model]
    struct Target;

    impl Target {
        // SAFETY: action methods, as the controls call them.
        #[unsafe(method(turnLogin:))]
        fn turn_login(&self, sender: &NSSwitch) {
            self.change(SettingsChange::OpenAtLogin(is_on(sender)));
        }

        #[unsafe(method(turnDns:))]
        fn turn_dns(&self, sender: &NSSwitch) {
            self.change(SettingsChange::Dns(is_on(sender)));
        }

        #[unsafe(method(turnRoutes:))]
        fn turn_routes(&self, sender: &NSSwitch) {
            self.change(SettingsChange::Routes(is_on(sender)));
        }

        #[unsafe(method(editList:))]
        fn edit_list(&self, sender: &NSSegmentedControl) {
            if sender.selectedSegment() == 0 {
                self.add_row();
            } else {
                self.remove_row();
            }
        }

        #[unsafe(method(signOut:))]
        fn sign_out(&self, _sender: &NSButton) {
            self.ask_to_sign_out();
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}

    // SAFETY: the methods have the types the protocols declare.
    unsafe impl NSTableViewDataSource for Target {
        #[unsafe(method(numberOfRowsInTableView:))]
        fn number_of_rows(&self, _table: &NSTableView) -> isize {
            let model = self.ivars();
            let rows = model.view.borrow().bypass.len() + usize::from(model.adding.get());
            isize::try_from(rows).unwrap_or(isize::MAX)
        }
    }

    // SAFETY: as above.
    unsafe impl NSControlTextEditingDelegate for Target {
        #[unsafe(method(controlTextDidEndEditing:))]
        fn text_did_end_editing(&self, notification: &NSNotification) {
            let field = notification.object().and_then(|o| o.downcast::<NSTextField>().ok());
            if let Some(field) = field {
                self.row_edited(&field);
            }
        }
    }

    // SAFETY: as above.
    unsafe impl NSTextFieldDelegate for Target {}

    // SAFETY: as above.
    unsafe impl NSTableViewDelegate for Target {
        #[unsafe(method_id(tableView:viewForTableColumn:row:))]
        fn view_for_row(
            &self,
            _table: &NSTableView,
            _column: Option<&NSTableColumn>,
            row: isize,
        ) -> Option<Retained<NSView>> {
            let field = label(self.mtm(), &self.entry(row).unwrap_or_default(), TEXT, Weight::Regular);
            field.setEditable(true);
            field.setPlaceholderString(Some(ns_string!("17.0.0.0/8")));
            field.setAccessibilityLabel(Some(ns_string!("Address")));
            // SAFETY: the target lives as long as the app.
            unsafe { field.setDelegate(Some(ProtocolObject::from_ref(self))) };
            // In the middle of the row's height; the cell tells the table which text to edit.
            let cell = NSTableCellView::new(self.mtm());
            field.setTranslatesAutoresizingMaskIntoConstraints(false);
            cell.addSubview(&field);
            // SAFETY: the field is in the cell, which keeps it.
            unsafe { cell.setTextField(Some(&field)) };
            NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
                field.centerYAnchor().constraintEqualToAnchor(&cell.centerYAnchor()),
                field.leadingAnchor().constraintEqualToAnchor(&cell.leadingAnchor()),
                field.trailingAnchor().constraintEqualToAnchor(&cell.trailingAnchor()),
            ]));
            Some(Retained::into_super(cell))
        }

        #[unsafe(method(tableViewSelectionDidChange:))]
        fn selection_did_change(&self, _: &NSNotification) {
            self.enable_remove();
        }
    }
);

fn is_on(switch: &NSSwitch) -> bool {
    switch.state() == NSControlStateValueOn
}

fn set_on(switch: &NSSwitch, on: bool) {
    switch.setState(if on {
        NSControlStateValueOn
    } else {
        NSControlStateValueOff
    });
}

/// Runs `f` with the window's target, if the window has been opened.
fn with_target(f: impl FnOnce(&Target)) {
    let target = UI.with(|ui| ui.borrow().as_ref().map(|(target, _)| target.clone()));
    if let Some(target) = target {
        f(&target);
    }
}

impl Target {
    /// The list's entry in `row`; `None` for the new one.
    fn entry(&self, row: isize) -> Option<String> {
        let row = usize::try_from(row).ok()?;
        self.ivars().view.borrow().bypass.get(row).cloned()
    }

    fn with_controls(&self, f: impl FnOnce(&Controls)) {
        if let Some(controls) = self.ivars().controls.borrow().as_ref() {
            f(controls);
        }
    }

    /// Asks the source for the settings and shows them, and what there is to say.
    fn reload(&self, about: About, said: Said) {
        let source = self.ivars().source.clone();
        let asked = self.ivars().asked.get() + 1;
        self.ivars().asked.set(asked);
        thread::spawn(move || {
            let settings = source.settings();
            on_main(move |_| {
                with_target(|target| match settings {
                    Ok(view) => {
                        if target.ivars().asked.get() == asked {
                            target.show(view);
                        }
                        target.say(about, said);
                    }
                    Err(problem) => target.say(About::Rest, Some(Err(problem))),
                });
            });
        });
    }

    /// Makes `change` off the main thread, then shows the settings as they are.
    fn change(&self, change: SettingsChange) {
        let source = self.ivars().source.clone();
        let changed = self.ivars().changed.clone();
        let about = About::of(&change);
        thread::spawn(move || {
            let said = source.change(change).transpose();
            // Without a receiver the app is quitting.
            let _ = changed.send(());
            on_main(move |_| with_target(|target| target.reload(about, said)));
        });
    }

    /// Puts `view` into the controls. Leaves the list alone while a row is being edited.
    fn show(&self, view: SettingsView) {
        let before = self.ivars().view.replace(view.clone());
        self.with_controls(|controls| {
            set_on(&controls.login, view.open_at_login);
            set_on(&controls.dns, view.dns);
            set_on(&controls.routes, view.routes);
            controls
                .account
                .setStringValue(&NSString::from_str(&view.account));
            controls
                .account_detail
                .setStringValue(&NSString::from_str(&view.account_detail));
            controls
                .account_detail
                .setHidden(view.account_detail.is_empty());
            controls.sign_out.setEnabled(view.sign_out.is_some());
        });
        if before.bypass != view.bypass && !self.ivars().adding.get() {
            self.with_controls(|controls| controls.table.reloadData());
        }
        self.enable_remove();
    }

    /// Shows what there is to say where it belongs, and has VoiceOver say it.
    fn say(&self, about: About, said: Said) {
        self.with_controls(|controls| {
            if let Some(Ok(text) | Err(text)) = &said {
                announce(&controls.window, text);
            }
            match about {
                About::List => controls.about_list.show(said),
                About::Rest => controls.about_rest.show(said),
            }
        });
    }

    fn enable_remove(&self) {
        self.with_controls(|controls| {
            let on = self.entry(controls.table.selectedRow()).is_some();
            controls.edit.setEnabled_forSegment(on, 1);
        });
    }

    /// Adds an empty row and starts editing it.
    fn add_row(&self) {
        if self.ivars().adding.replace(true) {
            return;
        }
        let table = self
            .ivars()
            .controls
            .borrow()
            .as_ref()
            .map(|controls| controls.table.clone());
        let Some(table) = table else { return };
        table.reloadData();
        let row = table.numberOfRows() - 1;
        if let Ok(index) = usize::try_from(row) {
            table.selectRowIndexes_byExtendingSelection(
                &NSIndexSet::indexSetWithIndex(index),
                false,
            );
            table.scrollRowToVisible(row);
            table.editColumn_row_withEvent_select(0, row, None, true);
        }
    }

    fn remove_row(&self) {
        let mut entry = None;
        self.with_controls(|controls| entry = self.entry(controls.table.selectedRow()));
        if let Some(entry) = entry {
            self.change(SettingsChange::RemoveBypass(entry));
        }
    }

    /// A row's text is done: an empty one stays what it was, a new or other one is a change.
    fn row_edited(&self, field: &NSTextField) {
        let mut row = -1;
        self.with_controls(|controls| row = controls.table.rowForView(field));
        if row < 0 {
            // The list was drawn again, so whose text this was is not known.
            return;
        }
        let new = field.stringValue().to_string().trim().to_string();
        let old = self.entry(row);
        self.ivars().adding.set(false);
        match edited(old, new) {
            Some(change) => {
                self.change(change);
                // What was refused goes away; what was taken comes back with the settings.
                on_main(|_| with_target(Target::redraw_list));
            }
            None => on_main(|_| with_target(Target::redraw_list)),
        }
    }

    fn redraw_list(&self) {
        self.with_controls(|controls| controls.table.reloadData());
        self.enable_remove();
    }

    /// Asks before signing out, saying what it ends.
    fn ask_to_sign_out(&self) {
        let Some(question) = self.ivars().view.borrow().sign_out.clone() else {
            return;
        };
        let alert = sign_out_alert(self.mtm(), &question);
        let done = RcBlock::new(|answer: NSModalResponse| {
            if answer == NSAlertFirstButtonReturn {
                with_target(|target| target.change(SettingsChange::SignOut));
            }
        });
        self.with_controls(|controls| {
            alert.beginSheetModalForWindow_completionHandler(&controls.window, Some(&done));
        });
    }
}

/// The change that a row's new text makes, if it makes one.
fn edited(old: Option<String>, new: String) -> Option<SettingsChange> {
    match old {
        _ if new.is_empty() => None,
        Some(old) if old == new => None,
        Some(old) => Some(SettingsChange::ReplaceBypass { old, new }),
        None => Some(SettingsChange::AddBypass(new)),
    }
}

/// The question before signing out. Return does nothing, so that nobody signs out by accident;
/// Escape cancels.
fn sign_out_alert(main: MainThreadMarker, question: &Question) -> Retained<NSAlert> {
    let alert = NSAlert::new(main);
    alert.setMessageText(&NSString::from_str(&question.title));
    alert.setInformativeText(&NSString::from_str(&question.detail));
    let sign_out = alert.addButtonWithTitle(ns_string!("Sign Out"));
    sign_out.setHasDestructiveAction(true);
    sign_out.setKeyEquivalent(ns_string!(""));
    let cancel = alert.addButtonWithTitle(ns_string!("Cancel"));
    cancel.setKeyEquivalent(ns_string!("\u{1b}"));
    alert.window().setInitialFirstResponder(Some(&cancel));
    alert
}

/// Has VoiceOver say `text`.
fn announce(window: &NSWindow, text: &str) {
    use objc2_app_kit::{
        NSAccessibilityAnnouncementKey, NSAccessibilityAnnouncementRequestedNotification,
        NSAccessibilityPostNotificationWithUserInfo, NSAccessibilityPriorityKey,
        NSAccessibilityPriorityLevel,
    };
    use objc2_foundation::{NSDictionary, NSNumber};
    let text = NSString::from_str(text);
    // Otherwise what VoiceOver says of the list, which changes at the same time, can drown it.
    let high = NSNumber::new_isize(NSAccessibilityPriorityLevel::High.0);
    // SAFETY: the notification's own keys, with the string and the number they ask for, from a window.
    unsafe {
        let info = NSDictionary::from_slices(
            &[NSAccessibilityAnnouncementKey, NSAccessibilityPriorityKey],
            &[&*text as &AnyObject, &*high as &AnyObject],
        );
        NSAccessibilityPostNotificationWithUserInfo(
            window,
            NSAccessibilityAnnouncementRequestedNotification,
            Some(&info),
        );
    }
}

/// Opens the Settings window, or brings it to the front. `changed` tells the menu to ask for its state.
pub(crate) fn open(main: MainThreadMarker, source: Arc<dyn SettingsSource>, changed: Sender<()>) {
    if UI.with(|ui| ui.borrow().is_none()) {
        let made = build(main, source, changed);
        UI.with(|ui| *ui.borrow_mut() = Some(made));
    }
    with_target(|target| {
        let window = target
            .ivars()
            .controls
            .borrow()
            .as_ref()
            .map(|controls| controls.window.clone());
        if let Some(window) = window {
            if !window.isVisible() {
                target.say(About::List, None);
            }
            // It asks for the settings as it comes to the front.
            windows::open(main, &window);
        }
    });
}

/// Asks the question before signing out, as the button does: for looking at the design.
#[cfg(debug_assertions)]
pub(crate) fn ask_to_sign_out() {
    with_target(Target::ask_to_sign_out);
}

/// Chooses the list's second entry and adds `entry`, as the user does: for looking at the design.
#[cfg(debug_assertions)]
pub(crate) fn add_to_list(entry: String) {
    with_target(|target| {
        target.with_controls(|controls| {
            controls
                .table
                .selectRowIndexes_byExtendingSelection(&NSIndexSet::indexSetWithIndex(1), false);
        });
        target.change(SettingsChange::AddBypass(entry));
    });
}

/// Shows `view` in the open window: for looking at the design.
#[cfg(debug_assertions)]
pub(crate) fn look_at(view: SettingsView) {
    with_target(|target| {
        target.show(view);
        target.say(About::List, None);
    });
}

/// A setting: its name, a sentence, and its switch at the right.
fn row(
    main: MainThreadMarker,
    name: &str,
    sentence: &str,
    target: &Target,
    action: objc2::runtime::Sel,
) -> (Retained<NSView>, Retained<NSSwitch>) {
    let switch = NSSwitch::new(main);
    // SAFETY: the target has the action, and lives as long as the app.
    unsafe {
        switch.setTarget(Some(target as &AnyObject));
        switch.setAction(Some(action));
    }
    switch.setAccessibilityLabel(Some(&NSString::from_str(name)));
    switch.setAccessibilityHelp(Some(&NSString::from_str(sentence)));
    let words = stack(
        main,
        Orientation::Vertical,
        CLOSE,
        &[
            &label(main, name, TEXT, Weight::Regular),
            &detail(main, sentence, SENTENCE),
        ],
    );
    let row = stack(
        main,
        Orientation::Horizontal,
        8.0,
        &[&words, &spacer(main), &switch],
    );
    (Retained::into_super(row), switch)
}

fn build(
    main: MainThreadMarker,
    source: Arc<dyn SettingsSource>,
    changed: Sender<()>,
) -> (Retained<Target>, Retained<Watch>) {
    let this = Target::alloc(main).set_ivars(Model {
        source,
        changed,
        controls: RefCell::default(),
        view: RefCell::default(),
        adding: Cell::new(false),
        asked: Cell::new(0),
    });
    // SAFETY: NSObject's init, on a fresh object.
    let target: Retained<Target> = unsafe { msg_send![super(this), init] };

    let (login_row, login) = row(
        main,
        "Open at Login",
        "Taillight is in the menu bar when you log in.",
        &target,
        sel!(turnLogin:),
    );
    let (dns_row, dns) = row(
        main,
        "Use Your Network’s DNS",
        "Your devices’ names work, such as home-nas, and so do the DNS servers your network sets.",
        &target,
        sel!(turnDns:),
    );
    let (routes_row, routes) = row(
        main,
        "Use Subnet Routes",
        "Reach whole networks through a device of yours, such as the printers at home.",
        &target,
        sel!(turnRoutes:),
    );

    let (list, table, edit) = bypass_list(main, &target);
    let about_list = Message::new(main, WIDTH - 90.0);
    let below_list = stack(
        main,
        Orientation::Horizontal,
        10.0,
        &[&edit, &about_list.row],
    );
    let bypass = stack(
        main,
        Orientation::Vertical,
        8.0,
        &[
            &stack(
                main,
                Orientation::Vertical,
                CLOSE,
                &[
                    &label(main, "Skip the Exit Node", TEXT, Weight::Regular),
                    &detail(
                        main,
                        "These addresses are reached directly while an exit node is on. “local” is \
                         the network this Mac is on.",
                        WIDTH,
                    ),
                ],
            ),
            &list,
            &below_list,
        ],
    );

    let account = label(main, "", TEXT, Weight::Regular);
    let account_detail = detail(main, "", 300.0);
    // SAFETY: the target has the action, and lives as long as the app.
    let sign_out = unsafe {
        NSButton::buttonWithTitle_target_action(
            ns_string!("Sign Out…"),
            Some(&target as &AnyObject),
            Some(sel!(signOut:)),
            main,
        )
    };
    let account_row = stack(
        main,
        Orientation::Horizontal,
        8.0,
        &[
            &stack(
                main,
                Orientation::Vertical,
                CLOSE,
                &[&account, &account_detail],
            ),
            &spacer(main),
            &sign_out,
        ],
    );

    let about_rest = Message::new(main, WIDTH - 24.0);

    let lines = [separator(main), separator(main)];
    let rows: [&NSView; 8] = [
        &login_row,
        &dns_row,
        &routes_row,
        &lines[0],
        &bypass,
        &lines[1],
        &account_row,
        &about_rest.row,
    ];
    let all = stack(main, Orientation::Vertical, APART, &rows);
    let stretch: [&NSView; 7] = [
        &login_row,
        &dns_row,
        &routes_row,
        &lines[0],
        &bypass,
        &lines[1],
        &account_row,
    ];
    for view in stretch {
        same_width(view, &all);
    }
    same_width(&list, &bypass);
    all.widthAnchor()
        .constraintEqualToConstant(WIDTH)
        .setActive(true);

    let (window, watch) = windows::window(
        main,
        "Taillight Settings",
        "Settings",
        NSSize::new(WIDTH + 2.0 * MARGIN, 480.0),
        false,
        || with_target(|target| target.reload(About::Rest, None)),
    );
    if let Some(content) = window.contentView() {
        fill(&content, &all, MARGIN);
    }
    target.ivars().controls.replace(Some(Controls {
        window,
        login,
        dns,
        routes,
        table,
        edit,
        account,
        account_detail,
        sign_out,
        about_list,
        about_rest,
    }));
    target.enable_remove();
    (target, watch)
}

/// The bypass list, and the + and − below it.
fn bypass_list(
    main: MainThreadMarker,
    target: &Target,
) -> (
    Retained<NSScrollView>,
    Retained<NSTableView>,
    Retained<NSSegmentedControl>,
) {
    let table = NSTableView::new(main);
    let column =
        NSTableColumn::initWithIdentifier(NSTableColumn::alloc(main), ns_string!("address"));
    table.addTableColumn(&column);
    table.setHeaderView(None);
    table.setStyle(NSTableViewStyle::FullWidth);
    table.setFont(Some(&font(TEXT, Weight::Regular)));
    table.setAccessibilityLabel(Some(ns_string!("Addresses that skip the exit node")));
    // SAFETY: the target lives as long as the app.
    unsafe {
        table.setDataSource(Some(ProtocolObject::from_ref(target)));
        table.setDelegate(Some(ProtocolObject::from_ref(target)));
    }
    let scroll = NSScrollView::new(main);
    scroll.setDocumentView(Some(&table));
    scroll.setHasVerticalScroller(true);
    scroll.setBorderType(NSBorderType::BezelBorder);
    scroll
        .heightAnchor()
        .constraintEqualToConstant(LIST_HEIGHT)
        .setActive(true);

    let image = |symbol: &str, words: &str| {
        NSImage::imageWithSystemSymbolName_accessibilityDescription(
            &NSString::from_str(symbol),
            Some(&NSString::from_str(words)),
        )
        .expect("a symbol of macOS")
    };
    let images = NSArray::from_retained_slice(&[
        image("plus", "Add address"),
        image("minus", "Remove address"),
    ]);
    // SAFETY: the target has the action, and lives as long as the app.
    let edit = unsafe {
        NSSegmentedControl::segmentedControlWithImages_trackingMode_target_action(
            &images,
            NSSegmentSwitchTracking::Momentary,
            Some(target as &AnyObject),
            Some(sel!(editList:)),
            main,
        )
    };
    for (index, words) in ["Add an address", "Remove the selected address"]
        .into_iter()
        .enumerate()
    {
        edit.setToolTip_forSegment(Some(&NSString::from_str(words)), index as isize);
    }
    (scroll, table, edit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_another_text_is_a_change() {
        let old = || Some("17.0.0.0/8".to_string());
        assert_eq!(edited(old(), "17.0.0.0/8".into()), None);
        assert_eq!(edited(old(), String::new()), None);
        assert_eq!(edited(None, String::new()), None);
        assert_eq!(
            edited(None, "local".into()),
            Some(SettingsChange::AddBypass("local".into()))
        );
        assert_eq!(
            edited(old(), "18.0.0.0/8".into()),
            Some(SettingsChange::ReplaceBypass {
                old: "17.0.0.0/8".into(),
                new: "18.0.0.0/8".into()
            })
        );
    }
}
