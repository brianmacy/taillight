//! The Settings window. *General* has what Taillight does by itself and the account, *Exit Nodes* how
//! internet traffic leaves, *Updates* how Taillight updates itself. A change counts at once; there is no Save button.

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
    NSAccessibility, NSAlert, NSAlertFirstButtonReturn, NSBorderType, NSBox, NSButton, NSColor,
    NSControlSize, NSControlStateValueOff, NSControlStateValueOn, NSControlTextEditingDelegate,
    NSImage, NSImageView, NSLayoutConstraint, NSMenuItem, NSModalResponse, NSPopUpButton,
    NSScrollView, NSSegmentSwitchTracking, NSSegmentedControl, NSStackView, NSSwitch,
    NSTableCellView, NSTableColumn, NSTableView, NSTableViewDataSource, NSTableViewDelegate,
    NSTableViewStyle, NSTextField, NSTextFieldDelegate, NSToolbar, NSToolbarDelegate,
    NSToolbarItem, NSToolbarItemIdentifier, NSUserInterfaceLayoutOrientation as Orientation,
    NSView, NSWindow, NSWindowToolbarStyle,
};
use objc2_foundation::{
    NSArray, NSIndexSet, NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString, ns_string,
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
/// The sentences beside a pop-up button.
const BESIDE_POP_UP: f64 = 250.0;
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
    /// Whether other devices' subnet routes are used.
    pub routes: bool,
    /// What can be chosen as the exit node.
    pub exit_nodes: Vec<ExitChoice>,
    /// Whether an exit node is wanted. Without one the other settings about it can't be changed.
    pub exit_node_wanted: bool,
    /// What the choice does, as a sentence.
    pub exit_node_detail: String,
    /// Whether Taillight moves to a better exit node.
    pub move_to_better: bool,
    /// Whether it has others to move to, so that this can be changed.
    pub can_move: bool,
    /// Whether internet traffic is blocked while no exit node works.
    pub block_without: bool,
    /// The bypass list, as written.
    pub bypass: Vec<String>,
    /// The account this Mac is signed in with, or that there is none.
    pub account: String,
    /// A sentence below the account; empty for nothing.
    pub account_detail: String,
    /// The question before signing out; `None` while signing out can't be done.
    pub sign_out: Option<Question>,
    /// Whether the button signs in instead: this Mac is not signed in.
    pub sign_in: bool,
    /// Updates of Taillight.
    pub updates: UpdatesView,
}

/// What the window shows about updates.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdatesView {
    /// Where Taillight is with them.
    pub title: String,
    /// A sentence below it.
    pub sentence: String,
    /// Whether something went wrong.
    pub failed: bool,
    /// What can be done, and the button's title. Without it this copy can't be updated, and the switches don't show.
    pub button: Option<(String, SettingsChange)>,
    /// Whether something is going on, so that the button has to wait.
    pub busy: bool,
    /// Whether Taillight looks for updates by itself.
    pub check: Toggle,
    /// Whether it installs them by itself.
    pub install: Toggle,
}

/// A switch that may not be the user's to turn.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Toggle {
    /// Whether it is on.
    pub on: bool,
    /// Whether the user can turn it.
    pub enabled: bool,
    /// The sentence below its name.
    pub sentence: String,
}

/// What can be chosen as the exit node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitChoice {
    /// What it is called.
    pub title: String,
    /// What the settings then say: names in the order they are tried.
    pub wanted: Vec<String>,
    /// Whether it is the one chosen.
    pub chosen: bool,
    /// Whether it can be chosen now.
    pub enabled: bool,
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
    /// Use other devices' subnet routes, or not.
    Routes(bool),
    /// Use these exit nodes, in order; none if empty.
    ExitNodes(Vec<String>),
    /// Let Taillight move to a better exit node, or not.
    MoveToBetter(bool),
    /// Block internet traffic while no exit node works, or let it go directly.
    BlockWithout(bool),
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
    /// Open the sign-in page, as *Sign In…* in the menu does.
    SignIn,
    /// Look for updates now.
    CheckNow,
    /// Install the update that is ready.
    InstallUpdate,
    /// Look for updates once a day, or not.
    CheckForUpdates(bool),
    /// Install them without asking, or not.
    InstallUpdates(bool),
}

/// Where the window gets the settings and takes its changes. Called off the main thread.
pub trait SettingsSource: Send + Sync + 'static {
    /// The settings now.
    fn settings(&self) -> Result<SettingsView, String>;
    /// Makes a change. The answer is a sentence to show, if there is one, or why it failed.
    fn change(&self, change: SettingsChange) -> Result<Option<String>, String>;
}

/// The window's pages.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Page {
    /// What Taillight does by itself, and the account.
    #[default]
    General,
    /// How internet traffic leaves.
    ExitNodes,
    /// How Taillight updates itself.
    Updates,
}

impl Page {
    const ALL: [Page; 3] = [Page::General, Page::ExitNodes, Page::Updates];

    /// Its name in the toolbar, which also identifies it there.
    fn name(self) -> &'static str {
        match self {
            Page::General => "General",
            Page::ExitNodes => "Exit Nodes",
            Page::Updates => "Updates",
        }
    }

    fn symbol(self) -> &'static str {
        match self {
            Page::General => "gearshape",
            Page::ExitNodes => "arrow.up.right.circle",
            Page::Updates => "arrow.triangle.2.circlepath",
        }
    }
}

/// The window's controls.
struct Controls {
    window: Retained<NSWindow>,
    /// In the order of [`Page::ALL`]; one of them shows.
    pages: [Retained<NSStackView>; 3],
    login: Retained<NSSwitch>,
    routes: Retained<NSSwitch>,
    exit_node: Retained<NSPopUpButton>,
    /// Below *Exit Node*: says why the rest is disabled.
    about_exit_node: Retained<NSTextField>,
    better: Retained<NSSwitch>,
    without: Retained<NSPopUpButton>,
    /// The words of the settings that count only with an exit node, and the sentences below them.
    better_words: Words,
    without_words: Words,
    list_words: Words,
    table: Retained<NSTableView>,
    edit: Retained<NSSegmentedControl>,
    account: Retained<NSTextField>,
    account_detail: Retained<NSTextField>,
    sign_out: Retained<NSButton>,
    update: UpdateControls,
    /// Beside + and −.
    about_list: Message,
    /// At the foot of the window.
    about_rest: Message,
}

/// The controls about updates.
struct UpdateControls {
    triangle: Retained<NSImageView>,
    words: Words,
    button: Retained<NSButton>,
    /// The line above the switches.
    line: Retained<NSBox>,
    check: Automatic,
    install: Automatic,
}

/// A switch about updates, with its words.
struct Automatic {
    row: Retained<NSStackView>,
    words: Words,
    switch: Retained<NSSwitch>,
}

impl Automatic {
    fn new(main: MainThreadMarker, name: &str, switch: Retained<NSSwitch>) -> Self {
        let words = Words::new(main, name, "", SENTENCE);
        Automatic {
            row: row(main, &words, &switch),
            words,
            switch,
        }
    }

    fn show(&self, toggle: &Toggle, offered: bool) {
        self.row.setHidden(!offered);
        self.words.say(&toggle.sentence);
        self.switch
            .setAccessibilityHelp(Some(&NSString::from_str(&toggle.sentence)));
        set_on(&self.switch, toggle.on);
        self.switch.setEnabled(toggle.enabled);
    }
}

impl UpdateControls {
    fn show(&self, view: &UpdatesView) {
        self.triangle.setHidden(!view.failed);
        self.words
            .name
            .setStringValue(&NSString::from_str(&view.title));
        self.words.say(&view.sentence);
        let offered = view.button.is_some();
        self.button.setHidden(!offered);
        if let Some((title, _)) = &view.button {
            self.button.setTitle(&NSString::from_str(title));
        }
        self.button.setEnabled(!view.busy);
        self.line.setHidden(!offered);
        self.check.show(&view.check, offered);
        self.install.show(&view.install, offered);
    }
}

/// A setting's name and its sentence.
struct Words {
    name: Retained<NSTextField>,
    sentence: Retained<NSTextField>,
}

impl Words {
    fn new(main: MainThreadMarker, name: &str, sentence: &str, width: f64) -> Self {
        Words {
            name: label(main, name, TEXT, Weight::Regular),
            sentence: detail(main, sentence, width),
        }
    }

    fn view(&self, main: MainThreadMarker) -> Retained<NSStackView> {
        let both: [&NSView; 2] = [&self.name, &self.sentence];
        stack(main, Orientation::Vertical, CLOSE, &both)
    }

    fn say(&self, sentence: &str) {
        self.sentence.setStringValue(&NSString::from_str(sentence));
    }

    /// Shows whether the setting can be changed.
    fn enable(&self, on: bool) {
        let (name, sentence) = if on {
            (NSColor::labelColor(), NSColor::secondaryLabelColor())
        } else {
            let off = NSColor::disabledControlTextColor();
            (off.clone(), off)
        };
        self.name.setTextColor(Some(&name));
        self.sentence.setTextColor(Some(&sentence));
    }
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
            | SettingsChange::Routes(_)
            | SettingsChange::ExitNodes(_)
            | SettingsChange::MoveToBetter(_)
            | SettingsChange::BlockWithout(_)
            | SettingsChange::SignOut
            | SettingsChange::SignIn
            | SettingsChange::CheckNow
            | SettingsChange::InstallUpdate
            | SettingsChange::CheckForUpdates(_)
            | SettingsChange::InstallUpdates(_) => About::Rest,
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

        #[unsafe(method(turnRoutes:))]
        fn turn_routes(&self, sender: &NSSwitch) {
            self.change(SettingsChange::Routes(is_on(sender)));
        }

        #[unsafe(method(showPage:))]
        fn show_page(&self, sender: &NSToolbarItem) {
            let name = sender.itemIdentifier().to_string();
            if let Some(page) = Page::ALL.into_iter().find(|page| page.name() == name) {
                self.turn_to(page);
            }
        }

        #[unsafe(method(chooseExitNode:))]
        fn choose_exit_node(&self, sender: &NSPopUpButton) {
            let chosen = usize::try_from(sender.selectedTag()).ok();
            let wanted = chosen.and_then(|index| {
                let view = self.ivars().view.borrow();
                view.exit_nodes.get(index).map(|choice| choice.wanted.clone())
            });
            if let Some(wanted) = wanted {
                self.change(SettingsChange::ExitNodes(wanted));
            }
        }

        #[unsafe(method(turnBetter:))]
        fn turn_better(&self, sender: &NSSwitch) {
            self.change(SettingsChange::MoveToBetter(is_on(sender)));
        }

        #[unsafe(method(chooseWithout:))]
        fn choose_without(&self, sender: &NSPopUpButton) {
            self.change(SettingsChange::BlockWithout(sender.selectedTag() == BLOCK));
        }

        #[unsafe(method(editList:))]
        fn edit_list(&self, sender: &NSSegmentedControl) {
            if sender.selectedSegment() == 0 {
                self.add_row();
            } else {
                self.remove_row();
            }
        }

        #[unsafe(method(update:))]
        fn update(&self, _sender: &NSButton) {
            let button = self.ivars().view.borrow().updates.button.clone();
            if let Some((_, change)) = button {
                self.change(change);
            }
        }

        #[unsafe(method(turnCheck:))]
        fn turn_check(&self, sender: &NSSwitch) {
            self.change(SettingsChange::CheckForUpdates(is_on(sender)));
        }

        #[unsafe(method(turnInstall:))]
        fn turn_install(&self, sender: &NSSwitch) {
            self.change(SettingsChange::InstallUpdates(is_on(sender)));
        }

        #[unsafe(method(signOut:))]
        fn sign_out(&self, _sender: &NSButton) {
            let sign_in = self.ivars().view.borrow().sign_in;
            if sign_in {
                self.change(SettingsChange::SignIn);
            } else {
                self.ask_to_sign_out();
            }
        }
    }

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for Target {}

    // SAFETY: the methods have the types NSToolbarDelegate declares.
    unsafe impl NSToolbarDelegate for Target {
        #[unsafe(method_id(toolbar:itemForItemIdentifier:willBeInsertedIntoToolbar:))]
        fn toolbar_item(
            &self,
            _toolbar: &NSToolbar,
            name: &NSToolbarItemIdentifier,
            _inserted: bool,
        ) -> Option<Retained<NSToolbarItem>> {
            self.page_item(name)
        }

        #[unsafe(method_id(toolbarDefaultItemIdentifiers:))]
        fn toolbar_default(&self, _toolbar: &NSToolbar) -> Retained<NSArray<NSToolbarItemIdentifier>> {
            page_names()
        }

        #[unsafe(method_id(toolbarAllowedItemIdentifiers:))]
        fn toolbar_allowed(&self, _toolbar: &NSToolbar) -> Retained<NSArray<NSToolbarItemIdentifier>> {
            page_names()
        }

        #[unsafe(method_id(toolbarSelectableItemIdentifiers:))]
        fn toolbar_selectable(
            &self,
            _toolbar: &NSToolbar,
        ) -> Retained<NSArray<NSToolbarItemIdentifier>> {
            page_names()
        }
    }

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
            let on = self.ivars().view.borrow().exit_node_wanted;
            field.setEditable(on);
            if !on {
                field.setTextColor(Some(&NSColor::disabledControlTextColor()));
            }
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

/// The tags of what can happen while no exit node works.
const BLOCK: isize = 0;
const DIRECT: isize = 1;

fn page_names() -> Retained<NSArray<NSToolbarItemIdentifier>> {
    NSArray::from_retained_slice(&Page::ALL.map(|page| NSString::from_str(page.name())))
}

/// A symbol of macOS, with words for VoiceOver.
fn symbol(name: &str, words: &str) -> Retained<NSImage> {
    NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(name),
        Some(&NSString::from_str(words)),
    )
    .expect("a symbol of macOS")
}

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

    /// The toolbar's item `name`, which turns to its page.
    fn page_item(&self, name: &NSToolbarItemIdentifier) -> Option<Retained<NSToolbarItem>> {
        let page = (Page::ALL.into_iter()).find(|page| page.name() == name.to_string())?;
        let item = NSToolbarItem::initWithItemIdentifier(NSToolbarItem::alloc(self.mtm()), name);
        item.setLabel(name);
        item.setImage(Some(&symbol(page.symbol(), page.name())));
        // SAFETY: the target has the action, and lives as long as the app.
        unsafe {
            item.setTarget(Some(self as &AnyObject));
            item.setAction(Some(sel!(showPage:)));
        }
        Some(item)
    }

    /// Shows `page` and hides the others; the window takes its height.
    fn turn_to(&self, page: Page) {
        self.with_controls(|controls| {
            for (shown, view) in Page::ALL.into_iter().zip(&controls.pages) {
                view.setHidden(shown != page);
            }
            if let Some(toolbar) = controls.window.toolbar() {
                toolbar.setSelectedItemIdentifier(Some(&NSString::from_str(page.name())));
            }
            controls.about_rest.show(None);
            fit(controls);
        });
    }

    /// Asks the source for the settings and shows them, and what there is to say.
    fn reload(&self, about: About, said: Said) {
        self.load(move |target| target.say(about, said));
    }

    /// Asks the source for the settings and shows them, then does what comes after.
    fn load(&self, then: impl FnOnce(&Target) + Send + 'static) {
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
                        then(target);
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
            set_on(&controls.routes, view.routes);
            show_exit_nodes(controls, &view);
            controls
                .account
                .setStringValue(&NSString::from_str(&view.account));
            controls
                .account_detail
                .setStringValue(&NSString::from_str(&view.account_detail));
            controls
                .account_detail
                .setHidden(view.account_detail.is_empty());
            let title = if view.sign_in {
                "Sign In…"
            } else {
                "Sign Out…"
            };
            controls.sign_out.setTitle(&NSString::from_str(title));
            controls
                .sign_out
                .setEnabled(view.sign_out.is_some() || view.sign_in);
            if before.updates != view.updates {
                controls.update.show(&view.updates);
                fit(controls);
                // Checking and downloading end long after the click.
                if before.updates.busy && !view.updates.busy && controls.window.isVisible() {
                    announce(&controls.window, &view.updates.title);
                }
            }
        });
        let list_changed =
            before.bypass != view.bypass || before.exit_node_wanted != view.exit_node_wanted;
        if list_changed && !self.ivars().adding.get() {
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
            let wanted = self.ivars().view.borrow().exit_node_wanted;
            let chosen = self.entry(controls.table.selectedRow()).is_some();
            controls.edit.setEnabled_forSegment(wanted, 0);
            controls.edit.setEnabled_forSegment(wanted && chosen, 1);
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

/// Gives the window the height that its page needs, with its title bar where it was.
fn fit(controls: &Controls) {
    let Some(content) = controls.window.contentView() else {
        return;
    };
    content.layoutSubtreeIfNeeded();
    let old = controls.window.frame();
    let size = content.fittingSize();
    let mut new = controls
        .window
        .frameRectForContentRect(NSRect::new(NSPoint::new(0.0, 0.0), size));
    new.origin = NSPoint::new(
        old.origin.x,
        old.origin.y + old.size.height - new.size.height,
    );
    controls.window.setFrame_display(new, true);
}

/// Puts what `view` says about exit nodes into the controls, and disables what counts only with one.
fn show_exit_nodes(controls: &Controls, view: &SettingsView) {
    let wanted = view.exit_node_wanted;
    if let Some(menu) = controls.exit_node.menu() {
        menu.removeAllItems();
        menu.setAutoenablesItems(false);
        for (tag, choice) in (0..).zip(&view.exit_nodes) {
            let item = NSMenuItem::new(controls.window.mtm());
            item.setTitle(&NSString::from_str(&choice.title));
            item.setTag(tag);
            item.setEnabled(choice.enabled);
            menu.addItem(&item);
            if choice.chosen {
                controls.exit_node.selectItem(Some(&item));
            }
        }
    }
    let about = NSString::from_str(&view.exit_node_detail);
    controls.about_exit_node.setStringValue(&about);
    controls.exit_node.setAccessibilityHelp(Some(&about));
    set_on(&controls.better, view.move_to_better);
    controls.better.setEnabled(view.can_move);
    controls.better_words.enable(view.can_move);
    controls
        .without
        .selectItemWithTag(if view.block_without { BLOCK } else { DIRECT });
    controls.without.setEnabled(wanted);
    controls.without_words.enable(wanted);
    controls.list_words.enable(wanted);
    controls.table.setEnabled(wanted);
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

/// Opens the window at what it says about updates, and has the source look for one.
pub(crate) fn open_updates(
    main: MainThreadMarker,
    source: Arc<dyn SettingsSource>,
    changed: Sender<()>,
) {
    open(main, source, changed);
    with_target(|target| {
        target.turn_to(Page::Updates);
        target.change(SettingsChange::CheckNow);
    });
}

/// Has the window, if there is one, ask for the settings again. From any thread.
pub fn refresh() {
    on_main(|_| with_target(|target| target.load(|_| ())));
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

/// Shows `view` in the open window, at `page`: for looking at the design.
#[cfg(debug_assertions)]
pub(crate) fn look_at(view: SettingsView, page: Page) {
    with_target(|target| {
        target.turn_to(page);
        target.show(view);
        target.say(About::List, None);
    });
}

/// A setting: its words, and `control` at the right, named by them for VoiceOver.
fn row(main: MainThreadMarker, words: &Words, control: &NSView) -> Retained<NSStackView> {
    control.setAccessibilityLabel(Some(&words.name.stringValue()));
    control.setAccessibilityHelp(Some(&words.sentence.stringValue()));
    let parts: [&NSView; 3] = [&words.view(main), &spacer(main), control];
    stack(main, Orientation::Horizontal, 8.0, &parts)
}

fn switch(
    main: MainThreadMarker,
    target: &Target,
    action: objc2::runtime::Sel,
) -> Retained<NSSwitch> {
    let switch = NSSwitch::new(main);
    // The size System Settings uses in its lists of settings.
    switch.setControlSize(NSControlSize::Mini);
    // SAFETY: the target has the action, and lives as long as the app.
    unsafe {
        switch.setTarget(Some(target as &AnyObject));
        switch.setAction(Some(action));
    }
    switch
}

/// A pop-up button, with `titles` tagged by their places.
fn pop_up(
    main: MainThreadMarker,
    titles: &[&str],
    target: &Target,
    action: objc2::runtime::Sel,
) -> Retained<NSPopUpButton> {
    let button = NSPopUpButton::new(main);
    for (tag, title) in (0..).zip(titles) {
        button.addItemWithTitle(&NSString::from_str(title));
        if let Some(item) = button.lastItem() {
            item.setTag(tag);
        }
    }
    // SAFETY: the target has the action, and lives as long as the app.
    unsafe {
        button.setTarget(Some(target as &AnyObject));
        button.setAction(Some(action));
    }
    button
}

/// One page: `rows` below each other, as wide as the window's contents.
fn page(main: MainThreadMarker, rows: &[&NSView]) -> Retained<NSStackView> {
    let page = stack(main, Orientation::Vertical, APART, rows);
    for row in rows {
        same_width(row, &page);
    }
    page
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

    let login = switch(main, &target, sel!(turnLogin:));
    let login_row = row(
        main,
        &Words::new(
            main,
            "Open at Login",
            "Taillight is in the menu bar when you log in.",
            SENTENCE,
        ),
        &login,
    );
    let routes = switch(main, &target, sel!(turnRoutes:));
    let routes_row = row(
        main,
        &Words::new(
            main,
            "Use Subnet Routes",
            "Reach whole networks through a device of yours, such as the printers at home.",
            SENTENCE,
        ),
        &routes,
    );

    let exit_node = pop_up(main, &[], &target, sel!(chooseExitNode:));
    let exit_node_words = Words::new(main, "Exit Node", "", BESIDE_POP_UP);
    let exit_node_row = row(main, &exit_node_words, &exit_node);
    let better = switch(main, &target, sel!(turnBetter:));
    let better_words = Words::new(
        main,
        "Move to a Better One",
        "With Automatic, Taillight changes to a clearly faster exit node while this Mac’s traffic is quiet.",
        SENTENCE,
    );
    let better_row = row(main, &better_words, &better);
    let without = pop_up(
        main,
        &["Block Internet", "Go Directly"],
        &target,
        sel!(chooseWithout:),
    );
    let without_words = Words::new(
        main,
        "If No Exit Node Works",
        "What happens to your internet traffic until one works again.",
        BESIDE_POP_UP,
    );
    let without_row = row(main, &without_words, &without);

    let (list, table, edit) = bypass_list(main, &target);
    let about_list = Message::new(main, WIDTH - 90.0);
    let below_list = stack(
        main,
        Orientation::Horizontal,
        10.0,
        &[&edit, &about_list.row],
    );
    let list_words = Words::new(
        main,
        "Skip the Exit Node",
        "These addresses are reached directly while an exit node is on. “local” is the network this Mac \
         is on.",
        WIDTH,
    );
    let bypass = stack(
        main,
        Orientation::Vertical,
        8.0,
        &[&list_words.view(main), &list, &below_list],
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

    // SAFETY: the target has the action, and lives as long as the app.
    let button = unsafe {
        NSButton::buttonWithTitle_target_action(
            ns_string!("Check Now"),
            Some(&target as &AnyObject),
            Some(sel!(update:)),
            main,
        )
    };
    let update = UpdateControls {
        triangle: triangle(main),
        words: Words::new(main, "Updates", "", BESIDE_POP_UP),
        button,
        line: separator(main),
        check: Automatic::new(
            main,
            "Check for Updates Automatically",
            switch(main, &target, sel!(turnCheck:)),
        ),
        install: Automatic::new(
            main,
            "Install Updates Automatically",
            switch(main, &target, sel!(turnInstall:)),
        ),
    };
    let update_row = stack(
        main,
        Orientation::Horizontal,
        8.0,
        &[
            &update.triangle,
            &update.words.view(main),
            &spacer(main),
            &update.button,
        ],
    );

    let about_rest = Message::new(main, WIDTH - 24.0);

    let general = page(
        main,
        &[&login_row, &routes_row, &separator(main), &account_row],
    );
    let exit_nodes = page(
        main,
        &[
            &exit_node_row,
            &better_row,
            &without_row,
            &separator(main),
            &bypass,
        ],
    );
    // The two pop-up buttons, one above the other, are as wide as each other.
    same_width(&exit_node, &without);
    let updates = page(
        main,
        &[
            &update_row,
            &update.line,
            &update.check.row,
            &update.install.row,
        ],
    );
    update.show(&UpdatesView::default());
    let rows: [&NSView; 4] = [&general, &exit_nodes, &updates, &about_rest.row];
    let all = stack(main, Orientation::Vertical, APART, &rows);
    same_width(&general, &all);
    same_width(&exit_nodes, &all);
    same_width(&updates, &all);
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
    let toolbar = NSToolbar::initWithIdentifier(NSToolbar::alloc(main), ns_string!("Settings"));
    toolbar.setDelegate(Some(ProtocolObject::from_ref(&*target)));
    toolbar.setAllowsUserCustomization(false);
    window.setToolbarStyle(NSWindowToolbarStyle::Preference);
    window.setToolbar(Some(&toolbar));
    target.ivars().controls.replace(Some(Controls {
        window,
        pages: [general, exit_nodes, updates],
        login,
        routes,
        exit_node,
        about_exit_node: exit_node_words.sentence,
        better,
        without,
        better_words,
        without_words,
        list_words,
        table,
        edit,
        account,
        account_detail,
        sign_out,
        update,
        about_list,
        about_rest,
    }));
    target.turn_to(Page::default());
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

    let images = NSArray::from_retained_slice(&[
        symbol("plus", "Add address"),
        symbol("minus", "Remove address"),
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
