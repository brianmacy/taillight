# Design review

Every change to Taillight's UI goes through a design critique, an accessibility review (WCAG 2.1 AA as it
applies to a Mac app) and a copy review before it ships. Look at it with `taillight looks FOLDER` (debug
builds only), which writes the menu of each sample state as text (`<state>.txt`) and shows nothing on the
screen. `taillight looks FOLDER --light|--dark [NAME...]` opens the real menus and windows in turn and
captures only Taillight's own windows, by number; what may be behind them is never in the pictures.
`--contrast` draws as with Increase Contrast, `-AppleAccentColor 6` with the pink accent colour (macOS does not take graphite, -1, from there). A click
in another app closes a menu, so do it while nobody uses the Mac. `traffic-empty` has to be taken by itself.
The devices are made up.

## 2026-12-21: Tailnet Lock

Samples `lock-locked-out`, `lock-problem`, `settings-lock-on` and `settings-lock-locked-out`, light and dark.

- A note under the header's sentence, and the header's warning triangle, only when Tailnet Lock keeps this Mac apart: *Tailnet
  Lock: sign this Mac from a trusted device* or *Tailnet Lock can’t check devices: they’re left out*. Both fit on one line at
  the menu's width; the first draft of the second (*…, so it leaves them out*) took two. With the lock on and working the
  menu says nothing.
- *Settings → General* adds a sentence to the account's: *Tailnet Lock is on.*, how many devices it leaves out, or what keeps
  this Mac apart.
- Accessibility: the notes are in what VoiceOver reads for the header, so the warning is not in the triangle alone; system
  secondary text colours, as the other notes.
- Left for later: neither state has a next step in the app. Taillight can't sign this Mac, and can't clear a chain that can't
  be used.

## 2026-12-19: Taillight 1.1

Built from the design system's frozen Taillight 1.1.

- The lamp is gone, from the menu, the traffic window and the menu bar. The app icon and the menu bar icon
  are a firefly. The menu bar icon is drawn in `firefly.rs` from the design's shapes, because macOS blurs the
  cut-outs of the SVG files; with Increase Contrast or Differentiate Without Color it is a template image.
- One switch at the top of the menu in place of *Connect* and *Disconnect*. *Sign Out* moved to Settings.
- *This Device* in place of *Copy This Mac's Address*, with the same rows as every other device.
- One check mark in *Exit Node*: the choice, or the device in use if that was chosen by name.
- Notes are sentences that say what to do. Errors go to the system log in full.
- In Settings, what is wrong with an address is said under the list, not at the foot of the window.
- The text at the right of a submenu's row ends a little before the arrow: AppKit keeps the room for keys.

## 2026-12-18: the menu, the traffic window, Taildrop

### Menu

| Finding | Change |
|---|---|
| Blocked said *Connected* and then a long line saying the opposite, and the exit node line said the same thing a third time | The first line says *Internet blocked: no exit node is healthy*. The exit node line is left out while blocked. The icon shows the network crossed out, next to *Blocked* |
| Signed out told the user to run `taillight login`, above a *Sign In…* item | *Signed out*. Why, if known, goes on its own line |
| Exit nodes showed *score 12 ms (8 ms)* and *DERP* | The round trip: *home-nas  8 ms*, *relayed* |
| ● and ○ before each device: VoiceOver reads them as "black circle" and "white circle", and *offline* already says it | Removed |
| *Send File…* is a submenu, so it takes no ellipsis; the items open a panel, so they do | *Send File To* ▸ *phone…* |
| *Traffic…* opens a window and asks nothing | *Show Traffic* |
| *Start at Login* is not macOS's name for it | *Open at Login*, as in System Settings and `taillight login-item` |
| *Sign Out* sat between *Traffic…* and *Disconnect* | Grouped: devices and exit node; *Show Traffic*; *Disconnect*, *Sign Out* |
| Errors started in lower case, as they come from the system | A capital first letter |
| VoiceOver read only "Taillight" for the icon, whatever the state | "Taillight, connected", "Taillight, not connected", "Taillight, blocked" |
| *Finish signing in in the browser* | *Continue in your browser to sign in* |

### Traffic window

| Finding | Change |
|---|---|
| The legend repeated *now*, *average*, *peak* and *Mbit/s* on every line | A table: one heading row, figures right-aligned |
| Axis labels repeated *Mbit/s* and mixed *5.00* with *20.0* | Plain figures (*5*, *2.5*), the unit once above the axis |
| The readout under the pointer ran over the top grid line and the lines | A box at the top of the graph |
| Small text in the secondary label colour is under 4.5:1 | The label colour, a little lighter; well above 4.5:1 in both modes |
| *Total* and *exit node* overlap, told apart only by colour | *Total* is dashed, in the graph and the legend |
| VoiceOver saw nothing in the graph | It reads the span and each line's now, average and peak |
| Grid lines took the colour of the last label drawn | Drawn in the separator colour each time |

### Not changed

- The status lines at the top of the menu stay disabled items, as in other menu bar apps. VoiceOver reads them.
- The *Send* panel and the received-file notification read well: *Send files to phone*, *Received NAME*, *From DEVICE, in FOLDER*.
