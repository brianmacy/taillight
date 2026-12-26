# Setting Taillight up for a company

An MDM can give everyone's Taillight its defaults and approve its system extension. People can still change every setting. The
reasons are in [ADR 0010](adr/0010-company-defaults.md).

1. Copy [company-defaults.example.mobileconfig](company-defaults.example.mobileconfig).
2. Change the document under `Defaults`. It is YAML or JSON, with the names of [config/defaults.yaml](../config/defaults.yaml), and
   needs only what you want to set:

   | Name | Example | |
   |---|---|---|
   | `bypass` | `["local", "17.0.0.0/8"]` | goes directly while an exit node is on; replaces Taillight's list. `local` covers only private ranges: an office with public addresses needs its range here too |
   | `bypass_add`, `bypass_remove` | `["203.0.113.0/24"]` | changes Taillight's list instead |
   | `exit_nodes` | `["auto"]` | exit nodes in order; `auto` is any that works, `[]` is none |
   | `when_no_exit_node` | `"block"` | `block` or `direct`, while no exit node works |
   | `auto_switch` | `"when_idle"` | `when_idle` or `never`: whether `auto` moves to a better one |
   | `accept_routes` | `true` | use other devices' subnet routes |
   | `check_for_updates` | `true` | look for a new version of Taillight once a day |
   | `install_updates` | `false` | install it by itself while no exit node is chosen |
   | `encrypt_state` | `false` | keep the node's keys in `keys.json` instead of the Keychain ([ADR 0012](adr/0012-keys-in-the-keychain.md)); `true` by default |
   | `captive_portal_check` | `false` | don't check for a hotel's or train's sign-in page while no exit node works ([ADR 0013](adr/0013-captive-portals.md)); `true` by default. Binding: people can't turn it back on |
   | `captive_portal_window` | `false` | don't let people go direct for 5 minutes to sign in to such a page; `true` by default. Binding, as above |

   To decide about updates for everyone, so that people can't change it, set `SUEnableAutomaticChecks` and
   `SUAutomaticallyUpdate` to true or false beside `Defaults`.

3. Replace `TEAM_ID` with the team that signed your Taillight: `codesign -dv /Applications/Taillight.app 2>&1 | grep Team`.
4. Give each `PayloadUUID` a new value from `uuidgen`.
5. Upload the file to your MDM as a custom configuration profile and assign it.
   In Mosyle: *Management > Manage macOS > Management Profiles > Certificates / Custom Profiles*, then add a profile with the
   file and choose its devices. Assign it before the app, so that nobody is asked to approve the extension.

With `exit_nodes` set to `["auto"]`, decide `when_no_exit_node` as well. Taillight's own default is `block`: while no exit node
works, or none is shared with that person, their internet traffic stops. `direct` lets it go out without one.

## Changing it later

Edit the document in the profile and assign it again. Each Mac takes it within a minute of getting the profile.

| You change | What happens |
|---|---|
| take `17.0.0.0/8` off `bypass` | it goes through the exit node again, except for people who added it themselves |
| add a range to `bypass` | it goes directly for everyone, except for people who removed it themselves |
| `exit_nodes` or another single setting | everyone gets it, except for people who chose something else |
| remove the profile | Taillight's own defaults count again, with each person's changes over them |

## Trying it

Check it on one Mac:

```bash
/Applications/Taillight.app/Contents/MacOS/Taillight defaults
```

It prints the company's defaults, or why they are not used. Taillight takes a changed profile within a minute while its menu bar
app runs, the folder for received files included. Each person still signs in.

macOS accepts the part that approves the system extension only from an MDM. To try the defaults on a Mac without one, delete that
part from your copy, open the file and install it in System Settings.
