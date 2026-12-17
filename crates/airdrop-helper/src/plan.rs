//! `airdrop-helper plan`: what `up` with the same flags would do on this machine, as one JSON
//! object, without changing anything and without root. It asks the same modules the session
//! asks (the driver profile, `owl::command_line`), so the QA suite can check the decisions
//! that otherwise only show on a radio: give it a fixture tree with `--root` and a file with
//! OWL's usage strings with `--owl`.
//!
//! What it cannot know without trying, it assumes: the GO gets the width it asks for. Whether the
//! card has an active monitor (rtw89 and MT792x from Linux 7.3 do not, and OWL then runs on
//! `awdlmon`) it asks the kernel on a real system; with a fixture `--root` the driver rule
//! answers (`Profile::active_monitor`, the fixture's `proc/sys/kernel/osrelease`). Shared mode on
//! a card without one is refused, as `up` refuses it. `auto` shows what the client's auto mode
//! would choose for the station's channel (`--station`, or the live one).

use crate::args::{Mode, PlanArgs, RadioLayout};
use crate::owl;
use crate::radio::{self, ACT_IFACE, GO_IFACE, MON_IFACE};
use crate::{nl80211, sys};
use crate::session::wants_vht80;
use airdrop_link::channel;
use airdrop_link::driver::{self, Ask, Profile, Stations};
use serde_json::json;
use std::process::ExitCode;

pub fn plan(a: &PlanArgs) -> ExitCode {
    let up = &a.up;
    let fail = |message: String| {
        println!("{}", json!({ "state": "error", "message": message }));
        ExitCode::from(1)
    };
    let profile = Profile::read(&a.root, &up.iface);
    let borrow = up.mode == Mode::Borrow;
    let live = a.root == std::path::Path::new("/");
    let mut nl = if live { nl80211::Nl80211::open().ok() } else { None };
    // The session falls back to the plain monitor interface when the active one cannot be made.
    let monitor = radio::active_monitor(nl.as_mut(), &up.iface, &profile);
    let station = a.station.or_else(|| {
        nl.as_mut()?.interface(&up.iface).ok()?.freq.and_then(sys::channel_of_freq)
    });
    let want = up.channel.parse().unwrap_or(channel::HOME);
    let auto = driver::decide(Ask::Auto, station, want, || monitor.clone()).expect("auto never refuses");
    let decision = if borrow {
        driver::decide(Ask::Borrow, station, want, || monitor.clone())
    } else if up.radio == RadioLayout::Plain {
        Ok(driver::Decision { mode: airdrop_link::msg::Mode::Shared, why: "shared mode with --radio plain: no active monitor".into() })
    } else {
        driver::decide(Ask::Shared, station, want, || monitor.clone())
    };
    let decision = match decision {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let channel = match up.channel.parse::<u32>() {
        Ok(c) => c,
        Err(_) if borrow => channel::HOME,
        Err(_) => return fail("plan: shared mode runs on the Wi-Fi's channel; give it as --channel".into()),
    };
    let Some(path) = a.owl.clone().or_else(owl::find) else { return fail("plan: no OWL (give one with --owl)".into()) };
    let binary = match owl::Binary::open(path) {
        Ok(b) => b,
        Err(e) => return fail(format!("plan: cannot read OWL: {e}")),
    };
    let vht80 = borrow && !up.narrow && channel >= 36 && wants_vht80(up, channel) && radio::vht80_center(channel).is_some();
    let (stations, why) = if borrow { profile.stations(up.tx_agg, up.tx_sta) } else { (Stations::None, None) };
    let beacon = (borrow && profile.full_beacon(up.tx_agg)).then(|| binary.vht_ampdu_exp(up));
    let user = owl::OwlUser::lookup();
    let launch = owl::Launch {
        args: up,
        user: &user,
        vif: if monitor.available == Some(false) || up.radio == RadioLayout::Plain { MON_IFACE } else { ACT_IFACE },
        channel,
        borrow,
        vht80,
        driver: &profile.driver,
        ht_rates: profile.ht_rates(),
        rate_notice: profile.borrow_notice(),
        stations: (stations != Stations::None).then_some((GO_IFACE, stations)),
    };
    let cmd = owl::command_line(&binary, &launch);
    println!("{}", json!({
        "state": "plan", "profile": profile, "mode": decision.mode, "channel": channel,
        "mode_why": decision.why, "auto": auto, "station": station,
        "vht80": vht80, "active_monitor": monitor.available, "active_monitor_why": monitor.why, "stations": stations, "stations_why": why, "full_beacon": beacon.is_some(),
        "beacon_vht_ampdu_exp": beacon, "owl": cmd,
    }));
    ExitCode::SUCCESS
}
