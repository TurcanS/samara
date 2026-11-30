//! `airdrop-helper plan`: what `up` with the same flags would do on this machine, as one JSON
//! object, without changing anything and without root. It asks the same modules the session
//! asks (the driver profile, `owl::command_line`), so the QA suite can check the decisions
//! that otherwise only show on a radio: give it a fixture tree with `--root` and a file with
//! OWL's usage strings with `--owl`.
//!
//! What it cannot know without trying, it assumes: the GO gets the width it asks for. Whether the
//! card has an active monitor (rtw89 does not, and OWL then runs on `awdlmon`) it asks the kernel
//! on a real system; with a fixture `--root` it assumes yes.

use crate::args::{Mode, PlanArgs};
use crate::owl;
use crate::radio::{self, ACT_IFACE, GO_IFACE, MON_IFACE};
use crate::{nl80211, sys};
use crate::session::wants_vht80;
use airdrop_link::channel;
use airdrop_link::driver::{Profile, Stations};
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
    // The session falls back to the plain monitor interface when the active one cannot be made.
    let active = (a.root == std::path::Path::new("/")).then(|| {
        let wiphy = sys::phy_of(&up.iface).as_deref().and_then(sys::phy_index)?;
        nl80211::Nl80211::open().ok()?.supports_active_monitor(wiphy).ok()
    }).flatten();
    let launch = owl::Launch {
        args: up,
        vif: if active == Some(false) { MON_IFACE } else { ACT_IFACE },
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
        "state": "plan", "profile": profile, "mode": if borrow { "borrow" } else { "shared" }, "channel": channel,
        "vht80": vht80, "active_monitor": active, "stations": stations, "stations_why": why, "full_beacon": beacon.is_some(),
        "beacon_vht_ampdu_exp": beacon, "owl": cmd,
    }));
    ExitCode::SUCCESS
}
