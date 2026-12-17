use super::*;

fn adapter() -> Adapter {
    Adapter {
        guid: "DEMO-GUID".into(),
        luid: 123,
        status: 1,
        addresses_ok: true,
        ips: vec!["192.0.2.9/24".into(), "2001:db8::3/64".into()],
        gateways: vec!["192.0.2.1".into()],
        ..Adapter::default()
    }
}

fn check(plan: &ScanPlan) -> Result<ScopeSummary> {
    plan.validate(&adapter(), &Ipv6Evidence::default())
}

#[test]
fn default_profile_and_adapter_exclusions() {
    let mut card = adapter();
    card.ips.insert(0, "169.254.2.3/16".into());
    card.ips.push("192.0.2.10/24".into());
    card.ips.push("198.51.100.10/24".into());
    let plan = ScanPlan::from_adapter(&card);
    assert_eq!(plan.profile, Profile::OtSafe);
    assert_eq!(plan.ot, OtOptions::default());
    assert!(!plan.egress && !plan.confirmed_large);
    assert_eq!(plan.ranges, ["192.0.2.0/24"]);
    let summary = plan.validate(&card, &Ipv6Evidence::default()).unwrap();
    assert_eq!(summary.requested, 256);
    assert_eq!(summary.skipped, 4);
    assert!(summary.warning.is_none());
}

#[test]
fn cancellation_of_scope_on_adapter_loss_or_replacement() {
    let plan = ScanPlan::from_adapter(&adapter());
    for card in [
        Adapter {
            addresses_ok: false,
            ..adapter()
        },
        Adapter {
            ips: vec![],
            ..adapter()
        },
        Adapter {
            status: 2,
            ..adapter()
        },
        Adapter {
            guid: "other".into(),
            ..adapter()
        },
        Adapter {
            luid: 124,
            ..adapter()
        },
    ] {
        assert!(plan.validate(&card, &Ipv6Evidence::default()).is_err());
    }
}

#[test]
fn reject_invalid_special_and_only_excluded_addresses() {
    for s in [
        "",
        "invalid",
        "192.0.2.0/33",
        "::/0",
        "192.0.2.3-192.0.2.1",
        "0.0.0.0/32",
        "192.0.2.9/32",
        "192.0.2.0/32",
        "192.0.2.255/32",
        "255.255.255.255/32",
        "224.0.0.1/32",
        "239.255.255.255-240.0.0.1",
        "223.255.255.255-224.0.0.1",
    ] {
        let mut plan = ScanPlan::from_adapter(&adapter());
        plan.ranges = vec![s.into()];
        plan.confirmed_large = true;
        assert!(check(&plan).is_err(), "{s}");
    }
}

#[test]
fn raw_counts_require_confirmation_before_exclusions_and_are_bounded() {
    let mut plan = ScanPlan::from_adapter(&adapter());
    plan.ranges = vec!["192.0.0.0/22".into()];
    assert_eq!(check(&plan).unwrap().requested, 1024);
    plan.ranges.push("198.51.100.2-198.51.100.2".into());
    assert!(check(&plan).is_err());
    plan.confirmed_large = true;
    assert_eq!(check(&plan).unwrap().requested, 1025);
    plan.ranges = vec!["192.0.0.0/16".into()];
    assert_eq!(check(&plan).unwrap().requested, 65536);
    plan.ranges.push("198.51.100.1/32".into());
    assert!(check(&plan).is_err());
    plan.ranges = vec!["192.0.0.0/15".into()];
    assert!(check(&plan).is_err());
    plan.ranges = vec!["192.0.2.0-192.0.2.255".into()];
    assert_eq!(check(&plan).unwrap().skipped, 3);
}

#[test]
fn isolated_or_apipa_requires_smaller_scope_even_with_confirmation() {
    for card in [
        Adapter {
            gateways: vec![],
            ..adapter()
        },
        Adapter {
            ips: vec!["169.254.2.3/16".into()],
            ..adapter()
        },
    ] {
        let mut plan = ScanPlan::from_adapter(&card);
        plan.ranges = vec!["169.254.0.0/16".into()];
        plan.confirmed_large = true;
        assert!(plan.validate(&card, &Ipv6Evidence::default()).is_err());
        plan.ranges = vec!["169.254.2.0/24".into()];
        assert!(
            plan.validate(&card, &Ipv6Evidence::default())
                .unwrap()
                .warning
                .is_some()
        );
    }
}

#[test]
fn secondary_apipa_prefix_cannot_override_the_size_guard() {
    let mut card = adapter();
    card.ips.push("169.254.2.3/16".into());
    let mut plan = ScanPlan::from_adapter(&card);
    plan.ranges = vec!["169.254.0.0/16".into()];
    plan.confirmed_large = true;
    assert!(plan.validate(&card, &Ipv6Evidence::default()).is_err());
}

#[test]
fn ipv6_requires_individual_evidence_on_this_adapter() {
    let card = adapter();
    let mut plan = ScanPlan::from_adapter(&card);
    let mut seen = Ipv6Evidence {
        iface_guid: card.guid.clone(),
        iface_luid: card.luid,
        neighbors: ["2001:db8::1", "2001:db8::3", "ff02::1"]
            .map(|s| s.parse().unwrap())
            .into(),
        multicast_replies: ["2001:db8::2".parse().unwrap()].into(),
    };
    for bad in [
        "2001:db8::/64",
        "2001:db8::3",
        "2001:db8::4",
        "ff02::1",
        "2001:db8::1-2001:db8::2",
    ] {
        plan.ranges = vec![bad.into()];
        assert!(plan.validate(&card, &seen).is_err(), "{bad}");
    }
    plan.ranges = vec!["2001:db8::1".into(), "2001:db8::2/128".into()];
    assert_eq!(plan.validate(&card, &seen).unwrap().requested, 2);
    seen.iface_luid += 1;
    assert!(plan.validate(&card, &seen).is_err());
}

#[test]
fn passive_mode_reports_zero_and_rejects_active_overrides() {
    let mut plan = ScanPlan::from_adapter(&adapter());
    plan.profile = Profile::PassiveOnly;
    assert_eq!(check(&plan).unwrap().requested, 0);
    plan.ot.sunspec = true;
    assert!(check(&plan).is_err());
    plan.ot.sunspec = false;
    plan.egress = true;
    assert!(check(&plan).is_err());
}

#[test]
fn targets_skip_own_network_and_broadcast_addresses_once() {
    let plan = ScanPlan {
        ranges: vec![
            "192.0.2.0/24".into(),
            "192.0.2.250-192.0.2.255".into(),
            "198.51.100.7-198.51.100.8".into(),
        ],
        ..ScanPlan::from_adapter(&adapter())
    };
    let targets = plan.targets(&adapter(), &Ipv6Evidence::default()).unwrap();
    assert_eq!(targets.len(), 253 + 2);
    for skipped in ["192.0.2.0", "192.0.2.9", "192.0.2.255"] {
        assert!(!targets.contains(&skipped.parse().unwrap()));
    }
    assert!(targets.windows(2).all(|w| w[0] < w[1]));
    let passive = ScanPlan {
        profile: Profile::PassiveOnly,
        ..ScanPlan::from_adapter(&adapter())
    };
    assert!(
        passive
            .targets(&adapter(), &Ipv6Evidence::default())
            .unwrap()
            .is_empty()
    );
}
