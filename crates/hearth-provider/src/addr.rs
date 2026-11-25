/// The device topic that names a node: `account/<account>/device/<device>`.
///
/// This is the only address form the provider accepts. No validation of the ids
/// beyond what [`parse_device_topic`] enforces; the hub owns the grammar.
pub fn device_topic(account_id: &str, device_id: &str) -> String {
    format!("account/{account_id}/device/{device_id}")
}

/// Split `account/<a>/device/<d>` into `(a, d)`. Exactly four segments, none
/// empty; anything else (including `broadcast`, `feed`, `dm`, and a topic with
/// a trailing path) is `None`.
pub fn parse_device_topic(topic: &str) -> Option<(&str, &str)> {
    let mut it = topic.split('/');
    let (a, acct, d, dev) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || a != "account" || d != "device" || acct.is_empty() || dev.is_empty() {
        return None;
    }
    Some((acct, dev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_everything_else() {
        let t = device_topic("acct-1", "dev-9");
        assert_eq!(t, "account/acct-1/device/dev-9");
        assert_eq!(parse_device_topic(&t), Some(("acct-1", "dev-9")));
        for bad in [
            "",
            "account/acct-1/broadcast",
            "account/acct-1/device/",
            "account//device/d",
            "account/a/device/d/extra",
            "acct/a/device/d",
            "account/a/dev/d",
            "dm/x",
            "feed",
        ] {
            assert_eq!(parse_device_topic(bad), None, "{bad:?}");
        }
    }
}
