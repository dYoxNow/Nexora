//! Mappings apply to one bridge, one network domain and one observation window.
//! Unknown port subtypes stay separate even if their printed values are numeric.
use super::*;

fn port_type(t: &str) -> String {
    let s = t.trim().to_ascii_lowercase();
    match s.as_str() {
        "5" | "interfacename" | "" => "ifname".into(),
        "1" | "interfacealias" => "ifalias".into(),
        "2" | "portcomponent" => "component".into(),
        "3" | "macaddress" => "mac".into(),
        "4" | "networkaddress" => "network".into(),
        "6" | "agentcircuitid" => "circuit".into(),
        "7" | "locallyassigned" => "local".into(),
        "dot1dbaseport" | "bridge_port" => "bridge".into(),
        "lldplocportnum" | "lldp_port" => "lldp".into(),
        "if_index" => "ifindex".into(),
        "if_alias" => "ifalias".into(),
        "if_name" => "ifname".into(),
        _ => s,
    }
}
pub(super) fn chassis_type(t: &str) -> String {
    let s = t.trim().to_ascii_lowercase();
    match s.as_str() {
        "1" | "chassiscomponent" => "chassis".into(),
        "2" | "interfacealias" => "ifalias".into(),
        "3" | "portcomponent" => "component".into(),
        "4" | "macaddress" => "mac".into(),
        "5" | "networkaddress" => "network".into(),
        "6" | "interfacename" => "ifname".into(),
        "7" | "locallyassigned" => "local".into(),
        _ => s,
    }
}
#[derive(Clone, PartialEq, Eq, Hash)]
struct PortKey {
    id: Id,
    window: String,
    subtype: String,
    value: String,
}
impl PortKey {
    fn new(id: Id, record: &Record, kind: &str, input: &str) -> Self {
        let subtype = port_type(kind);
        let input = input.trim();
        let value = match subtype.as_str() {
            "mac" => canon_mac(input).unwrap_or_default(),
            "ifindex" | "bridge" | "lldp" => input
                .parse::<u32>()
                .ok()
                .filter(|n| *n > 0)
                .map(|n| n.to_string())
                .unwrap_or_default(),
            _ => input.to_owned(),
        };
        Self {
            id,
            window: window(record),
            subtype,
            value,
        }
    }
}
#[derive(Default, Clone)]
pub(super) struct Port {
    pub name: String,
    pub refs: Ids,
}
#[derive(Default)]
pub(super) struct Ports {
    ids: HashMap<PortKey, Port>,
}
impl Ports {
    fn put(&mut self, key: PortKey, port: Port) {
        if key.value.is_empty() || port.name.is_empty() {
            return;
        }
        self.ids
            .entry(key)
            .and_modify(|current| {
                if current.name != port.name {
                    current.name.clear()
                }
                current.refs.extend(&port.refs);
            })
            .or_insert(port);
    }
    pub fn get(&self, dev: Id, r: &Record, kind: &str, raw: &str) -> Port {
        let key = PortKey::new(dev, r, kind, raw);
        if key.value.is_empty() {
            return Port::default();
        }
        self.ids.get(&key).cloned().unwrap_or_else(|| {
            let name = if key.subtype == "ifname" {
                key.value
            } else {
                format!("{}:{}", key.subtype, key.value)
            };
            Port {
                name,
                ..Default::default()
            }
        })
    }
    pub fn build(b: &mut Builder<'_>) -> Self {
        let mut m = Self::default();
        for r in b
            .reg
            .rows("if_mib")
            .filter(|r| r.at <= b.at && !r.get("device").trim().is_empty())
        {
            let dev = b.reference_id(&r.domain, r.get("device"));
            let port = Port {
                name: r.get("if_name").trim().into(),
                refs: src(r),
            };
            for (kind, key) in [
                ("ifname", "if_name"),
                ("ifindex", "if_index"),
                ("ifalias", "if_alias"),
                ("bridge", "bridge_port"),
                ("mac", "port_mac"),
                ("lldp", "lldp_port"),
                ("local", "local_id"),
            ] {
                if !r.get(key).is_empty() {
                    m.put(PortKey::new(dev, r, kind, r.get(key)), port.clone())
                }
            }
        }
        for r in b
            .reg
            .rows("bridge")
            .filter(|r| r.at <= b.at && !r.get("device").trim().is_empty())
        {
            let dev = b.reference_id(&r.domain, r.get("device"));
            let mut port = m.get(dev, r, "ifindex", r.get("if_index"));
            port.refs.extend(src(r));
            m.put(PortKey::new(dev, r, "bridge", r.get("bridge_port")), port);
        }
        let conflicts = m.ids.values().filter(|p| p.name.is_empty()).count();
        if conflicts > 0 {
            b.out.warnings.push(format!(
                "Niejednoznaczne identyfikatory portów • {conflicts}."
            ))
        }
        m
    }
}
