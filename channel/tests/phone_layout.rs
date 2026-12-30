use sha2::{Digest, Sha256};

fn bytes(file: &str, key: &str) -> Vec<u8> {
    let value = file
        .lines()
        .filter_map(|line| line.split_once('='))
        .find(|(name, _)| *name == key)
        .unwrap()
        .1;
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

fn time(field: &[u8]) -> u64 {
    u64::from_be_bytes(field.try_into().unwrap())
}

// Structural checks only. No signatures or live credentials in these examples.
fn matches(body: &[u8], parent: &[u8], role: u8, now: u64, binding: &[u8]) -> bool {
    if body.len() != 146 || body[..2] != [1, role] || !matches!(role, 2 | 3) {
        return false;
    }
    let issued = time(&body[130..138]);
    let expires = time(&body[138..]);
    body[2..18] == parent[2..18]
        && body[34..66] == Sha256::digest(&parent[18..50])[..]
        && body[66..98] == parent[66..98]
        && &body[98..130] == binding
        && time(&parent[50..58]) <= issued
        && issued <= now
        && now < expires
        && expires <= time(&parent[58..66])
        && expires - issued <= if role == 2 { 300 } else { 30 * 86400 }
}

#[test]
fn phone_v1_unsigned_layouts() {
    let parent = bytes(include_str!("../../fixtures/desktop-v1.txt"), "body");
    let sample = include_str!("../../fixtures/phone-v1.txt");
    let channel = Sha256::digest(bytes(sample, "channel"));
    let phone = bytes(sample, "phone");
    for line in include_str!("../../fixtures/phone-cases.txt")
        .lines()
        .filter(|s| !s.starts_with('#'))
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [name, key, role, now, offset, value, result] = fields.as_slice() else {
            panic!("bad case")
        };
        let mut body = bytes(sample, key);
        let role = role.parse().unwrap();
        if *offset != "-" {
            body[offset.parse::<usize>().unwrap()] = value.parse().unwrap();
        }
        let binding = if role == 2 { &channel[..] } else { &phone[..] };
        let valid = matches(&body, &parent, role, now.parse().unwrap(), binding);
        assert_eq!(if valid { "accept" } else { "reject" }, *result, "{name}");
    }
    let mut invite = bytes(sample, "invite");
    assert!(!matches(&invite[..145], &parent, 2, 1800000000, &channel));
    invite.push(0);
    assert!(!matches(&invite, &parent, 2, 1800000000, &channel));
}
